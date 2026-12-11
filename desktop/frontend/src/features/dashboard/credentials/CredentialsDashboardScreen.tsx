import { useMemo, useState, type CSSProperties } from "react"
import { Settings2, TriangleAlert } from "lucide-react"

import { PageBody } from "@/components/layout/page"
import { MetricSummary } from "@/components/layout/metric-summary"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { TooltipProvider } from "@/components/ui/tooltip"
import { HealthMatrix, SegmentedActivityChart, type HealthCell } from "@/components/matrix/matrix"
import { useVisibleRefresh } from "@/hooks/use-visible-refresh"
import type { DashboardRequest, SeriesBucket } from "../contracts"
import type { DashboardService } from "../service"
import {
  ActivityHeatmap,
  CREDENTIALS_LAYOUT_KEY,
  CREDENTIAL_HEALTH_GROUPS,
  CategoryBreakdown,
  ChartFrame,
  ChartInfo,
  CredentialActivityTable,
  CredentialHealthFindings,
  DashboardCoverage,
  DashboardCustomizeDialog,
  DashboardHeader,
  DashboardRangeFilter,
  DistributionRowsChart,
  EmptyAnalytics,
  OPERATION_COLORS,
  SEMANTIC_COLORS,
  TimeSeriesChart,
  formatCount,
  formatTimestamp,
  percentChange,
  useAnalyticsResource,
  useDashboardLayout,
  useDashboardRange,
  type DashboardWidgetDef,
} from "../shared"

const ACTIVITY_METRICS = [
  { id: "all", label: "All activity" },
  { id: "reveals", label: "Reveal" },
  { id: "copies", label: "Copy" },
  { id: "references", label: "Injection" },
  { id: "denied", label: "Denied" },
] as const

type ActivityMetric = (typeof ACTIVITY_METRICS)[number]["id"]

function metricValue(bucket: SeriesBucket, metric: ActivityMetric): number {
  switch (metric) {
    case "reveals":
      return bucket.reveals
    case "copies":
      return bucket.copies
    case "references":
      return bucket.references
    case "denied":
      return bucket.denied
    default:
      return bucket.events + bucket.references
  }
}

const HEALTH_ORDER = [
  "expired",
  "rotation-due",
  "missing-required-field",
  "expiring",
  "rotation-due-soon",
  "never-referenced",
  "unused-in-period",
]

function healthRank(kind: string): number {
  const index = HEALTH_ORDER.indexOf(kind)
  return index === -1 ? HEALTH_ORDER.length : index
}

const CREDENTIAL_WIDGETS: DashboardWidgetDef[] = [
  { widgetId: "access-activity", title: "Access activity", description: "Injections over time", telemetryHint: "Recorded execution references per bucket" },
  { widgetId: "operation-distribution", title: "Operation distribution", description: "Recorded operation mix", telemetryHint: "Credential operations from retained events and executions" },
  { widgetId: "health-attention", title: "Health and attention", description: "Grouped findings", telemetryHint: "Credential metadata findings, never secret values" },
  { widgetId: "most-accessed", title: "Most-accessed credentials", description: "Ranked usage", telemetryHint: "Top credentials by recorded references" },
  { widgetId: "sources", title: "Access sources", description: "Where activity came from", telemetryHint: "Recorded request source; unattributed is separate" },
  { widgetId: "field-types", title: "Field types", description: "Fields by type", telemetryHint: "Field instances across active credentials" },
  { widgetId: "folders", title: "Folders", description: "Credentials by folder", telemetryHint: "Active credentials, including unfiled" },
  { widgetId: "tags", title: "Tags", description: "Associations by tag", telemetryHint: "Tag associations on active credentials" },
  { widgetId: "expiry", title: "Expiry", description: "When credentials expire", telemetryHint: "Active credentials by expiry bucket" },
  { widgetId: "rotation", title: "Rotation readiness", description: "Rotation intervals", telemetryHint: "Interval-based; never implies auto-rotation" },
  { widgetId: "lifecycle", title: "Lifecycle", description: "Created, updated, deleted", telemetryHint: "Updates are snapshot-bounded" },
  { widgetId: "calendar", title: "Activity calendar", description: "Daily activity", telemetryHint: "Recorded activity per UTC day" },
  { widgetId: "recent", title: "Recent activity", description: "Latest operations", telemetryHint: "Newest recorded operations in this period" },
]

const DEFAULT_WIDGET_ORDER = CREDENTIAL_WIDGETS.map((widget) => widget.widgetId)

function deltaHint(current: number, previous: number | undefined): string | undefined {
  const change = percentChange(current, previous ?? null)
  if (change == null) return undefined
  if (change === 0) return "same as previous period"
  return `${change > 0 ? "+" : ""}${change}% vs previous period`
}

function distributionById(
  groups: Array<{
    id: string
    label: string
    unit: string
    truncated: boolean
    rows: Array<{ id: string; label: string; count: number; total: number; truncated: boolean }>
  }>,
  id: string,
) {
  return groups.find((group) => group.id === id)
}

/** Maps a real engine finding to a matrix cell; unknown kinds stay warnings. */
function findingCell(kind: string): HealthCell {
  if (kind === "expired" || kind === "missing-required-field") return "bad"
  if (kind === "unused-in-period") return "idle"
  return "warn"
}

/**
 * Credentials Dashboard.
 *
 * Every figure is aggregated by the Rust analytics service from this vault's
 * protected records. Empty histories render honest empty states, and no chart
 * substitutes a placeholder value.
 */
export function CredentialsDashboardScreen({
  service,
  vaultId,
  vaultLabel,
  onOpenCredential,
  onOpenUsage,
}: {
  service: DashboardService
  vaultId?: string
  vaultLabel?: string
  onOpenCredential?: (credentialId: string) => void
  /** Deep link into the Usage investigation surface, optionally seeded. */
  onOpenUsage?: (seed?: { credentialId?: string }) => void
}) {
  const { layout, update: updateLayout, reset: resetLayout } = useDashboardLayout(
    CREDENTIALS_LAYOUT_KEY,
    DEFAULT_WIDGET_ORDER,
  )
  const range = useDashboardRange(layout.defaultRange)
  const [metric, setMetric] = useState<ActivityMetric>("all")
  const [customizeOpen, setCustomizeOpen] = useState(false)
  const [hiddenSeries, setHiddenSeries] = useState<ReadonlySet<string>>(new Set())
  const request = range.request
  const [refreshNonce, requestRefresh] = useVisibleRefresh()
  const resource = useAnalyticsResource(
    request ? () => service.credentialsDashboard({ ...request, vaultId }) : null,
    [service, vaultId, request?.since, request?.until, request?.bucket, refreshNonce],
  )
  const dashboard = resource.data
  const visibleWidgets = new Set(layout.order.filter((id) => !layout.hidden.includes(id)))

  const points = useMemo(
    () =>
      dashboard?.series.buckets.map((bucket) => ({
        start: bucket.start,
        label: bucket.label,
        value: metricValue(bucket, metric),
      })) ?? [],
    [dashboard, metric],
  )
  const metricTotal = points.reduce((sum, point) => sum + point.value, 0)
  const metricPeak = points.reduce<(typeof points)[number] | null>(
    (peak, point) => (point.value > (peak?.value ?? 0) ? point : peak),
    null,
  )
  const metricLabel = ACTIVITY_METRICS.find((entry) => entry.id === metric)?.label ?? "Activity"
  const activeMetricBuckets = points.filter((point) => point.value > 0).length
  const hasMetricTrend = activeMetricBuckets >= 2
  const showOperationDistribution =
    (dashboard?.distribution.filter((row) => row.count > 0).length ?? 0) > 1
  const health = useMemo(() => {
    if (!dashboard) return []
    return [...dashboard.health].sort(
      (left, right) =>
        healthRank(left.kind) - healthRank(right.kind) ||
        left.name.localeCompare(right.name),
    )
  }, [dashboard])
  const healthKinds = useMemo(() => {
    const counts = new Map<string, number>()
    for (const finding of health) counts.set(finding.kind, (counts.get(finding.kind) ?? 0) + 1)
    return [...counts.entries()].sort((left, right) => healthRank(left[0]) - healthRank(right[0]))
  }, [health])

  const healthMatrix = useMemo(() => {
    if (!dashboard || health.length === 0) return null
    const affected = new Set(health.map((finding) => finding.credentialId)).size
    const okCount = Math.max(0, dashboard.overview.totalCredentials - affected)
    const all: HealthCell[] = [
      ...Array.from({ length: okCount }, () => "ok" as const),
      ...health.map((finding) => findingCell(finding.kind)),
    ]
    const cells = all.slice(0, 96)
    return {
      cells,
      label: `${health.length} finding(s) across ${affected} of ${dashboard.overview.totalCredentials} credentials${all.length > cells.length ? " · first 96 checks" : ""}`,
    }
  }, [dashboard, health])

  function refresh() {
    range.refresh()
    requestRefresh()
  }

  const requestLabel = (value: DashboardRequest | undefined) =>
    value ? `${value.since?.slice(0, 10)} to ${value.until?.slice(0, 10)}` : "Select a valid period"

  const previous = dashboard?.series.previous
  const expiryRows = dashboard
    ? [
        { id: "expired", label: "Expired", count: dashboard.expiry.expired, total: dashboard.expiry.total, truncated: false },
        { id: "within7Days", label: "Within 7 days", count: dashboard.expiry.within7Days, total: dashboard.expiry.total, truncated: false },
        { id: "within30Days", label: "Within 30 days", count: dashboard.expiry.within30Days, total: dashboard.expiry.total, truncated: false },
        { id: "within90Days", label: "Within 90 days", count: dashboard.expiry.within90Days, total: dashboard.expiry.total, truncated: false },
        { id: "later", label: "Later", count: dashboard.expiry.later, total: dashboard.expiry.total, truncated: false },
        { id: "noExpiry", label: "No expiry", count: dashboard.expiry.noExpiry, total: dashboard.expiry.total, truncated: false },
      ].filter((row) => row.count > 0)
    : []
  const rotationRows = dashboard
    ? [
        { id: "overdue", label: "Overdue", count: dashboard.rotation.overdue, total: dashboard.rotation.total, truncated: false },
        { id: "dueSoon", label: "Due soon", count: dashboard.rotation.dueSoon, total: dashboard.rotation.total, truncated: false },
        { id: "current", label: "Current", count: dashboard.rotation.current, total: dashboard.rotation.total, truncated: false },
        { id: "noInterval", label: "No interval", count: dashboard.rotation.noInterval, total: dashboard.rotation.total, truncated: false },
      ].filter((row) => row.count > 0)
    : []
  const sourceRows = dashboard
    ? dashboard.sources.map((source) => ({
        id: source.id,
        label: source.label,
        count: source.executions,
        total: dashboard.series.totals.executions,
        truncated: false,
      }))
    : []
  const fieldTypes = dashboard ? distributionById(dashboard.distributions, "field-types") : undefined
  const folders = dashboard ? distributionById(dashboard.distributions, "folders") : undefined
  const tags = dashboard ? distributionById(dashboard.distributions, "tags") : undefined
  const hasLifecycle = (dashboard?.lifecycle.buckets.some((bucket) => bucket.created + bucket.updated + bucket.deleted > 0) ?? false)
  const stackedPoints = useMemo(
    () =>
      dashboard?.series.buckets.map((bucket) => ({
        start: bucket.start,
        label: bucket.label,
        injections: bucket.references,
        reveals: bucket.reveals,
        copies: bucket.copies,
        denied: bucket.denied,
      })) ?? [],
    [dashboard],
  )
  const stackedSeries = [
    { id: "injections", label: "Injections", color: SEMANTIC_COLORS.recorded },
    { id: "reveals", label: "Reveals", color: SEMANTIC_COLORS.secondary },
    { id: "copies", label: "Copies", color: SEMANTIC_COLORS.tertiary },
    { id: "denied", label: "Denied", color: SEMANTIC_COLORS.denied },
  ]
  const hasStackedTrend = stackedPoints.some(
    (point) => point.injections + point.reveals + point.copies + point.denied > 0,
  ) && stackedPoints.filter((point) => point.injections + point.reveals + point.copies + point.denied > 0).length >= 2

  function toggleSeries(id: string) {
    setHiddenSeries((current) => {
      const next = new Set(current)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const renderWidget = (widgetId: string) => {
    if (!dashboard) return null
    switch (widgetId) {
      case "access-activity":
        return (
          <ChartFrame
            key={widgetId}
            className={showOperationDistribution ? "@min-[62rem]:col-span-2" : "@min-[62rem]:col-span-3"}
            title="Access activity"
            description={`${metricLabel} per ${dashboard.range.bucket} bucket. ${formatCount(metricTotal)} recorded in this period. Switch to stacked view for injections, reveals, copies, and denials together.`}
            actions={
              <>
                <ChartInfo
                  label="Access activity"
                  content="Scope: selected period. Units are recorded operations per bucket. Injections count credential references delivered to managed executions; reveals and copies count authenticated disclosure events recorded from now on (earlier periods have no such events and read zero). Denied counts recorded denied executions only; denials rejected before a durable execution context exists cannot be attributed."
                />
                <Select value={metric} onValueChange={(value) => setMetric(value as ActivityMetric)}>
                  <SelectTrigger size="sm" className="w-36 max-w-full min-w-0" aria-label="Activity metric">
                    <SelectValue>
                      {ACTIVITY_METRICS.find((entry) => entry.id === metric)?.label}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    {ACTIVITY_METRICS.map((entry) => (
                      <SelectItem key={entry.id} value={entry.id}>
                        {entry.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </>
            }
            footer={
              hasMetricTrend && metricPeak
                ? `Peak ${formatCount(metricPeak.value)} at ${formatTimestamp(metricPeak.start)}.`
                : undefined
            }
          >
            {hasMetricTrend ? (
              metric === "all" && hasStackedTrend ? (
                <div className="grid gap-2">
                  <TimeSeriesChart
                    points={stackedPoints}
                    series={stackedSeries}
                    kind="bar"
                    stacked
                    hiddenSeries={hiddenSeries}
                    height={220}
                    xKey="start"
                    ariaLabel="Stacked credential access activity per bucket: injections, reveals, copies, denied"
                  />
                  <ul className="flex flex-wrap gap-x-4 gap-y-1">
                    {stackedSeries.map((entry) => {
                      const hidden = hiddenSeries.has(entry.id)
                      return (
                        <li key={entry.id}>
                          <button
                            type="button"
                            aria-pressed={!hidden}
                            className="flex items-center gap-1.5 text-xs text-muted-foreground transition-opacity hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none data-[hidden=true]:opacity-50"
                            data-hidden={hidden}
                            onClick={() => toggleSeries(entry.id)}
                          >
                            <span
                              aria-hidden="true"
                              className="size-2.5 rounded-xs bg-(--series-color)"
                              style={{ "--series-color": entry.color } as CSSProperties}
                            />
                            {entry.label}
                            {hidden ? " (hidden)" : ""}
                          </button>
                        </li>
                      )
                    })}
                  </ul>
                </div>
              ) : (
                <SegmentedActivityChart
                  points={points}
                  rows={8}
                  label={metricLabel}
                  emptyLabel={`No ${metricLabel.toLowerCase()} recorded in this period.`}
                />
              )
            ) : (
              <EmptyAnalytics
                title={metricTotal > 0 ? "Not enough activity for a trend" : "No activity recorded"}
                description={
                  metricTotal > 0
                    ? "The selected metric appears in only one bucket. Recent activity below carries the exact record instead of repeating it as a chart."
                    : metric === "reveals" || metric === "copies"
                      ? "No reveal or copy events were recorded in this period. Disclosure recording starts with this version, so earlier activity does not appear here."
                      : `No ${metricLabel.toLowerCase()} recorded in this period.`
                }
              />
            )}
          </ChartFrame>
        )
      case "operation-distribution":
        return showOperationDistribution ? (
          <ChartFrame
            key={widgetId}
            title="Operation distribution"
            description="Recorded credential operations in this period. Counts use different bases (references, events, executions) and are not shares of one total."
          >
            <CategoryBreakdown
              rows={dashboard.distribution}
              colors={OPERATION_COLORS}
              ariaLabel="Credential operation distribution"
              emptyDescription="No credential operation was recorded."
            />
          </ChartFrame>
        ) : null
      case "health-attention":
        return (
          <ChartFrame
            key={widgetId}
            className="@min-[62rem]:col-span-2"
            title="Health and attention"
            description="Grouped by what needs action, what to review, and what is only informational. Secret values are never read into this list, and no risk score is synthesized."
            footer={
              health.length === 0
                ? "No metadata finding was raised for the active credentials."
                : `${health.length} finding(s) across ${new Set(health.map((entry) => entry.credentialId)).size} credential(s).`
            }
          >
            {health.length === 0 ? (
              <EmptyAnalytics
                title="Nothing needs attention"
                description="No expiry, rotation, required-field, or reference finding was raised."
              />
            ) : (
              <div className="grid gap-3">
                {healthMatrix ? (
                  <HealthMatrix cells={healthMatrix.cells} columns={16} label={healthMatrix.label} />
                ) : null}
                {dashboard.healthDistribution.length > 0 ? (
                  <ul className="flex flex-wrap gap-1.5">
                    {dashboard.healthDistribution.map((row) => (
                      <li key={row.id}>
                        <Badge variant="outline" className="capitalize">
                          {row.label} {row.count}
                        </Badge>
                      </li>
                    ))}
                  </ul>
                ) : null}
                <CredentialHealthFindings
                  findings={health}
                  groups={CREDENTIAL_HEALTH_GROUPS}
                  onOpen={onOpenCredential}
                />
                {healthKinds.length > 0 ? null : null}
              </div>
            )}
          </ChartFrame>
        )
      case "most-accessed":
        return (
          <ChartFrame
            key={widgetId}
            title="Most-accessed credentials"
            description="Ranked by recorded execution references in this period. Names only; no values are shown."
            actions={
              onOpenUsage ? (
                <Button type="button" variant="ghost" size="sm" onClick={() => onOpenUsage()}>
                  Open in Usage
                </Button>
              ) : undefined
            }
          >
            {dashboard.ranking.length === 0 ? (
              <EmptyAnalytics
                title="No referenced credentials"
                description="No recorded execution referenced a credential in this period."
              />
            ) : (
              <Table wide>
                <TableHeader>
                  <TableRow>
                    <TableHead>Credential</TableHead>
                    <TableHead className="text-right">Refs</TableHead>
                    <TableHead className="text-right">Projects</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {dashboard.ranking.map((row) => (
                    <TableRow key={row.credentialId}>
                      <TableCell className="max-w-40 min-w-0 whitespace-normal text-xs">
                        {onOpenCredential ? (
                          <button
                            type="button"
                            className="-ml-1 block max-w-full cursor-pointer truncate rounded-sm px-1 text-left underline-offset-3 transition-colors hover:bg-hover hover:underline focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none motion-reduce:transition-none"
                            onClick={() => onOpenCredential(row.credentialId)}
                          >
                            {row.name}
                          </button>
                        ) : (
                          <span className="block truncate">{row.name}</span>
                        )}
                        <span className="block truncate text-xs text-muted-foreground">
                          {row.lastRecordedAt ? formatTimestamp(row.lastRecordedAt) : "Not recorded"}
                        </span>
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">{row.references}</TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">{row.projects}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </ChartFrame>
        )
      case "sources":
        return (
          <ChartFrame
            key={widgetId}
            title="Access sources"
            description="Recorded request source for credential-bearing executions in this period. Work with no recorded source stays in Unattributed."
          >
            {sourceRows.length === 0 || dashboard.series.totals.executions === 0 ? (
              <EmptyAnalytics
                title="No recorded sources"
                description="No managed execution was recorded in this period, so no source can be attributed."
              />
            ) : (
              <DistributionRowsChart
                rows={sourceRows}
                unit="executions"
                total={dashboard.series.totals.executions}
                ariaLabel="Executions by recorded source"
              />
            )}
          </ChartFrame>
        )
      case "field-types":
        return fieldTypes ? (
          <ChartFrame
            key={widgetId}
            title="Field types"
            description="Field instances across active credentials. One credential can contribute several fields."
          >
            <DistributionRowsChart
              rows={fieldTypes.rows}
              unit={fieldTypes.unit}
              total={fieldTypes.rows[0]?.total ?? 0}
              truncated={fieldTypes.truncated}
              ariaLabel="Credential fields by type"
            />
          </ChartFrame>
        ) : null
      case "folders":
        return folders ? (
          <ChartFrame
            key={widgetId}
            title="Folders"
            description="Active credentials by folder, including unfiled. Folder membership is organization only."
          >
            <DistributionRowsChart
              rows={folders.rows}
              unit={folders.unit}
              total={folders.rows[0]?.total ?? 0}
              truncated={folders.truncated}
              ariaLabel="Active credentials by folder"
            />
          </ChartFrame>
        ) : null
      case "tags":
        return tags ? (
          <ChartFrame
            key={widgetId}
            title="Tags"
            description="Tag associations on active credentials. A credential can carry several tags."
          >
            <DistributionRowsChart
              rows={tags.rows}
              unit={tags.unit}
              total={tags.rows[0]?.total ?? 0}
              truncated={tags.truncated}
              ariaLabel="Tag associations"
            />
          </ChartFrame>
        ) : null
      case "expiry":
        return (
          <ChartFrame
            key={widgetId}
            title="Expiry"
            description="Active credentials by expiry. This is inventory state, not period activity."
          >
            {expiryRows.length === 0 ? (
              <EmptyAnalytics title="No active credentials" description="Expiry buckets appear once credentials exist." />
            ) : (
              <DistributionRowsChart
                rows={expiryRows}
                unit="credentials"
                total={dashboard.expiry.total}
                ariaLabel="Active credentials by expiry bucket"
              />
            )}
          </ChartFrame>
        )
      case "rotation":
        return (
          <ChartFrame
            key={widgetId}
            title="Rotation readiness"
            description={
              dashboard.rotation.intervalBased
                ? "Interval-based readiness from recorded rotation dates. Kavrix does not rotate secrets automatically."
                : "No recorded rotation dates yet, so readiness is measured from credential creation. Kavrix does not rotate secrets automatically."
            }
          >
            {rotationRows.length === 0 ? (
              <EmptyAnalytics title="No active credentials" description="Rotation buckets appear once credentials exist." />
            ) : (
              <DistributionRowsChart
                rows={rotationRows}
                unit="credentials"
                total={dashboard.rotation.total}
                ariaLabel="Rotation readiness"
              />
            )}
          </ChartFrame>
        )
      case "lifecycle":
        return (
          <ChartFrame
            key={widgetId}
            title="Lifecycle"
            description="Created, updated, and deleted credentials per bucket. Updates come from retained history snapshots and are bounded; creates and deletes cover all retained items."
          >
            {hasLifecycle ? (
              <TimeSeriesChart
                points={dashboard.lifecycle.buckets.map((bucket) => ({
                  start: bucket.start,
                  label: bucket.label,
                  created: bucket.created,
                  updated: bucket.updated,
                  deleted: bucket.deleted,
                }))}
                series={[
                  { id: "created", label: "Created", color: SEMANTIC_COLORS.recorded },
                  { id: "updated", label: "Updated", color: SEMANTIC_COLORS.secondary },
                  { id: "deleted", label: "Deleted", color: SEMANTIC_COLORS.denied },
                ]}
                kind="bar"
                stacked
                height={200}
                xKey="start"
                ariaLabel="Credential lifecycle per bucket"
              />
            ) : (
              <EmptyAnalytics title="No lifecycle events in this period" description="No credential was created, updated, or deleted inside the selected period." />
            )}
          </ChartFrame>
        )
      case "calendar":
        return (
          <ChartFrame
            key={widgetId}
            title="Activity calendar"
            description="Recorded credential activity per UTC day in this period."
          >
            <ActivityHeatmap heatmap={dashboard.heatmap} range={dashboard.range} />
          </ChartFrame>
        )
      case "recent":
        return (
          <ChartFrame
            key={widgetId}
            className="@min-[62rem]:col-span-2"
            title="Recent activity"
            description="Latest recorded credential operations and executions in this period, newest first."
            actions={
              onOpenUsage ? (
                <Button type="button" variant="ghost" size="sm" onClick={() => onOpenUsage()}>
                  Open in Usage
                </Button>
              ) : undefined
            }
          >
            <CredentialActivityTable rows={dashboard.recent} />
          </ChartFrame>
        )
      default:
        return null
    }
  }

  return (
    <TooltipProvider>
    <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-x-clip overflow-y-auto">
      <DashboardHeader
        title="Credentials dashboard"
        description="Recorded access, delivery, and credential health for this vault."
        vaultLabel={vaultLabel}
        updatedAt={dashboard?.generatedAt ?? null}
        refreshing={resource.loading}
        onRefresh={refresh}
      >
        <DashboardRangeFilter
          preset={range.preset}
          onPresetChange={range.setPreset}
          custom={range.custom}
          onCustomChange={range.setCustom}
        />
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => setCustomizeOpen(true)}
          aria-label="Customize dashboard"
        >
          <Settings2 className="size-3.5" aria-hidden="true" />
          Customize
        </Button>
        <p className="text-xs text-muted-foreground">{requestLabel(request)}</p>
      </DashboardHeader>

      <DashboardCustomizeDialog
        open={customizeOpen}
        onOpenChange={setCustomizeOpen}
        widgets={CREDENTIAL_WIDGETS}
        layout={layout}
        onChange={updateLayout}
        onReset={resetLayout}
        title="Customize credentials dashboard"
      />

      <PageBody className="gap-3">
        {resource.error ? (
          <Alert variant="destructive">
            <TriangleAlert aria-hidden="true" />
            <AlertTitle>Dashboard unavailable</AlertTitle>
            <AlertDescription className="flex flex-col items-start gap-2">
              <span>{resource.error}</span>
              <Button type="button" size="sm" variant="outline" onClick={resource.reload}>
                Retry
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}

        {!dashboard ? (
          resource.loading ? (
            <div className="grid gap-3" aria-busy="true" aria-label="Loading credentials dashboard">
              <Skeleton className="h-20 w-full" />
              <Skeleton className="h-56 w-full" />
              <Skeleton className="h-40 w-full" />
            </div>
          ) : resource.error ? null : (
            <EmptyAnalytics
              title="No dashboard data"
              description="The analytics service returned no records for this vault yet."
            />
          )
        ) : (
          <>
            <MetricSummary
              metrics={[
                {
                  id: "total",
                  label: "Credentials",
                  value: formatCount(dashboard.overview.totalCredentials),
                  hint: "active inventory",
                },
                {
                  id: "accessed",
                  label: "Accessed",
                  value: formatCount(dashboard.overview.credentialsReferenced),
                  hint: "distinct credentials touched in period",
                },
                {
                  id: "references",
                  label: "Recorded injections",
                  value: formatCount(dashboard.overview.recordedReferences),
                  hint: deltaHint(dashboard.series.totals.references, previous?.references) ?? "credential references delivered",
                },
                {
                  id: "denied",
                  label: "Denied attempts",
                  value: formatCount(dashboard.overview.recordedDeniedAttempts),
                  hint: "recorded denied executions",
                  tone: dashboard.overview.recordedDeniedAttempts > 0 ? "attention" : "default",
                },
                {
                  id: "expiring",
                  label: "Expiring",
                  value: formatCount(dashboard.overview.expiringSoon),
                  hint: "expired or within 30 days",
                  tone: dashboard.overview.expiringSoon > 0 ? "attention" : "default",
                },
                {
                  id: "attention",
                  label: "Requiring attention",
                  value: formatCount(dashboard.overview.attention),
                  hint: "credentials with findings",
                  tone: dashboard.overview.attention > 0 ? "attention" : "default",
                },
                {
                  id: "rotation",
                  label: "Rotation overdue",
                  value: formatCount(dashboard.overview.rotationOverdue),
                  hint: dashboard.rotation.intervalBased ? "past recorded interval" : "past interval from creation",
                  tone: dashboard.overview.rotationOverdue > 0 ? "attention" : "default",
                },
                {
                  id: "unused",
                  label: "No recorded usage",
                  value: formatCount(dashboard.overview.noRecordedUsage),
                  hint: "in retained executions",
                },
                {
                  id: "project",
                  label: "Project-linked",
                  value: formatCount(dashboard.overview.projectReferenced),
                  hint: "environment sources",
                },
                {
                  id: "notes",
                  label: "Secure notes",
                  value: formatCount(dashboard.overview.totalSecureNotes),
                  hint: "active notes",
                },
              ]}
              columns={6}
            />

            <div className="grid min-w-0 gap-3 @min-[62rem]:grid-cols-3">
              {layout.order
                .filter((widgetId) => visibleWidgets.has(widgetId))
                .map((widgetId) => renderWidget(widgetId))}
            </div>

            <DashboardCoverage coverage={dashboard.coverage} />
          </>
        )}
      </PageBody>
    </div>
    </TooltipProvider>
  )
}
