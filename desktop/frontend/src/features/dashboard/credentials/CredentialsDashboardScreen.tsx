import { useMemo, useState } from "react"
import { TriangleAlert } from "lucide-react"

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
import { HealthMatrix, SegmentedActivityChart, type HealthCell } from "@/components/matrix/matrix"
import type { DashboardRequest, SeriesBucket } from "../contracts"
import type { DashboardService } from "../service"
import {
  ActivityHeatmap,
  CategoryBreakdown,
  ChartFrame,
  CredentialActivityTable,
  DashboardHeader,
  DashboardRangeFilter,
  EmptyAnalytics,
  OPERATION_COLORS,
  formatCount,
  formatTimestamp,
  useAnalyticsResource,
  useDashboardRange,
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
}: {
  service: DashboardService
  vaultId?: string
  vaultLabel?: string
  onOpenCredential?: (credentialId: string) => void
}) {
  const range = useDashboardRange("7d")
  const [metric, setMetric] = useState<ActivityMetric>("all")
  const request = range.request
  const resource = useAnalyticsResource(
    request ? () => service.credentialsDashboard({ ...request, vaultId }) : null,
    [service, vaultId, request?.since, request?.until, request?.bucket],
  )
  const dashboard = resource.data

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
    resource.reload()
  }

  const requestLabel = (value: DashboardRequest | undefined) =>
    value ? `${value.since?.slice(0, 10)} to ${value.until?.slice(0, 10)}` : "Select a valid period"

  return (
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
        <p className="text-xs text-muted-foreground">{requestLabel(request)}</p>
      </DashboardHeader>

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
                { id: "total", label: "Credentials", value: formatCount(dashboard.overview.totalCredentials) },
                {
                  id: "accessed",
                  label: "Accessed",
                  value: formatCount(dashboard.overview.credentialsReferenced),
                  hint: "in period",
                },
                {
                  id: "references",
                  label: "References",
                  value: formatCount(dashboard.overview.recordedReferences),
                  hint: "recorded injections",
                },
                {
                  id: "denied",
                  label: "Denied",
                  value: formatCount(dashboard.overview.deniedExecutions),
                  hint: "executions",
                  tone: dashboard.overview.deniedExecutions > 0 ? "attention" : "default",
                },
                {
                  id: "attention",
                  label: "Attention",
                  value: formatCount(dashboard.overview.attention),
                  hint: "unresolved findings",
                  tone: dashboard.overview.attention > 0 ? "attention" : "default",
                },
                {
                  id: "project",
                  label: "Project-linked",
                  value: formatCount(dashboard.overview.projectReferenced),
                  hint: "environment sources",
                },
              ]}
            />

            <div className="grid min-w-0 gap-3 lg:grid-cols-3">
              <ChartFrame
                className={showOperationDistribution ? "lg:col-span-2" : "lg:col-span-3"}
                title="Access activity"
                description={`${metricLabel} per ${dashboard.range.bucket} bucket. ${formatCount(metricTotal)} recorded in this period.`}
                actions={
                  <Select value={metric} onValueChange={(value) => setMetric(value as ActivityMetric)}>
                    <SelectTrigger size="sm" className="w-36" aria-label="Activity metric">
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
                }
                footer={
                  hasMetricTrend && metricPeak
                    ? `Peak ${formatCount(metricPeak.value)} at ${formatTimestamp(metricPeak.start)}.`
                    : undefined
                }
              >
                {hasMetricTrend ? (
                  <SegmentedActivityChart
                    points={points}
                    rows={8}
                    label={metricLabel}
                    emptyLabel={`No ${metricLabel.toLowerCase()} recorded in this period.`}
                  />
                ) : (
                  <EmptyAnalytics
                    title={metricTotal > 0 ? "Not enough activity for a trend" : "No activity recorded"}
                    description={
                      metricTotal > 0
                        ? "The selected metric appears in only one bucket. Recent activity below carries the exact record instead of repeating it as a chart."
                        : `No ${metricLabel.toLowerCase()} recorded in this period.`
                    }
                  />
                )}
              </ChartFrame>

              {showOperationDistribution ? (
                <ChartFrame
                  title="Operation distribution"
                  description="Recorded credential operations in this period."
                >
                  <CategoryBreakdown
                    rows={dashboard.distribution}
                    colors={OPERATION_COLORS}
                    ariaLabel="Credential operation distribution"
                    emptyDescription="No credential operation was recorded."
                  />
                </ChartFrame>
              ) : null}
            </div>

            <div className="grid min-w-0 gap-3 lg:grid-cols-3">
              <ChartFrame
                className="lg:col-span-2"
                title="Health and attention"
                description="Findings compare expiry, rotation, required fields, and recorded references. Secret values are never read into this list."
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
                      <HealthMatrix
                        cells={healthMatrix.cells}
                        columns={16}
                        label={healthMatrix.label}
                      />
                    ) : null}
                    <ul className="flex flex-wrap gap-1.5">
                      {healthKinds.map(([kind, count]) => (
                        <li key={kind}>
                          <Badge variant="outline" className="capitalize">
                            {kind.replaceAll("-", " ")} {count}
                          </Badge>
                        </li>
                      ))}
                    </ul>
                    <ul className="grid max-h-64 gap-1 overflow-x-clip overflow-y-auto pr-1">
                      {health.slice(0, 50).map((finding, index) => (
                        <li
                          key={`${finding.credentialId}-${finding.kind}-${index}`}
                          className="flex min-w-0 items-baseline justify-between gap-3 border-b py-1 text-xs last:border-0"
                        >
                          <span className="min-w-0 flex-1">
                            <span className="font-medium">{finding.name}</span>{" "}
                            <span className="text-muted-foreground">{finding.detail}</span>
                          </span>
                          <span className="shrink-0 text-muted-foreground capitalize">
                            {finding.kind.replaceAll("-", " ")}
                          </span>
                        </li>
                      ))}
                    </ul>
                    {health.length > 50 ? (
                      <p className="text-xs text-muted-foreground">
                        Showing the first 50 of {health.length} findings.
                      </p>
                    ) : null}
                  </div>
                )}
              </ChartFrame>

              <ChartFrame
                title="Most-accessed credentials"
                description="Ranked by recorded execution references."
              >
                {dashboard.ranking.length === 0 ? (
                  <EmptyAnalytics
                    title="No referenced credentials"
                    description="No recorded execution referenced a credential in this period."
                  />
                ) : (
                  <Table>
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
                          <TableCell className="text-right font-mono text-xs tabular-nums">
                            {row.references}
                          </TableCell>
                          <TableCell className="text-right font-mono text-xs tabular-nums">
                            {row.projects}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </ChartFrame>
            </div>

            <div className="grid min-w-0 gap-3 lg:grid-cols-3">
              <ChartFrame
                title="Activity calendar"
                description="Recorded credential activity per day."
              >
                <ActivityHeatmap heatmap={dashboard.heatmap} range={dashboard.range} />
              </ChartFrame>

              <ChartFrame
                className="lg:col-span-2"
                title="Recent activity"
                description="Latest recorded credential operations and executions, newest first."
              >
                <CredentialActivityTable rows={dashboard.recent} />
              </ChartFrame>
            </div>

            <p className="text-xs text-muted-foreground">
              Retained {formatCount(dashboard.retention.retainedEvents)} of{" "}
              {formatCount(dashboard.retention.maxEvents)} usage events and{" "}
              {formatCount(dashboard.retention.retainedExecutions)} of{" "}
              {formatCount(dashboard.retention.maxExecutions)} executions. Older records are compacted
              by the vault, so long periods may undercount.
            </p>
          </>
        )}
      </PageBody>
    </div>
  )
}
