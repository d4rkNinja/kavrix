import { useMemo, useState, type CSSProperties } from "react"
import { Settings2, TriangleAlert } from "lucide-react"

import { PageBody } from "@/components/layout/page"
import { MetricSummary } from "@/components/layout/metric-summary"
import { DetailItem, DetailList } from "@/components/layout/section"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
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
import { executionStatusVariant } from "@/lib/execution-status"
import type { ProjectSummary } from "@/features/projects/service"
import type { DashboardRequest, ForecastMetric } from "../contracts"
import type { DashboardService } from "../service"
import {
  ActivityHeatmap,
  ChartFrame,
  ChartInfo,
  DashboardCoverage,
  DashboardCustomizeDialog,
  DashboardFilterSelect,
  DashboardHeader,
  DashboardRangeFilter,
  DistributionChart,
  DonutChart,
  EmptyAnalytics,
  ExecutionTable,
  ForecastChart,
  GroupedDistributionChart,
  OUTCOME_COLORS,
  PROJECTS_LAYOUT_KEY,
  SEMANTIC_COLORS,
  StackedOutcomeChart,
  TimeSeriesChart,
  formatCount,
  formatDuration,
  formatTimestamp,
  humanizeEnum,
  useAnalyticsResource,
  useDashboardLayout,
  useDashboardRange,
  type DashboardWidgetDef,
} from "../shared"

const FORECAST_METRICS: Array<{ id: ForecastMetric; label: string }> = [
  { id: "executions", label: "Executions" },
  { id: "deliveries", label: "Deliveries" },
  { id: "denied", label: "Denied" },
  { id: "duration", label: "Duration" },
]

const THRESHOLD_KEY = "kavrix.dashboard.forecast-threshold"

function readThreshold(): number | undefined {
  try {
    const raw = localStorage.getItem(THRESHOLD_KEY)
    if (!raw) return undefined
    const value = Number(raw)
    return Number.isSafeInteger(value) && value > 0 ? value : undefined
  } catch {
    return undefined
  }
}

const PROJECT_WIDGETS: DashboardWidgetDef[] = [
  { widgetId: "execution-activity", title: "Execution activity", description: "Outcomes over time", telemetryHint: "Managed executions per bucket, stacked by outcome" },
  { widgetId: "outcomes", title: "Execution outcomes", description: "Finished states", telemetryHint: "Terminal records; active work stays separate" },
  { widgetId: "success-rate", title: "Success rate", description: "Finished executions", telemetryHint: "Completed with exit code 0 and no failure class" },
  { widgetId: "project-ranking", title: "Executions per project", description: "Ranked projects", telemetryHint: "Recorded executions in this period" },
  { widgetId: "environment-usage", title: "Environment usage", description: "By environment", telemetryHint: "Actual environment names from records" },
  { widgetId: "injection", title: "Secret injection", description: "References and deliveries", telemetryHint: "Reference counts, never values" },
  { widgetId: "configuration", title: "Configuration coverage", description: "Direct values vs references", telemetryHint: "Current project configuration" },
  { widgetId: "agents", title: "Agent activity", description: "By recorded identity", telemetryHint: "Unattributed executions stay separate" },
  { widgetId: "duration", title: "Duration", description: "How long runs took", telemetryHint: "Recorded durations; unfinished excluded" },
  { widgetId: "policy", title: "Policy enforcement", description: "Recorded denials", telemetryHint: "Denied execution records only" },
  { widgetId: "failure-classes", title: "Denial and failure reasons", description: "Sanitized codes", telemetryHint: "Engine failure classifications" },
  { widgetId: "dependencies", title: "Credential dependencies", description: "Project to credential", telemetryHint: "Current bindings plus recorded executions" },
  { widgetId: "calendar", title: "Execution calendar", description: "Daily activity", telemetryHint: "Executions per UTC day" },
  { widgetId: "forecast", title: "Usage forecast", description: "Projection", telemetryHint: "Service-gated; dashed is projected" },
  { widgetId: "monitor", title: "Execution monitor", description: "Unfinished records", telemetryHint: "Stale means old, not confirmed live" },
  { widgetId: "attention", title: "Project attention", description: "Findings", telemetryHint: "Recorded configuration and execution findings" },
  { widgetId: "recent", title: "Recent executions", description: "Latest runs", telemetryHint: "Newest recorded executions in this period" },
]

const DEFAULT_PROJECT_WIDGET_ORDER = PROJECT_WIDGETS.map((widget) => widget.widgetId)

const OUTCOME_SERIES = [
  { id: "completed", label: "Completed", color: OUTCOME_COLORS.completed },
  { id: "failed", label: "Failed", color: OUTCOME_COLORS.failed },
  { id: "denied", label: "Denied", color: OUTCOME_COLORS.denied },
  { id: "cancelled", label: "Cancelled", color: OUTCOME_COLORS.cancelled },
  { id: "timedOut", label: "Timed out", color: OUTCOME_COLORS["timed-out"] },
  { id: "interrupted", label: "Interrupted", color: OUTCOME_COLORS.interrupted },
  { id: "terminated", label: "Terminated", color: OUTCOME_COLORS.terminated },
  { id: "active", label: "Active", color: OUTCOME_COLORS.active },
  { id: "other", label: "Other", color: OUTCOME_COLORS.other },
] as const

/**
 * Projects Dashboard.
 *
 * Executions, deliveries, denials, durations, environments, and agent identities
 * all come from the Rust analytics service over persisted records. Charts are
 * grouped by the operational question they answer instead of repeating the
 * same records in multiple decorative forms.
 */
export function ProjectsDashboardScreen({
  service,
  vaultId,
  vaultLabel,
  projects,
  onOpenExecution,
  onOpenProject,
  onOpenUsage,
  onOpenInventory,
}: {
  service: DashboardService
  vaultId?: string
  vaultLabel?: string
  projects: ProjectSummary[]
  onOpenExecution: (executionId: string) => void
  onOpenProject?: (projectName: string) => void
  /** Deep link into the Usage investigation surface, optionally seeded. */
  onOpenUsage?: (seed?: { projectId?: string }) => void
  /** Navigate to the projects inventory (onboarding / create project). */
  onOpenInventory?: () => void
}) {
  const { layout, update: updateLayout, reset: resetLayout } = useDashboardLayout(
    PROJECTS_LAYOUT_KEY,
    DEFAULT_PROJECT_WIDGET_ORDER,
  )
  const range = useDashboardRange(layout.defaultRange)
  const [customizeOpen, setCustomizeOpen] = useState(false)
  const [hiddenOutcomes, setHiddenOutcomes] = useState<ReadonlySet<string>>(new Set())
  const [projectId, setProjectId] = useState("")
  const [environmentId, setEnvironmentId] = useState("")
  const [agentId, setAgentId] = useState("")
  const [forecastMetric, setForecastMetric] = useState<ForecastMetric>("executions")
  const [threshold, setThreshold] = useState<number | undefined>(() => readThreshold())
  const [thresholdDraft, setThresholdDraft] = useState(() => (readThreshold() ? String(readThreshold()) : ""))

  const request = range.request
  const query: DashboardRequest | null = request
    ? {
        ...request,
        vaultId,
        projectId: projectId || undefined,
        environmentId: environmentId || undefined,
        agentId: agentId || undefined,
        forecastMetric,
        forecastThreshold: threshold,
      }
    : null
  const resource = useAnalyticsResource(
    query ? () => service.projectsDashboard(query) : null,
    [
      service,
      vaultId,
      request?.since,
      request?.until,
      request?.bucket,
      projectId,
      environmentId,
      agentId,
      forecastMetric,
      threshold,
    ],
  )
  const dashboard = resource.data

  const environmentDistribution = useMemo(
    () =>
      dashboard?.environments.map((row) => ({
        id: row.id,
        label: `${row.projectName} / ${row.environmentName}${row.missing ? " (removed)" : ""}`,
        count: row.executions,
      })) ?? [],
    [dashboard],
  )
  const showOutcomes = (dashboard?.outcomes.filter((outcome) => outcome.count > 0).length ?? 0) > 1
  const showDuration = (dashboard?.duration.recorded ?? 0) >= 2
  const showDurationDistribution = (dashboard?.duration.buckets.filter((row) => row.count > 0).length ?? 0) > 1

  const environmentOptions = useMemo(
    () =>
      (dashboard?.environments ?? [])
        .filter((row) => !projectId || row.projectId === projectId)
        .map((row) => ({ value: row.environmentId, label: `${row.projectName} / ${row.environmentName}` })),
    [dashboard, projectId],
  )
  const agentOptions = useMemo(
    () =>
      (dashboard?.agents ?? [])
        .filter((row) => row.agentId)
        .map((row) => ({ value: row.agentId ?? "", label: row.label })),
    [dashboard],
  )

  const visibleWidgets = new Set(layout.order.filter((id) => !layout.hidden.includes(id)))
  const successRate = dashboard && dashboard.overview.finishedExecutions > 0
    ? Math.round((dashboard.overview.successfulExecutions / dashboard.overview.finishedExecutions) * 100)
    : null
  const outcomePoints = useMemo(
    () =>
      dashboard?.outcomeSeries.buckets.map((bucket) => ({
        start: bucket.start,
        label: bucket.label,
        completed: bucket.completed,
        failed: bucket.failed,
        denied: bucket.denied,
        cancelled: bucket.cancelled,
        timedOut: bucket.timedOut,
        interrupted: bucket.interrupted,
        terminated: bucket.terminated,
        active: bucket.active,
        other: bucket.other,
      })) ?? [],
    [dashboard],
  )
  const hasOutcomeTrend = outcomePoints.filter(
    (point) =>
      point.completed + point.failed + point.denied + point.cancelled + point.timedOut +
        point.interrupted + point.terminated + point.active + point.other > 0,
  ).length >= 2
  const projectGroupedSeries = useMemo(
    () => [
      {
        id: "executions",
        label: "Executions",
        color: SEMANTIC_COLORS.recorded,
        values: Object.fromEntries((dashboard?.projects ?? []).map((row) => [row.projectId, row.executions])),
      },
      {
        id: "denied",
        label: "Denied",
        color: SEMANTIC_COLORS.denied,
        values: Object.fromEntries((dashboard?.projects ?? []).map((row) => [row.projectId, row.denied])),
      },
    ],
    [dashboard],
  )
  const [dependencyQuery, setDependencyQuery] = useState("")

  function toggleOutcome(id: string) {
    setHiddenOutcomes((current) => {
      const next = new Set(current)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  function refresh() {
    range.refresh()
    resource.reload()
  }

  function applyThreshold() {
    const value = Number(thresholdDraft)
    const next = Number.isSafeInteger(value) && value > 0 ? value : undefined
    setThreshold(next)
    try {
      if (next === undefined) localStorage.removeItem(THRESHOLD_KEY)
      else localStorage.setItem(THRESHOLD_KEY, String(next))
    } catch {
      // A storage failure only loses the preference for the next session.
    }
  }

  const renderWidget = (widgetId: string) => {
    if (!dashboard) return null
    switch (widgetId) {
      case "execution-activity":
        return (
          <ChartFrame
            key={widgetId}
            className="lg:col-span-2"
            title="Execution activity"
            description="Managed executions per bucket, stacked by recorded outcome. Active and unknown records are never counted as finished."
            actions={
              <ChartInfo
                label="Execution activity"
                content="Scope: selected period, engine-classified outcomes. A run that exits non-zero keeps the completed status but carries a child-exit failure classification, so it appears under Failed in the success accounting below. Toggle legend entries to isolate one outcome."
              />
            }
          >
            {hasOutcomeTrend ? (
              <div className="grid gap-2">
                <TimeSeriesChart
                  points={outcomePoints}
                  series={OUTCOME_SERIES.map((entry) => ({ ...entry }))}
                  kind="bar"
                  stacked
                  hiddenSeries={hiddenOutcomes}
                  height={220}
                  xKey="start"
                  ariaLabel="Managed executions per bucket stacked by outcome"
                />
                <ul className="flex flex-wrap gap-x-4 gap-y-1">
                  {OUTCOME_SERIES.map((entry) => {
                    const hidden = hiddenOutcomes.has(entry.id)
                    return (
                      <li key={entry.id}>
                        <button
                          type="button"
                          aria-pressed={!hidden}
                          className="flex items-center gap-1.5 text-xs text-muted-foreground transition-opacity hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none data-[hidden=true]:opacity-50"
                          data-hidden={hidden}
                          onClick={() => toggleOutcome(entry.id)}
                        >
                          <span aria-hidden="true" className="size-2.5 rounded-xs bg-(--series-color)" style={{ "--series-color": entry.color } as CSSProperties} />
                          {entry.label}
                          {hidden ? " (hidden)" : ""}
                        </button>
                      </li>
                    )
                  })}
                </ul>
              </div>
            ) : (
              <EmptyAnalytics
                title={dashboard.overview.executions > 0 ? "Not enough activity for a trend" : "No executions recorded"}
                description={
                  dashboard.overview.executions > 0
                    ? "Recorded executions fall in a single bucket. Recent executions below carry the exact records."
                    : "No managed execution ran in this period. Runs recorded by the engine will appear here."
                }
              />
            )}
          </ChartFrame>
        )
      case "outcomes":
        return showOutcomes ? (
          <ChartFrame
            key={widgetId}
            title="Execution outcomes"
            description="Recorded terminal states in this period; active work is separate."
          >
            <StackedOutcomeChart outcomes={dashboard.outcomes} />
          </ChartFrame>
        ) : null
      case "success-rate":
        return (
          <ChartFrame
            key={widgetId}
            title="Success rate"
            description="Successful finished executions over all finished executions in this period."
            actions={
              <ChartInfo
                label="Success rate"
                content="Denominator: finished executions only (completed, failed, denied, cancelled, timed-out, interrupted, terminated). Active and unknown records are excluded. A success is status completed with exit code 0 and no failure classification; a non-zero exit is recorded as completed with a child-exit classification and counts as failed here."
              />
            }
          >
            {dashboard.overview.finishedExecutions === 0 ? (
              <EmptyAnalytics
                title="No finished executions"
                description="Success rate appears once executions finish in this period."
              />
            ) : (
              <DonutChart
                rows={[
                  { id: "successful", label: "Successful", count: dashboard.overview.successfulExecutions },
                  { id: "failed", label: "Not successful", count: dashboard.overview.failedExecutions },
                ].filter((row) => row.count > 0)}
                colors={{ successful: SEMANTIC_COLORS.recorded, failed: SEMANTIC_COLORS.denied }}
                centerLabel="finished"
                centerLabelSingular="finished"
                ariaLabel={`Success rate: ${successRate}% of ${dashboard.overview.finishedExecutions} finished executions succeeded`}
              />
            )}
          </ChartFrame>
        )
      case "project-ranking":
        return (
          <ChartFrame
            key={widgetId}
            title="Executions per project"
            description="Ranked by recorded executions in this period. Open a project to manage its environments."
          >
            {dashboard.projects.length === 0 ? (
              <EmptyAnalytics title="No projects recorded executions" description="Projects with runs in this period will be ranked here." />
            ) : (
              <GroupedDistributionChart
                categories={dashboard.projects.map((row) => ({ id: row.projectId, label: row.name }))}
                series={projectGroupedSeries}
                ariaLabel="Executions and denied executions per project"
              />
            )}
          </ChartFrame>
        )
      case "environment-usage":
        return (
          <ChartFrame
            key={widgetId}
            title="Environment usage"
            description="Executions per configured environment, using recorded environment names."
          >
            {environmentDistribution.length === 0 ? (
              <EmptyAnalytics title="No environment activity" description="No execution referenced an environment in this period." />
            ) : (
              <>
                <DistributionChart
                  rows={environmentDistribution}
                  ariaLabel="Executions per environment"
                  emptyDescription="No environment recorded an execution in this period."
                />
                {dashboard.environments.some((row) => row.missing) ? (
                  <p className="pt-2 text-xs text-muted-foreground">
                    Some executions reference environments that were renamed or removed; they are kept under their recorded identity instead of being merged.
                  </p>
                ) : null}
              </>
            )}
          </ChartFrame>
        )
      case "injection":
        return (
          <ChartFrame
            key={widgetId}
            title="Secret injection"
            description="Credential references delivered to managed executions, deliveries, and executions per bucket. Values are never counted or shown."
          >
            {dashboard.series.totals.references === 0 ? (
              <EmptyAnalytics
                title="No recorded injections"
                description="No managed execution delivered a credential reference in this period."
              />
            ) : (
              <TimeSeriesChart
                points={dashboard.series.buckets.map((bucket) => ({
                  start: bucket.start,
                  label: bucket.label,
                  references: bucket.references,
                  deliveries: bucket.deliveries,
                  executions: bucket.executions,
                }))}
                series={[
                  { id: "references", label: "Credential references", color: SEMANTIC_COLORS.recorded },
                  { id: "deliveries", label: "Deliveries", color: SEMANTIC_COLORS.secondary },
                  { id: "executions", label: "Executions", color: SEMANTIC_COLORS.tertiary },
                ]}
                kind="bar"
                height={200}
                xKey="start"
                ariaLabel="Secret injection per bucket"
              />
            )}
          </ChartFrame>
        )
      case "configuration":
        return (
          <ChartFrame
            key={widgetId}
            className="lg:col-span-3"
            title="Configuration coverage"
            description="Current project configuration: stored encrypted values versus credential references. Completeness describes configuration, not a cryptographic guarantee. Open a project to change it."
          >
            {dashboard.configurations.length === 0 ? (
              <EmptyAnalytics title="No projects configured" description="Create a project and configure an environment to see coverage here." />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Project</TableHead>
                    <TableHead className="text-right">Environments</TableHead>
                    <TableHead className="text-right">Configured variables</TableHead>
                    <TableHead className="text-right">Credential references</TableHead>
                    <TableHead className="text-right">Unresolved</TableHead>
                    <TableHead className="text-right">Linked credentials</TableHead>
                    <TableHead className="text-right">Recorded executions</TableHead>
                    <TableHead className="text-right">Findings</TableHead>
                    <TableHead className="text-right">Open</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {dashboard.configurations.map((row) => (
                    <TableRow key={row.projectId}>
                      <TableCell className="max-w-40 truncate text-xs" title={row.name}>
                        {row.name}
                        <span className="block truncate text-xs text-muted-foreground">
                          {row.lastRecordedAt ? formatTimestamp(row.lastRecordedAt) : "No recorded execution"}
                        </span>
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">{row.environments}</TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">{row.configuredVariables}</TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">{row.credentialReferences}</TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">
                        {row.unresolvedReferences > 0 ? (
                          <Badge variant="destructive">{row.unresolvedReferences}</Badge>
                        ) : (
                          row.unresolvedReferences
                        )}
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">{row.linkedCredentials}</TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">{row.recordedExecutions}</TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">
                        {row.findings > 0 ? <Badge variant="outline">{row.findings}</Badge> : row.findings}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          disabled={!onOpenProject}
                          onClick={() => onOpenProject?.(row.name)}
                        >
                          Open
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </ChartFrame>
        )
      case "agents":
        return (
          <ChartFrame
            key={widgetId}
            title="Agent activity"
            description="Grouped by recorded agent identity. Executions without one stay in the unattributed row; identity is never inferred from a process name."
          >
            {dashboard.agents.length === 0 ? (
              <EmptyAnalytics title="No agent identities" description="No execution recorded an agent identity in this period." />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Agent</TableHead>
                    <TableHead className="text-right">Runs</TableHead>
                    <TableHead className="text-right">Denied</TableHead>
                    <TableHead>Last</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {dashboard.agents.map((row) => (
                    <TableRow key={row.agentId ?? "unknown"}>
                      <TableCell className="max-w-40 truncate text-xs">
                        {row.label}
                        <Badge variant="outline" className="ml-1">
                          {row.source}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">{row.executions}</TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums">{row.denied}</TableCell>
                      <TableCell className="text-xs text-muted-foreground">{formatTimestamp(row.lastRecordedAt)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </ChartFrame>
        )
      case "duration":
        return showDuration ? (
          <ChartFrame
            key={widgetId}
            title="Duration"
            description="Recorded durations only. Unfinished executions are excluded, so this never describes a live process."
          >
            <div className="grid gap-3">
              <DetailList columns={2} className="gap-y-1 text-xs">
                <DetailItem mono label="Recorded" value={formatCount(dashboard.duration.recorded)} />
                <DetailItem mono label="Median" value={formatDuration(dashboard.duration.medianMs)} />
                <DetailItem mono label="Average" value={formatDuration(dashboard.duration.averageMs)} />
                <DetailItem mono label="p95" value={formatDuration(dashboard.duration.p95Ms)} />
                <DetailItem mono label="Longest" value={formatDuration(dashboard.duration.longestMs)} />
              </DetailList>
              {showDurationDistribution ? (
                <DistributionChart rows={dashboard.duration.buckets} height={160} ariaLabel="Execution duration distribution" />
              ) : null}
            </div>
          </ChartFrame>
        ) : null
      case "policy":
        return (
          <ChartFrame
            key={widgetId}
            title="Policy enforcement"
            description="Recorded denied executions by project, environment, and request source. Authorization denials before a run starts are not persisted today, so these counts are a lower bound."
          >
            {dashboard.policyDenials.length === 0 ? (
              <EmptyAnalytics
                title="No recorded denials"
                description="No denied execution was recorded in this period. Allowed and confirmation-required decisions are not persisted, so they cannot be charted honestly yet."
              />
            ) : (
              <DistributionChart
                rows={dashboard.policyDenials.map((row) => ({
                  id: row.id,
                  label: row.id.startsWith("project::")
                    ? `Project ${row.id.slice("project::".length)}`
                    : row.id.startsWith("environment::")
                      ? `Environment ${row.id.slice("environment::".length)}`
                      : `Source ${row.id.slice("agent::".length)}`,
                  count: row.denied,
                }))}
                ariaLabel="Recorded denied executions by scope"
              />
            )}
          </ChartFrame>
        )
      case "failure-classes":
        return (
          <ChartFrame
            key={widgetId}
            title="Denial and failure reasons"
            description="Sanitized engine failure classifications from finished executions that were not successes."
          >
            {dashboard.failureClasses.length === 0 ? (
              <EmptyAnalytics
                title="No failure classes recorded"
                description="Finished executions in this period carry no failure classification."
              />
            ) : (
              <DistributionChart
                rows={dashboard.failureClasses.map((row) => ({
                  id: row.id,
                  label: humanizeEnum(row.id),
                  count: row.count,
                }))}
                ariaLabel="Finished executions by failure classification"
              />
            )}
          </ChartFrame>
        )
      case "dependencies":
        return (
          <ChartFrame
            key={widgetId}
            className="lg:col-span-3"
            title="Credential dependencies"
            description="Which credentials each project uses, from current environment bindings and recorded executions. Stable identities; no values."
            actions={
              <Input
                type="search"
                placeholder="Search credentials or projects"
                aria-label="Search dependencies"
                className="h-7 w-52 text-xs"
                value={dependencyQuery}
                onChange={(event) => setDependencyQuery(event.target.value)}
              />
            }
          >
            {dashboard.dependencies.length === 0 ? (
              <EmptyAnalytics
                title="No dependencies recorded"
                description="No project binds a credential and no recorded execution referenced one."
              />
            ) : (
              <div className="grid max-h-80 gap-1 overflow-x-clip overflow-y-auto pr-1">
                {dashboard.dependencies
                  .filter(
                    (edge) =>
                      dependencyQuery.trim() === "" ||
                      edge.credentialName.toLowerCase().includes(dependencyQuery.trim().toLowerCase()) ||
                      edge.projectName.toLowerCase().includes(dependencyQuery.trim().toLowerCase()),
                  )
                  .slice(0, 100)
                  .map((edge) => (
                    <div
                      key={`${edge.credentialId}-${edge.projectId}`}
                      className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-0.5 border-b py-1 text-xs last:border-0"
                    >
                      <span className="min-w-0 flex-1 truncate font-medium" title={edge.credentialName}>
                        {edge.credentialName}
                      </span>
                      <span className="text-muted-foreground">used by</span>
                      <span className="min-w-0 flex-1 truncate" title={edge.projectName}>
                        {edge.projectName}
                      </span>
                      <span className="font-mono tabular-nums text-muted-foreground">
                        {edge.references} refs Â· {edge.executions} runs
                      </span>
                      <span className="text-muted-foreground">
                        {edge.lastRecordedAt ? formatTimestamp(edge.lastRecordedAt) : "Not recorded"}
                      </span>
                    </div>
                  ))}
              </div>
            )}
          </ChartFrame>
        )
      case "calendar":
        return (
          <ChartFrame
            key={widgetId}
            title="Execution calendar"
            description="Executions recorded per UTC day. Days outside retained coverage are not zero-activity claims."
          >
            <ActivityHeatmap heatmap={dashboard.heatmap} range={dashboard.range} />
          </ChartFrame>
        )
      case "forecast":
        return dashboard.forecast.enabled ? (
          <ChartFrame
            key={widgetId}
            title="Usage forecast"
            description="Service-gated projection for this period. Solid is recorded, dashed is projected."
            actions={
              <form
                className="flex flex-wrap items-end gap-2"
                onSubmit={(event) => {
                  event.preventDefault()
                  applyThreshold()
                }}
              >
                <Select value={forecastMetric} onValueChange={(value) => setForecastMetric(value as ForecastMetric)}>
                  <SelectTrigger size="sm" className="w-32" aria-label="Forecast metric">
                    <SelectValue>
                      {FORECAST_METRICS.find((entry) => entry.id === forecastMetric)?.label}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    {FORECAST_METRICS.map((entry) => (
                      <SelectItem key={entry.id} value={entry.id}>
                        {entry.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Input
                  type="number"
                  min={1}
                  inputMode="numeric"
                  placeholder="Threshold"
                  aria-label="Forecast threshold"
                  className="h-7 w-24 text-xs"
                  value={thresholdDraft}
                  onChange={(event) => setThresholdDraft(event.target.value)}
                />
                <Button type="submit" size="sm" variant="outline">
                  Apply
                </Button>
              </form>
            }
            footer="A threshold is a monitoring preference stored on this device. It never grants or denies access."
          >
            <ForecastChart forecast={dashboard.forecast} />
          </ChartFrame>
        ) : null
      case "monitor":
        return (
          <ChartFrame
            key={widgetId}
            className="lg:col-span-2"
            title="Execution monitor"
            description="Unfinished execution records. Stale means the record is old; process liveness is not verified here and is never inferred."
          >
            {dashboard.active.length === 0 ? (
              <EmptyAnalytics title="No unfinished executions" description="No managed execution is currently unfinished." />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Project</TableHead>
                    <TableHead>Executable</TableHead>
                    <TableHead>Record state</TableHead>
                    <TableHead>Age</TableHead>
                    <TableHead>Process</TableHead>
                    <TableHead className="text-right">Detail</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {dashboard.active.map((row) => (
                    <TableRow key={row.executionId}>
                      <TableCell className="max-w-40 truncate text-xs">
                        {row.projectName}
                        <span className="block text-xs text-muted-foreground">
                          {row.environmentNames.join(", ") || "No environment"}
                        </span>
                      </TableCell>
                      <TableCell className="max-w-40 truncate font-mono text-xs">{row.executable}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1">
                          <Badge variant={executionStatusVariant(row.status)}>{row.status}</Badge>
                          {row.stale ? (
                            <Badge variant="outline" className="text-destructive">
                              Stale
                            </Badge>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs tabular-nums">{formatDuration(row.ageMs)}</TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        {row.processId ?? "None recorded"}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button type="button" variant="ghost" size="sm" onClick={() => onOpenExecution(row.executionId)}>
                          Inspect
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </ChartFrame>
        )
      case "attention":
        return (
          <ChartFrame
            key={widgetId}
            title="Project attention"
            description="Conditions derived from recorded metadata, not assumed risk. Each finding links to the project."
          >
            {dashboard.attention.length === 0 ? (
              <EmptyAnalytics
                title="Nothing needs attention"
                description="No denied execution, stale record, missing reference, or unconfigured project was found."
              />
            ) : (
              <ul className="grid max-h-64 gap-1 overflow-x-clip overflow-y-auto pr-1">
                {dashboard.attention.slice(0, 50).map((finding, index) => (
                  <li key={`${finding.projectId}-${finding.kind}-${index}`} className="border-b py-1 text-xs last:border-0">
                    <button
                      type="button"
                      className="-ml-1 cursor-pointer rounded-sm px-1 font-medium underline-offset-3 transition-colors hover:bg-hover hover:underline focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none disabled:pointer-events-none disabled:no-underline disabled:opacity-60 motion-reduce:transition-none"
                      disabled={!onOpenProject}
                      onClick={() => onOpenProject?.(finding.projectName)}
                    >
                      {finding.projectName}
                    </button>{" "}
                    <span className="text-muted-foreground">{finding.detail}</span>
                  </li>
                ))}
              </ul>
            )}
          </ChartFrame>
        )
      case "recent":
        return (
          <ChartFrame
            key={widgetId}
            className="lg:col-span-3"
            title="Recent executions"
            description="Newest first, in this period. Inspect opens the stored execution detail and timeline."
            actions={
              onOpenUsage ? (
                <Button type="button" variant="ghost" size="sm" onClick={() => onOpenUsage(projectId ? { projectId } : undefined)}>
                  Open in Usage
                </Button>
              ) : undefined
            }
          >
            <ExecutionTable rows={dashboard.recent} onOpen={onOpenExecution} />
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
        title="Projects dashboard"
        description="Managed execution activity, outcomes, and project health for this vault."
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
        <DashboardFilterSelect
          label="Project"
          value={projectId}
          onChange={(next) => {
            setProjectId(next)
            setEnvironmentId("")
          }}
          options={projects.map((project) => ({ value: project.id, label: project.name }))}
          allLabel="All projects"
        />
        <DashboardFilterSelect
          label="Environment"
          value={environmentId}
          onChange={setEnvironmentId}
          options={environmentOptions}
          allLabel="All environments"
          disabled={environmentOptions.length === 0}
        />
        <DashboardFilterSelect
          label="Agent"
          value={agentId}
          onChange={setAgentId}
          options={agentOptions}
          allLabel="All agents"
          disabled={agentOptions.length === 0}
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
      </DashboardHeader>

      <DashboardCustomizeDialog
        open={customizeOpen}
        onOpenChange={setCustomizeOpen}
        widgets={PROJECT_WIDGETS}
        layout={layout}
        onChange={updateLayout}
        onReset={resetLayout}
        title="Customize projects dashboard"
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

        {dashboard && dashboard.overview.totalProjects === 0 ? (
          <EmptyAnalytics
            title="No projects yet"
            description="Create your first project, configure an environment, add encrypted values or credential references, then run a managed execution. Execution analytics appear once runs are recorded."
            action={
              onOpenInventory ? (
                <Button type="button" size="sm" onClick={onOpenInventory}>
                  Create first project
                </Button>
              ) : undefined
            }
          />
        ) : !dashboard ? (
          resource.loading ? (
            <div className="grid gap-3" aria-busy="true" aria-label="Loading projects dashboard">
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
                  id: "projects",
                  label: "Projects",
                  value: formatCount(dashboard.overview.totalProjects),
                  hint: "configured inventory",
                },
                {
                  id: "environments",
                  label: "Environments",
                  value: formatCount(dashboard.overview.totalEnvironments),
                  hint: "configured inventory",
                },
                {
                  id: "executions",
                  label: "Managed executions",
                  value: formatCount(dashboard.overview.executions),
                  hint: "in period",
                },
                {
                  id: "successful",
                  label: "Successful",
                  value: formatCount(dashboard.overview.successfulExecutions),
                  hint:
                    successRate != null
                      ? `${successRate}% of ${formatCount(dashboard.overview.finishedExecutions)} finished`
                      : "finished executions",
                },
                {
                  id: "failed",
                  label: "Failed",
                  value: formatCount(dashboard.overview.failedExecutions),
                  hint: "finished, not successful",
                  tone: dashboard.overview.failedExecutions > 0 ? "attention" : "default",
                },
                {
                  id: "denied",
                  label: "Blocked",
                  value: formatCount(dashboard.overview.denied),
                  hint: "recorded denied executions",
                  tone: dashboard.overview.denied > 0 ? "attention" : "default",
                },
                {
                  id: "active",
                  label: "Unfinished records",
                  value: formatCount(dashboard.overview.activeExecutions),
                  hint: "not confirmed live",
                },
                {
                  id: "references",
                  label: "Recorded injections",
                  value: formatCount(dashboard.overview.references),
                  hint: "credential references",
                },
                {
                  id: "linked",
                  label: "Linked credentials",
                  value: formatCount(dashboard.overview.linkedCredentials),
                  hint: "distinct, current config",
                },
                {
                  id: "agents",
                  label: "Agent identities",
                  value: formatCount(dashboard.overview.recordedAgentIdentities),
                  hint:
                    dashboard.overview.unattributedExecutions > 0
                      ? `${formatCount(dashboard.overview.unattributedExecutions)} unattributed`
                      : "recorded in period",
                },
                {
                  id: "attention",
                  label: "Projects requiring attention",
                  value: formatCount(dashboard.overview.attention),
                  hint: "with findings",
                  tone: dashboard.overview.attention > 0 ? "attention" : "default",
                },
              ]}
              columns={6}
            />

            <div className="grid min-w-0 gap-3 lg:grid-cols-3">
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

