import { useMemo, useState } from "react"
import { TriangleAlert } from "lucide-react"

import { PageBody } from "@/components/layout/page"
import { MetricSummary } from "@/components/layout/metric-summary"
import { DetailItem, DetailList } from "@/components/layout/section"
import { SegmentedActivityChart } from "@/components/matrix/matrix"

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
import { executionStatusVariant } from "@/lib/execution-status"
import type { ProjectSummary } from "@/features/projects/service"
import type { DashboardRequest, ForecastMetric, SeriesBucket } from "../contracts"
import type { DashboardService } from "../service"
import {
  ActivityHeatmap,
  ChartFrame,
  DashboardFilterSelect,
  DashboardHeader,
  DashboardRangeFilter,
  DistributionChart,
  EmptyAnalytics,
  ExecutionTable,
  ForecastChart,
  StackedOutcomeChart,
  formatCount,
  formatDuration,
  formatTimestamp,
  useAnalyticsResource,
  useDashboardRange,
} from "../shared"

const CHART_METRICS = [
  { id: "executions", label: "Executions" },
  { id: "deliveries", label: "Deliveries" },
  { id: "durationMs", label: "Duration" },
  { id: "denied", label: "Denied" },
] as const

type ChartMetric = (typeof CHART_METRICS)[number]["id"]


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

function metricValue(bucket: SeriesBucket, metric: ChartMetric): number {
  switch (metric) {
    case "deliveries":
      return bucket.deliveries
    case "durationMs":
      return bucket.durationMs
    case "denied":
      return bucket.denied
    default:
      return bucket.executions
  }
}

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
}: {
  service: DashboardService
  vaultId?: string
  vaultLabel?: string
  projects: ProjectSummary[]
  onOpenExecution: (executionId: string) => void
  onOpenProject?: (projectName: string) => void
}) {
  const range = useDashboardRange("7d")
  const [chartMetric, setChartMetric] = useState<ChartMetric>("executions")
  const [usageScope, setUsageScope] = useState<"projects" | "environments">("projects")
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

  const points = useMemo(
    () =>
      dashboard?.series.buckets.map((bucket) => ({
        start: bucket.start,
        label: bucket.label,
        value: metricValue(bucket, chartMetric),
      })) ?? [],
    [dashboard, chartMetric],
  )
  const chartMetricLabel = CHART_METRICS.find((entry) => entry.id === chartMetric)?.label ?? "Executions"
  const chartPeak = points.reduce<(typeof points)[number] | null>(
    (peak, point) => (point.value > (peak?.value ?? 0) ? point : peak),
    null,
  )
  const chartValueFormat = chartMetric === "durationMs" ? formatDuration : formatCount
  const chartTotal = points.reduce((sum, point) => sum + point.value, 0)
  const hasChartTrend = points.filter((point) => point.value > 0).length >= 2

  const projectDistribution = useMemo(
    () =>
      dashboard?.projects.map((row) => ({ id: row.projectId, label: row.name, count: row.executions })) ?? [],
    [dashboard],
  )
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
  const showUsageScope =
    projectDistribution.filter((row) => row.count > 0).length > 1 ||
    environmentDistribution.filter((row) => row.count > 0).length > 1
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

  return (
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
                { id: "projects", label: "Projects", value: formatCount(dashboard.overview.totalProjects) },
                {
                  id: "environments",
                  label: "Environments",
                  value: formatCount(dashboard.overview.totalEnvironments),
                },
                { id: "executions", label: "Executions", value: formatCount(dashboard.overview.executions) },
                {
                  id: "denied",
                  label: "Denied",
                  value: formatCount(dashboard.overview.denied),
                  tone: dashboard.overview.denied > 0 ? "attention" : "default",
                },
                {
                  id: "active",
                  label: "Active now",
                  value: formatCount(dashboard.overview.activeExecutions),
                  hint: "unfinished records",
                },
                {
                  id: "attention",
                  label: "Attention",
                  value: formatCount(dashboard.overview.attention),
                  hint: "projects with findings",
                  tone: dashboard.overview.attention > 0 ? "attention" : "default",
                },
              ]}
            />

            <div className="grid min-w-0 gap-3 lg:grid-cols-3">
              <ChartFrame
                className={showOutcomes ? "lg:col-span-2" : "lg:col-span-3"}
                title="Execution activity"
                description={`${chartMetricLabel} per ${dashboard.range.bucket} bucket.`}
                actions={
                  <Select value={chartMetric} onValueChange={(value) => setChartMetric(value as ChartMetric)}>
                    <SelectTrigger size="sm" className="w-36" aria-label="Execution activity metric">
                      <SelectValue>{chartMetricLabel}</SelectValue>
                    </SelectTrigger>
                    <SelectContent>
                      {CHART_METRICS.map((entry) => (
                        <SelectItem key={entry.id} value={entry.id}>
                          {entry.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                }
                footer={
                  hasChartTrend && chartPeak
                    ? `Peak ${chartValueFormat(chartPeak.value)} at ${formatTimestamp(chartPeak.start)}.`
                    : undefined
                }
              >
                {hasChartTrend ? (
                  <SegmentedActivityChart
                    points={points}
                    rows={8}
                    label={chartMetricLabel}
                    formatValue={chartValueFormat}
                    emptyLabel={`No ${chartMetricLabel.toLowerCase()} recorded in this period.`}
                  />
                ) : (
                  <EmptyAnalytics
                    title={chartTotal > 0 ? "Not enough activity for a trend" : "No activity recorded"}
                    description={
                      chartTotal > 0
                        ? "The selected metric appears in only one bucket. Recent executions below carry the exact record instead of repeating it as a chart."
                        : `No ${chartMetricLabel.toLowerCase()} recorded in this period.`
                    }
                  />
                )}
              </ChartFrame>

              {showOutcomes ? (
                <ChartFrame
                  title="Execution outcomes"
                  description="Recorded terminal states; active work is separate."
                >
                  <StackedOutcomeChart outcomes={dashboard.outcomes} />
                </ChartFrame>
              ) : null}
            </div>

            {showUsageScope || showDuration ? (
            <div className="grid min-w-0 gap-3 lg:grid-cols-3">
              {showUsageScope ? (
              <ChartFrame
                className={showDuration ? "lg:col-span-2" : "lg:col-span-3"}
                title="Usage by scope"
                description="Choose whether executions are grouped by project or by stable environment identity."
                actions={
                  <Select value={usageScope} onValueChange={(value) => setUsageScope(value as "projects" | "environments")}>
                    <SelectTrigger size="sm" className="w-36" aria-label="Usage grouping">
                      <SelectValue>{usageScope === "projects" ? "Projects" : "Environments"}</SelectValue>
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="projects">Projects</SelectItem>
                      <SelectItem value="environments">Environments</SelectItem>
                    </SelectContent>
                  </Select>
                }
              >
                {usageScope === "projects" ? (
                  <DistributionChart
                    rows={projectDistribution}
                    ariaLabel="Executions per project"
                    emptyDescription="No project recorded an execution in this period."
                  />
                ) : (
                  <>
                    <DistributionChart
                      rows={environmentDistribution}
                      ariaLabel="Executions per environment"
                      emptyDescription="No environment recorded an execution in this period."
                    />
                    {dashboard.environments.some((row) => row.missing) ? (
                      <p className="pt-2 text-xs text-muted-foreground">
                        Some executions reference environments that were renamed or removed; they are kept
                        under their recorded identity instead of being merged.
                      </p>
                    ) : null}
                  </>
                )}
              </ChartFrame>
              ) : null}

              {showDuration ? (
              <ChartFrame
                className={showUsageScope ? undefined : "lg:col-span-3"}
                title="Duration"
                description="Only recorded measurements are summarized."
              >
                {dashboard.duration.recorded === 0 ? (
                  <EmptyAnalytics
                    title="No durations recorded"
                    description="Executions in this period carry no recorded duration."
                  />
                ) : (
                  <div className="grid gap-3">
                    <DetailList columns={2} className="gap-y-1 text-xs">
                      <DetailItem mono label="Recorded" value={formatCount(dashboard.duration.recorded)} />
                      <DetailItem mono label="Median" value={formatDuration(dashboard.duration.medianMs)} />
                      <DetailItem mono label="Average" value={formatDuration(dashboard.duration.averageMs)} />
                      <DetailItem mono label="p95" value={formatDuration(dashboard.duration.p95Ms)} />
                      <DetailItem mono label="Longest" value={formatDuration(dashboard.duration.longestMs)} />
                    </DetailList>
                    {showDurationDistribution ? (
                      <DistributionChart
                        rows={dashboard.duration.buckets}
                        height={160}
                        ariaLabel="Execution duration distribution"
                      />
                    ) : null}
                  </div>
                )}
              </ChartFrame>
              ) : null}
            </div>
            ) : null}

            {dashboard.forecast.enabled ? (
              <ChartFrame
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
            ) : null}

            <div className="grid min-w-0 gap-3 lg:grid-cols-3">
              <ChartFrame
                className="lg:col-span-2"
                title="Active managed executions"
                description="Unfinished execution records. Staleness is shown explicitly; process liveness is not inferred from a stored status."
              >
                {dashboard.active.length === 0 ? (
                  <EmptyAnalytics
                    title="No active executions"
                    description="No managed execution is currently unfinished."
                  />
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Project</TableHead>
                        <TableHead>Executable</TableHead>
                        <TableHead>Status</TableHead>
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
                              <Badge variant={executionStatusVariant(row.status)}>
                                {row.status}
                              </Badge>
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
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              onClick={() => onOpenExecution(row.executionId)}
                            >
                              Inspect
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </ChartFrame>

              <ChartFrame
                title="Project attention"
                description="Conditions derived from recorded metadata, not assumed risk."
              >
                {dashboard.attention.length === 0 ? (
                  <EmptyAnalytics
                    title="Nothing needs attention"
                    description="No denied execution, stale record, missing reference, or unconfigured project was found."
                  />
                ) : (
                  <ul className="grid max-h-64 gap-1 overflow-x-clip overflow-y-auto pr-1">
                    {dashboard.attention.slice(0, 50).map((finding, index) => (
                      <li
                        key={`${finding.projectId}-${finding.kind}-${index}`}
                        className="border-b py-1 text-xs last:border-0"
                      >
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
            </div>

            <div className="grid min-w-0 gap-3 lg:grid-cols-3">
              <ChartFrame title="Agent usage" description="Grouped by recorded agent identity.">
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
                          <TableCell className="text-right font-mono text-xs tabular-nums">
                            {row.executions}
                          </TableCell>
                          <TableCell className="text-right font-mono text-xs tabular-nums">
                            {row.denied}
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground">
                            {formatTimestamp(row.lastRecordedAt)}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </ChartFrame>

              <ChartFrame
                title="Activity calendar"
                description="Executions and usage events recorded per day."
              >
                <ActivityHeatmap heatmap={dashboard.heatmap} range={dashboard.range} />
              </ChartFrame>
            </div>

            <p className="text-xs text-muted-foreground">
              Retained {formatCount(dashboard.retention.retainedExecutions)} of{" "}
              {formatCount(dashboard.retention.maxExecutions)} executions and{" "}
              {formatCount(dashboard.retention.retainedEvents)} of{" "}
              {formatCount(dashboard.retention.maxEvents)} usage events. Compaction of older records can
              undercount long periods.
            </p>

            <ChartFrame
              title="Recent executions"
              description="Newest first. Inspect opens the stored execution detail and timeline."
            >
              <ExecutionTable rows={dashboard.recent} onOpen={onOpenExecution} />
            </ChartFrame>
          </>
        )}
      </PageBody>
    </div>
  )
}
