import { useEffect, useMemo, useState } from "react"
import {
  Activity,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Download,
  Search,
  SlidersHorizontal,
  TriangleAlert,
  X,
} from "lucide-react"

import { PageBody } from "@/components/layout/page"
import { MetricSummary, type Metric } from "@/components/layout/metric-summary"
import { formatTimestamp } from "@/lib/format"
import { executionStatusVariant, recordedOutcomeVariant } from "@/lib/execution-status"
import { sanitizeDisplayText } from "@/features/onboarding/contracts/validation"
import { useVisibleRefresh } from "@/hooks/use-visible-refresh"
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import {
  ChartFrame,
  DashboardFilterSelect,
  DashboardHeader,
  DashboardRangeFilter,
  DistributionChart,
  DonutChart,
  EmptyAnalytics,
  OUTCOME_COLORS,
  SEMANTIC_COLORS,
  TimeSeriesChart,
  formatCount,
  formatDuration,
  formatDurationTick,
  percentChange,
  useAnalyticsResource,
  useDashboardRange,
} from "@/features/dashboard/shared"
import { shortId } from "@/features/dashboard/shared/format"
import type { DashboardService } from "@/features/dashboard/service"
import type { VaultMode } from "@/features/workspace/use-vault-mode"
import { ExecutionDetailSheet } from "../components/ExecutionDetailSheet"
import type {
  EnvironmentSummary,
  ProjectSummary,
  ProjectsService,
  UsageEvent,
  UsageExecution,
  UsageStats,
} from "../service"

const PAGE_SIZE = 10
const EVENTS_PAGE_SIZE = 50

/** Mirrors the engine's active-status vocabulary (analytics ACTIVE_STATUSES). */
const ACTIVE_STATUSES = new Set([
  "requested",
  "resolving",
  "awaiting-authorization",
  "awaiting-approval",
  "authorized",
  "starting",
  "running",
])

type ExplorerView = "executions" | "running" | "events" | "credentials" | "agents" | "policy"
type ExecSortKey = "requestedAt" | "projectName" | "executable" | "status" | "durationMs"
type SortDir = "asc" | "desc"
type ChartMetric = "executions" | "deliveries" | "activity" | "durationMs"
type OptionalColumn = "started" | "runConfiguration" | "agent" | "source" | "injections"
export type ActivityExportFormat = "csv" | "json" | "markdown"

const CHART_METRICS: Array<{ id: ChartMetric; label: string }> = [
  { id: "executions", label: "Executions" },
  { id: "deliveries", label: "Deliveries (variables)" },
  { id: "activity", label: "Executions + deliveries" },
  { id: "durationMs", label: "Duration" },
]

const ENGINE_EVENT_TYPES = ["execution-requested", "process-started", "process-exited"]

const EXPLORER_VIEWS: Array<{ id: ExplorerView; label: string }> = [
  { id: "executions", label: "Executions" },
  { id: "running", label: "Unfinished records" },
  { id: "events", label: "All activity" },
  { id: "credentials", label: "Secret injections" },
  { id: "agents", label: "Agents" },
  { id: "policy", label: "Policy" },
]

/**
 * Sanitized metadata export of the currently filtered executions. Rows
 * carry engine metadata only (no values exist in these DTOs); control
 * characters are stripped so exported text cannot smuggle terminal or
 * markdown structure, and CSV cells are quoted/escaped structurally. The
 * coverage note is embedded in every format (comment lines in CSV/JSON,
 * header in Markdown) so an exported file never overclaims completeness.
 */
export function buildActivityExport(
  executions: UsageExecution[],
  format: ActivityExportFormat,
  meta: { exportedAt: string; vaultId?: string; retentionNote?: string },
): { fileName: string; mimeType: string; contents: string } {
  const date = meta.exportedAt.slice(0, 10)
  const coverageNote =
    "Recorded managed executions only. Denied attempts rejected before a durable execution context exists, " +
    "credential reveal/copy, and other unrecorded operations do not appear. Absence of a row " +
    "is not proof that nothing happened." +
    (meta.retentionNote ? ` ${meta.retentionNote}` : "")
  const rows = executions.map((execution) => ({
    id: execution.id,
    correlationId: execution.correlationId ?? "",
    project: execution.projectName,
    environments: execution.environmentNames.join("; "),
    executable: sanitizeDisplayText(execution.executable, 512),
    status: execution.status,
    requestedAt: execution.requestedAt,
    startedAt: execution.startedAt ?? "",
    completedAt: execution.completedAt ?? "",
    durationMs: execution.durationMs ?? "",
    exitCode: execution.exitCode ?? "",
    failureClassification: execution.failureClassification ?? "",
    runConfigurationId: execution.runConfigurationId ?? "",
    runConfigurationName: execution.runConfigurationName ?? "",
    authorizedVariables: execution.authorizedVariableCount ?? "",
    deliveredVariables: execution.deliveredVariableCount ?? "",
    credentialReferences: execution.credentialReferenceCount ?? "",
    conflictStrategy: execution.conflictStrategy ?? "",
    overriddenVariables: execution.overriddenVariableCount ?? "",
    agentId: execution.agentId ?? "",
    requestSource: execution.requestSource ?? "",
  }))
  if (format === "json") {
    return {
      fileName: `kavrix-runtime-activity-${date}.json`,
      mimeType: "application/json;charset=utf-8",
      contents: JSON.stringify(
        { exportedAt: meta.exportedAt, vaultId: meta.vaultId ?? null, coverage: coverageNote, executions: rows },
        null,
        2,
      ),
    }
  }
  const header = Object.keys(rows[0] ?? { id: "id" })
  const cell = (value: string | number) => {
    const text = sanitizeDisplayText(String(value), 1024)
    return /[",\n\r]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text
  }
  if (format === "csv") {
    const lines = [
      `# Kavrix Runtime Activity export`,
      `# Exported: ${meta.exportedAt}`,
      `# Executions: ${rows.length}`,
      `# ${coverageNote}`,
      header.map(cell).join(","),
    ]
    for (const row of rows) lines.push(header.map((key) => cell(row[key as keyof typeof row])).join(","))
    return {
      fileName: `kavrix-runtime-activity-${date}.csv`,
      mimeType: "text/csv;charset=utf-8",
      contents: `${lines.join("\n")}\n`,
    }
  }
  const lines = [
    "# Kavrix Runtime Activity export",
    "",
    `Exported: ${meta.exportedAt}`,
    `Executions: ${rows.length}`,
    "",
    coverageNote,
    "",
    `| ${header.join(" | ")} |`,
    `| ${header.map(() => "---").join(" | ")} |`,
    ...rows.map(
      (row) =>
        `| ${header.map((key) => cell(row[key as keyof typeof row]).replaceAll("|", "\\|")).join(" | ")} |`,
    ),
  ]
  return {
    fileName: `kavrix-runtime-activity-${date}.md`,
    mimeType: "text/markdown;charset=utf-8",
    contents: `${lines.join("\n")}\n`,
  }
}

function downloadTextFile(fileName: string, mimeType: string, contents: string): void {
  const blob = new Blob([contents], { type: mimeType })
  const url = URL.createObjectURL(blob)
  try {
    const anchor = document.createElement("a")
    anchor.href = url
    anchor.download = fileName
    anchor.click()
  } finally {
    URL.revokeObjectURL(url)
  }
}

function FilterChip({ label, onRemove }: { label: string; onRemove: () => void }) {
  return (
    <Badge variant="secondary" className="max-w-64 gap-1 pr-1">
      <span className="truncate">{label}</span>
      <button
        type="button"
        aria-label={`Remove filter ${label}`}
        className="rounded-full p-0.5 hover:bg-background"
        onClick={onRemove}
      >
        <X className="size-3" aria-hidden="true" />
      </button>
    </Badge>
  )
}

/**
 * Runtime Activity & Execution Monitor.
 *
 * Every number comes from the Rust usage/analytics services over recorded
 * managed executions and their credential references. Kavrix records those
 * executions (with timeline events); it does not record credential reveal or
 * copy, and denials rejected before a durable execution context exists are not persisted —
 * so counts derived from records remain lower bounds, unfinished records are
 * never presented as live processes, and empty views state their coverage
 * gap instead of charting invented zeros.
 */
export function UsageScreen({
  service,
  dashboardService,
  vaultId,
  vaultLabel,
  mode = "projects",
  initialProjectId,
  initialEnvironmentId,
  initialCredentialId,
  onOpenProject,
  onOpenProjects,
  onOpenCredentials,
}: {
  service: ProjectsService
  dashboardService?: DashboardService
  vaultId?: string
  vaultLabel?: string
  /** Workspace mode: credential mode leads with credential usage, project mode with executions. */
  mode?: VaultMode
  /** Pre-filters the investigation when it is opened from a project. */
  initialProjectId?: string
  /** Pre-filters the investigation when it is opened from an environment. */
  initialEnvironmentId?: string
  /** Pre-filters the investigation when it is opened from a credential. */
  initialCredentialId?: string
  /** Opens the project that owns a selected execution. */
  onOpenProject?: (projectName: string) => void
  /** Opens the projects workspace (where managed executions are run). */
  onOpenProjects?: () => void
  /** Opens the credentials workspace. */
  onOpenCredentials?: () => void
}) {
  const range = useDashboardRange("7d")
  const request = range.request
  const [refreshNonce, requestRefresh] = useVisibleRefresh()

  const [stats, setStats] = useState<UsageStats | null>(null)
  const [statsError, setStatsError] = useState<string | null>(null)
  const [projects, setProjects] = useState<ProjectSummary[]>([])
  const [environments, setEnvironments] = useState<EnvironmentSummary[]>([])
  const [projectId, setProjectId] = useState(initialProjectId ?? "")
  const [environmentId, setEnvironmentId] = useState(initialEnvironmentId ?? "")
  const [status, setStatus] = useState("")
  const [search, setSearch] = useState("")
  const [credentialFilter, setCredentialFilter] = useState(initialCredentialId ?? "")
  const [runConfigFilter, setRunConfigFilter] = useState("")
  const [agentFilter, setAgentFilter] = useState("")
  const [executableFilter, setExecutableFilter] = useState("")
  const [durationFilter, setDurationFilter] = useState("")
  const [eventTypeFilter, setEventTypeFilter] = useState("")
  const [runConfigurations, setRunConfigurations] = useState<Array<{ id: string; name: string }>>([])
  const [metricsExpanded, setMetricsExpanded] = useState(false)
  const [analyticsExpanded, setAnalyticsExpanded] = useState(true)
  const [visibleColumns, setVisibleColumns] = useState<ReadonlySet<OptionalColumn>>(
    new Set(["started", "runConfiguration", "agent", "source", "injections"]),
  )
  const [executions, setExecutions] = useState<UsageExecution[]>([])
  const [execLoading, setExecLoading] = useState(true)
  const [execError, setExecError] = useState<string | null>(null)
  const [selectedExecution, setSelectedExecution] = useState<string | null>(null)
  const [view, setView] = useState<ExplorerView>("executions")
  const [chartMetric, setChartMetric] = useState<ChartMetric>("executions")
  const [usageScope, setUsageScope] = useState<"projects" | "environments">("projects")
  const [sortKey, setSortKey] = useState<ExecSortKey>("requestedAt")
  const [sortDir, setSortDir] = useState<SortDir>("desc")
  const [page, setPage] = useState(0)

  const [events, setEvents] = useState<UsageEvent[]>([])
  const [eventsCursor, setEventsCursor] = useState<string | undefined>(undefined)
  const [eventsLoading, setEventsLoading] = useState(false)
  const [eventsLoadingMore, setEventsLoadingMore] = useState(false)
  const [eventsError, setEventsError] = useState<string | null>(null)
  const [eventsLoaded, setEventsLoaded] = useState(false)

  const dashboardQuery = request
    ? {
        ...request,
        vaultId,
        projectId: projectId || undefined,
        environmentId: environmentId || undefined,
      }
    : null
  const projectsResource = useAnalyticsResource(
    dashboardService && dashboardQuery
      ? () => dashboardService.projectsDashboard(dashboardQuery)
      : null,
    [dashboardService, vaultId, request?.since, request?.until, request?.bucket, projectId, environmentId, refreshNonce],
  )
  const credentialsResource = useAnalyticsResource(
    dashboardService && dashboardQuery
      ? () => dashboardService.credentialsDashboard(dashboardQuery)
      : null,
    [dashboardService, vaultId, request?.since, request?.until, request?.bucket, projectId, environmentId, refreshNonce],
  )
  const projectsDashboard = projectsResource.data
  const credentialsDashboard = credentialsResource.data
  const dashboardsLoading = projectsResource.loading || credentialsResource.loading

  function refreshAll() {
    range.refresh()
    // refreshNonce is a dependency of every evidence resource below; one
    // increment performs a single bounded reload per resource.
    requestRefresh()
  }

  // Lifetime statistics (status vocabulary + all-time totals for empty states).
  useEffect(() => {
    let cancelled = false
    ;(async () => {
      try {
        const next = await service.usageStats()
        if (!cancelled) {
          setStats(next)
          setStatsError(null)
        }
      } catch (cause) {
        if (!cancelled) {
          setStats(null)
          setStatsError(cause instanceof Error ? cause.message : "Usage statistics could not be loaded.")
        }
      }
    })()
    return () => {
      cancelled = true
    }
  }, [service, refreshNonce])

  useEffect(() => {
    let cancelled = false
    service
      .listProjects()
      .then((rows) => { if (!cancelled) setProjects(rows) })
      .catch(() => { if (!cancelled) setProjects([]) })
    return () => {
      cancelled = true
    }
  }, [service, refreshNonce])

  useEffect(() => {
    if (!projectId) {
      setEnvironments([])
      return
    }
    const project = projects.find((item) => item.id === projectId)
    if (!project) return
    let cancelled = false
    service
      .listEnvironments(project.name)
      .then((rows) => { if (!cancelled) setEnvironments(rows) })
      .catch(() => { if (!cancelled) setEnvironments([]) })
    return () => { cancelled = true }
  }, [projectId, projects, service])

  // Executions honor project/environment server-side and the selected period
  // via since/until; status and text apply to the fetched rows in the browser.
  useEffect(() => {
    let cancelled = false
    ;(async () => {
      setExecLoading(true)
      try {
        const rows = await service.listExecutions({
          projectId: projectId || undefined,
          environmentId: environmentId || undefined,
          since: request?.since,
          until: request?.until,
        })
        if (!cancelled) {
          setExecutions(rows)
          setExecError(null)
        }
      } catch (cause) {
        if (!cancelled) {
          setExecutions([])
          setExecError(cause instanceof Error ? cause.message : "Executions could not be loaded.")
        }
      } finally {
        if (!cancelled) setExecLoading(false)
      }
    })()
    return () => { cancelled = true }
  }, [service, projectId, environmentId, request?.since, request?.until, refreshNonce])

  // Timeline events load only when their view is open, cursor-paginated.
  useEffect(() => {
    if (view !== "events") return
    let cancelled = false
    ;(async () => {
      setEventsLoading(true)
      setEventsError(null)
      setEvents([])
      setEventsCursor(undefined)
      setEventsLoaded(false)
      try {
        const pageResult = await service.listUsageEvents({
          projectId: projectId || undefined,
          environmentId: environmentId || undefined,
          credentialId: credentialFilter || undefined,
          eventType: eventTypeFilter || undefined,
          since: request?.since,
          until: request?.until,
          limit: EVENTS_PAGE_SIZE,
        })
        if (!cancelled) {
          setEvents(pageResult.items)
          setEventsCursor(pageResult.nextCursor)
          setEventsLoaded(true)
        }
      } catch (cause) {
        if (!cancelled) {
          setEventsError(cause instanceof Error ? cause.message : "Events could not be loaded.")
          setEventsLoaded(true)
        }
      } finally {
        if (!cancelled) setEventsLoading(false)
      }
    })()
    return () => { cancelled = true }
  }, [service, view, projectId, environmentId, credentialFilter, eventTypeFilter, request?.since, request?.until, refreshNonce])

  async function loadMoreEvents() {
    if (!eventsCursor || eventsLoadingMore) return
    setEventsLoadingMore(true)
    setEventsError(null)
    try {
      const pageResult = await service.listUsageEvents({
        projectId: projectId || undefined,
        environmentId: environmentId || undefined,
        credentialId: credentialFilter || undefined,
        since: request?.since,
        until: request?.until,
        limit: EVENTS_PAGE_SIZE,
        cursor: eventsCursor,
      })
      setEvents((current) => {
        const seen = new Set(current.map((event) => event.id))
        return [...current, ...pageResult.items.filter((event) => !seen.has(event.id))]
      })
      setEventsCursor(pageResult.nextCursor)
    } catch (cause) {
      setEventsError(cause instanceof Error ? cause.message : "More events could not be loaded.")
    } finally {
      setEventsLoadingMore(false)
    }
  }

  useEffect(() => {
    if (!projectId) {
      setRunConfigurations([])
      return
    }
    const project = projects.find((item) => item.id === projectId)
    if (!project) return
    let cancelled = false
    service
      .listRunConfigurations?.(project.name)
      .then((rows) => {
        if (!cancelled) setRunConfigurations(rows.map((row) => ({ id: row.id, name: row.name })))
      })
      .catch(() => {
        if (!cancelled) setRunConfigurations([])
      })
    return () => { cancelled = true }
  }, [service, projectId, projects, refreshNonce])

  // Run-configuration and agent filters read the widened list fields the
  // engine now returns on usage_list rows (ids only; client-side filter
  // over the period-fetched set, exactly like status/search).
  const runConfigurationLabel = useMemo(() => {
    const current = new Map(runConfigurations.map((row) => [row.id, row.name]))
    return (execution: UsageExecution) => {
      if (!execution.runConfigurationId) return "Ad-hoc"
      return execution.runConfigurationName ?? current.get(execution.runConfigurationId) ?? shortId(execution.runConfigurationId)
    }
  }, [runConfigurations])
  const runConfigurationOptions = useMemo(
    () =>
      [...new Set(executions.map((execution) => execution.runConfigurationId).filter(Boolean) as string[])]
        .sort()
        .map((id) => {
          const row = executions.find((execution) => execution.runConfigurationId === id)
          return { value: id, label: row ? runConfigurationLabel(row) : shortId(id) }
        }),
    [executions, runConfigurationLabel],
  )
  const agentOptions = useMemo(() => {
    const ids = new Set<string>()
    for (const execution of executions) if (execution.agentId) ids.add(execution.agentId)
    for (const agent of projectsDashboard?.agents ?? []) if (agent.agentId) ids.add(agent.agentId)
    return [...ids]
      .sort()
      .map((id) => ({ value: id, label: projectsDashboard?.agents.find((a) => a.agentId === id)?.label ?? shortId(id) }))
  }, [executions, projectsDashboard])

  const executableOptions = useMemo(
    () => [...new Set(executions.map((execution) => execution.executable))].sort().map((value) => ({ value, label: value })),
    [executions],
  )

  const filteredExecutions = useMemo(() => {
    const needle = search.trim().toLowerCase()
    return executions.filter((execution) => {
      if (status && execution.status !== status) return false
      if (runConfigFilter && execution.runConfigurationId !== runConfigFilter) return false
      if (agentFilter && execution.agentId !== agentFilter) return false
      if (executableFilter && execution.executable !== executableFilter) return false
      if (durationFilter) {
        const duration = execution.durationMs
        if (duration === undefined) return false
        if (durationFilter === "under-1s" && duration >= 1_000) return false
        if (durationFilter === "1-10s" && (duration < 1_000 || duration >= 10_000)) return false
        if (durationFilter === "10-60s" && (duration < 10_000 || duration >= 60_000)) return false
        if (durationFilter === "over-60s" && duration < 60_000) return false
      }
      if (!needle) return true
      return [execution.executable, execution.projectName, ...execution.environmentNames]
        .join(" ")
        .toLowerCase()
        .includes(needle)
    })
  }, [executions, status, search, runConfigFilter, agentFilter, executableFilter, durationFilter])

  const sortedExecutions = useMemo(() => {
    const direction = sortDir === "asc" ? 1 : -1
    return filteredExecutions.slice().sort((left, right) => {
      let compared = 0
      switch (sortKey) {
        case "projectName":
          compared = left.projectName.localeCompare(right.projectName)
          break
        case "executable":
          compared = left.executable.localeCompare(right.executable)
          break
        case "status":
          compared = left.status.localeCompare(right.status)
          break
        case "durationMs":
          compared = (left.durationMs ?? -1) - (right.durationMs ?? -1)
          break
        default:
          compared = left.requestedAt.localeCompare(right.requestedAt)
      }
      return compared * direction
    })
  }, [filteredExecutions, sortKey, sortDir])

  const totalPages = Math.max(1, Math.ceil(sortedExecutions.length / PAGE_SIZE))
  const currentPage = Math.min(page, totalPages - 1)
  const pagedExecutions = sortedExecutions.slice(
    currentPage * PAGE_SIZE,
    (currentPage + 1) * PAGE_SIZE,
  )

  useEffect(() => {
    setPage(0)
  }, [executions, status, search])

  const statusOptions = useMemo(() => {
    if (stats) return stats.byStatus.map((item) => item.id)
    return [...new Set(executions.map((item) => item.status))].sort()
  }, [stats, executions])

  const environmentOptions = useMemo(
    () => environments.map((environment) => ({ value: environment.id, label: environment.name })),
    [environments],
  )
  const projectOptions = useMemo(
    () => projects.map((project) => ({ value: project.id, label: project.name })),
    [projects],
  )
  const credentialOptions = useMemo(
    () =>
      (credentialsDashboard?.ranking ?? []).map((row) => ({
        value: row.credentialId,
        label: row.name,
      })),
    [credentialsDashboard],
  )

  const explorerFiltersActive = Boolean(
    status || search.trim() || credentialFilter || runConfigFilter || agentFilter || executableFilter || durationFilter || eventTypeFilter,
  )
  const globalFiltersActive = Boolean(projectId || environmentId)
  const anyFiltersActive = explorerFiltersActive || globalFiltersActive

  function clearExplorerFilters() {
    setStatus("")
    setSearch("")
    setCredentialFilter("")
    setRunConfigFilter("")
    setAgentFilter("")
    setExecutableFilter("")
    setDurationFilter("")
    setEventTypeFilter("")
  }
  function clearAllFilters() {
    clearExplorerFilters()
    setProjectId("")
    setEnvironmentId("")
  }

  function toggleColumn(column: OptionalColumn) {
    setVisibleColumns((current) => {
      const next = new Set(current)
      if (next.has(column)) next.delete(column)
      else next.add(column)
      return next
    })
  }

  const retentionNote = useMemo(() => {
    const current = projectsDashboard?.retention ?? credentialsDashboard?.retention
    if (!current) return undefined
    return `Retention: ${formatCount(current.retainedExecutions)} of ${formatCount(current.maxExecutions)} executions and ${formatCount(current.retainedEvents)} of ${formatCount(current.maxEvents)} events retained in this vault; oldest records roll off first, so older history may be absent.`
  }, [projectsDashboard, credentialsDashboard])

  function exportFiltered(format: ActivityExportFormat) {
    const exported = buildActivityExport(filteredExecutions, format, {
      exportedAt: new Date().toISOString(),
      vaultId,
      retentionNote,
    })
    downloadTextFile(exported.fileName, exported.mimeType, exported.contents)
  }

  function toggleSort(key: ExecSortKey) {
    if (key === sortKey) {
      setSortDir((current) => (current === "asc" ? "desc" : "asc"))
    } else {
      setSortKey(key)
      setSortDir(key === "requestedAt" ? "desc" : "asc")
    }
  }

  function sortHeader(label: string, key: ExecSortKey) {
    const active = sortKey === key
    return (
      <button
        type="button"
        className="inline-flex items-center gap-1 font-medium hover:text-foreground"
        onClick={() => toggleSort(key)}
      >
        {label}
        {active ? (
          sortDir === "asc" ? (
            <ArrowUp className="size-3.5" aria-hidden="true" />
          ) : (
            <ArrowDown className="size-3.5" aria-hidden="true" />
          )
        ) : (
          <ArrowUpDown className="size-3.5 text-muted-foreground" aria-hidden="true" />
        )}
      </button>
    )
  }

  const outcomes = projectsDashboard?.outcomes ?? []
  const completedCount = outcomes.find((outcome) => outcome.id === "completed")?.count
  const failedCount = outcomes.find((outcome) => outcome.id === "failed")?.count
  const overview = projectsDashboard?.overview
  const duration = projectsDashboard?.duration
  const activeProjectsCount = projectsDashboard
    ? projectsDashboard.projects.filter((row) => row.executions > 0).length
    : undefined
  // Unfinished = engine active count in the window (dashboard), falling
  // back to non-terminal statuses among loaded rows. Never "running":
  // Kavrix does not verify process liveness for stored records.
  const unfinishedCount =
    overview?.activeExecutions ??
    (execError || (execLoading && executions.length === 0)
      ? undefined
      : executions.filter((execution) => ACTIVE_STATUSES.has(execution.status)).length)
  const lastActivity = [projectsDashboard?.overview.lastRecordedAt, credentialsDashboard?.overview.lastRecordedAt]
    .filter((value): value is string => Boolean(value))
    .sort()
    .at(-1)
  const executionsDelta = projectsDashboard
    ? percentChange(
        projectsDashboard.series.totals.executions,
        projectsDashboard.series.previous?.executions ?? null,
      )
    : null
  const metricsUnavailable = !projectsDashboard && !credentialsDashboard && !dashboardsLoading
  const metricValue = (value: number | undefined) =>
    value === undefined ? "unavailable" : formatCount(value)

  // Server series points for the activity chart; bucketed by requested time.
  const chartPoints = useMemo(
    () =>
      (projectsDashboard?.series.buckets ?? []).map((bucket) => ({
        start: bucket.start,
        label: bucket.label,
        executions: bucket.executions,
        deliveries: bucket.deliveries,
        durationMs: bucket.durationMs,
      })),
    [projectsDashboard],
  )
  const chartMetricLabel = CHART_METRICS.find((entry) => entry.id === chartMetric)?.label ?? "Executions"
  const chartHasData =
    chartMetric === "activity"
      ? chartPoints.some((point) => point.executions > 0 || point.deliveries > 0)
      : chartPoints.some((point) => point[chartMetric] > 0)
  const activitySeries =
    chartMetric === "activity"
      ? [
          { id: "executions", label: "Executions", color: SEMANTIC_COLORS.recorded },
          { id: "deliveries", label: "Deliveries", color: SEMANTIC_COLORS.secondary },
        ]
      : [
          {
            id: chartMetric,
            label: chartMetricLabel,
            color: chartMetric === "durationMs" ? SEMANTIC_COLORS.secondary : SEMANTIC_COLORS.recorded,
          },
        ]

  const credentialRanking = useMemo(
    () =>
      (credentialsDashboard?.ranking ?? []).map((row) => ({
        id: row.credentialId,
        label: row.name,
        count: row.references,
      })),
    [credentialsDashboard],
  )
  const projectDistribution = useMemo(
    () =>
      (projectsDashboard?.projects ?? []).map((row) => ({
        id: row.projectId,
        label: row.name,
        count: row.executions,
      })),
    [projectsDashboard],
  )
  const environmentDistribution = useMemo(
    () =>
      (projectsDashboard?.environments ?? []).map((row) => ({
        id: row.id,
        label: `${row.projectName} / ${row.environmentName}${row.missing ? " (removed)" : ""}`,
        count: row.executions,
      })),
    [projectsDashboard],
  )
  const activeDistribution = usageScope === "projects" ? projectDistribution : environmentDistribution
  const hasEnvironments = environmentDistribution.some((row) => row.count > 0)

  const findings = [
    ...(projectsDashboard?.attention ?? []).map((finding) => ({
      key: `project-${finding.projectId}-${finding.kind}`,
      name: finding.projectName,
      detail: finding.detail,
    })),
    ...(credentialsDashboard?.health ?? []).map((finding) => ({
      key: `credential-${finding.credentialId}-${finding.kind}`,
      name: finding.name,
      detail: finding.detail,
    })),
  ]

  const credentialAccessRows = (credentialsDashboard?.recent ?? []).filter(
    (row) => row.operation !== "updated",
  )
  const recordedAgents = (projectsDashboard?.agents ?? []).filter((row) => row.agentId)

  const retention = projectsDashboard?.retention ?? credentialsDashboard?.retention
  const firstLoadError =
    statsError ??
    (projectsResource.error ? projectsResource.error : null) ??
    (credentialsResource.error ? credentialsResource.error : null)
  const noActivityRecorded =
    stats !== null &&
    stats.totalExecutions === 0 &&
    executions.length === 0 &&
    !execError &&
    !anyFiltersActive

  const executionChart = (
    <ChartFrame
      title="Execution activity"
      description="Managed executions per period bucket, by requested time."
      actions={
        <Select
          value={chartMetric}
          onValueChange={(value) => setChartMetric(value as ChartMetric)}
        >
          <SelectTrigger size="sm" className="w-36 max-w-full min-w-0" aria-label="Activity chart metric">
            <SelectValue>{chartMetricLabel}</SelectValue>
          </SelectTrigger>
          <SelectContent>
            {CHART_METRICS.map((metric) => (
              <SelectItem key={metric.id} value={metric.id}>
                {metric.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      }
    >
      {!projectsDashboard ? (
        <EmptyAnalytics
          title={projectsResource.error ? "Activity unavailable" : "Loading activity"}
          description={
            projectsResource.error ??
            "Execution activity could not be read for this period."
          }
        />
      ) : !chartHasData ? (
        <EmptyAnalytics
          title="No executions recorded in this period"
          description="Managed executions run from the Projects workspace are recorded here."
        />
      ) : (
        <TimeSeriesChart
          points={chartPoints}
          series={activitySeries}
          kind={chartMetric === "activity" ? "line" : "area"}
          height={220}
          xKey="start"
          valueFormatter={chartMetric === "durationMs" ? formatDuration : formatCount}
          tickFormatter={chartMetric === "durationMs" ? formatDurationTick : undefined}
          ariaLabel={`Execution activity (${chartMetricLabel.toLowerCase()}) over the selected period`}
        />
      )}
    </ChartFrame>
  )

  const outcomesChart = (
    <ChartFrame
      title="Execution outcomes"
      description="Recorded executions by outcome in this period."
      footer={
        <p>
          Denied counts only executions recorded with a denied status; attempts stopped before a
          durable execution context exists are not persisted, so denied is a lower bound and its absence is not
          evidence that nothing was denied.
        </p>
      }
    >
      {!projectsDashboard ? (
        <EmptyAnalytics
          title={projectsResource.error ? "Outcomes unavailable" : "Loading outcomes"}
          description={
            projectsResource.error ?? "Outcome breakdown could not be read for this period."
          }
        />
      ) : (
        <DonutChart
          rows={outcomes
            .filter((outcome) => outcome.count > 0)
            .map((outcome) => ({ id: outcome.id, label: outcome.label, count: outcome.count }))}
          colors={OUTCOME_COLORS}
          centerLabel="executions"
          centerLabelSingular="execution"
          height={220}
          ariaLabel="Executions by recorded outcome"
        />
      )}
    </ChartFrame>
  )

  const outcomeSeriesFields = [
    { id: "completed", label: "Completed" },
    { id: "failed", label: "Failed" },
    { id: "denied", label: "Denied" },
    { id: "cancelled", label: "Cancelled" },
    { id: "timedOut", label: "Timed out", colorKey: "timed-out" },
    { id: "interrupted", label: "Interrupted" },
    { id: "terminated", label: "Terminated" },
    { id: "active", label: "Active (unfinished)" },
    { id: "other", label: "Other" },
  ] as const
  const outcomeSeriesPoints = useMemo(
    () =>
      (projectsDashboard?.outcomeSeries.buckets ?? []).map((bucket) => ({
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
      })),
    [projectsDashboard],
  )
  const outcomeSeries = outcomeSeriesFields.filter((field) =>
    outcomeSeriesPoints.some((point) => point[field.id] > 0),
  )
  const outcomeSeriesChart = (
    <ChartFrame
      title="Outcomes over time"
      description="Recorded executions per period bucket, stacked by outcome. The active segment has no terminal record; it is not verified as running."
    >
      {!projectsDashboard ? (
        <EmptyAnalytics
          title={projectsResource.error ? "Outcome series unavailable" : "Loading outcome series"}
          description={
            projectsResource.error ?? "Per-period outcomes could not be read for this period."
          }
        />
      ) : outcomeSeries.length === 0 ? (
        <EmptyAnalytics
          title="No outcomes recorded in this period"
          description="Managed executions run from the Projects workspace are recorded here."
        />
      ) : (
        <TimeSeriesChart
          points={outcomeSeriesPoints}
          series={outcomeSeries.map((field) => ({
            id: field.id,
            label: field.label,
            color: OUTCOME_COLORS["colorKey" in field ? field.colorKey : field.id],
          }))}
          kind="bar"
          stacked
          height={220}
          xKey="start"
          valueFormatter={formatCount}
          ariaLabel="Recorded executions stacked by outcome over time"
        />
      )}
    </ChartFrame>
  )

  const durationChart = (
    <ChartFrame
      title="Duration distribution"
      description="Finished executions by duration bucket in this period (engine aggregation over the full retained window, not just loaded rows)."
      footer={
        duration && duration.recorded > 0 ? (
          <p>
            Median {duration.medianMs != null ? formatDuration(duration.medianMs) : "—"}
            {duration.p95Ms != null ? ` · p95 ${formatDuration(duration.p95Ms)}` : ""}
            {duration.longestMs != null ? ` · longest ${formatDuration(duration.longestMs)}` : ""}
            {` · ${formatCount(duration.recorded)} timed executions`}
          </p>
        ) : undefined
      }
    >
      {!projectsDashboard ? (
        <EmptyAnalytics
          title={projectsResource.error ? "Durations unavailable" : "Loading durations"}
          description={
            projectsResource.error ?? "Duration distribution could not be read for this period."
          }
        />
      ) : !duration || duration.recorded === 0 ? (
        <EmptyAnalytics
          title="No timed executions recorded"
          description="Durations come from finished managed executions; none finished in this period."
        />
      ) : (
        <DistributionChart
          rows={duration.buckets}
          ariaLabel="Executions by duration bucket"
          emptyTitle="No timed executions recorded"
          emptyDescription="Durations come from finished managed executions; none finished in this period."
          height={200}
        />
      )}
    </ChartFrame>
  )

  const usageChart = (
    <ChartFrame
      title="Project & environment activity"
      description="Recorded executions attributed to projects or environments in this period."
      actions={
        hasEnvironments ? (
          <Select
            value={usageScope}
            onValueChange={(value) => setUsageScope(value as "projects" | "environments")}
          >
            <SelectTrigger size="sm" className="w-40 max-w-full min-w-0" aria-label="Activity grouping">
              <SelectValue>{usageScope === "projects" ? "By project" : "By environment"}</SelectValue>
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="projects">By project</SelectItem>
              <SelectItem value="environments">By environment</SelectItem>
            </SelectContent>
          </Select>
        ) : undefined
      }
    >
      {!projectsDashboard ? (
        <EmptyAnalytics
          title={projectsResource.error ? "Activity unavailable" : "Loading activity"}
          description={
            projectsResource.error ?? "Project activity could not be read for this period."
          }
        />
      ) : (
        <DistributionChart
          rows={activeDistribution}
          ariaLabel={
            usageScope === "projects"
              ? "Executions by project"
              : "Executions by environment"
          }
          emptyTitle="No project activity recorded"
          emptyDescription="No managed executions ran in this period."
          height={200}
        />
      )}
    </ChartFrame>
  )

  const credentialChart = (
    <ChartFrame
      title="Credential usage ranking"
      description="Credentials referenced by managed executions in this period. Values are never shown."
    >
      {!credentialsDashboard ? (
        <EmptyAnalytics
          title={credentialsResource.error ? "Credential usage unavailable" : "Loading credential usage"}
          description={
            credentialsResource.error ??
            "Credential references could not be read for this period."
          }
        />
      ) : (
        <DistributionChart
          rows={credentialRanking}
          ariaLabel="Credential references by credential"
          emptyTitle="No credential references recorded"
          emptyDescription="Credential references are recorded when a managed execution injects credential-backed variables."
          height={200}
        />
      )}
    </ChartFrame>
  )

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-x-clip overflow-y-auto">
      <DashboardHeader
        title="Runtime Activity & Execution Monitor"
        description="Recorded managed executions, credential references, and timeline events for this vault."
        vaultLabel={vaultLabel}
        updatedAt={projectsDashboard?.generatedAt ?? credentialsDashboard?.generatedAt ?? null}
        refreshing={dashboardsLoading || execLoading}
        onRefresh={refreshAll}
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
          options={projectOptions}
          allLabel="All projects"
        />
        <DashboardFilterSelect
          label="Environment"
          value={environmentId}
          onChange={setEnvironmentId}
          options={environmentOptions}
          allLabel="All environments"
          disabled={!projectId || environmentOptions.length === 0}
        />
        <DashboardFilterSelect
          label="Run configuration"
          value={runConfigFilter}
          onChange={setRunConfigFilter}
          options={runConfigurationOptions}
          allLabel="Any configuration"
          disabled={!projectId || runConfigurationOptions.length === 0}
        />
        <DashboardFilterSelect
          label="Agent"
          value={agentFilter}
          onChange={setAgentFilter}
          options={agentOptions}
          allLabel="Any agent"
          disabled={agentOptions.length === 0}
        />
        <div className="grid gap-1">
          <span className="text-xs text-muted-foreground">Export</span>
          <DropdownMenu>
            <DropdownMenuTrigger
              render={
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-8"
                  disabled={filteredExecutions.length === 0}
                  aria-label="Export filtered executions"
                />
              }
            >
              <Download /> Export
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onClick={() => exportFiltered("json")}>
                Execution records (JSON)
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => exportFiltered("csv")}>
                Execution records (CSV)
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => exportFiltered("markdown")}>
                Execution records (Markdown)
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </DashboardHeader>

      <PageBody>
        {anyFiltersActive ? (
          <div className="flex flex-wrap items-center gap-1.5" aria-label="Active filters">
            <span className="text-xs text-muted-foreground">Filters:</span>
            {projectId ? (
              <FilterChip
                label={`Project: ${projects.find((p) => p.id === projectId)?.name ?? shortId(projectId)}`}
                onRemove={() => {
                  setProjectId("")
                  setEnvironmentId("")
                }}
              />
            ) : null}
            {environmentId ? (
              <FilterChip
                label={`Environment: ${environments.find((e) => e.id === environmentId)?.name ?? shortId(environmentId)}`}
                onRemove={() => setEnvironmentId("")}
              />
            ) : null}
            {runConfigFilter ? (
              <FilterChip label={`Run config: ${runConfigurationOptions.find((option) => option.value === runConfigFilter)?.label ?? shortId(runConfigFilter)}`} onRemove={() => setRunConfigFilter("")} />
            ) : null}
            {agentFilter ? (
              <FilterChip
                label={`Agent: ${agentOptions.find((a) => a.value === agentFilter)?.label ?? shortId(agentFilter)}`}
                onRemove={() => setAgentFilter("")}
              />
            ) : null}
            {executableFilter ? <FilterChip label={`Executable: ${executableFilter}`} onRemove={() => setExecutableFilter("")} /> : null}
            {durationFilter ? <FilterChip label={`Duration: ${durationFilter}`} onRemove={() => setDurationFilter("")} /> : null}
            {eventTypeFilter ? <FilterChip label={`Event: ${eventTypeFilter}`} onRemove={() => setEventTypeFilter("")} /> : null}
            {status ? <FilterChip label={`Status: ${status}`} onRemove={() => setStatus("")} /> : null}
            {credentialFilter ? (
              <FilterChip
                label={`Credential: ${credentialOptions.find((c) => c.value === credentialFilter)?.label ?? shortId(credentialFilter)}`}
                onRemove={() => setCredentialFilter("")}
              />
            ) : null}
            {search.trim() ? (
              <FilterChip label={`Search: “${search.trim()}”`} onRemove={() => setSearch("")} />
            ) : null}
            <span className="ml-auto text-xs text-muted-foreground tabular-nums">
              {formatCount(filteredExecutions.length)} execution{filteredExecutions.length === 1 ? "" : "s"} match
            </span>
            <Button type="button" variant="ghost" size="xs" onClick={clearAllFilters}>
              <X className="size-3.5" aria-hidden="true" /> Clear all
            </Button>
          </div>
        ) : null}
        {firstLoadError ? (
          <Alert variant="destructive">
            <AlertTitle>Some usage data could not be loaded</AlertTitle>
            <AlertDescription>{firstLoadError}</AlertDescription>
            <AlertAction>
              <Button type="button" variant="outline" size="sm" onClick={refreshAll}>
                Retry
              </Button>
            </AlertAction>
          </Alert>
        ) : null}

        {noActivityRecorded ? (
          <Empty className="m-0">
            <EmptyHeader>
              <EmptyMedia variant="icon"><Activity /></EmptyMedia>
              <EmptyTitle>No activity recorded yet</EmptyTitle>
              <EmptyDescription>
                Kavrix records managed executions run from the Projects workspace: the executable,
                environments, credential references (identities only, never values), duration, and
                outcome, plus the timeline events each run produces. Nothing has been recorded in
                this vault yet.
              </EmptyDescription>
            </EmptyHeader>
            {onOpenProjects || onOpenCredentials ? (
              <div className="flex flex-wrap justify-center gap-2">
                {onOpenProjects ? (
                  <Button type="button" size="sm" onClick={onOpenProjects}>
                    Open projects workspace
                  </Button>
                ) : null}
                {onOpenCredentials ? (
                  <Button type="button" variant="outline" size="sm" onClick={onOpenCredentials}>
                    Open credentials
                  </Button>
                ) : null}
              </div>
            ) : null}
            <p className="max-w-md text-center text-xs text-muted-foreground">
              Credential reveal and copy are not recorded. Denied attempts rejected before a
              durable execution context exists are not persisted either, so recorded denials are a lower bound.
            </p>
          </Empty>
        ) : (
          <>
            {dashboardsLoading && !projectsDashboard && !credentialsDashboard ? (
              <div className="grid grid-cols-2 gap-2 @sm:grid-cols-4" aria-busy="true">
                {Array.from({ length: 4 }, (_, index) => <Skeleton key={index} className="h-16 w-full" />)}
              </div>
            ) : (
              <MetricSummary
                columns={6}
                metrics={([
                  {
                    id: "executions",
                    label: "Executions",
                    value: projectsDashboard ? formatCount(projectsDashboard.overview.executions) : "unavailable",
                    hint:
                      executionsDelta !== null
                        ? `${executionsDelta > 0 ? "+" : ""}${executionsDelta}% vs previous period`
                        : "managed runs in period",
                    tone: metricsUnavailable ? "attention" : "default",
                  },
                  {
                    id: "completed",
                    label: "Completed",
                    value: metricValue(completedCount),
                    hint: "finished runs",
                    tone: metricsUnavailable ? "attention" : "default",
                  },
                  {
                    id: "failed",
                    label: "Failed",
                    value: metricValue(failedCount),
                    hint: "spawn, timeout, or signal failures",
                    tone: metricsUnavailable ? "attention" : "default",
                  },
                  {
                    id: "denied",
                    label: "Denied",
                    value: overview ? formatCount(overview.denied) : "unavailable",
                    hint: "recorded denials; lower bound",
                    tone: metricsUnavailable ? "attention" : "default",
                  },
                  {
                    id: "injections",
                    label: "Injections",
                    value: overview ? formatCount(overview.deliveries) : "unavailable",
                    hint: "variables delivered to processes",
                    tone: metricsUnavailable ? "attention" : "default",
                  },
                  {
                    id: "unfinished",
                    label: "Unfinished",
                    value: unfinishedCount !== undefined ? formatCount(unfinishedCount) : "unavailable",
                    hint: "no terminal record; liveness unverified",
                    tone: metricsUnavailable ? "attention" : "default",
                  },
                  {
                    id: "references",
                    label: "Credential references",
                    value: credentialsDashboard
                      ? formatCount(credentialsDashboard.overview.recordedReferences)
                      : "unavailable",
                    hint: "in tracked executions",
                    tone: metricsUnavailable ? "attention" : "default",
                  },
                  {
                    id: "active-projects",
                    label: "Active projects",
                    value: activeProjectsCount !== undefined ? formatCount(activeProjectsCount) : "unavailable",
                    hint: "with executions in period",
                    tone: metricsUnavailable ? "attention" : "default",
                  },
                  {
                    id: "agent-identities",
                    label: "Agent identities",
                    value: overview ? formatCount(overview.recordedAgentIdentities) : "unavailable",
                    hint: "distinct recorded agents",
                    tone: metricsUnavailable ? "attention" : "default",
                  },
                  {
                    id: "median-duration",
                    label: "Median duration",
                    value: duration?.medianMs != null ? formatDuration(duration.medianMs) : duration ? "no timed runs" : "unavailable",
                    hint: duration?.p95Ms != null ? `p95 ${formatDuration(duration.p95Ms)}` : "finished executions",
                    tone: metricsUnavailable ? "attention" : "default",
                  },
                  {
                    id: "last-activity",
                    label: "Last activity",
                    value: lastActivity ? formatTimestamp(lastActivity) : metricsUnavailable ? "unavailable" : "none",
                    hint: stats?.firstEventAt && stats.totalExecutions > 0
                      ? `first ${formatTimestamp(stats.firstEventAt)}`
                      : undefined,
                    compact: true,
                    tone: metricsUnavailable ? "attention" : "default",
                  },
                ] as Metric[]).filter((metric) =>
                  metricsExpanded
                    ? true
                    : !["references", "active-projects", "agent-identities", "median-duration", "last-activity"].includes(metric.id),
                )}
              />
            )}
            {!dashboardsLoading || projectsDashboard || credentialsDashboard ? (
              <div className="flex justify-end">
                <Button type="button" variant="ghost" size="sm" aria-expanded={metricsExpanded} onClick={() => setMetricsExpanded((current) => !current)}>
                  {metricsExpanded ? "Fewer metrics" : "More metrics"}
                </Button>
              </div>
            ) : null}

            {findings.length > 0 ? (
              <section aria-label="Needs attention" className="grid gap-2 rounded-surface border p-3">
                <h2 className="flex items-center gap-2 text-sm font-medium">
                  <TriangleAlert className="size-4 text-status-warning" aria-hidden="true" />
                  Needs attention
                  <span className="text-xs font-normal text-muted-foreground tabular-nums">
                    {findings.length} reported by the analytics service
                  </span>
                </h2>
                <ul className="grid gap-1">
                  {findings.slice(0, 5).map((finding) => (
                    <li key={finding.key} className="flex flex-wrap gap-x-2 text-xs">
                      <span className="font-medium">{finding.name}</span>
                      <span className="text-muted-foreground">{finding.detail}</span>
                    </li>
                  ))}
                </ul>
                {findings.length > 5 ? (
                  <p className="text-xs text-muted-foreground">
                    Showing 5 of {findings.length} findings.
                  </p>
                ) : null}
              </section>
            ) : null}

            <div className="flex items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-medium">Runtime analytics</h2>
                <p className="text-xs text-muted-foreground">Compact evidence charts; collapse them to keep execution records dominant.</p>
              </div>
              <Button type="button" variant="outline" size="sm" aria-expanded={analyticsExpanded} onClick={() => setAnalyticsExpanded((current) => !current)}>
                {analyticsExpanded ? "Hide charts" : "Show charts"}
              </Button>
            </div>

            {analyticsExpanded ? (
            <div className="grid gap-4 @min-[62rem]:grid-cols-2">
              {mode === "credentials" ? (
                <>
                  {credentialChart}
                  {executionChart}
                  {outcomeSeriesChart}
                  {outcomesChart}
                  {durationChart}
                  {usageChart}
                </>
              ) : (
                <>
                  {executionChart}
                  {outcomeSeriesChart}
                  {outcomesChart}
                  {durationChart}
                  {usageChart}
                  {credentialChart}
                </>
              )}
            </div>
            ) : null}

            <ChartFrame
              title="Activity explorer"
              description="Recorded executions and timeline events. Details open on demand and never expose credential values."
              footer={
                retention ? (
                  <p>
                    Retention in this vault: {formatCount(retention.retainedExecutions)} of{" "}
                    {formatCount(retention.maxExecutions)} executions and{" "}
                    {formatCount(retention.retainedEvents)} of {formatCount(retention.maxEvents)}{" "}
                    events retained; oldest records roll off first. Events carry project and
                    execution linkage; environment snapshots live on each execution.
                  </p>
                ) : undefined
              }
            >
              <Tabs
                value={view}
                onValueChange={(value) => setView(value as ExplorerView)}
                className="gap-3"
              >
                <div className="flex flex-wrap items-end gap-2">
                  <TabsList variant="line" aria-label="Activity views" className="max-w-full overflow-x-auto">
                    {EXPLORER_VIEWS.map((entry) => (
                      <TabsTrigger key={entry.id} value={entry.id}>
                        {entry.label}
                      </TabsTrigger>
                    ))}
                  </TabsList>
                  <div className="flex-1" />
                  {view === "executions" ? (
                    <>
                      <Select
                        value={status || "all"}
                        onValueChange={(value) => setStatus(!value || value === "all" ? "" : value)}
                      >
                        <SelectTrigger size="sm" className="w-44 max-w-full min-w-0" aria-label="Filter by status">
                          <SelectValue>{status || "Any status"}</SelectValue>
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="all">Any status</SelectItem>
                          {statusOptions.map((option) => (
                            <SelectItem key={option} value={option}>
                              {option}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                      <Select
                        value={executableFilter || "all"}
                        onValueChange={(value) => setExecutableFilter(!value || value === "all" ? "" : value)}
                        disabled={executableOptions.length === 0}
                      >
                        <SelectTrigger size="sm" className="w-40 max-w-full min-w-0" aria-label="Filter by executable">
                          <SelectValue>{executableFilter || "Any executable"}</SelectValue>
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="all">Any executable</SelectItem>
                          {executableOptions.map((option) => (
                            <SelectItem key={option.value} value={option.value}>{option.label}</SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                      <Select value={durationFilter || "all"} onValueChange={(value) => setDurationFilter(!value || value === "all" ? "" : value)}>
                        <SelectTrigger size="sm" className="w-36 max-w-full min-w-0" aria-label="Filter by duration">
                          <SelectValue>{durationFilter || "Any duration"}</SelectValue>
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="all">Any duration</SelectItem>
                          <SelectItem value="under-1s">Under 1s</SelectItem>
                          <SelectItem value="1-10s">1–10s</SelectItem>
                          <SelectItem value="10-60s">10–60s</SelectItem>
                          <SelectItem value="over-60s">Over 60s</SelectItem>
                        </SelectContent>
                      </Select>
                      <div className="relative w-56 max-w-full">
                        <Search className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                        <Input
                          aria-label="Search executions"
                          placeholder="Search executable, project, environment…"
                          className="pl-7 text-xs"
                          value={search}
                          onChange={(event) => setSearch(event.target.value)}
                        />
                      </div>
                    </>
                  ) : null}
                  {view === "events" ? (
                    <>
                    <Select
                      value={eventTypeFilter || "all"}
                      onValueChange={(value) => setEventTypeFilter(!value || value === "all" ? "" : value)}
                    >
                      <SelectTrigger size="sm" className="w-48 max-w-full min-w-0" aria-label="Filter events by type">
                        <SelectValue>{eventTypeFilter || "All event types"}</SelectValue>
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All event types</SelectItem>
                        {ENGINE_EVENT_TYPES.map((eventType) => (
                          <SelectItem key={eventType} value={eventType}>{eventType}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Select
                      value={credentialFilter || "all"}
                      onValueChange={(value) =>
                        setCredentialFilter(!value || value === "all" ? "" : value)
                      }
                      disabled={credentialOptions.length === 0}
                    >
                      <SelectTrigger size="sm" className="w-44 max-w-full min-w-0" aria-label="Filter events by credential">
                        <SelectValue>
                          {credentialFilter
                            ? (credentialOptions.find((option) => option.value === credentialFilter)?.label ??
                              "Selected credential")
                            : "All credentials"}
                        </SelectValue>
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All credentials</SelectItem>
                        {credentialOptions.map((option) => (
                          <SelectItem key={option.value} value={option.value}>
                            {option.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    </>
                  ) : null}
                  {view === "executions" ? (
                    <DropdownMenu>
                      <DropdownMenuTrigger
                        render={
                          <Button type="button" variant="outline" size="sm" aria-label="Choose explorer columns" />
                        }
                      >
                        <SlidersHorizontal /> Columns
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end" className="w-52">
                        <DropdownMenuCheckboxItem
                          checked={visibleColumns.has("started")}
                          onCheckedChange={() => toggleColumn("started")}
                        >
                          Started
                        </DropdownMenuCheckboxItem>
                        <DropdownMenuCheckboxItem
                          checked={visibleColumns.has("runConfiguration")}
                          onCheckedChange={() => toggleColumn("runConfiguration")}
                        >
                          Run configuration
                        </DropdownMenuCheckboxItem>
                        <DropdownMenuCheckboxItem
                          checked={visibleColumns.has("agent")}
                          onCheckedChange={() => toggleColumn("agent")}
                        >
                          Agent
                        </DropdownMenuCheckboxItem>
                        <DropdownMenuCheckboxItem
                          checked={visibleColumns.has("injections")}
                          onCheckedChange={() => toggleColumn("injections")}
                        >
                          Injections
                        </DropdownMenuCheckboxItem>
                        <DropdownMenuCheckboxItem
                          checked={visibleColumns.has("source")}
                          onCheckedChange={() => toggleColumn("source")}
                        >
                          Source
                        </DropdownMenuCheckboxItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  ) : null}
                  {anyFiltersActive ? (
                    <Button type="button" variant="ghost" size="sm" onClick={clearAllFilters}>
                      <X className="size-3.5" aria-hidden="true" /> Clear filters
                    </Button>
                  ) : null}
                </div>

                <TabsContent value="executions" className="mt-0">
                  {execLoading && executions.length === 0 ? (
                    <div className="grid gap-2" aria-busy="true">
                      {Array.from({ length: 5 }, (_, index) => <Skeleton key={index} className="h-9 w-full" />)}
                    </div>
                  ) : execError && executions.length === 0 ? (
                    <Empty className="m-0">
                      <EmptyHeader>
                        <EmptyMedia variant="icon"><Activity /></EmptyMedia>
                        <EmptyTitle>Executions could not be loaded</EmptyTitle>
                        <EmptyDescription>
                          The backend did not return usage records. Retry when the service is available.
                        </EmptyDescription>
                      </EmptyHeader>
                      <Button type="button" variant="outline" size="sm" onClick={refreshAll}>
                        Retry
                      </Button>
                    </Empty>
                  ) : executions.length === 0 ? (
                    <Empty className="m-0">
                      <EmptyHeader>
                        <EmptyTitle>No executions match the current period and filters</EmptyTitle>
                        <EmptyDescription>
                          Adjust the period or filters, or clear them to see recorded runs.
                        </EmptyDescription>
                      </EmptyHeader>
                      {anyFiltersActive ? (
                        <Button type="button" variant="outline" size="sm" onClick={clearAllFilters}>
                          Clear filters
                        </Button>
                      ) : null}
                    </Empty>
                  ) : filteredExecutions.length === 0 ? (
                    <Empty className="m-0">
                      <EmptyHeader>
                        <EmptyTitle>No executions match the filters</EmptyTitle>
                        <EmptyDescription>Adjust or clear the filters to see recorded runs.</EmptyDescription>
                      </EmptyHeader>
                      <Button type="button" variant="outline" size="sm" onClick={clearAllFilters}>
                        Clear filters
                      </Button>
                    </Empty>
                  ) : (
                    <div className="grid gap-2">
                      <Table wide stickyHeader>
                        <TableHeader>
                          <TableRow>
                            <TableHead>ID</TableHead>
                            <TableHead
                              aria-sort={
                                sortKey === "requestedAt"
                                  ? sortDir === "asc"
                                    ? "ascending"
                                    : "descending"
                                  : undefined
                              }
                            >
                              {sortHeader("Requested", "requestedAt")}
                            </TableHead>
                            {visibleColumns.has("started") ? <TableHead>Started</TableHead> : null}
                            <TableHead
                              aria-sort={
                                sortKey === "projectName"
                                  ? sortDir === "asc"
                                    ? "ascending"
                                    : "descending"
                                  : undefined
                              }
                            >
                              {sortHeader("Project", "projectName")}
                            </TableHead>
                            <TableHead
                              aria-sort={
                                sortKey === "executable"
                                  ? sortDir === "asc"
                                    ? "ascending"
                                    : "descending"
                                  : undefined
                              }
                            >
                              {sortHeader("Executable", "executable")}
                            </TableHead>
                            <TableHead
                              aria-sort={
                                sortKey === "status"
                                  ? sortDir === "asc"
                                    ? "ascending"
                                    : "descending"
                                  : undefined
                              }
                            >
                              {sortHeader("Status", "status")}
                            </TableHead>
                            <TableHead
                              className="text-right"
                              aria-sort={
                                sortKey === "durationMs"
                                  ? sortDir === "asc"
                                    ? "ascending"
                                    : "descending"
                                  : undefined
                              }
                            >
                              <span className="inline-flex [&>button]:flex-row-reverse">
                                {sortHeader("Duration", "durationMs")}
                              </span>
                            </TableHead>
                            {visibleColumns.has("runConfiguration") ? (
                              <TableHead>Run configuration</TableHead>
                            ) : null}
                            {visibleColumns.has("agent") ? <TableHead>Agent</TableHead> : null}
                            {visibleColumns.has("injections") ? <TableHead className="text-right">Injections</TableHead> : null}
                            {visibleColumns.has("source") ? <TableHead>Source</TableHead> : null}
                            <TableHead className="text-right">Exit</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {pagedExecutions.map((execution) => (
                            <TableRow key={execution.id}>
                              <TableCell>
                                <span
                                  className="font-mono text-xs text-muted-foreground"
                                  title={execution.id}
                                >
                                  {shortId(execution.id)}
                                </span>
                              </TableCell>
                              <TableCell className="max-w-40 font-technical text-xs text-muted-foreground tabular-nums">
                                <span className="block truncate" title={formatTimestamp(execution.requestedAt)}>
                                  {formatTimestamp(execution.requestedAt)}
                                </span>
                              </TableCell>
                              {visibleColumns.has("started") ? (
                                <TableCell className="max-w-40 font-technical text-xs text-muted-foreground tabular-nums">
                                  <span
                                    className="block truncate"
                                    title={execution.startedAt ? formatTimestamp(execution.startedAt) : undefined}
                                  >
                                    {execution.startedAt ? formatTimestamp(execution.startedAt) : "—"}
                                  </span>
                                </TableCell>
                              ) : null}
                              <TableCell>
                                <div className="max-w-48">
                                  <div className="truncate font-medium" title={execution.projectName}>
                                    {execution.projectName}
                                  </div>
                                  <div
                                    className="truncate text-xs text-muted-foreground"
                                    title={execution.environmentNames.join(", ") || "no environment"}
                                  >
                                    {execution.environmentNames.join(", ") || "no environment"}
                                  </div>
                                </div>
                              </TableCell>
                              <TableCell>
                                <div className="max-w-64">
                                  <Button
                                    type="button"
                                    variant="link"
                                    size="sm"
                                    className="h-auto max-w-full min-w-0 justify-start truncate p-0 text-left font-mono text-xs"
                                    aria-label={`Open execution details for ${execution.executable}`}
                                    onClick={() => setSelectedExecution(execution.id)}
                                  >
                                    {execution.executable}
                                  </Button>
                                </div>
                              </TableCell>
                              <TableCell>
                                <Badge variant={executionStatusVariant(execution.status)}>
                                  {execution.status}
                                </Badge>
                              </TableCell>
                              <TableCell className="text-right text-xs tabular-nums">
                                {execution.durationMs !== undefined ? `${execution.durationMs} ms` : "—"}
                              </TableCell>
                              {visibleColumns.has("runConfiguration") ? (
                                <TableCell>
                                  {execution.runConfigurationId ? (
                                    <span
                                      className="font-mono text-xs text-muted-foreground"
                                      title={execution.runConfigurationId}
                                    >
                                      {runConfigurationLabel(execution)}
                                    </span>
                                  ) : (
                                    <span className="text-xs text-muted-foreground">Ad-hoc</span>
                                  )}
                                </TableCell>
                              ) : null}
                              {visibleColumns.has("agent") ? (
                                <TableCell className="text-xs text-muted-foreground">
                                  {execution.agentId ?? "—"}
                                </TableCell>
                              ) : null}
                              {visibleColumns.has("injections") ? (
                                <TableCell className="text-right text-xs tabular-nums" title={`${execution.authorizedVariableCount ?? 0} authorized, ${execution.credentialReferenceCount ?? 0} credential references`}>
                                  {execution.deliveredVariableCount ?? "—"}
                                </TableCell>
                              ) : null}
                              {visibleColumns.has("source") ? (
                                <TableCell className="text-xs text-muted-foreground">
                                  {execution.requestSource ?? "—"}
                                </TableCell>
                              ) : null}
                              <TableCell className="text-right text-xs tabular-nums">
                                {execution.exitCode ?? "—"}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                      {sortedExecutions.length > PAGE_SIZE ? (
                        <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                          <span className="tabular-nums">
                            Page {currentPage + 1} of {totalPages} · {sortedExecutions.length} executions
                          </span>
                          <div className="flex gap-1">
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              disabled={currentPage === 0}
                              onClick={() => setPage((current) => Math.max(0, current - 1))}
                            >
                              Previous
                            </Button>
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              disabled={currentPage >= totalPages - 1}
                              onClick={() =>
                                setPage((current) => Math.min(totalPages - 1, current + 1))
                              }
                            >
                              Next
                            </Button>
                          </div>
                        </div>
                      ) : (
                        <p className="text-xs text-muted-foreground tabular-nums">
                          {sortedExecutions.length} executions
                        </p>
                      )}
                    </div>
                  )}
                </TabsContent>

                <TabsContent value="running" className="mt-0">
                  <div className="grid gap-3">
                    <p className="max-w-prose text-xs text-muted-foreground">
                      Records without a terminal outcome. Kavrix does not verify process liveness
                      for stored executions, so nothing here is presented as a confirmed running
                      process — records older than the engine staleness bound are marked{" "}
                      <span className="font-medium text-foreground">stale</span>. There are no stop or
                      restart controls for recorded executions.
                    </p>
                    {!projectsDashboard && executions.every((e) => !ACTIVE_STATUSES.has(e.status)) ? (
                      <Empty className="m-0">
                        <EmptyHeader>
                          <EmptyTitle>No unfinished executions recorded</EmptyTitle>
                          <EmptyDescription>
                            Every loaded execution reached a terminal outcome, or the engine has not
                            returned activity for this period yet.
                          </EmptyDescription>
                        </EmptyHeader>
                      </Empty>
                    ) : (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>Recorded status</TableHead>
                            <TableHead>Project</TableHead>
                            <TableHead>Executable</TableHead>
                            <TableHead>Started</TableHead>
                            <TableHead className="text-right">Age</TableHead>
                            <TableHead>Freshness</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {(projectsDashboard?.active ?? []).map((row) => (
                            <TableRow key={row.executionId}>
                              <TableCell>
                                <Badge variant={executionStatusVariant(row.status)}>{row.status}</Badge>
                              </TableCell>
                              <TableCell>
                                <div className="max-w-48">
                                  <div className="truncate font-medium" title={row.projectName}>
                                    {row.projectName}
                                  </div>
                                  <div
                                    className="truncate text-xs text-muted-foreground"
                                    title={row.environmentNames.join(", ") || "no environment"}
                                  >
                                    {row.environmentNames.join(", ") || "no environment"}
                                  </div>
                                </div>
                              </TableCell>
                              <TableCell>
                                <div className="max-w-64">
                                  <Button
                                    type="button"
                                    variant="link"
                                    size="sm"
                                    className="h-auto max-w-full min-w-0 justify-start truncate p-0 text-left font-mono text-xs"
                                    aria-label={`Open execution details for ${row.executable}`}
                                    onClick={() => setSelectedExecution(row.executionId)}
                                  >
                                    {row.executable}
                                  </Button>
                                </div>
                              </TableCell>
                              <TableCell className="max-w-40 font-technical text-xs text-muted-foreground tabular-nums">
                                <span className="block truncate" title={formatTimestamp(row.startedAt ?? row.requestedAt)}>
                                  {formatTimestamp(row.startedAt ?? row.requestedAt)}
                                </span>
                              </TableCell>
                              <TableCell className="text-right text-xs tabular-nums">
                                {formatDuration(row.ageMs)}
                              </TableCell>
                              <TableCell>
                                {row.stale ? (
                                  <Badge variant="outline">stale — unverified</Badge>
                                ) : (
                                  <Badge variant="secondary">within bound — unverified</Badge>
                                )}
                              </TableCell>
                            </TableRow>
                          ))}
                          {!projectsDashboard
                            ? executions
                                .filter((execution) => ACTIVE_STATUSES.has(execution.status))
                                .map((execution) => (
                                  <TableRow key={execution.id}>
                                    <TableCell>
                                      <Badge variant={executionStatusVariant(execution.status)}>
                                        {execution.status}
                                      </Badge>
                                    </TableCell>
                                    <TableCell>
                                      <div className="max-w-48">
                                        <div className="truncate font-medium" title={execution.projectName}>
                                          {execution.projectName}
                                        </div>
                                        <div
                                          className="truncate text-xs text-muted-foreground"
                                          title={execution.environmentNames.join(", ") || "no environment"}
                                        >
                                          {execution.environmentNames.join(", ") || "no environment"}
                                        </div>
                                      </div>
                                    </TableCell>
                                    <TableCell>
                                      <div className="max-w-64">
                                        <Button
                                          type="button"
                                          variant="link"
                                          size="sm"
                                          className="h-auto max-w-full min-w-0 justify-start truncate p-0 text-left font-mono text-xs"
                                          aria-label={`Open execution details for ${execution.executable}`}
                                          onClick={() => setSelectedExecution(execution.id)}
                                        >
                                          {execution.executable}
                                        </Button>
                                      </div>
                                    </TableCell>
                                    <TableCell className="max-w-40 font-technical text-xs text-muted-foreground tabular-nums">
                                      <span
                                        className="block truncate"
                                        title={formatTimestamp(execution.startedAt ?? execution.requestedAt)}
                                      >
                                        {formatTimestamp(execution.startedAt ?? execution.requestedAt)}
                                      </span>
                                    </TableCell>
                                    <TableCell className="text-right text-xs tabular-nums">—</TableCell>
                                    <TableCell>
                                      <Badge variant="outline">unverified</Badge>
                                    </TableCell>
                                  </TableRow>
                                ))
                            : null}
                        </TableBody>
                      </Table>
                    )}
                    {projectsDashboard && projectsDashboard.active.length === 0 ? (
                      <p className="text-xs text-muted-foreground">
                        No unfinished executions in this period. A record reaching this view means it
                        has not recorded a terminal outcome; it is not proof a process is alive.
                      </p>
                    ) : null}
                  </div>
                </TabsContent>

                <TabsContent value="events" className="mt-0">
                  {eventsLoading ? (
                    <div className="grid gap-2" aria-busy="true">
                      {Array.from({ length: 5 }, (_, index) => <Skeleton key={index} className="h-9 w-full" />)}
                    </div>
                  ) : eventsError && events.length === 0 ? (
                    <Empty className="m-0">
                      <EmptyHeader>
                        <EmptyTitle>Events could not be loaded</EmptyTitle>
                        <EmptyDescription>{eventsError}</EmptyDescription>
                      </EmptyHeader>
                      <Button type="button" variant="outline" size="sm" onClick={refreshAll}>
                        Retry
                      </Button>
                    </Empty>
                  ) : eventsLoaded && events.length === 0 ? (
                    <Empty className="m-0">
                      <EmptyHeader>
                        <EmptyTitle>No events match the current period and filters</EmptyTitle>
                        <EmptyDescription>
                          Timeline events are recorded for each managed execution. Adjust the
                          period or filters to see them.
                        </EmptyDescription>
                      </EmptyHeader>
                      {anyFiltersActive ? (
                        <Button type="button" variant="outline" size="sm" onClick={clearAllFilters}>
                          Clear filters
                        </Button>
                      ) : null}
                    </Empty>
                  ) : (
                    <div className="grid gap-2">
                      {eventsError ? (
                        <Alert variant="destructive">
                          <AlertDescription>{eventsError}</AlertDescription>
                          <AlertAction>
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              disabled={eventsLoadingMore}
                              onClick={() => void loadMoreEvents()}
                            >
                              Retry
                            </Button>
                          </AlertAction>
                        </Alert>
                      ) : null}
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>Time</TableHead>
                            <TableHead>Event</TableHead>
                            <TableHead>Status</TableHead>
                            <TableHead>Project</TableHead>
                            <TableHead>Execution</TableHead>
                            <TableHead>Credential</TableHead>
                            <TableHead>Agent</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {events.map((event) => (
                            <TableRow key={event.id}>
                              <TableCell className="max-w-40 font-technical text-xs text-muted-foreground tabular-nums">
                                <span className="block truncate" title={formatTimestamp(event.timestamp)}>
                                  {formatTimestamp(event.timestamp)}
                                </span>
                              </TableCell>
                              <TableCell className="max-w-48 font-medium">
                                <span className="block truncate" title={event.eventType}>
                                  {event.eventType}
                                </span>
                              </TableCell>
                              <TableCell>
                                <Badge variant={recordedOutcomeVariant(event.status)}>
                                  {event.status}
                                </Badge>
                              </TableCell>
                              <TableCell>
                                {event.projectId
                                  ? (projects.find((project) => project.id === event.projectId)?.name ??
                                    shortId(event.projectId))
                                  : "—"}
                              </TableCell>
                              <TableCell>
                                {event.executionId ? (
                                  <Button
                                    type="button"
                                    variant="link"
                                    size="sm"
                                    className="h-auto p-0 font-mono text-xs"
                                    aria-label={`Open execution details for event ${event.eventType}`}
                                    onClick={() => setSelectedExecution(event.executionId ?? null)}
                                  >
                                    {shortId(event.executionId)}
                                  </Button>
                                ) : (
                                  "—"
                                )}
                              </TableCell>
                              <TableCell>
                                {event.credentialId ? (
                                  <span title={event.credentialId} className="font-mono text-xs">
                                    {shortId(event.credentialId)}
                                  </span>
                                ) : (
                                  "—"
                                )}
                              </TableCell>
                              <TableCell>{event.agentId ?? "Not recorded"}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                      {eventsCursor ? (
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs text-muted-foreground tabular-nums">
                            {events.length} events loaded
                          </span>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={eventsLoadingMore}
                            onClick={() => void loadMoreEvents()}
                          >
                            {eventsLoadingMore ? "Loading…" : "Load more events"}
                          </Button>
                        </div>
                      ) : (
                        <p className="text-xs text-muted-foreground tabular-nums">
                          {events.length} events
                        </p>
                      )}
                    </div>
                  )}
                </TabsContent>

                <TabsContent value="credentials" className="mt-0">
                  {!credentialsDashboard ? (
                    <EmptyAnalytics
                      title={credentialsResource.error ? "Credential access unavailable" : "Loading credential access"}
                      description={
                        credentialsResource.error ??
                        "Recorded credential access could not be read for this period."
                      }
                    />
                  ) : credentialAccessRows.length === 0 ? (
                    <EmptyAnalytics
                      title="No credential access recorded"
                      description="Managed executions record the credential references they used. Reveal and copy operations are not recorded, so they cannot appear here."
                    />
                  ) : (
                    <Table wide>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Time</TableHead>
                          <TableHead>Credential</TableHead>
                          <TableHead>Operation</TableHead>
                          <TableHead>Source</TableHead>
                          <TableHead>Result</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {credentialAccessRows.map((row, index) => (
                          <TableRow key={`${row.timestamp}-${row.credentialId ?? "none"}-${index}`}>
                            <TableCell className="max-w-40 font-technical text-xs text-muted-foreground tabular-nums">
                              <span className="block truncate" title={formatTimestamp(row.timestamp)}>
                                {formatTimestamp(row.timestamp)}
                              </span>
                            </TableCell>
                            <TableCell>
                              {row.credentialName ??
                                (row.credentialId ? shortId(row.credentialId) : "—")}
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline">{row.operation}</Badge>
                            </TableCell>
                            <TableCell>{row.source}</TableCell>
                            <TableCell>
                              <Badge variant={recordedOutcomeVariant(row.result)}>
                                {row.result}
                              </Badge>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </TabsContent>

                <TabsContent value="agents" className="mt-0">
                  {!projectsDashboard ? (
                    <EmptyAnalytics
                      title={projectsResource.error ? "Agent activity unavailable" : "Loading agent activity"}
                      description={
                        projectsResource.error ??
                        "Agent activity could not be read for this period."
                      }
                    />
                  ) : recordedAgents.length === 0 ? (
                    <EmptyAnalytics
                      title="No agent-attributed executions recorded"
                      description="Agent-attributed execution is not recorded. Managed executions run as your local user and Kavrix does not assert an agent identity for them, so there is no per-agent activity to chart."
                    />
                  ) : (
                    <div className="grid gap-3">
                      <DistributionChart
                        rows={recordedAgents.map((agent) => ({
                          id: agent.agentId ?? agent.label,
                          label: agent.label,
                          count: agent.executions,
                        }))}
                        ariaLabel="Executions by recorded agent identity"
                        emptyTitle="No agent-attributed executions recorded"
                        emptyDescription="Agent-attributed execution is not recorded for these runs."
                        height={180}
                      />
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>Agent</TableHead>
                            <TableHead className="text-right">Executions</TableHead>
                            <TableHead className="text-right">Deliveries</TableHead>
                            <TableHead className="text-right">Denied</TableHead>
                            <TableHead>Last activity</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {recordedAgents.map((agent) => (
                            <TableRow key={agent.agentId ?? agent.label}>
                              <TableCell className="font-medium">{agent.label}</TableCell>
                              <TableCell className="text-right tabular-nums">{agent.executions}</TableCell>
                              <TableCell className="text-right tabular-nums">{agent.deliveries}</TableCell>
                              <TableCell className="text-right tabular-nums">{agent.denied}</TableCell>
                              <TableCell className="text-xs text-muted-foreground">
                                {agent.lastRecordedAt ? formatTimestamp(agent.lastRecordedAt) : "—"}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>
                  )}
                </TabsContent>

                <TabsContent value="policy" className="mt-0">
                  <div className="grid gap-3">
                    <p className="max-w-prose text-xs text-muted-foreground">
                      Authorization is enforced inside the engine before a credential is revealed or
                      injected. Executions that reach a recorded denied outcome are counted in the
                      Denied metric and the outcomes charts; attempts rejected before a durable
                      execution context exists are not persisted, so those counts are a lower bound.
                      Per-decision policy traces are not stored on execution records.
                    </p>
                    {projectsDashboard && projectsDashboard.policyDenials.length > 0 ? (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>Denied group</TableHead>
                            <TableHead className="text-right">Recorded denials</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {projectsDashboard.policyDenials.map((group) => (
                            <TableRow key={group.id}>
                              <TableCell className="font-medium">{group.label}</TableCell>
                              <TableCell className="text-right tabular-nums">{group.denied}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    ) : (
                      <EmptyAnalytics
                        title="No recorded policy denials in this period"
                        description="Recorded denied executions would be listed here. Attempts rejected before a durable execution context exists are not persisted, so an empty list is not proof that nothing was denied."
                      />
                    )}
                  </div>
                </TabsContent>
              </Tabs>
            </ChartFrame>
          </>
        )}
      </PageBody>

      <ExecutionDetailSheet
        executionId={selectedExecution}
        service={service}
        onOpenChange={(open) => !open && setSelectedExecution(null)}
        onOpenProject={onOpenProject}
      />
    </div>
  )
}
