import { useEffect, useMemo, useState } from "react"
import { Activity, RefreshCw, Search } from "lucide-react"

import { PageBody, PageHeader } from "@/components/layout/page"
import { Toolbar } from "@/components/layout/section"
import { MetricSummary } from "@/components/layout/metric-summary"
import { formatTimestamp } from "@/lib/format"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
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
  DataTable,
  DataTableContent,
  DataTablePagination,
  type ColumnDef,
} from "@/components/ui/advanced-data-table"
import type { EnvironmentSummary, ProjectSummary, UsageExecution, UsageStats } from "../service"
import type { ProjectsService } from "../service"
import { ExecutionDetailSheet } from "../components/ExecutionDetailSheet"
import { executionStatusVariant } from "@/lib/execution-status"

const PAGE_SIZE = 10

/**
 * Global usage workspace backed entirely by real usage/execution records.
 * Project/environment/agent filters are sent to the service; status and text
 * filtering apply to the fetched rows. Nothing is counted or rendered that the
 * backend did not return.
 */
export function UsageScreen({
  service,
  initialProjectId,
  onOpenProject,
}: {
  service: ProjectsService
  /** Pre-filters the investigation when it is opened from a project. */
  initialProjectId?: string
  /** Opens the project that owns a selected execution. */
  onOpenProject?: (projectName: string) => void
}) {
  const [stats, setStats] = useState<UsageStats | null>(null)
  const [statsLoading, setStatsLoading] = useState(true)
  const [projects, setProjects] = useState<ProjectSummary[]>([])
  const [environments, setEnvironments] = useState<EnvironmentSummary[]>([])
  const [projectId, setProjectId] = useState(initialProjectId ?? "")
  const [environmentId, setEnvironmentId] = useState("")
  const [status, setStatus] = useState("")
  const [agentInput, setAgentInput] = useState("")
  const [agentId, setAgentId] = useState("")
  const [search, setSearch] = useState("")
  // Relative window in hours; "any" keeps every recorded execution.
  const [timeRange, setTimeRange] = useState("any")
  const [executions, setExecutions] = useState<UsageExecution[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [selectedExecution, setSelectedExecution] = useState<string | null>(null)
  const [refreshNonce, setRefreshNonce] = useState(0)

  useEffect(() => {
    const timeout = window.setTimeout(() => setAgentId(agentInput.trim()), 300)
    return () => window.clearTimeout(timeout)
  }, [agentInput])

  useEffect(() => {
    let cancelled = false
    ;(async () => {
      setStatsLoading(true)
      try {
        const [nextStats, nextProjects] = await Promise.all([service.usageStats(), service.listProjects()])
        if (cancelled) return
        setStats(nextStats)
        setProjects(nextProjects)
        setError(null)
      } catch (cause) {
        if (!cancelled) {
          setStats(null)
          setError(cause instanceof Error ? cause.message : "Usage statistics could not be loaded.")
        }
      } finally {
        if (!cancelled) setStatsLoading(false)
      }
    })()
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

  useEffect(() => {
    let cancelled = false
    ;(async () => {
      setLoading(true)
      try {
        const rows = await service.listExecutions({
          projectId: projectId || undefined,
          environmentId: environmentId || undefined,
          agentId: agentId || undefined,
        })
        if (!cancelled) {
          setExecutions(rows)
          setError(null)
        }
      } catch (cause) {
        if (!cancelled) {
          setExecutions([])
          setError(cause instanceof Error ? cause.message : "Executions could not be loaded.")
        }
      } finally {
        if (!cancelled) setLoading(false)
      }
    })()
    return () => { cancelled = true }
  }, [service, projectId, environmentId, agentId, refreshNonce])

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase()
    const cutoff = timeRange === "any" ? 0 : Date.now() - Number(timeRange) * 60 * 60 * 1000
    return executions.filter((execution) => {
      if (status && execution.status !== status) return false
      if (cutoff > 0 && Date.parse(execution.requestedAt) < cutoff) return false
      if (!needle) return true
      return [execution.executable, execution.projectName, ...execution.environmentNames]
        .join(" ")
        .toLowerCase()
        .includes(needle)
    })
  }, [executions, status, search, timeRange])

  const statusOptions = useMemo(() => {
    if (stats) return stats.byStatus.map((item) => item.id)
    return [...new Set(executions.map((item) => item.status))].sort()
  }, [stats, executions])
  const activeFilters = Boolean(projectId || environmentId || status || agentId || search.trim() || timeRange !== "any")
  const columns = useMemo<ColumnDef<UsageExecution>[]>(
    () => [
      {
        id: "requested",
        header: "Requested",
        accessorKey: "requestedAt",
        sortable: true,
        cell: ({ value }) => (
          <span className="font-technical text-xs whitespace-nowrap text-muted-foreground tabular-nums">{formatTimestamp(String(value))}</span>
        ),
      },
      {
        id: "resource",
        header: "Resource",
        accessorFn: (execution) => `${execution.projectName} ${execution.environmentNames.join(", ")}`,
        sortable: true,
        cell: ({ row }) => (
          <div className="max-w-48">
            <div className="truncate text-control font-medium" title={row.projectName}>{row.projectName}</div>
            <div className="truncate text-xs text-muted-foreground" title={row.environmentNames.join(", ") || "no environment"}>
              {row.environmentNames.join(", ") || "no environment"}
            </div>
          </div>
        ),
      },
      {
        id: "operation",
        header: "Operation",
        accessorKey: "executable",
        sortable: true,
        cell: ({ row }) => (
          <div className="max-w-64">
            <Button
              type="button"
              variant="link"
              size="sm"
              className="h-auto max-w-full min-w-0 justify-start truncate p-0 text-left font-mono text-xs"
              aria-label={`Open execution details for ${row.executable}`}
              onClick={() => setSelectedExecution(row.id)}
            >
              {row.executable}
            </Button>
          </div>
        ),
      },
      {
        id: "status",
        header: "Status",
        accessorKey: "status",
        sortable: true,
        cell: ({ value }) => <Badge variant={executionStatusVariant(String(value))}>{String(value)}</Badge>,
      },
      {
        id: "duration",
        header: "Duration",
        accessorKey: "durationMs",
        sortable: true,
        align: "right",
        cell: ({ value }) => (
          <span className="text-xs tabular-nums">{typeof value === "number" ? `${value} ms` : "—"}</span>
        ),
      },
      {
        id: "exit",
        header: "Exit",
        accessorKey: "exitCode",
        sortable: true,
        align: "right",
        cell: ({ value }) => <span className="text-xs tabular-nums">{value ?? "—"}</span>,
      },
    ],
    [],
  )

  function clearFilters() {
    setProjectId("")
    setEnvironmentId("")
    setStatus("")
    setAgentInput("")
    setSearch("")
    setTimeRange("any")
  }

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-x-clip overflow-y-auto">
      <PageHeader>
        <div className="min-w-0 flex-1">
          <h1 className="text-page-title font-semibold tracking-tight text-balance">Usage</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Authenticated, secret-free execution evidence from this vault.
          </p>
        </div>
        <div className="flex-1" />
        <Button type="button" variant="outline" size="sm" onClick={() => setRefreshNonce((value) => value + 1)}>
          <RefreshCw /> Refresh
        </Button>
      </PageHeader>

      <PageBody className="flex-none">
        {statsLoading ? (
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4" aria-busy="true">
            {Array.from({ length: 4 }, (_, index) => <Skeleton key={index} className="h-16 w-full" />)}
          </div>
        ) : (
          <MetricSummary
            columns={4}
            metrics={[
              {
                id: "executions",
                label: "Executions",
                value: stats ? String(stats.totalExecutions) : "unavailable",
                hint: stats ? "managed runs recorded" : "statistics failed to load",
                tone: stats ? "default" : "attention",
              },
              {
                id: "events",
                label: "Events",
                value: stats ? String(stats.totalEvents) : "unavailable",
                hint: stats ? "events in the timeline" : undefined,
                tone: stats ? "default" : "attention",
              },
              {
                id: "tracked-projects",
                label: "Tracked projects",
                value: stats ? String(stats.byProject.length) : "unavailable",
                hint: stats ? "projects with recorded usage" : undefined,
                tone: stats ? "default" : "attention",
              },
              {
                id: "last-event",
                label: "Last event",
                value: stats ? (stats.lastEventAt ? formatTimestamp(stats.lastEventAt) : "none") : "unavailable",
                hint: stats?.firstEventAt ? `first ${formatTimestamp(stats.firstEventAt)}` : undefined,
                compact: true,
                tone: stats ? "default" : "attention",
              },
            ]}
          />
        )}
      </PageBody>

      <Toolbar className="border-b-0">
        <Select
          value={projectId || "all"}
          onValueChange={(value) => {
            setProjectId(!value || value === "all" ? "" : value)
            setEnvironmentId("")
          }}
        >
          <SelectTrigger size="sm" className="min-w-40 flex-1 sm:max-w-44" aria-label="Filter by project">
            <SelectValue>
              {projectId
                ? (projects.find((project) => project.id === projectId)?.name ?? "Selected project")
                : "All projects"}
            </SelectValue>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All projects</SelectItem>
            {projects.map((project) => (
              <SelectItem key={project.id} value={project.id}>{project.name}</SelectItem>
            ))}
          </SelectContent>
        </Select>
        <div className="grid gap-1">
          <Select
            value={environmentId || "all"}
            onValueChange={(value) => {
              setEnvironmentId(!value || value === "all" ? "" : value)
            }}
            disabled={!projectId || environments.length === 0}
          >
            <SelectTrigger size="sm" className="min-w-40 flex-1 sm:max-w-44" aria-label="Filter by environment">
              <SelectValue>
                {environmentId
                  ? (environments.find((environment) => environment.id === environmentId)?.name ?? "Selected environment")
                  : "All environments"}
              </SelectValue>
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All environments</SelectItem>
              {environments.map((environment) => (
                <SelectItem key={environment.id} value={environment.id}>{environment.name}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          {!projectId ? (
            <span className="text-xs text-muted-foreground">Choose a project to filter by environment</span>
          ) : environments.length === 0 ? (
            <span className="text-xs text-muted-foreground">No environments recorded for this project</span>
          ) : null}
        </div>
        <Select
          value={status || "all"}
          onValueChange={(value) => {
            setStatus(!value || value === "all" ? "" : value)
          }}
        >
          <SelectTrigger size="sm" className="min-w-40 flex-1 sm:max-w-40" aria-label="Filter by status">
            <SelectValue>{status || "Any status"}</SelectValue>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">Any status</SelectItem>
            {statusOptions.map((statusOption) => {
              const count = stats?.byStatus.find((item) => item.id === statusOption)?.count
              return (
                <SelectItem key={statusOption} value={statusOption}>
                  {count !== undefined ? `${statusOption} · ${count}` : statusOption}
                </SelectItem>
              )
            })}
          </SelectContent>
        </Select>
        <Select
          value={timeRange}
          onValueChange={(value) => {
            setTimeRange(value || "any")
          }}
        >
          <SelectTrigger size="sm" className="min-w-40 flex-1 sm:max-w-36" aria-label="Filter by time range">
            <SelectValue>
              {timeRange === "any"
                ? "Any time"
                : timeRange === "24"
                  ? "Last 24 hours"
                  : timeRange === "168"
                    ? "Last 7 days"
                    : "Last 30 days"}
            </SelectValue>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="any">Any time</SelectItem>
            <SelectItem value="24">Last 24 hours</SelectItem>
            <SelectItem value="168">Last 7 days</SelectItem>
            <SelectItem value="720">Last 30 days</SelectItem>
          </SelectContent>
        </Select>
        <Input
          aria-label="Filter by agent id"
          placeholder="Agent id"
          className="w-36 text-xs"
          value={agentInput}
          onChange={(event) => {
            setAgentInput(event.target.value)
          }}
        />
        <div className="relative min-w-40 flex-1 sm:max-w-64">
          <Search className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            aria-label="Search executions"
            placeholder="Search executable, project, environment…"
            className="pl-7 text-xs"
            value={search}
            onChange={(event) => {
              setSearch(event.target.value)
            }}
          />
        </div>
        {activeFilters ? (
          <Button type="button" variant="ghost" size="sm" onClick={clearFilters}>
            Clear filters
          </Button>
        ) : null}
      </Toolbar>

      {error ? (
        <PageBody className="flex-none">
        <Alert variant="destructive">
          <AlertTitle>Usage could not be loaded</AlertTitle>
          <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
            <span>{error}</span>
            <Button type="button" variant="outline" size="xs" onClick={() => setRefreshNonce((value) => value + 1)}>
              Retry
            </Button>
          </AlertDescription>
        </Alert>
        </PageBody>
      ) : null}

      <PageBody className="min-h-0 flex-1">
        {loading ? (
          <div className="grid gap-2" aria-busy="true">
            {Array.from({ length: 5 }, (_, index) => <Skeleton key={index} className="h-9 w-full" />)}
          </div>
        ) : executions.length === 0 && error ? (
          <Empty className="m-0">
            <EmptyHeader>
              <EmptyMedia variant="icon"><Activity /></EmptyMedia>
              <EmptyTitle>Executions could not be loaded</EmptyTitle>
              <EmptyDescription>The backend did not return usage records. Retry when the service is available.</EmptyDescription>
            </EmptyHeader>
            <Button type="button" variant="outline" size="sm" onClick={() => setRefreshNonce((value) => value + 1)}>
              Retry
            </Button>
          </Empty>
        ) : executions.length === 0 ? (
          <Empty className="m-0">
            <EmptyHeader>
              <EmptyMedia variant="icon"><Activity /></EmptyMedia>
              <EmptyTitle>No executions recorded</EmptyTitle>
              <EmptyDescription>
                Managed runs from the projects workspace appear here with their redacted timeline.
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : filtered.length === 0 ? (
          <Empty className="m-0">
            <EmptyHeader>
              <EmptyTitle>No executions match the filters</EmptyTitle>
              <EmptyDescription>Adjust or clear the filters to see recorded runs.</EmptyDescription>
            </EmptyHeader>
            <Button type="button" variant="outline" size="sm" onClick={clearFilters}>
              Clear filters
            </Button>
          </Empty>
        ) : (
          <DataTable
            data={filtered}
            columns={columns}
            getRowId={(execution) => execution.id}
            defaultPageSize={PAGE_SIZE}
            selectableRows={false}
          >
            <DataTableContent />
            <DataTablePagination />
          </DataTable>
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
