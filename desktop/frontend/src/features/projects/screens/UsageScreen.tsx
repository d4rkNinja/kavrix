import { useEffect, useMemo, useState } from "react"
import { Activity, RefreshCw, Search } from "lucide-react"

import { formatTimestamp } from "@/lib/format"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
import { Input } from "@/components/ui/input"
import { Pagination, PaginationContent, PaginationItem } from "@/components/ui/pagination"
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
import type { EnvironmentSummary, ProjectSummary, UsageExecution, UsageStats } from "../service"
import type { ProjectsService } from "../service"
import { ExecutionDetailSheet } from "../components/ExecutionDetailSheet"
import { executionStatusVariant } from "../components/execution-status"

const PAGE_SIZE = 10

function Stat({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="bg-background p-3">
      <dt className="text-xs font-medium tracking-wide text-muted-foreground uppercase">{label}</dt>
      <dd className="mt-1 text-lg font-semibold tabular-nums">
        {value}
        {hint ? <span className="mt-0.5 block text-xs font-normal text-muted-foreground">{hint}</span> : null}
      </dd>
    </div>
  )
}

/**
 * Global usage workspace backed entirely by real usage/execution records.
 * Project/environment/agent filters are sent to the service; status and text
 * filtering apply to the fetched rows. Nothing is counted or rendered that the
 * backend did not return.
 */
export function UsageScreen({ service }: { service: ProjectsService }) {
  const [stats, setStats] = useState<UsageStats | null>(null)
  const [statsLoading, setStatsLoading] = useState(true)
  const [projects, setProjects] = useState<ProjectSummary[]>([])
  const [environments, setEnvironments] = useState<EnvironmentSummary[]>([])
  const [projectId, setProjectId] = useState("")
  const [environmentId, setEnvironmentId] = useState("")
  const [status, setStatus] = useState("")
  const [agentInput, setAgentInput] = useState("")
  const [agentId, setAgentId] = useState("")
  const [search, setSearch] = useState("")
  const [executions, setExecutions] = useState<UsageExecution[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [page, setPage] = useState(0)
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
    return executions.filter((execution) => {
      if (status && execution.status !== status) return false
      if (!needle) return true
      return [execution.executable, execution.projectName, ...execution.environmentNames]
        .join(" ")
        .toLowerCase()
        .includes(needle)
    })
  }, [executions, status, search])

  const pageCount = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const safePage = Math.min(page, pageCount - 1)
  const pageRows = filtered.slice(safePage * PAGE_SIZE, safePage * PAGE_SIZE + PAGE_SIZE)
  const statusOptions = useMemo(() => {
    if (stats) return stats.byStatus.map((item) => item.id)
    return [...new Set(executions.map((item) => item.status))].sort()
  }, [stats, executions])
  const activeFilters = Boolean(projectId || environmentId || status || agentId || search.trim())
  const rangeStart = safePage * PAGE_SIZE + 1
  const rangeEnd = Math.min((safePage + 1) * PAGE_SIZE, filtered.length)

  function clearFilters() {
    setProjectId("")
    setEnvironmentId("")
    setStatus("")
    setAgentInput("")
    setSearch("")
    setPage(0)
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-y-auto">
      <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6 py-3">
        <p className="text-xs text-muted-foreground">
          Authenticated, secret-free execution evidence from this vault.
        </p>
        <div className="flex-1" />
        <Button type="button" variant="outline" size="sm" onClick={() => setRefreshNonce((value) => value + 1)}>
          <RefreshCw /> Refresh
        </Button>
      </div>

      <div className="px-4 lg:px-6">
        {statsLoading ? (
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4" aria-busy="true">
            {Array.from({ length: 4 }, (_, index) => <Skeleton key={index} className="h-16 w-full" />)}
          </div>
        ) : (
          <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border bg-border sm:grid-cols-4">
            <Stat
              label="Executions"
              value={stats ? String(stats.totalExecutions) : "unavailable"}
              hint={stats ? "managed runs recorded" : "statistics failed to load"}
            />
            <Stat
              label="Events"
              value={stats ? String(stats.totalEvents) : "unavailable"}
              hint={stats ? "bounded timeline events" : undefined}
            />
            <Stat
              label="Tracked projects"
              value={stats ? String(stats.byProject.length) : "unavailable"}
              hint={stats ? "projects with recorded usage" : undefined}
            />
            <Stat
              label="Last event"
              value={stats ? (stats.lastEventAt ? formatTimestamp(stats.lastEventAt) : "none") : "unavailable"}
              hint={stats?.firstEventAt ? `first ${formatTimestamp(stats.firstEventAt)}` : undefined}
            />
          </dl>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6 py-3">
        <Select
          value={projectId || "all"}
          onValueChange={(value) => {
            setProjectId(!value || value === "all" ? "" : value)
            setEnvironmentId("")
            setPage(0)
          }}
        >
          <SelectTrigger size="sm" className="w-44" aria-label="Filter by project">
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
              setPage(0)
            }}
            disabled={!projectId || environments.length === 0}
          >
            <SelectTrigger size="sm" className="w-44" aria-label="Filter by environment">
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
            setPage(0)
          }}
        >
          <SelectTrigger size="sm" className="w-40" aria-label="Filter by status">
            <SelectValue>{status || "Any status"}</SelectValue>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">Any status</SelectItem>
            {statusOptions.map((statusOption) => (
              <SelectItem key={statusOption} value={statusOption}>{statusOption}</SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input
          aria-label="Filter by agent id"
          placeholder="Agent id"
          className="h-7 w-36 text-xs"
          value={agentInput}
          onChange={(event) => {
            setAgentInput(event.target.value)
            setPage(0)
          }}
        />
        <div className="relative min-w-40 flex-1 sm:max-w-64">
          <Search className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            aria-label="Search executions"
            placeholder="Search executable, project, environment…"
            className="h-7 pl-7 text-xs"
            value={search}
            onChange={(event) => {
              setSearch(event.target.value)
              setPage(0)
            }}
          />
        </div>
        {activeFilters ? (
          <Button type="button" variant="ghost" size="sm" onClick={clearFilters}>
            Clear filters
          </Button>
        ) : null}
      </div>

      {error ? (
        <Alert variant="destructive" className="mx-4 mb-2">
          <AlertTitle>Usage could not be loaded</AlertTitle>
          <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
            <span>{error}</span>
            <Button type="button" variant="outline" size="xs" onClick={() => setRefreshNonce((value) => value + 1)}>
              Retry
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}

      <div className="min-h-0 flex-1 px-4 lg:px-6 pb-4">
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
          <div className="overflow-hidden rounded-xl border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Executable</TableHead>
                  <TableHead className="hidden md:table-cell">Project</TableHead>
                  <TableHead className="hidden md:table-cell">Environments</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Requested</TableHead>
                  <TableHead className="hidden text-right md:table-cell">Duration</TableHead>
                  <TableHead className="hidden text-right md:table-cell">Exit</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pageRows.map((execution) => (
                  <TableRow key={execution.id}>
                    <TableCell className="max-w-64">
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
                    </TableCell>
                    <TableCell className="hidden max-w-40 truncate text-xs md:table-cell">{execution.projectName}</TableCell>
                    <TableCell className="hidden max-w-40 truncate text-xs text-muted-foreground md:table-cell">
                      {execution.environmentNames.join(", ")}
                    </TableCell>
                    <TableCell>
                      <Badge variant={executionStatusVariant(execution.status)}>{execution.status}</Badge>
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">{formatTimestamp(execution.requestedAt)}</TableCell>
                    <TableCell className="hidden text-right text-xs tabular-nums md:table-cell">
                      {execution.durationMs !== undefined ? `${execution.durationMs} ms` : "—"}
                    </TableCell>
                    <TableCell className="hidden text-right text-xs tabular-nums md:table-cell">{execution.exitCode ?? "—"}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </div>

      {filtered.length > PAGE_SIZE ? (
        <div className="flex flex-wrap items-center justify-between gap-2 border-t px-4 lg:px-6 py-2">
          <span className="text-xs text-muted-foreground">
            {rangeStart}–{rangeEnd} of {filtered.length} · page {safePage + 1} of {pageCount}
          </span>
          <Pagination className="mx-0 w-auto justify-end">
            <PaginationContent>
              <PaginationItem>
                <Button type="button" variant="outline" size="sm" disabled={safePage === 0} onClick={() => setPage(safePage - 1)}>
                  Previous
                </Button>
              </PaginationItem>
              <PaginationItem>
                <Button type="button" variant="outline" size="sm" disabled={safePage >= pageCount - 1} onClick={() => setPage(safePage + 1)}>
                  Next
                </Button>
              </PaginationItem>
            </PaginationContent>
          </Pagination>
        </div>
      ) : null}

      <ExecutionDetailSheet
        executionId={selectedExecution}
        service={service}
        onOpenChange={(open) => !open && setSelectedExecution(null)}
      />
    </div>
  )
}
