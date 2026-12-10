import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
} from "react"
import {
  Activity,
  Bot,
  ChevronDown,
  ChevronRight,
  Copy,
  FolderGit2,
  LayoutDashboard,
  Pencil,
  Play,
  Plus,
  Search,
  Settings2,
  Star,
  Trash2,
  X,
} from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from "@/components/ui/context-menu"
import { Input } from "@/components/ui/input"
import { ScrollArea } from "@/components/ui/scroll-area"
import { Skeleton } from "@/components/ui/skeleton"
import {
  SidebarGroup,
  SidebarGroupAction,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar"
import { EntityIcon } from "@/components/pickers"
import type { EnvironmentSummary, ProjectSummary } from "@/features/projects/service"
import type { ProjectEnvironmentsEntry } from "./use-project-environments"
import { cn } from "@/lib/utils"

/**
 * Contextual project navigation for the application sidebar.
 *
 * A searchable, expandable project/environment explorer. Project rows open
 * the project workspace; environment rows open that environment's
 * configuration. Mutations stay with the single authoritative dialogs in
 * the projects workspace (the sidebar signals requests; it never runs a
 * second create/edit flow). Environments load lazily per expanded project
 * (no batch endpoint exists) and are highlighted — never silently selected
 * — when an external navigation lands on them.
 */
export type ProjectsDestination = "dashboard" | "inventory" | "workspace"

export type ProjectSidebarAction =
  | { kind: "open-project"; project: ProjectSummary }
  | { kind: "open-environment"; project: ProjectSummary; environment: EnvironmentSummary }
  | { kind: "edit-project"; project: ProjectSummary }
  | { kind: "duplicate-project"; project: ProjectSummary }
  | { kind: "remove-project"; project: ProjectSummary }
  | { kind: "project-usage"; project: ProjectSummary }
  | { kind: "create-environment"; project: ProjectSummary }
  | { kind: "rename-environment"; project: ProjectSummary; environment: EnvironmentSummary }
  | { kind: "clone-environment"; project: ProjectSummary; environment: EnvironmentSummary }
  | { kind: "remove-environment"; project: ProjectSummary; environment: EnvironmentSummary }
  | { kind: "set-default-environment"; project: ProjectSummary; environment: EnvironmentSummary }
  | { kind: "manage-environment"; project: ProjectSummary; environment: EnvironmentSummary }
  | { kind: "environment-usage"; project: ProjectSummary; environment: EnvironmentSummary }
  | { kind: "agent-instructions"; project: ProjectSummary; environment: EnvironmentSummary }

type VisibleRow =
  | { kind: "project"; id: string; project: ProjectSummary }
  | { kind: "environment"; id: string; project: ProjectSummary; environment: EnvironmentSummary }

export function ProjectNavigation({
  projects,
  loading,
  error,
  destination,
  selectedProject,
  selectedEnvironment,
  onSelectProject,
  onSelectEnvironment,
  environmentsByProject,
  onLoadEnvironments,
  onEnsureEnvironments,
  onOpenDashboard,
  onOpenAllProjects,
  onCreate,
  onAction,
}: {
  projects: ProjectSummary[]
  loading: boolean
  /** Inventory load failure; rendered honestly instead of an empty list. */
  error?: string | null
  destination: ProjectsDestination
  selectedProject: string
  /** Selected environment name within the selected project, if any. */
  selectedEnvironment?: string | null
  onSelectProject: (name: string) => void
  onSelectEnvironment: (projectName: string, environmentName: string) => void
  environmentsByProject: Record<string, ProjectEnvironmentsEntry>
  onLoadEnvironments: (projectId: string) => void
  /** Search fetches every project's environments once so matches reveal. */
  onEnsureEnvironments: () => Promise<void>
  onOpenDashboard: () => void
  onOpenAllProjects: () => void
  onCreate: () => void
  onAction: (action: ProjectSidebarAction) => void
}) {
  const [query, setQuery] = useState("")
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set())
  const [focusId, setFocusId] = useState<string | null>(null)
  const rowRefs = useRef(new Map<string, HTMLElement>())

  const needle = query.trim().toLowerCase()
  const searching = needle.length > 0

  // Search needs environment names; fetch them once per search session.
  useEffect(() => {
    if (!searching) return
    void onEnsureEnvironments()
  }, [searching, onEnsureEnvironments])

  const envsOf = useCallback(
    (project: ProjectSummary): EnvironmentSummary[] | null => {
      const entry = environmentsByProject[project.id]
      return entry?.status === "ready" ? entry.environments : null
    },
    [environmentsByProject],
  )

  const matchesSearch = useCallback(
    (project: ProjectSummary): { projectMatch: boolean; envs: EnvironmentSummary[] } => {
      if (!searching) return { projectMatch: true, envs: envsOf(project) ?? [] }
      const projectMatch =
        project.name.toLowerCase().includes(needle) ||
        (project.description?.toLowerCase().includes(needle) ?? false)
      const envs = (envsOf(project) ?? []).filter((environment) =>
        environment.name.toLowerCase().includes(needle),
      )
      return { projectMatch, envs }
    },
    [searching, needle, envsOf],
  )

  const visibleProjects = useMemo(
    () =>
      projects
        .map((project) => ({ project, ...matchesSearch(project) }))
        .filter((row) => row.projectMatch || row.envs.length > 0),
    [projects, matchesSearch],
  )

  // External navigation sync: the selected project/env always expands and
  // its project row is highlighted distinctly from the active destination.
  const selectedProjectRow = projects.find((project) => project.name === selectedProject) ?? null
  useEffect(() => {
    if (!selectedProjectRow) return
    setExpanded((current) => {
      if (current.has(selectedProjectRow.id)) return current
      const next = new Set(current)
      next.add(selectedProjectRow.id)
      return next
    })
    onLoadEnvironments(selectedProjectRow.id)
  }, [selectedProjectRow, onLoadEnvironments])

  const isExpanded = (project: ProjectSummary) =>
    searching ? true : expanded.has(project.id)

  function toggleExpanded(project: ProjectSummary) {
    const willExpand = !expanded.has(project.id)
    setExpanded((current) => {
      const next = new Set(current)
      if (next.has(project.id)) next.delete(project.id)
      else next.add(project.id)
      return next
    })
    if (willExpand) onLoadEnvironments(project.id)
  }

  const visibleRows = useMemo<VisibleRow[]>(() => {
    const rows: VisibleRow[] = []
    for (const { project, envs } of visibleProjects) {
      rows.push({ kind: "project", id: `project:${project.id}`, project })
      if (isExpanded(project)) {
        for (const environment of envs) {
          rows.push({
            kind: "environment",
            id: `environment:${environment.id}`,
            project,
            environment,
          })
        }
      }
    }
    return rows
  }, [visibleProjects, expanded, searching])

  function focusRow(id: string) {
    setFocusId(id)
    rowRefs.current.get(id)?.focus()
  }

  function onListKeyDown(event: ReactKeyboardEvent<HTMLDivElement>) {
    const index = visibleRows.findIndex((row) => row.id === focusId)
    if (index < 0) return
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault()
      const delta = event.key === "ArrowDown" ? 1 : -1
      const next = visibleRows[Math.min(Math.max(index + delta, 0), visibleRows.length - 1)]
      if (next) focusRow(next.id)
      return
    }
    if (event.key === "ArrowRight") {
      const row = visibleRows[index]
      if (row.kind === "project" && !expanded.has(row.project.id)) {
        toggleExpanded(row.project)
      }
      return
    }
    if (event.key === "ArrowLeft") {
      const row = visibleRows[index]
      if (row.kind === "project" && expanded.has(row.project.id)) {
        toggleExpanded(row.project)
      }
    }
  }

  function clearSearch() {
    setQuery("")
  }

  const showEmptyFilter = !loading && visibleProjects.length === 0 && searching

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <SidebarGroup className="shrink-0 pb-0">
        <SidebarGroupContent>
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton
                isActive={destination === "dashboard"}
                aria-current={destination === "dashboard" ? "page" : undefined}
                tooltip="Projects dashboard"
                onClick={onOpenDashboard}
              >
                <LayoutDashboard aria-hidden="true" />
                <span className="group-data-[collapsible=icon]:sr-only">Dashboard</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
            <SidebarMenuItem>
              <SidebarMenuButton
                isActive={destination === "inventory"}
                aria-current={destination === "inventory" ? "page" : undefined}
                tooltip="All projects"
                onClick={onOpenAllProjects}
              >
                <FolderGit2 aria-hidden="true" />
                <span className="group-data-[collapsible=icon]:sr-only">All Projects</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarGroupContent>
      </SidebarGroup>

      <div className="px-3 pb-2 group-data-[collapsible=icon]:hidden">
        <div className="relative">
          <Search
            className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            aria-label="Search projects and environments"
            placeholder="Search projects and environments…"
            className="pr-8 pl-8 text-sm"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Escape") clearSearch()
            }}
          />
          {searching ? (
            <Button
              type="button"
              variant="ghost"
              size="icon-xs"
              aria-label="Clear search"
              className="absolute top-1/2 right-1.5 -translate-y-1/2"
              onClick={clearSearch}
            >
              <X aria-hidden="true" />
            </Button>
          ) : null}
        </div>
      </div>

      <SidebarGroup className="min-h-0 flex-1 pt-0">
        <SidebarGroupLabel>Projects</SidebarGroupLabel>
        <SidebarGroupAction aria-label="New project" onClick={onCreate}>
          <Plus />
        </SidebarGroupAction>
        <SidebarGroupContent className="min-h-0">
          <ScrollArea className="h-full">
            <div onKeyDown={onListKeyDown}>
              <SidebarMenu>
                {loading ? (
                  <SidebarMenuItem aria-busy="true">
                    <Skeleton className="h-8 w-full" />
                  </SidebarMenuItem>
                ) : error && projects.length === 0 ? (
                  <li className="px-2 py-3 text-sm text-muted-foreground group-data-[collapsible=icon]:hidden">
                    {error}
                  </li>
                ) : projects.length === 0 ? (
                  <li className="px-2 py-3 text-sm text-muted-foreground group-data-[collapsible=icon]:hidden">
                    No projects yet. Create one to group environments.
                  </li>
                ) : showEmptyFilter ? (
                  <li className="px-2 py-3 text-sm text-muted-foreground group-data-[collapsible=icon]:hidden">
                    No project or environment matches the search.
                    <Button
                      type="button"
                      variant="link"
                      size="sm"
                      className="h-auto px-1 py-0 text-primary"
                      onClick={clearSearch}
                    >
                      Clear search
                    </Button>
                  </li>
                ) : (
                  visibleProjects.map(({ project, envs }) => (
                    <ProjectRow
                      key={project.id}
                      project={project}
                      envEntry={environmentsByProject[project.id]}
                      filteredEnvironments={searching ? envs : null}
                      isExpanded={isExpanded(project)}
                      projectActive={
                        destination === "workspace" && project.name === selectedProject
                      }
                      associated={
                        project.name === selectedProject &&
                        !(destination === "workspace" && project.name === selectedProject)
                      }
                      selectedEnvironment={
                        project.name === selectedProject ? (selectedEnvironment ?? null) : null
                      }
                      workspaceActive={destination === "workspace"}
                      registerRef={(id, element) => {
                        if (element) rowRefs.current.set(id, element)
                        else rowRefs.current.delete(id)
                      }}
                      focused={focusId === `project:${project.id}`}
                      onFocusRow={focusRow}
                      onToggleExpand={() => toggleExpanded(project)}
                      onSelectProject={() => {
                        onAction({ kind: "open-project", project })
                        onSelectProject(project.name)
                      }}
                      onSelectEnvironment={(environment) => {
                        onAction({ kind: "open-environment", project, environment })
                        onSelectEnvironment(project.name, environment.name)
                      }}
                      onAction={onAction}
                    />
                  ))
                )}
              </SidebarMenu>
            </div>
          </ScrollArea>
        </SidebarGroupContent>
      </SidebarGroup>
    </div>
  )
}

function ProjectRow({
  project,
  envEntry,
  filteredEnvironments,
  isExpanded,
  projectActive,
  associated,
  selectedEnvironment,
  workspaceActive,
  registerRef,
  focused,
  onFocusRow,
  onToggleExpand,
  onSelectProject,
  onSelectEnvironment,
  onAction,
}: {
  project: ProjectSummary
  envEntry?: ProjectEnvironmentsEntry
  /** Non-null while searching: only these environments render. */
  filteredEnvironments: EnvironmentSummary[] | null
  isExpanded: boolean
  projectActive: boolean
  associated: boolean
  selectedEnvironment: string | null
  workspaceActive: boolean
  registerRef: (id: string, element: HTMLElement | null) => void
  focused: boolean
  onFocusRow: (id: string) => void
  onToggleExpand: () => void
  onSelectProject: () => void
  onSelectEnvironment: (environment: EnvironmentSummary) => void
  onAction: (action: ProjectSidebarAction) => void
}) {
  const rowId = `project:${project.id}`
  const color = project.color?.trim()
  const envs: EnvironmentSummary[] =
    filteredEnvironments ??
    (envEntry?.status === "ready" ? envEntry.environments : [])
  const entryLoading = envEntry?.status === "loading"
  const entryError = envEntry?.status === "error" ? envEntry.message : null

  const row = (
    <div className="flex items-center gap-0.5">
      <Button
        type="button"
        variant="ghost"
        size="icon-sm"
        className="size-5 shrink-0"
        aria-label={isExpanded ? `Collapse ${project.name}` : `Expand ${project.name}`}
        aria-expanded={isExpanded}
        disabled={project.environmentCount === 0}
        onClick={onToggleExpand}
      >
        {project.environmentCount === 0 ? (
          <span className="size-3" />
        ) : isExpanded ? (
          <ChevronDown className="size-3" aria-hidden="true" />
        ) : (
          <ChevronRight className="size-3" aria-hidden="true" />
        )}
      </Button>
      <SidebarMenuButton
        ref={(element) => registerRef(rowId, element)}
        isActive={projectActive}
        aria-current={projectActive ? "page" : undefined}
        aria-label={
          associated ? `${project.name} (current project)` : undefined
        }
        title={associated ? `${project.name} — current project` : undefined}
        tooltip={project.name}
        className={cn(
          "min-w-0 flex-1",
          associated && "ring-1 ring-primary/60 ring-inset",
        )}
        data-focused={focused || undefined}
        onFocus={() => onFocusRow(rowId)}
        onClick={onSelectProject}
      >
        <EntityIcon icon={project.icon} color={color} className="size-4" />
        <span className="group-data-[collapsible=icon]:sr-only">{project.name}</span>
      </SidebarMenuButton>
      <SidebarMenuBadge>{project.environmentCount}</SidebarMenuBadge>
    </div>
  )

  return (
    <>
      <SidebarMenuItem>
        <ContextMenu>
          <ContextMenuTrigger render={row} />
          <ContextMenuContent>
            <ContextMenuItem onClick={onSelectProject}>
              <FolderGit2 /> Open project
            </ContextMenuItem>
            <ContextMenuItem onClick={() => onAction({ kind: "create-environment", project })}>
              <Plus /> New environment
            </ContextMenuItem>
            <ContextMenuSeparator />
            <ContextMenuItem onClick={() => onAction({ kind: "edit-project", project })}>
              <Pencil /> Edit project…
            </ContextMenuItem>
            <ContextMenuItem onClick={() => onAction({ kind: "duplicate-project", project })}>
              <Copy /> Duplicate project…
            </ContextMenuItem>
            <ContextMenuItem onClick={() => onAction({ kind: "project-usage", project })}>
              <Activity /> View project usage
            </ContextMenuItem>
            <ContextMenuSeparator />
            <ContextMenuItem variant="destructive" onClick={() => onAction({ kind: "remove-project", project })}>
              <Trash2 /> Remove project…
            </ContextMenuItem>
          </ContextMenuContent>
        </ContextMenu>
      </SidebarMenuItem>
      {isExpanded ? (
        <li>
          {entryLoading ? (
            <div className="px-3 py-1.5" aria-busy="true">
              <Skeleton className="h-6 w-full" />
            </div>
          ) : entryError ? (
            <p className="px-3 py-1.5 text-xs text-muted-foreground">{entryError}</p>
          ) : project.environmentCount === 0 ? (
            <p className="px-3 py-1.5 text-xs text-muted-foreground">No environments yet.</p>
          ) : (
            <ul className="flex flex-col gap-0.5 py-0.5">
              {envs.map((environment) => (
                <EnvironmentRow
                  key={environment.id}
                  project={project}
                  environment={environment}
                  active={
                    workspaceActive &&
                    project.name === (projectActive ? project.name : "") &&
                    selectedEnvironment === environment.name
                  }
                  registerRef={registerRef}
                  focused={focused}
                  onFocusRow={onFocusRow}
                  onSelect={() => onSelectEnvironment(environment)}
                  onAction={onAction}
                />
              ))}
            </ul>
          )}
        </li>
      ) : null}
    </>
  )
}

const ENVIRONMENT_ROW_ID = (id: string) => `environment:${id}`

function EnvironmentRow({
  project,
  environment,
  active,
  registerRef,
  focused,
  onFocusRow,
  onSelect,
  onAction,
}: {
  project: ProjectSummary
  environment: EnvironmentSummary
  active: boolean
  registerRef: (id: string, element: HTMLElement | null) => void
  focused: boolean
  onFocusRow: (id: string) => void
  onSelect: () => void
  onAction: (action: ProjectSidebarAction) => void
}) {
  const rowId = ENVIRONMENT_ROW_ID(environment.id)
  const row = (
    <div className="flex items-center gap-1 pr-1 pl-7">
      <SidebarMenuButton
        ref={(element) => registerRef(rowId, element)}
        size="sm"
        isActive={active}
        aria-current={active ? "page" : undefined}
        tooltip={`${project.name} / ${environment.name}`}
        className="min-w-0 flex-1"
        data-focused={focused || undefined}
        onFocus={() => onFocusRow(rowId)}
        onClick={onSelect}
      >
        <Settings2 aria-hidden="true" className="shrink-0" />
        <span className="group-data-[collapsible=icon]:sr-only">{environment.name}</span>
        {environment.isDefault ? (
          <Star
            className="size-3 shrink-0 fill-current text-muted-foreground"
            aria-label="Default environment"
          />
        ) : null}
      </SidebarMenuButton>
      <span
        className="shrink-0 text-xs text-muted-foreground tabular-nums group-data-[collapsible=icon]:hidden"
        title={`${environment.variableCount} variables${environment.sensitiveCount > 0 ? `, ${environment.sensitiveCount} sensitive` : ""}`}
      >
        {environment.variableCount > 0 ? environment.variableCount : null}
      </span>
    </div>
  )

  return (
    <li>
      <ContextMenu>
        <ContextMenuTrigger render={row} />
        <ContextMenuContent>
          <ContextMenuItem onClick={() => onAction({ kind: "open-environment", project, environment })}>
            <Settings2 /> Open environment
          </ContextMenuItem>
          <ContextMenuSeparator />
          <ContextMenuItem onClick={() => onAction({ kind: "rename-environment", project, environment })}>
            <Pencil /> Rename environment…
          </ContextMenuItem>
          <ContextMenuItem onClick={() => onAction({ kind: "clone-environment", project, environment })}>
            <Copy /> Clone environment…
          </ContextMenuItem>
          <ContextMenuItem
            disabled={environment.isDefault}
            onClick={() => onAction({ kind: "set-default-environment", project, environment })}
          >
            <Star /> Set as default environment
          </ContextMenuItem>
          <ContextMenuItem onClick={() => onAction({ kind: "environment-usage", project, environment })}>
            <Play /> View execution history
          </ContextMenuItem>
          <ContextMenuItem onClick={() => onAction({ kind: "agent-instructions", project, environment })}>
            <Bot /> Copy agent instructions
          </ContextMenuItem>
          <ContextMenuSeparator />
          <ContextMenuItem variant="destructive" onClick={() => onAction({ kind: "remove-environment", project, environment })}>
            <Trash2 /> Remove environment…
          </ContextMenuItem>
        </ContextMenuContent>
      </ContextMenu>
    </li>
  )
}
