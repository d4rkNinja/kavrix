import { useEffect, useMemo, useRef, useState } from "react"
import type { CSSProperties } from "react"
import {
  ArrowLeftRight,
  ChevronDown,
  Copy,
  FolderGit2,
  History,
  Import,
  MoreHorizontal,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Star,
  Trash2,
} from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
import { Input } from "@/components/ui/input"
import { Skeleton } from "@/components/ui/skeleton"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import type { CredentialService } from "@/features/credentials/service"
import { cn } from "@/lib/utils"
import type {
  EnvironmentDetails,
  EnvironmentSummary,
  EnvironmentVariable,
  ProjectSummary,
  ProjectsService,
  ValidationIssue,
  ValidationReport,
} from "../service"
import { CompareEnvironmentSheet } from "../components/CompareEnvironmentSheet"
import { EnvironmentDialog, type EnvironmentDialogRequest } from "../components/EnvironmentDialog"
import { EnvironmentTabs } from "../components/EnvironmentTabs"
import { ExecutionBuilder } from "../components/ExecutionBuilder"
import { ImportEnvironmentDialog } from "../components/ImportEnvironmentDialog"
import { ProjectDialog, type ProjectDialogRequest } from "../components/ProjectDialog"
import { RevisionHistoryDialog, ValidationReportDialog } from "../components/EnvironmentInsightDialogs"
import { VariableEditorDialog } from "../components/VariableEditorDialog"
import { VariableTable } from "../components/VariableTable"

function message(cause: unknown, fallback: string): string {
  return cause instanceof Error ? cause.message : fallback
}

/**
 * Optional user-authored project icon and color. The mark is decorative: the
 * project name beside it stays the accessible label.
 */
function ProjectIdentity({ project }: { project: ProjectSummary }) {
  const icon = project.icon?.trim()
  const color = project.color?.trim()
  if (!icon && !color) return null
  return (
    <span className="flex min-w-0 shrink-0 items-center gap-1" aria-hidden="true">
      {icon ? (
        <span className="max-w-16 truncate font-mono text-xs text-muted-foreground" title={icon}>
          {icon}
        </span>
      ) : null}
      {color ? (
        <span
          className="size-2 shrink-0 rounded-full border bg-(--dot-color)"
          style={{ "--dot-color": color } as CSSProperties}
          title={color}
        />
      ) : null}
    </span>
  )
}

/**
 * Projects workspace: real project/environment CRUD, variable management,
 * .env import, comparison, validation, revision history, and managed run.
 *
 * All state below is presentation state derived from backend responses. No
 * direct variable value is ever requested for the workspace; edits are
 * write-only and references store ids only.
 */
export function ProjectsScreen({
  service,
  credentialService,
  onDirtyChange,
}: {
  service: ProjectsService
  credentialService: CredentialService
  onDirtyChange?: (dirty: boolean) => void
}) {
  const [projects, setProjects] = useState<ProjectSummary[]>([])
  const [projectQuery, setProjectQuery] = useState("")
  const [selectedProject, setSelectedProject] = useState("")
  const [projectDetails, setProjectDetails] = useState<{ project: ProjectSummary; environments: EnvironmentSummary[] } | null>(null)
  const [selectedEnvironment, setSelectedEnvironment] = useState("")
  const [environmentDetails, setEnvironmentDetails] = useState<EnvironmentDetails | null>(null)
  const [validation, setValidation] = useState<ValidationReport | null>(null)
  const [selectedVariableIds, setSelectedVariableIds] = useState<ReadonlySet<string>>(new Set())
  const [loadingProjects, setLoadingProjects] = useState(true)
  const [loadingEnvironment, setLoadingEnvironment] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [projectDialog, setProjectDialog] = useState<ProjectDialogRequest | null>(null)
  const [environmentDialog, setEnvironmentDialog] = useState<EnvironmentDialogRequest | null>(null)
  const [variableEditor, setVariableEditor] = useState<{ open: boolean; variable?: EnvironmentVariable }>({ open: false })
  const [variableToRemove, setVariableToRemove] = useState<EnvironmentVariable | null>(null)
  const [bulkRemove, setBulkRemove] = useState<EnvironmentVariable[] | null>(null)
  const [removing, setRemoving] = useState(false)
  // Removal failures must be visible inside the confirmation dialog; the
  // page-level error alert renders behind the modal overlay.
  const [removeError, setRemoveError] = useState<string | null>(null)
  const [importOpen, setImportOpen] = useState(false)
  const [compareOpen, setCompareOpen] = useState(false)
  const [historyOpen, setHistoryOpen] = useState(false)
  const [validationOpen, setValidationOpen] = useState(false)
  const [validating, setValidating] = useState(false)
  const loadToken = useRef(0)

  const environments = projectDetails?.environments ?? []
  const activeEnvironment = environments.find((item) => item.name === selectedEnvironment) ?? null
  const activeProject = projectDetails?.project ?? projects.find((item) => item.name === selectedProject) ?? null

  const visibleProjects = useMemo(() => {
    const needle = projectQuery.trim().toLowerCase()
    if (!needle) return projects
    return projects.filter((item) =>
      [item.name, item.description].some((value) => value?.toLowerCase().includes(needle)),
    )
  }, [projects, projectQuery])

  const issuesByVariable = useMemo(() => {
    const map = new Map<string, ValidationIssue[]>()
    for (const issue of validation?.issues ?? []) {
      if (!issue.variableName) continue
      const list = map.get(issue.variableName) ?? []
      list.push(issue)
      map.set(issue.variableName, list)
    }
    return map
  }, [validation])

  const dirty =
    variableEditor.open ||
    importOpen ||
    (projectDialog !== null && projectDialog.kind !== "remove" && projectDialog.kind !== "default-environment") ||
    (environmentDialog !== null && environmentDialog.kind !== "remove")

  useEffect(() => {
    onDirtyChange?.(dirty)
  }, [dirty, onDirtyChange])

  useEffect(() => {
    let cancelled = false
    ;(async () => {
      setLoadingProjects(true)
      try {
        const rows = await service.listProjects()
        if (cancelled) return
        setProjects(rows)
        if (rows[0]) await openProject(rows[0].name)
      } catch (cause) {
        if (!cancelled) setError(message(cause, "Projects could not be loaded."))
      } finally {
        if (!cancelled) setLoadingProjects(false)
      }
    })()
    return () => {
      cancelled = true
    }
    // The service instance is stable for the lifetime of the app; selecting the
    // first project on mount is intentional and must not re-run per selection.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [service])

  async function reloadProjects() {
    try {
      setProjects(await service.listProjects())
    } catch (cause) {
      setError(message(cause, "Projects could not be reloaded."))
    }
  }

  async function openProject(name: string, preferredEnvironment?: string) {
    const token = ++loadToken.current
    setSelectedProject(name)
    setProjectDetails(null)
    setEnvironmentDetails(null)
    setSelectedEnvironment("")
    setValidation(null)
    setSelectedVariableIds(new Set())
    setError(null)
    try {
      const details = await service.getProject(name)
      if (token !== loadToken.current) return
      setProjectDetails(details)
      const preferred = preferredEnvironment
        ? details.environments.find((item) => item.name === preferredEnvironment)
        : undefined
      const fallback = details.project.defaultEnvironmentId
        ? details.environments.find((item) => item.id === details.project.defaultEnvironmentId)
        : undefined
      const next = preferred ?? fallback ?? details.environments[0]
      if (next) await openEnvironment(name, next.name, token)
    } catch (cause) {
      if (token === loadToken.current) setError(message(cause, "The project could not be loaded."))
    }
  }

  async function openEnvironment(project: string, environment: string, token = loadToken.current) {
    setSelectedEnvironment(environment)
    setLoadingEnvironment(true)
    setSelectedVariableIds(new Set())
    try {
      const details = await service.getEnvironment(project, environment)
      if (token !== loadToken.current) return
      setEnvironmentDetails(details)
      try {
        const report = await service.validateEnvironment(project, environment)
        if (token === loadToken.current) setValidation(report)
      } catch {
        if (token === loadToken.current) setValidation(null)
      }
    } catch (cause) {
      if (token === loadToken.current) {
        setEnvironmentDetails(null)
        setError(message(cause, "The environment could not be loaded."))
      }
    } finally {
      if (token === loadToken.current) setLoadingEnvironment(false)
    }
  }

  async function refreshCurrent(selectEnvironment?: string) {
    if (!selectedProject) return
    const details = await service.getProject(selectedProject).catch(() => null)
    if (details) setProjectDetails(details)
    await reloadProjects()
    const target = selectEnvironment ?? selectedEnvironment
    if (target && details?.environments.some((item) => item.name === target)) {
      await openEnvironment(selectedProject, target)
    } else if (details?.environments[0]) {
      await openEnvironment(selectedProject, details.environments[0].name)
    } else {
      setSelectedEnvironment("")
      setEnvironmentDetails(null)
      setValidation(null)
    }
  }

  function completed(label: string, selectEnvironment?: string) {
    setNotice(label)
    void refreshCurrent(selectEnvironment)
  }

  async function setDefaultEnvironment(environment: EnvironmentSummary) {
    if (!activeProject) return
    try {
      await service.setDefaultEnvironment(activeProject.name, environment.name)
      completed(`${environment.name} is now the default environment.`, environment.name)
    } catch (cause) {
      setError(message(cause, "The default environment could not be changed."))
    }
  }

  async function runValidation() {
    if (!activeProject || !activeEnvironment) return
    setValidating(true)
    setError(null)
    try {
      const report = await service.validateEnvironment(activeProject.name, activeEnvironment.name)
      setValidation(report)
      setValidationOpen(true)
    } catch (cause) {
      setError(message(cause, "Validation failed."))
    } finally {
      setValidating(false)
    }
  }

  async function removeVariable(variable: EnvironmentVariable) {
    if (!activeProject || !activeEnvironment) return
    setRemoving(true)
    setRemoveError(null)
    try {
      await service.removeVariable(activeProject.name, activeEnvironment.name, variable.name)
      setVariableToRemove(null)
      completed(`Removed ${variable.name}.`)
    } catch (cause) {
      setRemoveError(message(cause, "The variable could not be removed."))
    } finally {
      setRemoving(false)
    }
  }

  async function removeVariables(variables: EnvironmentVariable[]) {
    if (!activeProject || !activeEnvironment) return
    setRemoving(true)
    setError(null)
    try {
      const failures: string[] = []
      for (const variable of variables) {
        try {
          await service.removeVariable(activeProject.name, activeEnvironment.name, variable.name)
        } catch (cause) {
          failures.push(`${variable.name}: ${message(cause, "failed")}`)
        }
      }
      setBulkRemove(null)
      setSelectedVariableIds(new Set())
      if (failures.length > 0) setError(`Some variables were not removed. ${failures.join(" ")}`)
      else setNotice(`Removed ${variables.length} variables.`)
      await refreshCurrent()
    } finally {
      setRemoving(false)
    }
  }

  return (
    <TooltipProvider>
      <h1 className="sr-only">Projects workspace</h1>
      <div className="flex min-h-0 flex-1 flex-col xl:flex-row">
        <aside aria-label="Project sidebar" className="flex max-h-72 w-full shrink-0 flex-col border-b xl:max-h-none xl:w-72 xl:border-r xl:border-b-0">
          <div className="flex items-center gap-2 px-3 py-2">
            <FolderGit2 className="size-4 text-muted-foreground" aria-hidden="true" />
            <h2 className="text-sm font-medium">Projects</h2>
            <div className="flex-1" />
            <Button type="button" variant="ghost" size="icon-xs" aria-label="Reload projects" onClick={() => void reloadProjects()}>
              <RefreshCw />
            </Button>
            <Button type="button" size="xs" onClick={() => setProjectDialog({ kind: "create" })}>
              <Plus /> New
            </Button>
          </div>
          <div className="relative px-3 pb-2">
            <Search className="pointer-events-none absolute top-1/2 left-5 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              aria-label="Search projects"
              placeholder="Search projects…"
              className="h-8 pl-7 text-xs"
              value={projectQuery}
              onChange={(event) => setProjectQuery(event.target.value)}
            />
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto px-2 pb-2">
            {loadingProjects ? (
              <div className="grid gap-1.5 p-1" aria-busy="true">
                <Skeleton className="h-12 w-full" />
                <Skeleton className="h-12 w-full" />
              </div>
            ) : visibleProjects.length === 0 ? (
              <p className="px-2 py-4 text-xs text-muted-foreground">
                {projects.length === 0 ? "No projects yet. Create one to group environments." : "No project matches the search."}
              </p>
            ) : (
              <ul className="grid gap-0.5">
                {visibleProjects.map((item) => (
                  <li key={item.id} className="flex items-center gap-0.5">
                    <Button
                      type="button"
                      variant="ghost"
                      aria-current={item.name === selectedProject ? "true" : undefined}
                      onClick={() => void openProject(item.name)}
                      className={cn(
                        "h-auto min-w-0 flex-1 justify-start rounded-lg px-2.5 py-2 text-left font-normal",
                        item.name === selectedProject ? "bg-secondary" : "hover:bg-muted",
                      )}
                    >
                      <span className="flex items-center gap-1.5">
                        <ProjectIdentity project={item} />
                        <span title={item.name} className="truncate text-sm font-medium">{item.name}</span>
                        {item.defaultEnvironmentId ? (
                          <Star className="size-3 shrink-0 fill-current text-muted-foreground" aria-label="Has default environment" />
                        ) : null}
                      </span>
                      <span className="mt-0.5 flex gap-1 text-xs text-muted-foreground">
                        <span>{item.environmentCount} env</span>
                        <span>·</span>
                        <span>{item.variableCount} vars</span>
                      </span>
                    </Button>
                    <DropdownMenu>
                      <DropdownMenuTrigger
                        render={<Button type="button" variant="ghost" size="icon-xs" aria-label={`Actions for ${item.name}`} />}
                      >
                        <MoreHorizontal />
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end" className="w-52">
                        <DropdownMenuLabel className="truncate">{item.name}</DropdownMenuLabel>
                        <DropdownMenuItem onClick={() => setProjectDialog({ kind: "edit", project: item })}>
                          <Pencil /> Edit project
                        </DropdownMenuItem>
                        <DropdownMenuItem onClick={() => setProjectDialog({ kind: "duplicate", project: item })}>
                          <Copy /> Duplicate
                        </DropdownMenuItem>
                        <DropdownMenuItem onClick={() => setProjectDialog({ kind: "default-environment", project: item })}>
                          <Star /> Default environment
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem variant="destructive" onClick={() => setProjectDialog({ kind: "remove", project: item })}>
                          <Trash2 /> Remove project
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </aside>

        <div className="flex min-h-0 min-w-0 flex-1 flex-col">
          {error ? (
            <Alert variant="destructive" className="m-3 mb-0">
              <AlertDescription className="flex items-center justify-between gap-2">
                <span>{error}</span>
                <Button type="button" variant="ghost" size="xs" onClick={() => setError(null)}>Dismiss</Button>
              </AlertDescription>
            </Alert>
          ) : null}
          {notice ? (
            <Alert className="m-3 mb-0">
              <AlertDescription className="flex items-center justify-between gap-2">
                <span>{notice}</span>
                <Button type="button" variant="ghost" size="xs" onClick={() => setNotice(null)}>Dismiss</Button>
              </AlertDescription>
            </Alert>
          ) : null}
          {!activeProject ? (
            <Empty className="m-4 flex-1">
              <EmptyHeader>
                <EmptyMedia variant="icon"><FolderGit2 /></EmptyMedia>
                <EmptyTitle>No project selected</EmptyTitle>
                <EmptyDescription>Select a project on the left or create a new one to manage environments.</EmptyDescription>
              </EmptyHeader>
              <Button type="button" size="sm" onClick={() => setProjectDialog({ kind: "create" })}>
                <Plus /> Create project
              </Button>
            </Empty>
          ) : (
            <>
              <header className="flex flex-wrap items-start gap-2 px-3 py-2">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <ProjectIdentity project={activeProject} />
                    <h2 title={activeProject.name} className="truncate text-base font-semibold">{activeProject.name}</h2>
                    <Badge variant="outline">rev {activeProject.revision}</Badge>
                  </div>
                  {activeProject.description ? (
                    <p className="truncate text-xs text-muted-foreground">{activeProject.description}</p>
                  ) : (
                    <p className="text-xs text-muted-foreground">
                      {activeProject.environmentCount} environments · {activeProject.variableCount} variables
                    </p>
                  )}
                </div>
                <Button type="button" variant="outline" size="sm" onClick={() => setProjectDialog({ kind: "edit", project: activeProject })}>
                  <Pencil /> Edit
                </Button>
                <DropdownMenu>
                  <DropdownMenuTrigger render={<Button type="button" variant="outline" size="sm" />}>
                    More <ChevronDown />
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-56">
                    <DropdownMenuItem onClick={() => setProjectDialog({ kind: "duplicate", project: activeProject })}>
                      <Copy /> Duplicate project
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => setProjectDialog({ kind: "default-environment", project: activeProject })}>
                      <Star /> Default environment
                    </DropdownMenuItem>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem variant="destructive" onClick={() => setProjectDialog({ kind: "remove", project: activeProject })}>
                      <Trash2 /> Remove project
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              </header>

              <EnvironmentTabs
                environments={environments}
                activeId={activeEnvironment?.id}
                actions={{
                  onSelect: (environment) => void openEnvironment(activeProject.name, environment.name),
                  onCreate: () => setEnvironmentDialog({ kind: "create" }),
                  onRename: (environment) => setEnvironmentDialog({ kind: "rename", environment }),
                  onClone: (environment) => setEnvironmentDialog({ kind: "clone", environment }),
                  onRemove: (environment) => setEnvironmentDialog({ kind: "remove", environment }),
                  onSetDefault: (environment) => void setDefaultEnvironment(environment),
                }}
              />

              {!activeEnvironment ? (
                <Empty className="m-4 flex-1">
                  <EmptyHeader>
                    <EmptyMedia variant="icon"><FolderGit2 /></EmptyMedia>
                    <EmptyTitle>No environment selected</EmptyTitle>
                    <EmptyDescription>Create an environment to hold variables and run commands.</EmptyDescription>
                  </EmptyHeader>
                  <Button type="button" size="sm" onClick={() => setEnvironmentDialog({ kind: "create" })}>
                    <Plus /> Create environment
                  </Button>
                </Empty>
              ) : (
                <div className="flex min-h-0 flex-1 flex-col overflow-y-auto xl:grid xl:grid-cols-[minmax(0,1fr)_340px] xl:overflow-hidden">
                  <section
                    id="environment-panel"
                    role="tabpanel"
                    aria-labelledby={`environment-tab-${activeEnvironment.id}`}
                    className="flex min-h-0 min-w-0 flex-col max-xl:shrink-0"
                  >
                    <div className="flex flex-wrap items-center gap-1.5 px-3 py-2">
                      <div className="min-w-0 w-full sm:w-auto sm:flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="truncate text-sm font-semibold">{activeEnvironment.name}</h3>
                          {activeEnvironment.isDefault ? <Badge variant="secondary">default</Badge> : null}
                          <Badge variant="outline">{activeEnvironment.sensitiveCount} sensitive</Badge>
                          <Badge variant="outline">rev {activeEnvironment.revision}</Badge>
                        </div>
                        {activeEnvironment.description ? (
                          <p className="truncate text-xs text-muted-foreground">{activeEnvironment.description}</p>
                        ) : null}
                      </div>
                      <Button type="button" variant="outline" size="sm" onClick={() => setImportOpen(true)}>
                        <Import /> Import .env
                      </Button>
                      {environments.length < 2 ? (
                        <Tooltip>
                          <TooltipTrigger render={<span className="inline-flex" />}>
                            <Button type="button" variant="outline" size="sm" disabled>
                              <ArrowLeftRight /> Compare
                            </Button>
                          </TooltipTrigger>
                          <TooltipContent>Create a second environment to compare.</TooltipContent>
                        </Tooltip>
                      ) : (
                        <Button type="button" variant="outline" size="sm" onClick={() => setCompareOpen(true)}>
                          <ArrowLeftRight /> Compare
                        </Button>
                      )}
                      <Button type="button" variant="outline" size="sm" onClick={() => setHistoryOpen(true)}>
                        <History /> History
                      </Button>
                      <Button type="button" variant="outline" size="sm" disabled={validating} onClick={() => void runValidation()}>
                        <ShieldCheck /> {validating ? "Validating…" : "Validate"}
                      </Button>
                    </div>
                    {loadingEnvironment ? (
                      <div className="grid gap-2 p-3" aria-busy="true">
                        <Skeleton className="h-8 w-full" />
                        <Skeleton className="h-8 w-full" />
                        <Skeleton className="h-8 w-2/3" />
                      </div>
                    ) : (
                      <VariableTable
                        variables={environmentDetails?.variables ?? []}
                        issues={issuesByVariable}
                        selected={selectedVariableIds}
                        onSelectedChange={setSelectedVariableIds}
                        onAdd={() => setVariableEditor({ open: true })}
                        onEdit={(variable) => setVariableEditor({ open: true, variable })}
                        onRemove={setVariableToRemove}
                        onBulkRemove={setBulkRemove}
                        validated={validation !== null}
                      />
                    )}
                  </section>
                  <ExecutionBuilder
                    service={service}
                    project={activeProject.name}
                    environments={environments}
                    activeEnvironment={activeEnvironment}
                    onExecuted={() => void refreshCurrent()}
                  />
                </div>
              )}
            </>
          )}
        </div>
      </div>

      <ProjectDialog
        request={projectDialog}
        environments={environments}
        service={service}
        onClose={() => setProjectDialog(null)}
        onChanged={(selectProject) => {
          setNotice("Project updated.")
          void (async () => {
            const rows = await service.listProjects().catch(() => null)
            if (rows) setProjects(rows)
            const target =
              selectProject ??
              (rows?.some((item) => item.name === selectedProject) ? selectedProject : rows?.[0]?.name)
            if (target) {
              await openProject(target)
            } else {
              setSelectedProject("")
              setSelectedEnvironment("")
              setProjectDetails(null)
              setEnvironmentDetails(null)
            }
          })()
        }}
      />
      <EnvironmentDialog
        request={environmentDialog}
        project={activeProject?.name ?? ""}
        service={service}
        onClose={() => setEnvironmentDialog(null)}
        onChanged={(selectEnvironment) => {
          setNotice("Environment updated.")
          void refreshCurrent(selectEnvironment)
        }}
      />
      {activeProject && activeEnvironment ? (
        <>
          <VariableEditorDialog
            open={variableEditor.open}
            request={variableEditor.variable ? { variable: variableEditor.variable } : null}
            project={activeProject.name}
            environment={activeEnvironment.name}
            service={service}
            credentialService={credentialService}
            onOpenChange={(open) => setVariableEditor((current) => ({ ...current, open }))}
            onSaved={() => {
              setNotice("Variable saved.")
              void refreshCurrent()
            }}
          />
          <ImportEnvironmentDialog
            open={importOpen}
            project={activeProject.name}
            environment={activeEnvironment.name}
            service={service}
            onOpenChange={setImportOpen}
            onImported={() => void refreshCurrent()}
          />
          <CompareEnvironmentSheet
            open={compareOpen}
            project={activeProject.name}
            environment={activeEnvironment}
            environments={environments}
            service={service}
            onOpenChange={setCompareOpen}
          />
          <RevisionHistoryDialog
            open={historyOpen}
            environmentName={activeEnvironment.name}
            history={environmentDetails?.revisionHistory ?? []}
            onOpenChange={setHistoryOpen}
          />
          <ValidationReportDialog
            open={validationOpen}
            report={validation}
            busy={validating}
            onRun={() => void runValidation()}
            onOpenChange={setValidationOpen}
          />
        </>
      ) : null}
      <AlertDialog open={variableToRemove !== null} onOpenChange={(open) => { if (!open && !removing) { setVariableToRemove(null); setRemoveError(null) } }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove variable {variableToRemove?.name}?</AlertDialogTitle>
            <AlertDialogDescription>
              The variable and its encrypted value or credential reference are removed from this environment.
              This cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {removeError ? (
            <p role="alert" className="text-sm text-destructive">
              {removeError}
            </p>
          ) : null}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={removing}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={removing}
              onClick={(event) => {
                event.preventDefault()
                if (variableToRemove) void removeVariable(variableToRemove)
              }}
            >
              {removing ? "Removing…" : "Remove variable"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <AlertDialog open={bulkRemove !== null} onOpenChange={(open) => { if (!open && !removing) setBulkRemove(null) }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove {bulkRemove?.length} selected variables?</AlertDialogTitle>
            <AlertDialogDescription>
              <span className="block">
                Each variable is removed individually. If the backend refuses one, the others still complete and
                the failure is reported. This cannot be undone.
              </span>
              {bulkRemove && bulkRemove.length > 0 ? (
                <span className="mt-2 block font-mono text-xs">
                  {bulkRemove.slice(0, 5).map((variable) => variable.name).join(", ")}
                  {bulkRemove.length > 5 ? ` and ${bulkRemove.length - 5} more` : ""}
                </span>
              ) : null}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={removing}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={removing}
              onClick={(event) => {
                event.preventDefault()
                if (bulkRemove) void removeVariables(bulkRemove)
              }}
            >
              {removing ? "Removing…" : "Remove selected"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </TooltipProvider>
  )
}
