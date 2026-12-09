import { useEffect, useMemo, useRef, useState } from "react"
import type { CSSProperties } from "react"
import {
  Activity,
  ArrowLeftRight,
  ChevronDown,
  Copy,
  FolderGit2,
  History,
  Import,
  MoreHorizontal,
  Pencil,
  Play,
  Plus,
  ShieldCheck,
  Star,
  Trash2,
} from "lucide-react"

import { PageBody, PageHeader } from "@/components/layout/page"
import { DetailItem, DetailList, Toolbar } from "@/components/layout/section"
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
import { Button } from "@/components/ui/button"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
import { Skeleton } from "@/components/ui/skeleton"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import type { CredentialService } from "@/features/credentials/service"
import { formatTimestamp } from "@/lib/format"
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
import { ImportEnvironmentDialog } from "../components/ImportEnvironmentDialog"
import { RunEnvironmentSheet } from "../components/RunEnvironmentSheet"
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
  projects,
  projectsLoading = false,
  onProjectsChanged,
  selectedProject,
  onSelectProject,
  createProjectSignal = 0,
  onDirtyChange,
  onOpenUsage,
}: {
  service: ProjectsService
  credentialService: CredentialService
  projects: ProjectSummary[]
  projectsLoading?: boolean
  onProjectsChanged: () => void
  selectedProject: string
  onSelectProject: (name: string) => void
  createProjectSignal?: number
  onDirtyChange?: (dirty: boolean) => void
  /** Opens the global usage investigation pre-filtered to this project. */
  onOpenUsage?: (projectId: string) => void
}) {
  const [projectDetails, setProjectDetails] = useState<{ project: ProjectSummary; environments: EnvironmentSummary[] } | null>(null)
  const [selectedEnvironment, setSelectedEnvironment] = useState("")
  const [environmentDetails, setEnvironmentDetails] = useState<EnvironmentDetails | null>(null)
  const [validation, setValidation] = useState<ValidationReport | null>(null)
  const [selectedVariableIds, setSelectedVariableIds] = useState<ReadonlySet<string>>(new Set())
  const [runOpen, setRunOpen] = useState(false)
  const [projectDetailsOpen, setProjectDetailsOpen] = useState(false)
  const [technicalDetailsOpen, setTechnicalDetailsOpen] = useState(false)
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
  const defaultEnvironmentName = environments.find(
    (item) => item.id === activeProject?.defaultEnvironmentId,
  )?.name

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

  const loadedProject = useRef("")
  useEffect(() => {
    if (!selectedProject || loadedProject.current === selectedProject) return
    loadedProject.current = selectedProject
    void openProject(selectedProject)
    // openProject is intentionally invoked once per externally selected name.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedProject])

  // Starts at zero so a create request raised before this screen mounted
  // (for example from the projects inventory) still opens exactly once.
  const createSignalRef = useRef(0)
  useEffect(() => {
    if (createSignalRef.current === createProjectSignal) return
    createSignalRef.current = createProjectSignal
    setProjectDialog({ kind: "create" })
  }, [createProjectSignal])

  async function openProject(name: string, preferredEnvironment?: string) {
    const token = ++loadToken.current
    onSelectProject(name)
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
    onProjectsChanged()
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
      <div className="flex min-h-0 flex-1 flex-col">


        <div className="flex min-h-0 min-w-0 flex-1 flex-col">
          {error || notice ? (
            <PageBody className="flex-none gap-2">
              {error ? (
                <Alert variant="destructive">
                  <AlertDescription className="flex items-center justify-between gap-2">
                    <span>{error}</span>
                    <Button type="button" variant="ghost" size="xs" onClick={() => setError(null)}>Dismiss</Button>
                  </AlertDescription>
                </Alert>
              ) : null}
              {notice ? (
                <Alert>
                  <AlertDescription className="flex items-center justify-between gap-2">
                    <span>{notice}</span>
                    <Button type="button" variant="ghost" size="xs" onClick={() => setNotice(null)}>Dismiss</Button>
                  </AlertDescription>
                </Alert>
              ) : null}
            </PageBody>
          ) : null}
          {!activeProject ? (
            projectsLoading ? (
              <PageBody aria-busy="true" className="gap-2">
                <Skeleton className="h-8 w-1/3" />
                <Skeleton className="h-40 w-full" />
              </PageBody>
            ) : (
              <Empty className="m-4 flex-1">
                <EmptyHeader>
                  <EmptyMedia variant="icon"><FolderGit2 /></EmptyMedia>
                  <EmptyTitle>No project selected</EmptyTitle>
                  <EmptyDescription>Select a project in the sidebar or create a new one to manage environments.</EmptyDescription>
                </EmptyHeader>
                <Button type="button" size="sm" onClick={() => setProjectDialog({ kind: "create" })}>
                  <Plus /> Create project
                </Button>
              </Empty>
            )
          ) : (
            <>
              <PageHeader>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <ProjectIdentity project={activeProject} />
                    <h1 title={activeProject.name} className="truncate text-page-title font-semibold tracking-tight text-balance">{activeProject.name}</h1>
                  </div>
                  <p className="mt-1 truncate text-sm text-muted-foreground">
                    {activeProject.description ?? `${activeProject.environmentCount} environments · ${activeProject.variableCount} variables`}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <Button type="button" size="sm" onClick={() => setRunOpen(true)}>
                    <Play /> Run
                  </Button>
                  <Button type="button" variant="outline" size="sm" onClick={() => setProjectDialog({ kind: "edit", project: activeProject })}>
                    <Pencil /> Edit
                  </Button>
                  <DropdownMenu>
                    <DropdownMenuTrigger render={<Button type="button" variant="outline" size="icon-sm" aria-label="More project actions" />}>
                      <MoreHorizontal />
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end" className="w-56">
                      <DropdownMenuItem onClick={() => setProjectDetailsOpen(true)}>
                        <FolderGit2 /> Project details
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => onOpenUsage?.(activeProject.id)}>
                        <Activity /> Project usage
                      </DropdownMenuItem>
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
                </div>
              </PageHeader>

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
                <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
                  <section
                    id="environment-panel"
                    role="tabpanel"
                    aria-labelledby={`environment-tab-${activeEnvironment.id}`}
                    className="flex min-h-0 min-w-0 flex-1 flex-col max-xl:shrink-0"
                  >
                    <Toolbar className="border-b-0">
                      <div className="min-w-0 w-full sm:w-auto sm:flex-1">
                        <div className="flex items-center gap-1.5">
                          <h2 className="truncate text-sm font-semibold">{activeEnvironment.name}</h2>
                          {activeEnvironment.isDefault ? (
                            <Tooltip>
                              <TooltipTrigger render={<Star className="size-3.5 shrink-0 fill-current text-muted-foreground" aria-label="Default environment" />} />
                              <TooltipContent>Default environment for new executions</TooltipContent>
                            </Tooltip>
                          ) : null}
                        </div>
                        <p className="truncate text-xs text-muted-foreground">
                          {activeEnvironment.variableCount} environment variable{activeEnvironment.variableCount === 1 ? "" : "s"}
                          {activeEnvironment.description ? ` · ${activeEnvironment.description}` : ""}
                        </p>
                      </div>
                      <Button type="button" variant="outline" size="sm" onClick={() => setImportOpen(true)}>
                        <Import /> Import .env
                      </Button>
                      <DropdownMenu>
                        <DropdownMenuTrigger render={<Button type="button" variant="outline" size="sm" aria-label="More environment actions" />}>
                          <MoreHorizontal />
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end" className="w-56">
                          <DropdownMenuItem onClick={() => setHistoryOpen(true)}>
                            <History /> Revision history
                          </DropdownMenuItem>
                          {environments.length < 2 ? (
                            <DropdownMenuItem disabled>
                              <ArrowLeftRight /> Compare (needs 2 environments)
                            </DropdownMenuItem>
                          ) : (
                            <DropdownMenuItem onClick={() => setCompareOpen(true)}>
                              <ArrowLeftRight /> Compare environments
                            </DropdownMenuItem>
                          )}
                          <DropdownMenuItem disabled={validating} onClick={() => void runValidation()}>
                            <ShieldCheck /> {validating ? "Validating…" : "Validate environment"}
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </Toolbar>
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
                      />
                    )}
                  </section>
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
          onProjectsChanged()
          if (selectProject) {
            loadedProject.current = selectProject
            onSelectProject(selectProject)
            void openProject(selectProject)
          } else {
            loadedProject.current = ""
            onSelectProject("")
            setSelectedEnvironment("")
            setProjectDetails(null)
            setEnvironmentDetails(null)
          }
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
      {activeProject && activeEnvironment ? (
        <RunEnvironmentSheet
          open={runOpen}
          onOpenChange={setRunOpen}
          service={service}
          project={activeProject.name}
          environments={environments}
          activeEnvironment={activeEnvironment}
          onExecuted={() => void refreshCurrent()}
        />
      ) : null}
      <Dialog open={projectDetailsOpen} onOpenChange={setProjectDetailsOpen}>
        <DialogContent size="lg">
          <DialogHeader>
            <DialogTitle>Project details</DialogTitle>
            <DialogDescription>
              What {activeProject?.name ?? "this project"} contains. Nothing here changes the project.
            </DialogDescription>
          </DialogHeader>
          {activeProject ? (
            <div className="grid gap-3">
              <DetailList columns={2} className="text-xs">
                <DetailItem mono label="Environments" value={activeProject.environmentCount} />
                <DetailItem mono label="Variables" value={activeProject.variableCount} />
                <DetailItem label="Default environment" value={defaultEnvironmentName ?? "none"} />
                <DetailItem mono label="Revision" value={activeProject.revision} />
                <DetailItem mono label="Created" value={formatTimestamp(activeProject.createdAt)} />
                <DetailItem mono label="Updated" value={formatTimestamp(activeProject.updatedAt)} />
              </DetailList>
              <Collapsible open={technicalDetailsOpen} onOpenChange={setTechnicalDetailsOpen}>
                <CollapsibleTrigger
                  variant="inline"
                  render={<Button type="button" variant="ghost" size="sm" className="justify-start" />}
                >
                  <ChevronDown
                    className={technicalDetailsOpen ? "rotate-180" : undefined}
                    aria-hidden="true"
                  />
                  Technical details
                </CollapsibleTrigger>
                <CollapsibleContent>
                  <DetailList columns={2} className="mt-2 border-t pt-2 text-xs">
                    <DetailItem mono label="Project id" value={activeProject.id} />
                    <DetailItem mono label="Vault id" value={activeProject.vaultId} />
                    <DetailItem mono label="Default environment id" value={activeProject.defaultEnvironmentId ?? "none"} />
                  </DetailList>
                </CollapsibleContent>
              </Collapsible>
            </div>
          ) : null}
        </DialogContent>
      </Dialog>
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
            <Alert variant="destructive">
              <AlertDescription>{removeError}</AlertDescription>
            </Alert>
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
