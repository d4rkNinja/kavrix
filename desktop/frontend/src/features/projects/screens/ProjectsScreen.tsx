import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import {
  Activity,
  ArrowLeftRight,
  Bot,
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
  DialogFooter,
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
import { Input } from "@/components/ui/input"
import { Skeleton } from "@/components/ui/skeleton"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { toast } from "@/components/ui/toast"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import { EntityIcon } from "@/components/pickers"
import type { CredentialService } from "@/features/credentials/service"
import type { OrganizationService } from "@/features/organization/contracts"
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
import { ExecutionHistorySection } from "../components/ExecutionHistorySection"
import { CompareEnvironmentSheet } from "../components/CompareEnvironmentSheet"
import { EnvironmentDialog, type EnvironmentDialogRequest } from "../components/EnvironmentDialog"
import { EnvironmentTabs } from "../components/EnvironmentTabs"
import { ImportEnvironmentDialog } from "../components/ImportEnvironmentDialog"
import { AgentInstructionsDialog } from "../components/AgentInstructionsDialog"
import { RunEnvironmentSheet } from "../components/RunEnvironmentSheet"
import { ProjectDialog, type ProjectDialogRequest } from "../components/ProjectDialog"
import { ProjectOverviewSection } from "../components/ProjectOverviewSection"
import { ProjectSettingsSection } from "../components/ProjectSettingsSection"
import { RunConfigurationsSection } from "../components/RunConfigurationsSection"
import { RevisionHistoryDialog, ValidationReportDialog } from "../components/EnvironmentInsightDialogs"
import { VariableEditorDialog } from "../components/VariableEditorDialog"
import { VariableTable } from "../components/VariableTable"

function message(cause: unknown, fallback: string): string {
  return cause instanceof Error ? cause.message : fallback
}

/**
 * Optional user-authored project icon and color, rendered as the shared
 * entity glyph tinted by the stored color. The mark is decorative: the
 * project name beside it stays the accessible label. Legacy free-text
 * values resolve to the default glyph / default tint inside `EntityIcon`
 * instead of leaking raw text.
 */
function ProjectIdentity({ project }: { project: ProjectSummary }) {
  const icon = project.icon?.trim()
  const color = project.color?.trim()
  if (!icon && !color) return null
  return (
    <span className="flex min-w-0 shrink-0 items-center gap-1" aria-hidden="true">
      <EntityIcon icon={icon} color={color} className="size-3.5" />
    </span>
  )
}

export type ProjectsScreenDialogRequest =
  | { kind: "project"; request: ProjectDialogRequest }
  | { kind: "environment"; request: EnvironmentDialogRequest }
  | { kind: "agent-instructions"; project: ProjectSummary; environment: EnvironmentSummary }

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
  organizationService,
  projects,
  projectsLoading = false,
  onProjectsChanged,
  selectedProject,
  onSelectProject,
  selectedEnvironment: controlledEnvironment,
  onSelectEnvironment,
  onEnvironmentRequestCleared,
  createProjectSignal = 0,
  dialogRequestSignal = null,
  onConsumeDialogRequest,
  onDirtyChange,
  onOpenUsage,
  profileLabel,
  vaultLabel,
  onOpenCredential,
}: {
  service: ProjectsService
  credentialService: CredentialService
  /** Optional folder/tag metadata for the credential-reference picker. */
  organizationService?: OrganizationService
  projects: ProjectSummary[]
  projectsLoading?: boolean
  onProjectsChanged: () => void
  selectedProject: string
  onSelectProject: (name: string) => void
  /**
   * Environment selection owned by the shell (sidebar explorer). When
   * provided, every internal selection change reports back through
   * `onSelectEnvironment` and external changes drive this screen.
   */
  selectedEnvironment?: string | null
  onSelectEnvironment?: (name: string | null) => void
  /**
   * Fires once per external selection that does not name an environment
   * of the loaded project, so the shell can drop its pending request
   * instead of leaving a stale selection highlighted.
   */
  onEnvironmentRequestCleared?: () => void
  createProjectSignal?: number
  /**
   * One-shot dialog requests raised from the sidebar context menus. The
   * dialogs stay owned here so there is exactly one implementation of each
   * mutation; the caller consumes the request via `onConsumeDialogRequest`.
   */
  dialogRequestSignal?: { request: ProjectsScreenDialogRequest; nonce: number } | null
  onConsumeDialogRequest?: () => void
  onDirtyChange?: (dirty: boolean) => void
  /** Opens the global usage investigation pre-filtered to this project. */
  onOpenUsage?: (projectId: string) => void
  /** Non-secret active datastore profile label/id for agent-instructions context. */
  profileLabel?: string
  /** Non-secret active vault display label for agent-instructions context. */
  vaultLabel?: string
  /** Opens a referenced credential in the credentials workspace. */
  onOpenCredential?: (credentialId: string) => void
}) {
  const [projectDetails, setProjectDetails] = useState<{ project: ProjectSummary; environments: EnvironmentSummary[] } | null>(null)
  const [internalEnvironment, setInternalEnvironment] = useState("")
  const selectedEnvironment = controlledEnvironment === undefined ? internalEnvironment : (controlledEnvironment ?? "")
  const [environmentDetails, setEnvironmentDetails] = useState<EnvironmentDetails | null>(null)
  const [validation, setValidation] = useState<ValidationReport | null>(null)
  const [selectedVariableIds, setSelectedVariableIds] = useState<ReadonlySet<string>>(new Set())
  const [runOpen, setRunOpen] = useState(false)
  const [agentInstructionsOpen, setAgentInstructionsOpen] = useState(false)
  const [agentInstructionsTarget, setAgentInstructionsTarget] = useState<{
    project: ProjectSummary
    environment: EnvironmentSummary
  } | null>(null)
  // Run-configuration names for the agent-instructions prompt, fetched
  // lazily when the dialog opens (metadata only; refreshed per open).
  const [agentRunConfigurations, setAgentRunConfigurations] = useState<
    Array<{ name: string; isDefault?: boolean }>
  >([])
  const [projectDetailsOpen, setProjectDetailsOpen] = useState(false)
  const [technicalDetailsOpen, setTechnicalDetailsOpen] = useState(false)
  const [loadingEnvironment, setLoadingEnvironment] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [section, setSection] = useState("environments")
  const [projectRoot, setProjectRoot] = useState<string | null>(null)
  const [runConfigurationPreset, setRunConfigurationPreset] = useState<string | null>(null)
  const [projectDialog, setProjectDialog] = useState<ProjectDialogRequest | null>(null)
  const [environmentDialog, setEnvironmentDialog] = useState<EnvironmentDialogRequest | null>(null)
  const [variableEditor, setVariableEditor] = useState<{ open: boolean; variable?: EnvironmentVariable }>({ open: false })
  const [variableToRemove, setVariableToRemove] = useState<EnvironmentVariable | null>(null)
  const [bulkRemove, setBulkRemove] = useState<EnvironmentVariable[] | null>(null)
  const [removing, setRemoving] = useState(false)
  // Removal failures must be visible inside the confirmation dialog; the
  // page-level error alert renders behind the modal overlay.
  const [removeError, setRemoveError] = useState<string | null>(null)
  const [duplicateVariable, setDuplicateVariable] = useState<EnvironmentVariable | null>(null)
  const [duplicateName, setDuplicateName] = useState("")
  const [duplicateError, setDuplicateError] = useState<string | null>(null)
  const [duplicating, setDuplicating] = useState(false)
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

  const setSelectedEnvironment = useCallback(
    (name: string) => {
      setInternalEnvironment(name)
      onSelectEnvironment?.(name === "" ? null : name)
    },
    [onSelectEnvironment],
  )

  const loadedProject = useRef("")
  useEffect(() => {
    if (!selectedProject || loadedProject.current === selectedProject) return
    loadedProject.current = selectedProject
    // A controlled environment arriving with the project selection is the
    // preferred environment: a cross-project sidebar click opens exactly
    // that environment instead of the project's default. Read directly
    // from the prop so effect ordering cannot drop it.
    void openProject(selectedProject, controlledEnvironment ?? undefined)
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

  // Sidebar context-menu requests: consumed exactly once, then cleared by
  // the caller so a remount never reopens a completed dialog.
  const dialogNonceRef = useRef(0)
  useEffect(() => {
    if (!dialogRequestSignal || dialogNonceRef.current === dialogRequestSignal.nonce) return
    dialogNonceRef.current = dialogRequestSignal.nonce
    if (dialogRequestSignal.request.kind === "project") {
      setProjectDialog(dialogRequestSignal.request.request)
    } else if (dialogRequestSignal.request.kind === "environment") {
      setEnvironmentDialog(dialogRequestSignal.request.request)
    } else {
      openAgentInstructions(
        dialogRequestSignal.request.project,
        dialogRequestSignal.request.environment,
      )
    }
    onConsumeDialogRequest?.()
  }, [dialogRequestSignal, onConsumeDialogRequest])

  // External environment selection (sidebar explorer): load it when it
  // names an environment of the currently open project. A selection that
  // arrives with a project change is consumed by the project-load effect
  // above; once that project is loaded, later selections load here. A
  // request naming no environment of the loaded project is cleared so
  // the shell drops it instead of highlighting a stale selection.
  const externalEnvRef = useRef<string | null | undefined>(undefined)
  useEffect(() => {
    if (controlledEnvironment === undefined) return
    if (externalEnvRef.current === controlledEnvironment) return
    externalEnvRef.current = controlledEnvironment
    if (!controlledEnvironment || !selectedProject) return
    if (loadedProject.current !== selectedProject) return
    if (environments.some((item) => item.name === controlledEnvironment)) {
      void openEnvironment(selectedProject, controlledEnvironment)
    } else if (projectDetails) {
      onEnvironmentRequestCleared?.()
    }
    // openEnvironment is intentionally invoked once per external selection.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [controlledEnvironment, selectedProject, environments, projectDetails])

  // Referenced credential id → name resolution (metadata only), shared by
  // the variable table and the overview dependency summary. One batched
  // list call per new id set; unresolved ids simply fall back to the id.
  const [referencedCredentialNames, setReferencedCredentialNames] = useState<Map<string, string>>(new Map())
  const referencedCredentialIds = useMemo(() => {
    const ids = new Set<string>()
    for (const variable of environmentDetails?.variables ?? []) {
      if (variable.sourceKind === "credentialReference" && variable.credentialId) {
        ids.add(variable.credentialId)
      }
    }
    return [...ids].sort()
  }, [environmentDetails])
  useEffect(() => {
    if (!credentialService || referencedCredentialIds.length === 0) return
    const missing = referencedCredentialIds.filter((id) => !referencedCredentialNames.has(id))
    if (missing.length === 0) return
    let cancelled = false
    void (async () => {
      try {
        const page = await credentialService.list({ limit: 100, sort: "name", direction: "ascending" })
        if (cancelled) return
        setReferencedCredentialNames((current) => {
          const next = new Map(current)
          for (const credential of page.items) {
            if (missing.includes(credential.id)) next.set(credential.id, credential.name)
          }
          return next
        })
      } catch {
        // Best-effort metadata; rows fall back to the stored id.
      }
    })()
    return () => {
      cancelled = true
    }
    // referencedCredentialNames intentionally excluded: missing set drives the fetch.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [credentialService, referencedCredentialIds])

  // Machine-local root for the open project (display only here; the
  // Settings section owns editing it). A lookup failure reads as unmapped
  // rather than blocking the workspace.
  useEffect(() => {
    if (!selectedProject) {
      setProjectRoot(null)
      return
    }
    let cancelled = false
    service
      .getProjectRoot?.(selectedProject)
      .then((result) => {
        if (!cancelled) setProjectRoot(result.path ?? null)
      })
      .catch(() => {
        if (!cancelled) setProjectRoot(null)
      })
    return () => {
      cancelled = true
    }
  }, [service, selectedProject])

  async function openProject(name: string, preferredEnvironment?: string) {
    const token = ++loadToken.current
    onSelectProject(name)
    setProjectDetails(null)
    setEnvironmentDetails(null)
    // Local selection only until the load resolves: reporting the
    // unverified preferred name would let the shell consume its request
    // before the project confirms that environment exists.
    setInternalEnvironment(preferredEnvironment ?? "")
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
        // Strict validation: required-but-empty direct values are errors,
        // not a separate state the table has to guess at.
        const report = await service.validateEnvironment(project, environment, true)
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

  // Success is reported only after the engine confirms the mutation
  // (callers invoke this after their awaited service call resolves), and
  // it is transient by design: a toast, never a persistent banner.
  function completed(label: string, selectEnvironment?: string) {
    toast.add({ title: label })
    void refreshCurrent(selectEnvironment)
  }

  // Open agent instructions for one environment and refresh the saved
  // run-configuration names it may include. Names are metadata only.
  function loadAgentRunConfigurations(projectName: string) {
    service
      .listRunConfigurations?.(projectName)
      .then((rows) => {
        setAgentRunConfigurations(rows.map((row) => ({ name: row.name, isDefault: row.isDefault })))
      })
      .catch(() => undefined)
  }

  function openAgentInstructions(project: ProjectSummary, environment: EnvironmentSummary) {
    setAgentInstructionsTarget({ project, environment })
    setAgentRunConfigurations([])
    setAgentInstructionsOpen(true)
    loadAgentRunConfigurations(project.name)
  }

  function regenerateAgentInstructions() {
    if (!agentInstructionsTarget) return
    loadAgentRunConfigurations(agentInstructionsTarget.project.name)
    if (agentInstructionsTarget.environment.id === activeEnvironment?.id) {
      void refreshCurrent(agentInstructionsTarget.environment.name)
    }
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
      const report = await service.validateEnvironment(activeProject.name, activeEnvironment.name, true)
      setValidation(report)
      setValidationOpen(true)
    } catch (cause) {
      setError(message(cause, "Validation failed."))
    } finally {
      setValidating(false)
    }
  }

  function openDuplicate(variable: EnvironmentVariable) {
    setDuplicateError(null)
    setDuplicateName(`${variable.name}_COPY`)
    setDuplicateVariable(variable)
  }

  async function duplicateVariableSubmit() {
    if (!activeProject || !activeEnvironment || !duplicateVariable) return
    const target = duplicateName.trim()
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(target)) {
      setDuplicateError(
        "Use letters, digits and underscores, starting with a letter or underscore.",
      )
      return
    }
    if (
      (environmentDetails?.variables ?? []).some(
        (item) => item.name.toLowerCase() === target.toLowerCase(),
      )
    ) {
      setDuplicateError("A variable with this name already exists in this environment.")
      return
    }
    setDuplicating(true)
    setDuplicateError(null)
    try {
      if (duplicateVariable.sourceKind === "credentialReference") {
        await service.addVariable(activeProject.name, activeEnvironment.name, {
          variable: target,
          source: {
            credentialId: duplicateVariable.credentialId,
            fieldKey: duplicateVariable.fieldKey,
          },
          sensitive: duplicateVariable.sensitive,
          required: duplicateVariable.required,
          description: duplicateVariable.description,
        })
      } else {
        // A direct value is write-only: it cannot be read back to copy, so
        // duplicating a direct variable opens the editor instead.
        setDuplicateVariable(null)
        setVariableEditor({ open: true })
        return
      }
      setDuplicateVariable(null)
      completed(`Duplicated ${duplicateVariable.name} as ${target}.`)
    } catch (cause) {
      setDuplicateError(message(cause, "The variable could not be duplicated."))
    } finally {
      setDuplicating(false)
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
      else toast.add({ title: `Removed ${variables.length} variables.` })
      await refreshCurrent()
    } finally {
      setRemoving(false)
    }
  }

  return (
    <TooltipProvider>
      <div className="flex min-h-0 flex-1 flex-col">


        <div className="flex min-h-0 min-w-0 flex-1 flex-col">
          {error ? (
            <PageBody className="flex-none gap-2">
              <Alert variant="destructive">
                <AlertDescription className="flex items-center justify-between gap-2">
                  <span>{error}</span>
                  <Button type="button" variant="ghost" size="xs" onClick={() => setError(null)}>Dismiss</Button>
                </AlertDescription>
              </Alert>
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
                  <p className="mt-0.5 truncate text-xs text-muted-foreground">
                    {activeProject.environmentCount} environment{activeProject.environmentCount === 1 ? "" : "s"}
                    {" · "}
                    {activeProject.variableCount} variable{activeProject.variableCount === 1 ? "" : "s"}
                    {activeProject.workingDirectory ? ` · dir ${activeProject.workingDirectory}` : ""}
                    {projectRoot ? " · " : ""}
                    {projectRoot ? <span className="font-mono">{projectRoot}</span> : null}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <Button type="button" size="sm" onClick={() => setRunOpen(true)}>
                    <Play /> Run
                  </Button>
                  <Tooltip>
                    <TooltipTrigger
                      render={
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={!activeEnvironment}
                          onClick={() => {
                            if (!activeEnvironment) return
                            openAgentInstructions(activeProject, activeEnvironment)
                          }}
                        />
                      }
                    >
                      <Bot /> Copy agent instructions
                    </TooltipTrigger>
                    <TooltipContent>
                      {activeEnvironment
                        ? `Copy a setup prompt for ${activeEnvironment.name}`
                        : "Select an environment first"}
                    </TooltipContent>
                  </Tooltip>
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

              <Tabs
                value={section}
                onValueChange={setSection}
                className="flex min-h-0 flex-1 flex-col gap-0"
              >
                <TabsList variant="line" aria-label="Project sections" className="shrink-0 px-4">
                  <TabsTrigger value="overview">Overview</TabsTrigger>
                  <TabsTrigger value="environments">Environments</TabsTrigger>
                  <TabsTrigger value="run-configurations">Run configurations</TabsTrigger>
                  <TabsTrigger value="history">Execution history</TabsTrigger>
                  <TabsTrigger value="settings">Settings</TabsTrigger>
                </TabsList>

                <TabsContent value="overview" className="min-h-0 flex-1 overflow-x-clip overflow-y-auto">
                  <ProjectOverviewSection
                    project={activeProject}
                    environments={environments}
                    environmentDetails={environmentDetails}
                    projectRoot={projectRoot}
                    credentialNames={referencedCredentialNames}
                    onOpenCredential={onOpenCredential}
                  />
                </TabsContent>

                <TabsContent value="environments" className="flex min-h-0 flex-1 flex-col">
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
                  onAgentInstructions: (environment) => {
                    openAgentInstructions(activeProject, environment)
                  },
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
                          <DropdownMenuItem
                            onClick={() => openAgentInstructions(activeProject, activeEnvironment)}
                          >
                            <Bot /> Copy agent instructions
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
                        onImport={() => setImportOpen(true)}
                        onEdit={(variable) => setVariableEditor({ open: true, variable })}
                        onDuplicate={openDuplicate}
                        onRemove={setVariableToRemove}
                        onBulkRemove={setBulkRemove}
                        credentialService={credentialService}
                        credentialNames={referencedCredentialNames}
                        onOpenCredential={onOpenCredential}
                      />
                    )}
                  </section>
                </div>
              )}
                </TabsContent>

                <TabsContent value="run-configurations" className="min-h-0 flex-1 overflow-x-clip overflow-y-auto">
                  <RunConfigurationsSection
                    service={service}
                    project={activeProject.name}
                    environments={environments}
                    onRunConfiguration={(configuration) => {
                      setRunConfigurationPreset(configuration.id)
                      setRunOpen(true)
                    }}
                  />
                </TabsContent>

                <TabsContent value="history" className="min-h-0 flex-1 overflow-x-clip overflow-y-auto">
                  <ExecutionHistorySection
                    service={service}
                    projectId={activeProject.id}
                    onOpenUsage={() => onOpenUsage?.(activeProject.id)}
                  />
                </TabsContent>

                <TabsContent value="settings" className="min-h-0 flex-1 overflow-x-clip overflow-y-auto">
                  <ProjectSettingsSection
                    service={service}
                    project={activeProject}
                    environments={environments}
                    onEditProject={() => setProjectDialog({ kind: "edit", project: activeProject })}
                    onRemoveProject={() => setProjectDialog({ kind: "remove", project: activeProject })}
                    onChanged={(selectEnvironment) => void refreshCurrent(selectEnvironment)}
                  />
                </TabsContent>
              </Tabs>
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
          toast.add({ title: "Project updated." })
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
          toast.add({ title: "Environment updated." })
          onProjectsChanged()
          const targetProject =
            (environmentDialog && "project" in environmentDialog ? environmentDialog.project : undefined) ??
            activeProject?.name
          if (targetProject && targetProject === selectedProject) {
            void refreshCurrent(selectEnvironment)
          }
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
            organizationService={organizationService}
            existingNames={(environmentDetails?.variables ?? []).map((item) => item.name)}
            onOpenImport={() => setImportOpen(true)}
            onOpenChange={(open) => setVariableEditor((current) => ({ ...current, open }))}
            onSaved={() => {
              toast.add({ title: "Variable saved." })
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
      {activeProject ? (
        <RunEnvironmentSheet
          open={runOpen}
          onOpenChange={(open) => {
            setRunOpen(open)
            if (!open) setRunConfigurationPreset(null)
          }}
          service={service}
          project={activeProject.name}
          projectWorkingDirectorySegment={activeProject.workingDirectory ?? null}
          environments={environments}
          activeEnvironment={activeEnvironment}
          runConfigurationId={runConfigurationPreset ?? undefined}
          onExecuted={() => void refreshCurrent()}
        />
      ) : null}
      {agentInstructionsTarget ? (
        <AgentInstructionsDialog
          open={agentInstructionsOpen}
          onOpenChange={setAgentInstructionsOpen}
          onRegenerate={regenerateAgentInstructions}
          input={{
            projectName: agentInstructionsTarget.project.name,
            environmentName: agentInstructionsTarget.environment.name,
            profileLabel,
            vaultLabel,
            projectDescription: agentInstructionsTarget.project.description ?? null,
            environmentDescription: agentInstructionsTarget.environment.description ?? null,
            projectWorkingDirectorySegment: agentInstructionsTarget.project.workingDirectory ?? null,
            environmentWorkingDirectorySegment:
              agentInstructionsTarget.environment.workingDirectory ?? null,
            runConfigurations: agentRunConfigurations,
            variableNames:
              agentInstructionsTarget.environment.id === activeEnvironment?.id
                ? environmentDetails?.variables.map((variable) => variable.name)
                : undefined,
          }}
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
      <Dialog
        open={duplicateVariable !== null}
        onOpenChange={(next) => {
          if (!next && !duplicating) {
            setDuplicateVariable(null)
            setDuplicateError(null)
          }
        }}
      >
        <DialogContent size="md" framed>
          <DialogHeader>
            <DialogTitle>
              Duplicate {duplicateVariable?.name ?? "variable"}
            </DialogTitle>
            <DialogDescription>
              {duplicateVariable?.sourceKind === "credentialReference"
                ? "Creates a new variable pointing at the same credential field, with the same sensitivity, required flag, and description."
                : "Direct values are write-only and cannot be read back to copy. Duplicating opens a fresh editor instead."}
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="grid gap-1.5">
              <label htmlFor="duplicate-variable-name" className="text-sm font-medium">
                New name
              </label>
              <Input
                id="duplicate-variable-name"
                className="font-mono"
                value={duplicateName}
                disabled={duplicating}
                onChange={(event) => {
                  setDuplicateName(event.target.value)
                  if (duplicateError) setDuplicateError(null)
                }}
                autoComplete="off"
                spellCheck={false}
              />
              {duplicateError ? (
                <p role="alert" className="text-xs text-destructive">{duplicateError}</p>
              ) : null}
            </div>
          </div>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={duplicating}
              onClick={() => {
                setDuplicateVariable(null)
                setDuplicateError(null)
              }}
            >
              Cancel
            </Button>
            <Button
              type="button"
              disabled={duplicating}
              onClick={() => void duplicateVariableSubmit()}
            >
              {duplicating ? "Duplicating…" : "Duplicate variable"}
            </Button>
          </DialogFooter>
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
