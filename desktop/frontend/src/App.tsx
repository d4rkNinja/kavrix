import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react"
import type { CSSProperties } from "react"
import {
  Activity,
  Lock,
  Search,
  Settings2,
  ShieldCheck,
  TriangleAlert,
} from "lucide-react"

import { AppTitleBar } from "@/components/app-titlebar"
import { SplashScreen } from "@/components/splash-screen"
import { splashDelays } from "@/components/splash-timing"
import { ViewTransition } from "@/components/view-transition"
import { KavrixMark } from "@/components/kavrix-mark"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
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
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarRail,
  SidebarTrigger,
  useSidebar,
} from "@/components/ui/sidebar"
import { Skeleton } from "@/components/ui/skeleton"
import { createTauriOnboardingService } from "@/features/onboarding/service"
import { createTauriCredentialService } from "@/features/credentials/service"
import type { CredentialAccessStatus, VaultSummary } from "@/features/credentials/contracts"
import { createTauriNoteService } from "@/features/notes/service"
import { createTauriProjectsService } from "@/features/projects/service"
import { createTauriStorageService } from "@/features/storage/service"
import { createKeyRecoveryResetClient } from "@/features/security/recovery-reset"
import { createTauriSecurityService } from "@/features/security/service"
import {
  OrganizationSidebar,
  createTauriOrganizationService,
  type CredentialSection,
  type OrganizationSelection,
} from "@/features/organization"
import { createTauriDashboardService } from "@/features/dashboard/service"
import { shortId } from "@/features/dashboard/shared/format"
import { CredentialsDashboardScreen } from "@/features/dashboard/credentials/CredentialsDashboardScreen"
import { ProjectsDashboardScreen } from "@/features/dashboard/projects/ProjectsDashboardScreen"
import { ProjectsInventory } from "@/features/dashboard/projects/ProjectsInventory"
import { ExecutionDetailSheet } from "@/features/projects/components/ExecutionDetailSheet"
import { ModeSwitcher } from "@/features/workspace/ModeSwitcher"
import { ProjectNavigation, type ProjectsDestination } from "@/features/workspace/ProjectNavigation"
import { VaultSelector } from "@/features/workspace/VaultSelector"
import {
  WorkspaceTransitionOverlay,
  useWorkspaceTransition,
  workspaceTransitionPreference,
} from "@/features/workspace/workspace-transition"
import { useProjectInventory } from "@/features/workspace/use-project-inventory"
import { useVaultMode, type VaultMode } from "@/features/workspace/use-vault-mode"
import { ModeSwitchAtmosphere } from "@/features/workspace/mode-switch-atmosphere"
import {
  WorkspaceCommandPalette,
  type WorkspaceCommand,
} from "@/features/workspace/WorkspaceCommandPalette"
import { useAppearance } from "@/features/appearance/context"

// Mutually exclusive startup and workspace screens are split out of the shell
// bundle. Only the phase the user can actually enter is downloaded.
const OnboardingScreen = lazy(() =>
  import("@/features/onboarding/screens/OnboardingScreen").then((module) => ({
    default: module.OnboardingScreen,
  })),
)
const UnlockScreen = lazy(() =>
  import("@/features/credentials/screens/UnlockScreen").then((module) => ({
    default: module.UnlockScreen,
  })),
)
const RecoveryResetDialog = lazy(() =>
  import("@/features/security/components/RecoveryResetDialog").then((module) => ({
    default: module.RecoveryResetDialog,
  })),
)
const CredentialsScreen = lazy(() =>
  import("@/features/credentials/screens/CredentialsScreen").then((module) => ({
    default: module.CredentialsScreen,
  })),
)
const ProjectsScreen = lazy(() =>
  import("@/features/projects/screens/ProjectsScreen").then((module) => ({
    default: module.ProjectsScreen,
  })),
)
const UsageScreen = lazy(() =>
  import("@/features/projects/screens/UsageScreen").then((module) => ({
    default: module.UsageScreen,
  })),
)
const SecureNotesScreen = lazy(() =>
  import("@/features/notes/screens/SecureNotesScreen").then((module) => ({
    default: module.SecureNotesScreen,
  })),
)
const CredentialTemplatesScreen = lazy(() =>
  import("@/features/credentials/screens/CredentialTemplatesScreen").then((module) => ({
    default: module.CredentialTemplatesScreen,
  })),
)
const SecurityScreen = lazy(() =>
  import("@/features/security/screens/SecurityScreen").then((module) => ({
    default: module.SecurityScreen,
  })),
)
const StorageScreen = lazy(() =>
  import("@/features/storage/screens/StorageScreen").then((module) => ({
    default: module.StorageScreen,
  })),
)

/**
 * Suspense fallback for lazy workspace screens. Delegates to SplashScreen
 * so startup and lazy-load states share one treatment (sentence-case
 * wordmark, mark + sweep, reduced-motion aware) instead of a drifted copy.
 */
function LoadingScreen() {
  return <SplashScreen />
}

function WorkspaceFallback() {
  return (
    <div className="flex min-h-0 flex-1 items-center justify-center p-6" role="status">
      <div className="w-full max-w-sm space-y-3">
        <Skeleton className="h-4 w-40" />
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-4 w-2/3" />
      </div>
    </div>
  )
}

type Phase =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "onboarding" }
  | { kind: "locked"; vaultId?: string }
  | { kind: "unlocked"; status: CredentialAccessStatus }

type ManagementView = "usage" | "security" | "settings"

const MANAGEMENT_ITEMS = [
  { id: "usage", label: "Usage", icon: Activity },
  { id: "security", label: "Security", icon: ShieldCheck },
  { id: "settings", label: "Settings", icon: Settings2 },
] as const

const MANAGEMENT_LABELS: Record<ManagementView, string> = {
  usage: "Usage",
  security: "Security",
  settings: "Settings",
}

function ManagementNavigation({
  active,
  onSelect,
}: {
  active: ManagementView | null
  onSelect: (view: ManagementView) => void
}) {
  return (
    <SidebarGroup className="shrink-0">
      <SidebarGroupLabel>Management</SidebarGroupLabel>
      <SidebarGroupContent>
        <SidebarMenu>
          {MANAGEMENT_ITEMS.map((item) => {
            const Icon = item.icon
            return (
              <SidebarMenuItem key={item.id}>
                <SidebarMenuButton
                  isActive={active === item.id}
                  aria-current={active === item.id ? "page" : undefined}
                  tooltip={item.label}
                  onClick={() => onSelect(item.id)}
                >
                  <Icon aria-hidden="true" />
                  <span className="group-data-[collapsible=icon]:sr-only">{item.label}</span>
                </SidebarMenuButton>
              </SidebarMenuItem>
            )
          })}
        </SidebarMenu>
      </SidebarGroupContent>
    </SidebarGroup>
  )
}

function AppContent() {
  const onboardingService = useMemo(() => createTauriOnboardingService(), [])
  const credentialService = useMemo(() => createTauriCredentialService(), [])
  const noteService = useMemo(() => createTauriNoteService(), [])
  const storageService = useMemo(() => createTauriStorageService(), [])
  const projectsService = useMemo(() => createTauriProjectsService(), [])
  const securityService = useMemo(() => createTauriSecurityService(), [])
  const organizationService = useMemo(() => createTauriOrganizationService(), [])
  const dashboardService = useMemo(() => createTauriDashboardService(), [])
  const recoveryResetClient = useMemo(() => createKeyRecoveryResetClient(), [])
  const [phase, setPhase] = useState<Phase>({ kind: "loading" })
  // The splash holds the loading phase for a minimum beat and fades before the
  // first real screen replaces it; a slow backend simply extends the hold.
  const [splashExiting, setSplashExiting] = useState(false)
  const [forgotOpen, setForgotOpen] = useState(false)
  const [workspaceLanding, setWorkspaceLanding] = useState<VaultMode>("credentials")
  const [checkNonce, setCheckNonce] = useState(0)
  // Bumped after a successful recovery reset so the unlock form remounts with
  // cleared secret state — the old passphrase no longer unlocks the vault.
  const [unlockNonce, setUnlockNonce] = useState(0)

  useEffect(() => {
    let cancelled = false
    const startedAt = performance.now()
    const timers: number[] = []
    // Splash timing: the exit fade starts before the minimum expires, and the
    // phase changes only after the fade, so the first real screen never
    // appears behind a half-faded splash.
    const settle = (next: Phase) => {
      const delays = splashDelays(performance.now() - startedAt)
      timers.push(window.setTimeout(() => setSplashExiting(true), delays.exit))
      timers.push(window.setTimeout(() => setPhase(next), delays.phase))
    }
    setSplashExiting(false)
    ;(async () => {
      try {
        // Onboarding state and vault lock state are independent backend
        // reads, so resolve them concurrently instead of serializing two
        // IPC round trips before the first meaningful screen.
        const [status, access] = await Promise.all([
          onboardingService.status(),
          credentialService.status(),
        ])
        if (cancelled) {
          return
        }
        if (status.state !== "configured") {
          settle({ kind: "onboarding" })
          return
        }
        settle(access.locked ? { kind: "locked" } : { kind: "unlocked", status: access })
      } catch (cause) {
        // A failing backend is not evidence that the vault is unconfigured.
        // Never route an existing installation into onboarding on an error.
        if (!cancelled) {
          settle({
            kind: "error",
            message:
              cause instanceof Error
                ? cause.message
                : "The Kavrix backend did not respond.",
          })
        }
      }
    })()
    return () => {
      cancelled = true
      timers.forEach((timer) => window.clearTimeout(timer))
    }
  }, [onboardingService, credentialService, checkNonce])

  if (phase.kind === "loading") {
    return <SplashScreen exiting={splashExiting} />
  }
  if (phase.kind === "error") {
    return (
      <div className="flex min-h-full items-center justify-center bg-background px-6">
        <div className="w-full max-w-lg space-y-4">
          <Alert variant="destructive">
            <TriangleAlert aria-hidden="true" />
            <AlertTitle>Kavrix could not start</AlertTitle>
            <AlertDescription>{phase.message}</AlertDescription>
          </Alert>
          <div className="flex items-center gap-2">
            <Button
              type="button"
              onClick={() => {
                setPhase({ kind: "loading" })
                setCheckNonce((nonce) => nonce + 1)
              }}
            >
              Retry
            </Button>
            <p className="text-xs text-muted-foreground">
              Nothing was changed. Your vault and settings are untouched.
            </p>
          </div>
        </div>
      </div>
    )
  }
  if (phase.kind === "onboarding") {
    return (
      <ViewTransition className="flex min-h-0 flex-1 flex-col">
        <Suspense fallback={<LoadingScreen />}>
          <OnboardingScreen
            onCompleted={(destination) => {
              if (destination) setWorkspaceLanding(destination)
              setPhase({ kind: "locked" })
            }}
          />
        </Suspense>
      </ViewTransition>
    )
  }
  if (phase.kind === "locked") {
    return (
      <ViewTransition className="flex min-h-0 flex-1 flex-col">
        <Suspense fallback={<LoadingScreen />}>
          <UnlockScreen
            key={unlockNonce}
            service={credentialService}
            vaultId={phase.vaultId}
            onForgotPassphrase={() => setForgotOpen(true)}
            onUnlocked={(status) => setPhase({ kind: "unlocked", status })}
          />
          <RecoveryResetDialog
            open={forgotOpen}
            client={recoveryResetClient}
            onOpenChange={setForgotOpen}
            onPickFile={async (purpose) => {
              try {
                const result = await onboardingService.pickFile({ purpose })
                return result.path
              } catch {
                return null
              }
            }}
            onRecovered={() => setUnlockNonce((nonce) => nonce + 1)}
          />
        </Suspense>
      </ViewTransition>
    )
  }

  return (
    <UnlockedShell
      initialMode={workspaceLanding}
      status={phase.status}
      credentialService={credentialService}
      projectsService={projectsService}
      noteService={noteService}
      storageService={storageService}
      securityService={securityService}
      organizationService={organizationService}
      dashboardService={dashboardService}
      onLocked={() => setPhase({ kind: "locked" })}
      onVaultSwitch={(vaultId) => setPhase({ kind: "locked", vaultId })}
    />
  )
}

type UnlockedShellProps = {
  initialMode: VaultMode
  status: CredentialAccessStatus
  credentialService: ReturnType<typeof createTauriCredentialService>
  projectsService: ReturnType<typeof createTauriProjectsService>
  noteService: ReturnType<typeof createTauriNoteService>
  storageService: ReturnType<typeof createTauriStorageService>
  securityService: ReturnType<typeof createTauriSecurityService>
  organizationService: ReturnType<typeof createTauriOrganizationService>
  dashboardService: ReturnType<typeof createTauriDashboardService>
  onLocked: () => void
  onVaultSwitch: (vaultId?: string) => void
}

function UnlockedShell(props: UnlockedShellProps) {
  return (
    <SidebarProvider
      style={{ "--sidebar-width": "var(--shell-sidebar-width)" } as CSSProperties}
      className="relative h-full overflow-hidden"
    >
      <UnlockedWorkspace {...props} />
    </SidebarProvider>
  )
}

function UnlockedWorkspace({
  initialMode,
  status,
  credentialService,
  projectsService,
  noteService,
  storageService,
  securityService,
  organizationService,
  dashboardService,
  onLocked,
  onVaultSwitch,
}: UnlockedShellProps) {
  const { isMobile, setOpenMobile } = useSidebar()
  const { mode, pendingMode, requestMode, confirmSwitch, cancelSwitch } =
    useVaultMode(initialMode)
  const [dirty, setDirty] = useState(false)
  // Each mode remembers its own destination, so switching back returns where
  // the user was instead of resetting to a default screen.
  const [managementByMode, setManagementByMode] = useState<Record<VaultMode, ManagementView | null>>({
    credentials: null,
    projects: null,
  })
  const management = managementByMode[mode]
  const [credentialSection, setCredentialSection] = useState<CredentialSection>("dashboard")
  const [projectsDestination, setProjectsDestination] = useState<ProjectsDestination>("dashboard")
  const [organizationSelection, setOrganizationSelection] = useState<OrganizationSelection>({ kind: "all" })
  const [organizationRevision, setOrganizationRevision] = useState(0)
  const [selectedProject, setSelectedProject] = useState("")
  const [createProjectSignal, setCreateProjectSignal] = useState(0)
  const [usageProjectId, setUsageProjectId] = useState<string | undefined>(undefined)
  const [pendingProject, setPendingProject] = useState<{ name: string; usage: boolean } | null>(null)
  const [selectedExecutionId, setSelectedExecutionId] = useState<string | null>(null)
  const [commandOpen, setCommandOpen] = useState(false)
  // Appearance → Motion and the OS reduced-motion preference are the single
  // motion authority: full uses the cinematic pass, reduced uses the short
  // scan only, and off commits immediately.
  const { config: appearance, osReducedMotion } = useAppearance()
  const transition = useWorkspaceTransition(
    workspaceTransitionPreference(appearance.motion, osReducedMotion),
  )
  // Set when Usage navigates into a project: keeps the project-selection
  // effect from falling back to the first project before the inventory loads.
  const requestedProject = useRef<string | null>(null)
  const [vaults, setVaults] = useState<VaultSummary[]>([])
  const [pendingVault, setPendingVault] = useState<string | null>(null)
  const credentialSelection = useRef<string | null>(null)
  const projectInventory = useProjectInventory(projectsService, mode === "projects")
  const activeVaultId = status.vaultId

  useEffect(() => {
    let cancelled = false
    credentialService
      .vaults()
      .then((rows) => {
        if (!cancelled) setVaults(rows)
      })
      .catch(() => {
        if (!cancelled) setVaults([])
      })
    return () => {
      cancelled = true
    }
  }, [credentialService])

  useEffect(() => {
    if (mode !== "projects" || management !== null || projectsDestination !== "workspace") return
    const requested = requestedProject.current
    if (requested) {
      if (projectInventory.projects.some((project) => project.name === requested)) {
        requestedProject.current = null
        if (selectedProject !== requested) setSelectedProject(requested)
        return
      }
      if (projectInventory.loading) return
      // The requested project no longer exists; fall back to normal selection.
      requestedProject.current = null
    }
    if (selectedProject && projectInventory.projects.some((project) => project.name === selectedProject)) {
      return
    }
    const first = projectInventory.projects[0]
    if (first) setSelectedProject(first.name)
  }, [
    mode,
    management,
    projectsDestination,
    projectInventory.projects,
    projectInventory.loading,
    selectedProject,
  ])

  function setManagement(view: ManagementView | null, target: VaultMode = mode) {
    setManagementByMode((current) => ({ ...current, [target]: view }))
  }

  function selectMode(next: VaultMode, initiatedByKeyboard = false) {
    if (next === mode) return true
    if (dirty) {
      requestMode(next, true, false)
      return false
    }
    // The mode swap is the transition's midpoint. The overlay finishes on its
    // own timers, independently of any dashboard data still loading.
    // Keyboard switches commit immediately without choreography or the
    // view transition, so focus and selection never diverge.
    transition.run(() => requestMode(next, false, !initiatedByKeyboard), {
      keyboard: initiatedByKeyboard,
    })
    return true
  }

  function selectManagement(view: ManagementView) {
    // Direct navigation from the sidebar always starts from the full picture;
    // only a resource-scoped entry point pre-filters the investigation.
    if (view === "usage") setUsageProjectId(undefined)
    setManagement(view)
    if (isMobile) setOpenMobile(false)
  }

  function selectCredentialSection(section: CredentialSection) {
    setCredentialSection(section)
    setManagement(null)
    if (isMobile) setOpenMobile(false)
  }

  function selectOrganization(next: OrganizationSelection) {
    setOrganizationSelection(next)
    setCredentialSection("credentials")
    setManagement(null)
    if (isMobile) setOpenMobile(false)
  }

  function openProjectFromUsage(projectName: string) {
    requestedProject.current = projectName
    if (dirty) {
      requestMode("projects", true)
      setPendingProject({ name: projectName, usage: true })
      return
    }
    transition.run(() => {
      requestMode("projects", false)
      setSelectedProject(projectName)
      setProjectsDestination("workspace")
      setManagement("usage", "projects")
    })
    if (isMobile) setOpenMobile(false)
  }

  function selectProject(name: string) {
    requestedProject.current = null
    setSelectedProject(name)
    setProjectsDestination("workspace")
    setManagement(null)
    if (isMobile) setOpenMobile(false)
  }

  function openProjectsDestination(destination: ProjectsDestination) {
    setProjectsDestination(destination)
    setManagement(null)
    if (isMobile) setOpenMobile(false)
  }


  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault()
        setCommandOpen((open) => !open)
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [])

  async function lock() {
    try {
      await credentialService.lock()
    } finally {
      onLocked()
    }
  }

  // Vault switching is a real re-unlock flow, not a filter change: the shared
  // engine scopes every credential operation to the vault selected at unlock,
  // so the current session is explicitly locked (zeroizing key material) and
  // the user re-authenticates against the chosen vault.
  async function switchVault(vaultId?: string) {
    if (!vaultId) return
    try {
      await credentialService.lock()
    } finally {
      onVaultSwitch(vaultId)
    }
  }


  function runWorkspaceCommand(command: WorkspaceCommand) {
    const credentials = (section: CredentialSection) => {
      if (mode !== "credentials") selectMode("credentials")
      selectCredentialSection(section)
    }
    const projects = (destination: ProjectsDestination) => {
      if (mode !== "projects") selectMode("projects")
      openProjectsDestination(destination)
    }

    if (command === "credentials-dashboard") credentials("dashboard")
    else if (command === "credentials-all") credentials("credentials")
    else if (command === "notes") credentials("notes")
    else if (command === "templates") credentials("templates")
    else if (command === "projects-dashboard") projects("dashboard")
    else if (command === "projects-all") projects("inventory")
    else if (command === "usage") selectManagement("usage")
    else if (command === "security") selectManagement("security")
    else if (command === "settings") selectManagement("settings")
    else if (command === "create-project") {
      if (mode !== "projects") selectMode("projects")
      setProjectsDestination("workspace")
      setSelectedProject("")
      setManagement(null)
      setCreateProjectSignal((signal) => signal + 1)
    } else if (command === "lock") void lock()
  }

  const breadcrumb = management
    ? MANAGEMENT_LABELS[management]
    : mode === "projects"
      ? projectsDestination === "dashboard"
        ? "Dashboard"
        : projectsDestination === "inventory"
          ? "All Projects"
          : selectedProject
            ? `Projects / ${selectedProject}`
            : "Projects"
      : credentialSection === "dashboard"
        ? "Dashboard"
        : credentialSection === "notes"
          ? "Secure Notes"
          : credentialSection === "templates"
            ? "Templates"
            : organizationSelection.kind === "folder"
              ? `Credentials / ${organizationSelection.folder.name}`
              : organizationSelection.kind === "tag"
                ? `Credentials / ${organizationSelection.tag.name}`
                : organizationSelection.kind === "unfiled"
                  ? "Credentials / Unfiled"
                  : "All Credentials"

  return (
    <>
      <Sidebar collapsible="icon" variant="floating">
        <SidebarHeader className="gap-2 p-2 pb-0">
          {/* Product identity: the one brand row. The collapse control lives
              here so it never moves between layouts; in the icon rail the
              wordmark yields and the control centers. */}
          <div className="flex items-center gap-2 px-0.5 group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:px-0">
            <div className="flex min-w-0 flex-1 items-center gap-2 group-data-[collapsible=icon]:hidden">
              <KavrixMark className="size-4 shrink-0 text-foreground" />
              <span className="font-display text-sm font-medium tracking-widest">Kavrix</span>
            </div>
            <SidebarTrigger className="shrink-0" />
          </div>
          {/* Workspace controls: vault identity, then the mode tabs. Both are
              ordinary controls, visually distinct from navigation rows by
              their bordered surfaces rather than nested containers. */}
          <div className="group-data-[collapsible=icon]:flex group-data-[collapsible=icon]:justify-center">
            <VaultSelector vaults={vaults} activeVaultId={activeVaultId} onRequestSwitch={setPendingVault} />
          </div>
          <ModeSwitcher mode={mode} onRequestMode={selectMode} />
        </SidebarHeader>
        <SidebarContent className="gap-1 px-1">
          {mode === "credentials" ? (
            <div className="flex min-h-0 flex-1 flex-col">
              <OrganizationSidebar
                service={organizationService}
                selection={organizationSelection}
                section={credentialSection}
                onSectionChange={selectCredentialSection}
                onSelect={selectOrganization}
                onChanged={() => setOrganizationRevision((revision) => revision + 1)}
              />
            </div>
          ) : (
            <ProjectNavigation
              projects={projectInventory.projects}
              loading={projectInventory.loading}
              destination={projectsDestination}
              selectedProject={selectedProject}
              onSelectProject={selectProject}
              onOpenDashboard={() => openProjectsDestination("dashboard")}
              onOpenAllProjects={() => openProjectsDestination("inventory")}
              onCreate={() => {
                setProjectsDestination("workspace")
                setManagement(null)
                setCreateProjectSignal((signal) => signal + 1)
              }}
            />
          )}
          <ManagementNavigation active={management} onSelect={selectManagement} />
        </SidebarContent>
        <SidebarFooter className="gap-1 border-t border-sidebar-border p-2 pt-2">
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton tooltip="Lock vault" onClick={() => void lock()}>
                <Lock aria-hidden="true" />
                <span className="group-data-[collapsible=icon]:sr-only">Lock vault</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarFooter>
        <SidebarRail />
      </Sidebar>
      <SidebarInset className="min-h-0 bg-transparent">
        {/* Compact location strip: one row, vertically centered, owns no
            vertical padding of its own. Each page's header sits directly
            below at the standard page inset. */}
        <header className="flex h-9 shrink-0 items-center gap-2 px-(--spacing-page-x) lg:px-(--spacing-page-x-lg)">
          {/* On narrow windows the sidebar is an off-canvas sheet, so the
              opener must live in the content chrome. Desktop keeps the
              collapse control inside the sidebar header instead. */}
          {isMobile ? <SidebarTrigger className="-ml-1 md:hidden" /> : null}
          {/* Location context only. Each workspace page owns its single
              primary heading, so this is deliberately not another h1. */}
          <p className="truncate text-xs text-muted-foreground">{breadcrumb}</p>
          <Button
            type="button"
            variant="outline"
            size="xs"
            className="ml-auto"
            onClick={() => setCommandOpen(true)}
            aria-label="Open command palette"
          >
            <Search aria-hidden="true" />
            <span className="hidden sm:inline">Command</span>
            <kbd className="hidden font-technical text-micro text-muted-foreground sm:inline">Ctrl K</kbd>
          </Button>
        </header>
        <div className="relative flex min-h-0 flex-1 flex-col">
          <div
            id="vault-workspace-panel"
            className="flex min-h-0 flex-1 flex-col"
            data-workspace-stage={transition.stage ?? undefined}
          >
            <Suspense fallback={<WorkspaceFallback />}>
              <ViewTransition
                key={
                  management ??
                  (mode === "credentials"
                    ? `credentials-${credentialSection}`
                    : `projects-${projectsDestination}-${selectedProject}`)
                }
                className="flex min-h-0 flex-1 flex-col"
              >
                {management === "usage" ? (
                  <UsageScreen
                    key={usageProjectId ?? "all-usage"}
                    service={projectsService}
                    initialProjectId={usageProjectId}
                    onOpenProject={openProjectFromUsage}
                  />
                ) : management === "security" ? (
                  <SecurityScreen service={securityService} />
                ) : management === "settings" ? (
                  <StorageScreen
                    service={storageService}
                    onProfileChanged={onLocked}
                    onVaultChanged={onVaultSwitch}
                  />
                ) : mode === "credentials" ? (
                  credentialSection === "dashboard" ? (
                    <CredentialsDashboardScreen
                      service={dashboardService}
                      vaultId={activeVaultId}
                      vaultLabel={activeVaultId ? `Vault ${shortId(activeVaultId)}` : undefined}
                      onOpenCredential={(credentialId) => {
                        credentialSelection.current = credentialId
                        setCredentialSection("credentials")
                        setManagement(null)
                      }}
                    />
                  ) : credentialSection === "notes" ? (
                    <SecureNotesScreen service={noteService} />
                  ) : credentialSection === "templates" ? (
                    <CredentialTemplatesScreen service={credentialService} />
                  ) : (
                    <CredentialsScreen
                      service={credentialService}
                      organizationService={organizationService}
                      activeVaultId={activeVaultId}
                      organizationSelection={organizationSelection}
                      organizationRevision={organizationRevision}
                      usageReader={projectsService}
                      restoreSelectionId={credentialSelection.current ?? undefined}
                      onSelectionChange={(id) => {
                        credentialSelection.current = id
                      }}
                      onDirtyChange={setDirty}
                    />
                  )
                ) : projectsDestination === "dashboard" ? (
                  <ProjectsDashboardScreen
                    service={dashboardService}
                    vaultId={activeVaultId}
                    vaultLabel={activeVaultId ? `Vault ${shortId(activeVaultId)}` : undefined}
                    projects={projectInventory.projects}
                    onOpenExecution={setSelectedExecutionId}
                    onOpenProject={selectProject}
                  />
                ) : projectsDestination === "inventory" ? (
                  <ProjectsInventory
                    projects={projectInventory.projects}
                    loading={projectInventory.loading}
                    onOpenProject={selectProject}
                    onCreate={() => {
                      setProjectsDestination("workspace")
                      setSelectedProject("")
                      setCreateProjectSignal((signal) => signal + 1)
                    }}
                  />
                ) : (
                  <ProjectsScreen
                    service={projectsService}
                    credentialService={credentialService}
                    projects={projectInventory.projects}
                    projectsLoading={projectInventory.loading}
                    onProjectsChanged={() => void projectInventory.reload()}
                    selectedProject={selectedProject}
                    onSelectProject={selectProject}
                    createProjectSignal={createProjectSignal}
                    onDirtyChange={setDirty}
                    onOpenUsage={(projectId) => {
                      setUsageProjectId(projectId)
                      setManagement("usage")
                      if (isMobile) setOpenMobile(false)
                    }}
                  />
                )}
              </ViewTransition>
            </Suspense>
          </div>
          <WorkspaceTransitionOverlay stage={transition.stage} />
          <ModeSwitchAtmosphere active={transition.stage !== null} />
        </div>
      </SidebarInset>

      <WorkspaceCommandPalette
        open={commandOpen}
        onOpenChange={setCommandOpen}
        onCommand={runWorkspaceCommand}
      />

      <ExecutionDetailSheet
        executionId={selectedExecutionId}
        service={projectsService}
        onOpenChange={(open) => {
          if (!open) setSelectedExecutionId(null)
        }}
        onOpenProject={(name) => {
          setSelectedExecutionId(null)
          selectProject(name)
        }}
      />

      <AlertDialog
        open={pendingMode !== null}
        onOpenChange={(open) => {
          if (open) return
          cancelSwitch()
          setPendingProject(null)
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              Switch to {pendingMode === "projects" ? "Projects" : "Credentials"}?
            </AlertDialogTitle>
            <AlertDialogDescription>
              The current workspace has unsaved changes. Switching discards the open editor draft, clears
              pasted import content, and re-masks any revealed secrets. Your vault and profile stay unlocked.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Stay here</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                transition.run(() => {
                  confirmSwitch()
                  if (pendingProject) {
                    setSelectedProject(pendingProject.name)
                    setProjectsDestination("workspace")
                    if (pendingProject.usage) setManagement("usage", "projects")
                  }
                  setPendingProject(null)
                })
              }}
            >
              Discard and switch
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={pendingVault !== null} onOpenChange={(open) => !open && setPendingVault(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Switch vault?</AlertDialogTitle>
            <AlertDialogDescription>
              Credential operations are scoped to the vault selected at unlock. Switching to vault{" "}
              <code className="font-mono text-xs" title={pendingVault ?? undefined}>
                {pendingVault ? shortId(pendingVault) : ""}
              </code> locks the current session; you will
              need the master passphrase again. Unsaved edits are discarded.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Stay in this vault</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                const target = pendingVault
                setPendingVault(null)
                if (target) void switchVault(target)
              }}
            >
              Lock and switch vault
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}

function App() {
  return (
    <div className="flex h-svh flex-col overflow-hidden bg-background">
      <AppTitleBar />
      <div className="flex min-h-0 flex-1 flex-col">
        <AppContent />
      </div>
    </div>
  )
}

export default App
