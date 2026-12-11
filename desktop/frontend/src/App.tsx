import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react"
import type { CSSProperties } from "react"
import {
  Activity,
  Lock,
  Search,
  Settings2,
  ShieldCheck,
  TriangleAlert,
} from "lucide-react"

import { AppErrorBoundary } from "@/components/app-error-boundary"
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
import { Toaster } from "@/components/ui/toast"
import { createTauriOnboardingService } from "@/features/onboarding/service"
import { createTauriCredentialService } from "@/features/credentials/service"
import type { CredentialAccessStatus, VaultSummary } from "@/features/credentials/contracts"
import { createTauriNoteService } from "@/features/notes/service"
import { createTauriProjectsService } from "@/features/projects/service"
import { createTauriStorageService } from "@/features/storage/service"
import { createKeyRecoveryResetClient } from "@/features/security/recovery-reset"
import {
  consumePendingSettingsNavigation,
  SETTINGS_NAVIGATION_EVENT,
  type SettingsNavigationTab,
} from "@/features/settings-navigation"
import { UpdatesProvider } from "@/features/updates/updates"
import { createTauriSecurityService } from "@/features/security/service"
import {
  OrganizationSidebar,
  createTauriOrganizationService,
  type CredentialSection,
  type OrganizationSelection,
} from "@/features/organization"
import { createTauriDashboardService } from "@/features/dashboard/service"
import { ProjectsInventory } from "@/features/dashboard/projects/ProjectsInventory"
import { ExecutionDetailSheet } from "@/features/projects/components/ExecutionDetailSheet"
import { ModeSwitcher } from "@/features/workspace/ModeSwitcher"
import {
  ProjectNavigation,
  type ProjectSidebarAction,
  type ProjectsDestination,
} from "@/features/workspace/ProjectNavigation"
import { VaultSelector } from "@/features/workspace/VaultSelector"
import { useProjectEnvironments } from "@/features/workspace/use-project-environments"
import { useProjectInventory } from "@/features/workspace/use-project-inventory"
import type { ProjectsScreenDialogRequest } from "@/features/projects/screens/ProjectsScreen"
import { useVaultMode, type VaultMode } from "@/features/workspace/use-vault-mode"
import { ModeSwitchPanel } from "@/features/workspace/mode-switch"
import {
  WorkspaceCommandPalette,
  type WorkspaceCommand,
} from "@/features/workspace/WorkspaceCommandPalette"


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
// Dashboard screens pull in the chart library; loading them lazily keeps it
// out of the initial shell bundle (same split as the other workspace screens).
const CredentialsDashboardScreen = lazy(() =>
  import("@/features/dashboard/credentials/CredentialsDashboardScreen").then((module) => ({
    default: module.CredentialsDashboardScreen,
  })),
)
const ProjectsDashboardScreen = lazy(() =>
  import("@/features/dashboard/projects/ProjectsDashboardScreen").then((module) => ({
    default: module.ProjectsDashboardScreen,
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
  | {
      kind: "locked"
      vaultId?: string
      storageKind?: string
      storageLocation?: string
      storageFilePresent?: boolean
      keyFilePresent?: boolean
      /** Set while the exit-to-lock transition plays; content is already gone. */
      locking?: boolean
    }
  | { kind: "unlocked"; status: CredentialAccessStatus }

type ManagementView = "usage" | "security" | "settings"

type ProjectsNavigationSnapshot = {
  destination: ProjectsDestination
  project: string
  environment: string | null
  management: ManagementView | null
  usageProjectId?: string
  usageEnvironmentId?: string
  usageCredentialId?: string
}

function projectsNavigationKey(snapshot: ProjectsNavigationSnapshot): string {
  return JSON.stringify(snapshot)
}

const MANAGEMENT_ITEMS = [
  { id: "usage", label: "Runtime Activity", icon: Activity },
  { id: "security", label: "Security", icon: ShieldCheck },
  { id: "settings", label: "Settings", icon: Settings2 },
] as const

const MANAGEMENT_LABELS: Record<ManagementView, string> = {
  usage: "Runtime Activity",
  security: "Security",
  settings: "Settings",
}

function ManagementNavigation({
  active,
  onSelect,
  inline = false,
}: {
  active: ManagementView | null
  onSelect: (view: ManagementView) => void
  /** Footer-anchored variant: same rows, no group label wrapper. */
  inline?: boolean
}) {
  const menu = (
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
  )
  if (inline) return menu
  return (
    <SidebarGroup className="shrink-0">
      <SidebarGroupLabel>Management</SidebarGroupLabel>
      <SidebarGroupContent>{menu}</SidebarGroupContent>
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

  const lockTimer = useRef<number | null>(null)
  useEffect(
    () => () => {
      if (lockTimer.current !== null) window.clearTimeout(lockTimer.current)
    },
    [],
  )

  async function transitionToLockedNow(extra?: { vaultId?: string }) {
    try {
      await credentialService.lock()
    } finally {
      setPhase({ kind: "locked", vaultId: extra?.vaultId })
    }
  }

  function transitionToLockedWithBeat(extra?: { vaultId?: string }) {
    // The engine lock is synchronous; the beat exists only so the exit
    // reads as a deliberate reverse of unlock. Content is gone the moment
    // this runs — the unlocked shell never renders during it.
    setPhase({ kind: "locked", vaultId: extra?.vaultId, locking: true })
    lockTimer.current = window.setTimeout(() => {
      void transitionToLockedNow(extra)
    }, 320)
  }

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
        // The profile registry points at a local vault/key file that the
        // engine verified is absent on this computer. There is nothing to
        // unlock, so route to onboarding (create new / register existing)
        // instead of showing an unlock form for a phantom vault. Flags that
        // are true or absent (MongoDB, unlocked) keep the locked route.
        if (
          access.locked &&
          (access.storageFilePresent === false || access.keyFilePresent === false)
        ) {
          settle({ kind: "onboarding" })
          return
        }
        settle(
          access.locked
            ? {
                kind: "locked",
                storageKind: access.storageKind,
                storageLocation: access.storageLocation,
                storageFilePresent: access.storageFilePresent,
                keyFilePresent: access.keyFilePresent,
              }
            : { kind: "unlocked", status: access },
        )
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
      <ViewTransition
        key={phase.locking ? "locking" : "locked"}
        className="flex min-h-0 flex-1 flex-col"
      >
        <Suspense fallback={<LoadingScreen />}>
          <UnlockScreen
            key={unlockNonce}
            service={credentialService}
            vaultId={phase.vaultId}
            storageKind={phase.storageKind}
            storageLocation={phase.storageLocation}
            storageFilePresent={phase.storageFilePresent}
            keyFilePresent={phase.keyFilePresent}
            onForgotPassphrase={() => setForgotOpen(true)}
            onStartOver={() => {
              // Escape hatch from a locked installation the user cannot open
              // (lost passphrase, or a vault left over from an older install).
              // Setup still refuses to overwrite the existing profile, so this
              // only routes there; abandoning the old data stays an explicit,
              // separate decision in the profile settings.
              setPhase({ kind: "loading" })
              setPhase({ kind: "onboarding" })
            }}
            onUnlocked={(status) => setPhase({ kind: "unlocked", status })}
          />
          <RecoveryResetDialog
            open={forgotOpen}
            client={recoveryResetClient}
            onOpenChange={setForgotOpen}
            onPickFile={async (purpose) => {
              try {
                const result = await onboardingService.pickFile({ purpose, mode: "open" })
                return result.path
              } catch {
                return null
              }
            }}
            onPickDirectory={async () => {
              try {
                const result = await onboardingService.pickDirectory({ purpose: "configuration-directory" })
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
      onPickKeyFile={async (defaultPath, mode = "open") => {
        try {
          const result = await onboardingService.pickFile({ purpose: "owner-key-file", defaultPath, mode })
          return result.path
        } catch {
          return null
        }
      }}
      organizationService={organizationService}
      dashboardService={dashboardService}
      onLocked={() => transitionToLockedWithBeat()}
      onVaultSwitch={(vaultId) => transitionToLockedWithBeat({ vaultId })}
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
  onPickKeyFile?: (defaultPath?: string, mode?: "open" | "save") => Promise<string | null>
  organizationService: ReturnType<typeof createTauriOrganizationService>
  dashboardService: ReturnType<typeof createTauriDashboardService>
  onLocked: () => void
  onVaultSwitch: (vaultId?: string) => void
}

const SIDEBAR_WIDTH_STORAGE_KEY = "kavrix.sidebar-width.v1"
const SIDEBAR_WIDTH_MIN_REM = 13
const SIDEBAR_WIDTH_MAX_REM = 26
const SIDEBAR_WIDTH_DEFAULT_REM = 16

function readSidebarWidth(): number {
  try {
    const raw = window.localStorage.getItem(SIDEBAR_WIDTH_STORAGE_KEY)
    if (raw === null) return SIDEBAR_WIDTH_DEFAULT_REM
    const parsed = Number((JSON.parse(raw) as { width?: unknown }).width)
    if (!Number.isFinite(parsed)) return SIDEBAR_WIDTH_DEFAULT_REM
    return Math.min(SIDEBAR_WIDTH_MAX_REM, Math.max(SIDEBAR_WIDTH_MIN_REM, parsed))
  } catch {
    return SIDEBAR_WIDTH_DEFAULT_REM
  }
}

function writeSidebarWidth(widthRem: number) {
  try {
    window.localStorage.setItem(SIDEBAR_WIDTH_STORAGE_KEY, JSON.stringify({ width: widthRem }))
  } catch {
    // Presentation-only persistence; failing to save must never break the shell.
  }
}

function UnlockedShell(props: UnlockedShellProps) {
  const [widthRem, setWidthRem] = useState<number>(() =>
    typeof window === "undefined" ? SIDEBAR_WIDTH_DEFAULT_REM : readSidebarWidth(),
  )
  const widthRef = useRef(widthRem)

  const onRailPointerDown = useCallback((event: React.PointerEvent<HTMLButtonElement>) => {
    event.preventDefault()
    const startX = event.clientX
    const startWidth = widthRef.current
    const remPx = Number.parseFloat(
      getComputedStyle(document.documentElement).fontSize || "16",
    ) || 16
    function onMove(move: PointerEvent) {
      const next = Math.min(
        SIDEBAR_WIDTH_MAX_REM,
        Math.max(SIDEBAR_WIDTH_MIN_REM, startWidth + (move.clientX - startX) / remPx),
      )
      widthRef.current = next
      setWidthRem(next)
    }
    function onUp() {
      window.removeEventListener("pointermove", onMove)
      window.removeEventListener("pointerup", onUp)
      writeSidebarWidth(widthRef.current)
    }
    window.addEventListener("pointermove", onMove)
    window.addEventListener("pointerup", onUp)
  }, [])

  return (
    <SidebarProvider
      style={{ "--sidebar-width": `${widthRem}rem` } as CSSProperties}
      className="relative h-full overflow-hidden"
    >
      <UnlockedWorkspace {...props} sidebarRailProps={{ onPointerDown: onRailPointerDown }} />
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
  onPickKeyFile,
  organizationService,
  dashboardService,
  onLocked,
  onVaultSwitch,
  sidebarRailProps,
}: UnlockedShellProps & {
  sidebarRailProps?: { onPointerDown: (event: React.PointerEvent<HTMLButtonElement>) => void }
}) {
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
  // Environment selection lives in the shell so the sidebar explorer and
  // the detail screen always agree; cleared whenever the project changes.
  const [selectedEnvironment, setSelectedEnvironment] = useState<string | null>(null)
  const [createProjectSignal, setCreateProjectSignal] = useState(0)
  const [projectDialogSignal, setProjectDialogSignal] = useState<{
    request: ProjectsScreenDialogRequest
    nonce: number
  } | null>(null)
  const [createCredentialRequest, setCreateCredentialRequest] = useState<{ folderId: string; nonce: number } | null>(null)
  const [createNoteRequest, setCreateNoteRequest] = useState<{ folderId: string; nonce: number } | null>(null)
  const [usageProjectId, setUsageProjectId] = useState<string | undefined>(undefined)
  const [usageEnvironmentId, setUsageEnvironmentId] = useState<string | undefined>(undefined)
  const [usageCredentialId, setUsageCredentialId] = useState<string | undefined>(undefined)
  const [vaultNames, setVaultNames] = useState<Record<string, string>>({})
  const [pendingProject, setPendingProject] = useState<{ name: string; usage: boolean } | null>(null)
  const [pendingCredentialId, setPendingCredentialId] = useState<string | null>(null)
  const [selectedExecutionId, setSelectedExecutionId] = useState<string | null>(null)
  const [commandOpen, setCommandOpen] = useState(false)
  const [settingsTabRequest, setSettingsTabRequest] = useState<{
    tab: SettingsNavigationTab
    nonce: number
  } | null>(null)
  // Keyboard switches skip the panel fade so focus and content land together.
  // Pointer switches play it; reduced/off motion removes it in CSS.
  const [animateNextSwitch, setAnimateNextSwitch] = useState(true)
  // Set when Usage navigates into a project: keeps the project-selection
  // effect from falling back to the first project before the inventory loads.
  const requestedProject = useRef<string | null>(null)
  // Environment requested with a project selection, consumed once
  // ProjectsScreen reconciles it against the loaded project's real
  // environments (sidebar clicks, deep-links). Presentation state only;
  // a state value (not a ref) so render-time readers stay consistent.
  const [requestedEnvironment, setRequestedEnvironment] = useState<string | null>(null)
  const [vaults, setVaults] = useState<VaultSummary[]>([])
  const [pendingVault, setPendingVault] = useState<string | null>(null)
  const credentialSelection = useRef<string | null>(null)
  // Sidebar summary of the currently selected credential (id + folder + tags)
  // so folder breadcrumbs can expand/highlight the associated folder without
  // changing the location filter. Metadata only; never secret values.
  const [selectedCredentialSidebar, setSelectedCredentialSidebar] = useState<{
    id: string
    folderId: string | null
    tagIds: string[]
  } | null>(null)
  const projectInventory = useProjectInventory(projectsService, mode === "projects")
  // Bumped on every inventory mutation so the sidebar environment cache
  // drops and refetches lazily; presentation-only invalidation.
  const [projectInventoryRevision, setProjectInventoryRevision] = useState(0)
  const projectEnvironments = useProjectEnvironments(
    projectsService,
    mode === "projects",
    projectInventory.projects,
    projectInventoryRevision,
  )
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

  // Human vault names exist only in the encrypted catalog and are available
  // after unlock. The engine falls back to the vault id when no label was
  // seeded; never present that raw id as a name.
  useEffect(() => {
    let cancelled = false
    storageService
      .listVaults()
      .then((rows) => {
        if (cancelled) return
        const names: Record<string, string> = {}
        for (const vault of rows) {
          const name = vault.name.trim()
          if (name && name !== vault.id) names[vault.id] = name
        }
        setVaultNames(names)
      })
      .catch(() => {
        if (!cancelled) setVaultNames({})
      })
    return () => {
      cancelled = true
    }
  }, [storageService])

  const vaultLabel = activeVaultId
    ? (vaultNames[activeVaultId] ?? "Active vault")
    : undefined

  function openUsage(seed?: { projectId?: string; environmentId?: string; credentialId?: string }) {
    setUsageProjectId(seed?.projectId)
    setUsageEnvironmentId(seed?.environmentId)
    setUsageCredentialId(seed?.credentialId)
    setManagement("usage")
  }

  /**
   * Deep-link to an exact credential in the All Credentials workspace. The
   * location resets to "all" so the restored id is vehicle-independent: the
   * credential's own folder/tag association is shown via breadcrumb + sidebar
   * highlight, and selecting it never silently falls back to another row.
   */
  function openCredentialFromInsight(credentialId: string) {
    credentialSelection.current = credentialId
    setOrganizationSelection({ kind: "all" })
    setSelectedCredentialSidebar(null)
    setCredentialSection("credentials")
    setManagement(null)
  }

  /**
   * Cross-mode deep-link from a project variable reference. Mirrors the
   * usage → project path: with unsaved editor state the switch is deferred
   * behind the same confirmation, and the pending selection is applied
   * only when the operator confirms switching.
   */
  function openCredentialFromVariable(credentialId: string) {
    if (dirty) {
      requestMode("credentials", true)
      setPendingCredentialId(credentialId)
      return
    }
    setAnimateNextSwitch(true)
    requestMode("credentials", false)
    openCredentialFromInsight(credentialId)
    if (isMobile) setOpenMobile(false)
  }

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

  useEffect(() => {
    const openSettingsTab = (tab: SettingsNavigationTab) => {
      setManagementByMode((current) => ({ ...current, [mode]: "settings" }))
      setSettingsTabRequest({ tab, nonce: Date.now() })
    }
    const pending = consumePendingSettingsNavigation()
    if (pending) openSettingsTab(pending)
    const listener = (event: Event) => {
      const tab = (event as CustomEvent<{ tab?: SettingsNavigationTab }>).detail?.tab
      if (tab === "database" || tab === "updates" || tab === "about") openSettingsTab(tab)
    }
    window.addEventListener(SETTINGS_NAVIGATION_EVENT, listener)
    return () => window.removeEventListener(SETTINGS_NAVIGATION_EVENT, listener)
    // Re-subscribe when the mode changes so menu navigation targets the
    // currently visible mode's independent management memory.
  }, [mode])

  function selectMode(next: VaultMode, initiatedByKeyboard = false) {
    if (next === mode) return true
    if (dirty) {
      requestMode(next, true)
      return false
    }
    // The commit is immediate on every path. Pointer switches fade the
    // incoming panel; keyboard switches skip the fade so focus and content
    // land together (see mode-switch.tsx).
    setAnimateNextSwitch(!initiatedByKeyboard)
    requestMode(next, false)
    return true
  }

  function selectManagement(view: ManagementView) {
    // Direct navigation from the sidebar always starts from the full picture;
    // only a resource-scoped entry point pre-filters the investigation.
    if (view === "usage") {
      setUsageProjectId(undefined)
      setUsageEnvironmentId(undefined)
      setUsageCredentialId(undefined)
    }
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
    // A location change is the only thing that clears the associated-folder
    // highlight; credential selection alone never touches the location.
    setSelectedCredentialSidebar(null)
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
    setAnimateNextSwitch(true)
    requestMode("projects", false)
    setSelectedProject(projectName)
    // Keep the shell environment in step with the loaded project: the
    // detail screen resolves its default environment during load.
    setSelectedEnvironment(null)
    setRequestedEnvironment(null)
    setProjectsDestination("workspace")
    setManagement("usage", "projects")
    if (isMobile) setOpenMobile(false)
  }

  function selectProject(name: string, environment?: string | null) {
    requestedProject.current = null
    setRequestedEnvironment(environment ?? null)
    setSelectedProject(name)
    setSelectedEnvironment(environment ?? null)
    setProjectsDestination("workspace")
    setManagement(null)
    if (isMobile) setOpenMobile(false)
  }

  function openProjectsDestination(destination: ProjectsDestination) {
    setProjectsDestination(destination)
    setManagement(null)
    if (isMobile) setOpenMobile(false)
  }

  function notifyProjectsChanged() {
    void projectInventory.reload()
    setProjectInventoryRevision((revision) => revision + 1)
  }

  // ProjectsScreen reports every environment it actually opens. A
  // pending request is consumed as soon as the screen confirms an
  // environment (the requested one, or the resolved default); after
  // that the reported value is the source of truth, so a stale request
  // can never resurrect a superseded environment.
  function handleEnvironmentReported(name: string | null) {
    setRequestedEnvironment((current) => (current !== null ? name : current))
    setSelectedEnvironment(name)
  }

  // A requested environment that does not exist in the loaded project
  // clears the pending request and the shell selection together.
  function handleEnvironmentRequestCleared() {
    setRequestedEnvironment(null)
    setSelectedEnvironment(null)
  }

  function requestProjectDialog(request: ProjectsScreenDialogRequest) {
    setProjectDialogSignal((current) => ({
      request,
      nonce: (current?.nonce ?? 0) + 1,
    }))
  }

  async function handleProjectSidebarAction(action: ProjectSidebarAction) {
    // Mutation dialogs stay owned by ProjectsScreen (one implementation per
    // operation); the sidebar only signals, then the screen reloads the
    // shared inventory on completion, which also invalidates env caches.
    switch (action.kind) {
      case "open-project":
        selectProject(action.project.name)
        return
      case "open-environment":
        selectProject(action.project.name, action.environment.name)
        return
      case "manage-environment":
        selectProject(action.project.name, action.environment.name)
        return
      case "project-usage":
        openUsage({ projectId: action.project.id })
        return
      case "environment-usage":
        openUsage({ projectId: action.project.id, environmentId: action.environment.id })
        return
      case "agent-instructions":
        selectProject(action.project.name, action.environment.name)
        requestProjectDialog({
          kind: "agent-instructions",
          project: action.project,
          environment: action.environment,
        })
        return
      case "edit-project":
        selectProject(action.project.name)
        requestProjectDialog({ kind: "project", request: { kind: "edit", project: action.project } })
        return
      case "duplicate-project":
        selectProject(action.project.name)
        requestProjectDialog({ kind: "project", request: { kind: "duplicate", project: action.project } })
        return
      case "remove-project":
        selectProject(action.project.name)
        requestProjectDialog({ kind: "project", request: { kind: "remove", project: action.project } })
        return
      case "create-environment":
        selectProject(action.project.name)
        requestProjectDialog({
          kind: "environment",
          request: { kind: "create", project: action.project.name },
        })
        return
      case "rename-environment":
        selectProject(action.project.name, action.environment.name)
        requestProjectDialog({
          kind: "environment",
          request: { kind: "rename", environment: action.environment, project: action.project.name },
        })
        return
      case "clone-environment":
        selectProject(action.project.name, action.environment.name)
        requestProjectDialog({
          kind: "environment",
          request: { kind: "clone", environment: action.environment, project: action.project.name },
        })
        return
      case "remove-environment":
        selectProject(action.project.name, action.environment.name)
        requestProjectDialog({
          kind: "environment",
          request: { kind: "remove", environment: action.environment, project: action.project.name },
        })
        return
      case "set-default-environment":
        try {
          await projectsService.setDefaultEnvironment(action.project.name, action.environment.name)
          notifyProjectsChanged()
        } catch {
          // The detail screen surfaces the authoritative error on retry;
          // the sidebar never reports a change the engine did not confirm.
          notifyProjectsChanged()
        }
        return
    }
  }


  // Projects-mode back/forward navigation. The shell is the single owner of
  // projects destination, project, environment, and management state, so one
  // history observes that state instead of every entry point inventing its own.
  // Vault switches leave the unlocked shell and therefore can never restore a
  // stale cross-vault selection.
  const projectsNavigationHistory = useRef<{
    entries: ProjectsNavigationSnapshot[]
    index: number
  }>({ entries: [], index: -1 })

  useEffect(() => {
    if (mode !== "projects") return
    const snapshot: ProjectsNavigationSnapshot = {
      destination: projectsDestination,
      project: selectedProject,
      environment: selectedEnvironment,
      management,
      usageProjectId,
      usageEnvironmentId,
      usageCredentialId,
    }
    const key = projectsNavigationKey(snapshot)
    const history = projectsNavigationHistory.current
    if (history.index >= 0 && projectsNavigationKey(history.entries[history.index]) === key) return
    history.entries = history.entries.slice(0, history.index + 1)
    history.entries.push(snapshot)
    if (history.entries.length > 100) history.entries.shift()
    history.index = history.entries.length - 1
  }, [
    mode,
    projectsDestination,
    selectedProject,
    selectedEnvironment,
    management,
    usageProjectId,
    usageEnvironmentId,
    usageCredentialId,
  ])

  const restoreProjectsNavigation = useCallback((direction: -1 | 1): boolean => {
    if (mode !== "projects") return false
    const history = projectsNavigationHistory.current
    const nextIndex = history.index + direction
    const target = history.entries[nextIndex]
    if (!target) return false
    history.index = nextIndex
    setProjectsDestination(target.destination)
    setSelectedProject(target.project)
    setSelectedEnvironment(target.environment)
    setRequestedEnvironment(target.environment)
    setUsageProjectId(target.usageProjectId)
    setUsageEnvironmentId(target.usageEnvironmentId)
    setUsageCredentialId(target.usageCredentialId)
    setManagement(target.management, "projects")
    if (isMobile) setOpenMobile(false)
    return true
  }, [mode, isMobile, setOpenMobile])

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (
        event.altKey &&
        !event.ctrlKey &&
        !event.metaKey &&
        (event.key === "ArrowLeft" || event.key === "ArrowRight")
      ) {
        if (restoreProjectsNavigation(event.key === "ArrowLeft" ? -1 : 1)) {
          event.preventDefault()
        }
        return
      }
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault()
        setCommandOpen((open) => !open)
      }
    }
    function onMouseDown(event: MouseEvent) {
      if (event.button !== 3 && event.button !== 4) return
      if (restoreProjectsNavigation(event.button === 3 ? -1 : 1)) event.preventDefault()
    }
    window.addEventListener("keydown", onKeyDown)
    window.addEventListener("mousedown", onMouseDown)
    return () => {
      window.removeEventListener("keydown", onKeyDown)
      window.removeEventListener("mousedown", onMouseDown)
    }
  }, [restoreProjectsNavigation])

  const [locking, setLocking] = useState(false)

  // Locking is a real engine operation: the shell leaves immediately (no
  // unlocked content lingers), and the button stays disabled until the
  // engine confirms the session is dropped.
  async function lock() {
    if (locking) return
    setLocking(true)
    try {
      await credentialService.lock()
    } finally {
      setLocking(false)
      onLocked()
    }
  }

  // Vault switching is a real re-unlock flow, not a filter change: the shared
  // engine scopes every credential operation to the vault selected at unlock,
  // so the current session is explicitly locked (zeroizing key material) and
  // the user re-authenticates against the chosen vault.
  async function switchVault(vaultId?: string) {
    if (!vaultId || locking) return
    setLocking(true)
    try {
      await credentialService.lock()
    } finally {
      setLocking(false)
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
          : organizationSelection.kind === "folder"
              ? `Credentials / ${organizationSelection.folder.name}`
              : organizationSelection.kind === "tag"
                ? `Credentials / ${organizationSelection.tag.name}`
                : organizationSelection.kind === "unfiled"
                  ? "Credentials / Unfiled"
                  : "All Credentials"

  return (
    <>
      <Sidebar collapsible="icon" variant="flush">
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
              flat rows on the integrated sidebar field — no bordered boxes;
              the active mode segment carries the only fill. */}
          <div className="group-data-[collapsible=icon]:flex group-data-[collapsible=icon]:justify-center">
            <VaultSelector
              vaults={vaults}
              activeVaultId={activeVaultId}
              vaultNames={vaultNames}
              onRequestSwitch={setPendingVault}
            />
          </div>
          <ModeSwitcher mode={mode} onRequestMode={selectMode} />
        </SidebarHeader>
        <SidebarContent className={mode === "projects" ? "gap-1 overflow-y-hidden px-1" : "gap-1 px-1"}>
          {mode === "credentials" ? (
            <div className="flex min-h-0 flex-1 flex-col">
              <OrganizationSidebar
                service={organizationService}
                selection={organizationSelection}
                section={credentialSection}
                routeSuppressed={management !== null}
                onSectionChange={selectCredentialSection}
                onSelect={selectOrganization}
                highlightFolderId={selectedCredentialSidebar?.folderId ?? null}
                onCreateCredential={(folder) => {
                  setCredentialSection("credentials")
                  setCreateCredentialRequest((current) => ({
                    folderId: folder.id,
                    nonce: (current?.nonce ?? 0) + 1,
                  }))
                }}
                onCreateNote={(folder) => {
                  setCredentialSection("notes")
                  setCreateNoteRequest((current) => ({
                    folderId: folder.id,
                    nonce: (current?.nonce ?? 0) + 1,
                  }))
                }}
                onChanged={() => setOrganizationRevision((revision) => revision + 1)}
              />
            </div>
          ) : (
            <ProjectNavigation
              projects={projectInventory.projects}
              loading={projectInventory.loading}
              error={projectInventory.error}
              destination={projectsDestination}
              vaultId={activeVaultId}
              selectedProject={selectedProject}
              selectedEnvironment={selectedEnvironment}
              routeSuppressed={management !== null}
              onSelectProject={(name) => selectProject(name)}
              onSelectEnvironment={(projectName, environmentName) =>
                selectProject(projectName, environmentName)
              }
              environmentsByProject={projectEnvironments.cache}
              onLoadEnvironments={(projectId) => void projectEnvironments.load(projectId)}
              onEnsureEnvironments={projectEnvironments.ensureAll}
              onOpenDashboard={() => openProjectsDestination("dashboard")}
              onOpenAllProjects={() => openProjectsDestination("inventory")}
              onCreate={() => {
                setProjectsDestination("workspace")
                setManagement(null)
                setCreateProjectSignal((signal) => signal + 1)
              }}
              onAction={(action) => void handleProjectSidebarAction(action)}
            />
          )}
        </SidebarContent>
        <SidebarFooter className="gap-1 p-2 pt-2">
          <ManagementNavigation active={management} onSelect={selectManagement} inline />
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton
                  tooltip="Lock vault"
                  onClick={() => void lock()}
                  disabled={locking}
                  aria-busy={locking || undefined}
                >
                  <Lock aria-hidden="true" />
                  <span className="group-data-[collapsible=icon]:sr-only">
                    {locking ? "Locking…" : "Lock vault"}
                  </span>
                </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarFooter>
        <SidebarRail onPointerDown={sidebarRailProps?.onPointerDown} />
      </Sidebar>
      <SidebarInset className="min-h-0 bg-transparent">
        {/* The one floating workspace surface, owned by the shell (never by
            a page): the integrated flush sidebar shares the continuous
            outer field, and this single rounded, ringed `bg-card` panel is
            the only floating surface every screen renders inside. Pages add
            their own internal inset only; they never paint a second outer
            panel. All page responsiveness keys off this panel's width
            (Tailwind container queries via @container below), never the
            window width: it changes when the sidebar is resized or
            collapsed. */}
        <div className="flex min-h-0 flex-1 flex-col p-(--shell-gap) pr-(--shell-gutter)">
          <div className="@container flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden rounded-(--shell-workspace-radius) bg-card shadow-(--shadow-workspace) ring-1 ring-border">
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
          >
            <AppErrorBoundary label="The workspace failed to load.">
            <Suspense fallback={<WorkspaceFallback />}>
              <ModeSwitchPanel
                key={mode}
                animated={animateNextSwitch}
                className="flex min-h-0 flex-1 flex-col"
              >
                {management === "usage" ? (
                  <UsageScreen
                    key={`${activeVaultId ?? "no-vault"}:${usageProjectId ?? "all-projects"}:${usageEnvironmentId ?? "all-environments"}:${usageCredentialId ?? "all-credentials"}`}
                    service={projectsService}
                    dashboardService={dashboardService}
                    vaultId={activeVaultId}
                    vaultLabel={vaultLabel}
                    mode={mode}
                    initialProjectId={usageProjectId}
                    initialEnvironmentId={usageEnvironmentId}
                    initialCredentialId={usageCredentialId}
                    onOpenProject={openProjectFromUsage}
                    onOpenProjects={() => {
                      if (!selectMode("projects")) return
                      openProjectsDestination("workspace")
                    }}
                    onOpenCredentials={() => {
                      selectMode("credentials")
                      setCredentialSection("credentials")
                      setOrganizationSelection({ kind: "all" })
                      setSelectedCredentialSidebar(null)
                      if (usageCredentialId) {
                        credentialSelection.current = usageCredentialId
                      }
                      setManagement(null)
                    }}
                  />
                ) : management === "security" ? (
                  <SecurityScreen service={securityService} onPickKeyFile={onPickKeyFile} />
                ) : management === "settings" ? (
                  <StorageScreen
                    service={storageService}
                    onProfileChanged={onLocked}
                    onVaultChanged={onVaultSwitch}
                    settingsTabRequest={settingsTabRequest}
                  />
                ) : mode === "credentials" ? (
                  credentialSection === "dashboard" ? (
                    <CredentialsDashboardScreen
                      service={dashboardService}
                      vaultId={activeVaultId}
                      vaultLabel={vaultLabel}
                      onOpenCredential={openCredentialFromInsight}
                      onOpenUsage={(seed) => openUsage({ credentialId: seed?.credentialId })}
                    />
                  ) : credentialSection === "notes" ? (
                    <SecureNotesScreen
                      service={noteService}
                      createRequest={createNoteRequest}
                      onDirtyChange={setDirty}
                    />
                  ) : (
                    <CredentialsScreen
                      service={credentialService}
                      organizationService={organizationService}
                      activeVaultId={activeVaultId}
                      organizationSelection={organizationSelection}
                      organizationRevision={organizationRevision}
                      usageReader={projectsService}
                      createCredentialRequest={createCredentialRequest}
                      onConsumeCreateCredentialRequest={() => setCreateCredentialRequest(null)}
                      restoreSelectionId={credentialSelection.current ?? undefined}
                      onSelectionChange={(id) => {
                        credentialSelection.current = id
                      }}
                      onSelectedSummaryChange={(summary) => {
                        setSelectedCredentialSidebar(
                          summary
                            ? { id: summary.id, folderId: summary.folderId ?? null, tagIds: summary.tagIds }
                            : null,
                        )
                      }}
                      onOpenFolder={(folder) => selectOrganization({ kind: "folder", folder })}
                      onOpenTag={(tag) => selectOrganization({ kind: "tag", tag })}
                      onClearOrganization={() => selectOrganization({ kind: "all" })}
                      onOrganizationChanged={() =>
                        setOrganizationRevision((revision) => revision + 1)
                      }
                      vaultLabel={vaultLabel}
                      onDirtyChange={setDirty}
                    />
                  )
                ) : projectsDestination === "dashboard" ? (
                  <ProjectsDashboardScreen
                    service={dashboardService}
                    vaultId={activeVaultId}
                    vaultLabel={vaultLabel}
                    projects={projectInventory.projects}
                    onOpenExecution={setSelectedExecutionId}
                    onOpenProject={selectProject}
                    onOpenUsage={(seed) => openUsage({ projectId: seed?.projectId })}
                    onOpenInventory={() => openProjectsDestination("inventory")}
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
                    organizationService={organizationService}
                    projects={projectInventory.projects}
                    projectsLoading={projectInventory.loading}
                    onProjectsChanged={notifyProjectsChanged}
                    selectedProject={selectedProject}
                    onSelectProject={selectProject}
                    selectedEnvironment={requestedEnvironment ?? selectedEnvironment}
                    onSelectEnvironment={handleEnvironmentReported}
                    onEnvironmentRequestCleared={handleEnvironmentRequestCleared}
                    createProjectSignal={createProjectSignal}
                    dialogRequestSignal={projectDialogSignal}
                    onConsumeDialogRequest={() => setProjectDialogSignal(null)}
                    onDirtyChange={setDirty}
                    onOpenUsage={(projectId) => {
                      setUsageProjectId(projectId)
                      setManagement("usage")
                      if (isMobile) setOpenMobile(false)
                    }}
                    profileLabel={status.profileId}
                    vaultLabel={vaultLabel}
                    onOpenCredential={openCredentialFromVariable}
                  />
                )}
              </ModeSwitchPanel>
            </Suspense>
            </AppErrorBoundary>
          </div>
        </div>
          </div>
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
          setPendingCredentialId(null)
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
                setAnimateNextSwitch(true)
                confirmSwitch()
                if (pendingProject) {
                  setSelectedProject(pendingProject.name)
                  setProjectsDestination("workspace")
                  if (pendingProject.usage) setManagement("usage", "projects")
                }
                setPendingProject(null)
                if (pendingCredentialId) {
                  openCredentialFromInsight(pendingCredentialId)
                }
                setPendingCredentialId(null)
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
              <strong title={pendingVault ?? undefined}>
                {pendingVault ? (vaultNames[pendingVault] ?? "Vault") : ""}
              </strong> locks the current session; you will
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
        <UpdatesProvider>
          <AppContent />
        </UpdatesProvider>
      </div>
      {/* One toast viewport for the whole application. Toasts are the only
          success channel: screens ask through `toast(...)` after the engine
          confirms a mutation, never before. */}
      <Toaster />
    </div>
  )
}

export default App
