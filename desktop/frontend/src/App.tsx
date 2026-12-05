import { lazy, Suspense, useEffect, useMemo, useState } from "react"
import {
  Activity,
  Database,
  KeyRound,
  LayoutTemplate,
  Lock,
  NotebookText,
  ShieldCheck,
  TriangleAlert,
} from "lucide-react"

import { ViewTransition } from "@/components/view-transition"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Separator } from "@/components/ui/separator"
import { Spinner } from "@/components/ui/spinner"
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
import type { CredentialAccessStatus } from "@/features/credentials/contracts"
import { createTauriNoteService } from "@/features/notes/service"
import { createTauriProjectsService } from "@/features/projects/service"
import { createTauriStorageService } from "@/features/storage/service"
import { createKeyRecoveryResetClient } from "@/features/security/recovery-reset"
import { createTauriSecurityService } from "@/features/security/service"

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
const VaultWorkspace = lazy(() =>
  import("@/features/workspace/VaultWorkspace").then((module) => ({
    default: module.VaultWorkspace,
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

function LoadingScreen() {
  return (
    <div className="flex min-h-svh flex-col items-center justify-center gap-4 bg-background px-6 text-center">
      <div className="flex size-14 items-center justify-center rounded-xl border bg-card">
        <Lock className="size-7 text-primary" aria-hidden="true" />
      </div>
      <div className="space-y-1">
        <h1 className="text-xl font-semibold tracking-tight">Kavrix</h1>
        <p className="text-sm text-muted-foreground">Preparing your secure vault…</p>
      </div>
      <Spinner className="size-5 text-muted-foreground motion-reduce:animate-none" />
    </div>
  )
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

type View = "vault" | "usage" | "notes" | "templates" | "storage" | "security"

const WORKSPACE_VIEWS = [
  { id: "vault", label: "Vault", icon: KeyRound },
  { id: "usage", label: "Usage", icon: Activity },
  { id: "notes", label: "Secure Notes", icon: NotebookText },
] as const

const MANAGE_VIEWS = [
  { id: "templates", label: "Templates", icon: LayoutTemplate },
  { id: "storage", label: "Storage", icon: Database },
  { id: "security", label: "Security", icon: ShieldCheck },
] as const

const VIEW_LABELS: Record<View, string> = {
  vault: "Vault",
  usage: "Usage",
  notes: "Secure Notes",
  templates: "Templates",
  storage: "Storage",
  security: "Security",
}

function Navigation({
  view,
  onSelect,
}: {
  view: View
  onSelect: (next: View) => void
}) {
  const { isMobile, setOpenMobile } = useSidebar()
  function select(next: View) {
    onSelect(next)
    if (isMobile) setOpenMobile(false)
  }
  function group(label: string, items: ReadonlyArray<{ id: View; label: string; icon: typeof KeyRound }>) {
    return (
      <SidebarGroup>
        <SidebarGroupLabel>{label}</SidebarGroupLabel>
        <SidebarGroupContent>
          <SidebarMenu>
            {items.map((item) => {
              const Icon = item.icon
              const active = view === item.id
              return (
                <SidebarMenuItem key={item.id}>
                  <SidebarMenuButton
                    isActive={active}
                    aria-current={active ? "page" : undefined}
                    tooltip={item.label}
                    onClick={() => select(item.id)}
                  >
                    <Icon aria-hidden="true" />
                    <span>{item.label}</span>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              )
            })}
          </SidebarMenu>
        </SidebarGroupContent>
      </SidebarGroup>
    )
  }
  return (
    <>
      {group("Workspace", WORKSPACE_VIEWS)}
      {group("Manage", MANAGE_VIEWS)}
    </>
  )
}

function App() {
  const onboardingService = useMemo(() => createTauriOnboardingService(), [])
  const credentialService = useMemo(() => createTauriCredentialService(), [])
  const noteService = useMemo(() => createTauriNoteService(), [])
  const storageService = useMemo(() => createTauriStorageService(), [])
  const projectsService = useMemo(() => createTauriProjectsService(), [])
  const securityService = useMemo(() => createTauriSecurityService(), [])
  const recoveryResetClient = useMemo(() => createKeyRecoveryResetClient(), [])
  const [phase, setPhase] = useState<Phase>({ kind: "loading" })
  const [view, setView] = useState<View>("vault")
  const [forgotOpen, setForgotOpen] = useState(false)
  const [checkNonce, setCheckNonce] = useState(0)
  // Bumped after a successful recovery reset so the unlock form remounts with
  // cleared secret state — the old passphrase no longer unlocks the vault.
  const [unlockNonce, setUnlockNonce] = useState(0)

  useEffect(() => {
    let cancelled = false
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
          setPhase({ kind: "onboarding" })
          return
        }
        setPhase(access.locked ? { kind: "locked" } : { kind: "unlocked", status: access })
      } catch (cause) {
        // A failing backend is not evidence that the vault is unconfigured.
        // Never route an existing installation into onboarding on an error.
        if (!cancelled) {
          setPhase({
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
    }
  }, [onboardingService, credentialService, checkNonce])

  if (phase.kind === "loading") {
    return <LoadingScreen />
  }
  if (phase.kind === "error") {
    return (
      <div className="flex min-h-svh items-center justify-center bg-background px-6">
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
      <ViewTransition>
        <Suspense fallback={<LoadingScreen />}>
          <OnboardingScreen onCompleted={() => setPhase({ kind: "locked" })} />
        </Suspense>
      </ViewTransition>
    )
  }
  if (phase.kind === "locked") {
    return (
      <ViewTransition>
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

  async function lock() {
    try {
      await credentialService.lock()
    } finally {
      setPhase({ kind: "locked" })
    }
  }

  // Vault switching is a real re-unlock flow, not a filter change: the shared
  // engine scopes every credential operation to the vault selected at unlock,
  // so the current session is explicitly locked (zeroizing key material) and
  // the user re-authenticates against the chosen vault.
  async function switchVault(vaultId: string) {
    try {
      await credentialService.lock()
    } finally {
      setPhase({ kind: "locked", vaultId })
    }
  }

  const vaultId = phase.status.vaultId

  return (
    <SidebarProvider className="h-svh overflow-hidden">
      <Sidebar collapsible="icon">
        <SidebarHeader>
          <SidebarMenu>
            <SidebarMenuItem>
              {/* Brand, not a control: render a static element so keyboard
                  users never land on a dead button. */}
              <SidebarMenuButton size="lg" render={<div />}>
                <span className="flex size-8 shrink-0 items-center justify-center rounded-md bg-primary text-primary-foreground">
                  <Lock className="size-4" aria-hidden="true" />
                </span>
                <span className="grid min-w-0 leading-tight">
                  <span className="truncate text-sm font-semibold">Kavrix</span>
                  <span className="truncate text-xs text-muted-foreground">Secrets firewall</span>
                </span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarHeader>
        <SidebarContent>
          <Navigation view={view} onSelect={setView} />
        </SidebarContent>
        <SidebarFooter className="gap-1 border-t">
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton
                tooltip={`Lock vault${vaultId ? ` ${vaultId}` : ""}`}
                onClick={() => void lock()}
              >
                <Lock aria-hidden="true" />
                <span>Lock vault</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
          {vaultId ? (
            <div className="grid gap-0.5 px-2 py-1 group-data-[collapsible=icon]:hidden">
              <span className="text-xs font-medium text-muted-foreground">Active vault</span>
              <span
                className="truncate font-mono text-xs text-muted-foreground"
                title={`Active vault: ${vaultId}`}
              >
                {vaultId}
              </span>
            </div>
          ) : null}
        </SidebarFooter>
        <SidebarRail />
      </Sidebar>
      <SidebarInset className="min-h-0">
        <header className="flex h-12 shrink-0 items-center gap-2 border-b px-3">
          <SidebarTrigger />
          <Separator orientation="vertical" className="h-4" />
          <h1 className="truncate text-sm font-medium">{VIEW_LABELS[view]}</h1>
          <div className="flex-1" />
          {vaultId ? (
            <span
              className="max-w-48 truncate font-mono text-xs text-muted-foreground md:hidden"
              title={`Active vault: ${vaultId}`}
            >
              {vaultId}
            </span>
          ) : null}
        </header>
        <div className="flex min-h-0 flex-1 flex-col">
          <Suspense fallback={<WorkspaceFallback />}>
            <ViewTransition key={view} className="flex min-h-0 flex-1 flex-col">
              {view === "vault" ? (
                <VaultWorkspace
                  credentialService={credentialService}
                  projectsService={projectsService}
                  activeVaultId={vaultId}
                  onVaultSwitch={(next) => void switchVault(next)}
                />
              ) : view === "usage" ? (
                <UsageScreen service={projectsService} />
              ) : view === "notes" ? (
                <SecureNotesScreen service={noteService} />
              ) : view === "templates" ? (
                <CredentialTemplatesScreen service={credentialService} />
              ) : view === "security" ? (
                <SecurityScreen service={securityService} />
              ) : (
                <StorageScreen
                  service={storageService}
                  onProfileChanged={() => setPhase({ kind: "locked" })}
                  onVaultChanged={(next) => setPhase({ kind: "locked", vaultId: next })}
                />
              )}
            </ViewTransition>
          </Suspense>
        </div>
      </SidebarInset>
    </SidebarProvider>
  )
}

export default App
