import { useEffect, useMemo, useState } from "react"
import { KeyRound, LayoutTemplate, Lock, NotebookText } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import {
  OnboardingScreen,
  createTauriOnboardingService,
} from "@/features/onboarding"
import {
  CredentialTemplatesScreen,
  CredentialsScreen,
  UnlockScreen,
  createTauriCredentialService,
  type CredentialAccessStatus,
} from "@/features/credentials"
import { SecureNotesScreen, createTauriNoteService } from "@/features/notes"
import { cn } from "@/lib/utils"

type Phase =
  | { kind: "loading" }
  | { kind: "onboarding" }
  | { kind: "locked"; vaultId?: string }
  | { kind: "unlocked"; status: CredentialAccessStatus }

function App() {
  const onboardingService = useMemo(() => createTauriOnboardingService(), [])
  const credentialService = useMemo(() => createTauriCredentialService(), [])
  const noteService = useMemo(() => createTauriNoteService(), [])
  const [phase, setPhase] = useState<Phase>({ kind: "loading" })
  const [view, setView] = useState<"credentials" | "notes" | "templates">("credentials")

  useEffect(() => {
    let cancelled = false
    ;(async () => {
      try {
        const status = await onboardingService.status()
        if (cancelled) {
          return
        }
        if (status.state !== "configured") {
          setPhase({ kind: "onboarding" })
          return
        }
        const access = await credentialService.status()
        if (cancelled) {
          return
        }
        setPhase(access.locked ? { kind: "locked" } : { kind: "unlocked", status: access })
      } catch {
        if (!cancelled) {
          setPhase({ kind: "onboarding" })
        }
      }
    })()
    return () => {
      cancelled = true
    }
  }, [onboardingService, credentialService])

  if (phase.kind === "loading") {
    return (
      <div className="flex min-h-svh items-center justify-center">
        <Skeleton className="h-10 w-48" aria-label="Loading" />
      </div>
    )
  }
  if (phase.kind === "onboarding") {
    return <OnboardingScreen />
  }
  if (phase.kind === "locked") {
    return (
      <UnlockScreen
        service={credentialService}
        vaultId={phase.vaultId}
        onUnlocked={(status) => setPhase({ kind: "unlocked", status })}
      />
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

  return (
    <div className="flex min-h-svh flex-col">
      <header className="flex flex-wrap items-center gap-1 border-b px-3 py-2">
        <span className="mr-3 text-sm font-semibold">Kavrix</span>
        {(
          [
            ["credentials", "Credentials", KeyRound],
            ["notes", "Secure Notes", NotebookText],
            ["templates", "Templates", LayoutTemplate],
          ] as const
        ).map(([id, label, Icon]) => (
          <Button
            key={id}
            type="button"
            variant={view === id ? "secondary" : "ghost"}
            size="sm"
            onClick={() => setView(id)}
            aria-current={view === id ? "page" : undefined}
            className={cn("gap-1.5")}
          >
            <Icon className="size-4" />
            {label}
          </Button>
        ))}
        <div className="flex-1" />
        <Button type="button" variant="outline" size="sm" onClick={() => void lock()}>
          <Lock className="size-4" /> Lock
        </Button>
      </header>
      <main className="flex min-h-0 flex-1 flex-col">
        {view === "credentials" ? (
          <CredentialsScreen
            service={credentialService}
            activeVaultId={phase.status.vaultId}
            onVaultSwitch={(vaultId) => void switchVault(vaultId)}
          />
        ) : view === "notes" ? (
          <SecureNotesScreen service={noteService} />
        ) : (
          <CredentialTemplatesScreen service={credentialService} />
        )}
      </main>
    </div>
  )
}

export default App
