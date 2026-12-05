import { useState } from "react"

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
import { ViewTransition } from "@/components/view-transition"
import { CredentialsScreen } from "@/features/credentials/screens/CredentialsScreen"
import type { CredentialService } from "@/features/credentials/service"
import { ProjectsScreen } from "@/features/projects/screens/ProjectsScreen"
import type { ProjectsService } from "@/features/projects/service"
import { ModeSwitcher } from "./ModeSwitcher"
import { useVaultMode, type VaultMode } from "./use-vault-mode"

const MODE_LABELS: Record<VaultMode, string> = {
  credentials: "Credentials",
  projects: "Projects",
}

/**
 * The unlocked vault workspace.
 *
 * Credentials and Projects share one vault session. The mode switcher is
 * presentation state only: it never re-authenticates, changes the profile, or
 * changes which vault is authoritative. Only the active panel is mounted, so
 * switching away deterministically drops revealed secret state and editor
 * plaintext; a dirty editor is confirmed first.
 */
export function VaultWorkspace({
  credentialService,
  projectsService,
  activeVaultId,
  onVaultSwitch,
}: {
  credentialService: CredentialService
  projectsService: ProjectsService
  activeVaultId?: string
  onVaultSwitch?: (vaultId: string) => void
}) {
  const { mode, pendingMode, requestMode, confirmSwitch, cancelSwitch } = useVaultMode()
  const [dirty, setDirty] = useState(false)

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="border-b px-4 py-3">
        <ModeSwitcher mode={mode} onRequestMode={(next) => requestMode(next, dirty)} />
      </div>
      <div
        id="vault-workspace-panel"
        role="tabpanel"
        aria-labelledby={`vault-mode-tab-${mode}`}
        className="flex min-h-0 flex-1 flex-col"
      >
        <ViewTransition key={mode} className="flex min-h-0 flex-1 flex-col">
          {mode === "credentials" ? (
            <CredentialsScreen
              service={credentialService}
              activeVaultId={activeVaultId}
              usageReader={projectsService}
              onDirtyChange={setDirty}
              onVaultSwitch={onVaultSwitch}
            />
          ) : (
            <ProjectsScreen
              service={projectsService}
              credentialService={credentialService}
              onDirtyChange={setDirty}
            />
          )}
        </ViewTransition>
      </div>
      <AlertDialog open={pendingMode !== null} onOpenChange={(open) => !open && cancelSwitch()}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              Switch to {pendingMode ? MODE_LABELS[pendingMode] : "the other workspace"}?
            </AlertDialogTitle>
            <AlertDialogDescription>
              The current workspace has unsaved changes. Switching discards the open editor draft, clears
              pasted import content, and re-masks any revealed secrets. Your vault and profile stay unlocked.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Stay here</AlertDialogCancel>
            <AlertDialogAction onClick={confirmSwitch}>Discard and switch</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
