import { useEffect, useState } from "react"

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
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import type { CredentialService } from "../service"

export type CredentialActionKind = "rename" | "duplicate" | "remove"

/**
 * The identity surface every credential mutation needs. Both list summaries
 * and full details satisfy it, so row context menus and detail-pane buttons
 * share this single dialog.
 */
export interface CredentialActionTarget {
  id: string
  vaultId: string
  name: string
  revision: number
}

export interface CredentialActionRequest {
  kind: CredentialActionKind
  target: CredentialActionTarget
}

/**
 * The single rename/duplicate/remove confirmation dialog for credentials.
 * It is hoisted to the screen so detail-pane buttons and row context-menu
 * items invoke literally the same operation flow, including the exact-name
 * removal confirmation. Revision preconditions travel with the target so
 * stale sessions fail closed in the engine.
 */
export function CredentialActionDialog({
  action,
  service,
  onClose,
  onChanged,
  onRemoved,
}: {
  action: CredentialActionRequest | null
  service: CredentialService
  onClose(): void
  onChanged(): void
  onRemoved(): void
}) {
  const [name, setName] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!action) return
    setError(null)
    if (action.kind === "rename") setName(action.target.name)
    else if (action.kind === "duplicate") setName(`${action.target.name} copy`)
    else setName("")
  }, [action])

  async function run() {
    if (!action) return
    const { kind, target } = action
    setBusy(true)
    setError(null)
    try {
      if (kind === "rename") {
        await service.rename({
          reference: { id: target.id },
          vaultId: target.vaultId,
          expectedRevision: target.revision,
          newName: name,
        })
        onChanged()
      } else if (kind === "duplicate") {
        await service.duplicate({
          reference: { id: target.id },
          vaultId: target.vaultId,
          newName: name,
          authorized: true,
        })
        onChanged()
      } else {
        await service.remove({
          reference: { id: target.id },
          vaultId: target.vaultId,
          expectedRevision: target.revision,
          confirmationName: name,
        })
        onRemoved()
      }
      onClose()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Operation failed.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <AlertDialog open={action !== null} onOpenChange={(open) => { if (!open) onClose() }}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            {action?.kind === "rename"
              ? "Rename credential"
              : action?.kind === "duplicate"
                ? "Duplicate credential"
                : "Remove credential"}
          </AlertDialogTitle>
          <AlertDialogDescription>
            {action?.kind === "remove"
              ? "This removes the credential from active listings. Type its exact name to confirm."
              : action?.kind === "duplicate"
                ? "Secret field values are copied inside the encrypted vault. This requires explicit authorization."
                : "Enter the new name."}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <div className="grid gap-1.5">
          <Label htmlFor="credential-action-name">
            {action?.kind === "remove" ? "Confirm name" : "Name"}
          </Label>
          <Input
            id="credential-action-name"
            value={name}
            onChange={(event) => setName(event.target.value)}
            autoComplete="off"
          />
          {error ? <p className="text-xs text-destructive">{error}</p> : null}
        </div>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction
            disabled={
              busy ||
              name.trim().length === 0 ||
              (action?.kind === "remove" && name !== action.target.name)
            }
            onClick={(event) => {
              event.preventDefault()
              void run()
            }}
          >
            {action?.kind === "remove" ? "Remove" : "Confirm"}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
