import { useEffect, useState } from "react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Label } from "@/components/ui/label"
import type { CredentialSummary } from "@/features/credentials/contracts"
import type { OrganizationService } from "../contracts"
import { moveCredentialsToFolder, mutateTagsOnCredentials } from "../operations"
import { FolderPicker } from "./FolderPicker"
import { TagPicker } from "./TagPicker"

export type CredentialOrganizeKind = "move" | "add-tags" | "remove-tags"

export interface CredentialOrganizeRequest {
  kind: CredentialOrganizeKind
  items: CredentialSummary[]
}

/**
 * The single move/tag organization dialog for credentials, hoisted to the
 * screen so the bulk-action bar and row context menus invoke the same
 * operation flow. Credential movement is one atomic engine operation; tag
 * assignment loops per credential because the engine exposes per-credential
 * association mutation, and partial failures are surfaced rather than hidden.
 */
export function CredentialOrganizeDialog({
  request,
  service,
  onClose,
  onCompleted,
}: {
  request: CredentialOrganizeRequest | null
  service: OrganizationService
  onClose(): void
  onCompleted(items: CredentialSummary[]): void
}) {
  const [folder, setFolder] = useState("")
  const [tags, setTags] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!request) return
    setFolder("")
    setTags([])
    setError(null)
  }, [request])

  async function run(action: () => Promise<unknown>) {
    if (!request || busy) return
    setBusy(true)
    setError(null)
    try {
      await action()
      const items = request.items
      onClose()
      onCompleted(items)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The operation failed.")
    } finally {
      setBusy(false)
    }
  }

  const items = request?.items ?? []
  const kind = request?.kind ?? null

  return (
    <Dialog open={request !== null} onOpenChange={(next) => { if (!next) onClose() }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {kind === "move" ? "Move credentials" : kind === "add-tags" ? "Add tags" : "Remove tags"}
          </DialogTitle>
          <DialogDescription>
            {kind === "move"
              ? `Move ${items.length} credential${items.length === 1 ? "" : "s"} into the chosen folder as one atomic operation. Movement never changes credential identities.`
              : `${kind === "add-tags" ? "Assign" : "Remove"} the chosen tags ${kind === "add-tags" ? "on" : "from"} ${items.length} credential${items.length === 1 ? "" : "s"}. Tags are organizational only.`}
          </DialogDescription>
        </DialogHeader>
        {kind === "move" ? (
          <div className="grid gap-1.5">
            <Label htmlFor="organize-move-folder">Destination folder</Label>
            <FolderPicker id="organize-move-folder" service={service} value={folder} allowCreate onChange={setFolder} />
          </div>
        ) : (
          <div className="grid gap-1.5">
            <Label htmlFor="organize-tags">Tags</Label>
            <TagPicker id="organize-tags" service={service} selected={tags} onChange={setTags} />
          </div>
        )}
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
          {kind === "move" ? (
            <Button type="button" disabled={busy} onClick={() => void run(() => moveCredentialsToFolder(service, items, folder || undefined))}>Move</Button>
          ) : kind === "add-tags" ? (
            <Button type="button" disabled={busy || tags.length === 0} onClick={() => void run(() => mutateTagsOnCredentials(service, items, tags, true))}>Add tags</Button>
          ) : (
            <Button type="button" disabled={busy || tags.length === 0} onClick={() => void run(() => mutateTagsOnCredentials(service, items, tags, false))}>Remove tags</Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
