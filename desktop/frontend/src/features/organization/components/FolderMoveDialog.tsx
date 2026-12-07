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
import type { FolderDetails, OrganizationService } from "../contracts"
import { FolderPicker } from "./FolderPicker"

/** Dialog for moving a folder to a new parent or to the vault root. */
export function FolderMoveDialog({
  folder,
  service,
  onClose,
  onMoved,
}: {
  folder: FolderDetails | null
  service: OrganizationService
  onClose(): void
  onMoved(): void
}) {
  const [target, setTarget] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    setTarget(folder?.parentId ?? "")
    setError(null)
  }, [folder])

  async function move() {
    if (!folder || busy) return
    setBusy(true)
    setError(null)
    try {
      await service.folderMove({
        reference: folder.id,
        expectedRevision: folder.revision,
        ...(target ? { parent: target } : { root: true }),
      })
      onClose()
      onMoved()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The folder could not be moved.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={folder !== null} onOpenChange={(next) => { if (!next) onClose() }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Move folder</DialogTitle>
          <DialogDescription>
            Move {folder?.name ?? "this folder"} and everything inside it to a new parent.
            Folder movement never changes credential identities and never crosses vault
            boundaries. The engine rejects cycles and depth violations.
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-1.5">
          <Label htmlFor="folder-move-target">New parent</Label>
          <FolderPicker
            id="folder-move-target"
            service={service}
            value={target}
            onChange={setTarget}
            excludeFolderId={folder?.id}
          />
          <p className="text-xs text-muted-foreground">“Vault root” moves the folder to the top level.</p>
        </div>
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
          <Button type="button" disabled={busy || target === (folder?.parentId ?? "")} onClick={() => void move()}>Move folder</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
