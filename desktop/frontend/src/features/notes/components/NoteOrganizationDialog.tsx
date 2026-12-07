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
import type { OrganizationService } from "@/features/organization"
import { FolderPicker } from "@/features/organization/components/FolderPicker"
import { TagPicker } from "@/features/organization/components/TagPicker"
import type { NoteMetadata, NoteService } from "../contracts"

/**
 * Folder and tag assignment for standalone secure notes. This uses the exact
 * folder/tag patch semantics of the note editor's save path (folder or
 * clearFolder plus the full replacement tag list) over the same typed
 * note-update operation, without loading note content. Credential-attached
 * notes must never be passed here: they inherit organization from their
 * credential and the engine rejects direct folder/tag mutation for them.
 */
export function NoteOrganizationDialog({
  note,
  service,
  organizationService,
  onClose,
  onSaved,
}: {
  note: NoteMetadata | null
  service: NoteService
  organizationService: OrganizationService
  onClose(): void
  onSaved(): void
}) {
  const [folder, setFolder] = useState("")
  const [tags, setTags] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!note) return
    setFolder(note.folderId ?? "")
    setTags(note.tags)
    setError(null)
  }, [note])

  async function save() {
    if (!note || busy) return
    setBusy(true)
    setError(null)
    try {
      await service.update({
        reference: note.id,
        expectedRevision: note.revision,
        ...(folder ? { folder } : { clearFolder: true }),
        tags: tags.slice(0, 100),
      })
      onClose()
      onSaved()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The note organization could not be saved.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={note !== null} onOpenChange={(next) => { if (!next) onClose() }}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Note folder and tags</DialogTitle>
          <DialogDescription>
            Folder and tag metadata is encrypted inside the vault. Tags replace the note's
            current set when saved. Note content is never loaded or modified here.
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor="note-organize-folder">Folder</Label>
            <FolderPicker id="note-organize-folder" service={organizationService} value={folder} onChange={setFolder} />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="note-organize-tags">Tags</Label>
            <TagPicker id="note-organize-tags" service={organizationService} selected={tags} onChange={setTags} />
          </div>
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
          <Button type="button" disabled={busy} onClick={() => void save()}>
            {busy ? "Saving…" : "Save organization"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
