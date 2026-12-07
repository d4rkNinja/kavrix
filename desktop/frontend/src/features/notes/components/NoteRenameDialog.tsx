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
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import type { NoteMetadata, NoteService } from "../contracts"

/**
 * Renames a secure note through the same typed note-update operation the
 * editor uses, without touching — or ever loading — note content. Titles are
 * metadata inside the encrypted vault payload; renaming is valid for both
 * standalone and credential-attached notes because the engine only rejects
 * folder/tag mutation for attached notes, never title updates.
 */
export function NoteRenameDialog({
  note,
  service,
  credential,
  onClose,
  onSaved,
}: {
  note: NoteMetadata | null
  service: NoteService
  credential?: { id: string } | { name: string }
  onClose(): void
  onSaved(): void
}) {
  const [title, setTitle] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!note) return
    setTitle(note.title)
    setError(null)
  }, [note])

  async function save() {
    if (!note || busy) return
    setBusy(true)
    setError(null)
    try {
      await service.update({
        reference: note.id,
        ...(credential ? { credential } : {}),
        expectedRevision: note.revision,
        title: title.trim(),
      })
      onClose()
      onSaved()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The note could not be renamed.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={note !== null} onOpenChange={(next) => { if (!next) onClose() }}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Rename secure note</DialogTitle>
          <DialogDescription>
            Only the title changes. Note content is never loaded or modified by renaming.
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-1.5">
          <Label htmlFor="note-rename-title">Title</Label>
          <Input
            id="note-rename-title"
            value={title}
            maxLength={256}
            onChange={(event) => setTitle(event.target.value)}
            autoFocus
          />
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
          <Button
            type="button"
            disabled={busy || title.trim().length === 0 || title.trim() === note?.title}
            onClick={() => void save()}
          >
            {busy ? "Saving…" : "Rename"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
