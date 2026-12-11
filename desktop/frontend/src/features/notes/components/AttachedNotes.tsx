import { useCallback, useEffect, useState } from "react"
import { Copy, CopyPlus, History, Pencil, Pin, PinOff, Plus, Trash2 } from "lucide-react"

import { formatTimestamp } from "@/lib/format"
import { Alert, AlertDescription } from "@/components/ui/alert"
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
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from "@/components/ui/context-menu"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogScroll,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import type { CredentialDetails } from "@/features/credentials/contracts"
import { useClearOnWindowChange } from "@/hooks/use-clear-on-window-change"
import type { NoteHistoryEntry, NoteMetadata, NoteService } from "../contracts"
import { MarkdownPreview } from "./MarkdownPreview"
import { NoteEditorDialog } from "./NoteEditorDialog"
import { NoteHistorySheet } from "./NoteHistorySheet"
import { NoteRenameDialog } from "./NoteRenameDialog"

type PendingAction =
  | { kind: "reveal" | "copy" | "edit" | "duplicate" | "remove"; note: NoteMetadata }
  | { kind: "history-reveal"; note: NoteMetadata; versionId: string }
  | null

/**
 * Credential-attached notes section. Uses the same shared note service and
 * editor as standalone notes; attached notes inherit the credential's
 * organization, so folder/tag controls stay inside the shared engine.
 */
export function AttachedNotes({
  credential,
  service,
}: {
  credential: CredentialDetails
  service: NoteService
}) {
  const [notes, setNotes] = useState<NoteMetadata[]>([])
  const [loadingNotes, setLoadingNotes] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [viewing, setViewing] = useState<NoteMetadata | null>(null)
  const [editing, setEditing] = useState<NoteMetadata | null>(null)
  const [editingContent, setEditingContent] = useState("")
  const [revealed, setRevealed] = useState<{ noteId: string; content: string } | null>(null)
  const [pending, setPending] = useState<PendingAction>(null)
  const [renaming, setRenaming] = useState<NoteMetadata | null>(null)
  const [historyNote, setHistoryNote] = useState<NoteMetadata | null>(null)
  const [historyRevealed, setHistoryRevealed] = useState<{ versionId: string; content: string } | null>(null)
  const credentialRef = { id: credential.id }

  const refresh = useCallback(async () => {
    setLoadingNotes(true)
    try {
      const rows = await service.listForCredential(credentialRef)
      setNotes(rows)
      setError(null)
      if (viewing) {
        const current = rows.find((note) => note.id === viewing.id)
        if (!current) {
          setViewing(null)
          setRevealed(null)
        } else {
          setViewing(current)
        }
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Attached notes could not be loaded.")
    } finally {
      setLoadingNotes(false)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [credential.id, service])

  useEffect(() => {
    void refresh()
  }, [refresh])

  useEffect(() => {
    if (!revealed) return
    const timeout = window.setTimeout(() => setRevealed(null), 60_000)
    return () => window.clearTimeout(timeout)
  }, [revealed])

  // Re-mask revealed note content when the window changes underneath it.
  useClearOnWindowChange(() => {
    setRevealed(null)
    setHistoryRevealed(null)
  })

  async function performPending() {
    if (!pending) return
    const action = pending
    setPending(null)
    setError(null)
    try {
      if (action.kind === "reveal") {
        const content = await service.reveal({
          reference: action.note.id,
          credential: credentialRef,
          confirmed: true,
        })
        setRevealed({ noteId: action.note.id, content })
        // The viewer opens only now that the confirmation has closed, so the
        // two modal layers never compete for the accessibility tree.
        setViewing(action.note)
      } else if (action.kind === "edit") {
        await openEditor(action.note)
      } else if (action.kind === "duplicate") {
        await service.duplicate({
          reference: action.note.id,
          credential: credentialRef,
          confirmed: true,
        })
        await refresh()
      } else if (action.kind === "history-reveal") {
        const content = await service.historyReveal({
          reference: action.note.id,
          credential: credentialRef,
          versionId: action.versionId,
          confirmed: true,
          includeArchived: false,
        })
        setHistoryRevealed({ versionId: action.versionId, content })
      } else if (action.kind === "copy") {
        await service.copy({
          reference: action.note.id,
          credential: credentialRef,
          confirmed: true,
          autoClearSeconds: 45,
        })
      } else {
        await service.remove({
          reference: action.note.id,
          credential: credentialRef,
          expectedRevision: action.note.revision,
          confirmed: true,
        })
        if (viewing?.id === action.note.id) {
          setViewing(null)
          setRevealed(null)
        }
        await refresh()
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The note action failed.")
    }
  }

  async function duplicateNote(note: NoteMetadata) {
    setError(null)
    try {
      await service.duplicate({ reference: note.id, credential: credentialRef, confirmed: true })
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The note could not be duplicated.")
    }
  }

  async function togglePin(note: NoteMetadata) {
    setError(null)
    try {
      if (note.pinned) await service.unpin({ reference: note.id, credential: credentialRef })
      else await service.pin({ reference: note.id, credential: credentialRef })
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The pin state could not be changed.")
    }
  }

  /*
   * Editing a sensitive note loads plaintext into the editor, so it requires
   * the same explicit risk confirmation as reveal (matching the TUI gate).
   * Previously revealed viewer content is never reused for editing without a
   * fresh confirmation — display authorization does not imply edit
   * authorization.
   */
  function requestEdit(note: NoteMetadata) {
    if (note.sensitivity === "sensitive") {
      setPending({ kind: "edit", note })
      return
    }
    void openEditor(note)
  }

  async function openEditor(note: NoteMetadata) {
    setError(null)
    try {
      const content = await service.reveal({ reference: note.id, credential: credentialRef, confirmed: true })
      setEditing(note)
      setEditingContent(content)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Note content could not be authorized for editing.")
    }
  }

  function openViewer(note: NoteMetadata) {
    setViewing(note)
    if (revealed?.noteId !== note.id) setRevealed(null)
  }

  const shownContent = viewing && revealed?.noteId === viewing.id ? revealed.content : null

  return (
    <section className="border-t py-3">
      <div className="mb-2 flex items-center justify-between">
        <h3 className="text-sm font-medium">Notes <span className="text-muted-foreground">{loadingNotes ? "…" : notes.length}</span></h3>
        <Button type="button" variant="outline" size="sm" onClick={() => setCreateOpen(true)}>
          <Plus className="size-4" aria-hidden="true" /> Add note
        </Button>
      </div>
      {error ? (
        <Alert variant="destructive" className="mb-2">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}
      {notes.length === 0 && !error && !loadingNotes ? <p className="text-sm text-muted-foreground">No notes are attached to this credential.</p> : null}
      <div className="grid gap-1">
        {notes.map((note) => {
          const row = (
            <div className="flex items-center gap-2 rounded-md border px-2 py-1.5 text-sm">
              {note.pinned ? (
                <>
                  <Pin className="size-3.5 shrink-0" aria-hidden="true" />
                  <span className="sr-only">Pinned</span>
                </>
              ) : null}
              <Button type="button" variant="link" size="sm" className="min-w-0 flex-1 justify-start truncate text-left font-normal" onClick={() => openViewer(note)}>
                {note.title}
              </Button>
              {note.sensitivity === "sensitive" ? <Badge variant="destructive">sensitive</Badge> : null}
              <Button type="button" variant="ghost" size="sm" onClick={() => openViewer(note)}>Open</Button>
            </div>
          )
          return (
            /*
             * Attached-note context menu. Items invoke the exact handlers the
             * viewer footer buttons use, and reveal still passes through the
             * same explicit confirmation. Folder/tag items are deliberately
             * absent: attached notes inherit organization from their
             * credential and the engine rejects direct mutation.
             */
            <ContextMenu key={note.id}>
              <ContextMenuTrigger render={row} />
              <ContextMenuContent>
                <ContextMenuItem onClick={() => openViewer(note)}>Open</ContextMenuItem>
                <ContextMenuItem onClick={() => requestEdit(note)}>
                  <Pencil /> Edit…
                </ContextMenuItem>
                <ContextMenuItem onClick={() => setRenaming(note)}>Rename…</ContextMenuItem>
                <ContextMenuSeparator />
                <ContextMenuItem
                  disabled={revealed?.noteId === note.id}
                  onClick={() => setPending({ kind: "reveal", note })}
                >
                  Reveal content…
                </ContextMenuItem>
                <ContextMenuItem onClick={() => setPending({ kind: "copy", note })}>
                  <Copy /> Copy content…
                </ContextMenuItem>
                <ContextMenuItem onClick={() => void togglePin(note)}>
                  {note.pinned ? <PinOff /> : <Pin />} {note.pinned ? "Unpin" : "Pin"}
                </ContextMenuItem>
                <ContextMenuItem
                  onClick={() =>
                    note.sensitivity === "sensitive"
                      ? setPending({ kind: "duplicate", note })
                      : void duplicateNote(note)
                  }
                >
                  <CopyPlus /> Duplicate…
                </ContextMenuItem>
                <ContextMenuItem
                  onClick={() => {
                    setHistoryRevealed(null)
                    setHistoryNote(note)
                  }}
                >
                  <History /> View history…
                </ContextMenuItem>
                <ContextMenuSeparator />
                <ContextMenuItem variant="destructive" onClick={() => setPending({ kind: "remove", note })}>
                  <Trash2 /> Remove…
                </ContextMenuItem>
              </ContextMenuContent>
            </ContextMenu>
          )
        })}
      </div>

      <NoteEditorDialog
        open={createOpen}
        service={service}
        credential={credentialRef}
        onClose={() => setCreateOpen(false)}
        onSaved={() => void refresh()}
      />
      <NoteEditorDialog
        open={editing !== null}
        service={service}
        existing={editing}
        initialContent={editingContent}
        credential={credentialRef}
        onClose={() => {
          /*
           * Drop parent plaintext copies on every close path so drafts do not
           * remain referable in component state after the editor closes.
           */
          setEditing(null)
          setEditingContent("")
        }}
        onSaved={() => void refresh()}
      />
      <NoteRenameDialog
        note={renaming}
        service={service}
        credential={credentialRef}
        onClose={() => setRenaming(null)}
        onSaved={() => void refresh()}
      />

      <Dialog open={viewing !== null && editing === null} onOpenChange={(next) => { if (!next) { setViewing(null); setRevealed(null) } }}>
        <DialogContent size="xl" framed>
          <DialogHeader>
            <DialogTitle>{viewing?.title}</DialogTitle>
            <DialogDescription>
              Attached to this credential · updated {formatTimestamp(viewing?.updatedAt)} · revision {viewing?.revision}
            </DialogDescription>
          </DialogHeader>
          {viewing ? (
            <DialogScroll className="grid gap-3">
              <div className="flex flex-wrap gap-1">
                <Badge variant={viewing.sensitivity === "sensitive" ? "destructive" : "secondary"}>{viewing.sensitivity}</Badge>
                <Badge variant="outline">{viewing.format}</Badge>
                {viewing.pinned ? <Badge variant="secondary">pinned</Badge> : null}
              </div>
              {shownContent === null ? (
                <div className="rounded-lg border border-dashed p-6 text-center">
                  <p className="mb-3 text-sm text-muted-foreground">
                    Note content is hidden. Reveal it only when needed.
                  </p>
                  <Button type="button" onClick={() => setPending({ kind: "reveal", note: viewing })}>Reveal content</Button>
                </div>
              ) : viewing.format === "markdown" ? (
                <div className="rounded-lg border p-3"><MarkdownPreview content={shownContent} /></div>
              ) : (
                <pre className="whitespace-pre-wrap break-words rounded-lg border p-3 text-sm leading-6">{shownContent}</pre>
              )}
            </DialogScroll>
          ) : null}
          <DialogFooter className="flex-wrap">
            {viewing ? (
              <>
                <Button type="button" variant="outline" size="sm" onClick={() => void togglePin(viewing)}>
                  {viewing.pinned ? <PinOff className="size-4" /> : <Pin className="size-4" />}
                  {viewing.pinned ? "Unpin" : "Pin"}
                </Button>
                <Button type="button" variant="outline" size="sm" onClick={() => requestEdit(viewing)}>
                  <Pencil className="size-4" /> Edit
                </Button>
                <Button type="button" variant="outline" size="sm" onClick={() => setPending({ kind: "copy", note: viewing })}>
                  <Copy className="size-4" /> Copy
                </Button>
                <Button type="button" variant="outline" size="sm" onClick={() => setPending({ kind: "remove", note: viewing })}>
                  <Trash2 className="size-4" /> Remove
                </Button>
              </>
            ) : null}
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <NoteHistorySheet
        note={historyNote}
        service={service}
        credential={credentialRef}
        includeArchived={false}
        revealedVersion={historyRevealed}
        onClose={() => {
          setHistoryNote(null)
          setHistoryRevealed(null)
        }}
        onRestored={() => void refresh()}
        onRevealRequest={(entry: NoteHistoryEntry) => {
          if (historyNote) setPending({ kind: "history-reveal", note: historyNote, versionId: entry.versionId })
        }}
        onHideVersion={() => setHistoryRevealed(null)}
      />

      {pending?.kind === "remove" ? (
        <AlertDialog open onOpenChange={(next) => { if (!next) setPending(null) }}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Remove secure note?</AlertDialogTitle>
              <AlertDialogDescription>
                The note “{pending?.note.title}” will be archived inside the encrypted vault. This destructive action requires explicit confirmation.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction onClick={() => void performPending()}>Remove note</AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      ) : (
        <Dialog open={pending !== null} onOpenChange={(next) => { if (!next) setPending(null) }}>
          <DialogContent size="md">
            <DialogHeader>
              <DialogTitle>
                {pending?.kind === "reveal"
                  ? "Reveal secure note?"
                  : pending?.kind === "copy"
                    ? "Copy secure note?"
                    : pending?.kind === "duplicate"
                      ? "Duplicate secure note?"
                      : pending?.kind === "history-reveal"
                        ? "Reveal historical version?"
                        : "Edit sensitive note?"}
              </DialogTitle>
              <DialogDescription>
                {pending?.kind === "reveal"
                  ? "Plaintext will be shown in this window and cleared from view after a short interval."
                  : pending?.kind === "edit"
                    ? "Plaintext will be loaded into the editor and visible on screen while you edit. Make sure your screen is private before continuing."
                    : pending?.kind === "duplicate"
                      ? "A sensitive copy will be created inside the encrypted vault with the same sensitivity."
                      : pending?.kind === "history-reveal"
                        ? "An earlier version of this note will be shown. If that version was sensitive, reveal requires confirmation just like current content."
                        : "Plaintext will be placed on the operating-system clipboard with best-effort automatic clearing. Kavrix cannot erase clipboard history controlled by the OS or other applications."}
              </DialogDescription>
            </DialogHeader>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setPending(null)}>
                Cancel
              </Button>
              <Button type="button" onClick={() => void performPending()}>
                {pending?.kind === "reveal"
                  ? "Reveal note"
                  : pending?.kind === "copy"
                    ? "Copy note"
                    : pending?.kind === "duplicate"
                      ? "Duplicate note"
                      : pending?.kind === "history-reveal"
                        ? "Reveal version"
                        : "Edit note"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </section>
  )
}
