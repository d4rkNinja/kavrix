import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { Copy, MoreHorizontal, Pin, PinOff, Plus, Search, Trash2 } from "lucide-react"

import { formatTimestamp } from "@/lib/format"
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
import { PageBody } from "@/components/layout/page"
import { Alert, AlertDescription } from "@/components/ui/alert"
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
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Toolbar } from "@/components/layout/section"
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { Input } from "@/components/ui/input"
import { ScrollArea } from "@/components/ui/scroll-area"
import { Skeleton } from "@/components/ui/skeleton"
import { cn } from "@/lib/utils"
import { createTauriOrganizationService } from "@/features/organization"
import { FolderPicker } from "@/features/organization/components/FolderPicker"
import { TagPicker } from "@/features/organization/components/TagPicker"
import type { NoteMetadata, NoteService } from "../contracts"
import { useClearOnWindowChange } from "@/hooks/use-clear-on-window-change"
import { MarkdownPreview } from "../components/MarkdownPreview"
import { NoteEditorDialog } from "../components/NoteEditorDialog"
import { NoteOrganizationDialog } from "../components/NoteOrganizationDialog"
import { NoteRenameDialog } from "../components/NoteRenameDialog"

type ConfirmAction =
  | { kind: "reveal"; note: NoteMetadata }
  | { kind: "copy"; note: NoteMetadata }
  | { kind: "edit"; note: NoteMetadata }
  | { kind: "remove"; note: NoteMetadata }
  | null

export function SecureNotesScreen({ service }: { service: NoteService }) {
  const [notes, setNotes] = useState<NoteMetadata[] | null>(null)
  const [selected, setSelected] = useState<NoteMetadata | null>(null)
  const [query, setQuery] = useState("")
  const [submittedQuery, setSubmittedQuery] = useState("")
  const organizationService = useMemo(() => createTauriOrganizationService(), [])
  const [pinnedOnly, setPinnedOnly] = useState(false)
  const [folderFilter, setFolderFilter] = useState("")
  const [tagFilter, setTagFilter] = useState<string[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [editorOpen, setEditorOpen] = useState(false)
  const [editing, setEditing] = useState<NoteMetadata | null>(null)
  const [editingContent, setEditingContent] = useState("")
  const [confirmAction, setConfirmAction] = useState<ConfirmAction>(null)
  const [revealed, setRevealed] = useState<{ noteId: string; content: string } | null>(null)
  const [renaming, setRenaming] = useState<NoteMetadata | null>(null)
  const [organizing, setOrganizing] = useState<NoteMetadata | null>(null)
  const request = useRef(0)

  useEffect(() => {
    const timeout = window.setTimeout(() => setSubmittedQuery(query.trim()), 250)
    return () => window.clearTimeout(timeout)
  }, [query])

  const refresh = useCallback(async () => {
    const id = ++request.current
    setLoading(true)
    try {
      const rows = await service.list({
        ...(submittedQuery ? { query: submittedQuery } : {}),
        ...(folderFilter ? { folder: folderFilter } : {}),
        ...(tagFilter.length > 0 ? { tags: tagFilter } : {}),
        pinnedOnly,
        limit: 100,
      })
      if (id !== request.current) return
      setNotes(rows)
      setError(null)
      // Reconcile the selection without depending on the selected object:
      // a fresh object from list() would otherwise re-trigger this callback.
      setSelected((previous) => {
        if (!previous) return null
        const current = rows.find((note) => note.id === previous.id) ?? null
        return current && previous.revision === current.revision ? previous : current
      })
      setRevealed((current) =>
        current && rows.some((note) => note.id === current.noteId) ? current : null,
      )
    } catch (cause) {
      if (id === request.current) setError(cause instanceof Error ? cause.message : "Secure notes could not be loaded.")
    } finally {
      if (id === request.current) setLoading(false)
    }
  }, [service, submittedQuery, pinnedOnly, folderFilter, tagFilter])

  useEffect(() => {
    void refresh()
  }, [refresh])

  useEffect(() => {
    if (!revealed) return
    const timeout = window.setTimeout(() => setRevealed(null), 60_000)
    return () => window.clearTimeout(timeout)
  }, [revealed])

  // Re-mask revealed note content when the window changes underneath it.
  useClearOnWindowChange(() => setRevealed(null))

  async function reveal(note: NoteMetadata) {
    const content = await service.reveal({ reference: note.id, confirmed: true })
    setRevealed({ noteId: note.id, content })
  }

  async function performConfirmed() {
    if (!confirmAction) return
    const action = confirmAction
    setConfirmAction(null)
    setError(null)
    try {
      if (action.kind === "reveal") {
        await reveal(action.note)
      } else if (action.kind === "edit") {
        await openEditor(action.note)
      } else if (action.kind === "copy") {
        await service.copy({ reference: action.note.id, confirmed: true, autoClearSeconds: 45 })
      } else {
        await service.remove({ reference: action.note.id, expectedRevision: action.note.revision, confirmed: true })
        if (selected?.id === action.note.id) {
          setSelected(null)
          setRevealed(null)
        }
        await refresh()
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The secure-note action failed.")
    }
  }

  async function togglePin(note: NoteMetadata) {
    try {
      if (note.pinned) await service.unpin({ reference: note.id })
      else await service.pin({ reference: note.id })
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The pin state could not be changed.")
    }
  }

  /*
   * Editing a sensitive note loads plaintext into the editor, so it carries the
   * same authorization weight as reveal. The TUI requires an explicit risk
   * confirmation before the edit buffer is populated; the desktop matches that
   * gate here instead of silently self-confirming the reveal. Previously
   * revealed content is never reused for editing without a fresh confirmation,
   * because the reveal timeout display does not imply edit authorization.
   */
  function edit(note: NoteMetadata) {
    if (note.sensitivity === "sensitive") {
      setConfirmAction({ kind: "edit", note })
      return
    }
    void openEditor(note)
  }

  async function openEditor(note: NoteMetadata) {
    setError(null)
    try {
      const content = await service.reveal({ reference: note.id, confirmed: true })
      setEditing(note)
      setEditingContent(content)
      setEditorOpen(true)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Note content could not be authorized for editing.")
    }
  }

  function selectNote(note: NoteMetadata) {
    setSelected(note)
    if (revealed?.noteId !== note.id) setRevealed(null)
  }

  const shownContent = selected && revealed?.noteId === selected.id ? revealed.content : null

  return (
    <div className="flex h-full min-h-0 flex-col">
      <Toolbar>
        <h2 className="mr-1 text-sm font-semibold">Secure notes</h2>
        <div className="relative min-w-40 flex-1 sm:max-w-64">
          <Search className="pointer-events-none absolute left-2 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
          <Input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search note titles" aria-label="Search note titles" className="pl-8 text-sm" />
        </div>
        <Button type="button" variant={pinnedOnly ? "secondary" : "outline"} size="sm" aria-pressed={pinnedOnly} onClick={() => setPinnedOnly((value) => !value)}>
          <Pin className="size-4" /> Pinned
        </Button>
        <div className="min-w-40 flex-1 sm:max-w-44">
          <FolderPicker service={organizationService} value={folderFilter} onChange={setFolderFilter} />
        </div>
        <div className="min-w-40 flex-1 sm:max-w-56">
          <TagPicker service={organizationService} selected={tagFilter} onChange={setTagFilter} />
        </div>
        <Button type="button" size="sm" className="ml-auto shrink-0" onClick={() => { setEditing(null); setEditingContent(""); setEditorOpen(true) }}>
          <Plus className="size-4" aria-hidden="true" /> New note
        </Button>
      </Toolbar>
      {error ? (
        <PageBody className="flex-none">
        <Alert variant="destructive">
          <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
            <span>{error}</span>
            <Button type="button" size="sm" variant="outline" onClick={() => void refresh()}>
              Retry
            </Button>
          </AlertDescription>
        </Alert>
        </PageBody>
      ) : null}
      <div className="grid min-h-0 flex-1 grid-cols-1 lg:grid-cols-[minmax(260px,320px)_minmax(0,1fr)]">
        <div className="min-h-0 border-b lg:border-b-0 lg:border-r">
          <ScrollArea className="max-h-64 lg:max-h-none lg:h-full">
            {loading && notes === null ? <div className="grid gap-2 p-2" aria-busy="true" aria-label="Loading secure notes">{Array.from({ length: 5 }, (_, i) => <Skeleton key={i} className="h-12" />)}</div> : null}
            {!loading && !error && (!notes || notes.length === 0) ? (
              <Empty className="m-3">
                <EmptyHeader>
                  <EmptyTitle>No secure notes</EmptyTitle>
                  <EmptyDescription>Create a note for recovery instructions, operational documentation, or other sensitive text.</EmptyDescription>
                </EmptyHeader>
                <EmptyContent>
                  <Button type="button" size="sm" onClick={() => { setEditing(null); setEditingContent(""); setEditorOpen(true) }}>
                    <Plus className="size-4" aria-hidden="true" /> New note
                  </Button>
                </EmptyContent>
              </Empty>
            ) : null}
            <div className="grid gap-1 p-2">
              {(notes ?? []).map((note) => {
                const row = (
                  <Button type="button" variant="ghost" onClick={() => selectNote(note)} aria-current={selected?.id === note.id ? "true" : undefined} className={cn("h-auto w-full justify-start gap-2 rounded-md px-2 py-2 text-left font-normal", selected?.id === note.id && "bg-accent")}>
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center gap-1 text-sm font-medium">{note.pinned ? <><Pin className="size-3" aria-hidden="true" /><span className="sr-only">Pinned</span></> : null}<span className="min-w-0 truncate" title={note.title}>{note.title}</span></span>
                      <span className="block truncate text-xs text-muted-foreground">{formatTimestamp(note.updatedAt)}</span>
                    </span>
                    {note.credentialId ? <Badge variant="secondary">credential</Badge> : null}
                  </Button>
                )
                return (
                  /*
                   * Note context menu. Items invoke the exact handlers the
                   * detail-pane buttons use. Folder/tag assignment is absent
                   * for credential-attached notes because they inherit their
                   * credential's organization and the engine rejects direct
                   * mutation.
                   */
                  <ContextMenu key={note.id} onOpenChange={(open) => { if (open) selectNote(note) }}>
                    <ContextMenuTrigger render={row} />
                    <ContextMenuContent>
                      <ContextMenuItem onClick={() => selectNote(note)}>Open</ContextMenuItem>
                      <ContextMenuItem onClick={() => edit(note)}>Edit…</ContextMenuItem>
                      <ContextMenuItem onClick={() => setRenaming(note)}>Rename…</ContextMenuItem>
                      <ContextMenuSeparator />
                      <ContextMenuItem disabled={revealed?.noteId === note.id} onClick={() => setConfirmAction({ kind: "reveal", note })}>
                        Reveal content…
                      </ContextMenuItem>
                      <ContextMenuItem onClick={() => setConfirmAction({ kind: "copy", note })}>
                        <Copy /> Copy content…
                      </ContextMenuItem>
                      <ContextMenuItem onClick={() => void togglePin(note)}>
                        {note.pinned ? <PinOff /> : <Pin />} {note.pinned ? "Unpin" : "Pin"}
                      </ContextMenuItem>
                      {note.credentialId ? null : (
                        <>
                          <ContextMenuSeparator />
                          <ContextMenuItem onClick={() => setOrganizing(note)}>Folder &amp; tags…</ContextMenuItem>
                        </>
                      )}
                      <ContextMenuSeparator />
                      <ContextMenuItem variant="destructive" onClick={() => setConfirmAction({ kind: "remove", note })}>
                        <Trash2 /> Remove…
                      </ContextMenuItem>
                    </ContextMenuContent>
                  </ContextMenu>
                )
              })}
            </div>
          </ScrollArea>
        </div>
        <ScrollArea className="min-h-0">
          {selected ? (
            <div className="grid gap-3 p-3 lg:p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <h2 className="text-panel-title leading-6 font-semibold">{selected.title}</h2>
                  <p className="mt-1 text-xs text-muted-foreground">Updated {formatTimestamp(selected.updatedAt)}</p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button type="button" variant="outline" size="sm" onClick={() => void togglePin(selected)}>{selected.pinned ? <PinOff className="size-4" /> : <Pin className="size-4" />} {selected.pinned ? "Unpin" : "Pin"}</Button>
                  <Button type="button" size="sm" onClick={() => edit(selected)}>Edit</Button>
                  <DropdownMenu>
                    <DropdownMenuTrigger
                      render={<Button type="button" variant="outline" size="icon-sm" aria-label="More note actions" />}
                    >
                      <MoreHorizontal className="size-4" aria-hidden="true" />
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end" className="w-44">
                      <DropdownMenuItem onClick={() => setConfirmAction({ kind: "copy", note: selected })}>
                        <Copy /> Copy content…
                      </DropdownMenuItem>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem variant="destructive" onClick={() => setConfirmAction({ kind: "remove", note: selected })}>
                        <Trash2 /> Remove
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </div>
              </div>
              <div className="flex flex-wrap gap-1">
                {selected.sensitivity === "sensitive" ? <Badge variant="secondary">sensitive</Badge> : null}
                <Badge variant="outline">{selected.format}</Badge>
                {selected.tags.map((tag) => <Badge key={tag} variant="secondary">{tag}</Badge>)}
              </div>
              {shownContent === null ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyTitle>Content hidden</EmptyTitle>
                    <EmptyDescription>
                      Reveal this note only when you need its authorized content.
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button type="button" variant="outline" size="sm" onClick={() => setConfirmAction({ kind: "reveal", note: selected })}>
                      Reveal content
                    </Button>
                  </EmptyContent>
                </Empty>
              ) : selected.format === "markdown" ? (
                <div className="rounded-lg border p-3"><MarkdownPreview content={shownContent} /></div>
              ) : (
                <pre className="whitespace-pre-wrap break-words rounded-lg border p-3 text-sm leading-6">{shownContent}</pre>
              )}
            </div>
          ) : (
            <Empty className="h-full">
              <EmptyHeader>
                <EmptyTitle>No note selected</EmptyTitle>
                <EmptyDescription>
                  Select a note to view its metadata and authorized content.
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          )}
        </ScrollArea>
      </div>
      <NoteEditorDialog
        open={editorOpen}
        service={service}
        existing={editing}
        initialContent={editingContent}
        onClose={() => {
          /*
           * Parent plaintext copies are dropped on every close path so drafts
           * do not remain referable in screen state after the editor closes.
           */
          setEditorOpen(false)
          setEditingContent("")
          setEditing(null)
        }}
        onSaved={() => void refresh()}
      />
      {/*
       * Renaming never carries a credential reference here, matching every
       * other operation in this screen: note identifiers are unique, so the
       * engine resolves attached notes identically with or without the scope.
       */}
      <NoteRenameDialog
        note={renaming}
        service={service}
        onClose={() => setRenaming(null)}
        onSaved={() => void refresh()}
      />
      <NoteOrganizationDialog
        note={organizing}
        service={service}
        organizationService={organizationService}
        onClose={() => setOrganizing(null)}
        onSaved={() => void refresh()}
      />
      {confirmAction?.kind === "remove" ? (
        <AlertDialog open onOpenChange={(open) => { if (!open) setConfirmAction(null) }}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Remove secure note?</AlertDialogTitle>
              <AlertDialogDescription>
                The note “{confirmAction?.note.title}” will be archived inside the encrypted vault. This destructive action requires explicit confirmation.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction onClick={() => void performConfirmed()}>Remove note</AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      ) : (
        <Dialog open={confirmAction !== null} onOpenChange={(open) => { if (!open) setConfirmAction(null) }}>
          <DialogContent size="md">
            <DialogHeader>
              <DialogTitle>
                {confirmAction?.kind === "reveal" ? "Reveal secure note?" : confirmAction?.kind === "copy" ? "Copy secure note?" : "Edit sensitive note?"}
              </DialogTitle>
              <DialogDescription>
                {confirmAction?.kind === "reveal"
                  ? "Plaintext will be shown in this window and cleared from view after a short interval. Clipboard and screen privacy remain your responsibility."
                  : confirmAction?.kind === "edit"
                    ? "Plaintext will be loaded into the editor and visible on screen while you edit. Make sure your screen is private before continuing."
                    : "Plaintext will be placed on the operating-system clipboard with best-effort automatic clearing. Kavrix cannot erase clipboard history controlled by the OS or other applications."}
              </DialogDescription>
            </DialogHeader>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setConfirmAction(null)}>
                Cancel
              </Button>
              <Button type="button" onClick={() => void performConfirmed()}>
                {confirmAction?.kind === "reveal" ? "Reveal note" : confirmAction?.kind === "copy" ? "Copy note" : "Edit note"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </div>
  )
}
