import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import {
  ArchiveRestore,
  Copy,
  Eye,
  History,
  MoreHorizontal,
  Pin,
  PinOff,
  Plus,
  Search,
  Trash2,
  X,
} from "lucide-react"

import { formatTimestamp } from "@/lib/format"
import { useContainerMinWidth } from "@/hooks/use-media-query"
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
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable"
import { ScrollArea } from "@/components/ui/scroll-area"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { cn } from "@/lib/utils"
import { createTauriOrganizationService } from "@/features/organization"
import { FolderPicker } from "@/features/organization/components/FolderPicker"
import { TagPicker } from "@/features/organization/components/TagPicker"
import { useClearOnWindowChange } from "@/hooks/use-clear-on-window-change"
import type { NoteHistoryEntry, NoteMetadata, NoteService } from "../contracts"
import { MarkdownPreview } from "../components/MarkdownPreview"
import { NoteEditorPane, type NoteEditorPaneHandle } from "../components/NoteEditorPane"
import { NoteHistorySheet } from "../components/NoteHistorySheet"
import { NoteOrganizationDialog } from "../components/NoteOrganizationDialog"
import { NoteRenameDialog } from "../components/NoteRenameDialog"

type ConfirmAction =
  | { kind: "reveal"; note: NoteMetadata }
  | { kind: "copy"; note: NoteMetadata }
  | { kind: "edit"; note: NoteMetadata }
  | { kind: "remove"; note: NoteMetadata }
  | { kind: "duplicate"; note: NoteMetadata }
  | { kind: "restore"; note: NoteMetadata }
  | { kind: "history-reveal"; note: NoteMetadata; entry: NoteHistoryEntry }
  | null

type EditSession =
  | { kind: "create"; folderId?: string }
  | { kind: "edit"; note: NoteMetadata; content: string }
  | null

type PendingTransition =
  | { kind: "select"; note: NoteMetadata }
  | { kind: "create"; folderId?: string }
  | { kind: "close" }
  | null

type SortKey = "updated" | "title" | "created"

const PANE_STORAGE_KEY = "kavrix.notes-pane.v1"
const LIST_PANEL_ID = "notes-list"
const EDITOR_PANEL_ID = "notes-editor"
const PANE_DEFAULTS: Record<string, number> = { [LIST_PANEL_ID]: 30, [EDITOR_PANEL_ID]: 70 }

function readPaneLayout(): Record<string, number> | undefined {
  try {
    const raw = window.localStorage.getItem(PANE_STORAGE_KEY)
    if (!raw) return undefined
    const parsed = JSON.parse(raw) as unknown
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      const layout = { ...PANE_DEFAULTS }
      for (const [key, value] of Object.entries(parsed)) {
        if ((key === LIST_PANEL_ID || key === EDITOR_PANEL_ID) && typeof value === "number" && Number.isFinite(value) && value > 0 && value < 100) {
          layout[key] = value
        }
      }
      return layout
    }
  } catch {
    // Geometry persistence is a convenience only; fall back to defaults.
  }
  return undefined
}

function writePaneLayout(layout: Record<string, number>) {
  try {
    window.localStorage.setItem(PANE_STORAGE_KEY, JSON.stringify(layout))
  } catch {
    // Storage may be unavailable (private mode); resizing still works.
  }
}

/**
 * Exactly one layout tree is mounted at a time: the resizable split at lg+
 * and the stacked layout below. Rendering both behind CSS would mount two
 * editor panes (two plaintext buffers) for one session.
 */
/** Exactly one layout tree at wide container widths: resizable split.
 * Below 720px of workspace the list and editor stack; the width is
 * measured on the workspace container, never the window. */
const SPLIT_MIN_WIDTH_PX = 720
function useSplitLayout(containerRef: React.RefObject<HTMLDivElement | null>): boolean {
  return useContainerMinWidth(containerRef, SPLIT_MIN_WIDTH_PX)
}

export function SecureNotesScreen({
  service,
  createRequest,
  onDirtyChange,
}: {
  service: NoteService
  /** Folder-context creation: opens the editor preselected to this folder (stable id). */
  createRequest?: { folderId: string; nonce: number } | null
  /** Reports a dirty editor draft to the App-level unsaved-changes guard. */
  onDirtyChange?(dirty: boolean): void
}) {
  const [notes, setNotes] = useState<NoteMetadata[] | null>(null)
  const [selected, setSelected] = useState<NoteMetadata | null>(null)
  const [query, setQuery] = useState("")
  const [submittedQuery, setSubmittedQuery] = useState("")
  const organizationService = useMemo(() => createTauriOrganizationService(), [])
  const [pinnedOnly, setPinnedOnly] = useState(false)
  const [archivedOnly, setArchivedOnly] = useState(false)
  const [folderFilter, setFolderFilter] = useState("")
  const [tagFilter, setTagFilter] = useState<string[]>([])
  const [sortKey, setSortKey] = useState<SortKey>("updated")
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [editSession, setEditSession] = useState<EditSession>(null)
  const [paneDirty, setPaneDirty] = useState(false)
  const [pendingTransition, setPendingTransition] = useState<PendingTransition>(null)
  const [confirmAction, setConfirmAction] = useState<ConfirmAction>(null)
  const [revealed, setRevealed] = useState<{ noteId: string; content: string } | null>(null)
  const [historyNote, setHistoryNote] = useState<NoteMetadata | null>(null)
  const [historyRevealed, setHistoryRevealed] = useState<{ versionId: string; content: string } | null>(null)
  const [renaming, setRenaming] = useState<NoteMetadata | null>(null)
  const [organizing, setOrganizing] = useState<NoteMetadata | null>(null)
  const splitRef = useRef<HTMLDivElement>(null)
  const isSplit = useSplitLayout(splitRef)
  const request = useRef(0)
  const paneRef = useRef<NoteEditorPaneHandle | null>(null)
  const searchRef = useRef<HTMLInputElement | null>(null)
  const initialLayout = useRef(readPaneLayout())

  useEffect(() => {
    const timeout = window.setTimeout(() => setSubmittedQuery(query.trim()), 250)
    return () => window.clearTimeout(timeout)
  }, [query])

  // "/" focuses search when the operator is not already typing somewhere.
  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return
      const target = event.target as HTMLElement | null
      const tag = target?.tagName
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target?.isContentEditable) return
      event.preventDefault()
      searchRef.current?.focus()
    }
    window.addEventListener("keydown", handler)
    return () => window.removeEventListener("keydown", handler)
  }, [])

  const refresh = useCallback(async () => {
    const id = ++request.current
    setLoading(true)
    try {
      const rows = archivedOnly
        ? await service.listArchived({ limit: 100 })
        : await service.list({
            ...(submittedQuery ? { query: submittedQuery } : {}),
            ...(folderFilter ? { folder: folderFilter } : {}),
            ...(tagFilter.length > 0 ? { tags: tagFilter } : {}),
            pinnedOnly,
            limit: 100,
          })
      if (id !== request.current) return
      setNotes(rows)
      setError(null)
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
  }, [service, submittedQuery, pinnedOnly, folderFilter, tagFilter, archivedOnly])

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

  const sortedNotes = useMemo(() => {
    const rows = [...(notes ?? [])]
    if (sortKey === "title") {
      rows.sort((a, b) => a.title.localeCompare(b.title) || b.updatedAt.localeCompare(a.updatedAt))
    } else if (sortKey === "created") {
      rows.sort((a, b) => b.createdAt.localeCompare(a.createdAt) || a.title.localeCompare(b.title))
    } else {
      rows.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt) || a.title.localeCompare(b.title))
    }
    return rows
  }, [notes, sortKey])

  const pinnedNotes = useMemo(() => sortedNotes.filter((note) => note.pinned), [sortedNotes])
  const unpinnedNotes = useMemo(() => sortedNotes.filter((note) => !note.pinned), [sortedNotes])
  const groupPinned = sortKey === "updated" && !archivedOnly && !pinnedOnly
  const filtersActive = Boolean(submittedQuery || folderFilter || tagFilter.length > 0 || pinnedOnly)

  function clearFilters() {
    setQuery("")
    setSubmittedQuery("")
    setFolderFilter("")
    setTagFilter([])
    setPinnedOnly(false)
  }

  async function reveal(note: NoteMetadata) {
    const content = await service.reveal({ reference: note.id, confirmed: true })
    setRevealed({ noteId: note.id, content })
  }

  /** Runs a deferred transition once any dirty editor draft is resolved. */
  function transitionNow(transition: Exclude<PendingTransition, null>) {
    if (transition.kind === "select") {
      setEditSession(null)
      setSelected(transition.note)
      if (revealed?.noteId !== transition.note.id) setRevealed(null)
    } else if (transition.kind === "create") {
      setEditSession({ kind: "create", folderId: transition.folderId })
    } else {
      setEditSession(null)
    }
    setPendingTransition(null)
  }

  function guardedTransition(transition: Exclude<PendingTransition, null>) {
    if (paneDirty && editSession) {
      setPendingTransition(transition)
      return
    }
    transitionNow(transition)
  }

  async function resolvePending(saveFirst: boolean) {
    const transition = pendingTransition
    if (!transition) return
    if (saveFirst) {
      const saved = (await paneRef.current?.save()) ?? false
      if (!saved) return
    }
    setEditSession(null)
    transitionNow(transition)
  }

  function selectNote(note: NoteMetadata) {
    // Clicking the note already open in the editor is a no-op.
    if (editSession?.kind === "edit" && editSession.note.id === note.id) return
    if (editSession) {
      guardedTransition({ kind: "select", note })
      return
    }
    if (selected?.id === note.id) return
    setSelected(note)
    if (revealed?.noteId !== note.id) setRevealed(null)
  }

  async function duplicateNote(note: NoteMetadata) {
    try {
      const receipt = await service.duplicate({ reference: note.id, confirmed: true })
      await refresh()
      const created = (await service.list({ limit: 100 })).find((row) => row.id === receipt.noteId)
      if (created) {
        setSelected(created)
        setEditSession(null)
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The note could not be duplicated.")
    }
  }

  function startCreate(folderId?: string) {
    const targetFolder = folderId ?? (folderFilter || undefined)
    if (editSession && paneDirty) {
      guardedTransition({ kind: "create", folderId: targetFolder })
      return
    }
    setEditSession({ kind: "create", folderId: targetFolder })
  }

  // Folder-context creation seam (sidebar "New note here").
  const lastCreateNonce = useRef(0)
  useEffect(() => {
    if (!createRequest || createRequest.nonce === lastCreateNonce.current) return
    lastCreateNonce.current = createRequest.nonce
    startCreate(createRequest.folderId)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [createRequest])

  async function openEditorFor(note: NoteMetadata) {
    setError(null)
    try {
      const content = await service.reveal({ reference: note.id, confirmed: true })
      setSelected(note)
      setEditSession({ kind: "edit", note, content })
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Note content could not be authorized for editing.")
    }
  }

  function edit(note: NoteMetadata) {
    if (note.sensitivity === "sensitive") {
      setConfirmAction({ kind: "edit", note })
      return
    }
    void openEditorFor(note)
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
        await openEditorFor(action.note)
      } else if (action.kind === "copy") {
        await service.copy({ reference: action.note.id, confirmed: true, autoClearSeconds: 45 })
      } else if (action.kind === "duplicate") {
        await duplicateNote(action.note)
      } else if (action.kind === "history-reveal") {
        const content = await service.historyReveal({
          reference: action.note.id,
          versionId: action.entry.versionId,
          includeArchived: archivedOnly,
          confirmed: true,
        })
        setHistoryRevealed({ versionId: action.entry.versionId, content })
      } else if (action.kind === "restore") {
        await service.restoreArchived({
          reference: action.note.id,
          expectedRevision: action.note.revision,
          confirmed: true,
        })
        setArchivedOnly(false)
        await refresh()
      } else {
        await service.remove({ reference: action.note.id, expectedRevision: action.note.revision, confirmed: true })
        if (selected?.id === action.note.id) {
          setSelected(null)
          setRevealed(null)
        }
        if (editSession?.kind === "edit" && editSession.note.id === action.note.id) {
          setEditSession(null)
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

  const shownContent = selected && revealed?.noteId === selected.id ? revealed.content : null

  function renderNoteRow(note: NoteMetadata) {
    const row = (
      <Button
        type="button"
        variant="ghost"
        onClick={() => selectNote(note)}
        aria-current={selected?.id === note.id ? "true" : undefined}
        className={cn(
          "h-auto w-full justify-start gap-2 rounded-md px-2 py-2 text-left font-normal",
          selected?.id === note.id && "bg-accent",
        )}
      >
        <span className="min-w-0 flex-1">
          <span className="flex items-center gap-1 text-sm font-medium">
            {note.pinned ? (
              <>
                <Pin className="size-3 shrink-0" aria-hidden="true" />
                <span className="sr-only">Pinned</span>
              </>
            ) : null}
            <span className="min-w-0 truncate" title={note.title}>{note.title}</span>
            {archivedOnly ? <Badge variant="outline">archived</Badge> : null}
          </span>
          <span className="block truncate text-xs text-muted-foreground">
            {formatTimestamp(note.updatedAt)}
          </span>
        </span>
        {note.credentialId ? <Badge variant="secondary">credential</Badge> : null}
      </Button>
    )
    return (
      <ContextMenu key={note.id} onOpenChange={(open) => { if (open) selectNote(note) }}>
        <ContextMenuTrigger render={row} />
        <ContextMenuContent>
          <ContextMenuItem onClick={() => selectNote(note)}>Open</ContextMenuItem>
          {archivedOnly ? (
            <>
              <ContextMenuItem onClick={() => setConfirmAction({ kind: "restore", note })}>
                <ArchiveRestore /> Restore…
              </ContextMenuItem>
              <ContextMenuItem onClick={() => { setHistoryRevealed(null); setHistoryNote(note) }}>
                <History /> View history…
              </ContextMenuItem>
            </>
          ) : (
            <>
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
              <ContextMenuItem
                onClick={() =>
                  note.sensitivity === "sensitive"
                    ? setConfirmAction({ kind: "duplicate", note })
                    : void duplicateNote(note)
                }
              >
                Duplicate…
              </ContextMenuItem>
              <ContextMenuItem onClick={() => { setHistoryRevealed(null); setHistoryNote(note) }}>
                <History /> View history…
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
            </>
          )}
        </ContextMenuContent>
      </ContextMenu>
    )
  }

  function renderListBody() {
    if (loading && notes === null) {
      return (
        <div className="grid gap-2 p-2" aria-busy="true" aria-label="Loading secure notes">
          {Array.from({ length: 5 }, (_, i) => (
            <Skeleton key={i} className="h-12" />
          ))}
        </div>
      )
    }
    if (!loading && !error && sortedNotes.length === 0) {
      if (filtersActive) {
        return (
          <Empty className="m-3">
            <EmptyHeader>
              <EmptyTitle>No notes match these filters</EmptyTitle>
              <EmptyDescription>Nothing matches the current search, folder, tag, or pinned filters.</EmptyDescription>
            </EmptyHeader>
            <EmptyContent>
              <Button type="button" variant="outline" size="sm" onClick={clearFilters}>
                <X className="size-4" /> Clear filters
              </Button>
            </EmptyContent>
          </Empty>
        )
      }
      return (
        <Empty className="m-3">
          <EmptyHeader>
            <EmptyTitle>{archivedOnly ? "No archived notes" : "No secure notes"}</EmptyTitle>
            <EmptyDescription>
              {archivedOnly
                ? "Removed notes are archived here and can be restored."
                : "Create a note for recovery instructions, operational documentation, or other sensitive text. Templates are available in the editor."}
            </EmptyDescription>
          </EmptyHeader>
          {!archivedOnly ? (
            <EmptyContent>
              <Button type="button" size="sm" onClick={() => startCreate()}>
                <Plus className="size-4" aria-hidden="true" /> New note
              </Button>
            </EmptyContent>
          ) : null}
        </Empty>
      )
    }
    if (groupPinned) {
      return (
        <div className="grid gap-1 p-2">
          {pinnedNotes.length > 0 ? (
            <>
              <p className="px-2 pt-1 text-xs font-medium tracking-wide text-muted-foreground uppercase">Pinned</p>
              {pinnedNotes.map(renderNoteRow)}
            </>
          ) : null}
          {unpinnedNotes.length > 0 ? (
            <>
              <p className="px-2 pt-2 text-xs font-medium tracking-wide text-muted-foreground uppercase">All notes</p>
              {unpinnedNotes.map(renderNoteRow)}
            </>
          ) : null}
        </div>
      )
    }
    return <div className="grid gap-1 p-2">{sortedNotes.map(renderNoteRow)}</div>
  }

  function renderDetailOrEditor() {
    if (editSession?.kind === "create") {
      return (
        <NoteEditorPane
          key={`create-${editSession.folderId ?? "root"}`}
          ref={paneRef}
          service={service}
          existing={null}
          initialContent=""
          initialFolderId={editSession.folderId}
          autoFocusTitle
          onSaved={(receipt) => {
            void (async () => {
              setEditSession(null)
              setPaneDirty(false)
              setArchivedOnly(false)
              await refresh()
              const created = (await service.list({ limit: 100 }).catch(() => [] as NoteMetadata[])).find(
                (note) => note.id === receipt.noteId,
              )
              if (created) setSelected(created)
            })()
          }}
          onDirtyChange={(dirty) => {
            setPaneDirty(dirty)
            onDirtyChange?.(dirty)
          }}
          onDiscard={() => guardedTransition({ kind: "close" })}
        />
      )
    }
    if (editSession?.kind === "edit") {
      const target = notes?.find((note) => note.id === editSession.note.id) ?? editSession.note
      return (
        <NoteEditorPane
          key={`edit-${target.id}-${target.revision}`}
          ref={paneRef}
          service={service}
          existing={target}
          initialContent={editSession.content}
          onSaved={() => {
            void (async () => {
              setEditSession(null)
              setPaneDirty(false)
              await refresh()
            })()
          }}
          onDirtyChange={(dirty) => {
            setPaneDirty(dirty)
            onDirtyChange?.(dirty)
          }}
          onDiscard={() => guardedTransition({ kind: "close" })}
        />
      )
    }
    if (!selected) {
      return (
        <Empty className="h-full min-h-0 overflow-x-clip overflow-y-auto">
          <EmptyHeader>
            <EmptyTitle>No note selected</EmptyTitle>
            <EmptyDescription>Select a note to view its metadata and authorized content, or create a new one.</EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button type="button" size="sm" onClick={() => startCreate()}>
              <Plus className="size-4" aria-hidden="true" /> New note
            </Button>
          </EmptyContent>
        </Empty>
      )
    }
    return (
      <ScrollArea className="min-h-0 flex-1">
        <div className="grid gap-3 p-3 lg:p-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <h2 className="text-panel-title leading-6 font-semibold">{selected.title}</h2>
              <p className="mt-1 text-xs text-muted-foreground">
                Updated {formatTimestamp(selected.updatedAt)} · Created {formatTimestamp(selected.createdAt)} · Revision {selected.revision}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {archivedOnly ? (
                <Button type="button" size="sm" onClick={() => setConfirmAction({ kind: "restore", note: selected })}>
                  <ArchiveRestore className="size-4" /> Restore
                </Button>
              ) : (
                <>
                  <Button type="button" variant="outline" size="sm" onClick={() => void togglePin(selected)}>
                    {selected.pinned ? <PinOff className="size-4" /> : <Pin className="size-4" />}
                    {selected.pinned ? "Unpin" : "Pin"}
                  </Button>
                  <Button type="button" size="sm" onClick={() => edit(selected)}>
                    Edit
                  </Button>
                </>
              )}
              <DropdownMenu>
                <DropdownMenuTrigger render={<Button type="button" variant="outline" size="icon-sm" aria-label="More note actions" />}>
                  <MoreHorizontal className="size-4" aria-hidden="true" />
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-48">
                  {archivedOnly ? (
                    <>
                      <DropdownMenuItem onClick={() => { setHistoryRevealed(null); setHistoryNote(selected) }}>
                        <History /> View history…
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => setConfirmAction({ kind: "restore", note: selected })}>
                        <ArchiveRestore /> Restore…
                      </DropdownMenuItem>
                    </>
                  ) : (
                    <>
                      <DropdownMenuItem onClick={() => setConfirmAction({ kind: "copy", note: selected })}>
                        <Copy /> Copy content…
                      </DropdownMenuItem>
                      <DropdownMenuItem
                        onClick={() =>
                          selected.sensitivity === "sensitive"
                            ? setConfirmAction({ kind: "duplicate", note: selected })
                            : void duplicateNote(selected)
                        }
                      >
                        Duplicate…
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => { setHistoryRevealed(null); setHistoryNote(selected) }}>
                        <History /> View history…
                      </DropdownMenuItem>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem variant="destructive" onClick={() => setConfirmAction({ kind: "remove", note: selected })}>
                        <Trash2 /> Remove
                      </DropdownMenuItem>
                    </>
                  )}
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
          </div>
          <div className="flex flex-wrap gap-1">
            {selected.sensitivity === "sensitive" ? <Badge variant="secondary">sensitive</Badge> : null}
            <Badge variant="outline">{selected.format === "markdown" ? "Markdown" : "Plain text"}</Badge>
            {selected.tags.map((tag) => (
              <Badge key={tag} variant="secondary">{tag}</Badge>
            ))}
          </div>
          {archivedOnly ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>Content archived</EmptyTitle>
                <EmptyDescription>
                  This note was removed and its content is not shown. Restore it to read or edit again, or inspect
                  earlier versions in history.
                </EmptyDescription>
              </EmptyHeader>
              <EmptyContent>
                <Button type="button" variant="outline" size="sm" onClick={() => { setHistoryRevealed(null); setHistoryNote(selected) }}>
                  <History className="size-4" /> View history
                </Button>
              </EmptyContent>
            </Empty>
          ) : shownContent === null ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>Content hidden</EmptyTitle>
                <EmptyDescription>Reveal this note only when you need its authorized content.</EmptyDescription>
              </EmptyHeader>
              <EmptyContent>
                <Button type="button" variant="outline" size="sm" onClick={() => setConfirmAction({ kind: "reveal", note: selected })}>
                  <Eye className="size-4" /> Reveal content
                </Button>
              </EmptyContent>
            </Empty>
          ) : selected.format === "markdown" ? (
            <div className="rounded-lg border p-3">
              <MarkdownPreview content={shownContent} />
            </div>
          ) : (
            <pre className="whitespace-pre-wrap break-words rounded-lg border p-3 text-sm leading-6">{shownContent}</pre>
          )}
        </div>
      </ScrollArea>
    )
  }

  const listPanel = (stacked: boolean) => (
    <div
      className={
        stacked
          ? "flex max-h-64 min-h-0 flex-col @min-[45rem]:max-h-none @min-[45rem]:flex-1"
          : "flex h-full min-h-0 flex-col"
      }
    >
      <ScrollArea
        className={
          stacked
            ? "min-h-0 flex-1 @min-[45rem]:max-h-none"
            : "max-h-64 @min-[45rem]:max-h-none @min-[45rem]:h-full"
        }
      >
        {renderListBody()}
      </ScrollArea>
    </div>
  )

  return (
    <div ref={splitRef} className="flex h-full min-h-0 min-w-0 flex-col">
      <Toolbar>
        <h2 className="mr-1 text-sm font-semibold">Secure notes</h2>
        <div className="relative min-w-0 flex-1 basis-40 sm:max-w-64">
          <Search className="pointer-events-none absolute left-2 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
          <Input
            ref={searchRef}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search note titles"
            aria-label="Search note titles"
            className="pl-8 text-sm"
          />
        </div>
        <Button
          type="button"
          variant={pinnedOnly ? "secondary" : "outline"}
          size="sm"
          aria-pressed={pinnedOnly}
          onClick={() => setPinnedOnly((value) => !value)}
        >
          <Pin className="size-4" /> Pinned
        </Button>
        <Button
          type="button"
          variant={archivedOnly ? "secondary" : "outline"}
          size="sm"
          aria-pressed={archivedOnly}
          onClick={() => {
            setArchivedOnly((value) => !value)
            setSelected(null)
            setRevealed(null)
            setEditSession(null)
          }}
        >
          Archived
        </Button>
        <div className="min-w-0 flex-1 basis-40 sm:max-w-44">
          <FolderPicker service={organizationService} value={folderFilter} onChange={setFolderFilter} />
        </div>
        <div className="min-w-0 flex-1 basis-40 sm:max-w-56">
          <TagPicker service={organizationService} selected={tagFilter} onChange={setTagFilter} allowCreate={false} />
        </div>
        <Select value={sortKey} onValueChange={(next) => { if (next === "updated" || next === "title" || next === "created") setSortKey(next) }}>
          <SelectTrigger aria-label="Sort notes" className="w-40">
            <SelectValue>
              {sortKey === "title" ? "Title" : sortKey === "created" ? "Date created" : "Last modified"}
            </SelectValue>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="updated">Last modified</SelectItem>
            <SelectItem value="title">Title</SelectItem>
            <SelectItem value="created">Date created</SelectItem>
          </SelectContent>
        </Select>
        <Button type="button" size="sm" className="ml-auto shrink-0" disabled={archivedOnly} onClick={() => startCreate()}>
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
      {isSplit ? (
        <div className="min-h-0 min-w-0 flex-1">
          <ResizablePanelGroup
            orientation="horizontal"
            defaultLayout={initialLayout.current}
            onLayoutChanged={(layout, details) => {
              if (details.isUserInteraction) writePaneLayout(layout)
            }}
          >
            <ResizablePanel id={LIST_PANEL_ID} minSize="18%" maxSize="45%">
              <div className="h-full min-h-0 border-r">{listPanel(false)}</div>
            </ResizablePanel>
            <ResizableHandle />
            <ResizablePanel id={EDITOR_PANEL_ID}>
              <div className="flex h-full min-h-0 flex-col">{renderDetailOrEditor()}</div>
            </ResizablePanel>
          </ResizablePanelGroup>
        </div>
      ) : (
        <div className="flex min-h-0 flex-1 flex-col">
          <div className="flex min-h-0 shrink-0 flex-col overflow-hidden border-b">{listPanel(true)}</div>
          <div className="flex min-h-0 flex-1 flex-col">{renderDetailOrEditor()}</div>
        </div>
      )}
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
      <NoteHistorySheet
        note={historyNote}
        service={service}
        includeArchived={archivedOnly}
        revealedVersion={historyRevealed}
        onClose={() => {
          setHistoryNote(null)
          setHistoryRevealed(null)
        }}
        onRestored={() => void refresh()}
        onRevealRequest={(entry) => {
          if (historyNote) setConfirmAction({ kind: "history-reveal", note: historyNote, entry })
        }}
        onHideVersion={() => setHistoryRevealed(null)}
      />

      <AlertDialog
        open={pendingTransition !== null}
        onOpenChange={(open) => {
          if (!open) setPendingTransition(null)
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Unsaved note draft</AlertDialogTitle>
            <AlertDialogDescription>
              You have unsaved changes in the editor. Save them to the encrypted vault before switching, or discard
              the draft held only in memory.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep editing</AlertDialogCancel>
            <Button type="button" variant="outline" onClick={() => void resolvePending(false)}>
              Discard draft
            </Button>
            <AlertDialogAction onClick={() => void resolvePending(true)}>Save and switch</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {confirmAction?.kind === "remove" || confirmAction?.kind === "restore" ? (
        <AlertDialog open onOpenChange={(open) => { if (!open) setConfirmAction(null) }}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>
                {confirmAction.kind === "remove" ? "Remove secure note?" : "Restore archived note?"}
              </AlertDialogTitle>
              <AlertDialogDescription>
                {confirmAction.kind === "remove"
                  ? `The note “${confirmAction.note.title}” will be archived inside the encrypted vault. It can be restored later from the Archived view.`
                  : `The note “${confirmAction.note.title}” will become live again as a new revision. Its archived state stays in history.`}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction onClick={() => void performConfirmed()}>
                {confirmAction.kind === "remove" ? "Remove note" : "Restore note"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      ) : (
        <Dialog open={confirmAction !== null} onOpenChange={(open) => { if (!open) setConfirmAction(null) }}>
          <DialogContent size="md">
            <DialogHeader>
              <DialogTitle>
                {confirmAction?.kind === "reveal"
                  ? "Reveal secure note?"
                  : confirmAction?.kind === "copy"
                    ? "Copy secure note?"
                    : confirmAction?.kind === "edit"
                      ? "Edit sensitive note?"
                      : confirmAction?.kind === "duplicate"
                        ? "Duplicate sensitive note?"
                        : "Reveal historical version?"}
              </DialogTitle>
              <DialogDescription>
                {confirmAction?.kind === "reveal"
                  ? "Plaintext will be shown in this window and cleared from view after a short interval. Clipboard and screen privacy remain your responsibility."
                  : confirmAction?.kind === "edit"
                    ? "Plaintext will be loaded into the editor and visible on screen while you edit. Make sure your screen is private before continuing."
                    : confirmAction?.kind === "copy"
                      ? "Plaintext will be placed on the operating-system clipboard with best-effort automatic clearing. Kavrix cannot erase clipboard history controlled by the OS or other applications."
                      : confirmAction?.kind === "duplicate"
                        ? "A second encrypted copy of this sensitive note will be created inside the vault. Its content stays encrypted and is not shown here."
                        : "Historical plaintext will be shown in the history panel. Treat it with the same care as the live note."}
              </DialogDescription>
            </DialogHeader>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setConfirmAction(null)}>
                Cancel
              </Button>
              <Button type="button" onClick={() => void performConfirmed()}>
                {confirmAction?.kind === "reveal"
                  ? "Reveal note"
                  : confirmAction?.kind === "copy"
                    ? "Copy note"
                    : confirmAction?.kind === "edit"
                      ? "Edit note"
                      : confirmAction?.kind === "duplicate"
                        ? "Duplicate note"
                        : "Reveal version"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </div>
  )
}
