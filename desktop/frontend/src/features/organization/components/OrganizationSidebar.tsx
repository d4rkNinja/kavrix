import { useCallback, useEffect, useMemo, useState } from "react"
import type { CSSProperties } from "react"
import { Check, ChevronDown, ChevronRight, FolderInput, FolderPlus, GitMerge, Inbox, KeyRound, LayoutDashboard, NotebookText, Settings2, Tag as TagIcon, Trash2 } from "lucide-react"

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
import { Button } from "@/components/ui/button"
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuSub,
  ContextMenuSubContent,
  ContextMenuSubTrigger,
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
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { IconColorPicker, EntityIcon, safeCssColor } from "@/components/pickers"
import { cn } from "@/lib/utils"
import type { CredentialSummary } from "@/features/credentials/contracts"
import { FolderMoveDialog } from "./FolderMoveDialog"
import { FOLDER_ROOT_VALUE } from "./FolderPicker"
import { TagEditorDialog } from "./TagEditorDialog"
import { TagManagerDialog, type TagManagerFocusAction } from "./TagManagerDialog"
import { tagColorLabel, tagColorOptions } from "../tag-colors"
import { updateTagColor } from "../operations"
import { TagBadge } from "./TagBadge"
import type {
  FolderDetails,
  FolderRemoveStrategy,
  FolderTreeNode,
  OrganizationService,
  TagDetails,
} from "../contracts"

/** Folder-removal strategies in the exact order the confirmation dialog offers them. */
const REMOVE_STRATEGY_OPTIONS: Array<{ value: FolderRemoveStrategy; label: string }> = [
  { value: "empty", label: "Only if empty" },
  { value: "move-contents-to-parent", label: "Move contents to parent folder" },
  { value: "move-contents-to-root", label: "Move contents to vault root" },
  { value: "recursive", label: "Recursively archive contents" },
]

/** Credentials-mode destinations. Dashboard is the mode's landing page. */
export type CredentialSection = "dashboard" | "credentials" | "notes"

export type OrganizationSelection =
  | { kind: "all" }
  | { kind: "unfiled" }
  | { kind: "folder"; folder: FolderDetails }
  | { kind: "tag"; tag: TagDetails }

type EditorState =
  | { mode: "create-folder"; parent?: FolderDetails }
  | { mode: "rename-folder"; folder: FolderDetails }
  | { mode: "create-tag" }
  | { mode: "rename-tag"; tag: TagDetails }
  | null

function flatten(nodes: FolderTreeNode[]): FolderDetails[] {
  return nodes.flatMap((node) => [node.folder, ...flatten(node.children)])
}

/**
 * Contextual credentials navigation embedded in the application sidebar.
 *
 * Folders and tags organize credentials but are not security boundaries.
 * Every operation here reuses the shared organization service; the
 * workspace buttons only change which credential surface is visible.
 */
export function OrganizationSidebar({
  service,
  selection,
  selectedCredential,
  section,
  routeSuppressed = false,
  onSectionChange,
  onSelect,
  highlightFolderId,
  onCreateCredential,
  onCreateNote,
  onChanged,
}: {
  service: OrganizationService
  selection: OrganizationSelection
  selectedCredential?: CredentialSummary | null
  section: CredentialSection
  /** True while a management screen (Usage/Security/Settings) owns the
   * route: the shell has one authoritative active location, so workspace
   * destinations render unselected instead of double-selecting. */
  routeSuppressed?: boolean
  onSectionChange(section: CredentialSection): void
  onSelect(selection: OrganizationSelection): void
  /** Associated folder of the selected credential (e.g. from its breadcrumb):
   * ancestors expand and the folder row is highlighted, without changing the
   * current location filter. Cleared by the caller on location changes. */
  highlightFolderId?: string | null
  /** Folder context-menu creation: opens the credential editor preselected
   * to this folder (stable id). Optional so organization-only surfaces stay
   * valid. */
  onCreateCredential?: (folder: FolderDetails) => void
  /** Folder context-menu note creation: opens the notes workspace editor
   * preselected to this folder (stable id). */
  onCreateNote?: (folder: FolderDetails) => void
  onChanged(): void
}) {
  const [tree, setTree] = useState<FolderTreeNode[]>([])
  const [tags, setTags] = useState<TagDetails[]>([])
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set())
  const [editor, setEditor] = useState<EditorState>(null)
  const [tagEditor, setTagEditor] = useState<{ mode: "create" } | { mode: "edit"; tag: TagDetails } | null>(null)
  const [name, setName] = useState("")
  const [parent, setParent] = useState("")
  const [folderIcon, setFolderIcon] = useState("")
  const [folderColor, setFolderColor] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [removeFolder, setRemoveFolder] = useState<FolderDetails | null>(null)
  const [moveFolderState, setMoveFolderState] = useState<FolderDetails | null>(null)
  const [tagManagerOpen, setTagManagerOpen] = useState(false)
  const [tagManagerFocus, setTagManagerFocus] = useState<TagManagerFocusAction>(null)
  const [strategy, setStrategy] = useState<FolderRemoveStrategy>("move-contents-to-parent")
  const [busy, setBusy] = useState(false)

  const refresh = useCallback(async () => {
    try {
      const [nextTree, nextTags] = await Promise.all([service.folderTree(), service.tagList()])
      setTree(nextTree)
      setTags(nextTags)
      setError(null)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Organization could not be loaded.")
    }
  }, [service])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const folders = useMemo(() => flatten(tree), [tree])

  // Breadcrumb association: when the credentials workspace asks to highlight
  // the selected credential's folder (without filtering by it), expand its
  // ancestors in the tree. The highlight itself is a visual state only; the
  // authoritative location filter stays whatever `selection` is.
  useEffect(() => {
    if (!highlightFolderId) return
    const path: FolderTreeNode[] = []
    function visit(nodes: FolderTreeNode[], trail: FolderTreeNode[]): boolean {
      for (const node of nodes) {
        const next = [...trail, node]
        if (node.folder.id === highlightFolderId) {
          for (const ancestor of next.slice(0, -1)) path.push(ancestor)
          return true
        }
        if (visit(node.children, next)) return true
      }
      return false
    }
    if (visit(tree, [])) {
      setExpanded((current) => {
        const next = new Set(current)
        for (const ancestor of path) next.add(ancestor.folder.id)
        return next
      })
    }
  }, [tree, highlightFolderId])

  function openEditor(next: NonNullable<EditorState>) {
    // Tag create/edit share the dedicated TagEditorDialog (name + color +
    // preview); the inline editor below stays folder-only.
    if (next.mode === "create-tag") {
      setTagEditor({ mode: "create" })
      return
    }
    if (next.mode === "rename-tag") {
      setTagEditor({ mode: "edit", tag: next.tag })
      return
    }
    setEditor(next)
    setError(null)
    setName(next.mode === "rename-folder" ? next.folder.name : "")
    setParent(next.mode === "create-folder" ? (next.parent?.id ?? "") : "")
    setFolderIcon(next.mode === "rename-folder" ? (next.folder.icon ?? "") : "")
    setFolderColor(next.mode === "rename-folder" ? (next.folder.color ?? "") : "")
  }

  async function submitEditor() {
    if (!editor || busy) return
    setBusy(true)
    setError(null)
    try {
      if (editor.mode === "create-folder") {
        await service.folderCreate({
          name: name.trim(),
          ...(parent ? { parent } : {}),
          ...(folderIcon ? { icon: folderIcon } : {}),
          ...(folderColor ? { color: folderColor } : {}),
        })
      } else if (editor.mode === "rename-folder") {
        // Only changed fields are sent; clearing sends the explicit clear
        // flag so the stored value is actually unset.
        const iconChanged = folderIcon !== (editor.folder.icon ?? "")
        const colorChanged = folderColor !== (editor.folder.color ?? "")
        await service.folderUpdate({
          reference: editor.folder.id,
          expectedRevision: editor.folder.revision,
          name: name.trim(),
          ...(iconChanged ? (folderIcon ? { icon: folderIcon } : { clearIcon: true }) : {}),
          ...(colorChanged ? (folderColor ? { color: folderColor } : { clearColor: true }) : {}),
        })
      }
      // Tag create/edit run through TagEditorDialog, not this folder editor.
      setEditor(null)
      await refresh()
      onChanged()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The organization change failed.")
    } finally {
      setBusy(false)
    }
  }

  async function moveSelected(folder?: FolderDetails) {
    if (!selectedCredential || busy) return
    setBusy(true)
    setError(null)
    try {
      await service.credentialMove({
        references: [{ id: selectedCredential.id }],
        ...(folder ? { targetFolder: folder.id } : {}),
        expectedRevisions: [selectedCredential.revision],
      })
      await refresh()
      onChanged()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The credential could not be moved.")
    } finally {
      setBusy(false)
    }
  }

  async function dropCredential(event: React.DragEvent, folder?: FolderDetails) {
    event.preventDefault()
    const dragFolderId = event.dataTransfer.getData("application/x-kavrix-folder-id")
    if (dragFolderId && folder && dragFolderId !== folder.id) {
      setBusy(true)
      setError(null)
      try {
        const source = flatten(tree).find((candidate) => candidate.id === dragFolderId)
        await service.folderMove({
          reference: dragFolderId,
          expectedRevision: source?.revision ?? 0,
          parent: folder.id,
        })
        await refresh()
        onChanged()
      } catch (cause) {
        setError(cause instanceof Error ? cause.message : "The folder could not be moved.")
      } finally {
        setBusy(false)
      }
      return
    }
    const credentialId = event.dataTransfer.getData("application/x-kavrix-credential-id")
    if (!credentialId) return
    setBusy(true)
    setError(null)
    try {
      await service.credentialMove({
        references: [{ id: credentialId }],
        ...(folder ? { targetFolder: folder.id } : {}),
      })
      await refresh()
      onChanged()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The credential could not be moved.")
    } finally {
      setBusy(false)
    }
  }

  async function confirmRemoveFolder() {
    if (!removeFolder || busy) return
    setBusy(true)
    setError(null)
    try {
      await service.folderRemove({
        reference: removeFolder.id,
        expectedRevision: removeFolder.revision,
        strategy,
        confirmed: strategy === "recursive",
      })
      setRemoveFolder(null)
      if (selection.kind === "folder" && selection.folder.id === removeFolder.id) {
        onSelect({ kind: "all" })
      }
      await refresh()
      onChanged()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The folder could not be removed.")
    } finally {
      setBusy(false)
    }
  }

  function openTagManager(focus: TagManagerFocusAction = null) {
    setTagManagerFocus(focus)
    setTagManagerOpen(true)
  }

  async function changeTagColor(tag: TagDetails, color: string) {
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      await updateTagColor(service, tag, color)
      await refresh()
      onChanged()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The tag color could not be changed.")
    } finally {
      setBusy(false)
    }
  }

  function renderNode(node: FolderTreeNode, depth: number) {
    const folder = node.folder
    const isExpanded = expanded.has(folder.id)
    const selected = selection.kind === "folder" && selection.folder.id === folder.id
    // Associated-folder highlight (breadcrumb): a distinct ring cue from the
    // location filter's solid background, so "where I am viewing" and "which
    // folder this credential belongs to" never read as the same state.
    const associated = Boolean(highlightFolderId) && highlightFolderId === folder.id && !selected
    const row = (
      <div
        className={cn(
          "group flex h-(--shell-nav-height) items-center gap-1 rounded-md pl-(--folder-indent) pr-1 text-sm transition-colors hover:bg-hover motion-reduce:transition-none",
          selected && "bg-accent text-accent-foreground",
          associated && "ring-1 ring-primary/60 ring-inset",
        )}
        style={{ "--folder-indent": `${depth * 16 + 4}px` } as CSSProperties}
        onDragOver={(event) => event.preventDefault()}
        onDrop={(event) => void dropCredential(event, folder)}
        draggable
        onDragStart={(event) => {
          event.dataTransfer.setData("application/x-kavrix-folder-id", folder.id)
          event.dataTransfer.effectAllowed = "move"
        }}
      >
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          className="size-5"
          aria-label={isExpanded ? `Collapse ${folder.name}` : `Expand ${folder.name}`}
          aria-expanded={isExpanded}
          onClick={() =>
            setExpanded((current) => {
              const next = new Set(current)
              if (next.has(folder.id)) next.delete(folder.id)
              else next.add(folder.id)
              return next
            })
          }
        >
          {node.children.length > 0 ? (isExpanded ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />) : <span className="size-3" />}
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-auto min-w-0 flex-1 justify-start gap-1.5 px-1 py-0 text-left"
          aria-current={selected ? true : undefined}
          aria-label={associated ? `${folder.name} (folder of the selected credential)` : undefined}
          title={associated ? `${folder.name} — folder of the selected credential` : undefined}
          onClick={() => onSelect({ kind: "folder", folder })}
        >
          <EntityIcon icon={folder.icon} color={folder.color} className="size-3.5" />
          <span className="truncate" title={folder.name}>{folder.name}</span>
          <span className="ml-auto text-xs text-muted-foreground">{folder.credentialCount}</span>
        </Button>
        <div className="flex items-center">
          {selectedCredential ? (
            <Tooltip>
              <TooltipTrigger render={<Button type="button" variant="ghost" size="sm" className="h-6 px-1 text-xs" onClick={() => void moveSelected(folder)}>Move</Button>} />
              <TooltipContent>Move the selected credential here. Folders organize credentials; they are not separate security boundaries.</TooltipContent>
            </Tooltip>
          ) : null}
        </div>
      </div>
    )
    return (
      <div key={folder.id}>
        {/*
         * The trigger renders as the row element itself, so the list layout,
         * hover actions, and drag-and-drop behavior are unchanged. Every menu
         * item invokes the exact handler the hover buttons use.
         */}
        <ContextMenu>
          <ContextMenuTrigger render={row} />
          <ContextMenuContent>
            {selected ? (
              <ContextMenuItem onClick={() => onSelect({ kind: "all" })}>Clear filter</ContextMenuItem>
            ) : (
              <ContextMenuItem onClick={() => onSelect({ kind: "folder", folder })}>Filter by folder</ContextMenuItem>
            )}
            <ContextMenuSeparator />
            {onCreateCredential ? (
              <ContextMenuItem onClick={() => onCreateCredential(folder)}>
                <KeyRound /> New credential here
              </ContextMenuItem>
            ) : null}
            {onCreateNote ? (
              <ContextMenuItem onClick={() => onCreateNote(folder)}>
                <NotebookText /> New note here
              </ContextMenuItem>
            ) : null}
            <ContextMenuItem onClick={() => openEditor({ mode: "create-folder", parent: folder })}>
              <FolderPlus /> New subfolder
            </ContextMenuItem>
            <ContextMenuItem onClick={() => openEditor({ mode: "rename-folder", folder })}>
              Rename…
            </ContextMenuItem>
            <ContextMenuItem onClick={() => setMoveFolderState(folder)}>
              <FolderInput /> Move to new parent…
            </ContextMenuItem>
            {selectedCredential ? (
              <ContextMenuItem onClick={() => void moveSelected(folder)}>
                Move selected credential here
              </ContextMenuItem>
            ) : null}
            <ContextMenuSeparator />
            <ContextMenuItem variant="destructive" onClick={() => setRemoveFolder(folder)}>
              <Trash2 /> Remove folder…
            </ContextMenuItem>
          </ContextMenuContent>
        </ContextMenu>
        {isExpanded ? node.children.map((child) => renderNode(child, depth + 1)) : null}
      </div>
    )
  }

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div
        className="border-b p-2"
        onDragOver={(event) => event.preventDefault()}
        onDrop={(event) => {
          const folderId = event.dataTransfer.getData("application/x-kavrix-folder-id")
          if (folderId) {
            event.preventDefault()
            const source = flatten(tree).find((candidate) => candidate.id === folderId)
            setBusy(true)
            service
              .folderMove({
                reference: folderId,
                expectedRevision: source?.revision ?? 0,
                root: true,
              })
              .then(() => refresh())
              .then(() => onChanged())
              .catch((cause: unknown) => {
                setError(cause instanceof Error ? cause.message : "The folder could not be moved.")
              })
              .finally(() => setBusy(false))
            return
          }
          void dropCredential(event, undefined)
        }}
      >
        <span className="mb-1 block px-2 text-xs font-medium text-muted-foreground group-data-[collapsible=icon]:hidden">Workspace</span>
        <div className="grid gap-0.5 group-data-[collapsible=icon]:[&_button]:justify-center group-data-[collapsible=icon]:[&_span]:sr-only [&_[data-slot=button]]:h-(--shell-nav-height)">
          <Button type="button" variant={!routeSuppressed && section === "dashboard" ? "secondary" : "ghost"} size="default" className="h-(--shell-nav-height) justify-start gap-2.5" aria-current={!routeSuppressed && section === "dashboard" ? "page" : undefined} title="Dashboard" onClick={() => onSectionChange("dashboard")}>
            <LayoutDashboard className="size-4" aria-hidden="true" /> <span className="truncate">Dashboard</span>
          </Button>
          <Button type="button" variant={!routeSuppressed && selection.kind === "all" && section === "credentials" ? "secondary" : "ghost"} size="default" className="h-(--shell-nav-height) justify-start gap-2.5" aria-current={!routeSuppressed && selection.kind === "all" && section === "credentials" ? "page" : undefined} title="All Credentials" onClick={() => { onSectionChange("credentials"); onSelect({ kind: "all" }) }}>
            <KeyRound className="size-4" aria-hidden="true" /> <span className="truncate">All Credentials</span>
          </Button>
          <Button type="button" variant={!routeSuppressed && selection.kind === "unfiled" && section === "credentials" ? "secondary" : "ghost"} size="default" className="h-(--shell-nav-height) justify-start gap-2.5" aria-current={!routeSuppressed && selection.kind === "unfiled" && section === "credentials" ? "page" : undefined} title="Unfiled" onClick={() => { onSectionChange("credentials"); onSelect({ kind: "unfiled" }) }}>
            <Inbox className="size-4" aria-hidden="true" /> <span className="truncate">Unfiled</span>
          </Button>
          <Button type="button" variant={!routeSuppressed && section === "notes" ? "secondary" : "ghost"} size="default" className="h-(--shell-nav-height) justify-start gap-2.5" aria-current={!routeSuppressed && section === "notes" ? "page" : undefined} title="Secure Notes" onClick={() => onSectionChange("notes")}>
            <NotebookText className="size-4" aria-hidden="true" /> <span className="truncate">Secure Notes</span>
          </Button>
        </div>
      </div>
      {error ? (
        <div className="border-b p-2">
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        </div>
      ) : null}
      {/* No nested scroller: SidebarContent owns the single vertical scroll
          for the whole sidebar; this region just flows inside it. */}
      <div className="min-h-0 flex-1 group-data-[collapsible=icon]:hidden">
        <div className="p-1 pb-3">
          <div className="flex items-center justify-between px-1 py-1">
            <span className="text-xs font-medium text-muted-foreground">Folders</span>
            <Tooltip>
              <TooltipTrigger render={<Button type="button" variant="ghost" size="icon-sm" aria-label="Create folder" onClick={() => openEditor({ mode: "create-folder" })}><FolderPlus className="size-4" /></Button>} />
              <TooltipContent>Create a folder. Folders are optional organization, not separate encryption boundaries.</TooltipContent>
            </Tooltip>
          </div>
          {tree.length === 0 ? <p className="px-2 py-2 text-xs text-muted-foreground">No folders yet. Create one only when it helps organize credentials.</p> : tree.map((node) => renderNode(node, 0))}
          <div className="mt-2 flex items-center justify-between px-1 py-1">
            <span className="text-xs font-medium text-muted-foreground">Tags</span>
            <div className="flex">
              <Tooltip>
                <TooltipTrigger render={<Button type="button" variant="ghost" size="icon-sm" aria-label="Create tag" onClick={() => openEditor({ mode: "create-tag" })}><TagIcon className="size-4" /></Button>} />
                <TooltipContent>Create a reusable tag for flexible categorization across folders.</TooltipContent>
              </Tooltip>
              <Tooltip>
                <TooltipTrigger render={<Button type="button" variant="ghost" size="icon-sm" aria-label="Manage tags" onClick={() => openTagManager()}><Settings2 className="size-4" /></Button>} />
                <TooltipContent>Rename, merge, color, or remove tags. Merging retags every credential transactionally.</TooltipContent>
              </Tooltip>
            </div>
          </div>
          <div className="flex flex-wrap gap-1 px-1 pb-2">
            {tags.map((tag) => {
              const tagSelected = selection.kind === "tag" && selection.tag.id === tag.id
              const badge = (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-auto rounded-full p-0 hover:bg-transparent"
                  onClick={() => onSelect({ kind: "tag", tag })}
                  onDoubleClick={() => openEditor({ mode: "rename-tag", tag })}
                >
                  <TagBadge tag={tag} selected={tagSelected}>
                    {tag.name} <span className="font-technical text-xs tabular-nums">{tag.usageCount}</span>
                  </TagBadge>
                </Button>
              )
              return (
                /*
                 * Tag context menu: rename reuses the sidebar editor (the
                 * double-click workflow), color reuses the shared palette
                 * operation, and merge/removal open the tag manager with the
                 * confirmation already engaged for this tag — the exact same
                 * dialogs as the manager's own row buttons.
                 */
                <ContextMenu key={tag.id}>
                  <ContextMenuTrigger render={badge} />
                  <ContextMenuContent>
                    {tagSelected ? (
                      <ContextMenuItem onClick={() => onSelect({ kind: "all" })}>Clear filter</ContextMenuItem>
                    ) : (
                      <ContextMenuItem onClick={() => onSelect({ kind: "tag", tag })}>Filter by tag</ContextMenuItem>
                    )}
                    <ContextMenuSeparator />
                    <ContextMenuItem onClick={() => openEditor({ mode: "rename-tag", tag })}>Rename…</ContextMenuItem>
                    <ContextMenuSub>
                      <ContextMenuSubTrigger>Change color</ContextMenuSubTrigger>
                      <ContextMenuSubContent>
                        {tagColorOptions(tag.color).map((color) => {
                          const active = tag.color === color || (!tag.color && color === "")
                          return (
                            <ContextMenuItem key={color || "none"} disabled={busy} onClick={() => void changeTagColor(tag, color)}>
                              <span
                                className="size-3 rounded-full border bg-(--tag-color)"
                                style={{ "--tag-color": safeCssColor(color) ?? "transparent" } as CSSProperties}
                              />
                              {tagColorLabel(color || undefined)}
                              {active ? <Check className="ml-auto size-3.5" aria-hidden="true" /> : null}
                            </ContextMenuItem>
                          )
                        })}
                      </ContextMenuSubContent>
                    </ContextMenuSub>
                    <ContextMenuItem onClick={() => openTagManager({ tag, action: "merge" })}>
                      <GitMerge /> Merge into another tag…
                    </ContextMenuItem>
                    <ContextMenuSeparator />
                    <ContextMenuItem variant="destructive" onClick={() => openTagManager({ tag, action: "remove" })}>
                      <Trash2 /> Remove tag…
                    </ContextMenuItem>
                  </ContextMenuContent>
                </ContextMenu>
              )
            })}
            {tags.length === 0 ? <p className="px-1 text-xs text-muted-foreground">No tags yet.</p> : null}
          </div>
        </div>
      </div>

      <TagEditorDialog
        request={tagEditor}
        existing={tags}
        service={service}
        onClose={() => setTagEditor(null)}
        onSaved={() => {
          setTagEditor(null)
          void refresh()
          onChanged()
        }}
      />
      <Dialog open={editor !== null} onOpenChange={(open) => { if (!open) setEditor(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {editor?.mode === "create-folder" ? "Create folder" : "Rename folder"}
            </DialogTitle>
            <DialogDescription>
              Folders organize credentials. They do not create independent encryption or authorization boundaries.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="grid gap-1.5">
              <Label htmlFor="organization-name">Name</Label>
              <Input id="organization-name" value={name} maxLength={256} onChange={(event) => setName(event.target.value)} autoFocus />
            </div>
            {editor?.mode === "create-folder" ? (
              <div className="grid gap-1.5">
                <Label htmlFor="organization-parent">Parent folder</Label>
                {/*
                 * The engine represents the vault root as the empty string; the
                 * styled select cannot use "" as an item value, so the shared
                 * FOLDER_ROOT_VALUE sentinel maps between the two vocabularies.
                 */}
                <Select
                  value={parent === "" ? FOLDER_ROOT_VALUE : parent}
                  onValueChange={(next) => setParent(!next || next === FOLDER_ROOT_VALUE ? "" : next)}
                >
                  <SelectTrigger id="organization-parent" className="w-full">
                    <SelectValue>
                      {parent === "" ? "Vault root" : (folders.find((folder) => folder.id === parent)?.path ?? "")}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={FOLDER_ROOT_VALUE}>Vault root</SelectItem>
                    {folders.map((folder) => (
                      <SelectItem key={folder.id} value={folder.id}>{folder.path}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            ) : null}
            <IconColorPicker
              icon={folderIcon}
              color={folderColor}
              entityName={name}
              disabled={busy}
              iconLabelText="Icon (optional)"
              colorLabelText="Color (optional)"
              onIconChange={setFolderIcon}
              onColorChange={setFolderColor}
            />
            {error ? (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setEditor(null)}>Cancel</Button>
            <Button type="button" disabled={!name.trim() || busy} onClick={() => void submitEditor()}>Save</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={removeFolder !== null} onOpenChange={(open) => { if (!open) setRemoveFolder(null) }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove folder?</AlertDialogTitle>
            <AlertDialogDescription>
              Choose how contents of {removeFolder?.name ?? "this folder"} are handled. Credentials are preserved unless you explicitly choose recursive removal.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <Label htmlFor="folder-remove-strategy">Content handling</Label>
          <Select value={strategy} onValueChange={(next) => { if (next) setStrategy(next) }}>
            <SelectTrigger id="folder-remove-strategy" className="w-full">
              <SelectValue>
                {REMOVE_STRATEGY_OPTIONS.find((option) => option.value === strategy)?.label ?? ""}
              </SelectValue>
            </SelectTrigger>
            <SelectContent>
              {REMOVE_STRATEGY_OPTIONS.map((option) => (
                <SelectItem key={option.value} value={option.value}>{option.label}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          {strategy === "recursive" ? <p className="text-sm text-destructive">Recursive removal archives affected credentials and notes. This is destructive and requires this explicit confirmation.</p> : null}
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={() => void confirmRemoveFolder()}>Remove folder</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <FolderMoveDialog
        folder={moveFolderState}
        service={service}
        onClose={() => setMoveFolderState(null)}
        onMoved={() => {
          void refresh()
          onChanged()
        }}
      />
      <TagManagerDialog
        open={tagManagerOpen}
        service={service}
        focusAction={tagManagerFocus}
        onClose={() => {
          setTagManagerOpen(false)
          setTagManagerFocus(null)
        }}
        onChanged={() => {
          void refresh()
          onChanged()
        }}
      />
    </div>
  )
}
