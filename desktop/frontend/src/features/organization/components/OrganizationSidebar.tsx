import { useCallback, useEffect, useMemo, useState } from "react"
import { ChevronDown, ChevronRight, Folder as FolderIcon, FolderInput, FolderPlus, GitMerge, Settings2, Tag as TagIcon, Trash2 } from "lucide-react"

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
import { ScrollArea } from "@/components/ui/scroll-area"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { cn } from "@/lib/utils"
import type { CredentialSummary } from "@/features/credentials/contracts"
import { FolderMoveDialog } from "./FolderMoveDialog"
import { TagManagerDialog, type TagManagerFocusAction } from "./TagManagerDialog"
import { TAG_COLORS, updateTagColor } from "../operations"
import type {
  FolderDetails,
  FolderRemoveStrategy,
  FolderTreeNode,
  OrganizationService,
  TagDetails,
} from "../contracts"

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

export function OrganizationSidebar({
  service,
  selection,
  selectedCredential,
  onSelect,
  onChanged,
}: {
  service: OrganizationService
  selection: OrganizationSelection
  selectedCredential?: CredentialSummary | null
  onSelect(selection: OrganizationSelection): void
  onChanged(): void
}) {
  const [tree, setTree] = useState<FolderTreeNode[]>([])
  const [tags, setTags] = useState<TagDetails[]>([])
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set())
  const [editor, setEditor] = useState<EditorState>(null)
  const [name, setName] = useState("")
  const [parent, setParent] = useState("")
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

  function openEditor(next: NonNullable<EditorState>) {
    setEditor(next)
    setError(null)
    if (next.mode === "rename-folder") setName(next.folder.name)
    else if (next.mode === "rename-tag") setName(next.tag.name)
    else setName("")
    setParent(next.mode === "create-folder" ? (next.parent?.id ?? "") : "")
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
        })
      } else if (editor.mode === "rename-folder") {
        await service.folderUpdate({
          reference: editor.folder.id,
          expectedRevision: editor.folder.revision,
          name: name.trim(),
        })
      } else if (editor.mode === "create-tag") {
        await service.tagCreate({ name: name.trim() })
      } else {
        await service.tagUpdate({
          reference: editor.tag.id,
          expectedRevision: editor.tag.revision,
          name: name.trim(),
        })
      }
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
    const row = (
      <div
        className={cn(
          "group flex h-8 items-center gap-1 rounded-md px-1 text-sm hover:bg-accent/60",
          selected && "bg-accent text-accent-foreground",
        )}
        style={{ paddingLeft: `${depth * 14 + 4}px` }}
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
        <button
          type="button"
          className="flex min-w-0 flex-1 items-center gap-1.5 text-left"
          onClick={() => onSelect({ kind: "folder", folder })}
        >
          <FolderIcon className="size-3.5 shrink-0" style={folder.color ? { color: folder.color } : undefined} />
          <span className="truncate">{folder.name}</span>
          <span className="ml-auto text-xs text-muted-foreground">{folder.credentialCount}</span>
        </button>
        <div className="hidden items-center group-hover:flex">
          {selectedCredential ? (
            <Tooltip>
              <TooltipTrigger render={<Button type="button" variant="ghost" size="sm" className="h-6 px-1 text-xs" onClick={() => void moveSelected(folder)}>Move</Button>} />
              <TooltipContent>Move the selected credential here. Folders organize credentials; they are not separate security boundaries.</TooltipContent>
            </Tooltip>
          ) : null}
          <Button type="button" variant="ghost" size="icon-sm" aria-label={`Create subfolder in ${folder.name}`} onClick={() => openEditor({ mode: "create-folder", parent: folder })}>
            <FolderPlus className="size-3.5" />
          </Button>
          <Button type="button" variant="ghost" size="icon-sm" aria-label={`Move ${folder.name} to another parent`} onClick={() => setMoveFolderState(folder)}>
            <FolderInput className="size-3.5" />
          </Button>
          <Button type="button" variant="ghost" size="sm" className="h-6 px-1 text-xs" onClick={() => openEditor({ mode: "rename-folder", folder })}>Rename</Button>
          <Button type="button" variant="ghost" size="icon-sm" aria-label={`Remove ${folder.name}`} onClick={() => setRemoveFolder(folder)}>
            <Trash2 className="size-3.5" />
          </Button>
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
        <div className="mb-1 flex items-center justify-between gap-1">
          <span className="text-xs font-medium text-muted-foreground">Organize</span>
          <div className="flex gap-1">
            <Tooltip>
              <TooltipTrigger render={<Button type="button" variant="ghost" size="icon-sm" aria-label="Create folder" onClick={() => openEditor({ mode: "create-folder" })}><FolderPlus className="size-4" /></Button>} />
              <TooltipContent>Create a folder. Folders are optional organization, not separate encryption boundaries.</TooltipContent>
            </Tooltip>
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
        <div className="grid gap-1">
          <Button type="button" variant={selection.kind === "all" ? "secondary" : "ghost"} size="sm" className="justify-start" onClick={() => onSelect({ kind: "all" })}>All Credentials</Button>
          <Button type="button" variant={selection.kind === "unfiled" ? "secondary" : "ghost"} size="sm" className="justify-start" onClick={() => onSelect({ kind: "unfiled" })}>Unfiled Credentials</Button>
          {selectedCredential ? (
            <Button type="button" variant="outline" size="sm" onClick={() => void moveSelected(undefined)}>Move selected to vault root</Button>
          ) : null}
        </div>
      </div>
      {error ? <p className="border-b px-2 py-1 text-xs text-destructive">{error}</p> : null}
      <ScrollArea className="min-h-0 flex-1">
        <div className="p-1">
          <div className="px-1 py-1 text-xs font-medium text-muted-foreground">Folders</div>
          {tree.length === 0 ? <p className="px-2 py-2 text-xs text-muted-foreground">No folders yet. Create one only when it helps organize credentials.</p> : tree.map((node) => renderNode(node, 0))}
          <div className="mt-2 px-1 py-1 text-xs font-medium text-muted-foreground">Tags</div>
          <div className="flex flex-wrap gap-1 px-1 pb-2">
            {tags.map((tag) => {
              const tagSelected = selection.kind === "tag" && selection.tag.id === tag.id
              const badge = (
                <button type="button" onClick={() => onSelect({ kind: "tag", tag })} onDoubleClick={() => openEditor({ mode: "rename-tag", tag })}>
                  <Badge variant={tagSelected ? "default" : "secondary"} className="cursor-pointer">
                    {tag.name} <span className="text-[10px] opacity-70">{tag.usageCount}</span>
                  </Badge>
                </button>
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
                        {TAG_COLORS.map((color) => {
                          const active = tag.color === color || (!tag.color && color === "")
                          return (
                            <ContextMenuItem key={color || "none"} disabled={busy} onClick={() => void changeTagColor(tag, color)}>
                              <span
                                className="size-3 rounded-full border"
                                style={color ? { backgroundColor: color } : { background: "transparent" }}
                              />
                              {color || "No color"}
                              {active ? <span className="ml-auto text-xs">✓</span> : null}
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
      </ScrollArea>

      <Dialog open={editor !== null} onOpenChange={(open) => { if (!open) setEditor(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {editor?.mode === "create-folder" ? "Create folder" : editor?.mode === "rename-folder" ? "Rename folder" : editor?.mode === "create-tag" ? "Create tag" : "Rename tag"}
            </DialogTitle>
            <DialogDescription>
              Folders and tags organize credentials. They do not create independent encryption or authorization boundaries.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="grid gap-1.5">
              <Label htmlFor="organization-name">Name</Label>
              <Input id="organization-name" value={name} maxLength={editor?.mode.includes("tag") ? 128 : 256} onChange={(event) => setName(event.target.value)} autoFocus />
            </div>
            {editor?.mode === "create-folder" ? (
              <div className="grid gap-1.5">
                <Label htmlFor="organization-parent">Parent folder</Label>
                <select id="organization-parent" className="h-8 rounded-lg border border-input bg-transparent px-2 text-sm" value={parent} onChange={(event) => setParent(event.target.value)}>
                  <option value="">Vault root</option>
                  {folders.map((folder) => <option key={folder.id} value={folder.id}>{folder.path}</option>)}
                </select>
              </div>
            ) : null}
            {error ? <p className="text-sm text-destructive">{error}</p> : null}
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
          <select id="folder-remove-strategy" className="h-8 rounded-lg border border-input bg-transparent px-2 text-sm" value={strategy} onChange={(event) => setStrategy(event.target.value as FolderRemoveStrategy)}>
            <option value="empty">Only if empty</option>
            <option value="move-contents-to-parent">Move contents to parent folder</option>
            <option value="move-contents-to-root">Move contents to vault root</option>
            <option value="recursive">Recursively archive contents</option>
          </select>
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
