import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { GitMerge, MoreHorizontal, Pencil, Plus, Search, Trash2 } from "lucide-react"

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
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"
import {
  Dialog,
  DialogContent,
  DialogDescription,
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
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { ScrollArea } from "@/components/ui/scroll-area"
import type { OrganizationService, TagDetails } from "../contracts"
import { TagBadge } from "./TagBadge"
import { TagEditorDialog } from "./TagEditorDialog"

type MergeState = { source: TagDetails; target: string; query: string } | null
type RemoveState = TagDetails | null
type EditorState =
  | { mode: "create"; initialName?: string }
  | { mode: "edit"; tag: TagDetails }
  | null

/**
 * Request to open the manager with a specific tag action already engaged.
 * Sidebar tag context menus use this so merge and removal flow through the
 * exact same confirmation dialogs as the manager's own row menus.
 */
export type TagManagerFocusAction = {
  tag: TagDetails
  action: "merge" | "remove"
} | null

function usageText(tag: Pick<TagDetails, "usageCount" | "noteUsageCount">): string {
  const parts = [
    `${tag.usageCount} credential${tag.usageCount === 1 ? "" : "s"}`,
  ]
  if (tag.noteUsageCount > 0) {
    parts.push(`${tag.noteUsageCount} note${tag.noteUsageCount === 1 ? "" : "s"}`)
  }
  return parts.join(", ")
}

/**
 * Tag manager: searchable list of every vault tag with create/edit/merge/
 * remove flows. Row actions live behind one contextual menu per row so long
 * tag names keep their full width. Create and edit share
 * {@link TagEditorDialog}; merge and removal confirm through dialogs that
 * state the affected counts before anything runs. Tags organize; they never
 * change credential or note identities.
 */
export function TagManagerDialog({
  open,
  service,
  focusAction,
  onClose,
  onChanged,
}: {
  open: boolean
  service: OrganizationService
  focusAction?: TagManagerFocusAction
  onClose(): void
  onChanged(): void
}) {
  const [tags, setTags] = useState<TagDetails[]>([])
  const [loaded, setLoaded] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [query, setQuery] = useState("")
  const [editor, setEditor] = useState<EditorState>(null)
  const [merge, setMerge] = useState<MergeState>(null)
  const [remove, setRemove] = useState<RemoveState>(null)
  const consumedFocus = useRef<string | null>(null)

  const refresh = useCallback(async () => {
    try {
      setTags(await service.tagList())
      setLoaded(true)
      setError(null)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Tags could not be loaded.")
    }
  }, [service])

  useEffect(() => {
    if (open) {
      setQuery("")
      void refresh()
    }
  }, [open, refresh])

  // A focus action is consumed once per dialog opening against the freshly
  // loaded tag (never a stale revision), so the confirmation dialogs behave
  // exactly as if the user had engaged the manager row menu.
  useEffect(() => {
    if (!open) {
      consumedFocus.current = null
      return
    }
    if (!focusAction || tags.length === 0) return
    const key = `${focusAction.tag.id}:${focusAction.action}`
    if (consumedFocus.current === key) return
    const fresh = tags.find((tag) => tag.id === focusAction.tag.id)
    if (!fresh) return
    consumedFocus.current = key
    if (focusAction.action === "merge") setMerge({ source: fresh, target: "", query: "" })
    else setRemove(fresh)
  }, [open, focusAction, tags])

  const visibleTags = useMemo(() => {
    const needle = query.trim().toLowerCase()
    if (!needle) return tags
    return tags.filter((tag) => tag.name.toLowerCase().includes(needle))
  }, [tags, query])

  async function run(action: () => Promise<unknown>) {
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      await action()
      await refresh()
      onChanged()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The tag operation failed.")
    } finally {
      setBusy(false)
    }
  }

  const mergeTarget = merge ? (tags.find((tag) => tag.id === merge.target) ?? null) : null
  const mergeCandidates = useMemo(() => {
    if (!merge) return []
    const needle = merge.query.trim().toLowerCase()
    return tags.filter(
      (tag) =>
        tag.id !== merge.source.id &&
        (needle === "" || tag.name.toLowerCase().includes(needle)),
    )
  }, [merge, tags])

  return (
    <>
      <Dialog open={open} onOpenChange={(next) => { if (!next) onClose() }}>
        <DialogContent size="lg" className="dialog-frame">
          <DialogHeader>
            <DialogTitle>Manage tags</DialogTitle>
            <DialogDescription>
              Tags are reusable labels in this vault. Renaming, recoloring, merging, or removing
              a tag updates its associations; credentials and notes themselves are never deleted.
              Tags do not create separate encryption or authorization boundaries.
            </DialogDescription>
          </DialogHeader>
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
          <div className="flex items-center gap-2">
            <div className="relative min-w-0 flex-1">
              <Search
                className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                aria-label="Search tags"
                placeholder="Search tags…"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                className="pl-7"
              />
            </div>
            <Button type="button" size="sm" disabled={busy} onClick={() => setEditor({ mode: "create" })}>
              <Plus /> Create tag
            </Button>
          </div>
          <div className="dialog-scroll">
            <ScrollArea className="max-h-96">
              <div className="grid gap-1 pr-2">
                {!loaded ? (
                  <p className="py-3 text-center text-sm text-muted-foreground" role="status">
                    Loading tags…
                  </p>
                ) : tags.length === 0 ? (
                  <div className="grid justify-items-center gap-2 py-3 text-center">
                    <p className="text-sm text-muted-foreground">No tags in this vault yet.</p>
                    <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => setEditor({ mode: "create" })}>
                      <Plus /> Create the first tag
                    </Button>
                  </div>
                ) : visibleTags.length === 0 ? (
                  <div className="grid justify-items-center gap-2 py-3 text-center">
                    <p className="text-sm text-muted-foreground">
                      No tags match “{query.trim()}”.
                    </p>
                    <Button type="button" size="sm" variant="outline" onClick={() => setQuery("")}>
                      Clear search
                    </Button>
                  </div>
                ) : (
                  visibleTags.map((tag) => (
                    <div
                      key={tag.id}
                      className="flex items-center gap-2 rounded-md border px-2 py-1.5 transition-colors hover:bg-hover motion-reduce:transition-none"
                    >
                      <TagBadge tag={tag} className="min-w-0 max-w-full">
                        <span className="truncate" title={tag.name}>{tag.name}</span>
                      </TagBadge>
                      <span className="shrink-0 text-xs whitespace-nowrap text-muted-foreground">
                        {usageText(tag)}
                      </span>
                      <div className="min-w-1 flex-1" />
                      <DropdownMenu>
                        <DropdownMenuTrigger
                          render={
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-sm"
                              disabled={busy}
                              aria-label={`Actions for ${tag.name}`}
                            />
                          }
                        >
                          <MoreHorizontal />
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end" className="w-48">
                          <DropdownMenuItem onClick={() => setEditor({ mode: "edit", tag })}>
                            <Pencil /> Edit tag…
                          </DropdownMenuItem>
                          <DropdownMenuItem onClick={() => setMerge({ source: tag, target: "", query: "" })}>
                            <GitMerge /> Merge into another tag…
                          </DropdownMenuItem>
                          <DropdownMenuSeparator />
                          <DropdownMenuItem variant="destructive" onClick={() => setRemove(tag)}>
                            <Trash2 /> Remove tag…
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </div>
                  ))
                )}
              </div>
            </ScrollArea>
          </div>
        </DialogContent>
      </Dialog>

      <TagEditorDialog
        request={editor}
        existing={tags}
        service={service}
        onClose={() => setEditor(null)}
        onSaved={() => {
          setEditor(null)
          void run(async () => {})
        }}
      />

      <AlertDialog open={merge !== null} onOpenChange={(next) => { if (!next) setMerge(null) }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Merge tag</AlertDialogTitle>
            <AlertDialogDescription>
              Every credential and note tagged {merge?.source.name ?? ""} will be retagged with the
              target tag, duplicates are removed, and {merge?.source.name ?? "the source tag"} is
              deleted. This is transactional in the vault engine.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {merge ? (
            <p className="text-sm text-muted-foreground">
              {merge.source.name} is on {usageText(merge.source)}.
              {mergeTarget
                ? ` After merging, ${mergeTarget.name} will be on ${usageText(mergeTarget)}.`
                : ""}
            </p>
          ) : null}
          <div className="grid gap-1.5">
            <Label htmlFor="merge-target-search">Merge into</Label>
            <Input
              id="merge-target-search"
              placeholder="Search tags…"
              value={merge?.query ?? ""}
              onChange={(event) => merge && setMerge({ ...merge, query: event.target.value })}
            />
          </div>
          <div
            role="radiogroup"
            aria-label="Merge target tag"
            className="grid max-h-56 gap-0.5 overflow-x-clip overflow-y-auto"
          >
            {mergeCandidates.length === 0 ? (
              <p className="px-1 py-2 text-sm text-muted-foreground">
                {tags.filter((tag) => tag.id !== merge?.source.id).length === 0
                  ? "There is no other tag to merge into. Create a tag first."
                  : "No tag matches the search."}
              </p>
            ) : (
              mergeCandidates.map((tag) => {
                const active = merge?.target === tag.id
                return (
                  <button
                    key={tag.id}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    onClick={() => merge && setMerge({ ...merge, target: tag.id })}
                    className={cn(
                      "flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm outline-none transition-colors hover:bg-hover focus-visible:ring-2 focus-visible:ring-ring motion-reduce:transition-none",
                      active && "bg-accent text-accent-foreground",
                    )}
                  >
                    <TagBadge tag={tag} className="min-w-0">
                      <span className="truncate">{tag.name}</span>
                    </TagBadge>
                    <span className="ml-auto shrink-0 text-xs text-muted-foreground">{usageText(tag)}</span>
                  </button>
                )
              })
            )}
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={!merge?.target || busy}
              onClick={() => {
                if (!merge?.target) return
                const source = merge.source
                const target = merge.target
                setMerge(null)
                void run(() =>
                  service.tagMerge({
                    source: source.id,
                    target,
                    expectedRevision: source.revision,
                  }),
                )
              }}
            >
              Merge tags
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={remove !== null} onOpenChange={(next) => { if (!next) setRemove(null) }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove tag?</AlertDialogTitle>
            <AlertDialogDescription>
              Removing {remove?.name ?? "this tag"} detaches it from {usageText(remove ?? { usageCount: 0, noteUsageCount: 0 })}.
              The credentials and notes themselves are never deleted by tag removal; only the label
              is removed.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={busy}
              onClick={() => {
                if (!remove) return
                const tag = remove
                setRemove(null)
                void run(() =>
                  service.tagRemove({
                    reference: tag.id,
                    expectedRevision: tag.revision,
                    confirmed: true,
                  }),
                )
              }}
            >
              Remove tag
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
