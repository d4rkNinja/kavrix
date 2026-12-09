import { useCallback, useEffect, useRef, useState } from "react"
import type { CSSProperties } from "react"
import { GitMerge, Pencil, Trash2 } from "lucide-react"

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
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { ScrollArea } from "@/components/ui/scroll-area"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import type { OrganizationService, TagDetails } from "../contracts"
import { TAG_COLORS, updateTagColor } from "../operations"
import { TagBadge } from "./TagBadge"

type EditState = { tag: TagDetails; name: string } | null
type MergeState = { source: TagDetails; target: string } | null
type RemoveState = TagDetails | null

function tagColorLabel(color: string): string {
  switch (color) {
    case "#ef4444": return "red"
    case "#f97316": return "orange"
    case "#eab308": return "yellow"
    case "#22c55e": return "green"
    case "#06b6d4": return "cyan"
    case "#3b82f6": return "blue"
    case "#8b5cf6": return "violet"
    case "#ec4899": return "pink"
    case "#64748b": return "slate"
    default: return "no color"
  }
}

/**
 * Request to open the manager with a specific tag action already engaged.
 * Sidebar tag context menus use this so merge and removal flow through the
 * exact same confirmation dialogs as the manager's own row buttons.
 */
export type TagManagerFocusAction = {
  tag: TagDetails
  action: "merge" | "remove"
} | null

/** Dedicated manager for tag rename, color, merge, and removal operations. */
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
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [edit, setEdit] = useState<EditState>(null)
  const [merge, setMerge] = useState<MergeState>(null)
  const [remove, setRemove] = useState<RemoveState>(null)
  const consumedFocus = useRef<string | null>(null)

  const refresh = useCallback(async () => {
    try {
      setTags(await service.tagList())
      setError(null)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Tags could not be loaded.")
    }
  }, [service])

  useEffect(() => {
    if (open) void refresh()
  }, [open, refresh])

  // A focus action is consumed once per dialog opening against the freshly
  // loaded tag (never a stale revision), so the confirmation dialogs behave
  // exactly as if the user had clicked the manager row button.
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
    if (focusAction.action === "merge") setMerge({ source: fresh, target: "" })
    else setRemove(fresh)
  }, [open, focusAction, tags])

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

  async function setColor(tag: TagDetails, color: string) {
    await run(() => updateTagColor(service, tag, color))
  }

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!next) onClose() }}>
      <DialogContent size="lg" className="dialog-frame">
        <DialogHeader>
          <DialogTitle>Manage tags</DialogTitle>
          <DialogDescription>
            Tags are reusable labels inside this vault. Renaming or merging updates every
            association without changing credential identities. Tags organize credentials;
            they do not create separate encryption or authorization boundaries.
          </DialogDescription>
        </DialogHeader>
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        <div className="dialog-scroll">
        <ScrollArea className="max-h-80">
          <div className="grid gap-1 pr-2">
            {tags.length === 0 ? (
              <p className="py-3 text-center text-sm text-muted-foreground">No tags in this vault yet.</p>
            ) : null}
            {tags.map((tag) => (
              <div key={tag.id} className="flex flex-nowrap items-center gap-2 rounded-md border px-2 py-1.5 transition-colors hover:bg-hover motion-reduce:transition-none">
                {edit?.tag.id === tag.id ? (
                  <form
                    className="flex min-w-0 flex-1 items-center gap-1"
                    onSubmit={(event) => {
                      event.preventDefault()
                      void run(() =>
                        service.tagUpdate({
                          reference: tag.id,
                          expectedRevision: tag.revision,
                          name: edit.name.trim(),
                        }),
                      ).then(() => setEdit(null))
                    }}
                  >
                    <Input
                      value={edit.name}
                      maxLength={128}
                      autoFocus
                      onChange={(event) => setEdit({ tag, name: event.target.value })}
                    />
                    <Button type="submit" size="sm" variant="outline" disabled={!edit.name.trim() || busy}>Save</Button>
                    <Button type="button" size="sm" variant="ghost" onClick={() => setEdit(null)}>Cancel</Button>
                  </form>
                ) : (
                  <>
                    <TagBadge tag={tag} className="max-w-full min-w-0 gap-1">
                      <span className="truncate">{tag.name}</span>
                    </TagBadge>
                    <span className="shrink-0 text-xs whitespace-nowrap text-muted-foreground">
                      {tag.usageCount} credential{tag.usageCount === 1 ? "" : "s"}
                      {tag.noteUsageCount > 0 ? `, ${tag.noteUsageCount} note${tag.noteUsageCount === 1 ? "" : "s"}` : ""}
                    </span>
                    <div className="min-w-1 flex-1" />
                    {/* Fixed right cluster: colors + row actions never wrap, regardless of tag-name length. */}
                    <div className="flex shrink-0 items-center gap-0.5">
                    <div role="group" aria-label={`Color for ${tag.name}`} className="flex items-center gap-0.5">
                      {TAG_COLORS.map((color) => {
                        const active = tag.color === color || (!tag.color && color === "")
                        return (
                          <Tooltip key={color || "none"}>
                            <TooltipTrigger
                              render={
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="icon-xs"
                                  disabled={busy}
                                  aria-label={color ? `Set ${tagColorLabel(color)} color for ${tag.name}` : `Clear color for ${tag.name}`}
                                  aria-pressed={active}
                                  className="rounded-full transition-shadow hover:bg-hover focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none motion-reduce:transition-none"
                                  onClick={() => void setColor(tag, color)}
                                >
                                  <span
                                    className={cn(
                                      "size-3.5 rounded-full border bg-(--tag-color)",
                                      active && "ring-2 ring-ring ring-offset-2 ring-offset-popover",
                                    )}
                                    style={{ "--tag-color": color || "transparent" } as CSSProperties}
                                  />
                                </Button>
                              }
                            />
                            <TooltipContent>{color ? `Set ${tagColorLabel(color)}` : "Clear color"}</TooltipContent>
                          </Tooltip>
                        )
                      })}
                    </div>
                    <Button type="button" variant="ghost" size="icon-sm" aria-label={`Rename ${tag.name}`} onClick={() => setEdit({ tag, name: tag.name })}>
                      <Pencil className="size-3.5" />
                    </Button>
                    <Button type="button" variant="ghost" size="icon-sm" aria-label={`Merge ${tag.name} into another tag`} onClick={() => setMerge({ source: tag, target: "" })}>
                      <GitMerge className="size-3.5" />
                    </Button>
                    <Button type="button" variant="ghost" size="icon-sm" aria-label={`Remove ${tag.name}`} onClick={() => setRemove(tag)}>
                      <Trash2 className="size-3.5" />
                    </Button>
                    </div>
                  </>
                )}
              </div>
            ))}
          </div>
        </ScrollArea>
        </div>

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
            <Label htmlFor="merge-target">Merge into</Label>
            {/*
             * No target is the empty string, which the styled select treats as
             * "no selection": the trigger falls back to the placeholder text
             * the disabled native option used to render, and no empty item
             * exists, so a chosen target cannot be cleared — exactly the
             * previous semantics.
             */}
            <Select
              value={merge?.target ?? ""}
              onValueChange={(next) => merge && next && setMerge({ ...merge, target: next })}
            >
              <SelectTrigger id="merge-target" className="w-full">
                <SelectValue>
                  {merge?.target ? (tags.find((tag) => tag.id === merge.target)?.name ?? "") : "Select target tag"}
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                {tags.filter((tag) => tag.id !== merge?.source.id).map((tag) => (
                  <SelectItem key={tag.id} value={tag.id}>{tag.name}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction
                disabled={!merge?.target}
                onClick={() => {
                  if (!merge) return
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
                Removing {remove?.name ?? "this tag"} detaches it from {remove?.usageCount ?? 0}{" "}
                credential{(remove?.usageCount ?? 0) === 1 ? "" : "s"}
                {(remove?.noteUsageCount ?? 0) > 0 ? ` and ${remove?.noteUsageCount} note${remove?.noteUsageCount === 1 ? "" : "s"}` : ""}.
                The credentials and notes themselves are never deleted by tag removal.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction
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
      </DialogContent>
    </Dialog>
  )
}
