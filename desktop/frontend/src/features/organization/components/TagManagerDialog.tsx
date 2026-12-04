import { useCallback, useEffect, useRef, useState } from "react"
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
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { ScrollArea } from "@/components/ui/scroll-area"
import type { OrganizationService, TagDetails } from "../contracts"
import { TAG_COLORS, updateTagColor } from "../operations"

type EditState = { tag: TagDetails; name: string } | null
type MergeState = { source: TagDetails; target: string } | null
type RemoveState = TagDetails | null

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
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Manage tags</DialogTitle>
          <DialogDescription>
            Tags are reusable labels inside this vault. Renaming or merging updates every
            association without changing credential identities. Tags organize credentials;
            they do not create separate encryption or authorization boundaries.
          </DialogDescription>
        </DialogHeader>
        {error ? <p className="text-sm text-destructive">{error}</p> : null}
        <ScrollArea className="max-h-80">
          <div className="grid gap-1 pr-2">
            {tags.length === 0 ? (
              <p className="py-4 text-center text-sm text-muted-foreground">No tags in this vault yet.</p>
            ) : null}
            {tags.map((tag) => (
              <div key={tag.id} className="flex items-center gap-2 rounded-md border px-2 py-1.5">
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
                      className="h-7"
                      autoFocus
                      onChange={(event) => setEdit({ tag, name: event.target.value })}
                    />
                    <Button type="submit" size="sm" variant="outline" disabled={!edit.name.trim() || busy}>Save</Button>
                    <Button type="button" size="sm" variant="ghost" onClick={() => setEdit(null)}>Cancel</Button>
                  </form>
                ) : (
                  <>
                    <Badge variant="secondary" className="gap-1">
                      {tag.color ? <span className="size-2 rounded-full" style={{ backgroundColor: tag.color }} /> : null}
                      {tag.name}
                    </Badge>
                    <span className="text-xs text-muted-foreground">
                      {tag.usageCount} credential{tag.usageCount === 1 ? "" : "s"}
                      {tag.noteUsageCount > 0 ? `, ${tag.noteUsageCount} note${tag.noteUsageCount === 1 ? "" : "s"}` : ""}
                    </span>
                    <div className="flex-1" />
                    <div className="flex items-center gap-0.5" aria-label={`Color for ${tag.name}`}>
                      {TAG_COLORS.map((color) => (
                        <button
                          key={color || "none"}
                          type="button"
                          aria-label={color ? `Set color ${color}` : "Clear color"}
                          className={`size-4 rounded-full border ${tag.color === color || (!tag.color && color === "") ? "ring-2 ring-ring" : ""}`}
                          style={color ? { backgroundColor: color } : { background: "transparent" }}
                          onClick={() => void setColor(tag, color)}
                        />
                      ))}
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
                  </>
                )}
              </div>
            ))}
          </div>
        </ScrollArea>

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
            <select
              id="merge-target"
              className="h-8 rounded-lg border border-input bg-transparent px-2 text-sm"
              value={merge?.target ?? ""}
              onChange={(event) => merge && setMerge({ ...merge, target: event.target.value })}
            >
              <option value="" disabled>Select target tag</option>
              {tags.filter((tag) => tag.id !== merge?.source.id).map((tag) => (
                <option key={tag.id} value={tag.id}>{tag.name}</option>
              ))}
            </select>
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
