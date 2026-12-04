import { useState } from "react"
import { FolderInput, Tag, X } from "lucide-react"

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
import type { CredentialSummary } from "@/features/credentials/contracts"
import type { OrganizationService } from "../contracts"
import { FolderPicker } from "./FolderPicker"
import { TagPicker } from "./TagPicker"

type DialogMode = "move" | "add-tags" | "remove-tags" | null

/**
 * Bulk operations over the current checkbox selection. Credential movement is
 * one atomic engine operation; tag assignment loops per credential because the
 * engine exposes per-credential association mutation, and partial failures are
 * surfaced rather than hidden.
 */
export function BulkActionsBar({
  service,
  selected,
  onClear,
  onChanged,
}: {
  service: OrganizationService
  selected: CredentialSummary[]
  onClear(): void
  onChanged(): void
}) {
  const [mode, setMode] = useState<DialogMode>(null)
  const [folder, setFolder] = useState("")
  const [tags, setTags] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  if (selected.length === 0) return null

  async function run(action: () => Promise<unknown>) {
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      await action()
      setMode(null)
      setTags([])
      setFolder("")
      onClear()
      onChanged()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The bulk operation failed.")
    } finally {
      setBusy(false)
    }
  }

  async function bulkMove(targetFolder?: string) {
    await run(() =>
      service.credentialMove({
        references: selected.map((item) => ({ id: item.id })),
        ...(targetFolder ? { targetFolder } : {}),
        expectedRevisions: selected.map((item) => item.revision),
      }),
    )
  }

  async function bulkTags(assign: boolean) {
    if (tags.length === 0) return
    await run(async () => {
      const failures: string[] = []
      for (const item of selected) {
        try {
          const request = {
            credential: { id: item.id } as { id: string },
            tags,
            expectedRevision: item.revision,
          }
          if (assign) await service.tagAssign(request)
          else await service.tagUnassign(request)
        } catch (cause) {
          failures.push(`${item.name}: ${cause instanceof Error ? cause.message : "failed"}`)
        }
      }
      if (failures.length > 0) {
        throw new Error(`Some credentials could not be updated — ${failures.join("; ")}`)
      }
    })
  }

  return (
    <div className="flex flex-wrap items-center gap-2 border-b bg-muted/40 px-3 py-1.5 text-sm">
      <span className="font-medium">{selected.length} selected</span>
      <Button type="button" variant="outline" size="sm" onClick={() => setMode("move")}>
        <FolderInput className="size-4" /> Move to folder
      </Button>
      <Button type="button" variant="outline" size="sm" onClick={() => void bulkMove(undefined)}>
        Move to root
      </Button>
      <Button type="button" variant="outline" size="sm" onClick={() => setMode("add-tags")}>
        <Tag className="size-4" /> Add tags
      </Button>
      <Button type="button" variant="outline" size="sm" onClick={() => setMode("remove-tags")}>
        Remove tags
      </Button>
      <div className="flex-1" />
      <Button type="button" variant="ghost" size="sm" onClick={onClear}>
        <X className="size-4" /> Clear selection
      </Button>

      <Dialog open={mode !== null} onOpenChange={(next) => { if (!next) setMode(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {mode === "move" ? "Move credentials" : mode === "add-tags" ? "Add tags" : "Remove tags"}
            </DialogTitle>
            <DialogDescription>
              {mode === "move"
                ? `Move ${selected.length} credential${selected.length === 1 ? "" : "s"} into the chosen folder as one atomic operation. Movement never changes credential identities.`
                : `${mode === "add-tags" ? "Assign" : "Remove"} the chosen tags ${mode === "add-tags" ? "on" : "from"} ${selected.length} credential${selected.length === 1 ? "" : "s"}. Tags are organizational only.`}
            </DialogDescription>
          </DialogHeader>
          {mode === "move" ? (
            <div className="grid gap-1.5">
              <Label htmlFor="bulk-move-folder">Destination folder</Label>
              <FolderPicker id="bulk-move-folder" service={service} value={folder} onChange={setFolder} />
            </div>
          ) : (
            <div className="grid gap-1.5">
              <Label htmlFor="bulk-tags">Tags</Label>
              <TagPicker id="bulk-tags" service={service} selected={tags} onChange={setTags} />
            </div>
          )}
          {error ? <p className="text-sm text-destructive">{error}</p> : null}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setMode(null)}>Cancel</Button>
            {mode === "move" ? (
              <Button type="button" disabled={busy} onClick={() => void bulkMove(folder || undefined)}>Move</Button>
            ) : mode === "add-tags" ? (
              <Button type="button" disabled={busy || tags.length === 0} onClick={() => void bulkTags(true)}>Add tags</Button>
            ) : (
              <Button type="button" disabled={busy || tags.length === 0} onClick={() => void bulkTags(false)}>Remove tags</Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
