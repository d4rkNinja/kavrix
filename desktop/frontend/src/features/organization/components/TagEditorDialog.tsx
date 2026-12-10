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
import type { OrganizationService, TagDetails } from "../contracts"
import { tagNameIssue, tagNameIssueMessage } from "../tag-name"
import { TagColorPicker } from "./TagColorPicker"

/**
 * One create/edit dialog for a single tag: name field, shared color
 * selector, and a live preview (the color picker's preview chip). The
 * engine is authoritative for every rule; the client-side name check only
 * explains rejections early. Duplicate detection uses the loaded tag list
 * passed in via `existing`.
 *
 * On create, `color: ""` means "no color" and is omitted from the request,
 * matching the engine contract. On edit, only changed fields are sent:
 * a rename replaces `name`; a color change sends `color` or `clearColor`.
 * Submitting an unchanged edit is a no-op close, never a revision bump.
 */
export function TagEditorDialog({
  request,
  existing,
  service,
  onClose,
  onSaved,
}: {
  /** `null` = closed; `create` starts blank (optionally prefilled name). */
  request: { mode: "create"; initialName?: string } | { mode: "edit"; tag: TagDetails } | null
  /** Tags already in the vault, for duplicate feedback. */
  existing: TagDetails[]
  service: OrganizationService
  onClose(): void
  onSaved(): void
}) {
  const [name, setName] = useState("")
  const [color, setColor] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const mode = request?.mode
  const editing = request?.mode === "edit" ? request.tag : null
  const initialName = request?.mode === "create" ? (request.initialName ?? "") : ""

  useEffect(() => {
    if (!request) return
    setName(request.mode === "edit" ? request.tag.name : initialName)
    setColor(request.mode === "edit" ? (request.tag.color ?? "") : "")
    setError(null)
    // Keyed by the request identity the parent mounts with; fields reset
    // once per opening.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [request])

  const issue = (() => {
    if (!request || name.length === 0) return null
    return tagNameIssue(name, existing, editing?.id)
  })()
  const issueMessage = issue ? tagNameIssueMessage(issue) : null
  const nameChanged = editing ? name !== editing.name : false
  const colorChanged = editing ? color !== (editing.color ?? "") : false
  const canSubmit =
    !busy &&
    name.length > 0 &&
    !issue &&
    (!editing || nameChanged || colorChanged)

  async function submit() {
    if (!request || !canSubmit) return
    setBusy(true)
    setError(null)
    try {
      if (request.mode === "create") {
        await service.tagCreate({
          name: name.trim(),
          ...(color ? { color } : {}),
        })
      } else {
        await service.tagUpdate({
          reference: editing!.id,
          expectedRevision: editing!.revision,
          ...(nameChanged ? { name: name.trim() } : {}),
          ...(colorChanged ? (color ? { color } : { clearColor: true }) : {}),
        })
      }
      onClose()
      onSaved()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The tag could not be saved.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={request !== null} onOpenChange={(next) => { if (!next) onClose() }}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>{mode === "edit" ? "Edit tag" : "Create tag"}</DialogTitle>
          <DialogDescription>
            Tags are labels inside this vault. They help organize credentials and notes and
            do not create separate encryption or authorization boundaries.
          </DialogDescription>
        </DialogHeader>
        <form
          className="grid gap-4"
          onSubmit={(event) => {
            event.preventDefault()
            void submit()
          }}
        >
          <div className="grid gap-1.5">
            <Label htmlFor="tag-editor-name">Tag name</Label>
            <Input
              id="tag-editor-name"
              value={name}
              maxLength={256}
              placeholder="e.g. production"
              autoFocus
              aria-invalid={issueMessage ? true : undefined}
              aria-describedby={issueMessage ? "tag-editor-name-error" : undefined}
              onChange={(event) => setName(event.target.value)}
            />
            {issueMessage ? (
              <p id="tag-editor-name-error" className="text-xs text-destructive" role="alert">
                {issueMessage}
              </p>
            ) : (
              <p className="text-xs text-muted-foreground">1–64 bytes. Spaces inside the name are fine.</p>
            )}
          </div>
          <div className="grid gap-1.5">
            <span id="tag-editor-color-label" className="text-sm font-medium">
              Color <span className="font-normal text-muted-foreground">(optional)</span>
            </span>
            <TagColorPicker value={color} previewName={name} disabled={busy} onChange={setColor} />
          </div>
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={!canSubmit}>
              {busy ? "Saving…" : mode === "edit" ? "Save changes" : "Create tag"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
