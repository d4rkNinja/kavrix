import { useEffect, useMemo, useState } from "react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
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
import { Checkbox } from "@/components/ui/checkbox"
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
import { Textarea } from "@/components/ui/textarea"
import { createTauriOrganizationService } from "@/features/organization"
import { FolderPicker } from "@/features/organization/components/FolderPicker"
import { TagPicker } from "@/features/organization/components/TagPicker"
import type { NoteEditorValue, NoteMetadata, NoteService } from "../contracts"
import { MarkdownPreview } from "./MarkdownPreview"

export function NoteEditorDialog({
  open,
  service,
  existing,
  initialContent,
  credential,
  onClose,
  onSaved,
}: {
  open: boolean
  service: NoteService
  existing?: NoteMetadata | null
  initialContent?: string
  credential?: { id: string } | { name: string }
  onClose(): void
  onSaved(): void
}) {
  const [title, setTitle] = useState("")
  const [content, setContent] = useState("")
  const [format, setFormat] = useState<"plain" | "markdown">("plain")
  const [sensitive, setSensitive] = useState(true)
  const [folder, setFolder] = useState("")
  const organizationService = useMemo(() => createTauriOrganizationService(), [])
  const [tags, setTags] = useState<string[]>([])
  const [pinned, setPinned] = useState(false)
  const [preview, setPreview] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [downgradePending, setDowngradePending] = useState(false)
  const [confirmDiscard, setConfirmDiscard] = useState(false)

  useEffect(() => {
    if (!open) return
    setTitle(existing?.title ?? "")
    setContent(initialContent ?? "")
    setFormat(existing?.format === "markdown" ? "markdown" : "plain")
    setSensitive(existing?.sensitivity !== "standard")
    setFolder(existing?.folderId ?? "")
    setTags(existing?.tags ?? [])
    setPinned(existing?.pinned ?? false)
    setPreview(false)
    setError(null)
    setDowngradePending(false)
  }, [open, existing, initialContent])

  /*
   * Plaintext lifecycle: the draft is dropped from React state on every close
   * path (cancel, save, overlay dismiss) rather than remaining referable in
   * the mounted component tree. This is reference dropping, not memory
   * erasure — JavaScript provides no zeroization — but it minimizes how long
   * plaintext stays reachable in hook state and devtools inspection.
   */
  useEffect(() => {
    if (open) return
    setContent("")
    setPreview(false)
    setDowngradePending(false)
    setConfirmDiscard(false)
  }, [open])

  const baseline = useMemo(
    () => ({
      title: existing?.title ?? "",
      content: initialContent ?? "",
      format: existing?.format === "markdown" ? ("markdown" as const) : ("plain" as const),
      sensitive: existing?.sensitivity !== "standard",
      folder: existing?.folderId ?? "",
      tags: existing?.tags ?? [],
      pinned: existing?.pinned ?? false,
    }),
    [existing, initialContent],
  )
  const dirty =
    open &&
    (title !== baseline.title ||
      content !== baseline.content ||
      format !== baseline.format ||
      sensitive !== baseline.sensitive ||
      folder !== baseline.folder ||
      tags.join("\u0000") !== baseline.tags.join("\u0000") ||
      pinned !== baseline.pinned)

  function requestClose() {
    if (dirty) {
      setConfirmDiscard(true)
      return
    }
    onClose()
  }

  async function save() {
    if (busy) return
    /*
     * Sensitivity downgrade is a distinct authorization decision: unchecking
     * the sensitive box must not silently self-confirm. The operator sees the
     * consequences and must explicitly approve before the engine receives
     * confirmSensitivityDowngrade.
     */
    if (existing?.sensitivity === "sensitive" && !sensitive && !downgradePending) {
      setDowngradePending(true)
      return
    }
    setBusy(true)
    setError(null)
    const tagList = tags.slice(0, 100)
    const value: NoteEditorValue = {
      title: title.trim(),
      content,
      format,
      sensitivity: sensitive ? "sensitive" : "standard",
      ...(folder ? { folder } : {}),
      tags: tagList,
      pinned,
      ...(credential ? { credential } : {}),
    }
    try {
      if (existing) {
        await service.update({
          reference: existing.id,
          ...(credential ? { credential } : {}),
          expectedRevision: existing.revision,
          title: value.title,
          content,
          format,
          sensitivity: value.sensitivity,
          // Attached notes inherit folder/tags from their credential in the
          // shared engine; sending any folder/tag patch for them is rejected,
          // so those fields are omitted entirely for attached edits.
          ...(credential
            ? {}
            : {
                ...(folder ? { folder } : { clearFolder: true }),
                tags: tagList,
              }),
          pinned,
          confirmSensitivityDowngrade: existing.sensitivity === "sensitive" && !sensitive,
        })
      } else {
        await service.create(value)
      }
      onClose()
      onSaved()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The note could not be saved.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!next) requestClose() }}>
      <DialogContent size="2xl" className="dialog-frame">
        <DialogHeader>
          <DialogTitle>{existing ? "Edit secure note" : "New secure note"}</DialogTitle>
          <DialogDescription>
            Content is encrypted in the vault. Drafts are held only in memory and are never written to browser storage.
          </DialogDescription>
        </DialogHeader>
        <div className="dialog-scroll grid gap-3 pr-1">
          <div className="grid gap-1.5">
            <Label htmlFor="note-title">Title</Label>
            <Input id="note-title" value={title} maxLength={256} onChange={(event) => setTitle(event.target.value)} autoFocus />
          </div>
          <div className="grid gap-1.5">
            <div className="flex items-center justify-between">
              <Label htmlFor="note-content">Content</Label>
              {format === "markdown" ? <Button type="button" variant="ghost" size="sm" onClick={() => setPreview((value) => !value)}>{preview ? "Edit" : "Preview"}</Button> : null}
            </div>
            {preview ? (
              <div className="min-h-40 rounded-lg border p-3"><MarkdownPreview content={content} /></div>
            ) : (
              <Textarea id="note-content" value={content} maxLength={1_048_576} className="min-h-48 font-mono text-sm" onChange={(event) => setContent(event.target.value)} />
            )}
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor="note-format">Format</Label>
              <Select value={format} onValueChange={(next) => { if (next === "plain" || next === "markdown") setFormat(next) }}>
                <SelectTrigger id="note-format">
                  <SelectValue>{format === "markdown" ? "Markdown" : "Plain text"}</SelectValue>
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="plain">Plain text</SelectItem>
                  <SelectItem value="markdown">Markdown</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="note-folder">Folder</Label>
              <FolderPicker id="note-folder" service={organizationService} value={folder} onChange={setFolder} disabled={Boolean(credential)} />
            </div>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="note-tags">Tags</Label>
            <TagPicker id="note-tags" service={organizationService} selected={tags} onChange={setTags} disabled={Boolean(credential)} />
          </div>
          <div className="flex flex-wrap gap-3">
            <div className="flex items-center gap-2 text-sm">
              <Checkbox id="note-sensitive" checked={sensitive} onCheckedChange={(value) => setSensitive(value === true)} />
              <Label htmlFor="note-sensitive" className="font-normal">Sensitive content</Label>
            </div>
            <div className="flex items-center gap-2 text-sm">
              <Checkbox id="note-pinned" checked={pinned} onCheckedChange={(value) => setPinned(value === true)} />
              <Label htmlFor="note-pinned" className="font-normal">Pinned</Label>
            </div>
          </div>
          {credential ? <p className="text-xs text-muted-foreground">Credential-attached notes inherit folder and tag organization from their credential.</p> : null}
          {downgradePending ? (
            <Alert variant="destructive">
              <AlertTitle>Remove sensitive protection?</AlertTitle>
              <AlertDescription>
                Downgrading this note to standard removes the confirmation gate from future reveal and copy operations.
                Anyone with vault access will be able to read it without additional authorization.
              </AlertDescription>
              <div className="mt-2 flex gap-2">
                <Button type="button" variant="outline" size="sm" onClick={() => { setDowngradePending(false); setSensitive(true) }}>Keep sensitive</Button>
                <Button type="button" variant="destructive" size="sm" onClick={() => void save()}>Confirm downgrade</Button>
              </div>
            </Alert>
          ) : null}
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={requestClose}>Cancel</Button>
          <Button type="button" disabled={!title.trim() || !content || busy} onClick={() => void save()}>Save note</Button>
        </DialogFooter>
      </DialogContent>
      <AlertDialog open={confirmDiscard} onOpenChange={setConfirmDiscard}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Discard note draft?</AlertDialogTitle>
            <AlertDialogDescription>
              The title, content, and organization changes you typed are held only in memory and will be discarded.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep editing</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                setConfirmDiscard(false)
                onClose()
              }}
            >
              Discard draft
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Dialog>
  )
}
