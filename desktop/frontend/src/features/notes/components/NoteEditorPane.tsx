import {
  forwardRef,
  useCallback,
  useEffect,
  useImperativeHandle,
  useMemo,
  useRef,
  useState,
} from "react"
import {
  Bold,
  ChevronDown,
  ChevronUp,
  Code2,
  Columns2,
  Eye,
  FileText,
  Heading1,
  Heading2,
  Heading3,
  Italic,
  Link2,
  List,
  ListChecks,
  ListOrdered,
  Minus,
  PencilLine,
  Pin,
  PinOff,
  Quote,
  Redo2,
  Search,
  SquareCode,
  Strikethrough,
  Table2,
  Undo2,
  X,
} from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Kbd } from "@/components/ui/kbd"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { createTauriOrganizationService } from "@/features/organization"
import { FolderPicker } from "@/features/organization/components/FolderPicker"
import { TagPicker } from "@/features/organization/components/TagPicker"
import { cn } from "@/lib/utils"
import type { NoteEditorValue, NoteMetadata, NoteMutationReceipt, NoteService } from "../contracts"
import { NOTE_TEMPLATES } from "../templates"
import { MarkdownPreview } from "./MarkdownPreview"

export interface NoteEditorPaneHandle {
  /** Persists the current draft. Resolves true only after the engine confirms. */
  save(): Promise<boolean>
  isDirty(): boolean
}

type ViewMode = "edit" | "preview" | "split"
type SavePhase = "idle" | "dirty" | "saving" | "saved" | "failed"

interface Snapshot {
  value: string
  start: number
  end: number
}

const PLACEHOLDERS: Record<string, string> = {
  bold: "bold text",
  italic: "italic text",
  strike: "struck text",
  code: "code",
  link: "link text",
}

function wordCount(value: string): number {
  const trimmed = value.trim()
  return trimmed === "" ? 0 : trimmed.split(/\s+/).length
}

export const NoteEditorPane = forwardRef<
  NoteEditorPaneHandle,
  {
    service: NoteService
    existing: NoteMetadata | null
    initialContent: string
    credential?: { id: string } | { name: string }
    initialFolderId?: string
    autoFocusTitle?: boolean
    onSaved(receipt: NoteMutationReceipt): void
    onDirtyChange?(dirty: boolean): void
    /** Fired when the operator explicitly closes/discards via the pane close control. */
    onDiscard?(): void
  }
>(function NoteEditorPane(
  { service, existing, initialContent, credential, initialFolderId, autoFocusTitle, onSaved, onDirtyChange, onDiscard },
  ref,
) {
  const organizationService = useMemo(() => createTauriOrganizationService(), [])
  const [title, setTitle] = useState(existing?.title ?? "")
  const [content, setContent] = useState(initialContent)
  const [format, setFormat] = useState<"plain" | "markdown">(existing?.format === "markdown" ? "markdown" : "plain")
  const [sensitive, setSensitive] = useState(existing?.sensitivity !== "standard")
  const [folder, setFolder] = useState(existing?.folderId ?? initialFolderId ?? "")
  const [tags, setTags] = useState<string[]>(existing?.tags ?? [])
  const [pinned, setPinned] = useState(existing?.pinned ?? false)
  const [templateId, setTemplateId] = useState("blank")
  const [templateReplacePending, setTemplateReplacePending] = useState(false)
  const [viewMode, setViewMode] = useState<ViewMode>("edit")
  const [showFind, setShowFind] = useState(false)
  const [findQuery, setFindQuery] = useState("")
  const [findStatus, setFindStatus] = useState("")
  const [showProperties, setShowProperties] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [downgradePending, setDowngradePending] = useState(false)
  const [phase, setPhase] = useState<SavePhase>("idle")

  const textareaRef = useRef<HTMLTextAreaElement | null>(null)
  const findInputRef = useRef<HTMLInputElement | null>(null)
  const undoStack = useRef<Snapshot[]>([])
  const redoStack = useRef<Snapshot[]>([])
  const savedSelection = useRef<{ start: number; end: number } | null>(null)
  const isNew = existing === null
  const isMarkdown = format === "markdown"

  const baseline = useMemo(
    () => ({
      title: existing?.title ?? "",
      content: initialContent,
      format: existing?.format === "markdown" ? ("markdown" as const) : ("plain" as const),
      sensitive: existing?.sensitivity !== "standard",
      folder: existing?.folderId ?? initialFolderId ?? "",
      tags: existing?.tags ?? [],
      pinned: existing?.pinned ?? false,
    }),
    [existing, initialContent, initialFolderId],
  )
  const dirty =
    title !== baseline.title ||
    content !== baseline.content ||
    format !== baseline.format ||
    sensitive !== baseline.sensitive ||
    folder !== baseline.folder ||
    tags.join("\u0000") !== baseline.tags.join("\u0000") ||
    pinned !== baseline.pinned

  // Latest-ref callback so parent inline handlers do not churn the effect.
  const dirtyCallback = useRef(onDirtyChange)
  useEffect(() => {
    dirtyCallback.current = onDirtyChange
  }, [onDirtyChange])

  useEffect(() => {
    dirtyCallback.current?.(dirty)
    setPhase((current) => {
      if (current === "saving") return current
      return dirty ? "dirty" : "saved"
    })
  }, [dirty])

  useEffect(
    () => () => {
      dirtyCallback.current?.(false)
    },
    [],
  )

  useImperativeHandle(ref, () => ({
    save: () => persist(false),
    isDirty: () => dirty,
  }))

  const snapshotNow = useCallback((): Snapshot => {
    const node = textareaRef.current
    return {
      value: content,
      start: node?.selectionStart ?? 0,
      end: node?.selectionEnd ?? 0,
    }
  }, [content])

  /** Applies a programmatic edit, recording the prior state for undo. */
  const applyEdit = useCallback(
    (nextValue: string, nextStart: number, nextEnd = nextStart) => {
      undoStack.current.push(snapshotNow())
      if (undoStack.current.length > 100) undoStack.current.shift()
      redoStack.current = []
      setContent(nextValue)
      savedSelection.current = { start: nextStart, end: nextEnd }
      requestAnimationFrame(() => {
        const node = textareaRef.current
        if (!node) return
        node.focus()
        node.setSelectionRange(nextStart, nextEnd)
      })
    },
    [snapshotNow],
  )

  const restoreSnapshot = useCallback((snapshot: Snapshot) => {
    setContent(snapshot.value)
    savedSelection.current = { start: snapshot.start, end: snapshot.end }
    requestAnimationFrame(() => {
      const node = textareaRef.current
      if (!node) return
      node.focus()
      node.setSelectionRange(snapshot.start, snapshot.end)
    })
  }, [])

  const undo = useCallback(() => {
    const previous = undoStack.current.pop()
    if (previous) {
      redoStack.current.push(snapshotNow())
      restoreSnapshot(previous)
      return
    }
    // Best-effort native undo for plain typing bursts (no stack entry was
    // recorded). Chromium textareas support this; failure is a no-op.
    try {
      document.execCommand("undo")
    } catch {
      // Native undo unavailable; the editor simply keeps the current text.
    }
  }, [restoreSnapshot, snapshotNow])

  const redo = useCallback(() => {
    const next = redoStack.current.pop()
    if (next) {
      undoStack.current.push(snapshotNow())
      restoreSnapshot(next)
      return
    }
    try {
      document.execCommand("redo")
    } catch {
      // See undo().
    }
  }, [restoreSnapshot, snapshotNow])

  function selection(): { start: number; end: number; selected: string } {
    const node = textareaRef.current
    const start = node?.selectionStart ?? content.length
    const end = node?.selectionEnd ?? start
    return { start, end, selected: content.slice(start, end) }
  }

  function wrapSelection(before: string, after: string, placeholderKey: string) {
    const { start, end, selected } = selection()
    const text = selected || PLACEHOLDERS[placeholderKey] || "text"
    const next = content.slice(0, start) + before + text + after + content.slice(end)
    applyEdit(next, start + before.length, start + before.length + text.length)
  }

  function prefixLines(prefix: string | ((line: string, index: number) => string)) {
    const { start, end } = selection()
    const lineStart = content.lastIndexOf("\n", Math.max(0, start - 1)) + 1
    const lineEnd = end === start ? content.indexOf("\n", start) : content.indexOf("\n", end)
    const blockEnd = lineEnd === -1 ? content.length : lineEnd
    const block = content.slice(lineStart, blockEnd)
    const lines = block.split("\n")
    const transformed = lines
      .map((line, i) => {
        const marker = typeof prefix === "function" ? prefix(line, i) : prefix
        return line.trim() === "" ? line : marker + line
      })
      .join("\n")
    const next = content.slice(0, lineStart) + transformed + content.slice(blockEnd)
    applyEdit(next, lineStart, lineStart + transformed.length)
  }

  function insertAtCursor(insert: string, selectLength = 0) {
    const { start, end } = selection()
    const next = content.slice(0, start) + insert + content.slice(end)
    applyEdit(next, start + insert.length - selectLength, start + insert.length)
  }

  function applyHeading(level: 1 | 2 | 3) {
    const { start } = selection()
    const lineStart = content.lastIndexOf("\n", Math.max(0, start - 1)) + 1
    const lineEndIdx = content.indexOf("\n", lineStart)
    const lineEnd = lineEndIdx === -1 ? content.length : lineEndIdx
    const line = content.slice(lineStart, lineEnd).replace(/^#{1,6}\s+/, "")
    const marker = `${"#".repeat(level)} `
    const next = content.slice(0, lineStart) + marker + line + content.slice(lineEnd)
    applyEdit(next, lineStart + marker.length, lineStart + marker.length + line.length)
  }

  function applyLink() {
    const { start, selected } = selection()
    const label = selected || PLACEHOLDERS.link
    const insert = `[${label}](https://)`
    const next = content.slice(0, start) + insert + content.slice(start + selected.length)
    const urlStart = start + label.length + 3
    applyEdit(next, urlStart, urlStart + 8)
  }

  function currentLineRange(): { lineStart: number; lineEnd: number; line: string } {
    const { start } = selection()
    const lineStart = content.lastIndexOf("\n", Math.max(0, start - 1)) + 1
    const idx = content.indexOf("\n", start)
    const lineEnd = idx === -1 ? content.length : idx
    return { lineStart, lineEnd, line: content.slice(lineStart, lineEnd) }
  }

  function handleTextareaKeyDown(event: React.KeyboardEvent<HTMLTextAreaElement>) {
    const mod = event.ctrlKey || event.metaKey
    if (mod && event.key.toLowerCase() === "s") {
      event.preventDefault()
      void persist(false)
      return
    }
    if (mod && event.key.toLowerCase() === "b") {
      event.preventDefault()
      wrapSelection("**", "**", "bold")
      return
    }
    if (mod && event.key.toLowerCase() === "i") {
      event.preventDefault()
      wrapSelection("*", "*", "italic")
      return
    }
    if (mod && event.key.toLowerCase() === "z" && !event.shiftKey) {
      event.preventDefault()
      undo()
      return
    }
    if ((mod && event.key.toLowerCase() === "y") || (mod && event.shiftKey && event.key.toLowerCase() === "z")) {
      event.preventDefault()
      redo()
      return
    }
    if (event.key === "Tab") {
      event.preventDefault()
      const { start, end, selected } = selection()
      if (selected.includes("\n")) {
        prefixLines("  ")
      } else {
        applyEdit(content.slice(0, start) + "  " + content.slice(end), start + 2)
      }
      return
    }
    if (event.key === "Enter") {
      const { lineStart, lineEnd, line } = currentLineRange()
      const task = /^(\s*)- \[.\]\s+/.exec(line)
      const bullet = /^(\s*)[-*+]\s+/.exec(line)
      const ordered = /^(\s*)(\d+)[.)]\s+/.exec(line)
      const marker = task ?? bullet ?? ordered
      if (marker) {
        const { start } = selection()
        const atEnd = start >= lineEnd
        if (line.trim() === marker[0].trim() && atEnd) {
          // Empty list item: Enter exits the list instead of growing it.
          event.preventDefault()
          applyEdit(content.slice(0, lineStart) + content.slice(lineEnd), lineStart)
          return
        }
        if (atEnd) {
          event.preventDefault()
          const indent = marker[1]
          const nextMarker = task
            ? `${indent}- [ ] `
            : ordered
              ? `${indent}${Number(ordered[2]) + 1}. `
              : `${indent}- `
          applyEdit(content.slice(0, lineEnd) + "\n" + nextMarker + content.slice(lineEnd), lineEnd + 1 + nextMarker.length)
        }
      }
    }
  }

  function runFind(direction: 1 | -1) {
    const query = findQuery
    if (!query) {
      setFindStatus("")
      return
    }
    const node = textareaRef.current
    if (!node) return
    const haystack = content.toLowerCase()
    const needle = query.toLowerCase()
    const from = direction === 1
      ? (node.selectionEnd ?? 0)
      : Math.max(0, (node.selectionStart ?? 0) - 1)
    let found = -1
    if (direction === 1) {
      found = haystack.indexOf(needle, from)
      if (found === -1) found = haystack.indexOf(needle, 0)
    } else {
      found = haystack.lastIndexOf(needle, from)
      if (found === -1) found = haystack.lastIndexOf(needle)
    }
    if (found === -1) {
      setFindStatus(`“${query}” not found`)
      return
    }
    const occurrences = haystack.split(needle).length - 1
    const before = haystack.slice(0, found).split(needle).length - 1
    setFindStatus(`${before + 1} of ${occurrences}`)
    node.focus()
    node.setSelectionRange(found, found + query.length)
    // Scroll the match into view (line-height estimate via scrollTop).
    const lineHeight = 20
    const lineIndex = content.slice(0, found).split("\n").length - 1
    node.scrollTop = Math.max(0, lineIndex * lineHeight - node.clientHeight / 2)
  }

  async function persist(forceDowngradeConfirmed: boolean): Promise<boolean> {
    if (busy) return false
    if (existing?.sensitivity === "sensitive" && !sensitive && !forceDowngradeConfirmed && !downgradePending) {
      setDowngradePending(true)
      return false
    }
    setBusy(true)
    setPhase("saving")
    setError(null)
    const tagList = tags.slice(0, 100)
    try {
      let receipt: NoteMutationReceipt
      if (existing) {
        receipt = await service.update({
          reference: existing.id,
          ...(credential ? { credential } : {}),
          expectedRevision: existing.revision,
          title: title.trim(),
          content,
          format,
          sensitivity: sensitive ? "sensitive" : "standard",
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
        const value: NoteEditorValue = {
          title: title.trim(),
          content,
          format,
          sensitivity: sensitive ? "sensitive" : "standard",
          ...(credential ? {} : folder ? { folder } : {}),
          tags: credential ? [] : tagList,
          pinned,
          ...(credential ? { credential } : {}),
        }
        receipt = await service.create(value)
      }
      setDowngradePending(false)
      setPhase("saved")
      onSaved(receipt)
      return true
    } catch (cause) {
      setPhase("failed")
      setError(cause instanceof Error ? cause.message : "The note could not be saved.")
      return false
    } finally {
      setBusy(false)
    }
  }

  function applyTemplate(templateIdToApply: string) {
    const template = NOTE_TEMPLATES.find((entry) => entry.id === templateIdToApply)
    if (!template) return
    setTemplateId(templateIdToApply)
    if (content !== "" && content !== baseline.content) {
      setTemplateReplacePending(true)
      return
    }
    applyTemplateContent(template.content)
  }

  function applyTemplateContent(templateContent: string) {
    undoStack.current.push(snapshotNow())
    redoStack.current = []
    setContent(templateContent)
    setFormat("markdown")
    savedSelection.current = { start: 0, end: 0 }
    setTemplateReplacePending(false)
  }

  function switchViewMode(next: ViewMode) {
    const node = textareaRef.current
    if (node) {
      savedSelection.current = { start: node.selectionStart ?? 0, end: node.selectionEnd ?? 0 }
    }
    setViewMode(next)
    if (next !== "preview" && savedSelection.current) {
      const { start, end } = savedSelection.current
      requestAnimationFrame(() => {
        const current = textareaRef.current
        if (!current) return
        current.focus()
        try {
          current.setSelectionRange(start, end)
        } catch {
          // Selection beyond a shrunken buffer: leave caret at end.
        }
      })
    }
  }

  const phaseText =
    phase === "saving"
      ? "Saving…"
      : phase === "failed"
        ? "Save failed"
        : dirty
          ? "Unsaved changes"
          : phase === "saved"
            ? "Saved"
            : "No unsaved changes"
  const canSave = Boolean(title.trim() && content) && !busy

  const toolbarButton = (
    label: string,
    icon: React.ReactNode,
    onClick: () => void,
    shortcut?: React.ReactNode,
    disabled = false,
  ) => (
    <Tooltip key={label}>
      <TooltipTrigger
        render={
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            aria-label={label}
            disabled={disabled}
            onClick={onClick}
          />
        }
      >
        {icon}
      </TooltipTrigger>
      <TooltipContent>
        <span>{label}</span>
        {shortcut}
      </TooltipContent>
    </Tooltip>
  )

  return (
    <div className="flex h-full min-h-0 flex-col">
      {/* Header: title + save state + primary actions */}
      <div className="flex flex-wrap items-center gap-2 border-b px-3 py-2">
        <Input
          value={title}
          onChange={(event) => setTitle(event.target.value)}
          maxLength={256}
          placeholder="Note title"
          aria-label="Title"
          autoFocus={autoFocusTitle}
          className="min-w-40 flex-1 border-transparent bg-transparent px-1 text-base font-semibold shadow-none focus-visible:border-input focus-visible:bg-background"
        />
        <span className={cn("text-xs", phase === "failed" ? "text-destructive" : "text-muted-foreground")} role="status">
          {phaseText}
        </span>
        <Button type="button" variant="outline" size="sm" onClick={() => setShowProperties((value) => !value)} aria-pressed={showProperties}>
          Properties
        </Button>
        <Button
          type="button"
          size="sm"
          variant={pinned ? "secondary" : "outline"}
          aria-pressed={pinned}
          onClick={() => setPinned((value) => !value)}
        >
          {pinned ? <PinOff className="size-4" /> : <Pin className="size-4" />}
          {pinned ? "Unpin" : "Pin"}
        </Button>
        <Button type="button" size="sm" disabled={!canSave} onClick={() => void persist(false)}>
          {busy ? "Saving…" : "Save note"}
        </Button>
        {onDiscard ? (
          <Button type="button" variant="ghost" size="sm" onClick={onDiscard}>
            Close
          </Button>
        ) : null}
      </div>

      {/* Formatting toolbar (Markdown only) + view modes */}
      <div className="flex flex-wrap items-center gap-0.5 border-b px-2 py-1">
        {isMarkdown ? (
          <>
            {toolbarButton("Heading 1", <Heading1 className="size-4" />, () => applyHeading(1))}
            {toolbarButton("Heading 2", <Heading2 className="size-4" />, () => applyHeading(2))}
            {toolbarButton("Heading 3", <Heading3 className="size-4" />, () => applyHeading(3))}
            {toolbarButton("Bold", <Bold className="size-4" />, () => wrapSelection("**", "**", "bold"), <Kbd>Ctrl B</Kbd>)}
            {toolbarButton("Italic", <Italic className="size-4" />, () => wrapSelection("*", "*", "italic"), <Kbd>Ctrl I</Kbd>)}
            {toolbarButton("Strikethrough", <Strikethrough className="size-4" />, () => wrapSelection("~~", "~~", "strike"))}
            {toolbarButton("Inline code", <Code2 className="size-4" />, () => wrapSelection("`", "`", "code"))}
            {toolbarButton("Code block", <SquareCode className="size-4" />, () => insertAtCursor("\n```\n\n```\n", 5))}
            {toolbarButton("Bulleted list", <List className="size-4" />, () => prefixLines("- "))}
            {toolbarButton("Numbered list", <ListOrdered className="size-4" />, () => prefixLines((_line, i) => `${i + 1}. `))}
            {toolbarButton("Task list", <ListChecks className="size-4" />, () => prefixLines("- [ ] "))}
            {toolbarButton("Blockquote", <Quote className="size-4" />, () => prefixLines("> "))}
            {toolbarButton("Link", <Link2 className="size-4" />, applyLink)}
            {toolbarButton("Table", <Table2 className="size-4" />, () => insertAtCursor("\n| Column | Column |\n| --- | --- |\n|  |  |\n"))}
            {toolbarButton("Divider", <Minus className="size-4" />, () => insertAtCursor("\n---\n"))}
            <span className="mx-1 h-5 w-px bg-border" aria-hidden="true" />
          </>
        ) : null}
        {toolbarButton("Undo", <Undo2 className="size-4" />, undo, <Kbd>Ctrl Z</Kbd>)}
        {toolbarButton("Redo", <Redo2 className="size-4" />, redo, <Kbd>Ctrl Shift Z</Kbd>)}
        {toolbarButton(
          showFind ? "Close find" : "Find in note",
          <Search className="size-4" />,
          () => {
            setShowFind((value) => !value)
            requestAnimationFrame(() => findInputRef.current?.focus())
          },
        )}
        <div className="ml-auto flex items-center gap-0.5" role="group" aria-label="View mode">
          {toolbarButton("Edit", <PencilLine className="size-4" />, () => switchViewMode("edit"))}
          {isMarkdown ? toolbarButton("Preview", <Eye className="size-4" />, () => switchViewMode("preview")) : null}
          {isMarkdown ? toolbarButton("Split view", <Columns2 className="size-4" />, () => switchViewMode("split")) : null}
          <span className="ml-1 hidden text-xs text-muted-foreground sm:inline" aria-hidden="true">
            {viewMode === "edit" ? "Editing" : viewMode === "preview" ? "Preview" : "Split"}
          </span>
        </div>
      </div>

      {showFind ? (
        <div className="flex flex-wrap items-center gap-2 border-b px-3 py-1.5">
          <div className="relative min-w-44 flex-1 sm:max-w-64">
            <Search className="pointer-events-none absolute left-2 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
            <Input
              ref={findInputRef}
              value={findQuery}
              onChange={(event) => setFindQuery(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") {
                  event.preventDefault()
                  runFind(event.shiftKey ? -1 : 1)
                }
                if (event.key === "Escape") {
                  setShowFind(false)
                  textareaRef.current?.focus()
                }
              }}
              placeholder="Find in note"
              aria-label="Find in note"
              className="pl-8 text-sm"
            />
          </div>
          <span className="text-xs text-muted-foreground" role="status">{findStatus}</span>
          <Button type="button" variant="ghost" size="icon-sm" aria-label="Previous match" onClick={() => runFind(-1)}>
            <ChevronUp className="size-4" />
          </Button>
          <Button type="button" variant="ghost" size="icon-sm" aria-label="Next match" onClick={() => runFind(1)}>
            <ChevronDown className="size-4" />
          </Button>
          <Button type="button" variant="ghost" size="icon-sm" aria-label="Close find" onClick={() => { setShowFind(false); textareaRef.current?.focus() }}>
            <X className="size-4" />
          </Button>
        </div>
      ) : null}

      {error ? (
        <div className="border-b px-3 py-2">
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        </div>
      ) : null}

      {downgradePending ? (
        <div className="border-b px-3 py-2">
          <Alert variant="destructive">
            <AlertTitle>Remove sensitive protection?</AlertTitle>
            <AlertDescription>
              Downgrading this note to standard removes the confirmation gate from future reveal, copy, and edit
              operations. Anyone with vault access will be able to read it without additional authorization.
            </AlertDescription>
            <div className="mt-2 flex gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => { setDowngradePending(false); setSensitive(true) }}>
                Keep sensitive
              </Button>
              <Button type="button" variant="destructive" size="sm" onClick={() => void persist(true)}>
                Confirm downgrade
              </Button>
            </div>
          </Alert>
        </div>
      ) : null}

      {templateReplacePending ? (
        <div className="border-b px-3 py-2">
          <Alert>
            <AlertTitle>Replace current draft with template?</AlertTitle>
            <AlertDescription>
              The template replaces the text currently in the editor. Your typed text will be lost unless you undo.
            </AlertDescription>
            <div className="mt-2 flex gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setTemplateReplacePending(false)}>
                Keep current text
              </Button>
              <Button
                type="button"
                size="sm"
                onClick={() => {
                  const template = NOTE_TEMPLATES.find((entry) => entry.id === templateId)
                  if (template) applyTemplateContent(template.content)
                }}
              >
                Replace with template
              </Button>
            </div>
          </Alert>
        </div>
      ) : null}

      <div className="flex min-h-0 min-w-0 flex-1 flex-col @min-[52rem]:flex-row">
        <div className="flex min-h-[180px] min-w-0 flex-1 flex-col">
          <div className={cn("flex min-h-0 flex-1", viewMode === "split" && "flex-col @min-[45rem]:flex-row")}>
            {viewMode !== "preview" ? (
              <Textarea
                ref={textareaRef}
                value={content}
                onChange={(event) => setContent(event.target.value)}
                onKeyDown={handleTextareaKeyDown}
                maxLength={1_048_576}
                spellCheck={false}
                aria-label="Content"
                placeholder={isMarkdown ? "Write Markdown…" : "Write plain text…"}
                className={cn(
                  "min-h-0 min-w-0 flex-1 resize-none overflow-auto rounded-none border-0 px-4 py-3 font-technical text-sm leading-6 shadow-none field-sizing-fixed focus-visible:ring-2 focus-visible:ring-ring/40 focus-visible:ring-inset",
                  viewMode === "split" && "@min-[45rem]:border-r",
                )}
              />
            ) : null}
            {viewMode !== "edit" ? (
              <div className="min-h-0 flex-1 overflow-auto px-4 py-3" aria-label="Rendered preview">
                {content ? (
                  isMarkdown ? (
                    <MarkdownPreview content={content} />
                  ) : (
                    <pre className="whitespace-pre-wrap break-words text-sm leading-6">{content}</pre>
                  )
                ) : (
                  <p className="text-sm text-muted-foreground">Nothing to preview yet.</p>
                )}
              </div>
            ) : null}
          </div>
          <div className="flex flex-wrap items-center gap-3 border-t px-3 py-1.5 text-xs text-muted-foreground">
            <span>{wordCount(content)} words</span>
            <span>{content.length.toLocaleString()} characters</span>
            <span>{isMarkdown ? "Markdown" : "Plain text"}</span>
            {existing ? <span>Revision {existing.revision}</span> : <span>New note</span>}
            <span className="ml-auto hidden sm:inline">
              Drafts are held only in memory until saved to the encrypted vault.
            </span>
          </div>
        </div>

        {showProperties ? (
          <aside className="max-h-64 shrink-0 overflow-x-clip overflow-y-auto border-t px-3 py-3 @min-[52rem]:max-h-none @min-[52rem]:w-70 @min-[52rem]:border-l @min-[52rem]:border-t-0" aria-label="Note properties">
            <div className="grid gap-3">
              {isNew ? (
                <div className="grid gap-1.5">
                  <Label htmlFor="note-template">Template</Label>
                  <Select value={templateId} onValueChange={(next) => { if (next) applyTemplate(next) }}>
                    <SelectTrigger id="note-template">
                      <SelectValue>{NOTE_TEMPLATES.find((entry) => entry.id === templateId)?.label ?? "Blank note"}</SelectValue>
                    </SelectTrigger>
                    <SelectContent>
                      {NOTE_TEMPLATES.map((template) => (
                        <SelectItem key={template.id} value={template.id}>
                          {template.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <p className="text-xs text-muted-foreground">
                    {NOTE_TEMPLATES.find((entry) => entry.id === templateId)?.description}
                  </p>
                </div>
              ) : null}
              <div className="grid gap-1.5">
                <Label htmlFor="note-format">Format</Label>
                <Select
                  value={format}
                  onValueChange={(next) => {
                    if (next === "plain" || next === "markdown") setFormat(next)
                  }}
                >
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
              <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
                <FileText className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                <span>
                  “Sensitive content” controls the confirmation gate for reveal, copy, and edit. It never changes
                  encryption: every note is stored encrypted in the vault either way.
                </span>
              </p>
              {credential ? (
                <p className="text-xs text-muted-foreground">
                  Credential-attached notes inherit folder and tag organization from their credential.
                </p>
              ) : null}
            </div>
          </aside>
        ) : null}
      </div>
    </div>
  )
})
