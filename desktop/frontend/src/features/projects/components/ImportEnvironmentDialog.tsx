import { useMemo, useRef, useState } from "react"
import { Check, FileText, Lock, TriangleAlert, Upload } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogScroll,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { toast } from "@/components/ui/toast"
import { cn } from "@/lib/utils"
import type { ConflictStrategy, ImportPreview, ImportReceipt, ProjectsService } from "../service"

const STEPS = ["Source", "Review", "Apply"] as const

/** 1 MiB, mirroring the engine's parsed-content bound. */
const MAX_CONTENT_BYTES = 1_048_576

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`
}

/** Engine parse errors read `line {n}: message`; surface the line as a chip. */
function errorLine(error: string): { line: string | null; message: string } {
  const match = /^line (\d+):\s*(.*)$/.exec(error)
  return match ? { line: match[1], message: match[2] } : { line: null, message: error }
}

function proposedOperation(
  conflict: boolean,
  checked: boolean,
  strategy: ConflictStrategy,
): string {
  if (!checked) return "Not imported"
  if (!conflict) return "Add"
  return strategy === "replace" ? "Replace" : strategy === "skip" ? "Skip" : "Reject import"
}

/**
 * Three-step selective .env import. Rust parses and validates the content
 * with the same strict parser used at runtime — this dialog only collects
 * text (native picker, drag-and-drop, or paste), shows the authoritative
 * engine preview, and imports the rows the user chose. The conflict
 * strategy is decided in Review and applies only to selected rows that
 * already exist; unselected conflicts never abort the import. Before
 * applying, the preview is revalidated against the engine so a changed
 * file or environment cannot be imported from a stale review. Imported
 * values are never rendered here (the preview carries none) and the
 * plaintext lives only in memory, cleared on close and after a
 * successful import.
 */
export function ImportEnvironmentDialog({
  open,
  project,
  environment,
  service,
  onOpenChange,
  onImported,
}: {
  open: boolean
  project: string
  environment: string
  service: ProjectsService
  onOpenChange: (open: boolean) => void
  onImported: () => void
}) {
  const [step, setStep] = useState(0)
  const [content, setContent] = useState("")
  const [strategy, setStrategy] = useState<ConflictStrategy>("skip")
  const [preview, setPreview] = useState<ImportPreview | null>(null)
  const [receipt, setReceipt] = useState<ImportReceipt | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [fileName, setFileName] = useState<string | null>(null)
  const [fileBytes, setFileBytes] = useState<number | null>(null)
  const [dragging, setDragging] = useState(false)
  const fileInput = useRef<HTMLInputElement>(null)
  const contentRef = useRef<HTMLTextAreaElement>(null)
  const gutterRef = useRef<HTMLPreElement>(null)

  const lineNumbers = useMemo(() => {
    const count = content.split("\n").length
    return Array.from({ length: count }, (_, index) => String(index + 1)).join("\n")
  }, [content])

  function syncGutterScroll() {
    const area = contentRef.current
    const gutter = gutterRef.current
    if (area && gutter) gutter.scrollTop = area.scrollTop
  }

  function reset() {
    setStep(0)
    setContent("")
    setStrategy("skip")
    setPreview(null)
    setReceipt(null)
    setBusy(false)
    setError(null)
    setSelected(new Set())
    setFileName(null)
    setFileBytes(null)
    setDragging(false)
  }

  async function readFile(file: File | undefined) {
    if (!file) return
    try {
      const text = await file.text()
      const bytes = new TextEncoder().encode(text).length
      if (bytes > MAX_CONTENT_BYTES) {
        setError("The file exceeds the 1 MiB import limit.")
        return
      }
      setContent(text)
      setFileName(file.name)
      setFileBytes(bytes)
      setError(null)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The file could not be read.")
    }
  }

  function onDrop(event: React.DragEvent) {
    event.preventDefault()
    setDragging(false)
    void readFile(event.dataTransfer.files?.[0])
  }

  async function loadPreview() {
    if (!content.trim()) {
      setError("Paste or choose a .env file first.")
      return
    }
    setBusy(true)
    setError(null)
    try {
      const result = await service.importPreview(project, environment, content, strategy)
      setPreview(result)
      // Default selection: every new name; conflicts stay unselected until
      // the user opts in (strategy then decides skip/replace/reject).
      setSelected(
        new Set(
          result.variables
            .filter((variable) => !variable.conflict)
            .map((variable) => variable.name),
        ),
      )
      setStep(1)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The preview failed.")
    } finally {
      setBusy(false)
    }
  }

  /**
   * Revalidate immediately before applying: the reviewed preview is only
   * trustworthy for the exact content and environment state it described.
   * If either changed, refuse to import from the stale review and show
   * the fresh preview instead.
   */
  async function applyImport() {
    if (!preview?.valid || selected.size === 0) return
    setBusy(true)
    setError(null)
    try {
      const fresh = await service.importPreview(project, environment, content, strategy)
      const shape = (rows: ImportPreview["variables"]) =>
        rows.map((variable) => `${variable.name}\u0000${variable.conflict ? "1" : "0"}`).join("\n")
      const selectionStillKnown =
        fresh.valid && [...selected].every((name) => fresh.variables.some((v) => v.name === name))
      if (!fresh.valid || shape(fresh.variables) !== shape(preview.variables) || !selectionStillKnown) {
        setPreview(fresh)
        setSelected(
          new Set(
            [...selected].filter((name) =>
              fresh.variables.some((variable) => variable.name === name && !variable.conflict),
            ),
          ),
        )
        setError(
          "The preview changed since you reviewed it — the file or this environment changed. Review the updated results before importing.",
        )
        return
      }
      const result = await service.importEnvironmentSelected(
        project,
        environment,
        content,
        [...selected],
        strategy,
      )
      setReceipt(result)
      setStep(2)
      // Plaintext has served its purpose; drop it from memory now.
      setContent("")
      setFileName(null)
      setFileBytes(null)
      toast.add({
        title: `Imported ${result.added + result.updated} variable${result.added + result.updated === 1 ? "" : "s"}.`,
        description: `${result.added} added · ${result.updated} updated · ${result.skipped} skipped`,
      })
      onImported()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The import failed.")
    } finally {
      setBusy(false)
    }
  }

  function requestClose() {
    if (busy) return
    reset()
    onOpenChange(false)
  }

  const selectedConflicts = useMemo(
    () =>
      (preview?.variables ?? []).filter(
        (variable) => variable.conflict && selected.has(variable.name),
      ).length,
    [preview, selected],
  )
  const allSelected = (preview?.variables.length ?? 0) > 0 &&
    preview!.variables.every((variable) => selected.has(variable.name))
  const someSelected = (preview?.variables ?? []).some((variable) =>
    selected.has(variable.name),
  )
  const rejectWouldAbort = strategy === "reject" && selectedConflicts > 0
  const emptyCount = (preview?.variables ?? []).filter((variable) => variable.empty).length

  function toggleRow(name: string, checked: boolean) {
    setSelected((current) => {
      const next = new Set(current)
      if (checked) next.add(name)
      else next.delete(name)
      return next
    })
  }

  function toggleAll(checked: boolean) {
    if (!preview) return
    setSelected(
      checked ? new Set(preview.variables.map((variable) => variable.name)) : new Set(),
    )
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) requestClose()
      }}
    >
      <DialogContent size="2xl" framed>
        <DialogHeader>
          <DialogTitle>Import .env into {environment}</DialogTitle>
          <DialogDescription>
            Destination: {project} / {environment}. Rust parses the content with the strict runtime
            parser — interpolation is rejected, never executed, and your original file is never modified
            or deleted. Choose which rows to import in Review.
          </DialogDescription>
        </DialogHeader>
        <DialogScroll >
        <div className="grid gap-4">
        <ol className="flex items-center gap-2 text-xs" aria-label="Import steps">
          {STEPS.map((label, index) => (
            <li
              key={label}
              aria-current={index === step ? "step" : undefined}
              className={cn(
                "flex items-center gap-1.5 rounded-full border px-2.5 py-1",
                index === step
                  ? "border-primary/30 bg-primary text-primary-foreground"
                  : index < step
                    ? "border-border bg-secondary text-secondary-foreground"
                    : "text-muted-foreground",
              )}
            >
              <span className="flex size-4 items-center justify-center rounded-full border text-xs">
                {index < step ? <Check className="size-3" /> : index + 1}
              </span>
              {label}
            </li>
          ))}
        </ol>

        {step === 0 ? (
          <div
            className={cn("grid gap-3", dragging && "rounded-lg outline-2 outline-dashed outline-primary/50 outline-offset-4")}
            onDragOver={(event) => {
              event.preventDefault()
              setDragging(true)
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
          >
            <div className="flex flex-wrap items-center gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => fileInput.current?.click()}>
                <Upload /> Choose .env file
              </Button>
              <input
                ref={fileInput}
                type="file"
                accept=".env,text/plain"
                aria-label="Choose .env file"
                className="sr-only"
                onChange={(event) => void readFile(event.target.files?.[0])}
              />
              <span className="text-xs text-muted-foreground">
                or drop a file here, or paste the contents below
              </span>
              {fileName ? (
                <span className="text-xs text-muted-foreground">
                  {fileName}
                  {fileBytes !== null ? ` · ${formatBytes(fileBytes)}` : ""}
                </span>
              ) : null}
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="import-content">.env content</Label>
              <div className="flex overflow-hidden rounded-lg border bg-background focus-within:ring-2 focus-within:ring-ring/50">
                <pre
                  ref={gutterRef}
                  aria-hidden="true"
                  className="max-h-48 w-10 shrink-0 overflow-hidden border-r bg-muted/40 py-2 pr-2 text-right font-mono text-xs leading-5 text-muted-foreground select-none"
                >
                  {lineNumbers}
                </pre>
                <Textarea
                  ref={contentRef}
                  id="import-content"
                  className="max-h-48 min-h-48 flex-1 resize-none border-0 font-mono text-xs leading-5 shadow-none focus-visible:ring-0"
                  spellCheck={false}
                  placeholder={"API_URL=https://example.test\nAPI_TOKEN=…"}
                  value={content}
                  onChange={(event) => {
                    setContent(event.target.value)
                    setFileName(null)
                    setFileBytes(null)
                  }}
                  onScroll={syncGutterScroll}
                />
              </div>
              <p className="text-xs text-muted-foreground">
                The engine parser is authoritative: quoted values, comments, empty values, and multiline
                values are supported; interpolation and shell syntax are rejected. Values stay in memory
                only and are cleared when this dialog closes.
              </p>
            </div>
            {error ? (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}
          </div>
        ) : null}

        {step === 1 && preview ? (
          <div className="grid gap-3">
            <div className="flex flex-wrap gap-2 text-xs">
              <Badge variant={preview.valid ? "secondary" : "destructive"}>
                {preview.valid ? "Valid" : "Invalid"}
              </Badge>
              <Badge variant="outline">{preview.total} parsed</Badge>
              <Badge variant="outline">{preview.newCount} new</Badge>
              <Badge variant="outline">{preview.existingCount} existing</Badge>
              <Badge variant={preview.conflictCount > 0 ? "destructive" : "outline"}>
                {preview.conflictCount} conflicts
              </Badge>
              {emptyCount > 0 ? <Badge variant="outline">{emptyCount} empty</Badge> : null}
              <span className="self-center text-muted-foreground">
                {selected.size} of {preview.variables.length} selected
                {selectedConflicts > 0
                  ? ` · ${selectedConflicts} selected conflict${selectedConflicts === 1 ? "" : "s"} will ${
                      strategy === "reject"
                        ? "reject the import"
                        : strategy === "skip"
                          ? "be skipped"
                          : "be replaced"
                    }`
                  : ""}
              </span>
            </div>
            {preview.errors.length > 0 ? (
              <div className="rounded-lg border border-destructive/30 bg-destructive/10 p-2 text-xs text-destructive">
                <p className="mb-1 flex items-center gap-1 font-medium">
                  <TriangleAlert className="size-3.5" /> The file was rejected before any row was parsed
                </p>
                <ul className="grid gap-1">
                  {preview.errors.map((item, index) => {
                    const { line, message } = errorLine(item)
                    return (
                      <li key={`${index}-${item}`} className="flex flex-wrap items-center gap-1.5">
                        {line ? (
                          <Badge variant="destructive" className="font-mono">
                            Line {line}
                          </Badge>
                        ) : null}
                        <span className="font-mono break-all">{message}</span>
                      </li>
                    )
                  })}
                </ul>
                <p className="mt-1">Fix the source and preview again; nothing was imported.</p>
              </div>
            ) : null}
            <div className="grid gap-1.5 sm:max-w-72">
              <Label htmlFor="import-strategy">Selected conflicts</Label>
              <Select value={strategy} onValueChange={(value) => setStrategy(value as ConflictStrategy)}>
                <SelectTrigger id="import-strategy" className="w-full">
                  <SelectValue>{strategy === "reject" ? "Reject the import" : strategy === "skip" ? "Skip existing names" : "Replace existing values"}</SelectValue>
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="reject">Reject the import</SelectItem>
                  <SelectItem value="skip">Skip existing names</SelectItem>
                  <SelectItem value="replace">Replace existing values</SelectItem>
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">
                Applies only to selected rows whose name already exists in {environment}. Unselected rows are
                never imported and never block the import.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
              <div className="flex-1" />
              <Button
                type="button"
                variant="ghost"
                size="xs"
                disabled={busy || !preview.valid}
                onClick={() =>
                  setSelected(
                    new Set(
                      preview.variables
                        .filter((variable) => !variable.conflict)
                        .map((variable) => variable.name),
                    ),
                  )
                }
              >
                Select new only
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="xs"
                disabled={busy || !preview.valid}
                onClick={() => setSelected(new Set())}
              >
                Clear selection
              </Button>
            </div>
            <div className="max-h-64 overflow-y-auto overflow-x-clip rounded-lg border text-xs">
              <Table>
                <TableHeader className="sticky top-0 bg-muted">
                  <TableRow>
                    <TableHead className="w-8">
                      <Checkbox
                        aria-label="Select all parsed variables"
                        checked={allSelected}
                        indeterminate={someSelected && !allSelected}
                        disabled={busy || !preview.valid}
                        onCheckedChange={(checked) => toggleAll(checked === true)}
                      />
                    </TableHead>
                    <TableHead>Name</TableHead>
                    <TableHead>Value</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Proposed operation</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {preview.variables.map((variable) => {
                    const checked = selected.has(variable.name)
                    return (
                      <TableRow key={variable.name} data-state={checked ? "selected" : undefined}>
                        <TableCell>
                          <Checkbox
                            aria-label={`Import ${variable.name}`}
                            checked={checked}
                            disabled={busy || !preview.valid}
                            onCheckedChange={(next) => toggleRow(variable.name, next === true)}
                          />
                        </TableCell>
                        <TableCell className="font-mono">{variable.name}</TableCell>
                        <TableCell>
                          {variable.empty ? (
                            <span className="text-muted-foreground">Empty value</span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-muted-foreground">
                              <Lock className="size-3" aria-hidden="true" />
                              ••••••••
                              <span className="sr-only">value hidden</span>
                            </span>
                          )}
                        </TableCell>
                        <TableCell>{variable.conflict ? "Already exists" : "New"}</TableCell>
                        <TableCell>
                          {proposedOperation(variable.conflict, checked, strategy)}
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
            {rejectWouldAbort ? (
              <p className="text-xs text-destructive" role="alert">
                The reject strategy aborts the whole import while a selected name already exists. Choose
                skip or replace, or deselect the conflicting rows.
              </p>
            ) : null}
            {error ? (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}
          </div>
        ) : null}

        {step === 2 && receipt ? (
          <div className="grid gap-2 rounded-lg border p-3 text-sm">
            <p className="font-medium">Import complete</p>
            <p className="text-muted-foreground">
              {receipt.added} added · {receipt.updated} updated · {receipt.skipped} skipped
            </p>
            <p className="text-xs text-muted-foreground">
              Environment revision {receipt.environmentRevision ?? "updated"}
              {receipt.vaultRevision !== undefined ? ` · vault revision ${receipt.vaultRevision}` : ""}
            </p>
            {error ? (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}
          </div>
        ) : null}
        </div>
        </DialogScroll>

        <DialogFooter>
          {step === 0 ? (
            <>
              <Button type="button" variant="outline" disabled={busy} onClick={requestClose}>
                Cancel
              </Button>
              <Button type="button" disabled={busy} onClick={() => void loadPreview()}>
                <FileText /> Preview
              </Button>
            </>
          ) : step === 1 ? (
            <>
              <Button type="button" variant="outline" onClick={() => setStep(0)}>
                Back
              </Button>
              <Button
                type="button"
                disabled={busy || !preview?.valid || selected.size === 0 || rejectWouldAbort}
                onClick={() => void applyImport()}
              >
                {busy
                  ? "Importing…"
                  : `Import ${selected.size} selected variable${selected.size === 1 ? "" : "s"}`}
              </Button>
            </>
          ) : (
            <Button type="button" onClick={requestClose}>
              Done
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
