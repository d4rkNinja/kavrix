import { useRef, useState } from "react"
import { Check, FileText, TriangleAlert, Upload } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { cn } from "@/lib/utils"
import type { ConflictStrategy, ImportPreview, ImportReceipt, ProjectsService } from "../service"

const STEPS = ["Source", "Review", "Apply"] as const

/**
 * Three-step .env import. Rust parses and validates the content; this dialog
 * only collects text (paste or plain-text file), shows the authoritative
 * preview, and applies the chosen conflict strategy.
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
  const [strategy, setStrategy] = useState<ConflictStrategy>("reject")
  const [preview, setPreview] = useState<ImportPreview | null>(null)
  const [receipt, setReceipt] = useState<ImportReceipt | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const fileInput = useRef<HTMLInputElement>(null)

  function reset() {
    setStep(0)
    setContent("")
    setStrategy("reject")
    setPreview(null)
    setReceipt(null)
    setBusy(false)
    setError(null)
  }

  async function readFile(file: File | undefined) {
    if (!file) return
    try {
      setContent(await file.text())
      setError(null)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The file could not be read.")
    }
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
      setStep(1)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The preview failed.")
    } finally {
      setBusy(false)
    }
  }

  async function applyImport() {
    setBusy(true)
    setError(null)
    try {
      const result = await service.importEnvironment(project, environment, content, strategy)
      setReceipt(result)
      setStep(2)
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

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) requestClose()
      }}
    >
      <DialogContent size="2xl" className="dialog-frame">
        <DialogHeader>
          <DialogTitle>Import .env into {environment}</DialogTitle>
          <DialogDescription>
            Rust parses and validates the file. Interpolation is rejected; existing variables follow the chosen
            conflict strategy.
          </DialogDescription>
        </DialogHeader>
        <div className="dialog-scroll">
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
          <div className="grid gap-3">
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
              <span className="text-xs text-muted-foreground">or paste the file contents below</span>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="import-content">.env content</Label>
              <Textarea
                id="import-content"
                className="min-h-48 font-mono text-xs"
                spellCheck={false}
                placeholder={"API_URL=https://example.test\nAPI_TOKEN=…"}
                value={content}
                onChange={(event) => setContent(event.target.value)}
              />
            </div>
            <div className="grid gap-1.5 sm:max-w-60">
              <Label htmlFor="import-strategy">Conflict strategy</Label>
              <Select value={strategy} onValueChange={(value) => setStrategy(value as ConflictStrategy)}>
                <SelectTrigger id="import-strategy" className="w-full">
                  <SelectValue>{strategy === "reject" ? "Reject conflicting names" : strategy === "skip" ? "Skip existing names" : "Replace existing values"}</SelectValue>
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="reject">Reject conflicting names</SelectItem>
                  <SelectItem value="skip">Skip existing names</SelectItem>
                  <SelectItem value="replace">Replace existing values</SelectItem>
                </SelectContent>
              </Select>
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
            </div>
            {preview.errors.length > 0 ? (
              <div className="rounded-lg border border-destructive/30 bg-destructive/10 p-2 text-xs text-destructive">
                <p className="mb-1 flex items-center gap-1 font-medium">
                  <TriangleAlert className="size-3.5" /> The file was rejected
                </p>
                <ul className="list-inside list-disc font-mono break-all">
                  {preview.errors.map((item, index) => (
                    <li key={`${index}-${item}`}>{item}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            <div className="max-h-64 overflow-y-auto overflow-x-clip rounded-lg border text-xs">
              <Table>
                <TableHeader className="sticky top-0 bg-muted">
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>Action</TableHead>
                    <TableHead>Conflict</TableHead>
                    <TableHead>Sensitive</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {preview.variables.map((variable) => (
                    <TableRow key={variable.name}>
                      <TableCell className="font-mono">{variable.name}</TableCell>
                      <TableCell>{variable.action}</TableCell>
                      <TableCell>{variable.conflict ? "yes" : "no"}</TableCell>
                      <TableCell>{variable.sensitive ? "yes" : "no"}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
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
        </div>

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
              <Button type="button" disabled={busy || !preview?.valid} onClick={() => void applyImport()}>
                {busy ? "Importing…" : "Apply import"}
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
