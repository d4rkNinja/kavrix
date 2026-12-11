import { useEffect, useMemo, useRef, useState } from "react"
import { ArrowDown, ArrowUp, Eye, EyeOff, LockKeyhole, Plus, Trash2 } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogScroll,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Switch } from "@/components/ui/switch"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { Textarea } from "@/components/ui/textarea"
import { cn } from "@/lib/utils"
import type { CredentialService } from "@/features/credentials/service"
import type { OrganizationService } from "@/features/organization/contracts"
import type { EnvironmentVariable, ProjectsService } from "../service"
import { CredentialReferencePicker, type CredentialReferenceSelection } from "./CredentialReferencePicker"

const VARIABLE_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/
/** Mirrors the engine's MAX_BATCH_VARIABLES bound. */
const MAX_BATCH_ROWS = 200

export interface VariableEditorRequest {
  variable?: EnvironmentVariable
}

interface DraftRow {
  id: string
  name: string
  value: string
  visible: boolean
  sensitive: boolean
  required: boolean
  sourceKind: "direct" | "reference"
  reference: CredentialReferenceSelection
}

interface SecretValueEditorProps {
  id: string
  value: string
  visible: boolean
  disabled?: boolean
  compact?: boolean
  placeholder?: string
  ariaLabel?: string
  showLabel?: string
  hideLabel?: string
  onValueChange: (value: string) => void
  onVisibleChange: (visible: boolean) => void
}

/**
 * Multiline write-only secret entry. While masked, the textarea text and
 * selection are visually transparent and an inert masked indicator is shown;
 * line breaks can still be pasted or typed. The value exists only as newly
 * entered form state — existing values are never loaded into this control.
 */
function SecretValueEditor({
  id,
  value,
  visible,
  disabled,
  compact = false,
  placeholder,
  ariaLabel,
  showLabel = "Show value",
  hideLabel = "Hide value",
  onValueChange,
  onVisibleChange,
}: SecretValueEditorProps) {
  const hidden = !visible && value.length > 0
  const lineCount = value.length === 0 ? 1 : value.split(String.fromCharCode(10)).length
  const rows = compact ? 1 : Math.min(5, Math.max(2, lineCount))
  return (
    <div className="relative">
      <Textarea
        id={id}
        aria-label={ariaLabel}
        rows={rows}
        autoComplete="off"
        spellCheck={false}
        value={value}
        disabled={disabled}
        onChange={(event) => onValueChange(event.target.value)}
        placeholder={placeholder}
        className={cn(
          "min-h-9 resize-y pr-9 font-mono text-xs",
          compact && "min-h-8 resize-none",
          hidden && "text-transparent selection:bg-transparent selection:text-transparent",
        )}
      />
      {hidden ? (
        <span
          aria-hidden="true"
          className="pointer-events-none absolute top-2 left-3 max-w-[calc(100%-2.75rem)] truncate font-mono text-xs text-muted-foreground"
        >
          ••••••••{lineCount > 1 ? ` · ${lineCount} lines` : ""}
        </span>
      ) : null}
      <Button
        type="button"
        variant="ghost"
        size="icon-xs"
        className="absolute top-1.5 right-1"
        aria-label={visible ? hideLabel : showLabel}
        aria-pressed={visible}
        disabled={disabled}
        onClick={() => onVisibleChange(!visible)}
      >
        {visible ? <EyeOff /> : <Eye />}
      </Button>
    </div>
  )
}

const NAME_FORMAT_ERROR =
  "Use letters, digits and underscores, starting with a letter or underscore."
const NAME_EXISTS_ERROR = "A variable with this name already exists in this environment."

function nameFormatProblem(name: string): string | null {
  const trimmed = name.trim()
  if (trimmed.length > 256) return "Variable names are at most 256 characters."
  if (!VARIABLE_NAME.test(trimmed)) return NAME_FORMAT_ERROR
  return null
}

/**
 * Create (single or multiple) and edit environment variables.
 *
 * Direct values are write-only: an existing value is never read back into the
 * form, and the visibility toggle only changes the input's masking — it never
 * renders a stored value. Switching a form from direct to reference clears any
 * typed plaintext. A reference stores only credential id + field key.
 * Multiple creation submits one atomic batch: either every row lands or none
 * does. Empty direct values on create are rejected here as a convenience;
 * Rust validation stays authoritative.
 */
export function VariableEditorDialog({
  open,
  request,
  project,
  environment,
  service,
  credentialService,
  organizationService,
  existingNames,
  onOpenChange,
  onOpenImport,
  onSaved,
}: {
  open: boolean
  request: VariableEditorRequest | null
  project: string
  environment: string
  service: ProjectsService
  credentialService: CredentialService
  organizationService?: OrganizationService
  /** Names already in this environment (for duplicate hints on create). */
  existingNames?: string[]
  /** Open the authoritative .env import flow when that creation method is chosen. */
  onOpenImport?: () => void
  onOpenChange: (open: boolean) => void
  onSaved: () => void
}) {
  const editing = request?.variable
  const [mode, setMode] = useState<"single" | "multiple">("single")
  const [name, setName] = useState("")
  const [sourceKind, setSourceKind] = useState<"direct" | "reference">("direct")
  const [directValue, setDirectValue] = useState("")
  const [valueVisible, setValueVisible] = useState(false)
  const [clearValue, setClearValue] = useState(false)
  const [reference, setReference] = useState<CredentialReferenceSelection>({})
  const [sensitive, setSensitive] = useState(true)
  const [required, setRequired] = useState(false)
  const [description, setDescription] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [nameError, setNameError] = useState<string | null>(null)
  const [confirmDiscard, setConfirmDiscard] = useState(false)
  const rowSeq = useRef(0)
  const [rows, setRows] = useState<DraftRow[]>([])
  const [rowErrors, setRowErrors] = useState<Array<string | null>>([])

  const existingLower = useMemo(
    () => new Set((existingNames ?? []).map((item) => item.toLowerCase())),
    [existingNames],
  )

  function blankRow(): DraftRow {
    rowSeq.current += 1
    return {
      id: `row-${rowSeq.current}`,
      name: "",
      value: "",
      visible: false,
      sensitive: true,
      required: false,
      sourceKind: "direct",
      reference: {},
    }
  }

  function clearSecrets() {
    setDirectValue("")
    setValueVisible(false)
    setRows((current) => current.map((row) => ({ ...row, value: "", visible: false })))
  }

  // Closing must not leave a typed plaintext value in component state.
  useEffect(() => {
    if (open) return
    clearSecrets()
    setError(null)
    setConfirmDiscard(false)
    // clearSecrets is stable enough for this one-shot cleanup.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  useEffect(() => {
    if (!open) return
    setMode("single")
    setName(editing?.name ?? "")
    setSourceKind(editing?.sourceKind === "credentialReference" ? "reference" : "direct")
    setDirectValue("")
    setValueVisible(false)
    setClearValue(false)
    setReference(
      editing?.credentialId
        ? { credentialId: editing.credentialId, fieldKey: editing.fieldKey }
        : {},
    )
    setSensitive(editing?.sensitive ?? true)
    setRequired(editing?.required ?? false)
    setDescription(editing?.description ?? "")
    setError(null)
    setNameError(null)
    setBusy(false)
    setRows([blankRow()])
    setRowErrors([])
    // blankRow only depends on the ref counter.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, editing])

  const multipleDirty = rows.some(
    (row) =>
      row.name.trim().length > 0 ||
      row.value.length > 0 ||
      Boolean(row.reference.credentialId) ||
      !row.sensitive ||
      row.required,
  )
  const singleDirty =
    name !== (editing?.name ?? "") ||
    description !== (editing?.description ?? "") ||
    directValue.length > 0 ||
    clearValue ||
    sensitive !== (editing?.sensitive ?? true) ||
    required !== (editing?.required ?? false) ||
    sourceKind !== (editing?.sourceKind === "credentialReference" ? "reference" : "direct") ||
    reference.credentialId !== editing?.credentialId ||
    reference.fieldKey !== editing?.fieldKey
  const dirty = editing ? singleDirty : mode === "multiple" ? multipleDirty : singleDirty

  function requestClose() {
    if (busy) return
    if (dirty && !confirmDiscard) {
      setConfirmDiscard(true)
      return
    }
    setConfirmDiscard(false)
    clearSecrets()
    onOpenChange(false)
  }

  function singleNameProblem(value: string): string | null {
    const format = nameFormatProblem(value)
    if (format) return format
    const lower = value.trim().toLowerCase()
    if (editing) {
      if (lower !== editing.name.toLowerCase() && existingLower.has(lower)) return NAME_EXISTS_ERROR
    } else if (existingLower.has(lower)) {
      return NAME_EXISTS_ERROR
    }
    return null
  }

  function validateName(): boolean {
    const problem = singleNameProblem(name)
    setNameError(problem)
    return problem === null
  }

  function changeSource(next: "direct" | "reference") {
    if (next === "reference") {
      // Never retain typed plaintext once the source becomes a reference.
      setDirectValue("")
      setClearValue(false)
    }
    setSourceKind(next)
  }

  async function submitSingle() {
    const trimmed = name.trim()
    if (!validateName()) return
    if (sourceKind === "reference" && (!reference.credentialId || !reference.fieldKey)) {
      setError("Choose a credential and one of its fields.")
      return
    }
    if (sourceKind === "direct" && !editing && directValue.length === 0) {
      setError("Enter a direct value or switch to a credential reference.")
      return
    }
    if (
      editing &&
      sourceKind === "direct" &&
      editing.sourceKind === "credentialReference" &&
      directValue.length === 0
    ) {
      setError("Enter a direct value to replace the credential reference.")
      return
    }
    setBusy(true)
    setError(null)
    try {
      if (editing) {
        const update: Parameters<ProjectsService["updateVariable"]>[3] = {
          sensitive,
          required,
          description,
        }
        if (trimmed !== editing.name) update.rename = trimmed
        if (sourceKind === "reference") {
          if (reference.credentialId !== editing.credentialId || reference.fieldKey !== editing.fieldKey) {
            update.credentialId = reference.credentialId
            update.fieldKey = reference.fieldKey
          }
        } else if (directValue.length > 0) {
          update.value = directValue
        } else if (clearValue) {
          update.clearValue = true
        }
        await service.updateVariable(project, environment, editing.name, update)
      } else if (sourceKind === "reference") {
        await service.addVariable(project, environment, {
          variable: trimmed,
          source: { credentialId: reference.credentialId, fieldKey: reference.fieldKey },
          sensitive,
          required,
          description: description || undefined,
        })
      } else {
        await service.addVariable(project, environment, {
          variable: trimmed,
          source: { value: directValue },
          sensitive,
          required,
          description: description || undefined,
        })
      }
      clearSecrets()
      setConfirmDiscard(false)
      onOpenChange(false)
      onSaved()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The variable could not be saved.")
    } finally {
      setBusy(false)
    }
  }

  function rowProblem(row: DraftRow): string | null {
    const format = nameFormatProblem(row.name)
    if (format) return format
    if (row.sourceKind === "reference") {
      if (!row.reference.credentialId || !row.reference.fieldKey) {
        return "Choose a credential and one of its fields."
      }
    } else if (row.value.length === 0) {
      return "Enter a value, or switch this row to a credential reference."
    }
    return null
  }

  function computeRowErrors(current: DraftRow[]): Array<string | null> {
    const seen = new Set<string>()
    return current.map((row) => {
      const own = rowProblem(row)
      if (own) return own
      const lower = row.name.trim().toLowerCase()
      if (seen.has(lower)) return "Duplicate name in this batch."
      seen.add(lower)
      if (existingLower.has(lower)) return NAME_EXISTS_ERROR
      return null
    })
  }

  async function submitMultiple() {
    const problems = computeRowErrors(rows)
    setRowErrors(problems)
    if (problems.some((problem) => problem !== null)) return
    setBusy(true)
    setError(null)
    try {
      await service.addVariables(
        project,
        environment,
        rows.map((row) => ({
          variable: row.name.trim(),
          source:
            row.sourceKind === "reference"
              ? { credentialId: row.reference.credentialId, fieldKey: row.reference.fieldKey }
              : { value: row.value },
          sensitive: row.sensitive,
          required: row.required,
        })),
      )
      clearSecrets()
      setConfirmDiscard(false)
      onOpenChange(false)
      onSaved()
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "The variables could not be added. Nothing was saved.",
      )
    } finally {
      setBusy(false)
    }
  }

  function patchRow(index: number, patch: Partial<DraftRow>) {
    setRows((current) => current.map((row, i) => (i === index ? { ...row, ...patch } : row)))
    setRowErrors((current) => current.map((problem, i) => (i === index ? null : problem)))
  }

  function moveRow(index: number, delta: number) {
    setRows((current) => {
      const next = [...current]
      const target = index + delta
      if (target < 0 || target >= next.length) return current
      const [row] = next.splice(index, 1)
      next.splice(target, 0, row)
      return next
    })
    setRowErrors((current) => {
      const next = [...current]
      const target = index + delta
      if (target < 0 || target >= next.length) return current
      const [problem] = next.splice(index, 1)
      next.splice(target, 0, problem)
      return next
    })
  }

  function removeRow(index: number) {
    setRows((current) => current.filter((_, i) => i !== index))
    setRowErrors((current) => current.filter((_, i) => i !== index))
  }

  const discardAlert = confirmDiscard ? (
    <Alert>
      <AlertTitle>Discard unsaved changes?</AlertTitle>
      <AlertDescription className="flex flex-wrap items-center gap-2">
        <span>Anything typed here is cleared and is not saved.</span>
        <Button type="button" variant="outline" size="sm" onClick={() => setConfirmDiscard(false)}>
          Keep editing
        </Button>
        <Button
          type="button"
          variant="destructive"
          size="sm"
          onClick={() => {
            setConfirmDiscard(false)
            clearSecrets()
            onOpenChange(false)
          }}
        >
          Discard changes
        </Button>
      </AlertDescription>
    </Alert>
  ) : null

  const errorAlert = error ? (
    <Alert variant="destructive">
      <AlertDescription>{error}</AlertDescription>
    </Alert>
  ) : null

  return (
    <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : requestClose())}>
      <DialogContent
        size={!editing && mode === "multiple" ? "2xl" : "lg"}
        framed
      >
        <DialogHeader>
          <DialogTitle>
            {editing ? `Edit ${editing.name}` : "Add environment variable"}
          </DialogTitle>
          <DialogDescription>
            <span className="mb-1 flex min-w-0 items-center gap-1 text-xs" aria-label="Project and environment context">
              <span className="truncate font-medium text-foreground">{project}</span>
              <span aria-hidden="true">/</span>
              <span className="truncate">{environment}</span>
            </span>
            Values are write-only and never rendered back.
            {!editing && mode === "multiple"
              ? " Rows are saved together in one atomic batch — if one fails, none are added."
              : ""}
          </DialogDescription>
        </DialogHeader>
        {!editing ? (
          <ToggleGroup
            value={[mode]}
            onValueChange={(value) => {
              const next = value[0]
              if (next === "single" || next === "multiple") {
                setMode(next)
              } else if (next === "import" && onOpenImport) {
                clearSecrets()
                onOpenChange(false)
                onOpenImport()
              }
            }}
            variant="outline"
            className="w-full"
            aria-label="Creation mode"
          >
            <ToggleGroupItem value="single" className="flex-1">Single variable</ToggleGroupItem>
            <ToggleGroupItem value="multiple" className="flex-1">Multiple variables</ToggleGroupItem>
            <ToggleGroupItem value="import" className="flex-1" disabled={!onOpenImport}>Paste or import .env</ToggleGroupItem>
          </ToggleGroup>
        ) : null}
        {editing || mode === "single" ? (
          <DialogScroll className="grid gap-4">
            <div className="grid gap-1.5">
              <Label htmlFor="variable-name">Name</Label>
              <Input
                id="variable-name"
                className="font-mono"
                placeholder="API_TOKEN"
                value={name}
                onChange={(event) => {
                  setName(event.target.value)
                  if (nameError) setNameError(null)
                }}
                onBlur={validateName}
                aria-invalid={nameError !== null}
                aria-describedby={nameError ? "variable-name-error" : undefined}
                autoComplete="off"
                spellCheck={false}
              />
              {nameError ? (
                <p id="variable-name-error" className="text-xs text-destructive">{nameError}</p>
              ) : null}
            </div>
            <ToggleGroup
              value={[sourceKind]}
              onValueChange={(value) => {
                const next = value[0]
                if (next === "direct" || next === "reference") changeSource(next)
              }}
              variant="outline"
              className="w-full"
              aria-label="Value source"
            >
              <ToggleGroupItem value="direct" className="flex-1">Direct value</ToggleGroupItem>
              <ToggleGroupItem value="reference" className="flex-1">Credential reference</ToggleGroupItem>
            </ToggleGroup>
            {sourceKind === "direct" ? (
              <div className="grid gap-1.5">
                <Label htmlFor="variable-value">
                  {editing ? "New direct value (leave blank to keep the current value)" : "Direct value"}
                </Label>
                <SecretValueEditor
                  id="variable-value"
                  value={directValue}
                  visible={valueVisible}
                  onVisibleChange={setValueVisible}
                  onValueChange={(next) => {
                    setDirectValue(next)
                    if (next.length > 0) setClearValue(false)
                  }}
                  placeholder={editing ? "Unchanged" : "Value"}
                />
                {editing && editing.sourceKind !== "credentialReference" ? (
                  <label className="flex items-center gap-2 text-xs text-muted-foreground">
                    <Checkbox
                      checked={clearValue}
                      onCheckedChange={(checked) => {
                        setClearValue(checked === true)
                        if (checked === true) setDirectValue("")
                      }}
                    />
                    Clear the stored direct value
                  </label>
                ) : null}
                <p className="flex items-center gap-1 text-xs text-muted-foreground">
                  <LockKeyhole className="size-3" aria-hidden="true" />
                  The value is encrypted in the vault and never returned to this window. Multiline
                  values are supported; show the newly typed value to review exact line breaks.
                </p>
              </div>
            ) : (
              <CredentialReferencePicker
                service={credentialService}
                organizationService={organizationService}
                selection={reference}
                onChange={setReference}
                disabled={busy}
              />
            )}
            <div className="grid gap-1.5">
              <Label htmlFor="variable-description">Description (optional)</Label>
              <Textarea
                id="variable-description"
                rows={2}
                maxLength={512}
                value={description}
                onChange={(event) => setDescription(event.target.value)}
                placeholder="What this variable is for"
              />
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <label className="flex items-center gap-2 text-sm">
                <Switch checked={sensitive} onCheckedChange={setSensitive} /> Sensitive
              </label>
              <label className="flex items-center gap-2 text-sm">
                <Switch checked={required} onCheckedChange={setRequired} /> Required
              </label>
            </div>
            {discardAlert}
            {errorAlert}
          </DialogScroll>
        ) : (
          <DialogScroll className="grid gap-4">
            {rows.map((row, index) => (
              <div key={row.id} className="grid gap-2 border-t pt-3 first:border-t-0 first:pt-0">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-medium text-muted-foreground">
                    Variable {index + 1}
                  </span>
                  <div className="flex-1" />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    aria-label={`Move variable ${index + 1} up`}
                    disabled={busy || index === 0}
                    onClick={() => moveRow(index, -1)}
                  >
                    <ArrowUp />
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    aria-label={`Move variable ${index + 1} down`}
                    disabled={busy || index === rows.length - 1}
                    onClick={() => moveRow(index, 1)}
                  >
                    <ArrowDown />
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    aria-label={`Remove variable ${index + 1}`}
                    disabled={busy || rows.length === 1}
                    onClick={() => removeRow(index)}
                  >
                    <Trash2 />
                  </Button>
                </div>
                <div className="grid gap-2 sm:grid-cols-2">
                  <div className="grid gap-1.5">
                    <Label htmlFor={`variable-row-${row.id}-name`} className="sr-only">
                      Variable {index + 1} name
                    </Label>
                    <Input
                      id={`variable-row-${row.id}-name`}
                      aria-label={`Variable ${index + 1} name`}
                      className="font-mono"
                      placeholder="API_TOKEN"
                      value={row.name}
                      disabled={busy}
                      onChange={(event) => patchRow(index, { name: event.target.value })}
                      autoComplete="off"
                      spellCheck={false}
                    />
                  </div>
                  {row.sourceKind === "direct" ? (
                    <div>
                      <Label htmlFor={`variable-row-${row.id}-value`} className="sr-only">
                        Variable {index + 1} value
                      </Label>
                      <SecretValueEditor
                        id={`variable-row-${row.id}-value`}
                        ariaLabel={`Variable ${index + 1} value`}
                        showLabel={`Show variable ${index + 1} value`}
                        hideLabel={`Hide variable ${index + 1} value`}
                        compact
                        value={row.value}
                        visible={row.visible}
                        disabled={busy}
                        onVisibleChange={(visible) => patchRow(index, { visible })}
                        onValueChange={(next) => patchRow(index, { value: next })}
                        placeholder="Value"
                      />
                    </div>
                  ) : (
                    <CredentialReferencePicker
                      service={credentialService}
                      organizationService={organizationService}
                      selection={row.reference}
                      onChange={(next) => patchRow(index, { reference: next })}
                      disabled={busy}
                    />
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  <ToggleGroup
                    value={[row.sourceKind]}
                    onValueChange={(value) => {
                      const next = value[0]
                      if (next !== "direct" && next !== "reference") return
                      // Switching to a reference drops any typed plaintext.
                      patchRow(
                        index,
                        next === "reference"
                          ? { sourceKind: next, value: "", visible: false }
                          : { sourceKind: next },
                      )
                    }}
                    variant="outline"
                    size="sm"
                    aria-label={`Variable ${index + 1} source`}
                  >
                    <ToggleGroupItem value="direct">Direct value</ToggleGroupItem>
                    <ToggleGroupItem value="reference">Credential reference</ToggleGroupItem>
                  </ToggleGroup>
                  <label className="flex items-center gap-2 text-sm">
                    <Switch
                      checked={row.sensitive}
                      disabled={busy}
                      onCheckedChange={(checked) => patchRow(index, { sensitive: checked })}
                    />{" "}
                    Sensitive
                  </label>
                  <label className="flex items-center gap-2 text-sm">
                    <Switch
                      checked={row.required}
                      disabled={busy}
                      onCheckedChange={(checked) => patchRow(index, { required: checked })}
                    />{" "}
                    Required
                  </label>
                </div>
                {row.sourceKind === "reference" ? (
                  <p className="flex items-center gap-1 text-xs text-muted-foreground">
                    <LockKeyhole className="size-3" aria-hidden="true" />
                    Only the credential and field are stored; the secret resolves at run time.
                  </p>
                ) : null}
                {rowErrors[index] ? (
                  <p role="alert" className="text-xs text-destructive">
                    {rowErrors[index]}
                  </p>
                ) : null}
              </div>
            ))}
            <div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={busy || rows.length >= MAX_BATCH_ROWS}
                onClick={() => {
                  setRows((current) => [...current, blankRow()])
                  setRowErrors((current) => [...current, null])
                }}
              >
                <Plus /> Add another variable
              </Button>
              <p className="mt-1.5 text-xs text-muted-foreground">
                Up to {MAX_BATCH_ROWS} variables per batch. For credential references, each row
                can switch to a reference instead of a direct value.
              </p>
            </div>
            {discardAlert}
            {errorAlert}
          </DialogScroll>
        )}
        <DialogFooter>
          <Button type="button" variant="outline" disabled={busy} onClick={requestClose}>
            Cancel
          </Button>
          <Button
            type="button"
            disabled={busy}
            onClick={() =>
              void (editing || mode === "single" ? submitSingle() : submitMultiple())
            }
          >
            {busy
              ? "Saving…"
              : editing
                ? "Save variable"
                : mode === "multiple"
                  ? `Add ${rows.length} variable${rows.length === 1 ? "" : "s"}`
                  : "Add variable"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
