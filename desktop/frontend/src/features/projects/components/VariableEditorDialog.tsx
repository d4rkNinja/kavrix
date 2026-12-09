import { useEffect, useState } from "react"
import { LockKeyhole } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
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
import { Switch } from "@/components/ui/switch"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { Textarea } from "@/components/ui/textarea"
import type { CredentialService } from "@/features/credentials/service"
import type { EnvironmentVariable, ProjectsService } from "../service"
import { CredentialReferencePicker, type CredentialReferenceSelection } from "./CredentialReferencePicker"

const VARIABLE_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/

export interface VariableEditorRequest {
  variable?: EnvironmentVariable
}

/**
 * Create/edit one environment variable.
 *
 * Direct values are write-only: an existing value is never read back into the
 * form. A reference stores only credential id + field key. Empty new values are
 * rejected here as a convenience; Rust validation stays authoritative.
 */
export function VariableEditorDialog({
  open,
  request,
  project,
  environment,
  service,
  credentialService,
  onOpenChange,
  onSaved,
}: {
  open: boolean
  request: VariableEditorRequest | null
  project: string
  environment: string
  service: ProjectsService
  credentialService: CredentialService
  onOpenChange: (open: boolean) => void
  onSaved: () => void
}) {
  const editing = request?.variable
  const [name, setName] = useState("")
  const [sourceKind, setSourceKind] = useState<"direct" | "reference">("direct")
  const [directValue, setDirectValue] = useState("")
  const [clearValue, setClearValue] = useState(false)
  const [reference, setReference] = useState<CredentialReferenceSelection>({})
  const [sensitive, setSensitive] = useState(true)
  const [required, setRequired] = useState(false)
  const [description, setDescription] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [nameError, setNameError] = useState<string | null>(null)
  const [confirmDiscard, setConfirmDiscard] = useState(false)

  // Closing must not leave a typed plaintext value in component state.
  useEffect(() => {
    if (open) return
    setDirectValue("")
    setError(null)
    setConfirmDiscard(false)
  }, [open])

  useEffect(() => {
    if (!open) return
    setName(editing?.name ?? "")
    setSourceKind(editing?.sourceKind === "credentialReference" ? "reference" : "direct")
    setDirectValue("")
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
  }, [open, editing])

  const dirty =
    name !== (editing?.name ?? "") ||
    description !== (editing?.description ?? "") ||
    directValue.length > 0 ||
    clearValue ||
    sensitive !== (editing?.sensitive ?? true) ||
    required !== (editing?.required ?? false) ||
    sourceKind !== (editing?.sourceKind === "credentialReference" ? "reference" : "direct") ||
    reference.credentialId !== editing?.credentialId ||
    reference.fieldKey !== editing?.fieldKey

  function requestClose() {
    if (busy) return
    if (dirty && !confirmDiscard) {
      setConfirmDiscard(true)
      return
    }
    setConfirmDiscard(false)
    onOpenChange(false)
  }

  function validateName(): boolean {
    if (!VARIABLE_NAME.test(name.trim())) {
      setNameError("Use letters, digits and underscores, starting with a letter or underscore.")
      return false
    }
    setNameError(null)
    return true
  }

  async function submit() {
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
      setDirectValue("")
      setConfirmDiscard(false)
      onOpenChange(false)
      onSaved()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The variable could not be saved.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : requestClose())}>
      <DialogContent size="lg" className="dialog-frame">
        <DialogHeader>
          <DialogTitle>{editing ? `Edit ${editing.name}` : "Add environment variable"}</DialogTitle>
          <DialogDescription>
            {project} / {environment}. Values are write-only and never rendered back.
          </DialogDescription>
        </DialogHeader>
        <div className="dialog-scroll grid gap-4">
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
              if (next === "direct" || next === "reference") setSourceKind(next)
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
              <Input
                id="variable-value"
                type="password"
                autoComplete="off"
                spellCheck={false}
                value={directValue}
                onChange={(event) => {
                  setDirectValue(event.target.value)
                  if (event.target.value.length > 0) setClearValue(false)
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
                The value is encrypted in the vault and never returned to this window.
              </p>
            </div>
          ) : (
            <CredentialReferencePicker
              service={credentialService}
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
          {confirmDiscard ? (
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
                    onOpenChange(false)
                  }}
                >
                  Discard changes
                </Button>
              </AlertDescription>
            </Alert>
          ) : null}
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" disabled={busy} onClick={requestClose}>
            Cancel
          </Button>
          <Button type="button" disabled={busy} onClick={() => void submit()}>
            {busy ? "Saving…" : editing ? "Save variable" : "Add variable"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
