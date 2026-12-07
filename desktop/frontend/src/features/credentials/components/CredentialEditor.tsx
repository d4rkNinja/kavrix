import { useEffect, useMemo, useRef, useState } from "react"

import { Alert, AlertDescription } from "@/components/ui/alert"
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
import type {
  CredentialDetails,
  CredentialTemplateDetail,
  CredentialTemplateMetadata,
  FieldValueInput,
} from "../contracts"
import type { CredentialService } from "../service"
import { createTauriOrganizationService } from "@/features/organization"
import { FolderPicker } from "@/features/organization/components/FolderPicker"
import { TagPicker } from "@/features/organization/components/TagPicker"
import { CredentialFieldRenderer } from "./CredentialFieldRenderer"
import { CustomFieldBuilder, type CustomFieldDraft } from "./CustomFieldBuilder"
import { TemplatePicker } from "./TemplatePicker"

/** Canonical timestamp shape enforced authoritatively in Rust; mirrored for UX feedback only. */
const CANONICAL_TIMESTAMP_SHAPE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/

/** Two-stage editor: template selection, then a schema-driven value form. */
export function CredentialEditor({
  open,
  templates,
  existing,
  vaultId,
  service,
  onClose,
  onSaved,
  onDirtyChange,
}: {
  open: boolean
  templates: CredentialTemplateMetadata[]
  existing: CredentialDetails | null
  vaultId?: string
  service: CredentialService
  onClose: () => void
  onSaved: () => void
  onDirtyChange?: (dirty: boolean) => void
}) {
  const editing = existing !== null
  const [templateId, setTemplateId] = useState<string | null>(null)
  const [detail, setDetail] = useState<CredentialTemplateDetail | null>(null)
  const [name, setName] = useState("")
  const [description, setDescription] = useState("")
  const organizationService = useMemo(() => createTauriOrganizationService(), [])
  const [tags, setTags] = useState<string[]>([])
  const [folder, setFolder] = useState("")
  const [expiresAt, setExpiresAt] = useState("")
  const [rotationDays, setRotationDays] = useState("")
  const [values, setValues] = useState<Record<string, FieldValueInput | undefined>>({})
  const [clearedKeys, setClearedKeys] = useState<ReadonlySet<string>>(new Set())
  const [customFields, setCustomFields] = useState<CustomFieldDraft[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [confirmDiscard, setConfirmDiscard] = useState(false)
  const dirty = useRef(false)

  useEffect(() => {
    if (!open) {
      return
    }
    setTemplateId(editing ? existing.templateId : null)
    setDetail(null)
    setName(editing ? existing.name : "")
    setDescription(editing ? (existing.description ?? "") : "")
    setTags(editing ? existing.tags : [])
    setFolder("")
    setExpiresAt(editing ? (existing.expiresAt ?? "") : "")
    setRotationDays(
      editing && existing.rotationIntervalDays !== undefined
        ? String(existing.rotationIntervalDays)
        : "",
    )
    setValues({})
    setClearedKeys(new Set())
    setCustomFields([])
    setError(null)
    dirty.current = false
  }, [open, editing, existing])

  // The dirty flag is a ref updated by every draft input; report it after each
  // render so the workspace can guard a mode switch that would unmount this
  // editor and discard plaintext draft state.
  useEffect(() => {
    onDirtyChange?.(open && dirty.current)
  }) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!templateId) {
      return
    }
    let cancelled = false
    service
      .templateGet(templateId)
      .then((result) => {
        if (!cancelled) {
          setDetail(result)
        }
      })
      .catch((cause: unknown) => {
        if (!cancelled) {
          setError(cause instanceof Error ? cause.message : "Template lookup failed.")
        }
      })
    return () => {
      cancelled = true
    }
  }, [templateId, service])

  const sortedFields = useMemo(
    () => (detail ? detail.fields.slice().sort((a, b) => a.sortOrder - b.sortOrder) : []),
    [detail],
  )

  const renderFields = useMemo(() => {
    const schemaKeys = new Set(sortedFields.map((field) => field.key))
    const existingCustomFields =
      editing && existing
        ? existing.fields
            .filter((field) => field.origin === "custom" && !schemaKeys.has(field.key))
            .map((field) => ({
              key: field.key,
              label: field.label,
              description: field.description,
              fieldType: field.fieldType,
              required: field.required,
              sensitive: field.sensitive,
              repeatable: field.repeatable,
              copyable: field.copyable,
              copyPolicy: field.copyPolicy,
              revealPolicy: field.revealPolicy,
              sortOrder: field.sortOrder,
            }))
        : []
    return [...sortedFields, ...existingCustomFields].sort(
      (left, right) => left.sortOrder - right.sortOrder,
    )
  }, [editing, existing, sortedFields])

  function clearDraftValues() {
    setValues({})
    setClearedKeys(new Set())
    setCustomFields([])
  }

  function attemptClose() {
    if (dirty.current) {
      setConfirmDiscard(true)
    } else {
      clearDraftValues()
      onClose()
    }
  }

  /**
   * Convenience-only metadata validation mirroring the authoritative Rust
   * bounds; it never replaces service validation.
   */
  function metadataInputError(): string | null {
    const expiresText = expiresAt.trim()
    if (expiresText.length > 0 && !CANONICAL_TIMESTAMP_SHAPE.test(expiresText)) {
      return "Expiration must use the canonical timestamp shape YYYY-MM-DDTHH:MM:SS.sssZ."
    }
    const rotationText = rotationDays.trim()
    if (rotationText.length > 0) {
      const parsed = Number(rotationText)
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 36_500) {
        return "Rotation interval must be a whole number of days between 1 and 36500."
      }
    }
    return null
  }

  async function submit() {
    setBusy(true)
    setError(null)
    try {
      const metadataError = metadataInputError()
      if (metadataError !== null) {
        setError(metadataError)
        return
      }
      if (editing) {
        const replacements = Object.entries(values)
          .filter((entry): entry is [string, FieldValueInput] => entry[1] !== undefined)
          .map(([key, value]) => ({ key, value: { kind: "replace" as const, value } }))
        const clearOnly = [...clearedKeys]
          .filter((key) => values[key] === undefined)
          .map((key) => ({ key, value: { kind: "clear" as const } }))
        const nextTags = tags
        const tagsChanged =
          nextTags.length !== existing.tags.length ||
          nextTags.some((tag, index) => tag !== existing.tags[index])
        if (name !== existing.name) {
          const duplicates = await service.duplicateCheck({
            name,
            vaultId: existing.vaultId,
          })
          if (duplicates.some((match) => match.id !== existing.id)) {
            setError("A credential with this exact name already exists in the vault.")
            return
          }
        }
        // Expiration/rotation are non-secret metadata, so the inputs are
        // preloaded: unchanged input means keep, emptying a previously set
        // value means clear, and a changed value means replace.
        const expiresText = expiresAt.trim()
        const existingExpires = existing.expiresAt ?? ""
        const expiresUpdate =
          expiresText === existingExpires
            ? undefined
            : expiresText.length === 0
              ? ({ kind: "clear" } as const)
              : ({ kind: "replace", value: expiresText } as const)
        const rotationText = rotationDays.trim()
        const existingRotation = existing.rotationIntervalDays
        const rotationUpdate =
          rotationText.length === 0
            ? existingRotation !== undefined
              ? ({ kind: "clear" } as const)
              : undefined
            : Number(rotationText) === existingRotation
              ? undefined
              : ({ kind: "replace", value: Number(rotationText) } as const)
        await service.update({
          reference: { id: existing.id },
          vaultId: existing.vaultId,
          expectedRevision: existing.revision,
          ...(name !== existing.name
            ? { name: { kind: "replace" as const, value: name } }
            : {}),
          ...(description !== (existing.description ?? "")
            ? description.trim().length === 0 && existing.description !== undefined
              ? { description: { kind: "clear" as const } }
              : { description: { kind: "replace" as const, value: description } }
            : {}),
          ...(tagsChanged ? { tags: { kind: "replace" as const, value: nextTags } } : {}),
          ...(expiresUpdate ? { expiresAt: expiresUpdate } : {}),
          ...(rotationUpdate ? { rotationIntervalDays: rotationUpdate } : {}),
          fieldUpdates: [...replacements, ...clearOnly],
        })
      } else {
        const explicitValues = Object.entries(values)
          .filter((entry): entry is [string, FieldValueInput] => entry[1] !== undefined)
          .map(([key, value]) => ({ key, value }))
        for (const field of sortedFields) {
          if (
            field.fieldType === "boolean" &&
            field.required &&
            values[field.key] === undefined
          ) {
            explicitValues.push({
              key: field.key,
              value: { kind: "boolean", flag: false },
            })
          }
        }
        const customInputs = customFields
          .filter((field) => field.key.trim().length > 0)
          .map((field) => ({
            key: field.key,
            label: field.label || field.key,
            fieldType: field.fieldType,
            ...(field.description ? { description: field.description } : {}),
            required: field.required,
            repeatable: field.repeatable,
            sensitive: field.sensitive,
            validation: field.validation,
            ...(field.value ? { value: field.value } : {}),
          }))
        const validation = await service.templateValidate({
          templateId: templateId ?? "",
          name,
          values: explicitValues,
          customFields: customInputs,
        })
        if (!validation.valid) {
          setError(
            validation.issues.length > 0
              ? validation.issues.map((issue) => issue.message).join(" ")
              : "The draft is not valid.",
          )
          return
        }
        const duplicates = await service.duplicateCheck({ name, vaultId })
        if (duplicates.length > 0) {
          setError("A credential with this exact name already exists in the vault.")
          return
        }
        await service.create({
          vaultId,
          templateId: templateId ?? "",
          name,
          description: description || undefined,
          tags,
          ...(folder ? { folder } : {}),
          ...(expiresAt.trim().length > 0 ? { expiresAt: expiresAt.trim() } : {}),
          ...(rotationDays.trim().length > 0
            ? { rotationIntervalDays: Number(rotationDays.trim()) }
            : {}),
          values: explicitValues,
          customFields: customInputs,
        })
      }
      dirty.current = false
      clearDraftValues()
      onSaved()
      onClose()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Save failed.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <Dialog open={open} onOpenChange={(next) => !next && attemptClose()}>
        <DialogContent className="dialog-frame sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>{editing ? "Edit credential" : "New credential"}</DialogTitle>
            <DialogDescription>
              {editing
                ? `Editing ${existing.name} (revision ${existing.revision}).`
                : "Choose a template, then fill in its fields."}
            </DialogDescription>
          </DialogHeader>
          <div className="dialog-scroll">
          {!editing && templateId === null ? (
            <TemplatePicker
              appearance="plain"
              templates={templates}
              selectedId={templateId ?? undefined}
              onSelect={setTemplateId}
            />
          ) : (
            <div className="grid gap-3">
              <div className="grid gap-1">
                <Label htmlFor="cred-name">Name</Label>
                <Input
                  id="cred-name"
                  value={name}
                  onChange={(event) => {
                    dirty.current = true
                    setName(event.target.value)
                  }}
                />
              </div>
              <div className="grid gap-1">
                <Label htmlFor="cred-description">Description</Label>
                <Input
                  id="cred-description"
                  value={description}
                  onChange={(event) => {
                    dirty.current = true
                    setDescription(event.target.value)
                  }}
                />
              </div>
              <div className="grid gap-1">
                <Label htmlFor="cred-tags">Tags</Label>
                <TagPicker
                  id="cred-tags"
                  service={organizationService}
                  selected={tags}
                  onChange={(next) => {
                    dirty.current = true
                    setTags(next)
                  }}
                />
                <p className="text-xs text-muted-foreground">
                  Tags organize credentials across folders; they never create separate encryption boundaries.
                </p>
              </div>
              {!editing ? (
                <div className="grid gap-1">
                  <Label htmlFor="cred-folder">Folder (optional)</Label>
                  <FolderPicker
                    id="cred-folder"
                    service={organizationService}
                    value={folder}
                    onChange={(next) => {
                      dirty.current = true
                      setFolder(next)
                    }}
                  />
                </div>
              ) : null}
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div className="grid gap-1">
                  <Label htmlFor="cred-expires-at">Expires at (optional)</Label>
                  <Input
                    id="cred-expires-at"
                    value={expiresAt}
                    onChange={(event) => {
                      dirty.current = true
                      setExpiresAt(event.target.value)
                    }}
                    placeholder="YYYY-MM-DDTHH:MM:SS.sssZ"
                    autoComplete="off"
                    aria-describedby="cred-expires-at-help"
                  />
                  <p id="cred-expires-at-help" className="text-xs text-muted-foreground">
                    Canonical UTC timestamp; empty means no expiration.
                    {editing ? " Clearing a previously set value removes the expiration." : ""}
                  </p>
                </div>
                <div className="grid gap-1">
                  <Label htmlFor="cred-rotation-days">Rotation interval in days (optional)</Label>
                  <Input
                    id="cred-rotation-days"
                    type="number"
                    min={1}
                    max={36_500}
                    step={1}
                    value={rotationDays}
                    onChange={(event) => {
                      dirty.current = true
                      setRotationDays(event.target.value)
                    }}
                    placeholder="1–36500"
                    autoComplete="off"
                    aria-describedby="cred-rotation-days-help"
                  />
                  <p id="cred-rotation-days-help" className="text-xs text-muted-foreground">
                    Whole days between 1 and 36500; empty means no rotation interval.
                  </p>
                </div>
              </div>
              {renderFields.map((field) => (
                <div key={field.key} className="grid gap-1">
                  <Label>
                    {field.label}
                    {field.required ? " (required)" : ""}
                  </Label>
                  {field.description ? (
                    <p className="text-xs text-muted-foreground">{field.description}</p>
                  ) : null}
                  <CredentialFieldRenderer
                    fieldKey={field.key}
                    fieldType={field.fieldType}
                    mode={editing ? "edit" : "create"}
                    sensitive={field.sensitive}
                    required={field.required}
                    repeatable={field.repeatable}
                    label={field.label}
                    onChange={(value) => {
                      dirty.current = true
                      setValues((current) => ({ ...current, [field.key]: value }))
                      if (value !== undefined) {
                        setClearedKeys((current) => {
                          const next = new Set(current)
                          next.delete(field.key)
                          return next
                        })
                      }
                    }}
                  />
                  {editing ? (
                    <div className="flex justify-end">
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => {
                          dirty.current = true
                          setValues((current) => ({ ...current, [field.key]: undefined }))
                          setClearedKeys((current) => new Set(current).add(field.key))
                        }}
                      >
                        Clear stored value
                      </Button>
                    </div>
                  ) : null}
                </div>
              ))}
              {!editing && detail?.customFieldsAllowed ? (
                <CustomFieldBuilder
                  fields={customFields}
                  existingKeys={sortedFields.map((field) => field.key)}
                  onChange={(next) => {
                    dirty.current = true
                    setCustomFields(next)
                  }}
                />
              ) : null}
              {error ? (
                <Alert variant="destructive">
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              ) : null}
            </div>
          )}
          </div>
          <DialogFooter>
            {!editing && templateId !== null ? (
              <Button
                type="button"
                variant="ghost"
                onClick={() => {
                  clearDraftValues()
                  setTemplateId(null)
                }}
              >
                Back
              </Button>
            ) : null}
            <Button type="button" variant="outline" onClick={attemptClose}>
              Cancel
            </Button>
            {(editing || templateId !== null) && (
              <Button type="button" disabled={busy || name.trim().length === 0} onClick={() => void submit()}>
                {busy ? "Saving…" : editing ? "Save changes" : "Create"}
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <AlertDialog open={confirmDiscard} onOpenChange={setConfirmDiscard}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Discard unsaved changes?</AlertDialogTitle>
            <AlertDialogDescription>
              Values you typed will be discarded and are not stored anywhere.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep editing</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                setConfirmDiscard(false)
                dirty.current = false
                clearDraftValues()
                onClose()
              }}
            >
              Discard
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
