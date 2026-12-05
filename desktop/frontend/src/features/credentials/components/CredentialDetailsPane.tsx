import { useMemo, useState } from "react"
import { ArrowDown, ArrowUp, Copy, Pencil, Plus, Trash2 } from "lucide-react"

import { formatTimestamp } from "@/lib/format"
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
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import { AttachedNotes, createTauriNoteService } from "@/features/notes"
import type {
  CredentialDetails,
  CredentialField as CredentialFieldModel,
} from "../contracts"
import type { CredentialService } from "../service"
import { FIELD_TYPE_LABELS } from "../contracts"
import type { CredentialUsageReader } from "../usage"
import { CredentialUsageSection } from "./CredentialUsageSection"
import { SensitiveValue } from "./SensitiveValue"
import type { CredentialActionKind, CredentialActionTarget } from "./CredentialActionDialog"
import { CustomFieldBuilder, createCustomFieldDraft, type CustomFieldDraft } from "./CustomFieldBuilder"

/**
 * Label editing for inline custom fields. Template-owned labels belong to the
 * shared schema and are protected: the control is disabled with an explicit
 * reason rather than hidden, so the protection is discoverable. The stable
 * machine key is always visible and never editable; only the display label
 * changes, and the parent credential revision precondition is sent so stale
 * sessions fail closed with a typed conflict instead of merging.
 */
function EditFieldLabelDialog({
  field,
  credential,
  service,
  onChanged,
}: {
  field: CredentialFieldModel
  credential: CredentialDetails
  service: CredentialService
  onChanged: () => void
}) {
  const [open, setOpen] = useState(false)
  const [label, setLabel] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  function openDialog() {
    setLabel(field.label)
    setError(null)
    setOpen(true)
  }

  function closeDialog() {
    setError(null)
    setOpen(false)
  }

  async function submit() {
    const trimmed = label.trim()
    if (trimmed.length === 0) {
      setError("The label must not be empty.")
      return
    }
    setBusy(true)
    setError(null)
    try {
      await service.fieldUpdateLabel({
        reference: { id: credential.id },
        vaultId: credential.vaultId,
        expectedRevision: credential.revision,
        fieldKey: field.key,
        newLabel: label,
      })
      closeDialog()
      onChanged()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Label update failed.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <Button
        type="button"
        variant="ghost"
        size="sm"
        onClick={openDialog}
        title="Edit field label"
      >
        <Pencil className="size-3.5" /> Edit label
      </Button>
      <Dialog
        open={open}
        onOpenChange={(next) => {
          if (next) {
            openDialog()
          } else {
            closeDialog()
          }
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Edit field label</DialogTitle>
            <DialogDescription>
              Only the display label changes. The stable key, field identity, type,
              sensitivity, and stored value stay unchanged.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="grid gap-1">
              <span className="text-xs font-medium text-muted-foreground">Stable key</span>
              <code className="rounded border bg-muted px-2 py-1 font-mono text-xs">
                {field.key}
              </code>
            </div>
            <div className="grid gap-1">
              <Label htmlFor={`relabel-${field.key}`}>Label</Label>
              <Input
                id={`relabel-${field.key}`}
                value={label}
                onChange={(event) => setLabel(event.target.value)}
                autoComplete="off"
                maxLength={256}
              />
            </div>
            {error ? <p className="text-sm text-destructive">{error}</p> : null}
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={closeDialog}>
              Cancel
            </Button>
            <Button
              type="button"
              disabled={busy || label.trim().length === 0 || label === field.label}
              onClick={() => void submit()}
            >
              {busy ? "Saving…" : "Save label"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

export function CredentialField({
  field,
  credential,
  service,
  onChanged,
  onMove,
  canMoveUp = false,
  canMoveDown = false,
}: {
  field: CredentialFieldModel
  credential: CredentialDetails
  service: CredentialService
  onChanged: () => void
  onMove?: (delta: -1 | 1) => void
  canMoveUp?: boolean
  canMoveDown?: boolean
}) {
  const [confirmingRemove, setConfirmingRemove] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function removeField() {
    setBusy(true)
    setError(null)
    try {
      await service.fieldRemove({
        reference: { id: credential.id },
        vaultId: credential.vaultId,
        expectedRevision: credential.revision,
        fieldKey: field.key,
        confirmed: true,
      })
      setConfirmingRemove(false)
      onChanged()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Field removal failed.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <div role="listitem" className="border-b py-3 last:border-0">
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-medium">{field.label}</span>
            <Badge variant="outline">
              {[
                FIELD_TYPE_LABELS[field.fieldType] ?? field.fieldType,
                field.sensitive ? "sensitive" : null,
                field.required ? "required" : null,
              ]
                .filter(Boolean)
                .join(" · ")}
            </Badge>
          </div>
          <p className="mt-0.5 font-mono text-xs text-muted-foreground">key: {field.key}</p>
          {field.description ? (
            <p className="mt-0.5 text-xs text-muted-foreground">{field.description}</p>
          ) : null}
        </div>
      </div>
      <div className="mt-1 flex flex-wrap items-center gap-2">
        <SensitiveValue
          field={field}
          reference={{ id: credential.id }}
          vaultId={credential.vaultId}
          service={service}
          autoClearSeconds={30}
        />
        {onMove ? (
          <span className="flex gap-0.5">
            {canMoveUp ? (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => onMove(-1)}
                title="Move field up"
              >
                <ArrowUp className="size-3.5" />
                <span className="sr-only">Move field up</span>
              </Button>
            ) : null}
            {canMoveDown ? (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => onMove(1)}
                title="Move field down"
              >
                <ArrowDown className="size-3.5" />
                <span className="sr-only">Move field down</span>
              </Button>
            ) : null}
          </span>
        ) : null}
        {field.origin === "custom" ? (
          <>
            <EditFieldLabelDialog
              field={field}
              credential={credential}
              service={service}
              onChanged={onChanged}
            />
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => {
                setError(null)
                setConfirmingRemove(true)
              }}
            >
              <Trash2 className="size-3.5" /> Remove field
            </Button>
          </>
        ) : (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            disabled
            title="Template field labels are fixed by the built-in template schema and cannot be edited."
          >
            <Pencil className="size-3.5" /> Edit label
          </Button>
        )}
      </div>
      <AlertDialog open={confirmingRemove} onOpenChange={setConfirmingRemove}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove custom field?</AlertDialogTitle>
            <AlertDialogDescription>
              The field is archived inside the encrypted vault rather than erased permanently.
              It will no longer be active on this credential.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {error ? <p className="text-sm text-destructive">{error}</p> : null}
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={busy}
              onClick={(event) => {
                event.preventDefault()
                void removeField()
              }}
            >
              Remove field
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

function emptyCustomFieldDraft(): CustomFieldDraft {
  return createCustomFieldDraft()
}

function AddCustomFieldDialog({
  credential,
  service,
  onChanged,
}: {
  credential: CredentialDetails
  service: CredentialService
  onChanged: () => void
}) {
  const [open, setOpen] = useState(false)
  const [fields, setFields] = useState<CustomFieldDraft[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  function openDialog() {
    setFields([emptyCustomFieldDraft()])
    setError(null)
    setOpen(true)
  }

  function closeDialog() {
    setFields([])
    setError(null)
    setOpen(false)
  }

  async function submit() {
    const field = fields[0]
    if (!field || field.key.trim().length === 0) {
      setError("A lowercase field key is required.")
      return
    }
    setBusy(true)
    setError(null)
    try {
      await service.fieldAdd({
        reference: { id: credential.id },
        vaultId: credential.vaultId,
        expectedRevision: credential.revision,
        field: {
          key: field.key,
          label: field.label || field.key,
          ...(field.description ? { description: field.description } : {}),
          fieldType: field.fieldType,
          required: field.required,
          repeatable: field.repeatable,
          sensitive: field.sensitive,
          validation: field.validation,
          ...(field.value ? { value: field.value } : {}),
        },
      })
      closeDialog()
      onChanged()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Custom field creation failed.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <Button type="button" variant="outline" size="sm" onClick={openDialog}>
        <Plus className="size-4" /> Add custom field
      </Button>
      <Dialog
        open={open}
        onOpenChange={(next) => {
          if (next) {
            openDialog()
          } else {
            closeDialog()
          }
        }}
      >
        <DialogContent className="dialog-body sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>Add custom field</DialogTitle>
            <DialogDescription>
              Add one field definition and optionally its initial value. Rust validation remains authoritative.
            </DialogDescription>
          </DialogHeader>
          <CustomFieldBuilder
            fields={fields}
            existingKeys={credential.fields.map((field) => field.key)}
            allowMultiple={false}
            onChange={setFields}
          />
          {error ? <p className="text-sm text-destructive">{error}</p> : null}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={closeDialog}>
              Cancel
            </Button>
            <Button type="button" disabled={busy} onClick={() => void submit()}>
              {busy ? "Adding…" : "Add field"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

export function CredentialActions({
  credential,
  onAction,
}: {
  credential: CredentialDetails
  onAction: (kind: CredentialActionKind, target: CredentialActionTarget) => void
}) {
  // The buttons only open the screen-level shared credential action dialog;
  // rename/duplicate/remove logic (including the exact-name removal
  // confirmation) lives in exactly one place so row context menus and these
  // buttons can never diverge.
  return (
    <div className="flex gap-2">
      <Button
        type="button"
        variant="outline"
        size="sm"
        onClick={() => onAction("rename", credential)}
      >
        <Pencil className="size-4" /> Rename
      </Button>
      <Button
        type="button"
        variant="outline"
        size="sm"
        onClick={() => onAction("duplicate", credential)}
      >
        <Copy className="size-4" /> Duplicate
      </Button>
      <Button
        type="button"
        variant="destructive"
        size="sm"
        onClick={() => onAction("remove", credential)}
      >
        <Trash2 className="size-4" /> Remove
      </Button>
    </div>
  )
}

export function CredentialDetailsPane({
  credential,
  loading,
  service,
  usageReader,
  onChanged,
  onEdit,
  onCredentialAction,
}: {
  credential: CredentialDetails | null
  loading: boolean
  service: CredentialService
  usageReader?: CredentialUsageReader
  onChanged: () => void
  onEdit: () => void
  onCredentialAction: (kind: CredentialActionKind, target: CredentialActionTarget) => void
}) {
  const noteService = useMemo(() => createTauriNoteService(), [])
  const [reorderBusy, setReorderBusy] = useState(false)
  const [reorderError, setReorderError] = useState<string | null>(null)
  if (loading) {
    return (
      <div className="grid gap-3 p-4" aria-busy="true" aria-label="Loading credential details">
        <Skeleton className="h-6 w-1/3" />
        {Array.from({ length: 5 }, (_, index) => (
          <Skeleton key={index} className="h-10 w-full" />
        ))}
      </div>
    )
  }
  if (!credential) {
    return (
      <div className="flex h-full items-center justify-center p-8 text-sm text-muted-foreground">
        Select a credential to view its details.
      </div>
    )
  }
  const currentCredential = credential
  const orderedFields = currentCredential.fields
    .slice()
    .sort((left, right) => left.sortOrder - right.sortOrder)

  async function reorderField(index: number, delta: -1 | 1) {
    const target = index + delta
    if (index < 0 || target < 0 || target >= orderedFields.length) {
      return
    }
    const orderedKeys = orderedFields.map((field) => field.key)
    const [moved] = orderedKeys.splice(index, 1)
    orderedKeys.splice(target, 0, moved)
    setReorderBusy(true)
    setReorderError(null)
    try {
      await service.fieldReorder({
        reference: { id: currentCredential.id },
        vaultId: currentCredential.vaultId,
        expectedRevision: currentCredential.revision,
        orderedKeys,
      })
      onChanged()
    } catch (cause) {
      setReorderError(cause instanceof Error ? cause.message : "Field reorder failed.")
    } finally {
      setReorderBusy(false)
    }
  }

  return (
    <div className="mx-auto grid w-full max-w-2xl gap-4 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="break-words text-lg font-semibold">{credential.name}</h2>
          {credential.description ? (
            <p className="text-sm text-muted-foreground">{credential.description}</p>
          ) : null}
          <p className="mt-1 break-words text-xs text-muted-foreground">
            {credential.templateId} · revision {credential.revision} · updated {formatTimestamp(credential.updatedAt)}
          </p>
          {credential.tags.length > 0 ? (
            <div className="mt-1 flex flex-wrap gap-1">
              {credential.tags.map((tag) => (
                <Badge key={tag} variant="outline">{tag}</Badge>
              ))}
            </div>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center justify-end gap-2">
          <CredentialActions
            credential={credential}
            onAction={onCredentialAction}
          />
          <Button type="button" variant="outline" size="sm" onClick={onEdit}>
            Edit fields
          </Button>
          <AddCustomFieldDialog
            credential={credential}
            service={service}
            onChanged={onChanged}
          />
        </div>
      </div>
      {reorderError ? <p className="text-sm text-destructive">{reorderError}</p> : null}
      <AttachedNotes credential={credential} service={noteService} />
      {orderedFields.length === 0 ? (
        <p className="py-4 text-sm text-muted-foreground">
          No fields on this credential yet. Add a custom field to start.
        </p>
      ) : null}
      <div role="list" aria-label="Fields">
        {orderedFields.map((field, index) => (
          <CredentialField
            key={field.key}
            field={field}
            credential={credential}
            service={service}
            onChanged={onChanged}
            onMove={(delta) => void reorderField(index, delta)}
            canMoveUp={!reorderBusy && index > 0}
            canMoveDown={!reorderBusy && index < orderedFields.length - 1}
          />
        ))}
      </div>
      <CredentialUsageSection credentialId={credential.id} reader={usageReader} />
    </div>
  )
}
