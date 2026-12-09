import { useMemo, useState } from "react"
import { ArrowDown, ArrowUp, Copy, MoreHorizontal, Pencil, Plus, Trash2 } from "lucide-react"

import { DetailItem, DetailList } from "@/components/layout/section"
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
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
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
        <DialogContent size="md">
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
              <code className="min-w-0 rounded border bg-muted px-2 py-1 font-mono text-xs break-all">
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
            {error ? (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}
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
      <div className="min-w-0">
        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
          <span className="text-sm font-medium">{field.label}</span>
          <span
            className="text-xs text-muted-foreground"
            title={
              field.origin === "template"
                ? "Template field labels are fixed by the built-in template schema and cannot be edited."
                : undefined
            }
          >
            {[
              FIELD_TYPE_LABELS[field.fieldType] ?? field.fieldType,
              field.sensitive ? "sensitive" : null,
              field.required ? "required" : null,
            ]
              .filter(Boolean)
              .join(" · ")}
          </span>
        </div>
        <p className="mt-0.5 font-mono text-xs text-muted-foreground">key: {field.key}</p>
        {field.description ? (
          <p className="mt-0.5 text-xs text-muted-foreground">{field.description}</p>
        ) : null}
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <SensitiveValue
          field={field}
          reference={{ id: credential.id }}
          vaultId={credential.vaultId}
          service={service}
          autoClearSeconds={30}
        />
        <div className="flex-1" />
        {onMove && (canMoveUp || canMoveDown) ? (
          <span className="flex gap-0.5">
            {canMoveUp ? (
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                onClick={() => onMove(-1)}
                title="Move field up"
                aria-label="Move field up"
              >
                <ArrowUp className="size-3.5" />
              </Button>
            ) : null}
            {canMoveDown ? (
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                onClick={() => onMove(1)}
                title="Move field down"
                aria-label="Move field down"
              >
                <ArrowDown className="size-3.5" />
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
        ) : null}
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
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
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
        <DialogContent size="xl" className="dialog-frame">
          <DialogHeader>
            <DialogTitle>Add custom field</DialogTitle>
            <DialogDescription>
              Add one field definition and optionally its initial value. Rust validation remains authoritative.
            </DialogDescription>
          </DialogHeader>
          <div className="dialog-scroll">
          <div className="grid gap-3">
          <CustomFieldBuilder
            fields={fields}
            existingKeys={credential.fields.map((field) => field.key)}
            allowMultiple={false}
            onChange={setFields}
          />
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
          </div>
          </div>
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
  // Every item opens the same screen-level dialog as the row context menu,
  // so the two entry points can never diverge.
  return (
    <div className="flex items-center gap-2">
      <Button
        type="button"
        variant="outline"
        size="sm"
        onClick={() => onAction("rename", credential)}
      >
        <Pencil className="size-4" /> Rename
      </Button>
      <DropdownMenu>
        <DropdownMenuTrigger
          render={
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              aria-label="More credential actions"
            />
          }
        >
          <MoreHorizontal className="size-4" aria-hidden="true" />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-48">
          <DropdownMenuItem onClick={() => onAction("duplicate", credential)}>
            <Copy className="size-4" /> Duplicate
          </DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuItem
            variant="destructive"
            onClick={() => onAction("remove", credential)}
          >
            <Trash2 className="size-4" /> Remove
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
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
      <Empty className="h-full">
        <EmptyHeader>
          <EmptyTitle>Nothing selected</EmptyTitle>
          <EmptyDescription>
            Choose a credential from the list to inspect its fields, notes, and recorded usage.
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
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
    <div className="grid w-full gap-3 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="break-words text-panel-title leading-6 font-semibold">
            {credential.name}
          </h2>
          {credential.description ? (
            <p className="mt-1 text-sm leading-5 text-muted-foreground">
              {credential.description}
            </p>
          ) : null}
          <p className="mt-1 text-xs text-muted-foreground">
            Updated <span className="font-technical">{formatTimestamp(credential.updatedAt)}</span>
          </p>
          {credential.tags.length > 0 ? (
            <div className="mt-2 flex flex-wrap gap-1">
              {credential.tags.map((tag) => (
                <Badge key={tag} variant="outline">
                  {tag}
                </Badge>
              ))}
            </div>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center justify-end gap-2">
          <Button type="button" size="sm" onClick={onEdit}>
            Edit fields
          </Button>
          <CredentialActions
            credential={credential}
            onAction={onCredentialAction}
          />
        </div>
      </div>
      <Tabs defaultValue="fields" className="gap-3">
        <TabsList variant="line" className="max-w-full justify-start overflow-x-auto">
          <TabsTrigger value="fields">Fields</TabsTrigger>
          <TabsTrigger value="notes">Notes</TabsTrigger>
          <TabsTrigger value="usage">Usage</TabsTrigger>
          <TabsTrigger value="details">Details</TabsTrigger>
        </TabsList>
        <TabsContent value="fields" className="grid gap-3">
          {reorderError ? (
            <Alert variant="destructive">
              <AlertDescription>{reorderError}</AlertDescription>
            </Alert>
          ) : null}
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-medium">Fields</h3>
            <AddCustomFieldDialog
              credential={credential}
              service={service}
              onChanged={onChanged}
            />
          </div>
          {orderedFields.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>No fields yet</EmptyTitle>
                <EmptyDescription>
                  Add a custom field to start storing values on this credential.
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : null}
          <div role="list" aria-label="Fields" className="border-t">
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
        </TabsContent>
        <TabsContent value="notes">
          <AttachedNotes credential={credential} service={noteService} />
        </TabsContent>
        <TabsContent value="usage">
          <CredentialUsageSection credentialId={credential.id} reader={usageReader} />
        </TabsContent>
        <TabsContent value="details">
          <DetailList columns={3} className="border-t pt-4 text-xs">
            <DetailItem mono label="Template" value={`${credential.templateId} v${credential.templateVersion}`} />
            <DetailItem mono label="Revision" value={String(credential.revision)} />
            <DetailItem mono label="Created" value={formatTimestamp(credential.createdAt)} />
            <DetailItem mono label="Updated" value={formatTimestamp(credential.updatedAt)} />
            <DetailItem mono label="Expires" value={credential.expiresAt ? formatTimestamp(credential.expiresAt) : "never"} />
            <DetailItem mono label="Rotation interval" value={credential.rotationIntervalDays ? `${credential.rotationIntervalDays} days` : "not set"} />
            <DetailItem mono label="Last rotated" value={credential.lastRotatedAt ? formatTimestamp(credential.lastRotatedAt) : "never"} />
            <DetailItem mono label="Last verified" value={credential.lastVerifiedAt ? formatTimestamp(credential.lastVerifiedAt) : "never"} />
            <DetailItem label="Production sensitive" value={credential.productionSensitive ? "yes" : "no"} />
          </DetailList>
        </TabsContent>
      </Tabs>
    </div>
  )
}
