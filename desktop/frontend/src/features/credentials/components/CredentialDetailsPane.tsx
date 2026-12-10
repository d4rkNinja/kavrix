import { useMemo, useState } from "react"
import { ArrowDown, ArrowUp, ChevronDown, Copy, FolderInput, MoreHorizontal, Pencil, Plus, Tag as TagIcon, Trash2 } from "lucide-react"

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
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { Skeleton } from "@/components/ui/skeleton"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import type { FolderDetails, TagDetails } from "@/features/organization/contracts"
import { TagBadge } from "@/features/organization/components/TagBadge"
import { CredentialBreadcrumb } from "./CredentialBreadcrumbs"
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
import {
  CredentialFieldRepeater,
  createCredentialFieldDraft,
  type CredentialFieldDraft,
} from "./CredentialFieldRepeater"

/**
 * Label editing for inline fields. Fields stored from a legacy template
 * group keep their fixed labels: the control is disabled with an explicit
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
                ? "This field's label is fixed by the stored template schema and cannot be edited."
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

function emptyFieldDraft(): CredentialFieldDraft {
  return createCredentialFieldDraft({ fieldType: "secret", sensitive: true })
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
  const [fields, setFields] = useState<CredentialFieldDraft[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  function openDialog() {
    setFields([emptyFieldDraft()])
    setError(null)
    setOpen(true)
  }

  function closeDialog() {
    setFields([])
    setError(null)
    setOpen(false)
  }

  async function submit() {
    if (fields.length === 0) {
      setError("Add at least one field.")
      return
    }
    setBusy(true)
    setError(null)
    try {
      // Each add is its own engine transaction; thread the revision forward
      // via read-back so a multi-field add never uses a stale precondition.
      let revision = credential.revision
      for (const field of fields) {
        const added = await service.fieldAdd({
          reference: { id: credential.id },
          vaultId: credential.vaultId,
          expectedRevision: revision,
          field: {
            label: (field.label || FIELD_TYPE_LABELS[field.fieldType]).trim(),
            ...(field.description ? { description: field.description } : {}),
            fieldType: field.fieldType,
            required: field.required,
            repeatable: field.repeatable,
            ...(field.sensitive !== undefined ? { sensitive: field.sensitive } : {}),
            validation: field.validation,
            ...(field.value ? { value: field.value } : {}),
          },
        })
        revision = added.credentialRevision
        const refreshed = await service.get({
          reference: { id: credential.id },
          vaultId: credential.vaultId,
        })
        revision = refreshed.revision
      }
      closeDialog()
      onChanged()
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : "Custom field creation failed.",
      )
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
            <DialogTitle>Add fields</DialogTitle>
            <DialogDescription>
              Add one or more fields and optionally their initial values. The
              service assigns stable internal identities; Rust validation
              remains authoritative.
            </DialogDescription>
          </DialogHeader>
          <div className="dialog-scroll">
          <div className="grid gap-3">
          <CredentialFieldRepeater
            fields={fields}
            heading="New fields"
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
  onMove,
  onManageTags,
}: {
  credential: CredentialDetails
  onAction: (kind: CredentialActionKind, target: CredentialActionTarget) => void
  onMove?: () => void
  onManageTags?: () => void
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
        <DropdownMenuContent align="end" className="w-56">
          {onMove ? (
            <DropdownMenuItem onClick={onMove}>
              <FolderInput className="size-4" /> Move to folder…
            </DropdownMenuItem>
          ) : null}
          {onManageTags ? (
            <DropdownMenuItem onClick={onManageTags}>
              <TagIcon className="size-4" /> Manage tags…
            </DropdownMenuItem>
          ) : null}
          {onMove || onManageTags ? <DropdownMenuSeparator /> : null}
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
  folders = [],
  tags = [],
  vaultLabel,
  onChanged,
  onEdit,
  onCredentialAction,
  onMove,
  onManageTags,
  onSelectTag,
  onOpenFolder,
}: {
  credential: CredentialDetails | null
  loading: boolean
  service: CredentialService
  usageReader?: CredentialUsageReader
  /** All folders (for breadcrumb derivation); empty when unavailable. */
  folders?: FolderDetails[]
  /** Managed tag definitions keyed by id for colored chips. */
  tags?: TagDetails[]
  vaultLabel?: string
  onChanged: () => void
  onEdit: () => void
  onCredentialAction: (kind: CredentialActionKind, target: CredentialActionTarget) => void
  onMove?: () => void
  onManageTags?: () => void
  /** Clicking a tag chip filters the workspace to that tag's collection. */
  onSelectTag?: (tag: TagDetails) => void
  /** Clicking a breadcrumb folder segment navigates the location there. */
  onOpenFolder?: (folder: FolderDetails | null) => void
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

  const tagsById = new Map(tags.map((tag) => [tag.id, tag]))
  const tagByNormalized = new Map(
    tags.map((tag) => [tag.normalizedName, tag]),
  )

  return (
    <div className="grid w-full gap-3 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="break-words text-panel-title leading-6 font-semibold">
            {credential.name}
          </h2>
          <CredentialBreadcrumb
            vaultLabel={vaultLabel}
            folders={folders}
            folderId={credential.folderId ?? null}
            credentialName={credential.name}
            onOpenFolder={(folder) => onOpenFolder?.(folder)}
          />
          {credential.description ? (
            <p className="mt-1 text-sm leading-5 text-muted-foreground">
              {credential.description}
            </p>
          ) : null}
          <p className="mt-1 text-xs text-muted-foreground">
            Updated <span className="font-technical">{formatTimestamp(credential.updatedAt)}</span>
          </p>
          {credential.tags.length > 0 ? (
            <div className="mt-2 flex flex-wrap gap-1" aria-label="Tags on this credential">
              {credential.tags.map((tagName) => {
                const managed =
                  tagsById.get(tagName) ??
                  tagByNormalized.get(tagName.normalize("NFKC").trim().toLowerCase())
                if (!managed) {
                  return (
                    <Badge key={tagName} variant="outline">
                      {tagName}
                    </Badge>
                  )
                }
                const chip = (
                  <TagBadge tag={managed}>
                    <span className="max-w-48 truncate" title={managed.name}>
                      {managed.name}
                    </span>
                  </TagBadge>
                )
                if (!onSelectTag) return <span key={tagName}>{chip}</span>
                return (
                  <button
                    key={tagName}
                    type="button"
                    onClick={() => onSelectTag(managed)}
                    aria-label={`Filter by tag ${managed.name}`}
                    title={`Filter by tag ${managed.name}`}
                    className="rounded-full transition-opacity hover:opacity-85 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none"
                  >
                    {chip}
                  </button>
                )
              })}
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
            onMove={onMove}
            onManageTags={onManageTags}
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
        <TabsContent value="details" className="grid gap-3">
          <DetailList columns={3} className="border-t pt-4 text-xs">
            <DetailItem label="Template" value={credential.templateId} />
            <DetailItem label="Folder" value={credential.folderId ? (folders.find((folder) => folder.id === credential.folderId)?.path ?? "Vault folder") : "Vault root"} />
            <DetailItem label="Tags" value={credential.tags.length > 0 ? credential.tags.join(", ") : "none"} />
            <DetailItem label="Created" value={formatTimestamp(credential.createdAt)} />
            <DetailItem label="Updated" value={formatTimestamp(credential.updatedAt)} />
            <DetailItem label="Expires" value={credential.expiresAt ? formatTimestamp(credential.expiresAt) : "never"} />
            <DetailItem label="Rotation interval" value={credential.rotationIntervalDays ? `${credential.rotationIntervalDays} days` : "not set"} />
            <DetailItem label="Last rotated" value={credential.lastRotatedAt ? formatTimestamp(credential.lastRotatedAt) : "never"} />
            <DetailItem label="Last verified" value={credential.lastVerifiedAt ? formatTimestamp(credential.lastVerifiedAt) : "never"} />
            <DetailItem label="Production sensitive" value={credential.productionSensitive ? "yes" : "no"} />
            <DetailItem label="Favorite" value={credential.favorite ? "yes" : "no"} />
          </DetailList>
          <Collapsible>
            <CollapsibleTrigger variant="inline">
              Advanced <ChevronDown className="size-3.5" aria-hidden="true" />
            </CollapsibleTrigger>
            <CollapsibleContent>
              <DetailList columns={3} className="border-t pt-3 text-xs">
                <DetailItem mono label="Credential ID" value={credential.id} />
                <DetailItem mono label="Revision" value={String(credential.revision)} />
                <DetailItem mono label="Field keys" value={orderedFields.map((field) => field.key).join(", ") || "none"} />
              </DetailList>
            </CollapsibleContent>
          </Collapsible>
          <p className="text-xs text-muted-foreground">
            Recorded activity for this credential is under the Usage tab; version
            snapshots are preserved in the encrypted vault history.
          </p>
        </TabsContent>
      </Tabs>
    </div>
  )
}
