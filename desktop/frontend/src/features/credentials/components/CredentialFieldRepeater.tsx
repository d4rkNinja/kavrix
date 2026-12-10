import { ArrowDown, ArrowUp, ChevronDown, Plus, X } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import type {
  CredentialFieldType,
  CustomFieldInput,
  FieldValueInput,
} from "../contracts"
import { FIELD_TYPES, FIELD_TYPE_LABELS, INHERENTLY_SENSITIVE_FIELD_TYPES } from "../contracts"
import { CredentialFieldRenderer } from "./CredentialFieldRenderer"

export interface CredentialFieldDraft extends CustomFieldInput {
  /**
   * Stable local editing identity. It is never submitted over IPC: it exists
   * only so React keys (and renderer state) follow the draft when fields are
   * reordered, instead of sticking to a position.
   */
  draftId: string
  /** Stored template/custom identity for drafts seeded from an existing
   * credential. Absent for newly added fields. */
  fieldId?: string
  /** Stored stable key for existing fields. Absent for new fields, whose
   * key the Rust service generates on submit. */
  key?: string
  origin?: "template" | "custom"
  /** Whether an existing field's stored value is staged for clearing. */
  clearValue?: boolean
  /** Original label of an existing custom field (relabel detection). */
  originalLabel?: string
}

let nextDraftSequence = 0

export function createCredentialFieldDraft(
  patch: Partial<CredentialFieldDraft> = {},
): CredentialFieldDraft {
  nextDraftSequence += 1
  return {
    draftId: `draft-${nextDraftSequence}`,
    label: "",
    fieldType: "text",
    required: false,
    repeatable: false,
    sensitive: false,
    validation: { allowedSchemes: [] },
    ...patch,
  }
}

/** Suggests a field name from the type, counter-suffixed on collision. */
export function suggestedFieldLabel(
  fieldType: CredentialFieldType,
  existingLabels: string[],
): string {
  const base = FIELD_TYPE_LABELS[fieldType]
  const taken = new Set(existingLabels.map((label) => label.trim().toLowerCase()))
  if (!taken.has(base.toLowerCase())) {
    return base
  }
  let suffix = 2
  while (taken.has(`${base} ${suffix}`.toLowerCase())) {
    suffix += 1
  }
  return `${base} ${suffix}`
}

function effectiveSensitive(draft: CredentialFieldDraft): boolean {
  return (
    INHERENTLY_SENSITIVE_FIELD_TYPES.has(draft.fieldType) || draft.sensitive === true
  )
}

export function CredentialFieldRepeater({
  fields,
  onChange,
  allowMultiple = true,
  heading = "Fields",
}: {
  fields: CredentialFieldDraft[]
  onChange: (fields: CredentialFieldDraft[]) => void
  allowMultiple?: boolean
  heading?: string
}) {
  function update(index: number, patch: Partial<CredentialFieldDraft>) {
    onChange(fields.map((field, i) => (i === index ? { ...field, ...patch } : field)))
  }

  function move(index: number, delta: number) {
    const next = [...fields]
    const [item] = next.splice(index, 1)
    next.splice(index + delta, 0, item)
    onChange(next)
  }

  function add(fieldType?: CredentialFieldType) {
    const type = fieldType ?? "text"
    onChange([
      ...fields,
      createCredentialFieldDraft({
        fieldType: type,
        label: suggestedFieldLabel(
          type,
          fields.map((field) => field.label),
        ),
        ...(INHERENTLY_SENSITIVE_FIELD_TYPES.has(type) ? { sensitive: true } : {}),
      }),
    ])
  }

  return (
    <div className="grid gap-3">
      <div className="grid gap-1">
        <span className="text-sm leading-none font-medium">{heading}</span>
        <p className="text-xs text-muted-foreground">
          A credential is a collection of related fields. Add as many as you
          need; the service assigns each field a stable internal identity.
        </p>
      </div>
      {fields.map((field, index) => {
        const inherentlySensitive = INHERENTLY_SENSITIVE_FIELD_TYPES.has(field.fieldType)
        const sensitive = effectiveSensitive(field)
        const isExisting = field.fieldId !== undefined
        const templateFixed = field.origin === "template"
        return (
          <div key={field.draftId} className="grid gap-2">
            <div className="flex flex-wrap items-end gap-2">
              <div className="grid min-w-44 flex-1 gap-1">
                <Label htmlFor={`cf-label-${field.draftId}`}>Field name</Label>
                <Input
                  id={`cf-label-${field.draftId}`}
                  value={field.label}
                  disabled={templateFixed}
                  onChange={(event) => update(index, { label: event.target.value })}
                  placeholder={FIELD_TYPE_LABELS[field.fieldType]}
                />
              </div>
              <div className="grid w-44 gap-1">
                <Label htmlFor={`cf-type-${field.draftId}`}>Type</Label>
                <Select
                  value={field.fieldType}
                  disabled={isExisting}
                  onValueChange={(next) => {
                    if (!next) return
                    const fieldType = next as CredentialFieldType
                    // Type change invalidates the staged value shape: clear it
                    // and remount the renderer empty. A secret-typed value is
                    // never reinterpreted as a non-secret one (and vice versa)
                    // — the renderer remounts with the new sensitivity.
                    update(index, {
                      fieldType,
                      value: undefined,
                      ...(INHERENTLY_SENSITIVE_FIELD_TYPES.has(fieldType)
                        ? { sensitive: true }
                        : {}),
                    })
                  }}
                >
                  <SelectTrigger id={`cf-type-${field.draftId}`}>
                    <SelectValue>{FIELD_TYPE_LABELS[field.fieldType]}</SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    {FIELD_TYPES.map((type) => (
                      <SelectItem key={type} value={type}>
                        {FIELD_TYPE_LABELS[type]}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="flex gap-1 pb-0.5">
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  disabled={index === 0}
                  onClick={() => move(index, -1)}
                  title="Move field up"
                  aria-label={`Move ${field.label || FIELD_TYPE_LABELS[field.fieldType]} up`}
                >
                  <ArrowUp className="size-4" />
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  disabled={index === fields.length - 1}
                  onClick={() => move(index, 1)}
                  title="Move field down"
                  aria-label={`Move ${field.label || FIELD_TYPE_LABELS[field.fieldType]} down`}
                >
                  <ArrowDown className="size-4" />
                </Button>
                {!templateFixed ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    onClick={() => onChange(fields.filter((_, i) => i !== index))}
                    title={
                      isExisting
                        ? "Remove field (its stored value is archived)"
                        : "Remove field"
                    }
                    aria-label={`Remove ${field.label || FIELD_TYPE_LABELS[field.fieldType]}`}
                  >
                    <X className="size-4" />
                  </Button>
                ) : null}
              </div>
            </div>
            {isExisting ? (
              <CredentialFieldRenderer
                key={`${field.draftId}:${field.fieldType}:${String(sensitive)}:${String(field.repeatable)}`}
                fieldKey={field.key ?? field.draftId}
                fieldType={field.fieldType}
                mode="edit"
                sensitive={sensitive}
                required={field.required}
                repeatable={field.repeatable}
                label={`${field.label} value`}
                onChange={(value: FieldValueInput | undefined) => {
                  update(index, {
                    value,
                    ...(value !== undefined ? { clearValue: false } : {}),
                  })
                }}
              />
            ) : (
              <CredentialFieldRenderer
                key={`${field.draftId}:${field.fieldType}:${String(sensitive)}:${String(field.repeatable)}`}
                fieldKey={field.draftId}
                fieldType={field.fieldType}
                mode="create"
                sensitive={sensitive}
                required={field.required}
                repeatable={field.repeatable}
                label={`${field.label || FIELD_TYPE_LABELS[field.fieldType]} value`}
                onChange={(value: FieldValueInput | undefined) =>
                  update(index, { value })
                }
              />
            )}
            {field.description ? (
              <p className="text-xs text-muted-foreground">{field.description}</p>
            ) : null}
            {isExisting && field.clearValue ? (
              <p className="text-xs text-muted-foreground">
                The stored value will be cleared when you save.
              </p>
            ) : null}
            <Collapsible>
              <CollapsibleTrigger variant="inline">
                Field settings <ChevronDown className="size-3.5" />
              </CollapsibleTrigger>
              <CollapsibleContent>
                <div className="grid gap-2 pt-2 pl-1">
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
                    <span className="flex items-center gap-1.5">
                      <Checkbox
                        id={`cf-required-${field.draftId}`}
                        checked={field.required}
                        disabled={isExisting}
                        onCheckedChange={(c) =>
                          update(index, { required: c === true })
                        }
                      />
                      <Label htmlFor={`cf-required-${field.draftId}`}>Required</Label>
                    </span>
                    <span className="flex items-center gap-1.5">
                      <Checkbox
                        id={`cf-repeatable-${field.draftId}`}
                        checked={field.repeatable}
                        disabled={isExisting}
                        onCheckedChange={(c) =>
                          update(index, { repeatable: c === true, value: undefined })
                        }
                      />
                      <Label htmlFor={`cf-repeatable-${field.draftId}`}>Repeatable</Label>
                    </span>
                    <span className="flex items-center gap-1.5">
                      <Checkbox
                        id={`cf-sensitive-${field.draftId}`}
                        checked={sensitive}
                        disabled={inherentlySensitive || isExisting}
                        onCheckedChange={(c) =>
                          update(index, { sensitive: c === true, value: undefined })
                        }
                        aria-describedby={
                          inherentlySensitive
                            ? `cf-sensitive-note-${field.draftId}`
                            : undefined
                        }
                      />
                      <Label htmlFor={`cf-sensitive-${field.draftId}`}>Sensitive</Label>
                    </span>
                    {isExisting ? (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() =>
                          update(index, {
                            value: undefined,
                            clearValue: !field.clearValue,
                          })
                        }
                      >
                        {field.clearValue ? "Cancel clear" : "Clear stored value"}
                      </Button>
                    ) : null}
                  </div>
                  {inherentlySensitive ? (
                    <p
                      id={`cf-sensitive-note-${field.draftId}`}
                      className="text-xs text-muted-foreground"
                    >
                      {FIELD_TYPE_LABELS[field.fieldType]} values are inherently
                      sensitive; the stored field always stays sensitive.
                    </p>
                  ) : null}
                  {isExisting ? (
                    <p className="text-xs text-muted-foreground">
                      Type, sensitivity, and requirements are fixed for a stored
                      field — remove the field and add a replacement to change
                      them. The internal key never changes.
                    </p>
                  ) : null}
                  <div className="grid gap-1">
                    <Label htmlFor={`cf-description-${field.draftId}`}>
                      Description (optional)
                    </Label>
                    <Input
                      id={`cf-description-${field.draftId}`}
                      value={field.description ?? ""}
                      disabled={templateFixed}
                      onChange={(event) =>
                        update(index, {
                          description: event.target.value || undefined,
                        })
                      }
                    />
                  </div>
                </div>
              </CollapsibleContent>
            </Collapsible>
          </div>
        )
      })}
      {allowMultiple ? (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => add()}>
            <Plus className="size-4" /> Add field
          </Button>
          <Select onValueChange={(next) => next && add(next as CredentialFieldType)}>
            <SelectTrigger
              className="w-auto"
              size="sm"
              aria-label="Add field of type"
            >
              <SelectValue placeholder="Add field of type…" />
            </SelectTrigger>
            <SelectContent>
              {FIELD_TYPES.map((type) => (
                <SelectItem key={type} value={type}>
                  {FIELD_TYPE_LABELS[type]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      ) : null}
    </div>
  )
}
