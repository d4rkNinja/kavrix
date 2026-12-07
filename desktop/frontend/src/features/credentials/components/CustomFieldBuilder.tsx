import { ArrowDown, ArrowUp, Plus, X } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import type { CustomFieldInput, FieldValueInput } from "../contracts"
import { FIELD_TYPES, FIELD_TYPE_LABELS, INHERENTLY_SENSITIVE_FIELD_TYPES } from "../contracts"
import { CredentialFieldRenderer } from "./CredentialFieldRenderer"

export interface CustomFieldDraft extends CustomFieldInput {
  key: string
  /**
   * Stable local editing identity. It is never submitted over IPC: it exists
   * only so React keys follow the draft when fields are reordered or their
   * machine key is typed, instead of renderer state sticking to a position.
   */
  draftId: string
}

let nextDraftSequence = 0

/**
 * Creates a fresh empty draft with a unique local identity. Identities are
 * presentation-only conveniences and carry no business meaning.
 */
export function createCustomFieldDraft(): CustomFieldDraft {
  nextDraftSequence += 1
  return {
    draftId: `draft-${nextDraftSequence}`,
    key: "",
    label: "",
    fieldType: "text",
    required: false,
    repeatable: false,
    sensitive: false,
    validation: { allowedSchemes: [] },
  }
}

export function CustomFieldBuilder({
  fields,
  existingKeys,
  allowMultiple = true,
  onChange,
}: {
  fields: CustomFieldDraft[]
  existingKeys: string[]
  allowMultiple?: boolean
  onChange: (fields: CustomFieldDraft[]) => void
}) {
  const taken = new Set(existingKeys)

  function update(index: number, patch: Partial<CustomFieldDraft>) {
    onChange(fields.map((field, i) => (i === index ? { ...field, ...patch } : field)))
  }

  function move(index: number, delta: number) {
    const next = [...fields]
    const [item] = next.splice(index, 1)
    next.splice(index + delta, 0, item)
    onChange(next)
  }

  function add() {
    onChange([...fields, createCustomFieldDraft()])
  }

  return (
    <div className="grid gap-3">
      {fields.map((field, index) => {
        const duplicate =
          field.key.length > 0 &&
          (taken.has(field.key) ||
            fields.filter((candidate) => candidate.key === field.key).length > 1)
        const malformed =
          field.key.length > 0 && !/^[a-z][a-z0-9._-]*$/.test(field.key)
        const inherentlySensitive = INHERENTLY_SENSITIVE_FIELD_TYPES.has(field.fieldType)
        const effectiveSensitive = inherentlySensitive || field.sensitive === true
        return (
          <fieldset key={field.draftId} className="grid gap-2 rounded-md border p-3">
            <legend className="px-1 text-xs font-medium">Custom field {index + 1}</legend>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div className="grid gap-1">
                <Label htmlFor={`cf-key-${field.draftId}`}>Key</Label>
                <Input
                  id={`cf-key-${field.draftId}`}
                  value={field.key}
                  onChange={(event) => update(index, { key: event.target.value })}
                  placeholder="lowercase-key"
                  aria-invalid={duplicate || malformed}
                  aria-describedby={
                    duplicate
                      ? `cf-key-duplicate-${field.draftId}`
                      : malformed
                        ? `cf-key-malformed-${field.draftId}`
                        : undefined
                  }
                />
                {duplicate ? (
                  <p id={`cf-key-duplicate-${field.draftId}`} className="text-xs text-destructive">
                    Key already used.
                  </p>
                ) : null}
                {malformed ? (
                  <p id={`cf-key-malformed-${field.draftId}`} className="text-xs text-destructive">
                    Use lowercase letters, digits, dots, underscores, or hyphens; start with a letter.
                  </p>
                ) : null}
              </div>
              <div className="grid gap-1">
                <Label htmlFor={`cf-label-${field.draftId}`}>Label</Label>
                <Input
                  id={`cf-label-${field.draftId}`}
                  value={field.label}
                  onChange={(event) => update(index, { label: event.target.value })}
                />
              </div>
            </div>
            <div className="grid gap-1">
              <Label htmlFor={`cf-description-${field.draftId}`}>Description</Label>
              <Input
                id={`cf-description-${field.draftId}`}
                value={field.description ?? ""}
                onChange={(event) =>
                  update(index, {
                    description: event.target.value || undefined,
                  })
                }
              />
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div className="grid gap-1">
                <Label htmlFor={`cf-type-${field.draftId}`}>Type</Label>
                <Select
                  value={field.fieldType}
                  onValueChange={(next) => {
                    if (!next) return
                    const fieldType = next
                    // Changing type invalidates the current input shape: the
                    // staged value is cleared and the renderer remounts empty
                    // instead of reinterpreting stale text. Inherently
                    // sensitive types cannot be downgraded, mirroring the
                    // authoritative Rust rule as a UX convenience only.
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
              <div className="flex flex-wrap items-end gap-4 pb-1">
                <span className="flex items-center gap-1.5">
                  <Checkbox
                    id={`cf-required-${field.draftId}`}
                    checked={field.required}
                    onCheckedChange={(c) => update(index, { required: c === true })}
                  />
                  <Label htmlFor={`cf-required-${field.draftId}`}>Required</Label>
                </span>
                <span className="flex items-center gap-1.5">
                  <Checkbox
                    id={`cf-repeatable-${field.draftId}`}
                    checked={field.repeatable}
                    onCheckedChange={(c) =>
                      update(index, { repeatable: c === true, value: undefined })
                    }
                  />
                  <Label htmlFor={`cf-repeatable-${field.draftId}`}>Repeatable</Label>
                </span>
                <span className="flex items-center gap-1.5">
                  <Checkbox
                    id={`cf-sensitive-${field.draftId}`}
                    checked={effectiveSensitive}
                    disabled={inherentlySensitive}
                    onCheckedChange={(c) =>
                      update(index, { sensitive: c === true, value: undefined })
                    }
                    aria-describedby={
                      inherentlySensitive ? `cf-sensitive-note-${field.draftId}` : undefined
                    }
                  />
                  <Label htmlFor={`cf-sensitive-${field.draftId}`}>Sensitive</Label>
                </span>
              </div>
            </div>
            {inherentlySensitive ? (
              <p id={`cf-sensitive-note-${field.draftId}`} className="text-xs text-muted-foreground">
                {FIELD_TYPE_LABELS[field.fieldType]} values are inherently sensitive. Sensitivity
                cannot be downgraded for this type.
              </p>
            ) : null}
            <CredentialFieldRenderer
              key={`${field.draftId}:${field.fieldType}:${String(effectiveSensitive)}:${String(field.repeatable)}`}
              fieldKey={field.key || `custom-${index}`}
              fieldType={field.fieldType}
              mode="create"
              sensitive={effectiveSensitive}
              required={field.required}
              repeatable={field.repeatable}
              label={`${field.label || "Custom field"} value`}
              onChange={(value: FieldValueInput | undefined) =>
                update(index, { value })
              }
            />
            <div className="flex justify-end gap-1">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={index === 0}
                onClick={() => move(index, -1)}
                title="Move up"
              >
                <ArrowUp className="size-4" />
                <span className="sr-only">Move up</span>
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={index === fields.length - 1}
                onClick={() => move(index, 1)}
                title="Move down"
              >
                <ArrowDown className="size-4" />
                <span className="sr-only">Move down</span>
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => onChange(fields.filter((_, i) => i !== index))}
                title="Remove custom field"
              >
                <X className="size-4" />
                <span className="sr-only">Remove</span>
              </Button>
            </div>
          </fieldset>
        )
      })}
      {allowMultiple || fields.length === 0 ? (
        <Button type="button" variant="outline" size="sm" onClick={add}>
          <Plus className="size-4" /> Add custom field
        </Button>
      ) : null}
    </div>
  )
}
