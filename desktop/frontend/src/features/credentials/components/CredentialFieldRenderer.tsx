import { useId, useState } from "react"
import { Eye, EyeOff } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { DateTimePicker } from "@/components/ui/date-time-picker"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import type { CredentialFieldType, FieldValueInput } from "../contracts"

const SECRET_LIKE = new Set<CredentialFieldType>([
  "secret",
  "password",
  "api-key",
  "access-token",
  "connection-string",
  "private-key",
  "totp-secret",
])

const TEXTAREA_TYPES = new Set<CredentialFieldType>([
  "multiline",
  "json",
  "private-key",
  "public-key",
  "certificate",
])

function splitLines(value: string): string[] {
  return value
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
}

/**
 * Parses `KEY=value` lines for the environment-map input convenience editor.
 *
 * Rust requires every entry classification to match the field sensitivity, so
 * the emitted classification is uniform: a sensitive field submits every entry
 * as secret and a non-sensitive field submits every entry as non-secret.
 * Mixed classifications are never submitted. A `KEY!` secret marker is
 * redundant (but harmless) on a sensitive field; on a non-sensitive field it
 * expresses a secrecy intent the field cannot honor, so the line fails closed
 * as unsubmitted input instead of being silently weakened to non-secret.
 */
function parseEnvironmentMap(
  value: string,
  sensitive: boolean,
): {
  entries: { key: string; value: string; secret: boolean }[]
  invalidLines: number
  mismatchedSecretMarkers: number
} {
  const entries: { key: string; value: string; secret: boolean }[] = []
  let invalidLines = 0
  let mismatchedSecretMarkers = 0
  for (const line of splitLines(value)) {
    const separator = line.indexOf("=")
    if (separator <= 0) {
      invalidLines += 1
      continue
    }
    const rawKey = line.slice(0, separator).trim()
    const markedSecret = rawKey.endsWith("!")
    const key = markedSecret ? rawKey.slice(0, -1) : rawKey
    if (key.length === 0 || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      invalidLines += 1
      continue
    }
    if (markedSecret && !sensitive) {
      mismatchedSecretMarkers += 1
      continue
    }
    entries.push({ key, value: line.slice(separator + 1), secret: sensitive })
  }
  return { entries, invalidLines, mismatchedSecretMarkers }
}

function scalarInput(
  raw: string,
  fieldType: CredentialFieldType,
  sensitive: boolean,
): FieldValueInput {
  return SECRET_LIKE.has(fieldType) || sensitive
    ? { kind: "secret", value: raw }
    : { kind: "text", value: raw }
}

/**
 * One renderer driven by the shared field-type vocabulary. In `edit` mode a
 * sensitive field renders an empty replacement input: plaintext is never
 * preloaded. Rust remains authoritative for validation; local checks are only
 * input convenience.
 */
export function CredentialFieldRenderer({
  fieldType,
  mode,
  sensitive,
  required,
  repeatable = false,
  label,
  onChange,
}: {
  fieldKey: string
  fieldType: CredentialFieldType
  mode: "create" | "edit" | "readonly"
  sensitive: boolean
  required: boolean
  repeatable?: boolean
  label: string
  onChange?: (value: FieldValueInput | undefined) => void
}) {
  const inputId = useId()
  const [text, setText] = useState("")
  const [flag, setFlag] = useState(false)
  const [booleanReplacement, setBooleanReplacement] = useState("keep")
  const [inputWarning, setInputWarning] = useState<string | null>(null)
  const [revealed, setRevealed] = useState(false)

  if (mode === "readonly") {
    return (
      <span className="font-mono text-muted-foreground">
        {sensitive ? "••••••••" : "(set)"}
      </span>
    )
  }

  const editingSecret = mode === "edit" && sensitive
  const emit = (value: FieldValueInput | undefined) => onChange?.(value)

  function emitText(raw: string) {
    setText(raw)
    setInputWarning(null)
    if (raw.length === 0) {
      emit(undefined)
      return
    }
    if (fieldType === "number") {
      const parsed = Number(raw)
      if (!Number.isFinite(parsed)) {
        setInputWarning("Enter a finite number. Rust validation remains authoritative.")
        emit(undefined)
        return
      }
      emit({ kind: "number", number: parsed })
      return
    }
    if (fieldType === "json") {
      try {
        JSON.parse(raw)
      } catch {
        setInputWarning("JSON is not syntactically valid yet.")
        emit(undefined)
        return
      }
      emit(scalarInput(raw, fieldType, sensitive))
      return
    }
    if (fieldType === "recovery-code-list") {
      const values = splitLines(raw)
      emit(values.length > 0 ? { kind: "recoveryCodes", values } : undefined)
      return
    }
    if (fieldType === "environment-map") {
      const parsed = parseEnvironmentMap(raw, sensitive)
      const warnings: string[] = []
      if (parsed.invalidLines > 0) {
        warnings.push("Use KEY=value lines; malformed lines are not submitted.")
      }
      if (parsed.mismatchedSecretMarkers > 0) {
        warnings.push(
          "KEY! secret markers cannot be honored because this field is not sensitive; those lines are not submitted.",
        )
      }
      if (warnings.length > 0) {
        setInputWarning(warnings.join(" "))
      }
      emit(
        parsed.entries.length > 0
          ? { kind: "environmentMap", entries: parsed.entries }
          : undefined,
      )
      return
    }
    if (repeatable) {
      const values = splitLines(raw)
      emit(
        values.length > 0
          ? sensitive || SECRET_LIKE.has(fieldType)
            ? { kind: "secrets", values }
            : { kind: "texts", values }
          : undefined,
      )
      return
    }
    emit(scalarInput(raw, fieldType, sensitive))
  }

  if (fieldType === "boolean") {
    if (mode === "edit") {
      const replacementLabel =
        booleanReplacement === "true"
          ? "Replace with true"
          : booleanReplacement === "false"
            ? "Replace with false"
            : "Keep current value"
      return (
        <div className="grid gap-1.5">
          <Select
            value={booleanReplacement}
            onValueChange={(next) => {
              if (!next) return
              setBooleanReplacement(next)
              if (next === "true" || next === "false") {
                emit({ kind: "boolean", flag: next === "true" })
              } else {
                emit(undefined)
              }
            }}
          >
            <SelectTrigger id={inputId} aria-label={label}>
              <SelectValue>{replacementLabel}</SelectValue>
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="keep">Keep current value</SelectItem>
              <SelectItem value="true">Replace with true</SelectItem>
              <SelectItem value="false">Replace with false</SelectItem>
            </SelectContent>
          </Select>
          <p className="text-xs text-muted-foreground">
            The stored boolean is not read into this form.
          </p>
        </div>
      )
    }
    return (
      <div className="flex items-center gap-2">
        <Checkbox
          id={inputId}
          checked={flag}
          onCheckedChange={(checked) => {
            const next = checked === true
            setFlag(next)
            emit({ kind: "boolean", flag: next })
          }}
          aria-label={label}
        />
        <Label htmlFor={inputId}>Enabled</Label>
      </div>
    )
  }

  const multiline =
    TEXTAREA_TYPES.has(fieldType) ||
    fieldType === "recovery-code-list" ||
    fieldType === "environment-map" ||
    repeatable

  const placeholder =
    fieldType === "environment-map"
      ? sensitive
        ? "KEY=value per line; every entry is stored as a secret value"
        : "KEY=value per line; every entry is stored as a non-secret value"
      : fieldType === "recovery-code-list" || repeatable
        ? "One value per line"
        : editingSecret
          ? "Enter a replacement value (current value stays hidden)"
          : required
            ? "Required"
            : "Optional"

  const isSecretInput = SECRET_LIKE.has(fieldType) || sensitive
  const inputType =
    fieldType === "number"
      ? "number"
      : isSecretInput
        ? revealed
          ? "text"
          : "password"
        : fieldType === "email"
          ? "email"
          : fieldType === "url"
            ? "url"
            : "text"

  // Date fields use the shared shadcn calendar picker instead of a native
  // date input; the stored contract value stays a `YYYY-MM-DD` string.
  if (fieldType === "date" && !repeatable) {
    return (
      <div className="grid gap-1.5">
        <DateTimePicker
          id={inputId}
          value={text}
          withTime={false}
          clearable={!required}
          placeholder={editingSecret ? placeholder : required ? "Pick a date" : "Optional"}
          ariaLabel={label}
          onChange={(next) => emitText(next)}
        />
        {mode === "edit" && text.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            Leave empty to keep the stored value; use Clear stored value to erase it.
          </p>
        ) : null}
        {inputWarning ? (
          <p className="text-xs text-destructive" role="status">
            {inputWarning}
          </p>
        ) : null}
      </div>
    )
  }

  const revealToggle = isSecretInput ? (
    <Button
      type="button"
      variant="ghost"
      size="icon-sm"
      className="absolute top-0.5 right-1"
      onClick={() => setRevealed((current) => !current)}
      aria-label={revealed ? `Hide ${label} value` : `Show ${label} value`}
      aria-pressed={revealed}
      title={revealed ? "Hide value" : "Show value"}
    >
      {revealed ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
    </Button>
  ) : null

  return (
    <div className="grid gap-1.5">
      {multiline ? (
        <div className="relative">
          <Textarea
            id={inputId}
            value={text}
            onChange={(event) => emitText(event.target.value)}
            placeholder={placeholder}
            rows={fieldType === "environment-map" ? 5 : 4}
            aria-label={label}
            className={
              isSecretInput
                ? `font-mono ${revealed ? "secret-input-revealed" : "secret-input-masked"}`
                : undefined
            }
          />
          {revealToggle}
        </div>
      ) : (
        <div className="relative">
          <Input
            id={inputId}
            type={inputType}
            value={text}
            onChange={(event) => emitText(event.target.value)}
            placeholder={placeholder}
            aria-label={label}
            autoComplete="off"
            className={isSecretInput ? "font-mono" : undefined}
          />
          {revealToggle}
        </div>
      )}
      {mode === "edit" && text.length === 0 ? (
        <p className="text-xs text-muted-foreground">
          Leave empty to keep the stored value; use Clear stored value to erase it.
        </p>
      ) : null}
      {fieldType === "environment-map" ? (
        <p className="text-xs text-muted-foreground">
          {sensitive
            ? "Every entry shares the field sensitivity: all values are stored as secret."
            : "Every entry shares the field sensitivity: all values are stored as non-secret. Per-entry secret markers are not supported here."}
        </p>
      ) : null}
      {inputWarning ? (
        <p className="text-xs text-destructive" role="status">
          {inputWarning}
        </p>
      ) : null}
    </div>
  )
}
