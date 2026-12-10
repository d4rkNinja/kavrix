import type { CredentialField, CredentialFieldType } from "@/features/credentials/contracts"

/**
 * Shared field-validity vocabulary for environment variable references.
 *
 * Engine truth (modules/environment/service.rs): a reference resolves at
 * runtime iff the definition AND a stored value both exist, and the
 * definition's reveal/reauthentication policies allow it. These helpers
 * only translate the credential's metadata projection (field type,
 * sensitivity, policies, valueState) into the same verdicts for display —
 * they never see a value and never block a save. Save-time existence is
 * still enforced by Rust; run-time policy stays authoritative.
 */

export type FieldUsability = "usable" | "missing-value" | "blocked-policy" | "empty-value"

export interface FieldValidity {
  usability: FieldUsability
  /** Human label for the verdict, e.g. "Usable", "No value stored". */
  label: string
  /** Short cause detail when not usable; undefined for usable fields. */
  detail?: string
}

export function fieldValidity(field: CredentialField): FieldValidity {
  if (field.revealPolicy === "never" || field.reauthenticationPolicy === "always") {
    return {
      usability: "blocked-policy",
      label: "Blocked by policy",
      detail: "This field's policies never allow it to be injected as an environment variable.",
    }
  }
  if (field.valueState.kind === "missing" || field.valueState.kind === "unreadable") {
    return {
      usability: "missing-value",
      label: "No value stored",
      detail: "No value is stored for this field, so nothing can be injected.",
    }
  }
  if (field.valueState.kind === "empty") {
    return {
      usability: "empty-value",
      label: "Empty value",
      detail: "The stored value is empty; execution would inject an empty string.",
    }
  }
  if (field.revealPolicy === "confirm") {
    return { usability: "usable", label: "Usable — asks once per run" }
  }
  return { usability: "usable", label: "Usable" }
}

export function isReferenceUsable(field: CredentialField): boolean {
  return fieldValidity(field).usability === "usable"
}

const FIELD_TYPE_LABELS: Record<CredentialFieldType, string> = {
  text: "Text",
  secret: "Secret",
  username: "Username",
  password: "Password",
  "api-key": "API key",
  "access-token": "Access token",
  url: "URL",
  "connection-string": "Connection string",
  email: "Email",
  number: "Number",
  boolean: "Boolean",
  date: "Date",
  multiline: "Multiline text",
  json: "JSON",
  "private-key": "Private key",
  "public-key": "Public key",
  certificate: "Certificate",
  "totp-secret": "TOTP secret",
  "recovery-code-list": "Recovery codes",
  "environment-map": "Environment map",
}

export function fieldTypeLabel(fieldType: CredentialFieldType): string {
  return FIELD_TYPE_LABELS[fieldType] ?? "Field"
}

export function fieldMetaLine(field: CredentialField): string {
  const validity = fieldValidity(field)
  return `${fieldTypeLabel(field.fieldType)} · ${field.sensitive ? "Sensitive" : "Not sensitive"} · ${validity.label}`
}
