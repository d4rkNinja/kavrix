/**
 * Typed credential IPC contracts mirroring `src/infrastructure/ipc/credential.rs`.
 *
 * Secret-bearing request fields are narrow strings transported over Tauri IPC
 * and deserialized in Rust as zeroizing `SecretString` values. The frontend
 * must never persist them in storage, caches, or logs. Only
 * `credential_reveal_field` may return plaintext (`RevealedFieldValue`).
 */

export const CREDENTIAL_OPERATIONS = {
  unlock: "credential_unlock",
  lock: "credential_lock",
  status: "credential_status",
  list: "credential_list",
  vaults: "credential_vaults",
  get: "credential_get",
  metadata: "credential_metadata",
  duplicateCheck: "credential_duplicate_check",
  create: "credential_create",
  update: "credential_update",
  rename: "credential_rename",
  remove: "credential_remove",
  duplicate: "credential_duplicate",
  revealField: "credential_reveal_field",
  copyField: "credential_copy_field",
  fieldAdd: "credential_field_add",
  fieldUpdate: "credential_field_update",
  fieldUpdateLabel: "credential_field_update_label",
  fieldRemove: "credential_field_remove",
  fieldReorder: "credential_field_reorder",
  templateList: "template_list",
  templateGet: "template_get",
  templateValidate: "template_validate",
  templateCreate: "template_create",
  templateUpdate: "template_update",
  templateRemove: "template_remove",
} as const

export type CredentialOperationName =
  (typeof CREDENTIAL_OPERATIONS)[keyof typeof CREDENTIAL_OPERATIONS]

/** Stable kebab-case IPC failure categories produced in Rust. */
export type CredentialErrorCategory =
  | "validation"
  | "authentication"
  | "not-found"
  | "authorization-denied"
  | "confirmation-required"
  | "ambiguous"
  | "conflict"
  | "storage"
  | "unsupported"
  | "internal"
  | "backend-unavailable"

export interface CredentialAccessStatus {
  locked: boolean
  profileId?: string
  databaseId?: string
  vaultId?: string
}

export interface CredentialUnlockRequest {
  passphrase: string
  profileId?: string
  vaultId?: string
  /** Secret MongoDB routing URI held in memory only; never persisted. */
  mongoUri?: string
  allowInsecureTransport?: boolean
}

export type CredentialSortKey = "name" | "createdAt" | "updatedAt" | "template"
export type CredentialSortDirection = "ascending" | "descending"

export type CredentialReference =
  | { id: string }
  | { name: string }
  | { structured: { context: string; service: string; item: string } }

export interface CredentialSummary {
  id: string
  vaultId: string
  name: string
  description?: string
  templateId: string
  tags: string[]
  folderId?: string
  tagIds: string[]
  createdAt: string
  updatedAt: string
  revision: number
  deletedAt?: string
  expiresAt?: string
}

export interface CredentialListRequest {
  query?: string
  templateId?: string
  vaultId?: string
  tags?: string[]
  tagMatch?: "any" | "all"
  withoutTags?: boolean
  folder?: string
  unfiled?: boolean
  includeDescendants?: boolean
  includeRemoved?: boolean
  sort?: CredentialSortKey
  direction?: CredentialSortDirection
  offset?: number
  limit?: number
}

export interface CredentialListPage {
  items: CredentialSummary[]
  total: number
  offset: number
  limit: number
}

export interface VaultSummary {
  id: string
  databaseId: string
  createdAt: string
}

export type FieldValueState =
  | { kind: "missing" | "empty" | "inapplicable" | "unreadable" }
  | { kind: "present"; redacted: boolean; elementCount: number }

export type CredentialFieldType =
  | "text"
  | "secret"
  | "username"
  | "password"
  | "api-key"
  | "access-token"
  | "url"
  | "connection-string"
  | "email"
  | "number"
  | "boolean"
  | "date"
  | "multiline"
  | "json"
  | "private-key"
  | "public-key"
  | "certificate"
  | "totp-secret"
  | "recovery-code-list"
  | "environment-map"

export interface FieldValidationConstraints {
  minLength?: number
  maxLength?: number
  pattern?: string
  minimum?: number
  maximum?: number
  allowedSchemes?: string[]
}

export interface CredentialField {
  id: string
  key: string
  label: string
  description?: string
  fieldType: CredentialFieldType
  origin: "template" | "custom"
  required: boolean
  sensitive: boolean
  repeatable: boolean
  copyable: boolean
  searchableLocally: boolean
  showInPreview: boolean
  copyPolicy: "allowed" | "confirm" | "never"
  revealPolicy: "never" | "confirm" | "timed"
  reauthenticationPolicy: "never" | "always" | "after-lock"
  exportPolicy: "never" | "encrypted-only" | "guarded"
  sortOrder: number
  validation: FieldValidationConstraints
  valueState: FieldValueState
}

export interface CredentialDetails {
  id: string
  vaultId: string
  name: string
  description?: string
  templateId: string
  templateVersion: number
  fields: CredentialField[]
  tags: string[]
  folderId?: string
  tagIds: string[]
  createdAt: string
  updatedAt: string
  expiresAt?: string
  rotationIntervalDays?: number
  lastRotatedAt?: string
  lastVerifiedAt?: string
  revision: number
  deletedAt?: string
  favorite: boolean
  productionSensitive: boolean
}

export interface CredentialMutationReceipt {
  credentialId: string
  credentialRevision: number
  vaultRevision: number
}

/** Typed field-value input sent to create/update operations. */
export type FieldValueInput =
  | { kind: "text"; value: string }
  | { kind: "secret"; value: string }
  | { kind: "number"; number: number }
  | { kind: "boolean"; flag: boolean }
  | { kind: "texts"; values: string[] }
  | { kind: "secrets"; values: string[] }
  | { kind: "recoveryCodes"; values: string[] }
  | {
      kind: "environmentMap"
      entries: { key: string; value: string; secret: boolean }[]
    }

export type MaskedUpdate<T> =
  | { kind: "keep" }
  | { kind: "clear" }
  | { kind: "replace"; value: T }

export interface CustomFieldInput {
  key: string
  label: string
  description?: string
  fieldType: CredentialFieldType
  required: boolean
  repeatable: boolean
  sensitive?: boolean
  validation?: FieldValidationConstraints
  value?: FieldValueInput
}

export interface CredentialCreateRequest {
  vaultId?: string
  templateId: string
  name: string
  description?: string
  tags?: string[]
  folder?: string
  expiresAt?: string
  rotationIntervalDays?: number
  values?: { key: string; value: FieldValueInput }[]
  customFields?: CustomFieldInput[]
}

export interface CredentialUpdateRequest {
  vaultId?: string
  reference: CredentialReference
  expectedRevision: number
  name?: MaskedUpdate<string>
  description?: MaskedUpdate<string>
  tags?: MaskedUpdate<string[]>
  expiresAt?: MaskedUpdate<string>
  rotationIntervalDays?: MaskedUpdate<number>
  fieldUpdates?: { key: string; value: MaskedUpdate<FieldValueInput> }[]
}

export interface CredentialRenameRequest {
  vaultId?: string
  reference: CredentialReference
  expectedRevision: number
  newName: string
}

export interface CredentialRemoveRequest {
  vaultId?: string
  reference: CredentialReference
  expectedRevision: number
  confirmationName: string
}

export interface CredentialDuplicateRequest {
  vaultId?: string
  reference: CredentialReference
  newName: string
  authorized: boolean
}

export interface CredentialRevealFieldRequest {
  vaultId?: string
  reference: CredentialReference
  fieldKey: string
  confirmed: boolean
}

export interface CredentialCopyFieldRequest {
  vaultId?: string
  reference: CredentialReference
  fieldKey: string
  confirmed: boolean
  autoClearSeconds?: number
}

export interface CredentialFieldAddRequest {
  vaultId?: string
  reference: CredentialReference
  expectedRevision: number
  field: CustomFieldInput
}

export interface CredentialFieldUpdateRequest {
  vaultId?: string
  reference: CredentialReference
  expectedRevision: number
  fieldKey: string
  value: MaskedUpdate<FieldValueInput>
}

/**
 * Relabels one inline custom field. Labels are non-secret display metadata;
 * the stable field ID/key, type, sensitivity, and stored value are unchanged.
 * Rust rejects template-owned fields with a typed `unsupported` error.
 */
export interface CredentialFieldUpdateLabelRequest {
  vaultId?: string
  reference: CredentialReference
  expectedRevision: number
  fieldKey: string
  newLabel: string
}

export interface CredentialFieldRemoveRequest {
  vaultId?: string
  reference: CredentialReference
  expectedRevision: number
  fieldKey: string
  confirmed: boolean
}

export interface CredentialFieldReorderRequest {
  vaultId?: string
  reference: CredentialReference
  expectedRevision: number
  orderedKeys: string[]
}

/**
 * Typed plaintext returned only by an authorized, confirmed reveal.
 * `empty` is the explicit legacy zero-length state and deliberately carries no
 * value property; it must not be rendered as a present empty secret.
 */
export type RevealedFieldValue =
  | { kind: "empty" }
  | { kind: "text" | "secret"; value: string }
  | { kind: "number"; value: number }
  | { kind: "boolean"; value: boolean }
  | { kind: "texts" | "secrets" | "recoveryCodes"; values: string[] }
  | {
      kind: "environmentMap"
      entries: { key: string; value: { kind: "text" | "secret"; value: string } }[]
    }

export interface CredentialTemplateMetadata {
  id: string
  displayName: string
  description: string
  category: string
  schemaVersion: number
  requiredFields: string[]
  optionalFields: string[]
  customFieldsAllowed: boolean
}

export interface CredentialTemplateFieldDetail {
  key: string
  label: string
  description?: string
  fieldType: CredentialFieldType
  required: boolean
  sensitive: boolean
  repeatable: boolean
  copyable: boolean
  copyPolicy: "allowed" | "confirm" | "never"
  revealPolicy: "never" | "confirm" | "timed"
  sortOrder: number
  validation: FieldValidationConstraints
}

export interface CredentialTemplateDetail {
  id: string
  displayName: string
  description: string
  category: string
  schemaVersion: number
  customFieldsAllowed: boolean
  fields: CredentialTemplateFieldDetail[]
}

export interface TemplateValidateRequest {
  templateId: string
  name?: string
  values?: { key: string; value: FieldValueInput }[]
  customFields?: CustomFieldInput[]
}

export interface CredentialDraftIssue {
  field: string
  code: string
  message: string
}

export interface CredentialDraftValidation {
  templateId: string
  valid: boolean
  issues: CredentialDraftIssue[]
}

export const FIELD_TYPE_LABELS: Record<CredentialFieldType, string> = {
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

/**
 * Field types whose values are inherently sensitive in the shared Rust engine
 * (`CredentialFieldType::inherently_sensitive`). Mirrored here for UX
 * convenience only: forms may default and lock the sensitivity control, but
 * Rust validation remains authoritative and cannot be bypassed through IPC.
 */
export const INHERENTLY_SENSITIVE_FIELD_TYPES: ReadonlySet<CredentialFieldType> =
  new Set<CredentialFieldType>([
    "secret",
    "password",
    "api-key",
    "access-token",
    "connection-string",
    "private-key",
    "totp-secret",
    "recovery-code-list",
  ])

export const FIELD_TYPES: CredentialFieldType[] = [
  "text",
  "secret",
  "username",
  "password",
  "api-key",
  "access-token",
  "url",
  "connection-string",
  "email",
  "number",
  "boolean",
  "date",
  "multiline",
  "json",
  "private-key",
  "public-key",
  "certificate",
  "totp-secret",
  "recovery-code-list",
  "environment-map",
]
