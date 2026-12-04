import {
  invoke as tauriInvoke,
  isTauri as detectTauri,
} from "@tauri-apps/api/core"

import {
  CREDENTIAL_OPERATIONS,
  FIELD_TYPES,
  type CredentialAccessStatus,
  type CredentialCopyFieldRequest,
  type CredentialCreateRequest,
  type CredentialDetails,
  type CredentialDraftIssue,
  type CredentialDraftValidation,
  type CredentialDuplicateRequest,
  type CredentialErrorCategory,
  type CredentialField,
  type CredentialFieldAddRequest,
  type CredentialFieldRemoveRequest,
  type CredentialFieldReorderRequest,
  type CredentialFieldUpdateLabelRequest,
  type CredentialFieldUpdateRequest,
  type CredentialListPage,
  type CredentialListRequest,
  type CredentialMutationReceipt,
  type CredentialOperationName,
  type CredentialReference,
  type CredentialRemoveRequest,
  type CredentialRenameRequest,
  type CredentialRevealFieldRequest,
  type CredentialSummary,
  type CredentialTemplateDetail,
  type CredentialTemplateFieldDetail,
  type CredentialTemplateMetadata,
  type CredentialUnlockRequest,
  type CredentialUpdateRequest,
  type RevealedFieldValue,
  type TemplateValidateRequest,
  type VaultSummary,
} from "./contracts"

type TransportRecord = Record<string, unknown>

const FAILURE_CATEGORIES = new Set<CredentialErrorCategory>([
  "validation",
  "authentication",
  "not-found",
  "authorization-denied",
  "confirmation-required",
  "ambiguous",
  "conflict",
  "storage",
  "unsupported",
  "internal",
  "backend-unavailable",
])

/** Keys that must never appear in secret-free IPC responses. */
const FORBIDDEN_RESPONSE_KEYS = new Set([
  "value",
  "values",
  "entries",
  "secret",
  "secrets",
  "passphrase",
  "mongouri",
  "recoverykey",
  "portablekey",
])

export class CredentialServiceError extends Error {
  readonly category: CredentialErrorCategory
  readonly code: string

  constructor(input: {
    category: CredentialErrorCategory
    code: string
    message: string
  }) {
    super(input.message)
    this.name = "CredentialServiceError"
    this.category = input.category
    this.code = input.code
  }
}

function isRecord(value: unknown): value is TransportRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function stripControls(value: string): string {
  let cleaned = ""
  for (const character of value) {
    const code = character.charCodeAt(0)
    if (code >= 32 && (code < 127 || code > 159)) {
      cleaned += character
    }
  }
  return cleaned
}

function malformedResponse(operation: string): CredentialServiceError {
  return new CredentialServiceError({
    category: "internal",
    code: "MALFORMED_RESPONSE",
    message: `The backend returned a malformed response for ${operation}.`,
  })
}

function backendUnavailable(): CredentialServiceError {
  return new CredentialServiceError({
    category: "backend-unavailable",
    code: "BACKEND_UNAVAILABLE",
    message: "The Kavrix backend is not connected to this window.",
  })
}

function boundedString(value: unknown, maxLength: number): string | null {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxLength ||
    stripControls(value) !== value
  ) {
    return null
  }
  return value
}

function requireRecord(value: unknown, operation: string): TransportRecord {
  if (!isRecord(value)) {
    throw malformedResponse(operation)
  }
  return value
}

function requireAllowedKeys(
  record: TransportRecord,
  allowedKeys: readonly string[],
  operation: string,
): void {
  const allowed = new Set(allowedKeys)
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) {
      throw malformedResponse(operation)
    }
  }
}

function requireString(
  record: TransportRecord,
  key: string,
  operation: string,
  maxLength = 1024,
): string {
  const value = boundedString(record[key], maxLength)
  if (value === null) {
    throw malformedResponse(operation)
  }
  return value
}

function optionalString(
  record: TransportRecord,
  key: string,
  operation: string,
  maxLength = 1024,
): string | undefined {
  const value = record[key]
  if (value === undefined || value === null) {
    return undefined
  }
  const parsed = boundedString(value, maxLength)
  if (parsed === null) {
    throw malformedResponse(operation)
  }
  return parsed
}

function requireBoolean(
  record: TransportRecord,
  key: string,
  operation: string,
): boolean {
  if (typeof record[key] !== "boolean") {
    throw malformedResponse(operation)
  }
  return record[key] as boolean
}

function requireCount(
  record: TransportRecord,
  key: string,
  operation: string,
  max = 1_000_000,
): number {
  const value = record[key]
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > max
  ) {
    throw malformedResponse(operation)
  }
  return value
}

function optionalCount(
  record: TransportRecord,
  key: string,
  operation: string,
  max = 1_000_000,
): number | undefined {
  const value = record[key]
  if (value === undefined || value === null) {
    return undefined
  }
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > max
  ) {
    throw malformedResponse(operation)
  }
  return value
}

function optionalFiniteNumber(
  record: TransportRecord,
  key: string,
  operation: string,
): number | undefined {
  const value = record[key]
  if (value === undefined || value === null) {
    return undefined
  }
  if (typeof value !== "number" || !Number.isFinite(value) || Math.abs(value) > 1e15) {
    throw malformedResponse(operation)
  }
  return value
}

function requireFieldType(value: unknown, operation: string): CredentialField["fieldType"] {
  if (typeof value !== "string" || !FIELD_TYPES.includes(value as CredentialField["fieldType"])) {
    throw malformedResponse(operation)
  }
  return value as CredentialField["fieldType"]
}

function requireStringArray(
  record: TransportRecord,
  key: string,
  operation: string,
  maxItems = 128,
  maxLength = 256,
): string[] {
  const value = record[key]
  if (!Array.isArray(value) || value.length > maxItems) {
    throw malformedResponse(operation)
  }
  return value.map((item) => {
    const text = boundedString(item, maxLength)
    if (text === null) {
      throw malformedResponse(operation)
    }
    return text
  })
}

function assertNoSecretResponseKeys(
  value: unknown,
  operation: string,
  depth = 0,
): void {
  if (depth > 8) {
    throw malformedResponse(operation)
  }
  if (Array.isArray(value)) {
    if (value.length > 512) {
      throw malformedResponse(operation)
    }
    for (const item of value) {
      assertNoSecretResponseKeys(item, operation, depth + 1)
    }
    return
  }
  if (!isRecord(value)) {
    return
  }
  const entries = Object.entries(value)
  if (entries.length > 96) {
    throw malformedResponse(operation)
  }
  for (const [key, nested] of entries) {
    if (FORBIDDEN_RESPONSE_KEYS.has(key.toLowerCase())) {
      throw malformedResponse(operation)
    }
    assertNoSecretResponseKeys(nested, operation, depth + 1)
  }
}

function parseAccessStatus(
  value: unknown,
  operation: string,
): CredentialAccessStatus {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(
    record,
    ["locked", "profileId", "databaseId", "vaultId"],
    operation,
  )
  return {
    locked: requireBoolean(record, "locked", operation),
    ...(optionalString(record, "profileId", operation, 128) === undefined
      ? {}
      : { profileId: optionalString(record, "profileId", operation, 128) }),
    ...(optionalString(record, "databaseId", operation, 128) === undefined
      ? {}
      : { databaseId: optionalString(record, "databaseId", operation, 128) }),
    ...(optionalString(record, "vaultId", operation, 128) === undefined
      ? {}
      : { vaultId: optionalString(record, "vaultId", operation, 128) }),
  }
}

function parseSummary(value: unknown, operation: string): CredentialSummary {
  const record = requireRecord(value, operation)
  requireAllowedKeys(
    record,
    [
      "id",
      "vaultId",
      "name",
      "description",
      "templateId",
      "tags",
      "folderId",
      "tagIds",
      "createdAt",
      "updatedAt",
      "revision",
      "deletedAt",
      "expiresAt",
    ],
    operation,
  )
  return {
    id: requireString(record, "id", operation, 128),
    vaultId: requireString(record, "vaultId", operation, 128),
    name: requireString(record, "name", operation, 256),
    ...(optionalString(record, "description", operation, 512) === undefined
      ? {}
      : { description: optionalString(record, "description", operation, 512) }),
    templateId: requireString(record, "templateId", operation, 128),
    tags: requireStringArray(record, "tags", operation, 100, 64),
    ...(optionalString(record, "folderId", operation, 128) === undefined
      ? {}
      : { folderId: optionalString(record, "folderId", operation, 128) }),
    tagIds: requireStringArray(record, "tagIds", operation, 100, 128),
    createdAt: requireString(record, "createdAt", operation, 64),
    updatedAt: requireString(record, "updatedAt", operation, 64),
    revision: requireCount(record, "revision", operation),
    ...(optionalString(record, "deletedAt", operation, 64) === undefined
      ? {}
      : { deletedAt: optionalString(record, "deletedAt", operation, 64) }),
    ...(optionalString(record, "expiresAt", operation, 64) === undefined
      ? {}
      : { expiresAt: optionalString(record, "expiresAt", operation, 64) }),
  }
}

function parseListPage(value: unknown, operation: string): CredentialListPage {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["items", "total", "offset", "limit"], operation)
  if (!Array.isArray(record.items) || record.items.length > 128) {
    throw malformedResponse(operation)
  }
  return {
    items: record.items.map((item) => parseSummary(item, operation)),
    total: requireCount(record, "total", operation),
    offset: requireCount(record, "offset", operation),
    limit: requireCount(record, "limit", operation),
  }
}

function parseVaults(value: unknown, operation: string): VaultSummary[] {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["vaults"], operation)
  if (!Array.isArray(record.vaults) || record.vaults.length > 64) {
    throw malformedResponse(operation)
  }
  return record.vaults.map((item) => {
    const vault = requireRecord(item, operation)
    requireAllowedKeys(vault, ["id", "databaseId", "createdAt"], operation)
    return {
      id: requireString(vault, "id", operation, 128),
      databaseId: requireString(vault, "databaseId", operation, 128),
      createdAt: requireString(vault, "createdAt", operation, 64),
    }
  })
}

function parseMatches(value: unknown, operation: string): CredentialSummary[] {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["matches"], operation)
  if (!Array.isArray(record.matches) || record.matches.length > 128) {
    throw malformedResponse(operation)
  }
  return record.matches.map((item) => parseSummary(item, operation))
}

function parseReceipt(
  value: unknown,
  operation: string,
): CredentialMutationReceipt {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(
    record,
    ["credentialId", "credentialRevision", "vaultRevision"],
    operation,
  )
  return {
    credentialId: requireString(record, "credentialId", operation, 128),
    credentialRevision: requireCount(record, "credentialRevision", operation),
    vaultRevision: requireCount(record, "vaultRevision", operation),
  }
}

function parseField(value: unknown, operation: string): CredentialField {
  const record = requireRecord(value, operation)
  requireAllowedKeys(
    record,
    [
      "id",
      "key",
      "label",
      "description",
      "fieldType",
      "origin",
      "required",
      "sensitive",
      "repeatable",
      "copyable",
      "searchableLocally",
      "showInPreview",
      "copyPolicy",
      "revealPolicy",
      "reauthenticationPolicy",
      "exportPolicy",
      "sortOrder",
      "validation",
      "valueState",
    ],
    operation,
  )
  const origin = record.origin
  if (origin !== "template" && origin !== "custom") {
    throw malformedResponse(operation)
  }
  const copyPolicy = record.copyPolicy
  if (
    copyPolicy !== "allowed" &&
    copyPolicy !== "confirm" &&
    copyPolicy !== "never"
  ) {
    throw malformedResponse(operation)
  }
  const revealPolicy = record.revealPolicy
  if (
    revealPolicy !== "never" &&
    revealPolicy !== "confirm" &&
    revealPolicy !== "timed"
  ) {
    throw malformedResponse(operation)
  }
  const reauth = record.reauthenticationPolicy
  if (reauth !== "never" && reauth !== "always" && reauth !== "after-lock") {
    throw malformedResponse(operation)
  }
  const exportPolicy = record.exportPolicy
  if (
    exportPolicy !== "never" &&
    exportPolicy !== "encrypted-only" &&
    exportPolicy !== "guarded"
  ) {
    throw malformedResponse(operation)
  }
  const validation = requireRecord(record.validation, operation)
  requireAllowedKeys(
    validation,
    ["minLength", "maxLength", "pattern", "minimum", "maximum", "allowedSchemes"],
    operation,
  )
  const valueState = requireRecord(record.valueState, operation)
  requireAllowedKeys(
    valueState,
    ["kind", "redacted", "elementCount"],
    operation,
  )
  const kind = valueState.kind
  let parsedState: CredentialField["valueState"]
  if (kind === "present") {
    parsedState = {
      kind: "present",
      redacted: requireBoolean(valueState, "redacted", operation),
      elementCount: requireCount(valueState, "elementCount", operation, 1000),
    }
  } else if (
    kind === "missing" ||
    kind === "empty" ||
    kind === "inapplicable" ||
    kind === "unreadable"
  ) {
    parsedState = { kind }
  } else {
    throw malformedResponse(operation)
  }
  const schemes = validation.allowedSchemes
  if (schemes === undefined || schemes === null) {
    throw malformedResponse(operation)
  }
  return {
    id: requireString(record, "id", operation, 128),
    key: requireString(record, "key", operation, 128),
    label: requireString(record, "label", operation, 256),
    ...(optionalString(record, "description", operation, 512) === undefined
      ? {}
      : { description: optionalString(record, "description", operation, 512) }),
    fieldType: requireFieldType(record.fieldType, operation),
    origin,
    required: requireBoolean(record, "required", operation),
    sensitive: requireBoolean(record, "sensitive", operation),
    repeatable: requireBoolean(record, "repeatable", operation),
    copyable: requireBoolean(record, "copyable", operation),
    searchableLocally: requireBoolean(record, "searchableLocally", operation),
    showInPreview: requireBoolean(record, "showInPreview", operation),
    copyPolicy,
    revealPolicy,
    reauthenticationPolicy: reauth,
    exportPolicy,
    sortOrder: requireCount(record, "sortOrder", operation, 10_000),
    validation: {
      ...(optionalCount(validation, "minLength", operation) === undefined
        ? {}
        : { minLength: optionalCount(validation, "minLength", operation) }),
      ...(optionalCount(validation, "maxLength", operation) === undefined
        ? {}
        : { maxLength: optionalCount(validation, "maxLength", operation) }),
      ...(optionalString(validation, "pattern", operation, 64) === undefined
        ? {}
        : { pattern: optionalString(validation, "pattern", operation, 64) }),
      ...(optionalFiniteNumber(validation, "minimum", operation) === undefined
        ? {}
        : { minimum: optionalFiniteNumber(validation, "minimum", operation) }),
      ...(optionalFiniteNumber(validation, "maximum", operation) === undefined
        ? {}
        : { maximum: optionalFiniteNumber(validation, "maximum", operation) }),
      allowedSchemes: requireStringArray(
        validation,
        "allowedSchemes",
        operation,
        16,
        32,
      ),
    },
    valueState: parsedState,
  }
}

function parseDetails(value: unknown, operation: string): CredentialDetails {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(
    record,
    [
      "id",
      "vaultId",
      "name",
      "description",
      "templateId",
      "templateVersion",
      "fields",
      "tags",
      "folderId",
      "tagIds",
      "createdAt",
      "updatedAt",
      "expiresAt",
      "rotationIntervalDays",
      "lastRotatedAt",
      "lastVerifiedAt",
      "revision",
      "deletedAt",
      "favorite",
      "productionSensitive",
    ],
    operation,
  )
  if (!Array.isArray(record.fields) || record.fields.length > 128) {
    throw malformedResponse(operation)
  }
  return {
    id: requireString(record, "id", operation, 128),
    vaultId: requireString(record, "vaultId", operation, 128),
    name: requireString(record, "name", operation, 256),
    ...(optionalString(record, "description", operation, 512) === undefined
      ? {}
      : { description: optionalString(record, "description", operation, 512) }),
    templateId: requireString(record, "templateId", operation, 128),
    templateVersion: requireCount(record, "templateVersion", operation, 1000),
    fields: record.fields.map((field) => parseField(field, operation)),
    tags: requireStringArray(record, "tags", operation, 100, 64),
    ...(optionalString(record, "folderId", operation, 128) === undefined
      ? {}
      : { folderId: optionalString(record, "folderId", operation, 128) }),
    tagIds: requireStringArray(record, "tagIds", operation, 100, 128),
    createdAt: requireString(record, "createdAt", operation, 64),
    updatedAt: requireString(record, "updatedAt", operation, 64),
    ...(optionalString(record, "expiresAt", operation, 64) === undefined
      ? {}
      : { expiresAt: optionalString(record, "expiresAt", operation, 64) }),
    ...(optionalCount(record, "rotationIntervalDays", operation) === undefined
      ? {}
      : {
          rotationIntervalDays: optionalCount(
            record,
            "rotationIntervalDays",
            operation,
          ),
        }),
    ...(optionalString(record, "lastRotatedAt", operation, 64) === undefined
      ? {}
      : { lastRotatedAt: optionalString(record, "lastRotatedAt", operation, 64) }),
    ...(optionalString(record, "lastVerifiedAt", operation, 64) === undefined
      ? {}
      : {
          lastVerifiedAt: optionalString(
            record,
            "lastVerifiedAt",
            operation,
            64,
          ),
        }),
    revision: requireCount(record, "revision", operation),
    ...(optionalString(record, "deletedAt", operation, 64) === undefined
      ? {}
      : { deletedAt: optionalString(record, "deletedAt", operation, 64) }),
    favorite: requireBoolean(record, "favorite", operation),
    productionSensitive: requireBoolean(record, "productionSensitive", operation),
  }
}

function parseRevealed(
  value: unknown,
  operation: string,
): RevealedFieldValue {
  const record = requireRecord(value, operation)
  const kind = record.kind
  if (kind === "empty") {
    requireAllowedKeys(record, ["kind"], operation)
    return { kind: "empty" }
  }
  if (kind === "text" || kind === "secret") {
    requireAllowedKeys(record, ["kind", "value"], operation)
    if (typeof record.value !== "string" || record.value.length > 1_048_576) {
      throw malformedResponse(operation)
    }
    return { kind, value: record.value }
  }
  if (kind === "number") {
    requireAllowedKeys(record, ["kind", "value"], operation)
    if (typeof record.value !== "number" || !Number.isFinite(record.value)) {
      throw malformedResponse(operation)
    }
    return { kind, value: record.value }
  }
  if (kind === "boolean") {
    requireAllowedKeys(record, ["kind", "value"], operation)
    if (typeof record.value !== "boolean") {
      throw malformedResponse(operation)
    }
    return { kind, value: record.value }
  }
  if (kind === "texts" || kind === "secrets" || kind === "recoveryCodes") {
    requireAllowedKeys(record, ["kind", "values"], operation)
    const raw = record.values
    if (!Array.isArray(raw) || raw.length > 1_000) {
      throw malformedResponse(operation)
    }
    const values = raw.map((item) => {
      if (typeof item !== "string" || item.length > 1_048_576) {
        throw malformedResponse(operation)
      }
      return item
    })
    return { kind, values }
  }
  if (kind === "environmentMap") {
    requireAllowedKeys(record, ["kind", "entries"], operation)
    const raw = record.entries
    if (!Array.isArray(raw) || raw.length > 1_000) {
      throw malformedResponse(operation)
    }
    const entries = raw.map((item) => {
      const entry = requireRecord(item, operation)
      requireAllowedKeys(entry, ["key", "value"], operation)
      const key = boundedString(entry.key, 256)
      const nested = requireRecord(entry.value, operation)
      requireAllowedKeys(nested, ["kind", "value"], operation)
      const nestedKind = nested.kind
      if (nestedKind !== "text" && nestedKind !== "secret") {
        throw malformedResponse(operation)
      }
      if (key === null || typeof nested.value !== "string") {
        throw malformedResponse(operation)
      }
      return {
        key,
        value: { kind: nestedKind as "text" | "secret", value: nested.value },
      }
    })
    return { kind: "environmentMap", entries }
  }
  throw malformedResponse(operation)
}

function parseTemplateMetadata(
  value: unknown,
  operation: string,
): CredentialTemplateMetadata {
  const record = requireRecord(value, operation)
  requireAllowedKeys(
    record,
    [
      "id",
      "displayName",
      "description",
      "category",
      "schemaVersion",
      "requiredFields",
      "optionalFields",
      "customFieldsAllowed",
    ],
    operation,
  )
  return {
    id: requireString(record, "id", operation, 128),
    displayName: requireString(record, "displayName", operation, 256),
    description: requireString(record, "description", operation, 512),
    category: requireString(record, "category", operation, 128),
    schemaVersion: requireCount(record, "schemaVersion", operation, 1000),
    requiredFields: requireStringArray(record, "requiredFields", operation, 100),
    optionalFields: requireStringArray(record, "optionalFields", operation, 100),
    customFieldsAllowed: requireBoolean(record, "customFieldsAllowed", operation),
  }
}

function parseTemplateList(
  value: unknown,
  operation: string,
): CredentialTemplateMetadata[] {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["templates"], operation)
  if (!Array.isArray(record.templates) || record.templates.length > 128) {
    throw malformedResponse(operation)
  }
  return record.templates.map((item) => parseTemplateMetadata(item, operation))
}

function parseTemplateFieldDetail(
  value: unknown,
  operation: string,
): CredentialTemplateFieldDetail {
  const record = requireRecord(value, operation)
  requireAllowedKeys(
    record,
    [
      "key",
      "label",
      "description",
      "fieldType",
      "required",
      "sensitive",
      "repeatable",
      "copyable",
      "copyPolicy",
      "revealPolicy",
      "sortOrder",
      "validation",
    ],
    operation,
  )
  const validation = requireRecord(record.validation, operation)
  requireAllowedKeys(
    validation,
    ["minLength", "maxLength", "pattern", "minimum", "maximum", "allowedSchemes"],
    operation,
  )
  return {
    key: requireString(record, "key", operation, 128),
    label: requireString(record, "label", operation, 256),
    ...(optionalString(record, "description", operation, 512) === undefined
      ? {}
      : { description: optionalString(record, "description", operation, 512) }),
    fieldType: requireFieldType(record.fieldType, operation),
    required: requireBoolean(record, "required", operation),
    sensitive: requireBoolean(record, "sensitive", operation),
    repeatable: requireBoolean(record, "repeatable", operation),
    copyable: requireBoolean(record, "copyable", operation),
    copyPolicy: (() => {
      const value = requireString(record, "copyPolicy", operation, 32)
      if (value !== "allowed" && value !== "confirm" && value !== "never") {
        throw malformedResponse(operation)
      }
      return value
    })(),
    revealPolicy: (() => {
      const value = requireString(record, "revealPolicy", operation, 32)
      if (value !== "never" && value !== "confirm" && value !== "timed") {
        throw malformedResponse(operation)
      }
      return value
    })(),
    sortOrder: requireCount(record, "sortOrder", operation, 10_000),
    validation: {
      ...(optionalCount(validation, "minLength", operation) === undefined
        ? {}
        : { minLength: optionalCount(validation, "minLength", operation) }),
      ...(optionalCount(validation, "maxLength", operation) === undefined
        ? {}
        : { maxLength: optionalCount(validation, "maxLength", operation) }),
      ...(optionalString(validation, "pattern", operation, 64) === undefined
        ? {}
        : { pattern: optionalString(validation, "pattern", operation, 64) }),
      ...(optionalFiniteNumber(validation, "minimum", operation) === undefined
        ? {}
        : { minimum: optionalFiniteNumber(validation, "minimum", operation) }),
      ...(optionalFiniteNumber(validation, "maximum", operation) === undefined
        ? {}
        : { maximum: optionalFiniteNumber(validation, "maximum", operation) }),
      allowedSchemes: requireStringArray(
        validation,
        "allowedSchemes",
        operation,
        16,
        32,
      ),
    },
  }
}

function parseTemplateDetail(
  value: unknown,
  operation: string,
): CredentialTemplateDetail {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(
    record,
    [
      "id",
      "displayName",
      "description",
      "category",
      "schemaVersion",
      "customFieldsAllowed",
      "fields",
    ],
    operation,
  )
  if (!Array.isArray(record.fields) || record.fields.length > 128) {
    throw malformedResponse(operation)
  }
  return {
    id: requireString(record, "id", operation, 128),
    displayName: requireString(record, "displayName", operation, 256),
    description: requireString(record, "description", operation, 512),
    category: requireString(record, "category", operation, 128),
    schemaVersion: requireCount(record, "schemaVersion", operation, 1000),
    customFieldsAllowed: requireBoolean(record, "customFieldsAllowed", operation),
    fields: record.fields.map((item) =>
      parseTemplateFieldDetail(item, operation),
    ),
  }
}

function parseDraftValidation(
  value: unknown,
  operation: string,
): CredentialDraftValidation {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["templateId", "valid", "issues"], operation)
  if (!Array.isArray(record.issues) || record.issues.length > 128) {
    throw malformedResponse(operation)
  }
  const issues: CredentialDraftIssue[] = record.issues.map((item) => {
    const issue = requireRecord(item, operation)
    requireAllowedKeys(issue, ["field", "code", "message"], operation)
    return {
      field: requireString(issue, "field", operation, 160),
      code: requireString(issue, "code", operation, 96),
      message: stripControls(requireString(issue, "message", operation, 320)),
    }
  })
  return {
    templateId: requireString(record, "templateId", operation, 128),
    valid: requireBoolean(record, "valid", operation),
    issues,
  }
}

function looksLikeUnavailableError(error: unknown): boolean {
  if (typeof error === "string") {
    return /unknown command|not found|not implemented|unsupported|unavailable/i.test(
      error,
    )
  }
  if (isRecord(error) && typeof error.message === "string") {
    return /unknown command|not implemented|unavailable/i.test(error.message)
  }
  return false
}

export function normalizeCredentialError(error: unknown): CredentialServiceError {
  if (error instanceof CredentialServiceError) {
    return error
  }
  if (isRecord(error) && typeof error.category === "string") {
    const category = error.category as CredentialErrorCategory
    if (FAILURE_CATEGORIES.has(category)) {
      const message =
        typeof error.message === "string"
          ? stripControls(error.message).slice(0, 320)
          : "The credential operation failed safely."
      const rawCode = boundedString(error.code, 96)
      return new CredentialServiceError({
        category,
        code:
          rawCode === null
            ? category.toUpperCase().replaceAll("-", "_")
            : stripControls(rawCode),
        message: message || "The credential operation failed safely.",
      })
    }
  }
  if (looksLikeUnavailableError(error)) {
    return new CredentialServiceError({
      category: "backend-unavailable",
      code: "BACKEND_UNAVAILABLE",
      message: "This credential operation is not available in this Kavrix build.",
    })
  }
  return new CredentialServiceError({
    category: "internal",
    code: "UNTYPED_BACKEND_ERROR",
    message: "The credential backend failed unexpectedly and provided no safe detail.",
  })
}

export interface CredentialService {
  isBackendAvailable: () => boolean
  status: () => Promise<CredentialAccessStatus>
  unlock: (request: CredentialUnlockRequest) => Promise<CredentialAccessStatus>
  lock: () => Promise<void>
  list: (request?: CredentialListRequest) => Promise<CredentialListPage>
  vaults: () => Promise<VaultSummary[]>
  get: (request: {
    reference: CredentialReference
    vaultId?: string
  }) => Promise<CredentialDetails>
  metadata: (request: {
    reference: CredentialReference
    vaultId?: string
  }) => Promise<CredentialSummary>
  duplicateCheck: (request: {
    name: string
    vaultId?: string
  }) => Promise<CredentialSummary[]>
  create: (request: CredentialCreateRequest) => Promise<CredentialMutationReceipt>
  update: (request: CredentialUpdateRequest) => Promise<CredentialMutationReceipt>
  rename: (request: CredentialRenameRequest) => Promise<CredentialMutationReceipt>
  remove: (request: CredentialRemoveRequest) => Promise<CredentialMutationReceipt>
  duplicate: (
    request: CredentialDuplicateRequest,
  ) => Promise<CredentialMutationReceipt>
  revealField: (
    request: CredentialRevealFieldRequest,
  ) => Promise<RevealedFieldValue>
  copyField: (request: CredentialCopyFieldRequest) => Promise<void>
  fieldAdd: (
    request: CredentialFieldAddRequest,
  ) => Promise<CredentialMutationReceipt>
  fieldUpdate: (
    request: CredentialFieldUpdateRequest,
  ) => Promise<CredentialMutationReceipt>
  fieldUpdateLabel: (
    request: CredentialFieldUpdateLabelRequest,
  ) => Promise<CredentialMutationReceipt>
  fieldRemove: (
    request: CredentialFieldRemoveRequest,
  ) => Promise<CredentialMutationReceipt>
  fieldReorder: (
    request: CredentialFieldReorderRequest,
  ) => Promise<CredentialMutationReceipt>
  templateList: () => Promise<CredentialTemplateMetadata[]>
  templateGet: (templateId: string) => Promise<CredentialTemplateDetail>
  templateValidate: (
    request: TemplateValidateRequest,
  ) => Promise<CredentialDraftValidation>
  templateCreate: () => Promise<void>
  templateUpdate: () => Promise<void>
  templateRemove: () => Promise<void>
}

export interface CredentialServiceDependencies {
  invokeFn?: typeof tauriInvoke
  isTauriFn?: () => boolean
}

function defaultIsTauri(): boolean {
  if (detectTauri()) {
    return true
  }
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window
}

export function createTauriCredentialService(
  dependencies: CredentialServiceDependencies = {},
): CredentialService {
  const invokeFn = dependencies.invokeFn ?? tauriInvoke
  const isTauriFn = dependencies.isTauriFn ?? defaultIsTauri

  async function invokeOperation<TResponse>(
    operation: CredentialOperationName,
    request: unknown,
    parse: (value: unknown, operation: string) => TResponse,
  ): Promise<TResponse> {
    if (!isTauriFn()) {
      throw backendUnavailable()
    }
    try {
      const response: unknown =
        request === undefined
          ? await invokeFn(operation)
          : await invokeFn(operation, { request })
      return parse(response, operation)
    } catch (error) {
      throw normalizeCredentialError(error)
    }
  }

  async function invokeUnitOperation(
    operation: CredentialOperationName,
    request?: unknown,
  ): Promise<void> {
    if (!isTauriFn()) {
      throw backendUnavailable()
    }
    try {
      const response: unknown =
        request === undefined
          ? await invokeFn(operation)
          : await invokeFn(operation, { request })
      if (response !== null && response !== undefined) {
        throw malformedResponse(operation)
      }
    } catch (error) {
      throw normalizeCredentialError(error)
    }
  }

  return {
    isBackendAvailable: () => isTauriFn(),
    status: () =>
      invokeOperation(
        CREDENTIAL_OPERATIONS.status,
        undefined,
        parseAccessStatus,
      ),
    unlock: (request) =>
      invokeOperation(CREDENTIAL_OPERATIONS.unlock, request, parseAccessStatus),
    lock: () => invokeUnitOperation(CREDENTIAL_OPERATIONS.lock),
    list: (request = {}) =>
      invokeOperation(CREDENTIAL_OPERATIONS.list, request, parseListPage),
    vaults: () =>
      invokeOperation(CREDENTIAL_OPERATIONS.vaults, undefined, parseVaults),
    get: (request) =>
      invokeOperation(CREDENTIAL_OPERATIONS.get, request, parseDetails),
    metadata: (request) =>
      invokeOperation(CREDENTIAL_OPERATIONS.metadata, request, parseSummary),
    duplicateCheck: (request) =>
      invokeOperation(
        CREDENTIAL_OPERATIONS.duplicateCheck,
        request,
        parseMatches,
      ),
    create: (request) =>
      invokeOperation(CREDENTIAL_OPERATIONS.create, request, parseReceipt),
    update: (request) =>
      invokeOperation(CREDENTIAL_OPERATIONS.update, request, parseReceipt),
    rename: (request) =>
      invokeOperation(CREDENTIAL_OPERATIONS.rename, request, parseReceipt),
    remove: (request) =>
      invokeOperation(CREDENTIAL_OPERATIONS.remove, request, parseReceipt),
    duplicate: (request) =>
      invokeOperation(CREDENTIAL_OPERATIONS.duplicate, request, parseReceipt),
    revealField: (request) =>
      invokeOperation(
        CREDENTIAL_OPERATIONS.revealField,
        request,
        parseRevealed,
      ),
    copyField: (request) =>
      invokeUnitOperation(CREDENTIAL_OPERATIONS.copyField, request),
    fieldAdd: (request) =>
      invokeOperation(CREDENTIAL_OPERATIONS.fieldAdd, request, parseReceipt),
    fieldUpdate: (request) =>
      invokeOperation(CREDENTIAL_OPERATIONS.fieldUpdate, request, parseReceipt),
    fieldUpdateLabel: (request) =>
      invokeOperation(
        CREDENTIAL_OPERATIONS.fieldUpdateLabel,
        request,
        parseReceipt,
      ),
    fieldRemove: (request) =>
      invokeOperation(CREDENTIAL_OPERATIONS.fieldRemove, request, parseReceipt),
    fieldReorder: (request) =>
      invokeOperation(
        CREDENTIAL_OPERATIONS.fieldReorder,
        request,
        parseReceipt,
      ),
    templateList: () =>
      invokeOperation(
        CREDENTIAL_OPERATIONS.templateList,
        undefined,
        parseTemplateList,
      ),
    templateGet: (templateId) =>
      invokeOperation(
        CREDENTIAL_OPERATIONS.templateGet,
        { templateId },
        parseTemplateDetail,
      ),
    templateValidate: (request) =>
      invokeOperation(
        CREDENTIAL_OPERATIONS.templateValidate,
        request,
        parseDraftValidation,
      ),
    templateCreate: () =>
      invokeUnitOperation(CREDENTIAL_OPERATIONS.templateCreate),
    templateUpdate: () =>
      invokeUnitOperation(CREDENTIAL_OPERATIONS.templateUpdate),
    templateRemove: () =>
      invokeUnitOperation(CREDENTIAL_OPERATIONS.templateRemove),
  }
}


