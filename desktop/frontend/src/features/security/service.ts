import {
  invoke as tauriInvoke,
  isTauri as detectTauri,
} from "@tauri-apps/api/core"

import type {
  ChangePassphraseRequest,
  CopyProtectedKeyRequest,
  CreateShareKeyRequest,
  CryptoInformation,
  CryptoRange,
  KeyContextInput,
  KeyOperationReceipt,
  KeyStatus,
  KeyVerification,
  SecretOperationRequest,
  SecurityErrorCategory,
  SecurityInspection,
  SecurityIntegrityStatus,
  SecurityService,
  SecurityStatus,
  SecurityVerification,
} from "./contracts"

type TransportRecord = Record<string, unknown>

const FAILURE_CATEGORIES = new Set<SecurityErrorCategory>([
  "validation",
  "not-found",
  "conflict",
  "authentication",
  "binding",
  "integrity",
  "unsafe",
  "storage",
  "ambiguous",
  "unsupported",
  "confirmation-required",
  "internal",
  "backend-unavailable",
])

const FORBIDDEN_RESPONSE_KEYS = new Set([
  "passphrase",
  "passphraseconfirmation",
  "currentpassphrase",
  "newpassphrase",
  "newpassphraseconfirmation",
  "destinationpassphrase",
  "destinationpassphraseconfirmation",
  "sharepassphrase",
  "sharepassphraseconfirmation",
  "mongouri",
  "portablekey",
  "rootkey",
  "databaseroot",
  "secret",
  "secrets",
])

export class SecurityServiceError extends Error {
  readonly category: SecurityErrorCategory
  readonly code: string

  constructor(input: { category: SecurityErrorCategory; code: string; message: string }) {
    super(input.message)
    this.name = "SecurityServiceError"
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
    if (code >= 32 && (code < 127 || code > 159)) cleaned += character
  }
  return cleaned
}

function malformed(operation: string): SecurityServiceError {
  return new SecurityServiceError({
    category: "internal",
    code: "MALFORMED_RESPONSE",
    message: `The backend returned a malformed response for ${operation}.`,
  })
}

function backendUnavailable(): SecurityServiceError {
  return new SecurityServiceError({
    category: "backend-unavailable",
    code: "BACKEND_UNAVAILABLE",
    message: "The Kavrix backend is not connected to this window.",
  })
}

function requireRecord(value: unknown, operation: string): TransportRecord {
  if (!isRecord(value)) throw malformed(operation)
  return value
}

function requireAllowedKeys(record: TransportRecord, keys: readonly string[], operation: string): void {
  const allowed = new Set(keys)
  if (Object.keys(record).some((key) => !allowed.has(key))) throw malformed(operation)
}

function requireString(record: TransportRecord, key: string, operation: string, max = 4096): string {
  const value = record[key]
  if (typeof value !== "string" || value.length > max || stripControls(value) !== value) {
    throw malformed(operation)
  }
  return value
}

function optionalString(record: TransportRecord, key: string, operation: string, max = 4096): string | null {
  const value = record[key]
  if (value === null) return null
  if (typeof value !== "string" || value.length > max || stripControls(value) !== value) {
    throw malformed(operation)
  }
  return value
}

function requireBoolean(record: TransportRecord, key: string, operation: string): boolean {
  if (typeof record[key] !== "boolean") throw malformed(operation)
  return record[key] as boolean
}

function optionalBoolean(record: TransportRecord, key: string, operation: string): boolean | null {
  const value = record[key]
  if (value === null) return null
  if (typeof value !== "boolean") throw malformed(operation)
  return value
}

function requireNumber(record: TransportRecord, key: string, operation: string): number {
  const value = record[key]
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) throw malformed(operation)
  return value
}

function optionalNumber(record: TransportRecord, key: string, operation: string): number | null {
  const value = record[key]
  if (value === null) return null
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) throw malformed(operation)
  return value
}

function requireWarnings(record: TransportRecord, operation: string): string[] {
  const value = record.warnings
  if (!Array.isArray(value) || value.length > 64) throw malformed(operation)
  return value.map((warning) => {
    if (typeof warning !== "string" || warning.length > 512) throw malformed(operation)
    return stripControls(warning)
  })
}

function assertNoSecretKeys(value: unknown, operation: string): void {
  if (Array.isArray(value)) {
    for (const child of value) assertNoSecretKeys(child, operation)
    return
  }
  if (!isRecord(value)) return
  for (const [key, child] of Object.entries(value)) {
    if (FORBIDDEN_RESPONSE_KEYS.has(key.toLowerCase())) throw malformed(operation)
    assertNoSecretKeys(child, operation)
  }
}

function parseRange(value: unknown, operation: string): CryptoRange {
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["minimum", "maximum"], operation)
  return {
    minimum: requireNumber(record, "minimum", operation),
    maximum: requireNumber(record, "maximum", operation),
  }
}

function parseCrypto(value: unknown, operation: string): CryptoInformation {
  assertNoSecretKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, [
    "authenticatedEncryption",
    "keyDerivation",
    "purposeDerivation",
    "revisionAuthentication",
    "integrityDigest",
    "randomness",
    "keyBytes",
    "nonceBytes",
    "authenticationTagBytes",
    "argon2idSaltBytes",
    "hkdfSaltBytes",
    "argon2idMemoryKibRange",
    "argon2idPassesRange",
    "argon2idParallelismRange",
    "maximumEnvelopeCiphertextBytes",
    "databaseEnvelopeFormat",
    "ownerKeyFileVersions",
    "revisionAnchorFormatVersion",
  ], operation)
  const versions = record.ownerKeyFileVersions
  if (!Array.isArray(versions) || versions.length !== 2 || versions.some((item) => typeof item !== "number")) {
    throw malformed(operation)
  }
  return {
    authenticatedEncryption: requireString(record, "authenticatedEncryption", operation, 128),
    keyDerivation: requireString(record, "keyDerivation", operation, 128),
    purposeDerivation: requireString(record, "purposeDerivation", operation, 128),
    revisionAuthentication: requireString(record, "revisionAuthentication", operation, 128),
    integrityDigest: requireString(record, "integrityDigest", operation, 128),
    randomness: requireString(record, "randomness", operation, 128),
    keyBytes: requireNumber(record, "keyBytes", operation),
    nonceBytes: requireNumber(record, "nonceBytes", operation),
    authenticationTagBytes: requireNumber(record, "authenticationTagBytes", operation),
    argon2idSaltBytes: requireNumber(record, "argon2idSaltBytes", operation),
    hkdfSaltBytes: requireNumber(record, "hkdfSaltBytes", operation),
    argon2idMemoryKibRange: parseRange(record.argon2idMemoryKibRange, operation),
    argon2idPassesRange: parseRange(record.argon2idPassesRange, operation),
    argon2idParallelismRange: parseRange(record.argon2idParallelismRange, operation),
    maximumEnvelopeCiphertextBytes: requireNumber(record, "maximumEnvelopeCiphertextBytes", operation),
    databaseEnvelopeFormat: requireString(record, "databaseEnvelopeFormat", operation, 128),
    ownerKeyFileVersions: versions as number[],
    revisionAnchorFormatVersion: requireNumber(record, "revisionAnchorFormatVersion", operation),
  }
}

function parseKeyStatus(value: unknown, operation: string): KeyStatus {
  assertNoSecretKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, [
    "profileId",
    "keyFile",
    "fileExists",
    "fileProtected",
    "formatVersion",
    "databaseId",
    "keySlotId",
    "databaseBindingMatchesProfile",
    "kdfMemoryKib",
    "kdfPasses",
    "kdfParallelism",
    "kdfParametersSupported",
    "armorValid",
    "anchorFile",
    "anchorExists",
    "anchorProtected",
    "authentication",
    "warnings",
  ], operation)
  return {
    profileId: requireString(record, "profileId", operation, 128),
    keyFile: requireString(record, "keyFile", operation, 4096),
    fileExists: requireBoolean(record, "fileExists", operation),
    fileProtected: requireBoolean(record, "fileProtected", operation),
    formatVersion: optionalNumber(record, "formatVersion", operation),
    databaseId: optionalString(record, "databaseId", operation, 128),
    keySlotId: optionalString(record, "keySlotId", operation, 128),
    databaseBindingMatchesProfile: optionalBoolean(record, "databaseBindingMatchesProfile", operation),
    kdfMemoryKib: optionalNumber(record, "kdfMemoryKib", operation),
    kdfPasses: optionalNumber(record, "kdfPasses", operation),
    kdfParallelism: optionalNumber(record, "kdfParallelism", operation),
    kdfParametersSupported: requireBoolean(record, "kdfParametersSupported", operation),
    armorValid: requireBoolean(record, "armorValid", operation),
    anchorFile: requireString(record, "anchorFile", operation, 4096),
    anchorExists: requireBoolean(record, "anchorExists", operation),
    anchorProtected: requireBoolean(record, "anchorProtected", operation),
    authentication: requireString(record, "authentication", operation, 64),
    warnings: requireWarnings(record, operation),
  }
}

function parseKeyVerification(value: unknown, operation: string): KeyVerification {
  assertNoSecretKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, [
    "profileId",
    "databaseId",
    "keySlotId",
    "formatVersion",
    "fileValidated",
    "passphraseAuthenticated",
    "bindingVerified",
    "databaseAccessVerified",
    "catalogVerified",
    "vaultCount",
    "vaultsVerified",
    "anchorVerified",
    "databaseRevision",
  ], operation)
  return {
    profileId: requireString(record, "profileId", operation, 128),
    databaseId: requireString(record, "databaseId", operation, 128),
    keySlotId: requireString(record, "keySlotId", operation, 128),
    formatVersion: requireNumber(record, "formatVersion", operation),
    fileValidated: requireBoolean(record, "fileValidated", operation),
    passphraseAuthenticated: requireBoolean(record, "passphraseAuthenticated", operation),
    bindingVerified: requireBoolean(record, "bindingVerified", operation),
    databaseAccessVerified: requireBoolean(record, "databaseAccessVerified", operation),
    catalogVerified: requireBoolean(record, "catalogVerified", operation),
    vaultCount: requireNumber(record, "vaultCount", operation),
    vaultsVerified: requireBoolean(record, "vaultsVerified", operation),
    anchorVerified: requireBoolean(record, "anchorVerified", operation),
    databaseRevision: requireNumber(record, "databaseRevision", operation),
  }
}

function parseReceipt(value: unknown, operation: string): KeyOperationReceipt {
  assertNoSecretKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, [
    "profileId",
    "databaseId",
    "keySlotId",
    "keyFile",
    "formatVersion",
    "verified",
    "semantics",
  ], operation)
  return {
    profileId: requireString(record, "profileId", operation, 128),
    databaseId: requireString(record, "databaseId", operation, 128),
    keySlotId: requireString(record, "keySlotId", operation, 128),
    keyFile: requireString(record, "keyFile", operation, 4096),
    formatVersion: requireNumber(record, "formatVersion", operation),
    verified: requireBoolean(record, "verified", operation),
    semantics: requireString(record, "semantics", operation, 128),
  }
}

function parseSecurityStatus(value: unknown, operation: string): SecurityStatus {
  assertNoSecretKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["crypto", "key", "integrityVerification", "warnings"], operation)
  return {
    crypto: parseCrypto(record.crypto, operation),
    key: parseKeyStatus(record.key, operation),
    integrityVerification: requireString(record, "integrityVerification", operation, 64),
    warnings: requireWarnings(record, operation),
  }
}

function parseInspection(value: unknown, operation: string): SecurityInspection {
  assertNoSecretKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["status", "vaultIsolation", "keyHierarchy", "inspectionAuthenticated"], operation)
  return {
    status: parseSecurityStatus(record.status, operation),
    vaultIsolation: requireString(record, "vaultIsolation", operation, 512),
    keyHierarchy: requireString(record, "keyHierarchy", operation, 512),
    inspectionAuthenticated: requireBoolean(record, "inspectionAuthenticated", operation),
  }
}

function parseSecurityVerification(value: unknown, operation: string): SecurityVerification {
  assertNoSecretKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["key", "revisionAnchorVerified", "catalogVerified", "vaultsVerified", "result"], operation)
  return {
    key: parseKeyVerification(record.key, operation),
    revisionAnchorVerified: requireBoolean(record, "revisionAnchorVerified", operation),
    catalogVerified: requireBoolean(record, "catalogVerified", operation),
    vaultsVerified: requireBoolean(record, "vaultsVerified", operation),
    result: requireString(record, "result", operation, 64),
  }
}

function parseIntegrityStatus(value: unknown, operation: string): SecurityIntegrityStatus {
  assertNoSecretKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, [
    "integrityVerification",
    "keyFile",
    "armorValid",
    "databaseBindingMatchesProfile",
    "anchorFile",
    "anchorExists",
    "anchorProtected",
    "warnings",
  ], operation)
  return {
    integrityVerification: requireString(record, "integrityVerification", operation, 64),
    keyFile: requireString(record, "keyFile", operation, 4096),
    armorValid: requireBoolean(record, "armorValid", operation),
    databaseBindingMatchesProfile: optionalBoolean(record, "databaseBindingMatchesProfile", operation),
    anchorFile: requireString(record, "anchorFile", operation, 4096),
    anchorExists: requireBoolean(record, "anchorExists", operation),
    anchorProtected: requireBoolean(record, "anchorProtected", operation),
    warnings: requireWarnings(record, operation),
  }
}

export function normalizeSecurityError(error: unknown): SecurityServiceError {
  if (error instanceof SecurityServiceError) return error
  if (isRecord(error) && typeof error.category === "string") {
    const category = error.category as SecurityErrorCategory
    if (FAILURE_CATEGORIES.has(category)) {
      const code = typeof error.code === "string" ? stripControls(error.code).slice(0, 96) : category.toUpperCase().replaceAll("-", "_")
      const message = typeof error.message === "string" ? stripControls(error.message).slice(0, 320) : "The security operation failed safely."
      return new SecurityServiceError({ category, code, message: message || "The security operation failed safely." })
    }
  }
  return new SecurityServiceError({
    category: "internal",
    code: "UNTYPED_BACKEND_ERROR",
    message: "The security backend failed unexpectedly and provided no safe detail.",
  })
}

function contextRequest(context: KeyContextInput | undefined): { context: KeyContextInput } {
  return { context: context ?? {} }
}

export interface SecurityServiceDependencies {
  invokeFn?: typeof tauriInvoke
  isTauriFn?: () => boolean
}

function defaultIsTauri(): boolean {
  if (detectTauri()) return true
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window
}

export function createTauriSecurityService(
  dependencies: SecurityServiceDependencies = {},
): SecurityService {
  const invokeFn = dependencies.invokeFn ?? tauriInvoke
  const isTauriFn = dependencies.isTauriFn ?? defaultIsTauri

  async function invokeOperation<TResponse>(
    operation: string,
    request: unknown,
    parse: (value: unknown, operation: string) => TResponse,
  ): Promise<TResponse> {
    if (!isTauriFn()) throw backendUnavailable()
    try {
      const response: unknown = request === undefined
        ? await invokeFn(operation)
        : await invokeFn(operation, { request })
      return parse(response, operation)
    } catch (error) {
      throw normalizeSecurityError(error)
    }
  }

  return {
    isBackendAvailable: () => isTauriFn(),
    status: (context) => invokeOperation("security_status", contextRequest(context), parseSecurityStatus),
    inspect: (context) => invokeOperation("security_inspect", contextRequest(context), parseInspection),
    verify: (request: SecretOperationRequest) => invokeOperation("security_verify", request, parseSecurityVerification),
    cryptoInformation: () => invokeOperation("security_crypto_information", undefined, parseCrypto),
    integrityStatus: (context) => invokeOperation("security_integrity_status", contextRequest(context), parseIntegrityStatus),
    keyStatus: (context) => invokeOperation("key_status", contextRequest(context), parseKeyStatus),
    keyVerify: (request: SecretOperationRequest) => invokeOperation("key_verify", request, parseKeyVerification),
    changePassphrase: (request: ChangePassphraseRequest) => invokeOperation("key_change_passphrase", request, parseReceipt),
    copyProtected: (request: CopyProtectedKeyRequest) => invokeOperation("key_copy_protected", request, parseReceipt),
    createShare: (request: CreateShareKeyRequest) => invokeOperation("key_create_share", request, parseReceipt),
  }
}
