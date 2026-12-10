import {
  invoke as tauriInvoke,
  isTauri as detectTauri,
} from "@tauri-apps/api/core"
import {
  listen as tauriListen,
  type UnlistenFn,
} from "@tauri-apps/api/event"

import {
  ONBOARDING_OPERATIONS,
  ONBOARDING_PICKER_OPERATIONS,
  ONBOARDING_PROGRESS_EVENT,
  ONBOARDING_PROGRESS_STAGES,
  type OnboardingClientErrorCategory,
  type OnboardingConnectionTestResult,
  type OnboardingDefaultsRequest,
  type OnboardingDefaultsResult,
  type OnboardingGeneratePassphraseRequest,
  type OnboardingGeneratePassphraseResult,
  type OnboardingIncompleteInspectionResult,
  type OnboardingInitializationRequest,
  type OnboardingInitializeRequest,
  type OnboardingInitializationResult,
  type OnboardingInspectIncompleteRequest,
  type OnboardingMongoServerState,
  type OnboardingOperationName,
  type OnboardingPassphraseStrengthLabel,
  type OnboardingPassphraseValidationResult,
  type OnboardingPickDirectoryRequest,
  type OnboardingPickFileRequest,
  type OnboardingPickPathResult,
  type OnboardingPreviewResult,
  type OnboardingProgressEventPayload,
  type OnboardingProgressStage,
  type OnboardingRegisterExistingRequest,
  type OnboardingStatusRequest,
  type OnboardingStatusResult,
  type OnboardingStorageConfig,
  type OnboardingTestConnectionRequest,
  type OnboardingValidatePassphraseRequest,
  type OnboardingValidateRecoveryRequest,
  type OnboardingValidateStorageRequest,
  type OnboardingValidateVaultRequest,
  type OnboardingValidationIssue,
  type OnboardingValidationResult,
} from "./contracts"

type TransportRecord = Record<string, unknown>

const FAILURE_CATEGORIES = new Set<OnboardingClientErrorCategory>([
  "validation",
  "existing-installation",
  "unsafe-destination",
  "connection",
  "unsupported-storage",
  "authentication",
  "cancelled",
  "conflict",
  "incomplete",
  "ambiguous",
  "storage",
  "internal",
  "backend-unavailable",
])

const STRENGTH_LABELS = new Set<OnboardingPassphraseStrengthLabel>([
  "very-weak",
  "weak",
  "fair",
  "strong",
  "excellent",
])

const MONGO_SERVER_STATES = new Set<OnboardingMongoServerState>([
  "not-applicable",
  "unknown-uri-absent",
  "unknown-identity-unavailable",
  "conflicting-database-identities",
  "unknown-inaccessible",
  "absent",
  "revision-0",
  "revision-1",
  "revision-2",
  "malformed",
  "mismatched",
  "multiple-or-ambiguous",
])

const PROGRESS_STAGES = new Set<string>(ONBOARDING_PROGRESS_STAGES)
const SECRET_RESPONSE_KEYS = new Set([
  "masterpassphrase",
  "masterpassphraseconfirmation",
  "recoverypassphrase",
  "recoverypassphraseconfirmation",
  "passphrase",
  "passphraseconfirmation",
  "mongouri",
  "secret",
  "secrets",
])

export class OnboardingServiceError extends Error {
  readonly category: OnboardingClientErrorCategory
  readonly code: string
  readonly issues: OnboardingValidationIssue[]

  constructor(input: {
    category: OnboardingClientErrorCategory
    code: string
    message: string
    issues?: OnboardingValidationIssue[]
  }) {
    super(input.message)
    this.name = "OnboardingServiceError"
    this.category = input.category
    this.code = input.code
    this.issues = input.issues ?? []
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

function boundedString(
  value: unknown,
  maxLength: number,
): string | null {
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

function boundedSafeMessage(value: unknown, maxLength = 240): string | null {
  const text = boundedString(value, maxLength)
  if (text === null) {
    return null
  }
  const safe = stripControls(text).trim()
  return safe.length > 0 ? safe : null
}

function malformedResponse(operation: string): OnboardingServiceError {
  return new OnboardingServiceError({
    category: "internal",
    code: "MALFORMED_RESPONSE",
    message: `The backend returned a malformed response for ${operation}.`,
  })
}

function backendUnavailable(operation: string): OnboardingServiceError {
  return new OnboardingServiceError({
    category: "backend-unavailable",
    code: "BACKEND_UNAVAILABLE",
    message:
      operation === ONBOARDING_OPERATIONS.status ||
      operation === ONBOARDING_OPERATIONS.defaults
        ? "The Kavrix backend is not connected to this window."
        : "This setup operation is not available in this Kavrix build.",
  })
}

function assertNoSecretResponseKeys(
  value: unknown,
  operation: string,
  depth = 0,
): void {
  if (depth > 6) {
    throw malformedResponse(operation)
  }
  if (Array.isArray(value)) {
    if (value.length > 64) {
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
  if (entries.length > 64) {
    throw malformedResponse(operation)
  }
  for (const [key, nested] of entries) {
    if (SECRET_RESPONSE_KEYS.has(key.toLowerCase())) {
      throw malformedResponse(operation)
    }
    assertNoSecretResponseKeys(nested, operation, depth + 1)
  }
}

function requireRecord(value: unknown, operation: string): TransportRecord {
  if (!isRecord(value)) {
    throw malformedResponse(operation)
  }
  return value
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
  if (value === undefined) {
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

function parseIssue(value: unknown, operation: string): OnboardingValidationIssue {
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["field", "code", "message"], operation)
  const field = boundedString(record.field, 160)
  const code = boundedString(record.code, 96)
  const message = boundedSafeMessage(record.message, 320)
  if (field === null || code === null || message === null) {
    throw malformedResponse(operation)
  }
  return { field, code, message }
}

function parseValidationResult(
  value: unknown,
  operation: string,
  additionalKeys: readonly string[] = [],
): OnboardingValidationResult {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["valid", "issues", ...additionalKeys], operation)
  if (typeof record.valid !== "boolean" || !Array.isArray(record.issues)) {
    throw malformedResponse(operation)
  }
  if (record.issues.length > 32) {
    throw malformedResponse(operation)
  }
  return {
    valid: record.valid,
    issues: record.issues.map((issue) => parseIssue(issue, operation)),
  }
}

function parsePassphraseValidationResult(
  value: unknown,
  operation: string,
): OnboardingPassphraseValidationResult {
  const base = parseValidationResult(value, operation, ["strength"])
  const record = requireRecord(value, operation)
  if (!("strength" in record)) {
    throw malformedResponse(operation)
  }
  if (record.strength === null) {
    return { ...base, strength: null }
  }
  const strength = requireRecord(record.strength, operation)
  requireAllowedKeys(strength, ["score", "label", "feedback"], operation)
  const score = strength.score
  const label = strength.label
  if (
    typeof score !== "number" ||
    !Number.isInteger(score) ||
    score < 0 ||
    score > 4 ||
    typeof label !== "string" ||
    !STRENGTH_LABELS.has(label as OnboardingPassphraseStrengthLabel) ||
    !Array.isArray(strength.feedback) ||
    strength.feedback.length > 8
  ) {
    throw malformedResponse(operation)
  }
  const feedback = strength.feedback.map((item) => {
    const message = boundedSafeMessage(item, 240)
    if (message === null) {
      throw malformedResponse(operation)
    }
    return message
  })
  return {
    ...base,
    strength: {
      score: score as 0 | 1 | 2 | 3 | 4,
      label: label as OnboardingPassphraseStrengthLabel,
      feedback,
    },
  }
}

function parseGeneratedPassphraseResult(
  value: unknown,
  operation: string,
): OnboardingGeneratePassphraseResult {
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["passphrase"], operation)
  const passphrase = boundedString(record.passphrase, 1_048_576)
  if (passphrase === null || passphrase.length < 24) {
    throw malformedResponse(operation)
  }
  return { passphrase }
}

function parseConnectionTestResult(
  value: unknown,
  operation: string,
): OnboardingConnectionTestResult {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["connected", "transactionCapable"], operation)
  return {
    connected: requireBoolean(record, "connected", operation),
    transactionCapable: requireBoolean(record, "transactionCapable", operation),
  }
}

function parseStorageConfig(
  value: unknown,
  operation: string,
): OnboardingStorageConfig {
  const record = requireRecord(value, operation)
  if (record.type === "local") {
    requireAllowedKeys(record, ["type", "dataFile"], operation)
    return {
      type: "local",
      dataFile: requireString(record, "dataFile", operation),
    }
  }
  if (record.type === "mongodb") {
    requireAllowedKeys(record, [
      "type",
      "database",
      "databaseCollection",
      "vaultCollection",
      "allowInsecureTransport",
    ], operation)
    return {
      type: "mongodb",
      database: requireString(record, "database", operation, 128),
      databaseCollection: requireString(
        record,
        "databaseCollection",
        operation,
        128,
      ),
      vaultCollection: requireString(record, "vaultCollection", operation, 128),
      allowInsecureTransport: requireBoolean(
        record,
        "allowInsecureTransport",
        operation,
      ),
    }
  }
  throw malformedResponse(operation)
}

function parseVaultMetadata(
  value: unknown,
  operation: string,
): { name: string } {
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["name"], operation)
  const name = requireString(record, "name", operation, 256)
  return { name }
}

function parsePreviewResult(
  value: unknown,
  operation: string,
): OnboardingPreviewResult {
  const base = parseValidationResult(value, operation, ["plan"])
  const record = requireRecord(value, operation)
  if (!("plan" in record)) {
    throw malformedResponse(operation)
  }
  if (record.plan === null) {
    return { ...base, plan: null }
  }
  const plan = requireRecord(record.plan, operation)
  requireAllowedKeys(plan, [
    "profileId",
    "storageType",
    "storageLocation",
    "keyFile",
    "recoveryFile",
    "vaultName",
  ], operation)
  const storageType = plan.storageType
  if (storageType !== "local" && storageType !== "mongodb") {
    throw malformedResponse(operation)
  }
  return {
    ...base,
    plan: {
      profileId: requireString(plan, "profileId", operation, 128),
      storageType,
      storageLocation: requireString(plan, "storageLocation", operation),
      keyFile: requireString(plan, "keyFile", operation),
      recoveryFile: requireString(plan, "recoveryFile", operation),
      vaultName: requireString(plan, "vaultName", operation, 256),
    },
  }
}

function parseInitializationResult(
  value: unknown,
  operation: string,
): OnboardingInitializationResult {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  if (record.status !== "completed") {
    throw malformedResponse(operation)
  }
  const storageType = record.storageType
  if (storageType !== "local" && storageType !== "mongodb") {
    throw malformedResponse(operation)
  }
  const outcome = record.outcome
  if (outcome !== undefined && outcome !== "created" && outcome !== "registered") {
    throw malformedResponse(operation)
  }
  requireAllowedKeys(record, [
    "status",
    "outcome",
    "profileId",
    "databaseId",
    "vaultId",
    "storageType",
    "storageLocation",
    "keyFile",
    "recoveryFile",
    "recoveryReady",
    "verification",
  ], operation)
  const verification = requireRecord(record.verification, operation)
  requireAllowedKeys(verification, [
    "keyFileAuthenticated",
    "datastoreReadbackAuthenticated",
    "recoveryKitAuthenticated",
    "profileSelected",
  ], operation)
  const verificationResult = {
    keyFileAuthenticated: requireBoolean(
      verification,
      "keyFileAuthenticated",
      operation,
    ),
    datastoreReadbackAuthenticated: requireBoolean(
      verification,
      "datastoreReadbackAuthenticated",
      operation,
    ),
    recoveryKitAuthenticated: requireBoolean(
      verification,
      "recoveryKitAuthenticated",
      operation,
    ),
    profileSelected: requireBoolean(verification, "profileSelected", operation),
  }
  if (
    record.recoveryReady !== true ||
    !verificationResult.keyFileAuthenticated ||
    !verificationResult.datastoreReadbackAuthenticated ||
    !verificationResult.recoveryKitAuthenticated ||
    !verificationResult.profileSelected
  ) {
    throw malformedResponse(operation)
  }
  return {
    status: "completed",
    outcome: outcome ?? "created",
    profileId: requireString(record, "profileId", operation, 128),
    databaseId: requireString(record, "databaseId", operation, 128),
    vaultId: requireString(record, "vaultId", operation, 128),
    storageType,
    storageLocation: requireString(record, "storageLocation", operation),
    keyFile: requireString(record, "keyFile", operation),
    recoveryFile: requireString(record, "recoveryFile", operation),
    recoveryReady: true,
    verification: verificationResult,
  }
}

/**
 * Adapts the secret-free ProfileOut returned by `profile_register` into the
 * onboarding completion result. Registration proves owner-key access and
 * key/database binding; verification flags only claim what the engine
 * actually checked — no new vault or recovery kit was created here.
 */
function parseRegisteredProfile(
  value: unknown,
  operation: string,
  request: OnboardingRegisterExistingRequest,
): OnboardingInitializationResult {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(
    record,
    [
      "id",
      "current",
      "keyFile",
      "storage",
      "databaseId",
      "defaultVaultId",
      "keyFilePresent",
      "storagePresent",
      "databasePresent",
    ],
    operation,
  )
  const profileId = requireString(record, "id", operation, 128)
  const databaseId = requireString(record, "databaseId", operation, 128)
  const keyFile = requireString(record, "keyFile", operation)
  for (const flag of ["current", "keyFilePresent", "storagePresent", "databasePresent"]) {
    const value = record[flag]
    if (value !== undefined && typeof value !== "boolean") {
      throw malformedResponse(operation)
    }
  }
  if (
    record.defaultVaultId !== null &&
    record.defaultVaultId !== undefined &&
    (typeof record.defaultVaultId !== "string" ||
      record.defaultVaultId.length > 128)
  ) {
    throw malformedResponse(operation)
  }
  const storage = requireRecord(record.storage, operation)
  requireAllowedKeys(
    storage,
    ["kind", "location", "dataFile", "database", "databaseCollection", "vaultCollection"],
    operation,
  )
  const kind = storage.kind
  if (kind !== "local" && kind !== "mongodb") {
    throw malformedResponse(operation)
  }
  const location =
    typeof storage.location === "string" && storage.location.length > 0
      ? storage.location
      : request.storage.type === "mongodb"
        ? request.storage.database
        : request.storage.dataFile
  const vaultId = record.defaultVaultId
  return {
    status: "completed",
    outcome: "registered",
    profileId,
    databaseId,
    vaultId: typeof vaultId === "string" ? vaultId : "",
    storageType: kind,
    storageLocation: location,
    keyFile,
    recoveryFile: "",
    recoveryReady: false,
    verification: {
      keyFileAuthenticated: true,
      datastoreReadbackAuthenticated: true,
      recoveryKitAuthenticated: false,
      profileSelected: true,
    },
  }
}

function parseStatusResult(
  value: unknown,
  operation: string,
): OnboardingStatusResult {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(
    record,
    [
      "state",
      "canInitialize",
      "canAddProfile",
      "profileId",
      "profiles",
      "storageFilePresent",
      "keyFilePresent",
      "message",
    ],
    operation,
  )
  const state = record.state
  if (
    state !== "not-configured" &&
    state !== "configured" &&
    state !== "incomplete"
  ) {
    throw malformedResponse(operation)
  }
  const profiles = record.profiles
  if (
    profiles !== undefined &&
    (!Array.isArray(profiles) ||
      profiles.length > 64 ||
      profiles.some(
        (profile) =>
          typeof profile !== "string" ||
          profile.length === 0 ||
          profile.length > 128 ||
          stripControls(profile) !== profile,
      ))
  ) {
    throw malformedResponse(operation)
  }
  return {
    state,
    canInitialize: requireBoolean(record, "canInitialize", operation),
    ...(record.canAddProfile === undefined
      ? {}
      : { canAddProfile: requireBoolean(record, "canAddProfile", operation) }),
    ...(optionalString(record, "profileId", operation, 128) === undefined
      ? {}
      : { profileId: optionalString(record, "profileId", operation, 128) }),
    ...(record.storageFilePresent === undefined
      ? {}
      : {
          storageFilePresent: requireBoolean(
            record,
            "storageFilePresent",
            operation,
          ),
        }),
    ...(record.keyFilePresent === undefined
      ? {}
      : { keyFilePresent: requireBoolean(record, "keyFilePresent", operation) }),
    ...(profiles === undefined ? {} : { profiles: profiles as string[] }),
    ...(optionalString(record, "message", operation, 320) === undefined
      ? {}
      : { message: stripControls(optionalString(record, "message", operation, 320) ?? "") }),
  }
}


function parseMongoDefaults(
  value: unknown,
  operation: string,
): NonNullable<OnboardingDefaultsResult["mongodb"]> {
  const record = requireRecord(value, operation)
  requireAllowedKeys(
    record,
    ["database", "databaseCollection", "vaultCollection", "allowInsecureTransport"],
    operation,
  )
  return {
    database: requireString(record, "database", operation, 128),
    databaseCollection: requireString(record, "databaseCollection", operation, 128),
    vaultCollection: requireString(record, "vaultCollection", operation, 128),
    allowInsecureTransport: requireBoolean(record, "allowInsecureTransport", operation),
  }
}

function parseDefaultsResult(
  value: unknown,
  operation: string,
): OnboardingDefaultsResult {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["profileId", "storage", "mongodb", "keyFile", "recoveryFile", "vault"], operation)
  const mongodb = "mongodb" in record ? parseMongoDefaults(record.mongodb, operation) : undefined
  return {
    profileId: requireString(record, "profileId", operation, 128),
    storage: parseStorageConfig(record.storage, operation),
    ...(mongodb === undefined ? {} : { mongodb }),
    keyFile: requireString(record, "keyFile", operation),
    recoveryFile: requireString(record, "recoveryFile", operation),
    vault: parseVaultMetadata(record.vault, operation),
  }
}

function requireConsistency(
  record: Record<string, unknown>,
  operation: string,
): "consistent" | "inconsistent" | "unknown" {
  const value = record.consistency
  if (value === "consistent" || value === "inconsistent" || value === "unknown") {
    return value
  }
  throw malformedResponse(operation)
}

function nullableCount(
  record: TransportRecord,
  key: string,
  operation: string,
): number | null {
  const value = record[key]
  if (value === null) {
    return null
  }
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > 1_000_000) {
    throw malformedResponse(operation)
  }
  return value
}

function parseMongoServerInspection(
  value: unknown,
  operation: string,
): OnboardingIncompleteInspectionResult["mongodbServer"] {
  const record = requireRecord(value, operation)
  requireAllowedKeys(
    record,
    [
      "state",
      "databaseRevision",
      "databaseRecordsObserved",
      "malformedDatabaseRecordsObserved",
      "vaultRecordsObserved",
      "malformedVaultRecordsObserved",
      "consistency",
    ],
    operation,
  )
  const state = record.state
  if (typeof state !== "string" || !MONGO_SERVER_STATES.has(state as OnboardingMongoServerState)) {
    throw malformedResponse(operation)
  }
  return {
    state: state as OnboardingMongoServerState,
    databaseRevision: nullableCount(record, "databaseRevision", operation),
    databaseRecordsObserved: nullableCount(record, "databaseRecordsObserved", operation),
    malformedDatabaseRecordsObserved: nullableCount(
      record,
      "malformedDatabaseRecordsObserved",
      operation,
    ),
    vaultRecordsObserved: nullableCount(record, "vaultRecordsObserved", operation),
    malformedVaultRecordsObserved: nullableCount(
      record,
      "malformedVaultRecordsObserved",
      operation,
    ),
    consistency: requireConsistency(record, operation),
  }
}

function parseIncompleteInspectionResult(
  value: unknown,
  operation: string,
): OnboardingIncompleteInspectionResult {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["state", "retrySafe", "artifacts", "guidance", "mongodbServer"], operation)
  const state = record.state
  if (state !== "none" && state !== "incomplete" && state !== "ambiguous") {
    throw malformedResponse(operation)
  }
  if (!Array.isArray(record.artifacts) || record.artifacts.length > 32) {
    throw malformedResponse(operation)
  }
  if (!Array.isArray(record.guidance) || record.guidance.length > 16) {
    throw malformedResponse(operation)
  }
  const artifacts = record.artifacts.map((artifact) => {
    const item = requireRecord(artifact, operation)
    requireAllowedKeys(item, ["path", "artifactKind", "kind", "consistency"], operation)
    return {
      path: requireString(item, "path", operation),
      artifactKind: requireString(item, "artifactKind", operation, 96),
      kind: requireString(item, "kind", operation, 96),
      consistency: requireConsistency(item, operation),
    }
  })
  const guidance = record.guidance.map((item) => {
    const text = boundedSafeMessage(item, 320)
    if (text === null) {
      throw malformedResponse(operation)
    }
    return text
  })
  return {
    state,
    retrySafe: requireBoolean(record, "retrySafe", operation),
    artifacts,
    guidance,
    ...(record.mongodbServer === undefined
      ? {}
      : { mongodbServer: parseMongoServerInspection(record.mongodbServer, operation) }),
  }
}

function parsePickPathResult(
  value: unknown,
  operation: string,
): OnboardingPickPathResult {
  assertNoSecretResponseKeys(value, operation)
  const record = requireRecord(value, operation)
  requireAllowedKeys(record, ["path"], operation)
  if (record.path === null) {
    return { path: null }
  }
  return { path: requireString(record, "path", operation) }
}

function parseProgressPayload(value: unknown): OnboardingProgressEventPayload | null {
  if (!isRecord(value)) {
    return null
  }
  const keys = Object.keys(value).sort()
  if (
    keys.length !== 5 ||
    keys[0] !== "index" ||
    keys[1] !== "message" ||
    keys[2] !== "operationId" ||
    keys[3] !== "stage" ||
    keys[4] !== "total"
  ) {
    return null
  }
  const stage = value.stage
  const message = value.message
  const operationId = value.operationId
  if (
    typeof operationId !== "string" ||
    !/^[A-Za-z0-9_-]{8,128}$/.test(operationId) ||
    typeof stage !== "string" ||
    !PROGRESS_STAGES.has(stage) ||
    typeof message !== "string" ||
    message.length === 0 ||
    message.length > 160 ||
    stripControls(message) !== message ||
    typeof value.index !== "number" ||
    typeof value.total !== "number" ||
    !Number.isSafeInteger(value.index) ||
    !Number.isSafeInteger(value.total) ||
    value.index < 1 ||
    value.total !== ONBOARDING_PROGRESS_STAGES.length ||
    value.index > value.total
  ) {
    return null
  }
  return {
    operationId,
    stage: stage as OnboardingProgressStage,
    index: value.index,
    total: value.total,
    message,
  }
}

function looksLikeUnavailableError(error: unknown): boolean {
  if (typeof error === "string") {
    return /unknown command|not found|not implemented|unsupported|unavailable/i.test(
      error,
    )
  }
  if (isRecord(error) && typeof error.message === "string") {
    return /unknown command|not found|not implemented|unsupported|unavailable/i.test(
      error.message,
    )
  }
  return false
}

function parseErrorIssues(value: unknown): OnboardingValidationIssue[] {
  if (!Array.isArray(value) || value.length > 32) {
    return []
  }
  const issues: OnboardingValidationIssue[] = []
  for (const item of value) {
    if (!isRecord(item)) {
      continue
    }
    const field = boundedString(item.field, 160)
    const code = boundedString(item.code, 96)
    const message = boundedSafeMessage(item.message, 320)
    if (field !== null && code !== null && message !== null) {
      issues.push({ field, code, message })
    }
  }
  return issues
}

export function normalizeOnboardingError(error: unknown): OnboardingServiceError {
  if (error instanceof OnboardingServiceError) {
    return error
  }

  if (isRecord(error) && typeof error.category === "string") {
    const category = error.category as OnboardingClientErrorCategory
    if (FAILURE_CATEGORIES.has(category)) {
      const message =
        boundedSafeMessage(error.message, 320) ??
        "The onboarding operation failed safely."
      const rawCode = boundedString(error.code, 96)
      const code =
        rawCode === null
          ? category.toUpperCase().replaceAll("-", "_")
          : stripControls(rawCode)
      return new OnboardingServiceError({
        category,
        code,
        message,
        issues: parseErrorIssues(error.issues),
      })
    }
  }

  if (looksLikeUnavailableError(error)) {
    return new OnboardingServiceError({
      category: "backend-unavailable",
      code: "BACKEND_UNAVAILABLE",
      message: "This setup operation is not available in this Kavrix build.",
    })
  }

  return new OnboardingServiceError({
    category: "internal",
    code: "UNTYPED_BACKEND_ERROR",
    message: "The setup backend failed unexpectedly and provided no safe detail.",
  })
}

export interface OnboardingService {
  isBackendAvailable: () => boolean
  status: (
    request?: OnboardingStatusRequest,
  ) => Promise<OnboardingStatusResult>
  defaults: (
    request?: OnboardingDefaultsRequest,
  ) => Promise<OnboardingDefaultsResult>
  validateStorage: (
    request: OnboardingValidateStorageRequest,
  ) => Promise<OnboardingValidationResult>
  testConnection: (
    request: OnboardingTestConnectionRequest,
  ) => Promise<OnboardingConnectionTestResult>
  generatePassphrase: (
    request: OnboardingGeneratePassphraseRequest,
  ) => Promise<OnboardingGeneratePassphraseResult>
  validatePassphrase: (
    request: OnboardingValidatePassphraseRequest,
  ) => Promise<OnboardingPassphraseValidationResult>
  validateVault: (
    request: OnboardingValidateVaultRequest,
  ) => Promise<OnboardingValidationResult>
  validateRecovery: (
    request: OnboardingValidateRecoveryRequest,
  ) => Promise<OnboardingPassphraseValidationResult>
  preview: (
    request: OnboardingInitializationRequest,
  ) => Promise<OnboardingPreviewResult>
  initialize: (
    request: OnboardingInitializeRequest,
  ) => Promise<OnboardingInitializationResult>
  registerExisting: (
    request: OnboardingRegisterExistingRequest,
  ) => Promise<OnboardingInitializationResult>
  cancelInitialization: () => Promise<void>
  inspectIncomplete: (
    request?: OnboardingInspectIncompleteRequest,
  ) => Promise<OnboardingIncompleteInspectionResult>
  pickDirectory: (
    request: OnboardingPickDirectoryRequest,
  ) => Promise<OnboardingPickPathResult>
  pickFile: (
    request: OnboardingPickFileRequest,
  ) => Promise<OnboardingPickPathResult>
  subscribeProgress: (
    handler: (event: OnboardingProgressEventPayload) => void,
  ) => Promise<UnlistenFn>
}

export interface OnboardingServiceDependencies {
  invokeFn?: typeof tauriInvoke
  listenFn?: typeof tauriListen
  isTauriFn?: () => boolean
}

function defaultIsTauri(): boolean {
  if (detectTauri()) {
    return true
  }
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window
}

export function createTauriOnboardingService(
  dependencies: OnboardingServiceDependencies = {},
): OnboardingService {
  const invokeFn = dependencies.invokeFn ?? tauriInvoke
  const listenFn = dependencies.listenFn ?? tauriListen
  const isTauriFn = dependencies.isTauriFn ?? defaultIsTauri

  async function invokeOperation<TRequest, TResponse>(
    operation: OnboardingOperationName,
    request: TRequest,
    parse: (value: unknown, operation: string) => TResponse,
  ): Promise<TResponse> {
    if (!isTauriFn()) {
      throw backendUnavailable(operation)
    }
    try {
      const response = await invokeFn(operation, { request })
      return parse(response, operation)
    } catch (error) {
      throw normalizeOnboardingError(error)
    }
  }

  async function invokeRegisterExistingOperation(
    request: OnboardingRegisterExistingRequest,
  ): Promise<OnboardingInitializationResult> {
    const operation = "profile_register"
    if (!isTauriFn()) {
      throw backendUnavailable(operation)
    }
    // The profile_register command speaks the storage feature's flat wire
    // shape; the onboarding flow keeps its own nested storage config. This
    // mapping is transport-only: the engine performs every check (owner-key
    // passphrase proof, key/database binding, duplicate profile refusal).
    const storage = request.storage.type === "mongodb" ? request.storage : null
    const transport: Record<string, unknown> = {
      profileId: request.profileId,
      kind: request.storage.type === "mongodb" ? "mongodb" : "file",
      dataFile:
        request.storage.type === "mongodb" ? null : request.storage.dataFile,
      database: storage?.database ?? null,
      databaseCollection: storage?.databaseCollection ?? null,
      vaultCollection: storage?.vaultCollection ?? null,
      allowInsecureTransport: storage?.allowInsecureTransport ?? null,
      keyFile: request.keyFile,
      passphrase: request.passphrase,
      mongoUri: request.mongoUri ?? null,
    }
    try {
      const response = await invokeFn(operation, { request: transport })
      return parseRegisteredProfile(response, operation, request)
    } catch (error) {
      throw normalizeOnboardingError(error)
    }
  }

  async function invokeUnitOperation(
    operation: OnboardingOperationName,
  ): Promise<void> {
    if (!isTauriFn()) {
      throw backendUnavailable(operation)
    }
    try {
      const response: unknown = await invokeFn(operation)
      if (response !== null && response !== undefined) {
        throw malformedResponse(operation)
      }
    } catch (error) {
      throw normalizeOnboardingError(error)
    }
  }

  async function invokePickerOperation<TRequest>(
    operation:
      | typeof ONBOARDING_PICKER_OPERATIONS.pickDirectory
      | typeof ONBOARDING_PICKER_OPERATIONS.pickFile,
    request: TRequest,
  ): Promise<OnboardingPickPathResult> {
    if (!isTauriFn()) {
      throw backendUnavailable(operation)
    }
    try {
      const response = await invokeFn(operation, { request })
      return parsePickPathResult(response, operation)
    } catch (error) {
      throw normalizeOnboardingError(error)
    }
  }

  return {
    isBackendAvailable: () => isTauriFn(),
    status: (request = {}) =>
      invokeOperation(ONBOARDING_OPERATIONS.status, request, parseStatusResult),
    defaults: (request = {}) =>
      invokeOperation(
        ONBOARDING_OPERATIONS.defaults,
        request,
        parseDefaultsResult,
      ),
    validateStorage: (request) =>
      invokeOperation(
        ONBOARDING_OPERATIONS.validateStorage,
        request,
        parseValidationResult,
      ),
    testConnection: (request) =>
      invokeOperation(
        ONBOARDING_OPERATIONS.testConnection,
        request,
        parseConnectionTestResult,
      ),
    generatePassphrase: (request) =>
      invokeOperation(
        ONBOARDING_OPERATIONS.generatePassphrase,
        request,
        parseGeneratedPassphraseResult,
      ),
    validatePassphrase: (request) =>
      invokeOperation(
        ONBOARDING_OPERATIONS.validatePassphrase,
        request,
        parsePassphraseValidationResult,
      ),
    validateVault: (request) =>
      invokeOperation(
        ONBOARDING_OPERATIONS.validateVault,
        request,
        parseValidationResult,
      ),
    validateRecovery: (request) =>
      invokeOperation(
        ONBOARDING_OPERATIONS.validateRecovery,
        request,
        parsePassphraseValidationResult,
      ),
    preview: (request) =>
      invokeOperation(ONBOARDING_OPERATIONS.preview, request, parsePreviewResult),
    initialize: (request) =>
      invokeOperation(
        ONBOARDING_OPERATIONS.initialize,
        request,
        parseInitializationResult,
      ),
    registerExisting: (request) =>
      invokeRegisterExistingOperation(request),
    cancelInitialization: () =>
      invokeUnitOperation(ONBOARDING_OPERATIONS.cancelInitialization),
    inspectIncomplete: (request = {}) =>
      invokeOperation(
        ONBOARDING_OPERATIONS.inspectIncomplete,
        request,
        parseIncompleteInspectionResult,
      ),
    pickDirectory: (request) =>
      invokePickerOperation(ONBOARDING_PICKER_OPERATIONS.pickDirectory, request),
    pickFile: (request) =>
      invokePickerOperation(ONBOARDING_PICKER_OPERATIONS.pickFile, request),
    subscribeProgress: async (handler) => {
      if (!isTauriFn()) {
        throw backendUnavailable("onboarding_status")
      }
      try {
        return await listenFn<unknown>(ONBOARDING_PROGRESS_EVENT, (event) => {
          const payload = parseProgressPayload(event.payload)
          if (payload !== null) {
            handler(payload)
          }
        })
      } catch (error) {
        throw normalizeOnboardingError(error)
      }
    },
  }
}
