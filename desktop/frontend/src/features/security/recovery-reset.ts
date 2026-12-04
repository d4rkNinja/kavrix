import {
  invoke as tauriInvoke,
  isTauri as detectTauri,
} from "@tauri-apps/api/core"

import type { KeyContextInput, SecurityErrorCategory } from "./contracts"
import { normalizeSecurityError, SecurityServiceError } from "./service"

/**
 * Typed client adapter for the `key_recovery_reset` IPC operation.
 *
 * This is the single place where the recovery-reset request is shaped for the
 * wire and where its response is parsed, so minor backend field-name or
 * payload corrections stay confined to this file. Secret-bearing fields
 * (recovery passphrase, new passphrases, optional MongoDB URI) travel only in
 * the request and are never persisted or rendered by the frontend.
 */

export const KEY_RECOVERY_RESET_OPERATION = "key_recovery_reset"

export interface KeyRecoveryResetRequest {
  /**
   * Non-secret routing context: profile/config/key-file selection shared with
   * the other owner-key operations. All fields optional; the backend resolves
   * the active installation when omitted.
   */
  context?: KeyContextInput
  /** Path to the recovery kit file that authorizes the reset. */
  recoveryFile: string
  /** Secret recovery-kit passphrase; memory only, never persisted. */
  recoveryPassphrase: string
  /** Secret new master passphrase; memory only, never persisted. */
  newPassphrase: string
  /** Secret confirmation of the new master passphrase. */
  newPassphraseConfirmation: string
}

export interface KeyRecoveryResetResult {
  verified: true
  profileId?: string
  databaseId?: string
  keySlotId?: string
  keyFile?: string
  formatVersion?: number
  semantics?: string
}

export interface KeyRecoveryResetClient {
  isBackendAvailable: () => boolean
  resetMasterPassphrase: (
    request: KeyRecoveryResetRequest,
  ) => Promise<KeyRecoveryResetResult>
}

export interface KeyRecoveryResetClientDependencies {
  invokeFn?: typeof tauriInvoke
  isTauriFn?: () => boolean
}

type TransportRecord = Record<string, unknown>

const RESULT_STRING_KEYS = [
  "profileId",
  "databaseId",
  "keySlotId",
  "keyFile",
  "semantics",
] as const

const RESULT_NUMBER_KEYS = ["formatVersion"] as const

const FORBIDDEN_RESPONSE_KEYS = new Set([
  "passphrase",
  "passphrases",
  "recoverypassphrase",
  "newpassphrase",
  "newpassphraseconfirmation",
  "passphraseconfirmation",
  "mongouri",
  "portablekey",
  "rootkey",
  "databaseroot",
  "secret",
  "secrets",
])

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

function malformedResponse(): SecurityServiceError {
  return new SecurityServiceError({
    category: "internal",
    code: "MALFORMED_RESPONSE",
    message:
      "The backend returned a malformed response for the recovery reset.",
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

function assertNoSecretResponseKeys(value: unknown, depth = 0): void {
  if (depth > 6) {
    throw malformedResponse()
  }
  if (Array.isArray(value)) {
    if (value.length > 64) {
      throw malformedResponse()
    }
    for (const item of value) {
      assertNoSecretResponseKeys(item, depth + 1)
    }
    return
  }
  if (!isRecord(value)) {
    return
  }
  const entries = Object.entries(value)
  if (entries.length > 64) {
    throw malformedResponse()
  }
  for (const [key, nested] of entries) {
    if (FORBIDDEN_RESPONSE_KEYS.has(key.toLowerCase())) {
      throw malformedResponse()
    }
    assertNoSecretResponseKeys(nested, depth + 1)
  }
}

/**
 * The single wire-shape definition for `key_recovery_reset`. If the backend
 * renames a field, correct it here — the dialog and tests keep the typed
 * request contract unchanged.
 */
export function buildKeyRecoveryResetPayload(
  request: KeyRecoveryResetRequest,
): TransportRecord {
  const context = request.context ?? {}
  return {
    request: {
      context: {
        ...(context.profileId ? { profileId: context.profileId } : {}),
        ...(context.configDir ? { configDir: context.configDir } : {}),
        ...(context.keyFile ? { keyFile: context.keyFile } : {}),
        ...(context.mongoUri ? { mongoUri: context.mongoUri } : {}),
        ...(context.allowInsecureTransport
          ? { allowInsecureTransport: true }
          : {}),
      },
      recoveryFile: request.recoveryFile,
      recoveryPassphrase: request.recoveryPassphrase,
      newPassphrase: request.newPassphrase,
      newPassphraseConfirmation: request.newPassphraseConfirmation,
      confirmOwnerReplacement: true,
    },
  }
}

/**
 * Parses the reset receipt. A missing or unverified receipt is a failure,
 * never a success: the UI must not report a reset the backend did not verify.
 */
export function parseKeyRecoveryResetResult(
  value: unknown,
): KeyRecoveryResetResult {
  assertNoSecretResponseKeys(value)
  if (value === null || value === undefined) {
    throw malformedResponse()
  }
  const record = isRecord(value) ? value : null
  if (record === null) {
    throw malformedResponse()
  }
  const allowed = new Set<string>(["verified", ...RESULT_STRING_KEYS, ...RESULT_NUMBER_KEYS])
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) {
      throw malformedResponse()
    }
  }
  if (record.verified !== true) {
    throw new SecurityServiceError({
      category: "internal",
      code: "RESET_NOT_VERIFIED",
      message:
        "The backend did not verify the recovery reset, so the new master passphrase cannot be confirmed.",
    })
  }
  const result: KeyRecoveryResetResult = { verified: true }
  for (const key of RESULT_STRING_KEYS) {
    const parsed = boundedString(record[key], 4096)
    if (record[key] !== undefined) {
      if (parsed === null) {
        throw malformedResponse()
      }
      result[key] = parsed
    }
  }
  for (const key of RESULT_NUMBER_KEYS) {
    const parsed = record[key]
    if (parsed !== undefined) {
      if (typeof parsed !== "number" || !Number.isSafeInteger(parsed) || parsed < 0) {
        throw malformedResponse()
      }
      result[key] = parsed
    }
  }
  return result
}

function looksLikeUnavailableError(error: unknown): boolean {
  const text =
    typeof error === "string"
      ? error
      : isRecord(error) && typeof error.message === "string"
        ? error.message
        : ""
  if (/unsupported|not supported/i.test(text)) {
    return true
  }
  return /unknown command|not found|not implemented|unavailable/i.test(text)
}

export function normalizeKeyRecoveryResetError(
  error: unknown,
): SecurityServiceError {
  const normalized = normalizeSecurityError(error)
  if (normalized.category !== "internal") {
    return normalized
  }
  if (looksLikeUnavailableError(error)) {
    const unsupported = /unsupported|not supported/i.test(
      typeof error === "string"
        ? error
        : isRecord(error) && typeof error.message === "string"
          ? error.message
          : "",
    )
    const category: SecurityErrorCategory = unsupported
      ? "unsupported"
      : "backend-unavailable"
    return new SecurityServiceError({
      category,
      code:
        category === "unsupported"
          ? "UNSUPPORTED_OPERATION"
          : "BACKEND_UNAVAILABLE",
      message:
        category === "unsupported"
          ? "Recovery reset is not supported by this Kavrix backend build."
          : "The Kavrix backend is not connected to this window, so recovery reset cannot run.",
    })
  }
  return normalized
}

function defaultIsTauri(): boolean {
  if (detectTauri()) {
    return true
  }
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window
}

export function createKeyRecoveryResetClient(
  dependencies: KeyRecoveryResetClientDependencies = {},
): KeyRecoveryResetClient {
  const invokeFn = dependencies.invokeFn ?? tauriInvoke
  const isTauriFn = dependencies.isTauriFn ?? defaultIsTauri

  return {
    isBackendAvailable: () => isTauriFn(),
    resetMasterPassphrase: async (request) => {
      if (!isTauriFn()) {
        throw new SecurityServiceError({
          category: "backend-unavailable",
          code: "BACKEND_UNAVAILABLE",
          message:
            "The Kavrix backend is not connected to this window, so recovery reset cannot run.",
        })
      }
      try {
        const response: unknown = await invokeFn(
          KEY_RECOVERY_RESET_OPERATION,
          buildKeyRecoveryResetPayload(request),
        )
        return parseKeyRecoveryResetResult(response)
      } catch (error) {
        throw normalizeKeyRecoveryResetError(error)
      }
    },
  }
}
