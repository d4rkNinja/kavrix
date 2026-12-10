import type {
  OnboardingDraft,
  OnboardingInitializationRequest,
  OnboardingRegisterExistingRequest,
  OnboardingSecretDraft,
  OnboardingStorageConfig,
} from "../contracts"

export function buildStorageConfig(
  draft: OnboardingDraft,
): OnboardingStorageConfig {
  if (draft.storageType === "local") {
    return {
      type: "local",
      dataFile: draft.localDataFile,
    }
  }

  return {
    type: "mongodb",
    database: draft.mongoDatabase,
    databaseCollection: draft.mongoDatabaseCollection,
    vaultCollection: draft.mongoVaultCollection,
    allowInsecureTransport: draft.mongoAllowInsecureTransport,
  }
}

export function buildInitializationRequest(
  draft: OnboardingDraft,
  secrets: OnboardingSecretDraft,
): OnboardingInitializationRequest {
  const storage = buildStorageConfig(draft)
  return {
    ...(draft.additionalProfile ? { additionalProfile: true } : {}),
    profileId: draft.profileId,
    storage,
    keyFile: draft.keyFile,
    recoveryFile: draft.recoveryFile,
    vault: { name: draft.vaultName },
    masterPassphrase: secrets.masterPassphrase,
    masterPassphraseConfirmation: secrets.masterPassphraseConfirmation,
    recoveryPassphrase: secrets.recoveryPassphrase,
    recoveryPassphraseConfirmation: secrets.recoveryPassphraseConfirmation,
    ...(storage.type === "mongodb" && secrets.mongoUri.length > 0
      ? { mongoUri: secrets.mongoUri }
      : {}),
  }
}

/**
 * Builds the existing-vault registration request. The existing master
 * passphrase is sent once, as-is: registration only proves it opens the
 * supplied owner key file; no replacement passphrase is created.
 */
export function buildRegisterExistingRequest(
  draft: OnboardingDraft,
  secrets: OnboardingSecretDraft,
): OnboardingRegisterExistingRequest {
  const storage = buildStorageConfig(draft)
  return {
    profileId: draft.profileId,
    storage,
    keyFile: draft.keyFile,
    passphrase: secrets.masterPassphrase,
    ...(storage.type === "mongodb" && secrets.mongoUri.length > 0
      ? { mongoUri: secrets.mongoUri }
      : {}),
  }
}

export function createOnboardingOperationId(): string {
  const cryptography = globalThis.crypto
  if (typeof cryptography?.randomUUID === "function") {
    return cryptography.randomUUID()
  }
  if (typeof cryptography?.getRandomValues === "function") {
    const bytes = new Uint8Array(16)
    cryptography.getRandomValues(bytes)
    bytes[6] = (bytes[6] & 0x0f) | 0x40
    bytes[8] = (bytes[8] & 0x3f) | 0x80
    const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0"))
    return `${hex.slice(0, 4).join("")}-${hex.slice(4, 6).join("")}-${hex
      .slice(6, 8)
      .join("")}-${hex.slice(8, 10).join("")}-${hex.slice(10, 16).join("")}`
  }
  throw new Error("Cryptographically secure operation identifiers are unavailable")
}
