import type {
  OnboardingDraft,
  OnboardingSecretDraft,
  OnboardingValidationIssue,
  ValidatableOnboardingStepId,
} from "../contracts"

function issue(
  field: string,
  code: string,
  message: string,
): OnboardingValidationIssue {
  return { field, code, message }
}

function requireText(
  issues: OnboardingValidationIssue[],
  field: string,
  value: string,
  label: string,
): void {
  if (value.trim().length === 0) {
    issues.push(issue(field, "FORM_REQUIRED", `${label} is required.`))
  }
}

function requireSecret(
  issues: OnboardingValidationIssue[],
  field: string,
  value: string,
  label: string,
): void {
  if (value.length === 0) {
    issues.push(issue(field, "FORM_REQUIRED", `${label} is required.`))
  }
}

function requireConfirmation(
  issues: OnboardingValidationIssue[],
  field: string,
  value: string,
  confirmation: string,
  mismatchMessage: string,
): void {
  if (value.length > 0 && confirmation.length > 0 && value !== confirmation) {
    issues.push(issue(field, "FORM_CONFIRMATION_MISMATCH", mismatchMessage))
  }
}

const ARTIFACT_COLLISION_MESSAGE =
  "The owner key, recovery kit, and encrypted container must use different files."

/**
 * Blocks owner/recovery/container path collisions at the step where the path
 * is entered, attributed to the field being edited on that step. The backend
 * remains the authority; this only gives immediate, honest form feedback.
 */
function artifactCollisionIssues(
  field: string,
  value: string,
  others: ReadonlyArray<readonly [string, string]>,
): OnboardingValidationIssue[] {
  const trimmed = value.trim()
  if (trimmed.length === 0) {
    return []
  }
  const collides = others.some(
    ([, other]) => other.trim().length > 0 && other.trim() === trimmed,
  )
  return collides
    ? [issue(field, "FORM_ARTIFACT_PATH_COLLISION", ARTIFACT_COLLISION_MESSAGE)]
    : []
}

function storageIssues(
  draft: OnboardingDraft,
  secrets: OnboardingSecretDraft,
): OnboardingValidationIssue[] {
  const issues: OnboardingValidationIssue[] = []
  if (draft.storageType === "local") {
    requireText(
      issues,
      "storage.dataFile",
      draft.localDataFile,
      "The encrypted container file",
    )
    // In existing-vault mode there is no recovery file to collide with.
    issues.push(
      ...artifactCollisionIssues(
        "storage.dataFile",
        draft.localDataFile,
        draft.mode === "existing"
          ? [["keyFile", draft.keyFile]]
          : [
              ["keyFile", draft.keyFile],
              ["recoveryFile", draft.recoveryFile],
            ],
      ),
    )
    return issues
  }

  requireText(issues, "storage.database", draft.mongoDatabase, "The MongoDB database")
  requireText(
    issues,
    "storage.databaseCollection",
    draft.mongoDatabaseCollection,
    "The MongoDB database collection",
  )
  requireText(
    issues,
    "storage.vaultCollection",
    draft.mongoVaultCollection,
    "The MongoDB vault collection",
  )
  requireSecret(issues, "mongoUri", secrets.mongoUri, "The MongoDB connection URI")
  return issues
}

function securityIssues(
  draft: OnboardingDraft,
  secrets: OnboardingSecretDraft,
): OnboardingValidationIssue[] {
  const issues: OnboardingValidationIssue[] = []
  requireText(issues, "keyFile", draft.keyFile, "The owner key file")
  issues.push(
    ...artifactCollisionIssues(
      "keyFile",
      draft.keyFile,
      draft.mode === "existing"
        ? [
            [
              "storage.dataFile",
              draft.storageType === "local" ? draft.localDataFile : "",
            ],
          ]
        : [
            [
              "storage.dataFile",
              draft.storageType === "local" ? draft.localDataFile : "",
            ],
            ["recoveryFile", draft.recoveryFile],
          ],
    ),
  )
  requireSecret(
    issues,
    "masterPassphrase",
    secrets.masterPassphrase,
    draft.mode === "existing"
      ? "The existing master passphrase"
      : "The master passphrase",
  )
  if (draft.mode === "existing") {
    // Registration proves the passphrase against the owner key in the
    // engine; there is no confirmation to collect.
    return issues
  }
  requireSecret(
    issues,
    "masterPassphraseConfirmation",
    secrets.masterPassphraseConfirmation,
    "The master passphrase confirmation",
  )
  requireConfirmation(
    issues,
    "masterPassphraseConfirmation",
    secrets.masterPassphrase,
    secrets.masterPassphraseConfirmation,
    "The master passphrase confirmation does not match.",
  )
  return issues
}

function vaultIssues(draft: OnboardingDraft): OnboardingValidationIssue[] {
  const issues: OnboardingValidationIssue[] = []
  requireText(issues, "profileId", draft.profileId, "The profile id")
  if (
    (draft.additionalProfile || draft.mode === "existing") &&
    draft.profileId.trim().length > 0 &&
    draft.existingProfileIds.includes(draft.profileId.trim())
  ) {
    issues.push(
      issue(
        "profileId",
        "FORM_PROFILE_ALREADY_REGISTERED",
        "That profile id is already registered. Choose a different profile id.",
      ),
    )
  }
  if (draft.mode === "existing") {
    // The vault already exists in the supplied storage; no new vault name
    // is created during registration.
    return issues
  }
  requireText(issues, "vault.name", draft.vaultName, "The vault name")
  return issues
}

function recoveryIssues(
  draft: OnboardingDraft,
  secrets: OnboardingSecretDraft,
): OnboardingValidationIssue[] {
  const issues: OnboardingValidationIssue[] = []
  requireText(issues, "recoveryFile", draft.recoveryFile, "The recovery kit file")
  requireSecret(
    issues,
    "recoveryPassphrase",
    secrets.recoveryPassphrase,
    "The recovery passphrase",
  )
  requireSecret(
    issues,
    "recoveryPassphraseConfirmation",
    secrets.recoveryPassphraseConfirmation,
    "The recovery passphrase confirmation",
  )
  requireConfirmation(
    issues,
    "recoveryPassphraseConfirmation",
    secrets.recoveryPassphrase,
    secrets.recoveryPassphraseConfirmation,
    "The recovery passphrase confirmation does not match.",
  )
  if (
    secrets.masterPassphrase.length > 0 &&
    secrets.recoveryPassphrase.length > 0 &&
    secrets.masterPassphrase === secrets.recoveryPassphrase
  ) {
    issues.push(
      issue(
        "recoveryPassphrase",
        "FORM_PASSPHRASES_NOT_INDEPENDENT",
        "Use a recovery passphrase independent from the master passphrase.",
      ),
    )
  }
  issues.push(
    ...artifactCollisionIssues("recoveryFile", draft.recoveryFile, [
      ["keyFile", draft.keyFile],
      [
        "storage.dataFile",
        draft.storageType === "local" ? draft.localDataFile : "",
      ],
    ]),
  )
  if (!draft.recoveryAcknowledged) {
    issues.push(
      issue(
        "recoveryAcknowledged",
        "FORM_ACKNOWLEDGMENT_REQUIRED",
        "Acknowledge the recovery warning before continuing.",
      ),
    )
  }
  return issues
}

function dedupeIssues(
  issues: readonly OnboardingValidationIssue[],
): OnboardingValidationIssue[] {
  const seen = new Set<string>()
  const result: OnboardingValidationIssue[] = []
  for (const item of issues) {
    const key = `${item.field}:${item.code}`
    if (!seen.has(key)) {
      seen.add(key)
      result.push(item)
    }
  }
  return result
}

/**
 * Minimal form-completeness checks for interaction feedback only. They are
 * deliberately non-authoritative; the Rust onboarding service remains the only
 * authority for policy, strength, paths, TLS, destination safety, and initialization.
 */
export function collectConvenienceIssues(
  step: ValidatableOnboardingStepId,
  draft: OnboardingDraft,
  secrets: OnboardingSecretDraft,
): OnboardingValidationIssue[] {
  switch (step) {
    case "storage":
      return storageIssues(draft, secrets)
    case "security":
      return securityIssues(draft, secrets)
    case "vault":
      return vaultIssues(draft)
    case "recovery":
      return recoveryIssues(draft, secrets)
    case "review":
      return dedupeIssues([
        ...storageIssues(draft, secrets),
        ...securityIssues(draft, secrets),
        ...vaultIssues(draft),
        ...(draft.mode === "existing" ? [] : recoveryIssues(draft, secrets)),
      ])
  }
}
