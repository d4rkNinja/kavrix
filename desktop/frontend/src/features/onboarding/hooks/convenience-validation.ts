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
  requireSecret(
    issues,
    "masterPassphrase",
    secrets.masterPassphrase,
    "The master passphrase",
  )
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
        ...recoveryIssues(draft, secrets),
      ])
  }
}
