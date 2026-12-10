import type {
  OnboardingClientErrorCategory,
  OnboardingInitializationResult,
  OnboardingPassphraseStrength,
  OnboardingPreviewResult,
  OnboardingStatusResult,
  OnboardingStorageType,
  OnboardingValidationIssue,
} from "./ipc"

export const ONBOARDING_STEPS = [
  {
    id: "welcome",
    title: "Welcome",
    description: "Introduction and safety boundaries",
  },
  {
    id: "storage",
    title: "Storage",
    description: "Local container or advanced MongoDB",
  },
  {
    id: "security",
    title: "Security",
    description: "Owner key and master passphrase",
  },
  {
    id: "vault",
    title: "Vault",
    description: "The first isolated vault",
  },
  {
    id: "recovery",
    title: "Recovery",
    description: "Independent recovery kit protection",
  },
  {
    id: "review",
    title: "Review",
    description: "Check the plan before initializing",
  },
  {
    id: "completion",
    title: "Completion",
    description: "The verified setup result",
  },
] as const

export type OnboardingStepId = (typeof ONBOARDING_STEPS)[number]["id"]

export type ValidatableOnboardingStepId =
  | "storage"
  | "security"
  | "vault"
  | "recovery"
  | "review"

/**
 * Stepper status is outcome-driven only. Whether a step is the current
 * position is carried separately in `OnboardingStepDescriptor.current` so a
 * current step can never mask an invalid or in-progress outcome.
 */
export type OnboardingStepperStatus =
  | "upcoming"
  | "complete"
  | "invalid"
  | "in-progress"
  | "done"

export type OnboardingStepOutcome =
  | "in-progress"
  | "complete"
  | "invalid"
  | "done"

export interface OnboardingStepDescriptor {
  id: OnboardingStepId
  number: number
  title: string
  description: string
  status: OnboardingStepperStatus
  /** True when this step is the form position, independent of its outcome status. */
  current: boolean
  locked: boolean
}

/**
 * How this setup will produce the vault:
 * - "create": initialize a brand-new vault (the original onboarding path).
 * - "existing": register a profile for an already-initialized vault by
 *   proving the passphrase opens its owner key file. No artifact is created
 *   or overwritten.
 */
export type OnboardingMode = "create" | "existing"

export interface OnboardingDraft {
  mode: OnboardingMode
  /** Set from backend status: setup is adding a profile beside an existing installation. */
  additionalProfile: boolean
  existingProfileIds: string[]
  profileId: string
  storageType: OnboardingStorageType
  localDataFile: string
  mongoDatabase: string
  mongoDatabaseCollection: string
  mongoVaultCollection: string
  mongoAllowInsecureTransport: boolean
  keyFile: string
  recoveryFile: string
  vaultName: string
  recoveryAcknowledged: boolean
}

/**
 * Secrets are isolated so initialization completion/failure can clear them in
 * one explicit action. JavaScript string erasure is best-effort only; they are
 * never written to browser storage by this feature.
 */
export interface OnboardingSecretDraft {
  mongoUri: string
  masterPassphrase: string
  masterPassphraseConfirmation: string
  recoveryPassphrase: string
  recoveryPassphraseConfirmation: string
}

export type OnboardingValidationLifecycle =
  | "idle"
  | "pending"
  | "valid"
  | "invalid"
  | "unavailable"

export interface OnboardingStepValidationState {
  status: OnboardingValidationLifecycle
  authoritative: boolean
  issues: OnboardingValidationIssue[]
  message: string | null
  strength: OnboardingPassphraseStrength | null
}

export type OnboardingStepValidationMap = Record<
  ValidatableOnboardingStepId,
  OnboardingStepValidationState
>

export interface OnboardingPreviewState {
  status: "idle" | "pending" | "valid" | "invalid" | "unavailable"
  revision: number
  result: OnboardingPreviewResult | null
  message: string | null
}

export type OnboardingCancellationRequestPhase =
  | "idle"
  | "requesting"
  | "requested"
  | "failed"

export interface OnboardingCancellationRequestState {
  phase: OnboardingCancellationRequestPhase
  message: string | null
}

export interface OnboardingInitializationState {
  phase: "idle" | "submitting" | "failed" | "completed"
  message: string | null
  errorCategory: OnboardingClientErrorCategory | null
  result: OnboardingInitializationResult | null
  cancellation: OnboardingCancellationRequestState
}

export interface OnboardingBackendProbeState {
  phase: "checking" | "available" | "degraded" | "unavailable"
  status: OnboardingStatusResult | null
  message: string | null
}

export interface OnboardingConnectionCheckState {
  status: "idle" | "pending" | "succeeded" | "failed" | "unavailable"
  transactionCapable: boolean | null
  message: string | null
}

export type OnboardingPickerOutcome =
  | { status: "picked"; path: string }
  | { status: "cancelled" }
  | { status: "unavailable"; message: string }
  | { status: "error"; message: string }

export interface OnboardingFlowState {
  currentStep: OnboardingStepId
  maxStepIndex: number
  formRevision: number
  draft: OnboardingDraft
  secrets: OnboardingSecretDraft
  stepOutcomes: Record<OnboardingStepId, OnboardingStepOutcome>
  validation: OnboardingStepValidationMap
  preview: OnboardingPreviewState
  initialization: OnboardingInitializationState
  backend: OnboardingBackendProbeState
  connectionCheck: OnboardingConnectionCheckState
}

export const ONBOARDING_STEP_DEPENDENTS: Record<
  OnboardingStepId,
  ValidatableOnboardingStepId[]
> = {
  welcome: [],
  storage: ["review"],
  security: ["recovery", "review"],
  vault: ["review"],
  recovery: ["review"],
  review: [],
  completion: [],
}

export function createEmptyOnboardingSecrets(): OnboardingSecretDraft {
  return {
    mongoUri: "",
    masterPassphrase: "",
    masterPassphraseConfirmation: "",
    recoveryPassphrase: "",
    recoveryPassphraseConfirmation: "",
  }
}

export function createInitialOnboardingDraft(): OnboardingDraft {
  return {
    mode: "create",
    additionalProfile: false,
    existingProfileIds: [],
    profileId: "default",
    storageType: "local",
    localDataFile: "",
    mongoDatabase: "",
    mongoDatabaseCollection: "",
    mongoVaultCollection: "",
    mongoAllowInsecureTransport: false,
    keyFile: "",
    recoveryFile: "",
    vaultName: "Personal",
    recoveryAcknowledged: false,
  }
}

export function createInitialStepValidation(): OnboardingStepValidationState {
  return {
    status: "idle",
    authoritative: false,
    issues: [],
    message: null,
    strength: null,
  }
}

export function createInitialValidationMap(): OnboardingStepValidationMap {
  return {
    storage: createInitialStepValidation(),
    security: createInitialStepValidation(),
    vault: createInitialStepValidation(),
    recovery: createInitialStepValidation(),
    review: createInitialStepValidation(),
  }
}
