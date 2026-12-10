import {
  ONBOARDING_STEP_DEPENDENTS,
  ONBOARDING_STEPS,
  createEmptyOnboardingSecrets,
  createInitialOnboardingDraft,
  createInitialStepValidation,
  createInitialValidationMap,
  type OnboardingBackendProbeState,
  type OnboardingConnectionCheckState,
  type OnboardingDefaultsResult,
  type OnboardingDraft,
  type OnboardingFlowState,
  type OnboardingInitializationResult,
  type OnboardingPassphraseStrength,
  type OnboardingPreviewResult,
  type OnboardingSecretDraft,
  type OnboardingStepId,
  type OnboardingStepOutcome,
  type OnboardingValidationIssue,
  type OnboardingValidationLifecycle,
  type ValidatableOnboardingStepId,
  type OnboardingClientErrorCategory,
} from "../contracts"

export type EditableOnboardingStepId =
  | "welcome"
  | "storage"
  | "security"
  | "vault"
  | "recovery"

export function getOnboardingStepIndex(step: OnboardingStepId): number {
  return ONBOARDING_STEPS.findIndex((item) => item.id === step)
}

function createInitialPreviewState() {
  return {
    status: "idle" as const,
    revision: 0,
    result: null,
    message: null,
  }
}

function createInitialConnectionCheckState(): OnboardingConnectionCheckState {
  return {
    status: "idle",
    transactionCapable: null,
    message: null,
  }
}

export function createInitialOnboardingFlowState(): OnboardingFlowState {
  return {
    currentStep: "welcome",
    maxStepIndex: 0,
    formRevision: 0,
    draft: createInitialOnboardingDraft(),
    secrets: createEmptyOnboardingSecrets(),
    stepOutcomes: {
      welcome: "in-progress",
      storage: "in-progress",
      security: "in-progress",
      vault: "in-progress",
      recovery: "in-progress",
      review: "in-progress",
      completion: "in-progress",
    },
    validation: createInitialValidationMap(),
    preview: createInitialPreviewState(),
    initialization: {
      phase: "idle",
      message: null,
      errorCategory: null,
      result: null,
      cancellation: {
        phase: "idle",
        message: null,
      },
    },
    backend: {
      phase: "checking",
      status: null,
      message: null,
    },
    connectionCheck: createInitialConnectionCheckState(),
  }
}

function hasPatchChanges<T extends object>(
  current: T,
  patch: Partial<T>,
): boolean {
  const keys = Object.keys(patch) as Array<keyof T>
  return keys.some((key) => current[key] !== patch[key])
}

function isValidatableStep(
  step: OnboardingStepId,
): step is ValidatableOnboardingStepId {
  return (
    step === "storage" ||
    step === "security" ||
    step === "vault" ||
    step === "recovery" ||
    step === "review"
  )
}

function invalidateForEdit(
  state: OnboardingFlowState,
  step: EditableOnboardingStepId,
  draft: OnboardingDraft,
  secrets: OnboardingSecretDraft,
): OnboardingFlowState {
  const stepOutcomes = { ...state.stepOutcomes }
  const validation = { ...state.validation }

  stepOutcomes[step] = "in-progress"
  if (isValidatableStep(step)) {
    validation[step] = createInitialStepValidation()
  }

  for (const dependent of ONBOARDING_STEP_DEPENDENTS[step]) {
    stepOutcomes[dependent] = "in-progress"
    validation[dependent] = createInitialStepValidation()
  }

  return {
    ...state,
    draft,
    secrets,
    formRevision: state.formRevision + 1,
    stepOutcomes,
    validation,
    preview: createInitialPreviewState(),
    connectionCheck:
      step === "storage"
        ? createInitialConnectionCheckState()
        : state.connectionCheck,
  }
}

/**
 * Steps that exist in the active mode. Existing-vault registration skips the
 * recovery-kit step: registration creates no recovery artifact, so asking
 * for one would be meaningless. Every other step keeps its canonical index
 * into ONBOARDING_STEPS so maxStepIndex comparisons stay valid.
 */
export function getActiveOnboardingStepIds(
  mode: OnboardingFlowState["draft"]["mode"],
): OnboardingStepId[] {
  return ONBOARDING_STEPS.map((step) => step.id).filter(
    (id) => !(mode === "existing" && id === "recovery"),
  )
}

function nextStepAfter(
  state: OnboardingFlowState,
  step: OnboardingStepId,
): OnboardingStepId {
  const currentIndex = getOnboardingStepIndex(step)
  const active = getActiveOnboardingStepIds(state.draft.mode)
  for (let index = currentIndex + 1; index < ONBOARDING_STEPS.length; index += 1) {
    const candidate = ONBOARDING_STEPS[index].id
    if (active.includes(candidate)) {
      return candidate
    }
  }
  return "completion"
}

function advanceFromStep(
  state: OnboardingFlowState,
  step: OnboardingStepId,
): Pick<OnboardingFlowState, "currentStep" | "maxStepIndex"> {
  const next = nextStepAfter(state, step)
  return {
    currentStep: next,
    maxStepIndex: Math.max(
      state.maxStepIndex,
      getOnboardingStepIndex(next),
    ),
  }
}

function applyDefaults(
  draft: OnboardingDraft,
  defaults: OnboardingDefaultsResult,
): OnboardingDraft {
  // In additional-profile mode the default profile id and artifact paths
  // belong to the existing installation. Leaving them in place would make
  // initialization collide with that installation, so only profile-independent
  // defaults (vault name and MongoDB names) are offered.
  const next: OnboardingDraft = draft.additionalProfile
    ? {
        ...draft,
        profileId:
          draft.profileId !== "default" || draft.existingProfileIds.length === 0
            ? draft.profileId
            : "",
      }
    : {
        ...draft,
        profileId: draft.profileId || defaults.profileId,
      }

  if (
    !draft.additionalProfile &&
    defaults.storage.type === "local" &&
    next.localDataFile.length === 0
  ) {
    next.localDataFile = defaults.storage.dataFile
  }
  if (defaults.mongodb !== undefined) {
    if (next.mongoDatabase.length === 0) {
      next.mongoDatabase = defaults.mongodb.database
    }
    if (next.mongoDatabaseCollection.length === 0) {
      next.mongoDatabaseCollection = defaults.mongodb.databaseCollection
    }
    if (next.mongoVaultCollection.length === 0) {
      next.mongoVaultCollection = defaults.mongodb.vaultCollection
    }
    next.mongoAllowInsecureTransport = defaults.mongodb.allowInsecureTransport
  }

  if (!draft.additionalProfile && next.keyFile.length === 0) {
    next.keyFile = defaults.keyFile
  }
  if (!draft.additionalProfile && next.recoveryFile.length === 0) {
    next.recoveryFile = defaults.recoveryFile
  }
  if (next.vaultName.trim().length === 0) {
    next.vaultName = defaults.vault.name
  }
  return next
}

export type OnboardingFlowAction =
  | {
      type: "update-draft"
      step: EditableOnboardingStepId
      patch: Partial<OnboardingDraft>
    }
  | {
      type: "update-secrets"
      step: EditableOnboardingStepId
      patch: Partial<OnboardingSecretDraft>
    }
  | {
      type: "go-to-step"
      step: OnboardingStepId
    }
  | {
      type: "complete-step-and-advance"
      step: OnboardingStepId
    }
  | {
      type: "validation-started"
      step: ValidatableOnboardingStepId
    }
  | {
      type: "validation-settled"
      step: ValidatableOnboardingStepId
      status: OnboardingValidationLifecycle
      authoritative: boolean
      issues: OnboardingValidationIssue[]
      message: string | null
      strength: OnboardingPassphraseStrength | null
      outcome: OnboardingStepOutcome
      advance: boolean
    }
  | {
      type: "preview-started"
      revision: number
    }
  | {
      type: "preview-settled"
      status: "valid" | "invalid" | "unavailable"
      authoritative: boolean
      revision: number
      result: OnboardingPreviewResult | null
      issues: OnboardingValidationIssue[]
      message: string | null
    }
  | {
      type: "initialization-started"
    }
  | {
      type: "cancellation-request-started"
    }
  | {
      type: "cancellation-request-accepted"
    }
  | {
      type: "cancellation-request-failed"
      message: string
    }
  | {
      type: "initialization-succeeded"
      result: OnboardingInitializationResult
    }
  | {
      type: "initialization-failed"
      category: OnboardingClientErrorCategory
      message: string
    }
  | {
      type: "secrets-cleared"
      invalidateForRetry: boolean
    }
  | {
      type: "backend-probe-settled"
      backend: OnboardingBackendProbeState
    }
  | {
      type: "defaults-loaded"
      defaults: OnboardingDefaultsResult
    }
  | {
      type: "connection-check-started"
    }
  | {
      type: "connection-check-settled"
      status: "succeeded" | "failed" | "unavailable"
      transactionCapable: boolean | null
      message: string | null
    }

export function onboardingFlowReducer(
  state: OnboardingFlowState,
  action: OnboardingFlowAction,
): OnboardingFlowState {
  switch (action.type) {
    case "update-draft": {
      if (!hasPatchChanges(state.draft, action.patch)) {
        return state
      }
      const draft = { ...state.draft, ...action.patch }
      const secrets =
        action.patch.storageType === "local" && state.secrets.mongoUri.length > 0
          ? { ...state.secrets, mongoUri: "" }
          : state.secrets
      if (action.step === "welcome") {
        // The setup-mode choice is a routing decision, not an editable
        // form field: keep downstream progress, but drop any preview that
        // was computed for the other mode.
        return {
          ...state,
          draft,
          secrets,
          formRevision: state.formRevision + 1,
          preview: createInitialPreviewState(),
        }
      }
      return invalidateForEdit(state, action.step, draft, secrets)
    }
    case "update-secrets": {
      if (!hasPatchChanges(state.secrets, action.patch)) {
        return state
      }
      const secrets = { ...state.secrets, ...action.patch }
      return invalidateForEdit(state, action.step, state.draft, secrets)
    }
    case "go-to-step": {
      const targetIndex = getOnboardingStepIndex(action.step)
      if (
        targetIndex < 0 ||
        targetIndex > state.maxStepIndex ||
        state.initialization.phase === "submitting"
      ) {
        return state
      }
      return { ...state, currentStep: action.step }
    }
    case "complete-step-and-advance": {
      const stepOutcomes = { ...state.stepOutcomes, [action.step]: "complete" }
      return {
        ...state,
        stepOutcomes,
        ...advanceFromStep(state, action.step),
      }
    }
    case "validation-started": {
      return {
        ...state,
        validation: {
          ...state.validation,
          [action.step]: {
            status: "pending",
            authoritative: false,
            issues: [],
            message: null,
            strength: null,
          },
        },
        stepOutcomes: { ...state.stepOutcomes, [action.step]: "in-progress" },
      }
    }
    case "validation-settled": {
      const nextState: OnboardingFlowState = {
        ...state,
        validation: {
          ...state.validation,
          [action.step]: {
            status: action.status,
            authoritative: action.authoritative,
            issues: action.issues,
            message: action.message,
            strength: action.strength,
          },
        },
        stepOutcomes: {
          ...state.stepOutcomes,
          [action.step]: action.outcome,
        },
      }
      if (!action.advance) {
        return nextState
      }
      return { ...nextState, ...advanceFromStep(nextState, action.step) }
    }
    case "preview-started": {
      return {
        ...state,
        preview: {
          status: "pending",
          revision: action.revision,
          result: null,
          message: null,
        },
        validation: {
          ...state.validation,
          review: {
            status: "pending",
            authoritative: false,
            issues: [],
            message: null,
            strength: null,
          },
        },
      }
    }
    case "preview-settled": {
      const authoritative = action.authoritative
      return {
        ...state,
        preview: {
          status: action.status,
          revision: action.revision,
          result: action.result,
          message: action.message,
        },
        validation: {
          ...state.validation,
          review: {
            status: action.status,
            authoritative,
            issues: action.issues,
            message: action.message,
            strength: null,
          },
        },
        stepOutcomes: {
          ...state.stepOutcomes,
          review:
            action.status === "valid"
              ? "complete"
              : action.status === "invalid"
                ? "invalid"
                : "in-progress",
        },
      }
    }
    case "initialization-started": {
      return {
        ...state,
        initialization: {
          phase: "submitting",
          message: null,
          errorCategory: null,
          result: null,
          cancellation: {
            phase: "idle",
            message: null,
          },
        },
      }
    }
    case "cancellation-request-started": {
      if (state.initialization.phase !== "submitting") {
        return state
      }
      return {
        ...state,
        initialization: {
          ...state.initialization,
          cancellation: {
            phase: "requesting",
            message: null,
          },
        },
      }
    }
    case "cancellation-request-accepted": {
      if (state.initialization.phase !== "submitting") {
        return state
      }
      return {
        ...state,
        initialization: {
          ...state.initialization,
          cancellation: {
            phase: "requested",
            message: null,
          },
        },
      }
    }
    case "cancellation-request-failed": {
      if (state.initialization.phase !== "submitting") {
        return state
      }
      return {
        ...state,
        initialization: {
          ...state.initialization,
          cancellation: {
            phase: "failed",
            message: action.message,
          },
        },
      }
    }
    case "initialization-succeeded": {
      const stepOutcomes = { ...state.stepOutcomes }
      for (const step of ONBOARDING_STEPS) {
        stepOutcomes[step.id] = step.id === "completion" ? "done" : "complete"
      }
      return {
        ...state,
        currentStep: "completion",
        maxStepIndex: ONBOARDING_STEPS.length - 1,
        stepOutcomes,
        initialization: {
          phase: "completed",
          message: null,
          errorCategory: null,
          result: action.result,
          cancellation: state.initialization.cancellation,
        },
      }
    }
    case "initialization-failed": {
      return {
        ...state,
        initialization: {
          phase: "failed",
          message: action.message,
          errorCategory: action.category,
          result: null,
          cancellation: state.initialization.cancellation,
        },
      }
    }
    case "secrets-cleared": {
      if (!action.invalidateForRetry) {
        return {
          ...state,
          secrets: createEmptyOnboardingSecrets(),
          formRevision: state.formRevision + 1,
        }
      }
      const validation = { ...state.validation }
      const stepOutcomes = { ...state.stepOutcomes }
      const retrySteps: ValidatableOnboardingStepId[] = [
        ...(state.draft.storageType === "mongodb"
          ? (["storage"] as ValidatableOnboardingStepId[])
          : []),
        "security",
        ...(state.draft.mode === "existing"
          ? []
          : (["recovery"] as ValidatableOnboardingStepId[])),
        "review",
      ]
      for (const step of retrySteps) {
        validation[step] = createInitialStepValidation()
        stepOutcomes[step] = "in-progress"
      }
      return {
        ...state,
        secrets: createEmptyOnboardingSecrets(),
        formRevision: state.formRevision + 1,
        validation,
        stepOutcomes,
        preview: createInitialPreviewState(),
        connectionCheck: createInitialConnectionCheckState(),
      }
    }
    case "backend-probe-settled": {
      const status = action.backend.status
      const additionalProfile = status?.canAddProfile === true
      const existingProfileIds = status?.profiles ?? []
      // Additional-profile mode is fixed by the status probe before the user
      // enters anything. If the existing installation already uses the
      // placeholder profile id, clear it so the form asks for a fresh id
      // instead of silently targeting the registered profile.
      const profileId =
        additionalProfile &&
        existingProfileIds.includes(state.draft.profileId)
          ? ""
          : state.draft.profileId
      return {
        ...state,
        backend: action.backend,
        draft:
          state.draft.additionalProfile === additionalProfile &&
          profileId === state.draft.profileId &&
          state.draft.existingProfileIds.join("\0") ===
            existingProfileIds.join("\0")
            ? state.draft
            : {
                ...state.draft,
                additionalProfile,
                existingProfileIds,
                profileId,
              },
      }
    }
    case "defaults-loaded": {
      return {
        ...state,
        draft: applyDefaults(state.draft, action.defaults),
        formRevision: state.formRevision + 1,
      }
    }
    case "connection-check-started":
      return {
        ...state,
        connectionCheck: {
          status: "pending",
          transactionCapable: null,
          message: null,
        },
      }
    case "connection-check-settled":
      return {
        ...state,
        connectionCheck: {
          status: action.status,
          transactionCapable: action.transactionCapable,
          message: action.message,
        },
      }
  }
}

export function isStepId(value: string): value is OnboardingStepId {
  return ONBOARDING_STEPS.some((step) => step.id === value)
}

export function isEditableStep(
  step: OnboardingStepId,
): step is EditableOnboardingStepId {
  return (
    step === "storage" ||
    step === "security" ||
    step === "vault" ||
    step === "recovery"
  )
}

export function isValidatableOnboardingStep(
  step: OnboardingStepId,
): step is ValidatableOnboardingStepId {
  return isValidatableStep(step)
}
