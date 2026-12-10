import { useCallback, useEffect, useMemo, useReducer, useRef } from "react"

import {
  ONBOARDING_STEPS,
  type OnboardingDirectoryPickPurpose,
  type OnboardingDraft,
  type OnboardingFilePickPurpose,
  type OnboardingPassphraseStrength,
  type OnboardingPickerOutcome,
  type OnboardingSecretDraft,
  type OnboardingStepDescriptor,
  type OnboardingStepId,
  type OnboardingValidationResult,
  type ValidatableOnboardingStepId,
} from "../contracts"
import {
  normalizeOnboardingError,
  type OnboardingService,
} from "../service"
import { collectConvenienceIssues } from "./convenience-validation"
import {
  createInitialOnboardingFlowState,
  getOnboardingStepIndex,
  isEditableStep,
  isValidatableOnboardingStep,
  onboardingFlowReducer,
} from "./onboarding-flow-reducer"
import {
  buildInitializationRequest,
  buildRegisterExistingRequest,
  buildStorageConfig,
  createOnboardingOperationId,
} from "./request-mapping"
import { useOnboardingProgress } from "./use-onboarding-progress"

const FORM_CHECK_MESSAGE =
  "Resolve the checks below to continue. They are preliminary — the Kavrix backend performs the authoritative validation."
const BACKEND_VALIDATION_UNAVAILABLE_MESSAGE =
  "Validation is unavailable right now. You can keep reviewing the steps, but initialization stays disabled until validation succeeds."
const PREVIEW_UNAVAILABLE_MESSAGE =
  "The backend cannot check the setup plan right now, so initialization is disabled — this window will not pretend the plan is valid."

interface BackendValidationOutcome {
  result: OnboardingValidationResult
  strength: OnboardingPassphraseStrength | null
}

export function useOnboardingFlow(service: OnboardingService) {
  const [state, dispatch] = useReducer(
    onboardingFlowReducer,
    undefined,
    createInitialOnboardingFlowState,
  )
  const inputEpochRef = useRef(0)
  const validationInFlightRef = useRef(new Set<ValidatableOnboardingStepId>())
  const previewInFlightRef = useRef(false)
  const initializationInFlightRef = useRef(false)
  const cancellationInFlightRef = useRef(false)
  const connectionInFlightRef = useRef(false)

  const {
    latestProgress,
    progressSubscriptionError,
    beginOperation,
    endOperation,
  } = useOnboardingProgress(service, service.isBackendAvailable())

  useEffect(() => {
    let cancelled = false

    async function probeBackend(): Promise<void> {
      if (!service.isBackendAvailable()) {
        await Promise.resolve()
        if (!cancelled) {
          dispatch({
            type: "backend-probe-settled",
            backend: {
              phase: "unavailable",
              status: null,
              message:
                "The Kavrix backend is not connected to this window, so setup cannot initialize.",
            },
          })
        }
        return
      }

      const [statusProbe, defaultsProbe] = await Promise.allSettled([
        service.status(),
        service.defaults(),
      ])
      if (cancelled) {
        return
      }

      const status =
        statusProbe.status === "fulfilled" ? statusProbe.value : null
      const failures = [statusProbe, defaultsProbe].filter(
        (probe): probe is PromiseRejectedResult => probe.status === "rejected",
      )
      const normalizedFailures = failures.map((failure) =>
        normalizeOnboardingError(failure.reason),
      )
      const phase =
        statusProbe.status === "fulfilled" &&
        defaultsProbe.status === "fulfilled"
          ? "available"
          : normalizedFailures.length > 0 &&
              normalizedFailures.every(
                (failure) => failure.category === "backend-unavailable",
              )
            ? "unavailable"
            : "degraded"

      dispatch({
        type: "backend-probe-settled",
        backend: {
          phase,
          status,
          message:
            phase === "available"
              ? null
              : (normalizedFailures[0]?.message ??
                "One or more onboarding backend operations are unavailable."),
        },
      })

      if (defaultsProbe.status === "fulfilled") {
        dispatch({ type: "defaults-loaded", defaults: defaultsProbe.value })
      }
    }

    void probeBackend()
    return () => {
      cancelled = true
    }
  }, [service])

  const updateDraft = useCallback(
    (
      step: "welcome" | "storage" | "security" | "vault" | "recovery",
      patch: Partial<OnboardingDraft>,
    ) => {
      inputEpochRef.current += 1
      dispatch({ type: "update-draft", step, patch })
    },
    [],
  )

  const updateSecrets = useCallback(
    (
      step: "storage" | "security" | "vault" | "recovery",
      patch: Partial<OnboardingSecretDraft>,
    ) => {
      inputEpochRef.current += 1
      dispatch({ type: "update-secrets", step, patch })
    },
    [],
  )

  const getActiveSteps = useCallback(
    () =>
      ONBOARDING_STEPS.filter(
        (step) => !(state.draft.mode === "existing" && step.id === "recovery"),
      ),
    [state.draft.mode],
  )

  const stepPrerequisitesSatisfied = useCallback(
    (stepIndex: number): boolean => {
      const active = getActiveSteps()
      // stepIndex indexes the canonical ONBOARDING_STEPS list; only active
      // steps before the target count as prerequisites.
      return ONBOARDING_STEPS.slice(0, stepIndex).every((previousStep) => {
        if (!active.some((step) => step.id === previousStep.id)) {
          return true
        }
        if (
          previousStep.id !== "storage" &&
          previousStep.id !== "security" &&
          previousStep.id !== "vault" &&
          previousStep.id !== "recovery"
        ) {
          return true
        }
        return (
          state.stepOutcomes[previousStep.id] === "complete" ||
          state.validation[previousStep.id].status === "unavailable"
        )
      })
    },
    [getActiveSteps, state.stepOutcomes, state.validation],
  )

  const stepperSteps = useMemo<OnboardingStepDescriptor[]>(() => {
    return getActiveSteps().map((step, index) => {
      const beyondUnlocked = index > state.maxStepIndex
      const lockedForInitialization =
        state.initialization.phase === "submitting" ||
        (state.initialization.phase === "completed" && step.id !== "completion")
      const prerequisitesSatisfied = stepPrerequisitesSatisfied(index)
      const locked =
        beyondUnlocked || !prerequisitesSatisfied || lockedForInitialization
      // The outcome status is never masked by position: a current invalid or
      // in-progress step keeps its accurate outcome status, and the current
      // position is carried separately.
      const status = beyondUnlocked
        ? "upcoming"
        : state.stepOutcomes[step.id]

      return {
        id: step.id,
        number: index + 1,
        title: step.title,
        description: step.description,
        status,
        current: step.id === state.currentStep,
        locked,
      }
    })
  }, [
    getActiveSteps,
    state.currentStep,
    state.initialization.phase,
    state.maxStepIndex,
    state.stepOutcomes,
    stepPrerequisitesSatisfied,
  ])

  const goToStep = useCallback(
    (step: OnboardingStepId): boolean => {
      const targetIndex = getOnboardingStepIndex(step)
      const lockedForInitialization =
        state.initialization.phase === "submitting" ||
        (state.initialization.phase === "completed" && step !== "completion")
      if (
        targetIndex < 0 ||
        targetIndex > state.maxStepIndex ||
        !getActiveSteps().some((active) => active.id === step) ||
        !stepPrerequisitesSatisfied(targetIndex) ||
        lockedForInitialization
      ) {
        return false
      }
      dispatch({ type: "go-to-step", step })
      return true
    },
    [
      getActiveSteps,
      state.initialization.phase,
      state.maxStepIndex,
      stepPrerequisitesSatisfied,
    ],
  )

  const goBack = useCallback((): boolean => {
    const currentIndex = getOnboardingStepIndex(state.currentStep)
    if (currentIndex <= 0) {
      return false
    }
    const active = getActiveSteps()
    for (let index = currentIndex - 1; index >= 0; index -= 1) {
      const candidate = ONBOARDING_STEPS[index]
      if (active.some((step) => step.id === candidate.id)) {
        return goToStep(candidate.id)
      }
    }
    return false
  }, [getActiveSteps, goToStep, state.currentStep])

  const invokeStepValidation = useCallback(async (
    step: Exclude<ValidatableOnboardingStepId, "review">,
  ): Promise<BackendValidationOutcome> => {
    if (step === "storage") {
      const storage = buildStorageConfig(state.draft)
      if (state.draft.mode === "existing" && storage.type === "local") {
        // onboarding_validate_storage checks for a *new* file destination,
        // which an existing container obviously fails. Existential checks
        // (container present, key bound) belong to registration itself.
        return {
          result: {
            valid: storage.dataFile.trim().length > 0,
            issues: [],
          },
          strength: null,
        }
      }
      const result = await service.validateStorage({
        storage,
        ...(storage.type === "mongodb" && state.secrets.mongoUri.length > 0
          ? { mongoUri: state.secrets.mongoUri }
          : {}),
      })
      return { result, strength: null }
    }

    if (step === "security") {
      if (state.draft.mode === "existing") {
        // The existing passphrase is only proved by registration itself;
        // creation-strength policy checks do not apply to it.
        return {
          result: {
            valid: state.secrets.masterPassphrase.length > 0,
            issues: [],
          },
          strength: null,
        }
      }
      const result = await service.validatePassphrase({
        passphrase: state.secrets.masterPassphrase,
        passphraseConfirmation: state.secrets.masterPassphraseConfirmation,
      })
      return { result, strength: result.strength }
    }

    if (step === "vault") {
      if (state.draft.mode === "existing") {
        return { result: { valid: true, issues: [] }, strength: null }
      }
      const result = await service.validateVault({
        vault: { name: state.draft.vaultName },
      })
      return { result, strength: null }
    }

    const result = await service.validateRecovery({
      recoveryFile: state.draft.recoveryFile,
      masterPassphrase: state.secrets.masterPassphrase,
      recoveryPassphrase: state.secrets.recoveryPassphrase,
      recoveryPassphraseConfirmation:
        state.secrets.recoveryPassphraseConfirmation,
    })
    return { result, strength: result.strength }
  }, [service, state.draft, state.secrets])

  const validatePreview = useCallback(async (): Promise<boolean> => {
    if (previewInFlightRef.current) {
      return false
    }

    const revision = state.formRevision
    const startEpoch = inputEpochRef.current
    const localIssues = collectConvenienceIssues(
      "review",
      state.draft,
      state.secrets,
    )
    if (localIssues.length > 0) {
      dispatch({
        type: "preview-settled",
        status: "invalid",
        authoritative: false,
        revision,
        result: null,
        issues: localIssues,
        message: FORM_CHECK_MESSAGE,
      })
      return false
    }

    if (!service.isBackendAvailable()) {
      dispatch({
        type: "preview-settled",
        status: "unavailable",
        authoritative: false,
        revision,
        result: null,
        issues: [],
        message: PREVIEW_UNAVAILABLE_MESSAGE,
      })
      return false
    }

    if (state.draft.mode === "existing") {
      // No engine preview exists for registering an existing vault: the
      // registration call itself is the proof. Treat complete form inputs
      // as the preview so review unlocks the final action, and let
      // registration surface authoritative failures.
      dispatch({
        type: "preview-settled",
        status: "valid",
        authoritative: true,
        revision,
        result: {
          valid: true,
          issues: [],
          plan: {
            profileId: state.draft.profileId,
            storageType:
              state.draft.storageType === "mongodb" ? "mongodb" : "local",
            storageLocation:
              state.draft.storageType === "mongodb"
                ? state.draft.mongoDatabase
                : state.draft.localDataFile,
            keyFile: state.draft.keyFile,
            recoveryFile: "",
            vaultName: "",
          },
        },
        issues: [],
        message: null,
      })
      return true
    }

    previewInFlightRef.current = true
    dispatch({ type: "preview-started", revision })
    try {
      const result = await service.preview(
        buildInitializationRequest(state.draft, state.secrets),
      )
      if (inputEpochRef.current !== startEpoch) {
        return false
      }
      dispatch({
        type: "preview-settled",
        status: result.valid ? "valid" : "invalid",
        authoritative: true,
        revision,
        result,
        issues: result.issues,
        message: result.valid
          ? null
          : "The setup plan is invalid. Review the highlighted fields before continuing.",
      })
      return result.valid
    } catch (error) {
      if (inputEpochRef.current !== startEpoch) {
        return false
      }
      const normalized = normalizeOnboardingError(error)
      const unavailable = normalized.category === "backend-unavailable"
      dispatch({
        type: "preview-settled",
        status: unavailable ? "unavailable" : "invalid",
        authoritative: !unavailable,
        revision,
        result: null,
        issues: normalized.issues,
        message: unavailable ? PREVIEW_UNAVAILABLE_MESSAGE : normalized.message,
      })
      return false
    } finally {
      previewInFlightRef.current = false
    }
  }, [service, state.draft, state.formRevision, state.secrets])

  const validateStep = useCallback(
    async (step: ValidatableOnboardingStepId): Promise<boolean> => {
      if (step === "review") {
        return validatePreview()
      }
      if (validationInFlightRef.current.has(step)) {
        return false
      }

      const localIssues = collectConvenienceIssues(step, state.draft, state.secrets)
      if (localIssues.length > 0) {
        dispatch({
          type: "validation-settled",
          step,
          status: "invalid",
          authoritative: false,
          issues: localIssues,
          message: FORM_CHECK_MESSAGE,
          strength: null,
          outcome: "invalid",
          advance: false,
        })
        return false
      }

      if (!service.isBackendAvailable()) {
        dispatch({
          type: "validation-settled",
          step,
          status: "unavailable",
          authoritative: false,
          issues: [],
          message: BACKEND_VALIDATION_UNAVAILABLE_MESSAGE,
          strength: null,
          outcome: "in-progress",
          advance: true,
        })
        return true
      }

      validationInFlightRef.current.add(step)
      const startEpoch = inputEpochRef.current
      dispatch({ type: "validation-started", step })
      try {
        const { result, strength } = await invokeStepValidation(step)
        if (inputEpochRef.current !== startEpoch) {
          return false
        }
        dispatch({
          type: "validation-settled",
          step,
          status: result.valid ? "valid" : "invalid",
          authoritative: true,
          issues: result.issues,
          message: result.valid
            ? null
            : "This step is invalid. Review the highlighted fields before continuing.",
          strength,
          outcome: result.valid ? "complete" : "invalid",
          advance: result.valid,
        })
        return result.valid
      } catch (error) {
        if (inputEpochRef.current !== startEpoch) {
          return false
        }
        const normalized = normalizeOnboardingError(error)
        if (normalized.category === "backend-unavailable") {
          dispatch({
            type: "validation-settled",
            step,
            status: "unavailable",
            authoritative: false,
            issues: [],
            message: BACKEND_VALIDATION_UNAVAILABLE_MESSAGE,
            strength: null,
            outcome: "in-progress",
            advance: true,
          })
          return true
        }
        dispatch({
          type: "validation-settled",
          step,
          status: "invalid",
          authoritative: true,
          issues: normalized.issues,
          message: normalized.message,
          strength: null,
          outcome: "invalid",
          advance: false,
        })
        return false
      } finally {
        validationInFlightRef.current.delete(step)
      }
    },
    [invokeStepValidation, service, state.draft, state.secrets, validatePreview],
  )

  const goNext = useCallback(async (): Promise<boolean> => {
    if (state.currentStep === "welcome") {
      dispatch({ type: "complete-step-and-advance", step: "welcome" })
      return true
    }
    if (
      state.currentStep === "completion" ||
      state.initialization.phase === "submitting"
    ) {
      return false
    }
    if (isValidatableOnboardingStep(state.currentStep)) {
      return validateStep(state.currentStep)
    }
    return false
  }, [state.currentStep, state.initialization.phase, validateStep])

  const validateCurrentStep = useCallback(async (): Promise<boolean> => {
    if (isValidatableOnboardingStep(state.currentStep)) {
      return validateStep(state.currentStep)
    }
    return false
  }, [state.currentStep, validateStep])

  const initialize = useCallback(async (): Promise<boolean> => {
    if (
      initializationInFlightRef.current ||
      state.initialization.phase === "submitting" ||
      state.initialization.phase === "completed"
    ) {
      return false
    }

    const localIssues = collectConvenienceIssues(
      "review",
      state.draft,
      state.secrets,
    )
    if (localIssues.length > 0) {
      dispatch({
        type: "preview-settled",
        status: "invalid",
        authoritative: false,
        revision: state.formRevision,
        result: null,
        issues: localIssues,
        message: FORM_CHECK_MESSAGE,
      })
      return false
    }

    if (!service.isBackendAvailable()) {
      dispatch({
        type: "preview-settled",
        status: "unavailable",
        authoritative: false,
        revision: state.formRevision,
        result: null,
        issues: [],
        message: PREVIEW_UNAVAILABLE_MESSAGE,
      })
      return false
    }

    // canInitialize gates *creating* a vault. Registering an existing one
    // is allowed exactly when an installation already exists, so in
    // existing mode only the incomplete state blocks.
    const blockedByBackend =
      state.draft.mode === "existing"
        ? state.backend.status?.state === "incomplete"
        : state.backend.status?.canInitialize === false
    if (
      state.validation.review.status !== "valid" ||
      !state.validation.review.authoritative ||
      state.preview.revision !== state.formRevision ||
      blockedByBackend
    ) {
      dispatch({
        type: "preview-settled",
        status: blockedByBackend ? "invalid" : "unavailable",
        authoritative: false,
        revision: state.formRevision,
        result: null,
        issues: [],
        message: blockedByBackend
          ? (state.backend.status?.message ??
            "The backend reports an existing or incomplete installation. Setup is disabled.")
          : "The backend must validate your current setup plan before initialization can start.",
      })
      return false
    }

    initializationInFlightRef.current = true
    const existingMode = state.draft.mode === "existing"
    const operationId = existingMode ? null : createOnboardingOperationId()
    if (operationId !== null) {
      beginOperation(operationId)
    }
    dispatch({ type: "initialization-started" })
    let succeeded = false
    try {
      const result = existingMode
        ? await service.registerExisting(
            buildRegisterExistingRequest(state.draft, state.secrets),
          )
        : await service.initialize({
            ...buildInitializationRequest(state.draft, state.secrets),
            operationId: operationId as string,
          })
      succeeded = true
      dispatch({ type: "initialization-succeeded", result })
      return true
    } catch (error) {
      const normalized = normalizeOnboardingError(error)
      dispatch({
        type: "initialization-failed",
        category: normalized.category,
        message: normalized.message,
      })
      return false
    } finally {
      inputEpochRef.current += 1
      dispatch({
        type: "secrets-cleared",
        invalidateForRetry: !succeeded,
      })
      if (operationId !== null) {
        endOperation(operationId)
      }
      initializationInFlightRef.current = false
    }
  }, [
    beginOperation,
    endOperation,
    service,
    state.backend.status,
    state.draft,
    state.formRevision,
    state.initialization.phase,
    state.preview.revision,
    state.secrets,
    state.validation.review,
  ])

  const cancelInitialization = useCallback(async (): Promise<boolean> => {
    if (
      cancellationInFlightRef.current ||
      state.initialization.phase !== "submitting" ||
      state.initialization.cancellation.phase === "requesting" ||
      state.initialization.cancellation.phase === "requested"
    ) {
      return false
    }

    cancellationInFlightRef.current = true
    dispatch({ type: "cancellation-request-started" })
    try {
      await service.cancelInitialization()
      dispatch({ type: "cancellation-request-accepted" })
      return true
    } catch (error) {
      const normalized = normalizeOnboardingError(error)
      dispatch({
        type: "cancellation-request-failed",
        message: normalized.message,
      })
      return false
    } finally {
      cancellationInFlightRef.current = false
    }
  }, [
    service,
    state.initialization.cancellation.phase,
    state.initialization.phase,
  ])

  const testMongoConnection = useCallback(async (): Promise<boolean> => {
    if (
      connectionInFlightRef.current ||
      state.draft.storageType !== "mongodb" ||
      state.secrets.mongoUri.length === 0
    ) {
      return false
    }

    connectionInFlightRef.current = true
    const startEpoch = inputEpochRef.current
    dispatch({ type: "connection-check-started" })

    if (!service.isBackendAvailable()) {
      dispatch({
        type: "connection-check-settled",
        status: "unavailable",
        transactionCapable: null,
        message:
          "The backend is not connected, so no MongoDB connection was attempted.",
      })
      connectionInFlightRef.current = false
      return false
    }

    try {
      const storage = buildStorageConfig(state.draft)
      if (storage.type !== "mongodb") {
        return false
      }
      const result = await service.testConnection({
        storage,
        mongoUri: state.secrets.mongoUri,
      })
      if (inputEpochRef.current !== startEpoch) {
        return false
      }
      dispatch({
        type: "connection-check-settled",
        status: "succeeded",
        transactionCapable: result.transactionCapable,
        message: !result.connected
          ? "The backend could not connect to the MongoDB deployment."
          : result.transactionCapable
            ? "The backend connected and verified transaction capability."
            : "The backend connected but the deployment is not transaction-capable.",
      })
      return result.connected && result.transactionCapable
    } catch (error) {
      if (inputEpochRef.current !== startEpoch) {
        return false
      }
      const normalized = normalizeOnboardingError(error)
      dispatch({
        type: "connection-check-settled",
        status:
          normalized.category === "backend-unavailable"
            ? "unavailable"
            : "failed",
        transactionCapable: null,
        message: normalized.message,
      })
      return false
    } finally {
      connectionInFlightRef.current = false
    }
  }, [service, state.draft, state.secrets.mongoUri])

  const pickFile = useCallback(
    async (
      purpose: OnboardingFilePickPurpose,
    ): Promise<OnboardingPickerOutcome> => {
      const defaultPath =
        purpose === "local-data-file"
          ? state.draft.localDataFile
          : purpose === "owner-key-file"
            ? state.draft.keyFile
            : state.draft.recoveryFile

      try {
        const result = await service.pickFile({
          purpose,
          ...(defaultPath.length > 0 ? { defaultPath } : {}),
        })
        if (result.path === null) {
          return { status: "cancelled" }
        }
        if (purpose === "local-data-file") {
          updateDraft("storage", { localDataFile: result.path })
        } else if (purpose === "owner-key-file") {
          updateDraft("security", { keyFile: result.path })
        } else {
          updateDraft("recovery", { recoveryFile: result.path })
        }
        return { status: "picked", path: result.path }
      } catch (error) {
        const normalized = normalizeOnboardingError(error)
        return {
          status:
            normalized.category === "backend-unavailable"
              ? "unavailable"
              : "error",
          message:
            normalized.category === "backend-unavailable"
              ? "The file picker is unavailable because the setup backend is not connected."
              : normalized.message,
        }
      }
    },
    [
      service,
      state.draft.keyFile,
      state.draft.localDataFile,
      state.draft.recoveryFile,
      updateDraft,
    ],
  )

  const pickDirectory = useCallback(
    async (
      purpose: OnboardingDirectoryPickPurpose,
    ): Promise<OnboardingPickerOutcome> => {
      try {
        const result = await service.pickDirectory({ purpose })
        if (result.path === null) {
          return { status: "cancelled" }
        }
        return { status: "picked", path: result.path }
      } catch (error) {
        const normalized = normalizeOnboardingError(error)
        return {
          status:
            normalized.category === "backend-unavailable"
              ? "unavailable"
              : "error",
          message:
            normalized.category === "backend-unavailable"
              ? "The directory picker is unavailable because the setup backend is not connected."
              : normalized.message,
        }
      }
    },
    [service],
  )

  const canValidatePreview =
    state.preview.status !== "pending" &&
    state.initialization.phase !== "submitting"
  const canInitialize =
    service.isBackendAvailable() &&
    state.validation.review.status === "valid" &&
    state.validation.review.authoritative &&
    state.preview.revision === state.formRevision &&
    (state.draft.mode === "existing"
      ? state.backend.status?.state !== "incomplete"
      : state.backend.status?.canInitialize !== false) &&
    state.initialization.phase !== "submitting" &&
    state.initialization.phase !== "completed"

  return {
    state,
    stepperSteps,
    latestProgress,
    progressSubscriptionError,
    updateDraft,
    updateSecrets,
    goToStep,
    goBack,
    goNext,
    validateStep,
    validateCurrentStep,
    validatePreview,
    initialize,
    cancelInitialization,
    testMongoConnection,
    pickFile,
    pickDirectory,
    canValidatePreview,
    canInitialize,
    isEditableStep,
  }
}
