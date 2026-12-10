import { useMemo, type FormEvent } from "react"
import { ShieldCheck, TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { ONBOARDING_STEPS } from "../contracts"
import { OnboardingFooter } from "../components/OnboardingFooter"
import { OnboardingHeader } from "../components/OnboardingHeader"
import { OnboardingStepHeader } from "../components/OnboardingStepHeader"
import { OnboardingStepper } from "../components/OnboardingStepper"
import { InitializationOverlay } from "../components/InitializationOverlay"
import { useOnboardingFlow } from "../hooks/use-onboarding-flow"
import {
  createTauriOnboardingService,
  type OnboardingService,
} from "../service"
import { CompletionStep } from "../steps/CompletionStep"
import { RecoveryStep } from "../steps/RecoveryStep"
import { ReviewStep } from "../steps/ReviewStep"
import { SecurityStep } from "../steps/SecurityStep"
import { StorageStep } from "../steps/StorageStep"
import { VaultStep } from "../steps/VaultStep"
import { WelcomeStep } from "../steps/WelcomeStep"
import {
  ONBOARDING_EXISTING_STEP_COPY,
  ONBOARDING_STEP_COPY,
} from "./onboarding-copy"

export function OnboardingScreen({
  service: providedService,
  onCompleted,
}: {
  service?: OnboardingService
  onCompleted?: (destination?: "credentials" | "projects") => void
}) {
  const service = useMemo(
    () => providedService ?? createTauriOnboardingService(),
    [providedService],
  )
  const flow = useOnboardingFlow(service)
  const { state } = flow
  const currentStepIndex = ONBOARDING_STEPS.findIndex(
    (step) => step.id === state.currentStep,
  )
  const activeStepCount =
    state.draft.mode === "existing"
      ? ONBOARDING_STEPS.length - 1
      : ONBOARDING_STEPS.length
  const activeStepNumber = flow.stepperSteps.findIndex(
    (step) => step.id === state.currentStep,
  )
  const copy =
    state.draft.mode === "existing"
      ? ONBOARDING_EXISTING_STEP_COPY[state.currentStep]
      : ONBOARDING_STEP_COPY[state.currentStep]
  const initializing = state.initialization.phase === "submitting"
  const completed = state.initialization.phase === "completed"

  function renderStep() {
    switch (state.currentStep) {
      case "welcome":
        return (
          <WelcomeStep
            draft={state.draft}
            disabled={initializing}
            onDraftChange={(patch) => flow.updateDraft("welcome", patch)}
          />
        )
      case "storage":
        return (
          <StorageStep
            draft={state.draft}
            mongoUri={state.secrets.mongoUri}
            validation={state.validation.storage}
            connectionCheck={state.connectionCheck}
            disabled={initializing}
            onDraftChange={(patch) => flow.updateDraft("storage", patch)}
            onMongoUriChange={(value) =>
              flow.updateSecrets("storage", { mongoUri: value })
            }
            onPickFile={() => flow.pickFile("local-data-file")}
            onTestConnection={flow.testMongoConnection}
          />
        )
      case "security":
        return (
          <SecurityStep
            service={service}
            draft={state.draft}
            secrets={state.secrets}
            validation={state.validation.security}
            disabled={initializing}
            onDraftChange={(patch) => flow.updateDraft("security", patch)}
            onSecretsChange={(patch) => flow.updateSecrets("security", patch)}
            onPickFile={() => flow.pickFile("owner-key-file")}
          />
        )
      case "vault":
        return (
          <VaultStep
            draft={state.draft}
            validation={state.validation.vault}
            disabled={initializing}
            onDraftChange={(patch) => flow.updateDraft("vault", patch)}
          />
        )
      case "recovery":
        return (
          <RecoveryStep
            service={service}
            draft={state.draft}
            secrets={state.secrets}
            validation={state.validation.recovery}
            disabled={initializing}
            onDraftChange={(patch) => flow.updateDraft("recovery", patch)}
            onSecretsChange={(patch) => flow.updateSecrets("recovery", patch)}
            onPickFile={() => flow.pickFile("recovery-kit-file")}
          />
        )
      case "review":
        return (
          <ReviewStep
            draft={state.draft}
            preview={state.preview}
            validation={state.validation.review}
            backendPhase={state.backend.phase}
            initialization={state.initialization}
            masterSecretPresent={state.secrets.masterPassphrase.length > 0}
            recoverySecretPresent={state.secrets.recoveryPassphrase.length > 0}
            mongoSecretPresent={state.secrets.mongoUri.length > 0}
            canValidate={flow.canValidatePreview}
            service={service}
            onValidatePreview={flow.validatePreview}
            onNavigateToStep={flow.goToStep}
          />
        )
      case "completion":
        return (
          <CompletionStep
            result={state.initialization.result}
            draft={state.draft}
            service={service}
            onOpenWorkspace={(destination) => onCompleted?.(destination)}
          />
        )
    }
  }

  const onReview = state.currentStep === "review"
  const reviewReady =
    onReview &&
    flow.canInitialize &&
    state.preview.status === "valid" &&
    state.preview.revision === state.formRevision
  const existingMode = state.draft.mode === "existing"
  const primaryLabel = onReview
    ? reviewReady
      ? existingMode
        ? "Register existing vault"
        : "Create vault"
      : "Review configuration"
    : state.currentStep === "welcome"
      ? existingMode
        ? "Continue with existing vault"
        : "Begin setup"
      : state.currentStep === "recovery"
        ? "Configure recovery"
        : "Continue"
  const validationPending =
    (state.currentStep === "storage" && state.validation.storage.status === "pending") ||
    (state.currentStep === "security" && state.validation.security.status === "pending") ||
    (state.currentStep === "vault" && state.validation.vault.status === "pending") ||
    (state.currentStep === "recovery" && state.validation.recovery.status === "pending")
  const primaryPending =
    validationPending || (onReview && state.preview.status === "pending")
  const primaryDisabled = primaryPending

  function onSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault()
    if (onReview) {
      if (reviewReady) {
        void flow.initialize()
      } else {
        void flow.validatePreview()
      }
      return
    }
    void flow.goNext()
  }

  return (
    <main className="h-full overflow-x-clip overflow-y-auto bg-background text-foreground">
      {/* One centered element: the whole setup block (header, alerts,
          stepper, step form) is a single column centered in the window on
          both axes. It grows beyond the viewport on short windows and
          scrolls; it never hugs the top edge or stretches. */}
      <div className="mx-auto flex min-h-full w-full max-w-5xl flex-col justify-center px-(--spacing-page-x) py-6 lg:px-(--spacing-page-x-lg)">
        <OnboardingHeader backendPhase={state.backend.phase} />

        {state.backend.phase !== "available" ? (
          <Alert className="mb-6" data-testid="backend-foundation-warning">
            <ShieldCheck aria-hidden="true" />
            <AlertTitle>Setup cannot finish without the engine</AlertTitle>
            <AlertDescription>
              {state.backend.message ??
                "The Kavrix engine is not fully available to this window."}{" "}
              Validation, encryption, and initialization only happen in the
              engine — nothing entered in this window alone creates or approves
              a vault.
            </AlertDescription>
          </Alert>
        ) : null}

        {state.backend.status !== null &&
        (state.backend.status.state !== "not-configured" ||
          !state.backend.status.canInitialize) ? (
          state.backend.status.storageFilePresent === false ||
          state.backend.status.keyFilePresent === false ? (
            <Alert className="mb-6" variant="destructive">
              <TriangleAlert aria-hidden="true" />
              <AlertTitle>Configured vault files are missing on this computer</AlertTitle>
              <AlertDescription>
                {state.backend.status.message ??
                  "This device has a Kavrix profile, but its vault or owner key file is not on this computer."}{" "}
                Restore those files to use the existing profile, or use “Use an
                existing vault” on the first step to register a vault whose
                files are present. Setup never overwrites the registered
                profile.
              </AlertDescription>
            </Alert>
          ) : state.backend.status.canAddProfile ? (
            <Alert className="mb-6">
              <ShieldCheck aria-hidden="true" />
              <AlertTitle>Adding a profile beside the existing setup</AlertTitle>
              <AlertDescription>
                {state.backend.status.message ??
                  "Kavrix is already configured. You can add another profile without overwriting it."}{" "}
                Choose a new profile id and new storage, owner key, and recovery
                files below. Occupied destinations are refused by the engine.
              </AlertDescription>
            </Alert>
          ) : (
            <Alert className="mb-6">
              <TriangleAlert aria-hidden="true" />
              <AlertTitle>Existing or incomplete installation detected</AlertTitle>
              <AlertDescription>
                {state.backend.status.message ??
                  "Setup will not overwrite what already exists. Inspect the incomplete installation for safe recovery guidance before trying again."}
              </AlertDescription>
            </Alert>
          )
        ) : null}

        <div className="grid items-start gap-6 pt-2 lg:grid-cols-[13rem_minmax(0,1fr)] lg:gap-6">
          <aside className="min-w-0 lg:sticky lg:top-4">
            <OnboardingStepper
              steps={flow.stepperSteps}
              onSelect={flow.goToStep}
              navigationDisabled={initializing}
            />
          </aside>

          <form
            onSubmit={onSubmit}
            noValidate
            className="flex min-w-0 flex-1 flex-col"
            aria-label={`${ONBOARDING_STEPS[currentStepIndex].title} step`}
          >
            <OnboardingStepHeader
              step={(activeStepNumber >= 0 ? activeStepNumber : currentStepIndex) + 1}
              total={activeStepCount}
              heading={copy.heading}
              summary={copy.summary}
            />

            <div
              key={state.currentStep}
              className="mt-6 motion-reduce:animate-none"
            >
              {renderStep()}
            </div>

            {!initializing && !completed ? (
              <OnboardingFooter
                canGoBack={currentStepIndex > 0}
                primaryLabel={primaryLabel}
                primaryDisabled={primaryDisabled}
                primaryPending={primaryPending}
                completionStep={state.currentStep === "completion"}
                onBack={flow.goBack}
              />
            ) : null}
          </form>
        </div>
      </div>

      {initializing ? (
        <InitializationOverlay
          latestProgress={flow.latestProgress}
          subscriptionError={flow.progressSubscriptionError}
          cancellation={state.initialization.cancellation}
          onCancelRequest={() => void flow.cancelInitialization()}
        />
      ) : null}
    </main>
  )
}
