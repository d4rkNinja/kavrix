import { useEffect, useMemo, type FormEvent } from "react"
import { ShieldCheck, TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Separator } from "@/components/ui/separator"
import { ONBOARDING_STEPS } from "../contracts"
import { OnboardingFooter } from "../components/OnboardingFooter"
import { OnboardingHeader } from "../components/OnboardingHeader"
import { OnboardingStepper } from "../components/OnboardingStepper"
import { InitializationOverlay } from "../components/InitializationOverlay"
import { useColorTheme } from "../hooks/use-color-theme"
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

export function OnboardingScreen({
  service: providedService,
  onCompleted,
}: {
  service?: OnboardingService
  onCompleted?: () => void
}) {
  const service = useMemo(
    () => providedService ?? createTauriOnboardingService(),
    [providedService],
  )
  const flow = useOnboardingFlow(service)
  const { theme, toggleTheme } = useColorTheme()
  const { state } = flow
  const currentStepIndex = ONBOARDING_STEPS.findIndex(
    (step) => step.id === state.currentStep,
  )
  const currentStep = ONBOARDING_STEPS[currentStepIndex]
  const initializing = state.initialization.phase === "submitting"
  const completed = state.initialization.phase === "completed"

  useEffect(() => {
    if (completed && onCompleted) {
      const timer = window.setTimeout(onCompleted, 1800)
      return () => window.clearTimeout(timer)
    }
  }, [completed, onCompleted])

  function renderStep() {
    switch (state.currentStep) {
      case "welcome":
        return <WelcomeStep backendPhase={state.backend.phase} />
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
          />
        )
    }
  }

  const primaryLabel =
    state.currentStep === "welcome"
      ? "Begin setup"
      : state.currentStep === "review"
        ? "Initialize encrypted vault"
        : "Continue"
  const validationPending =
    (state.currentStep === "storage" && state.validation.storage.status === "pending") ||
    (state.currentStep === "security" && state.validation.security.status === "pending") ||
    (state.currentStep === "vault" && state.validation.vault.status === "pending") ||
    (state.currentStep === "recovery" && state.validation.recovery.status === "pending")
  const primaryDisabled =
    validationPending ||
    (state.currentStep === "review" &&
      (!flow.canInitialize || state.backend.status?.canInitialize === false))

  function onSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault()
    if (state.currentStep === "review") {
      void flow.initialize()
      return
    }
    void flow.goNext()
  }

  return (
    <main className="min-h-screen bg-background text-foreground">
      <OnboardingHeader
        backendPhase={state.backend.phase}
        theme={theme}
        onToggleTheme={toggleTheme}
      />

      <div className="mx-auto flex w-full max-w-7xl flex-col gap-5 px-4 py-5 sm:px-6 lg:py-7">
        {state.backend.phase !== "available" ? (
          <Alert data-testid="backend-foundation-warning">
            <ShieldCheck aria-hidden="true" />
            <AlertTitle>Setup cannot finish without the backend</AlertTitle>
            <AlertDescription>
              {state.backend.message ??
                "The Kavrix backend is not fully available to this window."}{" "}
              Validation, encryption, and initialization only happen in the
              backend — nothing entered in this window alone creates or approves
              a vault.
            </AlertDescription>
          </Alert>
        ) : null}

        {state.backend.status !== null &&
        (state.backend.status.state !== "not-configured" ||
          !state.backend.status.canInitialize) ? (
          <Alert>
            <TriangleAlert aria-hidden="true" />
            <AlertTitle>Existing or incomplete installation detected</AlertTitle>
            <AlertDescription>
              {state.backend.status.message ??
                "Setup will not overwrite what already exists. Inspect the incomplete installation for safe recovery guidance before trying again."}
            </AlertDescription>
          </Alert>
        ) : null}

        <div className="grid min-w-0 gap-5 lg:grid-cols-[19rem_minmax(0,1fr)]">
          <OnboardingStepper
            steps={flow.stepperSteps}
            onSelect={flow.goToStep}
            navigationDisabled={initializing}
          />

          <form onSubmit={onSubmit} noValidate className="min-w-0">
            <div
              key={state.currentStep}
              className="motion-safe:animate-in motion-safe:fade-in-0 motion-safe:slide-in-from-right-2 motion-reduce:animate-none"
            >
              <Card className="min-w-0 overflow-hidden">
                <CardHeader className="border-b bg-card">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                    <span>
                      Step {currentStepIndex + 1} of {ONBOARDING_STEPS.length}
                    </span>
                  </div>
                  <CardTitle>{currentStep.title}</CardTitle>
                  <CardDescription>{currentStep.description}</CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col gap-5 pt-6">
                  {renderStep()}
                </CardContent>
              </Card>
            </div>

            {!initializing ? (
              <>
                <Separator className="my-4 opacity-0" />
                <OnboardingFooter
                  canGoBack={currentStepIndex > 0 && !completed}
                  primaryLabel={primaryLabel}
                  primaryDisabled={primaryDisabled}
                  primaryPending={validationPending || initializing}
                  initializing={initializing}
                  completionStep={state.currentStep === "completion"}
                  cancellation={state.initialization.cancellation}
                  onBack={flow.goBack}
                  onCancel={flow.cancelInitialization}
                />
              </>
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
