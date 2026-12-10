import type { ReactNode } from "react"
import {
  CircleCheck,
  ClipboardCheck,
  LoaderCircle,
  Pencil,
  TriangleAlert,
} from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { IncompleteInspectionAction } from "../components/IncompleteInspectionAction"
import {
  ONBOARDING_STEPS,
  type OnboardingBackendProbeState,
  type OnboardingClientErrorCategory,
  type OnboardingDraft,
  type OnboardingInitializationState,
  type OnboardingPreviewState,
  type OnboardingStepId,
  type OnboardingStepValidationState,
} from "../contracts"
import { sanitizeDisplayText } from "../contracts/validation"
import type { OnboardingService } from "../service"

function safe(value: string, fallback = "Not provided"): string {
  const cleaned = sanitizeDisplayText(value)
  return cleaned.length > 0 ? cleaned : fallback
}

function stepTitle(step: OnboardingStepId): string {
  return ONBOARDING_STEPS.find((item) => item.id === step)?.title ?? step
}

function stepForIssue(field: string): OnboardingStepId {
  if (field.startsWith("storage.") || field === "mongoUri") {
    return "storage"
  }
  if (field.startsWith("master") || field === "keyFile") {
    return "security"
  }
  if (field.startsWith("vault.")) {
    return "vault"
  }
  if (field.startsWith("recovery") || field === "recoveryFile") {
    return "recovery"
  }
  return "review"
}

function initializationFailureTitle(
  category: OnboardingClientErrorCategory | null,
): string {
  if (category === "cancelled") {
    return "Initialization cancelled"
  }
  if (category === "incomplete" || category === "ambiguous") {
    return "Initialization incomplete or uncertain"
  }
  return "Initialization failed safely"
}

function initializationFailureGuidance(
  category: OnboardingClientErrorCategory | null,
): string {
  if (category === "incomplete" || category === "ambiguous") {
    return "Do not delete or move any retained files yourself. Inspect the incomplete setup below for safe recovery guidance before trying again."
  }
  if (category === "cancelled") {
    return "Cancellation does not mean setup completed. For safety, your passphrases and MongoDB URI were cleared. Enter them again before retrying."
  }
  return "Your non-secret entries were kept, but passphrases and the MongoDB URI were cleared immediately. Enter them again before retrying. Partially created files are never silently deleted."
}

function ReviewRow({
  label,
  value,
  mono = false,
  sensitive = false,
}: {
  label: string
  value: string
  mono?: boolean
  sensitive?: boolean
}) {
  return (
    <div className="grid gap-1 py-2.5 sm:grid-cols-[10rem_minmax(0,1fr)] sm:gap-4">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd
        className={
          mono
            ? "min-w-0 font-mono text-xs break-all"
            : "min-w-0 text-sm font-medium break-words"
        }
      >
        {sensitive ? (
          <span className="font-normal text-muted-foreground">
            Entered, never displayed
          </span>
        ) : (
          value
        )}
      </dd>
    </div>
  )
}

function ReviewSection({
  title,
  onEdit,
  children,
}: {
  title: string
  onEdit: () => void
  children: ReactNode
}) {
  return (
    <section className="py-4 first:pt-0 last:pb-0" aria-label={title}>
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-section-title font-semibold">{title}</h2>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          onClick={onEdit}
          aria-label={`Edit ${title.toLowerCase()}`}
        >
          <Pencil aria-hidden="true" />
          Edit
        </Button>
      </div>
      {children}
    </section>
  )
}

export function ReviewStep({
  draft,
  preview,
  validation,
  backendPhase,
  initialization,
  masterSecretPresent,
  recoverySecretPresent,
  mongoSecretPresent,
  canValidate,
  service,
  onValidatePreview,
  onNavigateToStep,
}: {
  draft: OnboardingDraft
  preview: OnboardingPreviewState
  validation: OnboardingStepValidationState
  backendPhase: OnboardingBackendProbeState["phase"]
  initialization: OnboardingInitializationState
  masterSecretPresent: boolean
  recoverySecretPresent: boolean
  mongoSecretPresent: boolean
  canValidate: boolean
  service: OnboardingService
  onValidatePreview: () => Promise<boolean>
  onNavigateToStep: (step: OnboardingStepId) => boolean | void
}) {
  const existingMode = draft.mode === "existing"
  const plan = preview.result?.plan ?? null
  const storageLocation =
    plan?.storageLocation ??
    (draft.storageType === "local"
      ? safe(draft.localDataFile)
      : safe(
          `${draft.mongoDatabase}/${draft.mongoDatabaseCollection}, ${draft.mongoVaultCollection}`,
        ))

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col divide-y">
        <ReviewSection title="Storage" onEdit={() => onNavigateToStep("storage")}>
          <dl className="divide-y">
            <ReviewRow
              label="Type"
              value={
                draft.storageType === "local"
                  ? "Local encrypted container"
                  : "Zero-knowledge MongoDB"
              }
            />
            <ReviewRow label="Location" value={storageLocation} mono />
            {draft.storageType === "mongodb" ? (
              <ReviewRow
                label="MongoDB URI"
                value={mongoSecretPresent ? "entered" : "not entered"}
                sensitive={mongoSecretPresent}
              />
            ) : null}
          </dl>
        </ReviewSection>

        <ReviewSection title="Protection" onEdit={() => onNavigateToStep("security")}>
          <dl className="divide-y">
            <ReviewRow label="Profile" value={safe(plan?.profileId ?? draft.profileId)} />
            <ReviewRow label="Owner key file" value={safe(plan?.keyFile ?? draft.keyFile)} mono />
            <ReviewRow
              label={existingMode ? "Existing master passphrase" : "Master passphrase"}
              value={masterSecretPresent ? "entered" : "not entered"}
              sensitive={masterSecretPresent}
            />
          </dl>
        </ReviewSection>

        {existingMode ? null : (
          <>
            <ReviewSection title="Recovery" onEdit={() => onNavigateToStep("recovery")}>
              <dl className="divide-y">
                <ReviewRow label="Recovery kit" value={safe(plan?.recoveryFile ?? draft.recoveryFile)} mono />
                <ReviewRow
                  label="Recovery passphrase"
                  value={recoverySecretPresent ? "entered" : "not entered"}
                  sensitive={recoverySecretPresent}
                />
              </dl>
            </ReviewSection>

            <ReviewSection title="Vault" onEdit={() => onNavigateToStep("vault")}>
              <dl>
                <ReviewRow label="Vault name" value={safe(plan?.vaultName ?? draft.vaultName)} />
              </dl>
            </ReviewSection>
          </>
        )}
      </div>

      {draft.storageType === "mongodb" && draft.mongoAllowInsecureTransport ? (
        <Alert variant="destructive">
          <TriangleAlert aria-hidden="true" />
          <AlertTitle>Insecure MongoDB transport is explicitly enabled</AlertTitle>
          <AlertDescription>
            Kavrix may still reject the deployment. Zero-knowledge storage does
            not hide connection metadata or make insecure remote transport safe.
          </AlertDescription>
        </Alert>
      ) : null}

      <section className="flex flex-col gap-3 border-t pt-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-section-title font-semibold">Validate setup plan</h2>
            <p className="mt-1 text-sm leading-5 text-muted-foreground">
              {existingMode
                ? "Checks the entered locations and profile id. The passphrase itself is proved by the engine during registration — that is the authoritative check."
                : "The engine checks the complete plan, including your secrets, and returns only non-secret results."}
            </p>
          </div>
          <Button
            type="button"
            variant="outline"
            disabled={!canValidate || preview.status === "pending"}
            onClick={() => {
              void onValidatePreview()
            }}
          >
            {preview.status === "pending" ? (
              <LoaderCircle className="motion-safe:animate-spin motion-reduce:animate-none" aria-hidden="true" />
            ) : null}
            Validate setup plan
          </Button>
        </div>

        {backendPhase !== "available" ? (
          <Alert>
            <TriangleAlert aria-hidden="true" />
            <AlertTitle>Validation unavailable</AlertTitle>
            <AlertDescription>
              {existingMode
                ? "Registration cannot run without the engine. The summary above is what you entered. It is not proof that the vault or owner key is valid."
                : "Initialization cannot run without the engine. The summary above is what you entered. It is not proof of a valid or completed setup."}
            </AlertDescription>
          </Alert>
        ) : null}

        {preview.status === "valid" ? (
          <Alert>
            <CircleCheck aria-hidden="true" />
            <AlertTitle>
              {existingMode
                ? "Setup entries are complete"
                : "Backend validated the setup plan"}
            </AlertTitle>
            <AlertDescription>
              {existingMode
                ? "Registration still performs the authoritative proof: your passphrase must open the owner key file, and that key must belong to a database present in the chosen storage."
                : "The plan passed validation at the time it was checked. Initialization still performs its own final validation, protected writes, and verification before reporting completion."}
            </AlertDescription>
          </Alert>
        ) : null}

        {validation.message ? (
          <Alert variant={validation.status === "invalid" ? "destructive" : "default"}>
            <TriangleAlert aria-hidden="true" />
            <AlertTitle>
              {validation.authoritative ? "Validation feedback" : "Validation unavailable or incomplete"}
            </AlertTitle>
            <AlertDescription>{validation.message}</AlertDescription>
          </Alert>
        ) : null}

        {validation.issues.length > 0 ? (
          <div className="border-l-2 border-destructive pl-3">
            <h3 className="text-sm font-medium text-destructive">Validation feedback</h3>
            <ul className="mt-2 flex list-inside list-disc flex-col gap-1 text-sm text-destructive" role="alert">
              {validation.issues.map((issue) => {
                const step = stepForIssue(issue.field)
                return (
                  <li key={`${issue.field}:${issue.code}`}>
                    {step !== "review" ? (
                      <Button
                        type="button"
                        variant="link"
                        size="sm"
                        className="h-auto px-0"
                        onClick={() => onNavigateToStep(step)}
                      >
                        {stepTitle(step)} step
                      </Button>
                    ) : null}{" "}
                    {sanitizeDisplayText(issue.message, 320)}
                  </li>
                )
              })}
            </ul>
          </div>
        ) : null}
      </section>

      {initialization.phase === "failed" && initialization.message ? (
        <Alert variant={initialization.errorCategory === "cancelled" ? "default" : "destructive"}>
          <TriangleAlert aria-hidden="true" />
          <AlertTitle>
            {initializationFailureTitle(initialization.errorCategory)}
          </AlertTitle>
          <AlertDescription>
            {initialization.message}{" "}
            {initialization.cancellation.phase === "requested"
              ? "The engine accepted the cancellation request; the result shown here is its final confirmed outcome. "
              : ""}
            {initializationFailureGuidance(initialization.errorCategory)}
          </AlertDescription>
        </Alert>
      ) : null}

      {initialization.phase === "failed" &&
      (initialization.errorCategory === "incomplete" ||
        initialization.errorCategory === "ambiguous") ? (
        <IncompleteInspectionAction draft={draft} service={service} />
      ) : null}

      <p className="flex items-start gap-2 border-t pt-4 text-xs leading-5 text-muted-foreground">
        <ClipboardCheck className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
        No secret is shown in this review. Passphrases are cleared from the form
        when {existingMode ? "registration" : "initialization"} finishes, but no
        application can guarantee erasure of every copy made by the operating
        system, the window runtime, or crash artifacts.
      </p>
    </div>
  )
}
