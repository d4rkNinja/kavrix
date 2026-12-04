import { CircleCheck, ClipboardCheck, LoaderCircle, TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { IncompleteInspectionAction } from "../components/IncompleteInspectionAction"
import { Separator } from "@/components/ui/separator"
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
    return "Cancellation does not mean setup completed. For safety, your passphrases and MongoDB URI were cleared — enter them again before retrying."
  }
  return "Your non-secret entries were kept, but passphrases and the MongoDB URI were cleared immediately — enter them again before retrying. Partially created files are never silently deleted."
}

function ReviewRow({
  label,
  value,
  sensitive = false,
}: {
  label: string
  value: string
  sensitive?: boolean
}) {
  return (
    <div className="grid gap-1 py-2 sm:grid-cols-[11rem_minmax(0,1fr)] sm:gap-4">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-sm font-medium break-words">
        {sensitive ? (
          <span className="inline-flex items-center gap-2">
            <Badge variant="secondary">Entered</Badge>
            <span className="text-muted-foreground">Never displayed</span>
          </span>
        ) : (
          value
        )}
      </dd>
    </div>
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
  const plan = preview.result?.plan ?? null
  const storageLocation =
    plan?.storageLocation ??
    (draft.storageType === "local"
      ? safe(draft.localDataFile)
      : safe(
          `${draft.mongoDatabase}/${draft.mongoDatabaseCollection}, ${draft.mongoVaultCollection}`,
        ))

  return (
    <div className="flex flex-col gap-6">
      <div className="flex items-start gap-3">
        <div className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-secondary text-secondary-foreground">
          <ClipboardCheck className="size-5" aria-hidden="true" />
        </div>
        <div className="space-y-1">
          <h2 className="text-xl font-semibold tracking-tight">Review the sanitized plan</h2>
          <p className="text-sm leading-6 text-muted-foreground">
            This review never shows passphrases or the MongoDB URI. The
            backend checks the full setup plan without exposing them.
          </p>
        </div>
      </div>

      <section className="rounded-xl border bg-card px-4 py-2" aria-label="Sanitized initialization summary">
        <dl className="divide-y">
          <ReviewRow label="Profile" value={safe(plan?.profileId ?? draft.profileId)} />
          <ReviewRow
            label="Storage"
            value={`${draft.storageType === "local" ? "Local encrypted container" : "Zero-knowledge MongoDB"} · ${safe(storageLocation)}`}
          />
          <ReviewRow label="Owner key file" value={safe(plan?.keyFile ?? draft.keyFile)} />
          <ReviewRow label="Vault" value={safe(plan?.vaultName ?? draft.vaultName)} />
          <ReviewRow label="Recovery kit" value={safe(plan?.recoveryFile ?? draft.recoveryFile)} />
          <ReviewRow
            label="Master passphrase"
            value={masterSecretPresent ? "entered" : "not entered"}
            sensitive={masterSecretPresent}
          />
          <ReviewRow
            label="Recovery passphrase"
            value={recoverySecretPresent ? "entered" : "not entered"}
            sensitive={recoverySecretPresent}
          />
          {draft.storageType === "mongodb" ? (
            <ReviewRow
              label="MongoDB URI"
              value={mongoSecretPresent ? "entered" : "not entered"}
              sensitive={mongoSecretPresent}
            />
          ) : null}
        </dl>
      </section>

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

      <section className="rounded-xl border border-dashed p-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="text-sm font-medium">Validate with the backend</h3>
            <p className="mt-1 text-xs leading-5 text-muted-foreground">
              The backend checks the complete setup plan, including your secrets,
              and returns only non-secret results.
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
          <Alert className="mt-4">
            <TriangleAlert aria-hidden="true" />
            <AlertTitle>Backend validation unavailable</AlertTitle>
            <AlertDescription>
              Initialization cannot run without the backend. The summary above is
              what you entered — it is not proof of a valid or completed setup.
            </AlertDescription>
          </Alert>
        ) : null}

        {preview.status === "valid" ? (
          <Alert className="mt-4">
            <CircleCheck aria-hidden="true" />
            <AlertTitle>Backend validated the setup plan</AlertTitle>
            <AlertDescription>
              The plan passed validation at the time it was checked. Initialization
              still performs its own final validation, protected writes, and
              verification before reporting completion.
            </AlertDescription>
          </Alert>
        ) : null}

        {validation.message ? (
          <Alert className="mt-4" variant={validation.status === "invalid" ? "destructive" : "default"}>
            <TriangleAlert aria-hidden="true" />
            <AlertTitle>
              {validation.authoritative ? "Backend validation feedback" : "Validation unavailable or incomplete"}
            </AlertTitle>
            <AlertDescription>{validation.message}</AlertDescription>
          </Alert>
        ) : null}

        {validation.issues.length > 0 ? (
          <div className="mt-4 rounded-lg border border-destructive/30 bg-destructive/5 p-3">
            <h4 className="text-sm font-medium text-destructive">Validation feedback</h4>
            <ul className="mt-2 flex list-inside list-disc flex-col gap-1 text-sm text-destructive" role="alert">
              {validation.issues.map((issue) => {
                const step = stepForIssue(issue.field)
                return (
                  <li key={`${issue.field}:${issue.code}`}>
                    {step !== "review" ? (
                      <button
                        type="button"
                        className="underline underline-offset-2 outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        onClick={() => onNavigateToStep(step)}
                      >
                        {stepTitle(step)} step
                      </button>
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
              ? "The backend accepted the cancellation request; the result shown here is its final confirmed outcome. "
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

      <Separator />
      <p className="text-xs leading-5 text-muted-foreground">
        No secret is shown in this review. Passphrases are cleared from the
        form when initialization finishes, but no application can guarantee
        erasure of every copy made by the operating system, the window runtime,
        or crash artifacts.
      </p>
    </div>
  )
}
