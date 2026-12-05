import {
  ArrowLeft,
  ArrowRight,
  CircleX,
  LoaderCircle,
  ShieldCheck,
} from "lucide-react"

import { Button } from "@/components/ui/button"
import type { OnboardingCancellationRequestState } from "../contracts"

export function OnboardingFooter({
  canGoBack,
  primaryLabel,
  primaryDisabled = false,
  primaryPending = false,
  initializing = false,
  completionStep = false,
  cancellation,
  onBack,
  onCancel,
}: {
  canGoBack: boolean
  primaryLabel: string
  primaryDisabled?: boolean
  primaryPending?: boolean
  initializing?: boolean
  completionStep?: boolean
  cancellation?: OnboardingCancellationRequestState
  onBack: () => boolean | void
  onCancel?: () => Promise<boolean>
}) {
  const cancellationPhase = cancellation?.phase ?? "idle"
  const cancellationSettled =
    cancellationPhase === "requesting" || cancellationPhase === "requested"
  const cancellationLabel =
    cancellationPhase === "requested"
      ? "Cancellation requested"
      : cancellationPhase === "requesting"
        ? "Requesting cancellation"
        : cancellationPhase === "failed"
          ? "Retry cancellation request"
          : "Request cancellation"

  return (
    <footer className="mt-4 flex flex-col gap-3 border-t bg-background px-1 py-4">
      {initializing ? (
        <div className="flex flex-col gap-2">
          <p className="flex items-start gap-2 text-xs leading-5 text-muted-foreground" role="status">
            <ShieldCheck className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
            Initialization is running in the Kavrix backend. Cancellation is
            only possible at safe points between stages; once protected writes
            begin, the backend finishes or safely reconciles the current stage and
            reports the final outcome.
          </p>
          {cancellationPhase === "requesting" ? (
            <p className="text-xs leading-5 text-muted-foreground" role="status">
              Sending the cancellation request. Initialization is still running.
            </p>
          ) : null}
          {cancellationPhase === "requested" ? (
            <p className="text-xs leading-5 text-muted-foreground" role="status">
              The backend accepted the cancellation request. Waiting for the
              next safe stopping point; cancellation is not confirmed until
              initialization finishes and reports its outcome.
            </p>
          ) : null}
          {cancellationPhase === "failed" ? (
            <p className="text-xs leading-5 text-destructive" role="alert">
              The cancellation request could not be sent
              {cancellation?.message ? `: ${cancellation.message}` : "."}{" "}
              Initialization is still running; retrying the request neither
              assumes nor forces cancellation.
            </p>
          ) : null}
        </div>
      ) : (
        <p className="text-xs leading-5 text-muted-foreground">
          The checks in this window are preliminary. The Kavrix backend makes
          the final decision on validation, encryption, and verification.
        </p>
      )}

      <div className="flex flex-col-reverse gap-2 sm:flex-row sm:items-center sm:justify-between">
        <Button
          type="button"
          variant="outline"
          onClick={onBack}
          disabled={!canGoBack || initializing}
        >
          <ArrowLeft aria-hidden="true" />
          Back
        </Button>
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          {initializing ? (
            <Button
              type="button"
              variant="outline"
              disabled={cancellationSettled || onCancel === undefined}
              onClick={() => {
                void onCancel?.()
              }}
            >
              {cancellationPhase === "requesting" ? (
                <LoaderCircle className="motion-safe:animate-spin motion-reduce:animate-none" aria-hidden="true" />
              ) : (
                <CircleX aria-hidden="true" />
              )}
              {cancellationLabel}
            </Button>
          ) : null}
          {!completionStep ? (
            <Button type="submit" disabled={primaryDisabled || initializing}>
              {primaryPending ? (
                <LoaderCircle className="motion-safe:animate-spin motion-reduce:animate-none" aria-hidden="true" />
              ) : null}
              {primaryLabel}
              {!primaryPending && primaryLabel !== "Initialize encrypted vault" ? (
                <ArrowRight aria-hidden="true" />
              ) : null}
            </Button>
          ) : null}
        </div>
      </div>
    </footer>
  )
}
