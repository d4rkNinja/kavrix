import { useEffect, useRef } from "react"
import { CircleX, LoaderCircle, TriangleAlert } from "lucide-react"

import { KavrixMark } from "@/components/kavrix-mark"

import { Button } from "@/components/ui/button"
import {
  Progress,
  ProgressLabel,
  ProgressValue,
} from "@/components/ui/progress"
import type {
  OnboardingCancellationRequestState,
  OnboardingProgressEventPayload,
  OnboardingProgressStage,
} from "../contracts"

/**
 * Presentation-only labels for the contract-defined stage identifiers. Unknown
 * future stages fall back to the raw identifier rather than being hidden.
 */
const STAGE_LABELS: Record<OnboardingProgressStage, string> = {
  "validating-configuration": "Validating the configuration",
  "preparing-protected-storage": "Preparing protected storage",
  "generating-encryption-keys": "Generating encryption keys",
  "creating-owner-key": "Creating the owner key",
  "creating-encrypted-database": "Creating the encrypted database",
  "creating-vault": "Creating the vault",
  "preparing-recovery-kit": "Preparing the recovery kit",
  "verifying-initialization": "Verifying the initialization",
  "publishing-configuration": "Publishing the configuration",
  "completing-setup": "Completing setup",
}

function cancellationLabel(phase: OnboardingCancellationRequestState["phase"]): string {
  switch (phase) {
    case "requesting":
      return "Requesting cancellation"
    case "requested":
      return "Cancellation requested"
    case "failed":
      return "Retry cancellation request"
    default:
      return "Request cancellation"
  }
}

/**
 * Full-screen branded progress surface shown while the backend initializes.
 * It reports only backend-emitted stage events; when no event has arrived yet
 * it says so honestly instead of simulating progress.
 */
export function InitializationOverlay({
  latestProgress,
  subscriptionError,
  cancellation,
  onCancelRequest,
}: {
  latestProgress: OnboardingProgressEventPayload | null
  subscriptionError: string | null
  cancellation: OnboardingCancellationRequestState
  onCancelRequest: () => void
}) {
  const value =
    latestProgress === null
      ? null
      : Math.round((latestProgress.index / latestProgress.total) * 100)
  const cancellationPhase = cancellation.phase
  const cancellationSettled =
    cancellationPhase === "requesting" || cancellationPhase === "requested"
  const overlayRef = useRef<HTMLDivElement>(null)

  // This overlay is intentionally non-dismissable while initialization runs,
  // so it owns focus and keeps Tab inside the alertdialog until it unmounts.
  useEffect(() => {
    const node = overlayRef.current
    if (!node) return
    const previouslyFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null
    node.focus()
    function onKeyDown(event: KeyboardEvent) {
      if (event.key !== "Tab" || !node) return
      const focusable = Array.from(
        node.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      )
      if (focusable.length === 0) {
        event.preventDefault()
        return
      }
      const first = focusable[0]
      const last = focusable[focusable.length - 1]
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault()
        last.focus()
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault()
        first.focus()
      }
    }
    node.addEventListener("keydown", onKeyDown)
    return () => {
      node.removeEventListener("keydown", onKeyDown)
      previouslyFocused?.focus()
    }
  }, [])

  return (
    <div
      ref={overlayRef}
      tabIndex={-1}
      className="fixed inset-0 z-50 flex items-center justify-center bg-background/95 p-6 outline-none"
      role="alertdialog"
      aria-modal="true"
      aria-label="Setting up your encrypted vault"
      data-testid="initialization-overlay"
    >
      <section
        aria-live="polite"
        className="w-full max-w-lg rounded-xl border bg-card p-6 shadow-sm"
      >
        <div className="flex items-center gap-3">
          <div className="flex size-12 shrink-0 items-center justify-center rounded-xl border bg-card shadow-sm">
            <KavrixMark className="size-6" />
          </div>
          <div className="min-w-0">
            <h2 className="text-lg font-semibold tracking-tight">
              Kavrix
            </h2>
            <p className="text-sm text-muted-foreground">
              Setting up your encrypted vault
            </p>
          </div>
          <LoaderCircle
            className="ml-auto size-5 motion-safe:animate-spin text-muted-foreground motion-reduce:animate-none"
            aria-hidden="true"
          />
        </div>

        <div className="mt-6">
          <Progress
            value={value}
            max={100}
            aria-valuetext={
              latestProgress === null
                ? "Waiting for the first backend progress event"
                : `${latestProgress.index} of ${latestProgress.total}: ${latestProgress.message}`
            }
          >
            <ProgressLabel>
              {latestProgress === null
                ? "Waiting for backend progress"
                : latestProgress.message}
            </ProgressLabel>
            <ProgressValue>
              {(formattedValue) =>
                latestProgress === null
                  ? "Pending"
                  : `${latestProgress.index}/${latestProgress.total} · ${formattedValue}`
              }
            </ProgressValue>
          </Progress>
        </div>

        {latestProgress !== null ? (
          <p className="mt-3 text-xs text-muted-foreground">
            Stage {latestProgress.index} of {latestProgress.total}:{" "}
            {STAGE_LABELS[latestProgress.stage] ?? latestProgress.stage}
          </p>
        ) : null}

        <div className="mt-5 flex flex-col gap-3">
          <p className="text-xs leading-5 text-muted-foreground">
            Initialization is running in the secure backend. Keep this window
            open — cancellation is only possible at safe points between stages.
          </p>
          {cancellationPhase === "requested" ? (
            <p className="text-xs leading-5 text-muted-foreground" role="status">
              The backend accepted the cancellation request. Waiting for the
              next safe stopping point; cancellation is not confirmed until
              initialization finishes and reports its outcome.
            </p>
          ) : null}
          {cancellationPhase === "failed" ? (
            <p className="flex items-start gap-2 text-xs leading-5 text-destructive" role="alert">
              <TriangleAlert className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
              The cancellation request could not be sent
              {cancellation.message ? `: ${cancellation.message}` : "."}{" "}
              Initialization is still running.
            </p>
          ) : null}
          {subscriptionError ? (
            <p className="text-xs leading-5 text-destructive" role="alert">
              Progress events are unavailable: {subscriptionError}
            </p>
          ) : null}
          <div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={cancellationSettled}
              onClick={onCancelRequest}
            >
              {cancellationPhase === "requesting" ? (
                <LoaderCircle className="motion-safe:animate-spin motion-reduce:animate-none" aria-hidden="true" />
              ) : (
                <CircleX aria-hidden="true" />
              )}
              {cancellationLabel(cancellationPhase)}
            </Button>
          </div>
        </div>
      </section>
    </div>
  )
}
