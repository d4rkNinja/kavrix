import { ShieldCheck } from "lucide-react"

import {
  Progress,
  ProgressLabel,
  ProgressValue,
} from "@/components/ui/progress"
import type { OnboardingProgressEventPayload, OnboardingProgressStage } from "../contracts"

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

export function SetupProgress({
  latestProgress,
  subscriptionError = null,
  active,
}: {
  latestProgress: OnboardingProgressEventPayload | null
  subscriptionError?: string | null
  active: boolean
}) {
  if (!active) {
    return null
  }

  const value =
    latestProgress === null
      ? null
      : Math.round((latestProgress.index / latestProgress.total) * 100)

  return (
    <section
      aria-live="polite"
      className="rounded-xl border bg-card p-4"
      data-testid="setup-progress"
    >
      <div className="mb-3 flex items-start gap-2">
        <ShieldCheck className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
        <div>
          <h3 className="text-sm font-medium">Backend initialization progress</h3>
          <p className="text-xs leading-5 text-muted-foreground">
            Reported by the Kavrix backend as each initialization stage runs.
          </p>
        </div>
      </div>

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

      {latestProgress !== null ? (
        <p className="mt-2 text-xs text-muted-foreground">
          Stage {latestProgress.index} of {latestProgress.total}:{" "}
          {STAGE_LABELS[latestProgress.stage] ?? latestProgress.stage}
        </p>
      ) : null}
      {subscriptionError ? (
        <p className="mt-2 text-xs text-destructive" role="alert">
          Progress events are unavailable: {subscriptionError}
        </p>
      ) : null}
    </section>
  )
}
