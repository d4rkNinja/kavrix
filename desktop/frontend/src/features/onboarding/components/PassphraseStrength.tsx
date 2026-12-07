import { KeyRound } from "lucide-react"

import { Skeleton } from "@/components/ui/skeleton"
import type {
  OnboardingPassphraseStrength,
  OnboardingValidationLifecycle,
} from "../contracts"
import { cn } from "@/lib/utils"

function scoreClasses(score: number, index: number): string {
  if (index > score) {
    return "bg-muted"
  }
  if (score <= 1) {
    return "bg-destructive"
  }
  if (score === 2) {
    return "bg-muted-foreground"
  }
  return "bg-primary"
}

export function PassphraseStrength({
  status,
  authoritative,
  strength,
  label = "Passphrase strength",
}: {
  status: OnboardingValidationLifecycle
  authoritative: boolean
  strength: OnboardingPassphraseStrength | null
  label?: string
}) {
  return (
    <section
      aria-live="polite"
      className="text-sm"
      data-testid="passphrase-strength"
    >
      <div className="flex items-center gap-2 text-sm font-medium">
        <KeyRound className="size-4 text-muted-foreground" aria-hidden="true" />
        {label}
      </div>
      <p className="mt-1 text-xs leading-5 text-muted-foreground">
        Strength is measured by the Kavrix engine when validation runs. This
        window never computes an estimate.
      </p>

      {status === "pending" ? (
        <div className="mt-3 flex flex-col gap-2" role="status">
          <Skeleton className="h-2 w-full motion-reduce:animate-none" />
          <span className="text-xs text-muted-foreground">
            Checking passphrase…
          </span>
        </div>
      ) : strength !== null ? (
        <div className="mt-3 flex flex-col gap-2">
          <div className="flex items-center gap-2">
            <div className="grid flex-1 grid-cols-5 gap-1" aria-hidden="true">
              {[0, 1, 2, 3, 4].map((index) => (
                <span
                  key={index}
                  className={cn(
                    "h-1.5 rounded-full transition-colors motion-reduce:transition-none",
                    scoreClasses(strength.score, index),
                  )}
                />
              ))}
            </div>
            <span className="text-xs font-medium capitalize">
              {strength.label.replace("-", " ")}
            </span>
          </div>
          {strength.feedback.length > 0 ? (
            <ul className="list-inside list-disc text-xs leading-5 text-muted-foreground">
              {strength.feedback.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          ) : null}
          </div>
      ) : status === "invalid" && authoritative ? (
        <p className="mt-2 text-xs leading-5 text-muted-foreground" role="status">
          Invalid. Resolve the inline validation feedback; strength details
          were not returned.
        </p>
      ) : status === "invalid" ? (
        <p className="mt-2 text-xs leading-5 text-muted-foreground" role="status">
          Preliminary form checks failed. Backend validation has not run.
        </p>
      ) : status === "unavailable" || !authoritative ? (
        <p className="mt-2 text-xs leading-5 text-muted-foreground" role="status">
          Unavailable. The absence of a meter is neither approval nor rejection.
        </p>
      ) : status === "valid" ? (
        <p className="mt-2 text-xs leading-5 text-muted-foreground" role="status">
          The backend accepted the passphrase but did not return strength details.
        </p>
      ) : (
        <p className="mt-2 text-xs leading-5 text-muted-foreground">
          Strength feedback appears here after validation.
        </p>
      )}
    </section>
  )
}
