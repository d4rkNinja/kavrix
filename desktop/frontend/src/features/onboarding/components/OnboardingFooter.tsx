import { ArrowLeft, ArrowRight, LoaderCircle } from "lucide-react"

import { Button } from "@/components/ui/button"

/**
 * One navigation footer for every onboarding step.
 *
 * Back stays on the left and the primary action stays on the right with a
 * stable width. Initialization and cancellation are presented by the
 * dedicated overlay, so the footer does not carry unreachable state.
 */
export function OnboardingFooter({
  canGoBack,
  primaryLabel,
  primaryDisabled = false,
  primaryPending = false,
  completionStep = false,
  onBack,
}: {
  canGoBack: boolean
  primaryLabel: string
  primaryDisabled?: boolean
  primaryPending?: boolean
  completionStep?: boolean
  onBack: () => boolean | void
}) {
  return (
    <footer className="mt-8 flex flex-col gap-3 border-t pt-4">
      <p className="text-xs leading-5 text-muted-foreground">
        These checks are preliminary. The Kavrix engine performs the final
        validation, encryption, and verification.
      </p>

      <div className="flex items-center justify-between gap-3">
        <Button
          type="button"
          variant="ghost"
          onClick={onBack}
          disabled={!canGoBack}
        >
          <ArrowLeft aria-hidden="true" />
          Back
        </Button>
        {!completionStep ? (
          <Button
            type="submit"
            className="min-w-36"
            disabled={primaryDisabled}
          >
            {primaryPending ? (
              <LoaderCircle className="motion-safe:animate-spin motion-reduce:animate-none" aria-hidden="true" />
            ) : null}
            {primaryLabel}
            {!primaryPending ? <ArrowRight aria-hidden="true" /> : null}
          </Button>
        ) : null}
      </div>
    </footer>
  )
}
