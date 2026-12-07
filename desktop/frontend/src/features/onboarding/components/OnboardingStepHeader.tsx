/**
 * The single page heading for an onboarding step.
 *
 * Step position is secondary metadata, the heading carries the meaning, and
 * the summary explains the step without repeating the stepper label.
 */
export function OnboardingStepHeader({
  step,
  total,
  heading,
  summary,
}: {
  step: number
  total: number
  heading: string
  summary: string
}) {
  return (
    <header className="flex flex-col gap-1.5">
      <h1 className="text-3xl leading-tight font-semibold tracking-tight text-balance">
        {heading}
      </h1>
      <p className="max-w-2xl text-sm leading-6 text-muted-foreground">
        {summary}
      </p>
      <p className="sr-only">
        Step {step} of {total}
      </p>
    </header>
  )
}
