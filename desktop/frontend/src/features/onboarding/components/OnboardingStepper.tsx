import { Stepper, type StepperStep } from "@/components/ui/stepper"
import { useMediaQuery } from "@/hooks/use-media-query"
import type {
  OnboardingStepDescriptor,
  OnboardingStepId,
} from "../contracts"

/**
 * Maps the onboarding flow's position-plus-outcome descriptors onto the
 * shared Stepper. Position drives aria-current; outcome drives the step
 * status, so an invalid or in-progress step is never shown as finished just
 * because it is current.
 *
 * Descriptions are limited to the active step: the content column already
 * explains it in full, and seven permanent hints would turn the rail into
 * noise.
 */
export function OnboardingStepper({
  steps,
  onSelect,
  navigationDisabled = false,
}: {
  steps: OnboardingStepDescriptor[]
  onSelect: (step: OnboardingStepId) => boolean | void
  navigationDisabled?: boolean
}) {
  const vertical = useMediaQuery("(min-width: 1024px)")
  const currentIndex = Math.max(
    0,
    steps.findIndex((step) => step.current),
  )
  const navigationLocked =
    navigationDisabled || steps.every((step) => step.locked || step.current)
  const stepperSteps: StepperStep[] = steps.map((step) => ({
    id: step.id,
    label: step.title,
    description: step.description,
    ...(step.status === "invalid" ? { error: "Needs attention" } : {}),
    ...(step.status === "complete" || step.status === "done"
      ? { status: "complete" as const }
      : {}),
    ...(step.status === "in-progress"
      ? { status: "in-progress" as const }
      : {}),
    ...(step.status === "upcoming" ? { status: "upcoming" as const } : {}),
  }))

  return (
    <Stepper
      steps={stepperSteps}
      current={currentIndex}
      orientation={vertical ? "vertical" : "horizontal"}
      details={vertical ? "current" : "all"}
      disabled={navigationLocked}
      label="Onboarding progress"
      onStepSelect={(index) => {
        onSelect(steps[index].id)
      }}
    />
  )
}
