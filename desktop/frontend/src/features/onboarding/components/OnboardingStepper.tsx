import { useRef, type KeyboardEvent } from "react"
import {
  Check,
  CircleCheck,
  CircleDashed,
  Lock,
  TriangleAlert,
} from "lucide-react"

import { Button } from "@/components/ui/button"
import type { OnboardingStepDescriptor, OnboardingStepId, OnboardingStepperStatus } from "../contracts"
import { cn } from "@/lib/utils"

function statusLabel(status: OnboardingStepperStatus): string {
  switch (status) {
    case "upcoming":
      return "Locked"
    case "complete":
      return "Complete"
    case "invalid":
      return "Needs attention"
    case "in-progress":
      return "In progress"
    case "done":
      return "Done"
  }
}

function statusIcon(status: OnboardingStepperStatus, locked: boolean) {
  if (locked && status === "upcoming") {
    return Lock
  }
  switch (status) {
    case "complete":
      return Check
    case "invalid":
      return TriangleAlert
    case "in-progress":
      return CircleDashed
    case "done":
      return CircleCheck
    case "upcoming":
      return Lock
  }
}

function numberClasses(status: OnboardingStepperStatus): string {
  switch (status) {
    case "complete":
    case "done":
      return "border-primary bg-primary text-primary-foreground"
    case "invalid":
      return "border-destructive bg-destructive text-destructive-foreground"
    case "in-progress":
      return "border-ring bg-muted text-foreground"
    case "upcoming":
      return "border-border bg-muted text-muted-foreground"
  }
}

/**
 * The current position marker is deliberately uniform across outcome statuses:
 * the primary ring always means "you are here", while the border, badge, icon,
 * and label always mean the outcome status. The two channels never blend, so a
 * current invalid or in-progress step cannot be mistaken for a finished one.
 */
const CURRENT_POSITION_CLASSES = "ring-2 ring-primary/40 shadow-xs"

export function OnboardingStepper({
  steps,
  onSelect,
  navigationDisabled = false,
}: {
  steps: OnboardingStepDescriptor[]
  onSelect: (step: OnboardingStepId) => boolean | void
  navigationDisabled?: boolean
}) {
  const listRef = useRef<HTMLOListElement | null>(null)

  function enabledButtons(): HTMLButtonElement[] {
    const list = listRef.current
    if (list === null) {
      return []
    }
    return Array.from(
      list.querySelectorAll<HTMLButtonElement>("button:not(:disabled)"),
    )
  }

  function focusStep(offset: number): void {
    const buttons = enabledButtons()
    if (buttons.length === 0) {
      return
    }
    const activeIndex = buttons.findIndex(
      (button) => button === document.activeElement,
    )
    const nextIndex =
      activeIndex === -1
        ? 0
        : (activeIndex + offset + buttons.length) % buttons.length
    buttons[nextIndex]?.focus()
  }

  function focusBoundary(last: boolean): void {
    const buttons = enabledButtons()
    const button = last ? buttons[buttons.length - 1] : buttons[0]
    button?.focus()
  }

  function onKeyDown(event: KeyboardEvent<HTMLOListElement>): void {
    if (event.key === "ArrowDown" || event.key === "ArrowRight") {
      event.preventDefault()
      focusStep(1)
    } else if (event.key === "ArrowUp" || event.key === "ArrowLeft") {
      event.preventDefault()
      focusStep(-1)
    } else if (event.key === "Home") {
      event.preventDefault()
      focusBoundary(false)
    } else if (event.key === "End") {
      event.preventDefault()
      focusBoundary(true)
    }
  }

  return (
    <nav aria-label="Onboarding progress" className="min-w-0">
      <ol
        ref={listRef}
        onKeyDown={onKeyDown}
        className="flex gap-2 overflow-x-auto pb-1 lg:flex-col lg:overflow-visible lg:pb-0"
      >
        {steps.map((step) => {
          const disabled = navigationDisabled || step.locked
          const Icon = statusIcon(step.status, step.locked)
          const descriptionId = `onboarding-step-${step.id}-description`
          return (
            <li key={step.id} className="min-w-44 lg:min-w-0">
              <Button
                type="button"
                variant="ghost"
                data-testid={`onboarding-step-${step.id}`}
                data-status={step.status}
                data-current={step.current || undefined}
                disabled={disabled}
                aria-current={step.current ? "step" : undefined}
                aria-describedby={descriptionId}
                onClick={() => onSelect(step.id)}
                className={cn(
                  "flex h-full w-full items-start justify-start gap-3 rounded-xl border px-3 py-2.5 text-left whitespace-normal transition-colors outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:cursor-not-allowed disabled:opacity-70 motion-reduce:transition-none",
                  step.status === "complete" && "border-primary/30 bg-primary/5 text-foreground",
                  step.status === "invalid" && "border-destructive/40 bg-destructive/5 text-foreground",
                  step.status === "in-progress" && "border-ring/50 bg-muted text-foreground",
                  step.status === "done" && "border-primary/40 bg-primary/10 text-foreground",
                  step.status === "upcoming" && "border-border bg-card text-muted-foreground",
                  step.current && CURRENT_POSITION_CLASSES,
                )}
              >
                <span
                  className={cn(
                    "mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full border text-xs font-semibold tabular-nums",
                    numberClasses(step.status),
                  )}
                  aria-hidden="true"
                >
                  {step.number}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-1.5 text-sm font-medium">
                    <span className={cn("truncate", step.current && "font-semibold")}>{step.title}</span>
                    <Icon className="size-3.5 shrink-0" aria-hidden="true" />
                  </span>
                  <span
                    id={descriptionId}
                    className="mt-0.5 block text-xs leading-4 text-muted-foreground"
                  >
                    {step.description}
                  </span>
                  <span className="mt-1 block text-xs font-medium tracking-wide text-muted-foreground uppercase">
                    {step.locked && step.status === "upcoming"
                      ? "Complete previous steps"
                      : statusLabel(step.status)}
                  </span>
                </span>
              </Button>
            </li>
          )
        })}
      </ol>
    </nav>
  )
}
