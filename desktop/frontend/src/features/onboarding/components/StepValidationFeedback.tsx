import { TriangleAlert } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import type { OnboardingValidationIssue } from "../contracts"

/**
 * One validation feedback treatment for every onboarding step.
 * Field-level issues remain next to their controls; this only presents the
 * step message and issues that are not mapped to a specific control.
 */
export function StepValidationFeedback({
  message,
  authoritative,
  status,
  issues,
}: {
  message: string | null
  authoritative: boolean
  status: "idle" | "pending" | "valid" | "invalid" | "unavailable"
  issues: OnboardingValidationIssue[]
}) {
  if (!message && issues.length === 0) return null

  return (
    <section aria-label="Step validation feedback" className="flex flex-col gap-3 border-t pt-5">
      {message ? (
        <Alert variant={status === "invalid" ? "destructive" : "default"}>
          <TriangleAlert aria-hidden="true" />
          <AlertTitle>
            {authoritative ? "Validation feedback" : "Preliminary form feedback"}
          </AlertTitle>
          <AlertDescription>{message}</AlertDescription>
        </Alert>
      ) : null}
      {issues.length > 0 ? (
        <ul className="list-inside list-disc text-sm text-destructive" role="alert">
          {issues.map((issue) => (
            <li key={`${issue.field}:${issue.code}`}>{issue.message}</li>
          ))}
        </ul>
      ) : null}
    </section>
  )
}
