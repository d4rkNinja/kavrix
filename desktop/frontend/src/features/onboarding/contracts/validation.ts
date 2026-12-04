import type { OnboardingValidationIssue } from "./ipc"

function isControlCharacter(character: string): boolean {
  const code = character.charCodeAt(0)
  return code < 32 || (code >= 127 && code <= 159)
}

export function issuesForField(
  issues: readonly OnboardingValidationIssue[],
  field: string,
): OnboardingValidationIssue[] {
  return issues.filter((issue) => issue.field === field)
}

export function firstIssueForField(
  issues: readonly OnboardingValidationIssue[],
  field: string,
): OnboardingValidationIssue | null {
  return issuesForField(issues, field)[0] ?? null
}

export function unmappedIssues(
  issues: readonly OnboardingValidationIssue[],
  mappedFields: readonly string[],
): OnboardingValidationIssue[] {
  const mapped = new Set(mappedFields)
  return issues.filter((issue) => !mapped.has(issue.field))
}

/**
 * Presentation-only control stripping for non-secret metadata. React escaping
 * prevents markup injection, but C0/C1/ANSI control bytes can still be confusing
 * or invisible when rendered. This is not business validation or redaction.
 */
export function sanitizeDisplayText(value: string, maxLength = 240): string {
  let cleaned = ""
  for (const character of value) {
    if (!isControlCharacter(character)) {
      cleaned += character
    }
  }
  return cleaned.slice(0, maxLength)
}

export function hasControlCharacters(value: string): boolean {
  for (const character of value) {
    if (isControlCharacter(character)) {
      return true
    }
  }
  return false
}
