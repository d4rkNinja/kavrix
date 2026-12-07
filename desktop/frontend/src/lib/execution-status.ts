/**
 * Engine execution status vocabulary: requested, running, completed, failed,
 * timed-out. Presentation never invents a status; it only maps the stored one
 * to a badge variant.
 */
export function executionStatusVariant(status: string): "secondary" | "destructive" | "outline" {
  if (status === "completed") return "secondary"
  if (status === "failed" || status === "timed-out") return "destructive"
  return "outline"
}

/**
 * Maps a recorded audit/usage outcome to a restrained badge tone. Unknown or
 * neutral outcomes remain outline; only explicit failure vocabulary is red.
 */
export function recordedOutcomeVariant(outcome: string): "destructive" | "outline" {
  return /denied|failed|timed-out|interrupted/i.test(outcome) ? "destructive" : "outline"
}
