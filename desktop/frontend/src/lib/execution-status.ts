/**
 * Engine execution status vocabulary: requested, resolving, authorized,
 * starting, running, completed, failed, denied, cancelled, timed-out,
 * interrupted, terminated. Presentation never invents a status; it only maps
 * the stored one to a badge variant.
 */
export function executionStatusVariant(status: string): "secondary" | "destructive" | "outline" {
  if (status === "completed") return "secondary"
  if (status === "failed" || status === "timed-out" || status === "denied") return "destructive"
  return "outline"
}

/**
 * Maps a recorded audit/usage outcome to a restrained badge tone. Unknown or
 * neutral outcomes remain outline; only explicit failure vocabulary is red.
 */
export function recordedOutcomeVariant(outcome: string): "destructive" | "outline" {
  return /denied|failed|timed-out|interrupted/i.test(outcome) ? "destructive" : "outline"
}
