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
