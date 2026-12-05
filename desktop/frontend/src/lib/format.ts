const timestampFormatter = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
})

/**
 * Renders an engine timestamp for display. The backend transports ISO-8601
 * strings; the UI shows the reader's local date and time instead of the raw
 * transport value. Unparseable values are shown unchanged so a malformed
 * timestamp is visible rather than silently replaced.
 */
export function formatTimestamp(
  value: string | null | undefined,
  fallback = "—",
): string {
  if (!value) return fallback
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : timestampFormatter.format(date)
}
