/** Deterministic formatting shared by every dashboard surface. */

const numberFormat = new Intl.NumberFormat()

export function formatCount(value: number): string {
  return numberFormat.format(value)
}

/** Human duration from recorded milliseconds; never invents a value. */
export function formatDuration(ms: number | null | undefined): string {
  if (ms == null) return "Not recorded"
  if (ms < 1_000) return `${ms} ms`
  const seconds = ms / 1_000
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 1 : 0)} s`
  const minutes = Math.floor(seconds / 60)
  const remainder = Math.round(seconds % 60)
  if (minutes < 60) return `${minutes}m ${remainder}s`
  const hours = Math.floor(minutes / 60)
  return `${hours}h ${minutes % 60}m`
}

/** Compact duration for chart axes; verbose values belong in tooltips. */
export function formatDurationTick(ms: number): string {
  if (ms < 1_000) return `${ms}ms`
  if (ms < 60_000) return `${Math.round(ms / 100) / 10}s`
  if (ms < 3_600_000) return `${Math.round(ms / 6_000) / 10}m`
  return `${Math.round(ms / 360_000) / 10}h`
}

export function formatTimestamp(value: string | null): string {
  if (!value) return "None recorded"
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return "None recorded"
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  })
}

export function formatDay(value: string): string {
  const date = new Date(`${value}T00:00:00Z`)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" })
}

/**
 * Human label for engine enum values (kebab-case, snake_case, or camelCase).
 * Unknown values stay verbatim rather than being hidden or invented.
 */
export function humanizeEnum(value: string): string {
  const spaced = value
    .replace(/[-_]+/g, " ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .trim()
  if (spaced.length === 0) return value
  return spaced.charAt(0).toUpperCase() + spaced.slice(1)
}

/** Compact middle-truncated identifier for titles and dense rows. */
export function shortId(value: string, head = 8, tail = 4): string {
  if (value.length <= head + tail + 1) return value
  return `${value.slice(0, head)}…${value.slice(-tail)}`
}

/**
 * Percentage change against the previous equal-length window.
 *
 * Returns null when there is no comparable earlier window or it recorded
 * nothing: a percentage against zero would be fabricated.
 */
export function percentChange(current: number, previous: number | null): number | null {
  if (previous == null || previous === 0) return null
  return Math.round(((current - previous) / previous) * 100)
}
