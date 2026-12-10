/**
 * Persisted All-Credentials workspace preferences: the list pane width and
 * row density. These are non-sensitive presentation preferences only — they
 * never carry credential data, folder/tag selections, or search text, and
 * parsing fails closed to defaults on malformed values.
 */

export type CredentialListDensity = "comfortable" | "compact"

export interface CredentialsWorkspaceLayout {
  /** List pane width as a percentage of the split (18–45, engine-free). */
  listPct: number
  density: CredentialListDensity
}

export const CREDENTIALS_LAYOUT_STORAGE_KEY = "kavrix.credentials-workspace.v1"

export const CREDENTIALS_LAYOUT_DEFAULTS: CredentialsWorkspaceLayout = {
  listPct: 30,
  density: "comfortable",
}

/** Inclusive clamp bounds for the list pane percentage. */
export const CREDENTIALS_LIST_MIN_PCT = 18
export const CREDENTIALS_LIST_MAX_PCT = 45

export function clampListPct(value: number): number {
  if (!Number.isFinite(value)) return CREDENTIALS_LAYOUT_DEFAULTS.listPct
  return Math.min(
    CREDENTIALS_LIST_MAX_PCT,
    Math.max(CREDENTIALS_LIST_MIN_PCT, Math.round(value)),
  )
}

export function parseCredentialsLayout(raw: string | null): CredentialsWorkspaceLayout {
  if (!raw) return { ...CREDENTIALS_LAYOUT_DEFAULTS }
  try {
    const parsed = JSON.parse(raw) as unknown
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return { ...CREDENTIALS_LAYOUT_DEFAULTS }
    }
    const record = parsed as Record<string, unknown>
    const listPct =
      typeof record.listPct === "number" && Number.isFinite(record.listPct)
        ? clampListPct(record.listPct)
        : CREDENTIALS_LAYOUT_DEFAULTS.listPct
    const density: CredentialListDensity =
      record.density === "compact" ? "compact" : CREDENTIALS_LAYOUT_DEFAULTS.density
    return { listPct, density }
  } catch {
    return { ...CREDENTIALS_LAYOUT_DEFAULTS }
  }
}

export function readCredentialsLayout(): CredentialsWorkspaceLayout {
  try {
    return parseCredentialsLayout(window.localStorage.getItem(CREDENTIALS_LAYOUT_STORAGE_KEY))
  } catch {
    return { ...CREDENTIALS_LAYOUT_DEFAULTS }
  }
}

export function writeCredentialsLayout(layout: CredentialsWorkspaceLayout) {
  try {
    window.localStorage.setItem(
      CREDENTIALS_LAYOUT_STORAGE_KEY,
      JSON.stringify({ listPct: clampListPct(layout.listPct), density: layout.density }),
    )
  } catch {
    // Geometry/density persistence is a convenience only; resizing still works.
  }
}
