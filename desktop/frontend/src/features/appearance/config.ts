/**
 * Authoritative appearance configuration for the Kavrix desktop.
 *
 * One versioned shape owns every appearance preference. It is persisted to
 * `localStorage` only — never to the vault — so changing appearance never
 * requires unlocking a vault or touching secrets. Unknown or invalid saved
 * values fall back to safe defaults field-by-field, never by crashing.
 */

export const APPEARANCE_STORAGE_KEY = "kavrix.appearance.v1"
export const APPEARANCE_VERSION = 1

export type AppearanceTheme = "light" | "dark" | "system"
export type AppearancePreset = "dot-matrix" | "minimal" | "terminal"
export type AppearanceAccent = "mono" | "signal-red" | "phosphor-green" | "amber" | "electric-blue"
export type InterfaceFont = "geist-sans" | "inter" | "ibm-plex-sans"
export type DisplayFont = "doto" | "pixelify-sans" | "standard"
export type TechnicalFont = "jetbrains-mono" | "geist-mono" | "ibm-plex-mono"
export type FontSize = "small" | "default" | "large"
export type InterfaceDensity = "compact" | "comfortable" | "spacious"
export type MotionPreference = "full" | "reduced" | "off"

export type AppearanceConfig = {
  version: number
  theme: AppearanceTheme
  preset: AppearancePreset
  accent: AppearanceAccent
  interfaceFont: InterfaceFont
  displayFont: DisplayFont
  technicalFont: TechnicalFont
  fontSize: FontSize
  density: InterfaceDensity
  motion: MotionPreference
}

export const DEFAULT_APPEARANCE: AppearanceConfig = {
  version: APPEARANCE_VERSION,
  theme: "system",
  preset: "dot-matrix",
  accent: "mono",
  interfaceFont: "geist-sans",
  displayFont: "doto",
  technicalFont: "jetbrains-mono",
  fontSize: "default",
  density: "comfortable",
  motion: "full",
}

function isOneOf<T extends string>(value: unknown, allowed: readonly T[]): value is T {
  return typeof value === "string" && (allowed as readonly string[]).includes(value)
}

const THEMES = ["light", "dark", "system"] as const satisfies readonly AppearanceTheme[]
const PRESETS = ["dot-matrix", "minimal", "terminal"] as const satisfies readonly AppearancePreset[]
const ACCENTS = ["mono", "signal-red", "phosphor-green", "amber", "electric-blue"] as const satisfies readonly AppearanceAccent[]
const INTERFACE_FONTS = ["geist-sans", "inter", "ibm-plex-sans"] as const satisfies readonly InterfaceFont[]
const DISPLAY_FONTS = ["doto", "pixelify-sans", "standard"] as const satisfies readonly DisplayFont[]
const TECHNICAL_FONTS = ["jetbrains-mono", "geist-mono", "ibm-plex-mono"] as const satisfies readonly TechnicalFont[]
const FONT_SIZES = ["small", "default", "large"] as const satisfies readonly FontSize[]
const DENSITIES = ["compact", "comfortable", "spacious"] as const satisfies readonly InterfaceDensity[]
const MOTIONS = ["full", "reduced", "off"] as const satisfies readonly MotionPreference[]

type AppearanceRecord = Record<string, unknown>
type AppearanceMigration = (raw: AppearanceRecord) => AppearanceRecord

/**
 * Ordered migrations from a stored version to `APPEARANCE_VERSION`.
 *
 * Version 0 is the pre-versioning shape: unversioned JSON whose field names
 * already match v1, so the migration only stamps the version. Future shape
 * changes add one entry per version and never rewrite old entries.
 */
const MIGRATIONS: Record<number, AppearanceMigration> = {
  0: (raw) => ({ ...raw, version: 1 }),
}

function storedVersion(raw: AppearanceRecord): number {
  return typeof raw.version === "number" && Number.isInteger(raw.version) && raw.version >= 0
    ? raw.version
    : 0
}

/**
 * Migrates a stored record forward to the current shape.
 *
 * A record from a newer app version skips migration but still passes through
 * field-by-field validation: unknown values fall back, known values survive.
 */
export function migrateAppearanceConfig(raw: AppearanceRecord): AppearanceRecord {
  let current = raw
  let version = storedVersion(raw)
  if (version > APPEARANCE_VERSION) return raw
  while (version < APPEARANCE_VERSION) {
    const step = MIGRATIONS[version]
    if (!step) break
    current = step(current)
    version += 1
  }
  return current
}

/**
 * Validates an unknown parsed value into an `AppearanceConfig`.
 * Every field falls back independently so one corrupt field cannot reset
 * the user's other choices.
 */
export function parseAppearanceConfig(raw: unknown): AppearanceConfig {
  if (typeof raw !== "object" || raw === null) return { ...DEFAULT_APPEARANCE }
  const record = migrateAppearanceConfig(raw as AppearanceRecord)
  return {
    version: APPEARANCE_VERSION,
    theme: isOneOf(record.theme, THEMES) ? record.theme : DEFAULT_APPEARANCE.theme,
    preset: isOneOf(record.preset, PRESETS) ? record.preset : DEFAULT_APPEARANCE.preset,
    accent: isOneOf(record.accent, ACCENTS) ? record.accent : DEFAULT_APPEARANCE.accent,
    interfaceFont: isOneOf(record.interfaceFont, INTERFACE_FONTS)
      ? record.interfaceFont
      : DEFAULT_APPEARANCE.interfaceFont,
    displayFont: isOneOf(record.displayFont, DISPLAY_FONTS)
      ? record.displayFont
      : DEFAULT_APPEARANCE.displayFont,
    technicalFont: isOneOf(record.technicalFont, TECHNICAL_FONTS)
      ? record.technicalFont
      : DEFAULT_APPEARANCE.technicalFont,
    fontSize: isOneOf(record.fontSize, FONT_SIZES) ? record.fontSize : DEFAULT_APPEARANCE.fontSize,
    density: isOneOf(record.density, DENSITIES) ? record.density : DEFAULT_APPEARANCE.density,
    motion: isOneOf(record.motion, MOTIONS) ? record.motion : DEFAULT_APPEARANCE.motion,
  }
}

/** Reads the persisted config; any failure yields safe defaults. */
export function loadAppearanceConfig(storage: Pick<Storage, "getItem">): AppearanceConfig {
  try {
    const raw = storage.getItem(APPEARANCE_STORAGE_KEY)
    if (!raw) return { ...DEFAULT_APPEARANCE }
    return parseAppearanceConfig(JSON.parse(raw) as unknown)
  } catch {
    return { ...DEFAULT_APPEARANCE }
  }
}

/** Persists the config; a storage failure only loses it for next session. */
export function saveAppearanceConfig(
  storage: Pick<Storage, "setItem" | "removeItem">,
  config: AppearanceConfig,
): void {
  try {
    storage.setItem(APPEARANCE_STORAGE_KEY, JSON.stringify({ ...config, version: APPEARANCE_VERSION }))
  } catch {
    // Appearance persistence is best-effort by design.
  }
}

export function resetAppearanceConfig(
  storage: Pick<Storage, "setItem" | "removeItem">,
): AppearanceConfig {
  const next = { ...DEFAULT_APPEARANCE }
  saveAppearanceConfig(storage, next)
  return next
}
