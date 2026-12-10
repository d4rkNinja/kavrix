/**
 * Shared color vocabulary for every entity color surface (tags, projects,
 * folders). Colors are presentation only: the Rust engine stores them as an
 * opaque optional string of at most 64 bytes with no format validation, so
 * this module curates a palette for the desktop UI without tightening the
 * stored contract. Any legacy value (hex, CSS name, or arbitrary text) keeps
 * rendering through the fallbacks here instead of being dropped or rewritten.
 *
 * The empty string is the shared "no color" sentinel already spoken by the
 * tag flows: it maps to omitting `color` on create and to the `clearColor`
 * patch on update. Custom values typed in the advanced picker are normalized
 * to lowercase `#rrggbb` before they are stored.
 */

/** One curated palette entry: a `#rrggbb` value and its accessible name. */
export interface ColorOption {
  value: string
  label: string
}

/**
 * The curated system palette (12 colors). Order groups hues so neighboring
 * swatches stay distinguishable in both light and dark themes.
 */
export const COLOR_PALETTE: ColorOption[] = [
  { value: "#ef4444", label: "Red" },
  { value: "#f97316", label: "Orange" },
  { value: "#eab308", label: "Yellow" },
  { value: "#22c55e", label: "Green" },
  { value: "#06b6d4", label: "Cyan" },
  { value: "#3b82f6", label: "Blue" },
  { value: "#8b5cf6", label: "Violet" },
  { value: "#ec4899", label: "Pink" },
  { value: "#64748b", label: "Slate" },
  { value: "#78716c", label: "Stone" },
  { value: "#a16207", label: "Amber dark" },
  { value: "#0f766e", label: "Teal dark" },
]

const PALETTE_LABELS = new Map(COLOR_PALETTE.map((option) => [option.value, option.label]))

/** True when `value` is one of the curated palette hexes (case-insensitive). */
export function isPaletteColor(value: string): boolean {
  return PALETTE_LABELS.has(value.toLowerCase())
}

/**
 * Human-readable name for any stored color value, usable anywhere a raw
 * value would leak into the UI. "" (and undefined) means no color; palette
 * hexes get their curated name; any other `#rrggbb` is "Custom color"; any
 * remaining legacy text is also "Custom color" rather than the raw string.
 */
export function colorLabel(value: string | undefined | null): string {
  if (!value) return "No color"
  return PALETTE_LABELS.get(value.toLowerCase()) ?? "Custom color"
}

const HEX_PATTERN = /^#?[0-9a-fA-F]{6}$/

/** True when `value` parses as a `#rrggbb` hex color (the `#` is optional). */
export function isHexColor(value: string): boolean {
  return HEX_PATTERN.test(value.trim())
}

/**
 * Normalize a user-entered hex color to lowercase `#rrggbb`, accepting an
 * optional leading `#`. Returns `null` for anything that is not exactly six
 * hex digits — the advanced picker surfaces that as a validation message
 * instead of storing garbage the engine would happily persist.
 */
export function normalizeHexColor(value: string): string | null {
  const trimmed = value.trim()
  if (!HEX_PATTERN.test(trimmed)) return null
  const digits = trimmed.startsWith("#") ? trimmed.slice(1) : trimmed
  return `#${digits.toLowerCase()}`
}

/**
 * Ordered swatch options for a color selector: the current value first when
 * it is a legacy off-palette value (so it stays visible and selectable
 * instead of vanishing), then the full curated palette. The no-color
 * sentinel is rendered separately by the picker, never as a swatch.
 */
export function colorOptions(current: string | undefined | null): string[] {
  const palette = COLOR_PALETTE.map((option) => option.value)
  if (current && !isPaletteColor(current) && !palette.includes(current)) {
    return [current, ...palette]
  }
  return palette
}

/**
 * The stored value to strip CSS custom-property injection risk from: only
 * values that are safe to interpolate into a style are returned for the
 * `--*-color` custom property. Palette hexes and normalized `#rrggbb`
 * values pass; legacy CSS color names (e.g. "brand-blue" is not one, but
 * "red" is a real CSS color) pass only when they are plain alphabetic
 * words, because anything containing punctuation could carry `()` or `;`
 * payloads into a stylesheet. Render sites fall back to the default token
 * color when this returns null.
 */
export function safeCssColor(value: string | undefined | null): string | null {
  if (!value) return null
  const trimmed = value.trim()
  if (!trimmed) return null
  if (isHexColor(trimmed)) return normalizeHexColor(trimmed)
  if (/^[a-zA-Z]+$/.test(trimmed)) return trimmed.toLowerCase()
  return null
}

function channel(value: number): number {
  const normalized = value / 255
  return normalized <= 0.03928 ? normalized / 12.92 : ((normalized + 0.055) / 1.055) ** 2.4
}

function luminance(hex: string): number {
  const normalized = normalizeHexColor(hex)
  if (!normalized) return 0
  const digits = normalized.slice(1)
  const red = channel(parseInt(digits.slice(0, 2), 16))
  const green = channel(parseInt(digits.slice(2, 4), 16))
  const blue = channel(parseInt(digits.slice(4, 6), 16))
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue
}

function contrast(first: string, second: string): number {
  const one = luminance(first)
  const two = luminance(second)
  return (Math.max(one, two) + 0.05) / (Math.min(one, two) + 0.05)
}

/**
 * Higher-contrast foreground (`#171717` or `#ffffff`) for text rendered on a
 * solid color surface. Non-hex legacy values fall back to white, matching
 * the previous tag-badge behavior for values outside `#rrggbb`.
 */
export function badgeForeground(color: string): string {
  const dark = "#171717"
  const light = "#ffffff"
  if (!normalizeHexColor(color)) return light
  return contrast(color, dark) >= contrast(color, light) ? dark : light
}
