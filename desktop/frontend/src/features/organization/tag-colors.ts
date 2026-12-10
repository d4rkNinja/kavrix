/**
 * Tag color vocabulary, re-exported from the shared system palette so tag
 * surfaces and every other entity surface speak exactly one color
 * language. Tags keep their historical names (`TAG_COLORS`,
 * `tagColorLabel`, …) as thin aliases over `@/components/pickers`; the
 * palette itself lives there and must not be duplicated per feature.
 *
 * Tag colors are presentation only — the engine stores them as an opaque
 * optional string and they play no part in encryption or authorization.
 * The empty string remains the "no color" sentinel: it maps to omitting
 * `color` on create and to `clearColor` on update. Legacy stored values
 * outside the palette keep rendering through `colorLabel`'s fallback.
 */
import { COLOR_PALETTE, colorLabel, isPaletteColor } from "@/components/pickers"

/** Approved tag color palette; first entry is the no-color sentinel. */
export const TAG_COLORS = [
  "",
  ...COLOR_PALETTE.map((option) => option.value),
] as const

/** Human-readable name for a stored tag color, usable anywhere a raw value would leak. */
export function tagColorLabel(color: string | undefined): string {
  return colorLabel(color)
}

export function isTagPaletteColor(color: string): boolean {
  return color === "" || isPaletteColor(color)
}

/**
 * Ordered options for a color selector: the no-color sentinel first, then
 * the palette in order, with any legacy off-palette value appended so it
 * stays visible and selectable rather than vanishing from the UI.
 */
export function tagColorOptions(current: string | undefined): string[] {
  const options: string[] = [...TAG_COLORS]
  if (current && !isTagPaletteColor(current)) options.push(current)
  return options
}
