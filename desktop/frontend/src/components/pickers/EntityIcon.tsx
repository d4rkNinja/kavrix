import type { CSSProperties } from "react"

import { cn } from "@/lib/utils"
import { resolveEntityIcon } from "./icon-catalog"
import { safeCssColor } from "./color-palette"

/**
 * Entity identity glyph: the catalog icon for a stored identifier, tinted
 * by the stored color when it is a safe CSS color value. Legacy free-text
 * icon values (anything outside the curated catalog) render the default
 * folder glyph — never the raw string — and legacy color values render the
 * default foreground tint. This is the one place project/folder icons
 * render, so every surface (sidebar, lists, previews) stays identical.
 */
export function EntityIcon({
  icon,
  color,
  className,
  label,
}: {
  /** Stored icon identifier (catalog id or legacy free text). */
  icon?: string | null
  /** Stored color value (palette hex, custom hex, or legacy text). */
  color?: string | null
  className?: string
  /** Accessible name; omit for decorative use beside a visible name. */
  label?: string
}) {
  const Glyph = resolveEntityIcon(icon)
  const tint = safeCssColor(color)
  return (
    <Glyph
      aria-hidden={label ? undefined : "true"}
      aria-label={label}
      role={label ? "img" : undefined}
      className={cn("shrink-0", tint && "text-(--entity-color)", className)}
      style={tint ? ({ "--entity-color": tint } as CSSProperties) : undefined}
    />
  )
}
