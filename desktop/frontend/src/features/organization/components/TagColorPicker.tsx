import type { ReactNode } from "react"

import { ColorPicker } from "@/components/pickers"
import { TagBadge } from "./TagBadge"

/**
 * Tag-scoped color selector. This is now a thin specialization of the
 * shared system `ColorPicker` (which owns the palette, labels, keyboard
 * navigation, advanced custom-hex entry, and reset): it keeps the tag
 * vocabulary (`""` = no color, palette hexes, and any legacy off-palette
 * stored value) and renders the live `TagBadge` preview the tag editor
 * promises. Callers map `""` onto the engine contract: omit on create /
 * `clearColor` on update.
 */
export function TagColorPicker({
  value,
  previewName,
  disabled,
  onChange,
}: {
  value: string
  /** Tag name shown in the live preview chip. */
  previewName?: string
  disabled?: boolean
  onChange(color: string): void
}) {
  const preview: ReactNode = (
    <TagBadge tag={{ name: previewName?.trim() || "tag name", color: value || undefined }}>
      {previewName?.trim() || "tag name"}
    </TagBadge>
  )
  return (
    <ColorPicker
      value={value}
      ariaLabel="Tag color"
      disabled={disabled}
      showPreview
      preview={preview}
      onChange={onChange}
    />
  )
}
