import type { ReactNode } from "react"

import { EntityIcon } from "./EntityIcon"
import { ColorPicker } from "./ColorPicker"
import { IconPicker } from "./IconPicker"

/**
 * Unified icon + color editor for entities that support both (projects,
 * folders). One component owns the pair so every surface offers the same
 * controls and the same live preview: the entity glyph tinted by the
 * color, beside the entity name — exactly how the identity renders in the
 * sidebar and lists.
 *
 * `value` speaks the shared vocabulary: `""`/`undefined` = none for each
 * field. Callers map empties onto their engine contract (omit on create /
 * `clear*` on update).
 */
export function EntityAppearanceEditor({
  icon,
  color,
  entityName,
  disabled,
  iconLabelText = "Icon",
  colorLabelText = "Color",
  onIconChange,
  onColorChange,
}: {
  icon: string
  color: string
  /** Entity name shown in the live preview (falls back to "Untitled"). */
  entityName?: string
  disabled?: boolean
  iconLabelText?: string
  colorLabelText?: string
  onIconChange(icon: string): void
  onColorChange(color: string): void
}) {
  const preview: ReactNode = (
    <span className="inline-flex items-center gap-1.5 text-sm">
      <EntityIcon icon={icon || undefined} color={color || undefined} className="size-4" />
      <span className="max-w-48 truncate font-medium">
        {entityName?.trim() || "Untitled"}
      </span>
    </span>
  )

  return (
    <div className="grid gap-3">
      <div className="grid gap-1.5">
        <span className="text-sm font-medium">{iconLabelText}</span>
        <IconPicker
          value={icon}
          disabled={disabled}
          ariaLabel={iconLabelText}
          onChange={onIconChange}
        />
      </div>
      <div className="grid gap-1.5">
        <span className="text-sm font-medium">{colorLabelText}</span>
        <ColorPicker
          value={color}
          disabled={disabled}
          ariaLabel={colorLabelText}
          showPreview
          preview={preview}
          onChange={onColorChange}
        />
      </div>
    </div>
  )
}
