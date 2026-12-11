import { EntityAppearancePreview } from "./EntityAppearancePreview"
import { ColorPicker } from "./ColorPicker"
import { IconPicker } from "./IconPicker"

/**
 * Unified icon + color selector for entities that support both identity
 * fields. This is the single implementation behind project and folder
 * appearance editing; feature code must not assemble private icon/color
 * variants. Values use the shared vocabulary: `""` means no icon/color and
 * callers map that onto their engine contract.
 */
export function IconColorPicker({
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
  /** Entity name shown in the live preview. */
  entityName?: string
  disabled?: boolean
  iconLabelText?: string
  colorLabelText?: string
  onIconChange(icon: string): void
  onColorChange(color: string): void
}) {
  const preview = (
    <EntityAppearancePreview icon={icon || undefined} color={color || undefined} name={entityName} />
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
