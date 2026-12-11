import { cn } from "@/lib/utils"
import { EntityIcon } from "./EntityIcon"

/**
 * Shared entity identity preview: the exact glyph-plus-color-plus-name
 * composition used by sidebars and inventory rows. Pickers render this live
 * so users never have to infer how an identifier or hex value will look.
 */
export function EntityAppearancePreview({
  icon,
  color,
  name,
  className,
}: {
  icon?: string | null
  color?: string | null
  /** Entity display name; empty values preview as an untitled entity. */
  name?: string
  className?: string
}) {
  return (
    <span className={cn("inline-flex min-w-0 items-center gap-1.5 text-sm", className)}>
      <EntityIcon icon={icon} color={color} className="size-4" />
      <span className="max-w-48 truncate font-medium">{name?.trim() || "Untitled"}</span>
    </span>
  )
}
