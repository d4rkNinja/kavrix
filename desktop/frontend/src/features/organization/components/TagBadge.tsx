import type { CSSProperties, ReactNode } from "react"

import { Badge } from "@/components/ui/badge"
import { cn } from "@/lib/utils"
import type { TagDetails } from "../contracts"
import { safeCssColor } from "@/components/pickers"
import { tagBadgeForeground } from "../tag-color"

/** Managed-tag badge whose entire surface uses the authoritative tag color. */
export function TagBadge({
  tag,
  selected = false,
  className,
  children,
}: {
  tag: Pick<TagDetails, "name" | "color">
  selected?: boolean
  className?: string
  children?: ReactNode
}) {
  const surfaceColor = safeCssColor(tag.color)
  return (
    <Badge
      variant={surfaceColor ? "tag" : selected ? "default" : "outline"}
      className={cn(selected ? "ring-2 ring-ring" : null, className)}
      style={
        surfaceColor
          ? ({
              "--tag-badge-bg": surfaceColor,
              "--tag-badge-fg": tagBadgeForeground(surfaceColor),
            } as CSSProperties)
          : undefined
      }
    >
      {children ?? tag.name}
    </Badge>
  )
}
