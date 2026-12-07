import type { CSSProperties, ReactNode } from "react"

import { Badge } from "@/components/ui/badge"
import { cn } from "@/lib/utils"
import type { TagDetails } from "../contracts"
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
  return (
    <Badge
      variant={tag.color ? "tag" : selected ? "default" : "outline"}
      className={cn(selected ? "ring-2 ring-ring" : null, className)}
      style={
        tag.color
          ? ({
              "--tag-badge-bg": tag.color,
              "--tag-badge-fg": tagBadgeForeground(tag.color),
            } as CSSProperties)
          : undefined
      }
    >
      {children ?? tag.name}
    </Badge>
  )
}
