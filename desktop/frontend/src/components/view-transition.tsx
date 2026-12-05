import type { ReactNode } from "react"

import { cn } from "@/lib/utils"

/**
 * AS-017 feedback-only entrance for a screen or panel swap.
 *
 * Render it with a `key` tied to the swapped view so React remounts the
 * wrapper and the short fade replays. It animates opacity only (never layout
 * or data rows) and is removed entirely under `prefers-reduced-motion`.
 */
export function ViewTransition({
  children,
  className,
}: {
  children: ReactNode
  className?: string
}) {
  return (
    <div
      className={cn(
        "motion-safe:animate-in motion-safe:fade-in-0 motion-safe:duration-200 motion-reduce:animate-none",
        className,
      )}
    >
      {children}
    </div>
  )
}
