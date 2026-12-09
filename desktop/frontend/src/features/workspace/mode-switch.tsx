import type { ReactNode } from "react"

import { cn } from "@/lib/utils"

/**
 * The one workspace-switch animation: a short opacity fade on the incoming
 * panel. It conveys that the whole workspace swapped (same product, other
 * context) without sliding, staging, or covering the content.
 *
 * Render it with a `key` tied to the committed mode (see App.tsx) so React
 * remounts it on every commit and the fade replays. Keys are the whole
 * mechanism: a second switch mid-fade remounts again, restarting from the
 * fade's entry state — no jump, no dropped request, no timer to clear.
 *
 * Keyboard-initiated switches skip the fade entirely (their commits land
 * with zero animation), and reduced/off motion removes it via the
 * `data-motion` kill rules in index.css plus the `motion-reduce` guard
 * below. Opacity only: it can never shift layout.
 */
export function ModeSwitchPanel({
  animated,
  children,
  className,
}: {
  /** False for keyboard-initiated switches so focus and content commit together. */
  animated: boolean
  children: ReactNode
  className?: string
}) {
  return (
    <div
      className={cn(
        animated &&
          "mode-switch-enter motion-reduce:animate-none",
        className,
      )}
    >
      {children}
    </div>
  )
}
