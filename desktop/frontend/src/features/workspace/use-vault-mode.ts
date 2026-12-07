import { useCallback, useState } from "react"
import { flushSync } from "react-dom"

import { withViewTransition } from "@/lib/with-view-transition"

export type VaultMode = "credentials" | "projects"

/**
 * Presentation-only vault workspace mode state.
 *
 * Switching never changes the unlocked profile or vault: it only chooses which
 * workspace panel is mounted. When the current panel reports unsaved changes,
 * the switch is parked in `pendingMode` until the user confirms discarding.
 * Committed switches run through the View Transitions API so the whole
 * workspace swaps as one directional animation.
 */
export function useVaultMode(initial: VaultMode = "credentials") {
  const [mode, setMode] = useState<VaultMode>(initial)
  const [pendingMode, setPendingMode] = useState<VaultMode | null>(null)

  const commitMode = useCallback((next: VaultMode) => {
    withViewTransition(
      () =>
        flushSync(() => {
          setMode(next)
          setPendingMode(null)
        }),
      next === "projects" ? "forward" : "back",
    )
  }, [])

  const requestMode = useCallback(
    (next: VaultMode, dirty: boolean): boolean => {
      if (next === mode) return true
      if (dirty) {
        setPendingMode(next)
        return false
      }
      commitMode(next)
      return true
    },
    [commitMode, mode],
  )

  const confirmSwitch = useCallback(() => {
    if (pendingMode && pendingMode !== mode) {
      commitMode(pendingMode)
    } else {
      setPendingMode(null)
    }
  }, [commitMode, mode, pendingMode])

  const cancelSwitch = useCallback(() => setPendingMode(null), [])

  return { mode, pendingMode, requestMode, confirmSwitch, cancelSwitch }
}
