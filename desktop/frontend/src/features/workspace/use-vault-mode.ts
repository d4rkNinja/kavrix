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
 * Pointer-initiated switches commit through the View Transitions API so the
 * whole workspace swaps as one directional animation. Keyboard-initiated
 * switches commit immediately: the user is already operating at input speed,
 * and focus must never land on a tab whose panel has not committed yet.
 */
export function useVaultMode(initial: VaultMode = "credentials") {
  const [mode, setMode] = useState<VaultMode>(initial)
  const [pendingMode, setPendingMode] = useState<VaultMode | null>(null)

  const commitMode = useCallback((next: VaultMode, animated = true) => {
    const apply = () =>
      flushSync(() => {
        setMode(next)
        setPendingMode(null)
      })
    if (animated) {
      withViewTransition(apply, next === "projects" ? "forward" : "back")
    } else {
      apply()
    }
  }, [])

  const requestMode = useCallback(
    (next: VaultMode, dirty: boolean, animated = true): boolean => {
      if (next === mode) return true
      if (dirty) {
        setPendingMode(next)
        return false
      }
      commitMode(next, animated)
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
