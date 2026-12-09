import { useCallback, useState } from "react"

export type VaultMode = "credentials" | "projects"

/**
 * Presentation-only vault workspace mode state.
 *
 * Switching never changes the unlocked profile or vault: it only chooses which
 * workspace panel is mounted. When the current panel reports unsaved changes,
 * the switch is parked in `pendingMode` until the user confirms discarding.
 * Every switch commits immediately; the incoming panel's short fade lives in
 * the remounted panel wrapper (see `mode-switch.tsx`), never in this hook,
 * so state can never wait on choreography.
 */
export function useVaultMode(initial: VaultMode = "credentials") {
  const [mode, setMode] = useState<VaultMode>(initial)
  const [pendingMode, setPendingMode] = useState<VaultMode | null>(null)

  const commitMode = useCallback((next: VaultMode) => {
    setMode(next)
    setPendingMode(null)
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
