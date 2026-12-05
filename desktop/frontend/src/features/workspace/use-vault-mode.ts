import { useCallback, useState } from "react"

export type VaultMode = "credentials" | "projects"

/**
 * Presentation-only vault workspace mode state.
 *
 * Switching never changes the unlocked profile or vault: it only chooses which
 * workspace panel is mounted. When the current panel reports unsaved changes,
 * the switch is parked in `pendingMode` until the user confirms discarding.
 */
export function useVaultMode(initial: VaultMode = "credentials") {
  const [mode, setMode] = useState<VaultMode>(initial)
  const [pendingMode, setPendingMode] = useState<VaultMode | null>(null)

  const requestMode = useCallback(
    (next: VaultMode, dirty: boolean): boolean => {
      if (next === mode) return true
      if (dirty) {
        setPendingMode(next)
        return false
      }
      setMode(next)
      return true
    },
    [mode],
  )

  const confirmSwitch = useCallback(() => {
    setMode((current) => (pendingMode && pendingMode !== current ? pendingMode : current))
    setPendingMode(null)
  }, [pendingMode])

  const cancelSwitch = useCallback(() => setPendingMode(null), [])

  return { mode, pendingMode, requestMode, confirmSwitch, cancelSwitch }
}
