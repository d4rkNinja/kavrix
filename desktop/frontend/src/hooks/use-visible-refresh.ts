import { useCallback, useEffect, useState } from "react"

/**
 * Coalesces manual and automatic data refreshes behind one nonce. Automatic
 * refreshes run only while the window is visible, so background desktops do
 * not keep vault analytics and usage IPC traffic alive merely because a view
 * was left open. Becoming visible triggers one catch-up refresh immediately.
 */
export function useVisibleRefresh(intervalMs = 30_000) {
  const [nonce, setNonce] = useState(0)
  const requestRefresh = useCallback(() => {
    setNonce((current) => current + 1)
  }, [])

  useEffect(() => {
    const refreshIfVisible = () => {
      if (document.visibilityState === "visible") requestRefresh()
    }
    const interval = window.setInterval(refreshIfVisible, intervalMs)
    document.addEventListener("visibilitychange", refreshIfVisible)
    return () => {
      window.clearInterval(interval)
      document.removeEventListener("visibilitychange", refreshIfVisible)
    }
  }, [intervalMs, requestRefresh])

  return [nonce, requestRefresh] as const
}
