import { useEffect, useRef } from "react"

/**
 * Invokes `onChange` when the window resizes, loses focus, or becomes hidden.
 * Revealed secrets use this to re-mask themselves so plaintext never survives
 * a layout or focus change. The callback may be inline: the hook keeps the
 * latest one in a ref and subscribes once.
 */
export function useClearOnWindowChange(onChange: () => void) {
  const callback = useRef(onChange)

  useEffect(() => {
    callback.current = onChange
  }, [onChange])

  useEffect(() => {
    const handler = () => callback.current()
    window.addEventListener("resize", handler)
    window.addEventListener("blur", handler)
    document.addEventListener("visibilitychange", handler)
    return () => {
      window.removeEventListener("resize", handler)
      window.removeEventListener("blur", handler)
      document.removeEventListener("visibilitychange", handler)
    }
  }, [])
}
