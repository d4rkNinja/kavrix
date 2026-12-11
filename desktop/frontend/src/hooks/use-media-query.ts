import { useEffect, useRef, useState, type RefObject } from "react"

/** Tracks a CSS media query, defaulting to `false` until the first effect runs. */
export function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState(false)

  useEffect(() => {
    const mediaQuery = window.matchMedia(query)
    const update = () => setMatches(mediaQuery.matches)
    update()
    mediaQuery.addEventListener("change", update)
    return () => mediaQuery.removeEventListener("change", update)
  }, [query])

  return matches
}

/**
 * Container-width variant of useMediaQuery: measures an element's own
 * width via ResizeObserver instead of the window. Master-detail splits
 * must key off the available workspace width, which changes when the
 * sidebar is resized or collapsed -- a viewport media query cannot see
 * that. Use with a ref on the workspace container (the shell's
 * @container panel, or a local wrapper).
 */
export function useContainerMinWidth(
  ref: RefObject<HTMLElement | null>,
  minWidthPx: number,
): boolean {
  const [matches, setMatches] = useState(false)
  const last = useRef(false)

  useEffect(() => {
    const element = ref.current
    if (!element) return
    const measure = () => {
      const next = element.getBoundingClientRect().width >= minWidthPx
      if (next !== last.current) {
        last.current = next
        setMatches(next)
      }
    }
    measure()
    if (typeof ResizeObserver === "undefined") return
    const observer = new ResizeObserver(measure)
    observer.observe(element)
    return () => observer.disconnect()
  }, [ref, minWidthPx])

  return matches
}
