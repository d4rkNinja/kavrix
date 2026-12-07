/**
 * Runs a synchronous DOM update inside the browser's View Transitions API
 * when it is available and motion is allowed. The optional direction is
 * exposed on the root element only for the duration of the transition so CSS
 * can pick a direction-specific animation.
 */
export function withViewTransition(
  update: () => void,
  direction?: "forward" | "back",
): void {
  const root = document.documentElement
  const reduceMotion = window.matchMedia(
    "(prefers-reduced-motion: reduce)",
  ).matches
  if (reduceMotion || typeof document.startViewTransition !== "function") {
    update()
    return
  }
  if (direction) {
    root.dataset.viewTransitionDirection = direction
  }
  const transition = document.startViewTransition(update)
  void transition.finished.finally(() => {
    delete root.dataset.viewTransitionDirection
  })
}
