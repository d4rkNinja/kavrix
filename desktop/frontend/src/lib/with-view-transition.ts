/**
 * Runs a synchronous DOM update inside the browser's View Transitions API
 * when it is available and motion is allowed. The optional direction is
 * exposed on the root element only for the duration of the transition so CSS
 * can pick a direction-specific animation.
 */
let activeTransitions = 0

export function withViewTransition(
  update: () => void,
  direction?: "forward" | "back",
): void {
  const root = document.documentElement
  const reduceMotion = window.matchMedia(
    "(prefers-reduced-motion: reduce)",
  ).matches
  // The in-app motion setting is the declared authority (AS-017): reduced/off
  // skips the view transition entirely, mirroring workspaceTransitionPreference.
  const motionSetting = root.dataset.motion
  if (
    reduceMotion ||
    motionSetting === "reduced" ||
    motionSetting === "off" ||
    typeof document.startViewTransition !== "function"
  ) {
    update()
    return
  }
  if (direction) {
    root.dataset.viewTransitionDirection = direction
  }
  // A second switch requested mid-transition must still commit (data never
  // waits on choreography), but a nested startViewTransition is skipped by
  // the browser with a jump — commit plainly instead.
  if (root.dataset.viewTransitionDirection && activeTransitions > 0) {
    update()
    delete root.dataset.viewTransitionDirection
    return
  }
  const transition = document.startViewTransition(update)
  activeTransitions += 1
  void transition.finished.finally(() => {
    activeTransitions -= 1
  })
  void transition.finished.finally(() => {
    delete root.dataset.viewTransitionDirection
  })
}
