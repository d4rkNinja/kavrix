/** Minimum time the startup splash stays visible, so the brand beat never flashes. */
export const SPLASH_MIN_MS = 900
/** Exit fade length, subtracted from the minimum to schedule the fade. */
export const SPLASH_EXIT_MS = 180

/**
 * Delay pair for the startup splash: when the exit fade starts and when the
 * next phase may replace the splash. Pure so the timing is testable.
 */
export function splashDelays(elapsed: number): { exit: number; phase: number } {
  const remaining = Math.max(0, SPLASH_MIN_MS - elapsed)
  return { exit: Math.max(0, remaining - SPLASH_EXIT_MS), phase: remaining }
}
