import { useCallback, useEffect, useRef, useState } from "react"

export type WorkspaceTransitionPreference = "cinematic" | "minimal" | "off"

/** Maps the authoritative Appearance motion setting to the workspace choreography. */
export function workspaceTransitionPreference(
  motion: "full" | "reduced" | "off",
  osReducedMotion: boolean,
): WorkspaceTransitionPreference {
  if (osReducedMotion || motion === "off") return "off"
  if (motion === "reduced") return "minimal"
  return "cinematic"
}
export type WorkspaceTransitionStage =
  | "disengagement"
  | "scan"
  | "reconstruction"
  | "complete"

const REDUCED_MOTION_QUERY = "(prefers-reduced-motion: reduce)"

/** OS-level reduced-motion preference, watched live. */
export function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(
    () => typeof window !== "undefined" && window.matchMedia(REDUCED_MOTION_QUERY).matches,
  )
  useEffect(() => {
    const media = window.matchMedia(REDUCED_MOTION_QUERY)
    const listener = () => setReduced(media.matches)
    listener()
    media.addEventListener("change", listener)
    return () => media.removeEventListener("change", listener)
  }, [])
  return reduced
}

/**
 * Choreographs the four-stage workspace transition.
 *
 * The commit callback runs once at the scan stage, independently of any data
 * loading. Overlapping requests are ignored while a transition runs, and a
 * safety timer always clears the overlay so the workspace can never stay stuck.
 */
export function useWorkspaceTransition(preference: WorkspaceTransitionPreference) {
  const reducedMotion = usePrefersReducedMotion()
  const [stage, setStage] = useState<WorkspaceTransitionStage | null>(null)
  const [busy, setBusy] = useState(false)
  const timers = useRef<number[]>([])
  const busyRef = useRef(false)
  const committed = useRef(false)

  const finish = useCallback(() => {
    for (const id of timers.current) window.clearTimeout(id)
    timers.current = []
    busyRef.current = false
    committed.current = false
    setStage(null)
    setBusy(false)
  }, [])

  useEffect(
    () => () => {
      for (const id of timers.current) window.clearTimeout(id)
    },
    [],
  )

  const run = useCallback(
    (commit: () => void, opts?: { keyboard?: boolean }) => {
      // Overlap is prevented visually by the single overlay, but a second
      // request must never be dropped: commit it under the running transition.
      if (busyRef.current) {
        commit()
        return
      }
      const effective = reducedMotion ? "off" : preference
      // Keyboard-initiated switches never wait for choreography: the user
      // is operating at input speed and focus/selection must move together.
      // No fade either — the commit itself is the feedback.
      const stagePreference =
        opts?.keyboard ? "off" : effective
      if (stagePreference === "off") {
        commit()
        return
      }
      busyRef.current = true
      setBusy(true)
      committed.current = false
      const commitOnce = () => {
        if (committed.current) return
        committed.current = true
        commit()
      }
      const after = (delay: number, action: () => void) => {
        timers.current.push(window.setTimeout(action, delay))
      }
      if (stagePreference === "minimal") {
        // Minimal is a plain crossfade: no scan stage, so nothing is
        // mid-animation when the overlay tears down at 140ms.
        setStage("disengagement")
        after(140, () => {
          commitOnce()
          finish()
        })
        return
      }
      setStage("disengagement")
      after(90, () => setStage("scan"))
      after(180, commitOnce)
      after(260, () => setStage("reconstruction"))
      after(400, () => setStage("complete"))
      after(480, finish)
      // Safety net for a dropped timer or an interrupted render.
      after(900, () => {
        commitOnce()
        finish()
      })
    },
    [finish, preference, reducedMotion],
  )

  return { stage, busy, run, reducedMotion }
}

/** Purely decorative overlay: no text, no DOM copy, no captured pixels. */
export function WorkspaceTransitionOverlay({ stage }: { stage: WorkspaceTransitionStage | null }) {
  if (!stage) return null
  return (
    <div
      className="kavrix-transition pointer-events-none absolute inset-0 z-(--layer-modal) overflow-hidden"
      data-stage={stage}
      aria-hidden="true"
    >
      <div className="kavrix-transition-wipe absolute inset-0" />
      <div className="kavrix-transition-scanline absolute inset-x-0" />
    </div>
  )
}

