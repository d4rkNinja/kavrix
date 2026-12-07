import { act, renderHook } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { useWorkspaceTransition, workspaceTransitionPreference } from "./workspace-transition"

function stubReducedMotion(reduced: boolean) {
  vi.spyOn(window, "matchMedia").mockImplementation(
    (query: string) =>
      ({
        matches: reduced && query === "(prefers-reduced-motion: reduce)",
        media: query,
        onchange: null,
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        addListener: vi.fn(),
        removeListener: vi.fn(),
        dispatchEvent: vi.fn(),
      }) as unknown as MediaQueryList,
  )
}

describe("workspace transition", () => {
  it("maps appearance motion to full, reduced, and off choreography", () => {
    expect(workspaceTransitionPreference("full", false)).toBe("cinematic")
    expect(workspaceTransitionPreference("reduced", false)).toBe("minimal")
    expect(workspaceTransitionPreference("off", false)).toBe("off")
    expect(workspaceTransitionPreference("full", true)).toBe("off")
  })

  beforeEach(() => {
    vi.useFakeTimers()
    localStorage.clear()
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it("commits immediately when the preference is off", () => {
    stubReducedMotion(false)
    const commit = vi.fn()
    const { result } = renderHook(() => useWorkspaceTransition("off"))
    act(() => result.current.run(commit))
    expect(commit).toHaveBeenCalledTimes(1)
    expect(result.current.stage).toBeNull()
    expect(result.current.busy).toBe(false)
  })

  it("commits immediately under reduced motion even when cinematic is selected", () => {
    stubReducedMotion(true)
    const commit = vi.fn()
    const { result } = renderHook(() => useWorkspaceTransition("cinematic"))
    act(() => result.current.run(commit))
    expect(commit).toHaveBeenCalledTimes(1)
    expect(result.current.reducedMotion).toBe(true)
  })

  it("choreographs the cinematic stages and commits exactly once", () => {
    stubReducedMotion(false)
    const commit = vi.fn()
    const { result } = renderHook(() => useWorkspaceTransition("cinematic"))
    act(() => result.current.run(commit))
    expect(result.current.stage).toBe("disengagement")
    expect(commit).not.toHaveBeenCalled()
    act(() => vi.advanceTimersByTime(190))
    expect(commit).toHaveBeenCalledTimes(1)
    act(() => vi.advanceTimersByTime(300))
    expect(result.current.stage).toBeNull()
    expect(result.current.busy).toBe(false)
    act(() => vi.advanceTimersByTime(1000))
    expect(commit).toHaveBeenCalledTimes(1)
  })

  it("never drops an overlapping request", () => {
    stubReducedMotion(false)
    const first = vi.fn()
    const second = vi.fn()
    const { result } = renderHook(() => useWorkspaceTransition("cinematic"))
    act(() => result.current.run(first))
    act(() => result.current.run(second))
    expect(second).toHaveBeenCalledTimes(1)
    act(() => vi.advanceTimersByTime(500))
    expect(first).toHaveBeenCalledTimes(1)
  })

  it("clears pending timers on unmount", () => {
    stubReducedMotion(false)
    const commit = vi.fn()
    const { result, unmount } = renderHook(() => useWorkspaceTransition("cinematic"))
    act(() => result.current.run(commit))
    unmount()
    act(() => vi.advanceTimersByTime(1000))
    expect(commit).not.toHaveBeenCalled()
  })
})
