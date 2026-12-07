import { afterEach, describe, expect, it, vi } from "vitest"

import { withViewTransition } from "./with-view-transition"

const originalStartViewTransition = document.startViewTransition

function stubStartViewTransition(
  implementation: typeof document.startViewTransition,
): void {
  Object.defineProperty(document, "startViewTransition", {
    configurable: true,
    writable: true,
    value: implementation,
  })
}

afterEach(() => {
  Object.defineProperty(document, "startViewTransition", {
    configurable: true,
    writable: true,
    value: originalStartViewTransition,
  })
  delete document.documentElement.dataset.viewTransitionDirection
  vi.restoreAllMocks()
})

describe("withViewTransition", () => {
  it("runs the update directly when the browser has no View Transitions API", () => {
    const update = vi.fn()
    withViewTransition(update, "forward")
    expect(update).toHaveBeenCalledTimes(1)
    expect(
      document.documentElement.dataset.viewTransitionDirection,
    ).toBeUndefined()
  })

  it("captures the update and exposes the direction until it finishes", async () => {
    let finish: () => void = () => {}
    const finished = new Promise<void>((resolve) => {
      finish = resolve
    })
    let captured: (() => void) | undefined
    stubStartViewTransition(
      vi.fn((callback?: unknown) => {
        captured = callback as (() => void) | undefined
        return { finished } as ViewTransition
      }) as unknown as typeof document.startViewTransition,
    )
    const update = vi.fn()
    withViewTransition(update, "back")
    expect(document.documentElement.dataset.viewTransitionDirection).toBe("back")
    expect(update).not.toHaveBeenCalled()
    captured?.()
    expect(update).toHaveBeenCalledTimes(1)
    finish()
    await finished
    await Promise.resolve()
    expect(
      document.documentElement.dataset.viewTransitionDirection,
    ).toBeUndefined()
  })

  it("skips the transition when reduced motion is requested", () => {
    const start = vi.fn(() => ({ finished: Promise.resolve() }) as ViewTransition)
    stubStartViewTransition(start as unknown as typeof document.startViewTransition)
    vi.spyOn(window, "matchMedia").mockImplementation(
      (query: string) =>
        ({
          matches: query.includes("prefers-reduced-motion"),
          media: query,
          onchange: null,
          addListener: () => {},
          removeListener: () => {},
          addEventListener: () => {},
          removeEventListener: () => {},
          dispatchEvent: () => false,
        }) as MediaQueryList,
    )
    const update = vi.fn()
    withViewTransition(update, "forward")
    expect(update).toHaveBeenCalledTimes(1)
    expect(start).not.toHaveBeenCalled()
  })
})
