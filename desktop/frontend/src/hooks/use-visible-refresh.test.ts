import { act, renderHook } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { useVisibleRefresh } from "./use-visible-refresh"

function setVisibility(value: DocumentVisibilityState) {
  Object.defineProperty(document, "visibilityState", {
    configurable: true,
    value,
  })
}

describe("useVisibleRefresh", () => {
  beforeEach(() => {
    vi.useFakeTimers()
    setVisibility("visible")
  })

  afterEach(() => {
    setVisibility("visible")
    vi.useRealTimers()
  })

  it("coalesces manual refreshes into one monotonically increasing nonce", () => {
    const { result } = renderHook(() => useVisibleRefresh(1_000))
    expect(result.current[0]).toBe(0)

    act(() => {
      result.current[1]()
      result.current[1]()
    })

    expect(result.current[0]).toBe(2)
  })

  it("ticks only while the document is visible and cleans up on unmount", () => {
    const { result, unmount } = renderHook(() => useVisibleRefresh(1_000))

    act(() => {
      vi.advanceTimersByTime(2_000)
    })
    expect(result.current[0]).toBe(2)

    setVisibility("hidden")
    act(() => {
      vi.advanceTimersByTime(3_000)
    })
    expect(result.current[0]).toBe(2)

    setVisibility("visible")
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"))
    })
    expect(result.current[0]).toBe(3)

    unmount()
    act(() => {
      vi.advanceTimersByTime(3_000)
    })
    expect(result.current[0]).toBe(3)
  })
})
