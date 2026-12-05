import { act, renderHook } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

import { useClearOnWindowChange } from "./use-clear-on-window-change"

describe("useClearOnWindowChange", () => {
  it("invokes the latest callback on resize, blur, and visibility change", () => {
    const first = vi.fn()
    const second = vi.fn()
    const { rerender } = renderHook(({ callback }) => useClearOnWindowChange(callback), {
      initialProps: { callback: first },
    })
    rerender({ callback: second })

    act(() => {
      window.dispatchEvent(new Event("resize"))
    })
    act(() => {
      window.dispatchEvent(new Event("blur"))
    })
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"))
    })

    expect(first).not.toHaveBeenCalled()
    expect(second).toHaveBeenCalledTimes(3)
  })

  it("unsubscribes on unmount", () => {
    const callback = vi.fn()
    const { unmount } = renderHook(() => useClearOnWindowChange(callback))
    unmount()

    act(() => {
      window.dispatchEvent(new Event("resize"))
    })

    expect(callback).not.toHaveBeenCalled()
  })
})
