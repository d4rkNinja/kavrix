import { beforeEach, describe, expect, it } from "vitest"

import {
  CREDENTIALS_LAYOUT_KEY,
  moveWidget,
  parseDashboardLayout,
  readDashboardLayout,
  writeDashboardLayout,
} from "./customization"

const DEFAULTS = ["access", "health", "sources"]

describe("dashboard customization persistence", () => {
  beforeEach(() => {
    localStorage.clear()
  })

  it("falls back to defaults for missing or malformed storage", () => {
    expect(parseDashboardLayout(null, DEFAULTS)).toEqual({
      hidden: [],
      order: DEFAULTS,
      defaultRange: "7d",
    })
    expect(parseDashboardLayout("not-json", DEFAULTS).order).toEqual(DEFAULTS)
    expect(parseDashboardLayout('{"hidden":"nope","order":42}', DEFAULTS).order).toEqual(DEFAULTS)
  })

  it("drops unknown widget ids and appends missing defaults", () => {
    const layout = parseDashboardLayout(
      JSON.stringify({
        hidden: ["sources", "ghost"],
        order: ["sources", "ghost", "access"],
        defaultRange: "30d",
      }),
      DEFAULTS,
    )
    expect(layout.hidden).toEqual(["sources"])
    expect(layout.order).toEqual(["sources", "access", "health"])
    expect(layout.defaultRange).toBe("30d")
  })

  it("rejects unknown ranges and keeps the safe default", () => {
    const layout = parseDashboardLayout(JSON.stringify({ defaultRange: "year" }), DEFAULTS)
    expect(layout.defaultRange).toBe("7d")
  })

  it("round-trips through localStorage", () => {
    writeDashboardLayout(CREDENTIALS_LAYOUT_KEY, {
      hidden: ["health"],
      order: ["health", "access", "sources"],
      defaultRange: "90d",
    })
    const restored = readDashboardLayout(CREDENTIALS_LAYOUT_KEY, DEFAULTS)
    expect(restored.hidden).toEqual(["health"])
    expect(restored.order).toEqual(["health", "access", "sources"])
    expect(restored.defaultRange).toBe("90d")
  })

  it("moves widgets without mutating the input and clamps at edges", () => {
    const order = ["a", "b", "c"]
    expect(moveWidget(order, "b", -1)).toEqual(["b", "a", "c"])
    expect(moveWidget(order, "b", 1)).toEqual(["a", "c", "b"])
    expect(moveWidget(order, "a", -1)).toEqual(order)
    expect(moveWidget(order, "c", 1)).toEqual(order)
    expect(moveWidget(order, "missing", 1)).toEqual(order)
    expect(order).toEqual(["a", "b", "c"])
  })
})
