import { describe, expect, it } from "vitest"
import { rangeRequest } from "./DashboardFilters"

const NOW = new Date("2026-03-15T12:00:00.000Z").getTime()
const DAY = 86_400_000

describe("dashboard range mapping", () => {
  it("maps presets to bounded requests", () => {
    expect(rangeRequest("7d", null, NOW)).toMatchObject({ bucket: "day" })
    expect(rangeRequest("24h", null, NOW)).toMatchObject({ bucket: "hour" })
    expect(rangeRequest("90d", null, NOW)).toMatchObject({ bucket: "day" })
    const week = rangeRequest("7d", null, NOW)
    expect(new Date(week?.until ?? "").getTime() - new Date(week?.since ?? "").getTime()).toBe(7 * DAY)
  })

  it("keeps today non-empty just after midnight", () => {
    const midnight = new Date(2026, 2, 15, 0, 0, 0, 0).getTime()
    const request = rangeRequest("today", null, midnight)
    expect(new Date(request?.until ?? "").getTime() - new Date(request?.since ?? "").getTime()).toBe(3_600_000)
  })

  it("rejects incomplete, inverted, or oversized custom ranges", () => {
    expect(rangeRequest("custom", null, NOW)).toBeUndefined()
    expect(rangeRequest("custom", { since: "2026-03-10", until: "2026-03-01" }, NOW)).toBeUndefined()
    expect(rangeRequest("custom", { since: "2025-01-01", until: "2026-01-01" }, NOW)).toBeUndefined()
  })

  it("maps a valid custom range with the right bucket", () => {
    expect(rangeRequest("custom", { since: "2026-03-01", until: "2026-03-05" }, NOW)).toMatchObject({
      bucket: "day",
    })
    expect(rangeRequest("custom", { since: "2026-03-01", until: "2026-03-02" }, NOW)).toMatchObject({
      bucket: "hour",
    })
  })
})
