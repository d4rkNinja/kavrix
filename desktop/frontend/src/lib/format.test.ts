import { describe, expect, it } from "vitest"

import { formatTimestamp } from "./format"

describe("formatTimestamp", () => {
  it("renders an ISO timestamp as local date and time", () => {
    const formatted = formatTimestamp("2026-12-04T16:00:00Z")
    expect(formatted).toContain("2026")
    expect(formatted).not.toBe("2026-12-04T16:00:00Z")
  })

  it("keeps missing and unparseable values honest", () => {
    expect(formatTimestamp(undefined)).toBe("—")
    expect(formatTimestamp(null, "none")).toBe("none")
    expect(formatTimestamp("not-a-date")).toBe("not-a-date")
  })
})
