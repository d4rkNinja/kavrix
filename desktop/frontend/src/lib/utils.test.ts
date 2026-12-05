import { describe, expect, it } from "vitest"

import { cn, describedBy } from "./utils"

describe("cn", () => {
  it("joins truthy class values without exposing undefined or false", () => {
    const includeHidden = false
    expect(cn("flex", includeHidden && "hidden", undefined, "items-center")).toBe(
      "flex items-center",
    )
  })
})

describe("describedBy", () => {
  it("joins present ids in order", () => {
    expect(describedBy("field-help", "field-error")).toBe(
      "field-help field-error",
    )
  })

  it("omits conditional ids that are not rendered", () => {
    const errorRendered = false
    expect(
      describedBy("field-help", errorRendered ? "field-error" : null),
    ).toBe("field-help")
  })

  it("returns undefined when nothing is present so the attribute is omitted", () => {
    expect(describedBy(null, undefined, false)).toBeUndefined()
    expect(describedBy()).toBeUndefined()
  })
})
