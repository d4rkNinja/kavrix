import { describe, expect, it } from "vitest"

import { cn } from "./utils"

describe("cn", () => {
  it("joins truthy class values without exposing undefined or false", () => {
    const includeHidden = false
    expect(cn("kavrix", includeHidden && "hidden", undefined, "shell")).toBe(
      "kavrix shell",
    )
  })
})
