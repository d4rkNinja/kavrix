import { describe, expect, it } from "vitest"

import html from "../index.html?raw"

describe("index.html document shell", () => {
  it("uses a Kavrix onboarding document title instead of the scaffold default", () => {
    const title = /<title>([^<]*)<\/title>/.exec(html)?.[1] ?? ""
    expect(title.length).toBeGreaterThan(0)
    expect(title).not.toBe("frontend")
    expect(title).toContain("Kavrix")
    expect(title.toLowerCase()).toContain("setup")
  })
})
