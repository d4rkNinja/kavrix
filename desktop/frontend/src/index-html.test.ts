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

  it("applies every appearance attribute before first paint", () => {
    // The inline script must stay in sync with the appearance provider:
    // a missing attribute would flash the default theme or font on reload.
    for (const attribute of [
      "theme",
      "preset",
      "accent",
      "interfaceFont",
      "displayFont",
      "technicalFont",
      "fontSize",
      "density",
      "motion",
    ]) {
      expect(html).toContain(`root.dataset.${attribute}`)
    }
  })
})
