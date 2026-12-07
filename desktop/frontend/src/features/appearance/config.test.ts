import { describe, expect, it } from "vitest"

import {
  APPEARANCE_STORAGE_KEY,
  APPEARANCE_VERSION,
  DEFAULT_APPEARANCE,
  loadAppearanceConfig,
  parseAppearanceConfig,
  resetAppearanceConfig,
  saveAppearanceConfig,
} from "./config"

function memoryStorage(initial: Record<string, string> = {}): Storage {
  const data = new Map(Object.entries(initial))
  return {
    get length() {
      return data.size
    },
    clear: () => data.clear(),
    getItem: (key: string) => data.get(key) ?? null,
    key: (index: number) => [...data.keys()][index] ?? null,
    removeItem: (key: string) => void data.delete(key),
    setItem: (key: string, value: string) => void data.set(key, value),
  }
}

describe("appearance config", () => {
  it("falls back to defaults for non-object input", () => {
    expect(parseAppearanceConfig(null)).toEqual(DEFAULT_APPEARANCE)
    expect(parseAppearanceConfig("dark")).toEqual(DEFAULT_APPEARANCE)
  })

  it("recovers field-by-field from corrupt values", () => {
    const parsed = parseAppearanceConfig({
      version: 99,
      theme: "neon",
      preset: "dot-matrix",
      accent: "amber",
      density: "tall",
    })
    expect(parsed.theme).toBe(DEFAULT_APPEARANCE.theme)
    expect(parsed.preset).toBe("dot-matrix")
    expect(parsed.accent).toBe("amber")
    expect(parsed.density).toBe(DEFAULT_APPEARANCE.density)
    expect(parsed.version).toBe(DEFAULT_APPEARANCE.version)
  })

  it("migrates an unversioned legacy config instead of resetting it", () => {
    const parsed = parseAppearanceConfig({ theme: "dark", accent: "amber", density: "compact" })
    expect(parsed.version).toBe(APPEARANCE_VERSION)
    expect(parsed.theme).toBe("dark")
    expect(parsed.accent).toBe("amber")
    expect(parsed.density).toBe("compact")
  })

  it("keeps validated fields from a config written by a newer app version", () => {
    const parsed = parseAppearanceConfig({
      version: APPEARANCE_VERSION + 1,
      theme: "dark",
      accent: "amber",
      density: "tall",
    })
    expect(parsed.version).toBe(APPEARANCE_VERSION)
    expect(parsed.theme).toBe("dark")
    expect(parsed.accent).toBe("amber")
    expect(parsed.density).toBe(DEFAULT_APPEARANCE.density)
  })

  it("round-trips through storage", () => {
    const storage = memoryStorage()
    saveAppearanceConfig(storage, { ...DEFAULT_APPEARANCE, theme: "dark", accent: "amber" })
    const loaded = loadAppearanceConfig(storage)
    expect(loaded.theme).toBe("dark")
    expect(loaded.accent).toBe("amber")
  })

  it("returns defaults when storage is empty or malformed", () => {
    expect(loadAppearanceConfig(memoryStorage())).toEqual(DEFAULT_APPEARANCE)
    expect(
      loadAppearanceConfig(memoryStorage({ [APPEARANCE_STORAGE_KEY]: "{nope" })),
    ).toEqual(DEFAULT_APPEARANCE)
  })

  it("reset restores defaults and persists them", () => {
    const storage = memoryStorage()
    saveAppearanceConfig(storage, { ...DEFAULT_APPEARANCE, theme: "light" })
    const reset = resetAppearanceConfig(storage)
    expect(reset).toEqual(DEFAULT_APPEARANCE)
    expect(loadAppearanceConfig(storage)).toEqual(DEFAULT_APPEARANCE)
  })
})
