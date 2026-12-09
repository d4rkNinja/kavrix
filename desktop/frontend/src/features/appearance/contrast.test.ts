/// <reference types="node" />
import { readFileSync } from "node:fs"
import { describe, expect, it } from "vitest"

// Vitest runs with the package root as cwd; read the authoritative palette
// from disk instead of duplicating it here.
const css = readFileSync("src/index.css", "utf8")

/**
 * Contrast regression for the appearance tokens.
 *
 * Reads the authoritative palette from index.css instead of duplicating it,
 * so a future color edit that breaks AA fails here. Non-text tokens (borders,
 * chart strokes, the #737373 muted display value) are intentionally excluded:
 * they are not used for body copy.
 */
function mergeDeclarations(block: string, merged: Record<string, string>): void {
  for (const line of block.replace(/\/\*[\s\S]*?\*\//g, "").split(";")) {
    const [rawKey, ...rest] = line.split(":")
    const key = rawKey.trim()
    const value = rest.join(":").trim()
    if (key.startsWith("--") && value) merged[key] = value
  }
}

function declarations(selector: string): Record<string, string> {
  const merged: Record<string, string> = {}
  const needle = `${selector} {`
  let from = 0
  while (true) {
    const index = css.indexOf(needle, from)
    if (index === -1) break
    const open = css.indexOf("{", index)
    const close = css.indexOf("}", open)
    mergeDeclarations(css.slice(open + 1, close), merged)
    from = close + 1
  }
  return merged
}

function accentDeclarations(accent: string, dark: boolean): Record<string, string> {
  return declarations(`${dark ? ".dark" : ":root"}[data-accent="${accent}"]`)
}

/**
 * Resolve a token value to a literal hex, following var() aliases within
 * the same declaration block (status tokens alias denied/allowed so each
 * hue is defined once; the contrast math still needs the resolved color).
 */
function resolveHex(tokens: Record<string, string>, token: string): string {
  const seen = new Set<string>()
  let value = tokens[token]
  while (value) {
    const alias = /^var\((--[\w-]+)\)$/.exec(value.trim())
    if (!alias || seen.has(alias[1])) break
    seen.add(alias[1])
    value = tokens[alias[1]]
  }
  return value ?? ""
}

function luminance(hex: string): number {
  const value = hex.replace("#", "")
  const channels = [0, 2, 4].map((index) => parseInt(value.slice(index, index + 2), 16) / 255)
  const [red, green, blue] = channels.map((channel) =>
    channel <= 0.04045 ? channel / 12.92 : Math.pow((channel + 0.055) / 1.055, 2.4),
  )
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue
}

function contrast(foreground: string, background: string): number {
  const [lighter, darker] = [luminance(foreground), luminance(background)].sort((a, b) => b - a)
  return (lighter + 0.05) / (darker + 0.05)
}

const AA_TEXT = 4.5
const TEXT_TOKENS = [
  "--foreground",
  "--muted-foreground",
  "--status-allowed",
  "--status-denied",
  "--status-warning",
  "--status-error",
  "--status-expired",
  "--status-locked",
  "--status-active",
]

describe.each([
  ["Paper", ":root"],
  ["Carbon", ".dark"],
])("%s appearance tokens", (_theme, selector) => {
  const tokens = declarations(selector)

  it("defines the palette", () => {
    for (const token of ["--background", "--card", ...TEXT_TOKENS]) {
      expect(tokens[token], token).toBeTruthy()
    }
  })

  it.each(["background", "card"])("keeps text above AA on %s", (surface) => {
    for (const token of TEXT_TOKENS) {
      expect(
        contrast(resolveHex(tokens, token), tokens[`--${surface}`]),
        `${token} on --${surface}`,
      ).toBeGreaterThanOrEqual(AA_TEXT)
    }
  })
})

describe.each([
  ["Paper", false],
  ["Carbon", true],
])("%s accent actions", (_theme, dark) => {
  it.each(["mono", "signal-red", "phosphor-green", "amber", "electric-blue"])(
    "%s keeps primary action text above AA",
    (accent) => {
      const base = declarations(dark ? ".dark" : ":root")
      const overrides = accentDeclarations(accent, dark)
      const primary = overrides["--primary"] ?? base["--primary"]
      const foreground = overrides["--primary-foreground"] ?? base["--primary-foreground"]
      expect(contrast(foreground, primary), `${accent}: ${foreground} on ${primary}`).toBeGreaterThanOrEqual(
        AA_TEXT,
      )
    },
  )
})
