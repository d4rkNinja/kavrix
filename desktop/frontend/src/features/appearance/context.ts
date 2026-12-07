import { createContext, useContext } from "react"

import type { AppearanceConfig } from "./config"

export type ResolvedTheme = "light" | "dark"

export const THEME_QUERY = "(prefers-color-scheme: dark)"
export const MOTION_QUERY = "(prefers-reduced-motion: reduce)"

export function queryMatches(query: string): boolean {
  return typeof window !== "undefined" && typeof window.matchMedia === "function"
    ? window.matchMedia(query).matches
    : false
}

export function resolveTheme(theme: AppearanceConfig["theme"]): ResolvedTheme {
  if (theme === "light" || theme === "dark") return theme
  return queryMatches(THEME_QUERY) ? "dark" : "light"
}

/**
 * Whether motion effects should run. The OS reduced-motion preference always
 * wins over the in-app setting; `off` disables unconditionally.
 */
export function shouldAnimate(motion: AppearanceConfig["motion"], osReduced: boolean): boolean {
  if (osReduced || motion === "off") return false
  if (motion === "reduced") return false
  return true
}

export type AppearanceContextValue = {
  config: AppearanceConfig
  resolvedTheme: ResolvedTheme
  osReducedMotion: boolean
  update: (patch: Partial<AppearanceConfig>) => void
  reset: () => void
}

export const AppearanceContext = createContext<AppearanceContextValue | null>(null)

export function applyToDocument(config: AppearanceConfig, resolved: ResolvedTheme): void {
  const root = document.documentElement
  // Class drives the Tailwind `dark` variant; data attributes drive tokens.
  root.classList.toggle("dark", resolved === "dark")
  root.dataset.theme = resolved
  root.dataset.preset = config.preset
  root.dataset.accent = config.accent
  root.dataset.interfaceFont = config.interfaceFont
  root.dataset.displayFont = config.displayFont
  root.dataset.technicalFont = config.technicalFont
  root.dataset.fontSize = config.fontSize
  root.dataset.density = config.density
  root.dataset.motion = config.motion
  root.style.colorScheme = resolved
}

export function useAppearance(): AppearanceContextValue {
  const value = useContext(AppearanceContext)
  if (!value) throw new Error("useAppearance must be used inside AppearanceProvider")
  return value
}
