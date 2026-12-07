import { useCallback, useEffect, useMemo, useState } from "react"

import {
  DEFAULT_APPEARANCE,
  loadAppearanceConfig,
  resetAppearanceConfig,
  saveAppearanceConfig,
  type AppearanceConfig,
} from "./config"
import {
  AppearanceContext,
  MOTION_QUERY,
  THEME_QUERY,
  applyToDocument,
  queryMatches,
  type AppearanceContextValue,
  type ResolvedTheme,
} from "./context"

export function AppearanceProvider({ children }: { children: React.ReactNode }) {
  const [config, setConfig] = useState<AppearanceConfig>(() =>
    typeof window === "undefined" ? { ...DEFAULT_APPEARANCE } : loadAppearanceConfig(localStorage),
  )
  const [osDark, setOsDark] = useState(() => queryMatches(THEME_QUERY))
  const [osReducedMotion, setOsReducedMotion] = useState(() => queryMatches(MOTION_QUERY))

  useEffect(() => {
    const themeMedia = window.matchMedia(THEME_QUERY)
    const motionMedia = window.matchMedia(MOTION_QUERY)
    const onTheme = () => setOsDark(themeMedia.matches)
    const onMotion = () => setOsReducedMotion(motionMedia.matches)
    themeMedia.addEventListener("change", onTheme)
    motionMedia.addEventListener("change", onMotion)
    return () => {
      themeMedia.removeEventListener("change", onTheme)
      motionMedia.removeEventListener("change", onMotion)
    }
  }, [])

  const resolvedTheme: ResolvedTheme = useMemo(
    () => (config.theme === "system" ? (osDark ? "dark" : "light") : config.theme),
    [config.theme, osDark],
  )

  // Apply synchronously on every change so theme switches paint immediately.
  useEffect(() => {
    applyToDocument(config, resolvedTheme)
  }, [config, resolvedTheme])

  const update = useCallback((patch: Partial<AppearanceConfig>) => {
    setConfig((current) => {
      const next = { ...current, ...patch, version: current.version }
      saveAppearanceConfig(localStorage, next)
      return next
    })
  }, [])

  const reset = useCallback(() => {
    setConfig(resetAppearanceConfig(localStorage))
  }, [])

  const value: AppearanceContextValue = useMemo(
    () => ({ config, resolvedTheme, osReducedMotion, update, reset }),
    [config, resolvedTheme, osReducedMotion, update, reset],
  )
  return <AppearanceContext.Provider value={value}>{children}</AppearanceContext.Provider>
}
