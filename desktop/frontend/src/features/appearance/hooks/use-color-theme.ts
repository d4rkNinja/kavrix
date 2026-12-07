import { useAppearance } from "@/features/appearance/context"

export type ColorTheme = "light" | "dark"

/**
 * Backwards-compatible theme hook backed by the global appearance state.
 *
 * Shell theme toggles read the resolved light/dark appearance and write an
 * explicit persisted preference (`light`/`dark`, never `system` here so the
 * control stays a two-state switch). System remains available in Settings →
 * Appearance; this hook is only the convenience override path.
 */
export function useColorTheme(): {
  theme: ColorTheme
  setTheme: (theme: ColorTheme) => void
  toggleTheme: () => void
} {
  const { config, resolvedTheme, update } = useAppearance()
  const theme: ColorTheme =
    config.theme === "light" || config.theme === "dark" ? config.theme : resolvedTheme

  function setTheme(next: ColorTheme) {
    update({ theme: next })
  }

  function toggleTheme() {
    update({ theme: theme === "dark" ? "light" : "dark" })
  }

  return { theme, setTheme, toggleTheme }
}
