import { useCallback, useEffect, useState } from "react"

export type ColorTheme = "light" | "dark"

function systemTheme(): ColorTheme {
  if (
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches
  ) {
    return "dark"
  }
  return "light"
}

export function useColorTheme(): {
  theme: ColorTheme
  setTheme: (theme: ColorTheme) => void
  toggleTheme: () => void
} {
  const [theme, setTheme] = useState<ColorTheme>(() => systemTheme())

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark")
    document.documentElement.dataset.colorTheme = theme
  }, [theme])

  const toggleTheme = useCallback(() => {
    setTheme((current) => (current === "dark" ? "light" : "dark"))
  }, [])

  return { theme, setTheme, toggleTheme }
}
