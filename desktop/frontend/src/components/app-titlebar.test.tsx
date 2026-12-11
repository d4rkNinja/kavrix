import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, describe, expect, it, vi } from "vitest"

import { APPEARANCE_STORAGE_KEY } from "@/features/appearance/config"
import { THEME_QUERY } from "@/features/appearance/context"
import { AppearanceProvider } from "@/features/appearance/provider"
import { AppTitleBar } from "./app-titlebar"

function renderTitleBar() {
  return render(
    <AppearanceProvider>
      <AppTitleBar />
    </AppearanceProvider>,
  )
}

function mockSystemTheme(theme: "light" | "dark") {
  vi.spyOn(window, "matchMedia").mockImplementation(
    (query: string) =>
      ({
        matches: query === THEME_QUERY ? theme === "dark" : false,
        media: query,
        onchange: null,
        addListener: () => {},
        removeListener: () => {},
        addEventListener: () => {},
        removeEventListener: () => {},
        dispatchEvent: () => false,
      }) as MediaQueryList,
  )
}

afterEach(() => {
  vi.restoreAllMocks()
})

describe("AppTitleBar", () => {
  it("renders the mark-only identity and theme toggle without window controls outside Tauri", () => {
    renderTitleBar()
    // The sidebar owns the Kavrix wordmark; the titlebar carries the mark
    // alone (duplicate-wordmark fix), decorative only.
    expect(screen.queryByText("Kavrix")).not.toBeInTheDocument()
    expect(document.querySelector('[data-slot="titlebar-mark"]')).not.toBeNull()
    expect(screen.getByRole("button", { name: "Show notifications" })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Application menu" })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Switch to dark theme" })).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /window/i })).not.toBeInTheDocument()
  })

  it("turns a resolved system light theme into explicit dark, then explicit light", async () => {
    const user = userEvent.setup()
    renderTitleBar()

    expect(document.documentElement.dataset.theme).toBe("light")
    await user.click(screen.getByRole("button", { name: "Switch to dark theme" }))

    expect(document.documentElement.dataset.theme).toBe("dark")
    expect(document.documentElement.classList.contains("dark")).toBe(true)
    expect(JSON.parse(localStorage.getItem(APPEARANCE_STORAGE_KEY) ?? "{}").theme).toBe("dark")

    await user.click(screen.getByRole("button", { name: "Switch to light theme" }))
    expect(document.documentElement.dataset.theme).toBe("light")
    expect(document.documentElement.classList.contains("dark")).toBe(false)
    expect(JSON.parse(localStorage.getItem(APPEARANCE_STORAGE_KEY) ?? "{}").theme).toBe("light")
  })

  it("turns a resolved system dark theme into explicit light", async () => {
    const user = userEvent.setup()
    mockSystemTheme("dark")
    renderTitleBar()

    expect(document.documentElement.dataset.theme).toBe("dark")
    await user.click(screen.getByRole("button", { name: "Switch to light theme" }))

    expect(document.documentElement.dataset.theme).toBe("light")
    expect(document.documentElement.classList.contains("dark")).toBe(false)
    expect(JSON.parse(localStorage.getItem(APPEARANCE_STORAGE_KEY) ?? "{}").theme).toBe("light")
  })
})
