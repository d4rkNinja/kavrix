import { act, fireEvent, render, screen } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it } from "vitest"

import { APPEARANCE_STORAGE_KEY, DEFAULT_APPEARANCE } from "./config"
import { MOTION_QUERY, THEME_QUERY, useAppearance } from "./context"
import { AppearanceProvider } from "./provider"

type Listener = (event: MediaQueryListEvent) => void

class MediaQueryDouble {
  matches = false
  readonly media: string
  private readonly listeners = new Set<Listener>()

  constructor(query: string) {
    this.media = query
  }

  addEventListener(_type: string, listener: Listener): void {
    this.listeners.add(listener)
  }

  removeEventListener(_type: string, listener: Listener): void {
    this.listeners.delete(listener)
  }

  addListener(): void {}
  removeListener(): void {}
  dispatchEvent(): boolean {
    return false
  }

  emit(matches: boolean): void {
    this.matches = matches
    const event = { matches, media: this.media } as MediaQueryListEvent
    for (const listener of this.listeners) listener(event)
  }
}

function Probe() {
  const { config, resolvedTheme, osReducedMotion, update } = useAppearance()
  return (
    <div>
      <span data-testid="theme">{resolvedTheme}</span>
      <span data-testid="motion">{String(osReducedMotion)}</span>
      <span data-testid="preset">{config.preset}</span>
      <button type="button" onClick={() => update({ preset: "terminal", accent: "amber" })}>
        update
      </button>
    </div>
  )
}

const queries = new Map<string, MediaQueryDouble>()
const originalMatchMedia = window.matchMedia

beforeEach(() => {
  queries.clear()
  window.matchMedia = ((query: string) => {
    let entry = queries.get(query)
    if (!entry) {
      entry = new MediaQueryDouble(query)
      queries.set(query, entry)
    }
    return entry as unknown as MediaQueryList
  }) as typeof window.matchMedia
})

afterEach(() => {
  window.matchMedia = originalMatchMedia
})

describe("AppearanceProvider", () => {
  it("applies defaults and follows OS theme and reduced-motion changes", () => {
    render(
      <AppearanceProvider>
        <Probe />
      </AppearanceProvider>,
    )
    expect(document.documentElement.dataset.preset).toBe("dot-matrix")
    expect(document.documentElement.classList.contains("dark")).toBe(false)
    expect(screen.getByTestId("theme")).toHaveTextContent("light")

    act(() => queries.get(THEME_QUERY)?.emit(true))
    expect(document.documentElement.classList.contains("dark")).toBe(true)
    expect(document.documentElement.dataset.theme).toBe("dark")
    expect(screen.getByTestId("theme")).toHaveTextContent("dark")

    act(() => queries.get(MOTION_QUERY)?.emit(true))
    expect(screen.getByTestId("motion")).toHaveTextContent("true")
  })

  it("applies and persists a configuration update", () => {
    render(
      <AppearanceProvider>
        <Probe />
      </AppearanceProvider>,
    )
    fireEvent.click(screen.getByRole("button", { name: "update" }))
    expect(document.documentElement.dataset.preset).toBe("terminal")
    expect(document.documentElement.dataset.accent).toBe("amber")
    const saved = JSON.parse(localStorage.getItem(APPEARANCE_STORAGE_KEY) ?? "{}")
    expect(saved.preset).toBe("terminal")
    expect(saved.accent).toBe("amber")
  })

  it("resolves an explicit dark theme without waiting for the OS", () => {
    localStorage.setItem(
      APPEARANCE_STORAGE_KEY,
      JSON.stringify({ ...DEFAULT_APPEARANCE, theme: "dark" }),
    )
    render(
      <AppearanceProvider>
        <Probe />
      </AppearanceProvider>,
    )
    expect(document.documentElement.classList.contains("dark")).toBe(true)
    expect(screen.getByTestId("theme")).toHaveTextContent("dark")
  })
})
