import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { APPEARANCE_STORAGE_KEY, DEFAULT_APPEARANCE } from "@/features/appearance/config"
import { AppearanceProvider } from "@/features/appearance/provider"
import { ModeSwitchAtmosphere } from "./mode-switch-atmosphere"

function renderWithAppearance(motion: "full" | "off", active = true) {
  localStorage.setItem(
    APPEARANCE_STORAGE_KEY,
    JSON.stringify({ ...DEFAULT_APPEARANCE, motion }),
  )
  return render(
    <AppearanceProvider>
      <ModeSwitchAtmosphere active={active} />
    </AppearanceProvider>,
  )
}

describe("ModeSwitchAtmosphere", () => {
  it("renders nothing when motion is off", () => {
    renderWithAppearance("off")
    expect(screen.queryByTestId("mode-switch-atmosphere")).not.toBeInTheDocument()
  })

  it("mounts a full-window atmosphere during a switch", async () => {
    renderWithAppearance("full")
    const atmosphere = await screen.findByTestId("mode-switch-atmosphere")
    expect(atmosphere).toHaveClass("fixed", "inset-0", "pointer-events-none")
    expect(atmosphere).toHaveAttribute("aria-hidden", "true")
    expect(atmosphere.querySelector("canvas")).not.toBeInTheDocument()
    expect(await screen.findByTestId("mode-switch-atmosphere")).toBeInTheDocument()
  })
})
