import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { ModeSwitchPanel } from "./mode-switch"

describe("ModeSwitchPanel", () => {
  it("plays the panel fade for pointer-initiated switches", () => {
    render(
      <ModeSwitchPanel animated>
        <span>panel</span>
      </ModeSwitchPanel>,
    )
    const panel = screen.getByText("panel").parentElement
    expect(panel).toHaveClass("mode-switch-enter")
  })

  it("renders no animation for keyboard-initiated switches", () => {
    render(
      <ModeSwitchPanel animated={false}>
        <span>panel</span>
      </ModeSwitchPanel>,
    )
    const panel = screen.getByText("panel").parentElement
    expect(panel).not.toHaveClass("mode-switch-enter")
  })
})
