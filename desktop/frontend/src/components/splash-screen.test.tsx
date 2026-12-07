import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { SplashScreen } from "./splash-screen"
import { splashDelays } from "./splash-timing"

describe("splash screen", () => {
  it("renders the identity with an honest loading status", () => {
    render(<SplashScreen />)
    const status = screen.getByRole("status", { name: "Kavrix is starting" })
    expect(status).toHaveAttribute("data-exiting", "false")
    expect(screen.getByText("Kavrix")).toBeInTheDocument()
    expect(screen.getByText("Preparing your secure vault")).toBeInTheDocument()
    expect(screen.queryByText(/%/)).not.toBeInTheDocument()
  })

  it("marks the exit fade only when asked", () => {
    render(<SplashScreen exiting />)
    expect(screen.getByRole("status")).toHaveAttribute("data-exiting", "true")
  })

  it("holds the minimum duration but never delays a slow boot", () => {
    expect(splashDelays(0)).toEqual({ exit: 720, phase: 900 })
    expect(splashDelays(500)).toEqual({ exit: 220, phase: 400 })
    expect(splashDelays(899)).toEqual({ exit: 0, phase: 1 })
    expect(splashDelays(2000)).toEqual({ exit: 0, phase: 0 })
  })
})
