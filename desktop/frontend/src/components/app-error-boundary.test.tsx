import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, describe, expect, it, vi } from "vitest"

import { AppErrorBoundary } from "./app-error-boundary"

function Throwing({ fail }: { fail: boolean }) {
  if (fail) throw new Error("render exploded")
  return <p>Recovered content</p>
}

describe("app error boundary", () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it("shows a recoverable panel instead of blanking the screen", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {})
    const user = userEvent.setup()
    const { rerender } = render(
      <AppErrorBoundary label="The workspace failed to load.">
        <Throwing fail />
      </AppErrorBoundary>,
    )
    expect(screen.getByText("Something went wrong displaying this screen.")).toBeInTheDocument()
    expect(screen.queryByText("Recovered content")).not.toBeInTheDocument()

    rerender(
      <AppErrorBoundary label="The workspace failed to load.">
        <Throwing fail={false} />
      </AppErrorBoundary>,
    )
    await user.click(screen.getByRole("button", { name: "Try again" }))
    expect(await screen.findByText("Recovered content")).toBeInTheDocument()
  })

  it("renders healthy children untouched", () => {
    render(
      <AppErrorBoundary>
        <Throwing fail={false} />
      </AppErrorBoundary>,
    )
    expect(screen.getByText("Recovered content")).toBeInTheDocument()
  })
})
