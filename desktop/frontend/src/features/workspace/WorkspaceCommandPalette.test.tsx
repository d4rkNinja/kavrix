import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import { WorkspaceCommandPalette } from "./WorkspaceCommandPalette"

describe("WorkspaceCommandPalette", () => {
  it("renders real navigation commands inside the cmdk context", async () => {
    const user = userEvent.setup()
    const onCommand = vi.fn()
    const onOpenChange = vi.fn()
    render(<WorkspaceCommandPalette open onOpenChange={onOpenChange} onCommand={onCommand} />)

    expect(screen.getByLabelText("Command search")).toBeInTheDocument()
    await user.click(screen.getByText("Credentials dashboard"))
    expect(onOpenChange).toHaveBeenCalledWith(false)
    expect(onCommand).toHaveBeenCalledWith("credentials-dashboard")
  })

  it("exposes a lock action rather than a decorative entry", async () => {
    const user = userEvent.setup()
    const onCommand = vi.fn()
    render(<WorkspaceCommandPalette open onOpenChange={() => {}} onCommand={onCommand} />)

    await user.click(screen.getByText("Lock vault"))
    expect(onCommand).toHaveBeenCalledWith("lock")
  })
})
