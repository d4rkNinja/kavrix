import { render, screen, fireEvent, waitFor } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

import { PathInput } from "./path-input"

describe("PathInput", () => {
  it("keeps manual entry available and applies a picked path", async () => {
    const onChange = vi.fn()
    render(
      <PathInput
        id="artifact-path"
        value=""
        onChange={onChange}
        onBrowse={async () => "/tmp/owner.key"}
        placeholder="/path/to/owner.key"
      />,
    )
    fireEvent.change(screen.getByPlaceholderText("/path/to/owner.key"), { target: { value: "/manual" } })
    expect(onChange).toHaveBeenCalledWith("/manual")
    fireEvent.click(screen.getByRole("button", { name: /Browse/ }))
    await waitFor(() => expect(onChange).toHaveBeenCalledWith("/tmp/owner.key"))
  })

  it("does nothing when the native picker is cancelled", async () => {
    const onChange = vi.fn()
    render(<PathInput value="existing" onChange={onChange} onBrowse={async () => null} clearable />)
    fireEvent.click(screen.getByRole("button", { name: /Browse/ }))
    await waitFor(() => expect(screen.getByRole("button", { name: /Browse/ })).toBeEnabled())
    expect(onChange).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole("button", { name: "Clear path" }))
    expect(onChange).toHaveBeenCalledWith("")
  })
})
