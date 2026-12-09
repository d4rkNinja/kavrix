import { fireEvent, render, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

import { ModeSwitcher } from "./ModeSwitcher"
import { useVaultMode } from "./use-vault-mode"

function GuardHarness() {
  const { mode, pendingMode, requestMode, confirmSwitch, cancelSwitch } = useVaultMode()
  return (
    <div>
      <button type="button" onClick={() => requestMode("projects", true)}>dirty switch</button>
      <button type="button" onClick={() => requestMode("projects", false)}>clean switch</button>
      <button type="button" onClick={confirmSwitch}>confirm</button>
      <button type="button" onClick={cancelSwitch}>cancel</button>
      <span data-testid="mode">{mode}</span>
      {mode === "credentials" ? (
        <span data-testid="revealed-secret">revealed secret</span>
      ) : (
        <span data-testid="projects-panel">projects panel</span>
      )}
      {pendingMode ? <span data-testid="guard">discard guard</span> : null}
    </div>
  )
}

describe("vault mode switcher", () => {
  it("exposes two accessible segments and requests the clicked mode", () => {
    const onRequestMode = vi.fn()
    render(<ModeSwitcher mode="credentials" onRequestMode={onRequestMode} />)
    expect(screen.getByRole("tablist", { name: "Vault workspace mode" })).toBeInTheDocument()
    expect(screen.getByRole("tab", { name: /Credentials/ })).toHaveAttribute("aria-selected", "true")
    expect(screen.getByRole("tab", { name: /Projects/ })).toHaveAttribute("aria-selected", "false")
    fireEvent.click(screen.getByRole("tab", { name: /Projects/ }))
    expect(onRequestMode).toHaveBeenCalledWith("projects")
  })

  it("supports arrow-key roving focus without toggling itself", () => {
    const onRequestMode = vi.fn()
    render(<ModeSwitcher mode="credentials" onRequestMode={onRequestMode} />)
    fireEvent.keyDown(screen.getByRole("tab", { name: /Credentials/ }), { key: "ArrowRight" })
    // Keyboard-initiated: flagged so the switch commits without choreography.
    expect(onRequestMode).toHaveBeenCalledWith("projects", true)
  })

  it("parks a dirty switch behind a guard and unmounts revealed credential state on confirm", () => {
    render(<GuardHarness />)
    expect(screen.getByTestId("revealed-secret")).toBeInTheDocument()
    fireEvent.click(screen.getByText("dirty switch"))
    expect(screen.getByTestId("guard")).toBeInTheDocument()
    // Nothing is discarded before confirmation.
    expect(screen.getByTestId("revealed-secret")).toBeInTheDocument()
    fireEvent.click(screen.getByText("confirm"))
    expect(screen.queryByTestId("revealed-secret")).not.toBeInTheDocument()
    expect(screen.getByTestId("projects-panel")).toBeInTheDocument()
    expect(screen.queryByTestId("guard")).not.toBeInTheDocument()
  })

  it("keeps the current mode when the guard is cancelled and skips the guard when clean", () => {
    render(<GuardHarness />)
    fireEvent.click(screen.getByText("dirty switch"))
    fireEvent.click(screen.getByText("cancel"))
    expect(screen.getByTestId("mode")).toHaveTextContent("credentials")
    expect(screen.queryByTestId("guard")).not.toBeInTheDocument()
    fireEvent.click(screen.getByText("clean switch"))
    expect(screen.getByTestId("mode")).toHaveTextContent("projects")
    expect(screen.queryByTestId("guard")).not.toBeInTheDocument()
  })
})
