import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { AgentInstructionsDialog } from "./AgentInstructionsDialog"
import type { AgentInstructionsInput } from "./agent-instructions"

const INPUT: AgentInstructionsInput = {
  projectName: "Karnsha API",
  environmentName: "production",
  projectDescription: "Billing API service",
  environmentDescription: "Live production environment",
  variableNames: ["DATABASE_URL", "API_KEY"],
}

const writeText = vi.fn(async (_text: string) => {})

beforeEach(() => {
  writeText.mockClear()
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText },
    configurable: true,
  })
})

afterEach(() => {
  vi.restoreAllMocks()
})

function renderDialog(input: AgentInstructionsInput = INPUT) {
  return render(
    <AgentInstructionsDialog open onOpenChange={() => {}} input={input} />,
  )
}

describe("AgentInstructionsDialog", () => {
  it("renders the generated prompt preview for the selected project and environment", () => {
    renderDialog()
    const preview = screen.getByLabelText("Agent instructions preview")
    expect(preview.textContent).toContain('"Karnsha API"')
    expect(preview.textContent).toContain('"production"')
    expect(preview.textContent).toContain("Security rules")
    expect(preview.textContent).toContain("kavrix run --project 'Karnsha API' --environment production -- <executable> [args...]")
  })

  it("writes nothing to the clipboard on render, format switch, or toggle", async () => {
    renderDialog()
    fireEvent.click(screen.getByRole("button", { name: "AGENTS.md" }))
    const toggle = screen.getByRole("switch", { name: "Include variable names" })
    fireEvent.click(toggle)
    expect(writeText).not.toHaveBeenCalled()
    await waitFor(() => expect(screen.getByLabelText("Agent instructions preview").textContent).toContain("DATABASE_URL"))
    expect(writeText).not.toHaveBeenCalled()
  })

  it("copies only the prompt on Copy prompt click", async () => {
    renderDialog()
    fireEvent.click(screen.getByRole("button", { name: "Copy prompt" }))
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1))
    const copied = writeText.mock.calls[0][0] as string
    expect(copied).toContain("## Security rules")
    expect(copied).toContain("kavrix env show 'Karnsha API' production --variables --json")
    expect(screen.getByRole("button", { name: "Copied" })).toBeTruthy()
  })

  it("copies only the execution command on Copy execution command click", async () => {
    renderDialog()
    fireEvent.click(screen.getByRole("button", { name: "Copy execution command" }))
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1))
    expect(writeText.mock.calls[0][0]).toBe(
      "kavrix run --project 'Karnsha API' --environment production -- <executable> [args...]",
    )
  })

  it("includes variable names only after the explicit toggle", async () => {
    renderDialog()
    const preview = () => screen.getByLabelText("Agent instructions preview").textContent ?? ""
    expect(preview()).not.toContain("DATABASE_URL")
    fireEvent.click(screen.getByRole("switch", { name: "Include variable names" }))
    await waitFor(() => expect(preview()).toContain("DATABASE_URL"))
    expect(preview()).toContain("API_KEY")
    fireEvent.click(screen.getByRole("switch", { name: "Include variable names" }))
    await waitFor(() => expect(preview()).not.toContain("DATABASE_URL"))
  })

  it("disables the names toggle when no variable names are available", () => {
    renderDialog({ ...INPUT, variableNames: undefined })
    const toggle = screen.getByRole("switch", { name: "Include variable names" })
    expect(toggle.getAttribute("data-disabled")).not.toBeNull()
    expect(toggle.getAttribute("aria-checked")).toBe("false")
  })

  it("switches presentation to instruction-file formats with a download action", async () => {
    const created: string[] = []
    const originalCreate = URL.createObjectURL
    const originalRevoke = URL.revokeObjectURL
    URL.createObjectURL = vi.fn(() => "blob:mock")
    URL.revokeObjectURL = vi.fn()
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      created.push(this.download)
    })
    try {
      renderDialog()
      fireEvent.click(screen.getByRole("button", { name: "CLAUDE.md" }))
      await waitFor(() =>
        expect(screen.getByLabelText("Agent instructions preview").textContent).toContain("Kavrix environment:"),
      )
      fireEvent.click(screen.getByRole("button", { name: "Download CLAUDE.md" }))
      expect(created).toEqual(["CLAUDE.md"])
      expect(URL.createObjectURL).toHaveBeenCalledTimes(1)
    } finally {
      URL.createObjectURL = originalCreate
      URL.revokeObjectURL = originalRevoke
      click.mockRestore()
    }
  })

  it("announces clipboard failures instead of reporting success", async () => {
    writeText.mockRejectedValueOnce(new Error("permission denied"))
    renderDialog()
    fireEvent.click(screen.getByRole("button", { name: "Copy prompt" }))
    expect(await screen.findByRole("alert")).toBeTruthy()
    expect(screen.queryByRole("button", { name: "Copied" })).toBeNull()
  })

  it("includes working directory and run configurations only while their toggles are on", async () => {
    renderDialog({
      ...INPUT,
      projectWorkingDirectorySegment: "apps/api",
      runConfigurations: [{ name: "Dev server", isDefault: true }],
    })
    const preview = () => screen.getByLabelText("Agent instructions preview").textContent ?? ""
    expect(preview()).toContain('Project working directory segment: "apps/api"')
    expect(preview()).toContain("--run-config 'Dev server'")

    fireEvent.click(screen.getByRole("switch", { name: "Include working directory" }))
    await waitFor(() => expect(preview()).not.toContain("working directory segment"))
    expect(preview()).toContain("--run-config 'Dev server'")

    fireEvent.click(screen.getByRole("switch", { name: "Include run configurations" }))
    await waitFor(() => expect(preview()).not.toContain("--run-config"))
    expect(writeText).not.toHaveBeenCalled()
  })

  it("disables the new toggles when the input carries no such metadata", () => {
    renderDialog()
    // Base UI switches expose disabled state via aria-disabled (span root).
    expect(screen.getByRole("switch", { name: "Include working directory" })).toHaveAttribute(
      "aria-disabled",
      "true",
    )
    expect(screen.getByRole("switch", { name: "Include run configurations" })).toHaveAttribute(
      "aria-disabled",
      "true",
    )
  })

  it("invokes the real regenerate callback without copying anything", async () => {
    const onRegenerate = vi.fn()
    render(
      <AgentInstructionsDialog open onOpenChange={() => {}} input={INPUT} onRegenerate={onRegenerate} />,
    )
    fireEvent.click(screen.getByRole("button", { name: "Regenerate" }))
    expect(onRegenerate).toHaveBeenCalledOnce()
    expect(writeText).not.toHaveBeenCalled()
  })

  it("regenerates when the target configuration changes", async () => {
    const { rerender } = renderDialog()
    const preview = () => screen.getByLabelText("Agent instructions preview").textContent ?? ""
    expect(preview()).toContain('"production"')
    rerender(
      <AgentInstructionsDialog
        open
        onOpenChange={() => {}}
        input={{ ...INPUT, environmentName: "staging" }}
      />,
    )
    await waitFor(() => expect(preview()).toContain('"staging"'))
    expect(preview()).not.toContain('kavrix run --project \'Karnsha API\' --environment production')
  })
})
