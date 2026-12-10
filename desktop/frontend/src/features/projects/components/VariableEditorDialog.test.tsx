import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import type { CredentialService } from "@/features/credentials/service"
import type { ProjectsService } from "../service"
import { VariableEditorDialog } from "./VariableEditorDialog"

function makeService(overrides: Partial<ProjectsService> = {}): ProjectsService {
  return {
    isBackendAvailable: () => true,
    addVariable: vi.fn(async () => ({
      projectId: "project_1",
      environmentId: "env_1",
      environmentRevision: 2,
      vaultRevision: 3,
    })),
    addVariables: vi.fn(async () => ({
      projectId: "project_1",
      environmentId: "env_1",
      environmentRevision: 2,
      vaultRevision: 3,
      added: 2,
    })),
    updateVariable: vi.fn(async () => ({
      projectId: "project_1",
      environmentId: "env_1",
      environmentRevision: 2,
      vaultRevision: 3,
    })),
    ...overrides,
  } as unknown as ProjectsService
}

const credentialService = {
  isBackendAvailable: () => false,
  list: vi.fn(async () => ({ items: [], total: 0, offset: 0, limit: 100 })),
} as unknown as CredentialService

function renderDialog(
  service: ProjectsService,
  props: { existingNames?: string[]; onSaved?: () => void } = {},
) {
  return render(
    <VariableEditorDialog
      open
      request={null}
      project="Backend"
      environment="dev"
      service={service}
      credentialService={credentialService}
      existingNames={props.existingNames ?? []}
      onOpenChange={vi.fn()}
      onSaved={props.onSaved ?? vi.fn()}
    />,
  )
}

describe("VariableEditorDialog single mode", () => {
  it("shows the current project and environment context", async () => {
    renderDialog(makeService())
    const dialog = await screen.findByRole("dialog", { name: "Add environment variable" })
    expect(within(dialog).getByText(/Backend \/ dev/)).toBeInTheDocument()
    expect(within(dialog).getByRole("button", { name: "Direct value" })).toHaveAttribute(
      "aria-pressed",
      "true",
    )
    expect(within(dialog).getByRole("button", { name: "Credential reference" })).toHaveAttribute(
      "aria-pressed",
      "false",
    )
  })

  it("toggles masking for the new value only", async () => {
    const user = userEvent.setup()
    renderDialog(makeService())
    const dialog = await screen.findByRole("dialog", { name: "Add environment variable" })
    const valueInput = within(dialog).getByLabelText("Direct value")
    expect(valueInput).toHaveAttribute("type", "password")
    await user.click(within(dialog).getByRole("button", { name: "Show value" }))
    expect(valueInput).toHaveAttribute("type", "text")
    await user.click(within(dialog).getByRole("button", { name: "Hide value" }))
    expect(valueInput).toHaveAttribute("type", "password")
  })

  it("clears typed plaintext when switching to a reference", async () => {
    const user = userEvent.setup()
    renderDialog(makeService())
    const dialog = await screen.findByRole("dialog", { name: "Add environment variable" })
    await user.type(within(dialog).getByLabelText("Direct value"), "typed-secret")
    await user.click(within(dialog).getByRole("button", { name: "Credential reference" }))
    await user.click(within(dialog).getByRole("button", { name: "Direct value" }))
    expect(within(dialog).getByLabelText("Direct value")).toHaveValue("")
  })

  it("rejects a name that already exists in this environment", async () => {
    const user = userEvent.setup()
    const service = makeService()
    renderDialog(service, { existingNames: ["API_TOKEN"] })
    const dialog = await screen.findByRole("dialog", { name: "Add environment variable" })
    await user.type(within(dialog).getByLabelText("Name"), "api_token")
    await user.click(within(dialog).getByRole("button", { name: "Add variable" }))
    expect(await within(dialog).findByText(/already exists/)).toBeInTheDocument()
    expect(service.addVariable).not.toHaveBeenCalled()
  })

  it("saves a direct variable through the service", async () => {
    const user = userEvent.setup()
    const onSaved = vi.fn()
    const service = makeService()
    renderDialog(service, { onSaved })
    const dialog = await screen.findByRole("dialog", { name: "Add environment variable" })
    await user.type(within(dialog).getByLabelText("Name"), "API_TOKEN")
    await user.type(within(dialog).getByLabelText("Direct value"), "new-secret")
    await user.click(within(dialog).getByRole("button", { name: "Add variable" }))
    await waitFor(() =>
      expect(service.addVariable).toHaveBeenCalledWith("Backend", "dev", {
        variable: "API_TOKEN",
        source: { value: "new-secret" },
        sensitive: true,
        required: false,
        description: undefined,
      }),
    )
    expect(onSaved).toHaveBeenCalledOnce()
  })
})

describe("VariableEditorDialog multiple mode", () => {
  it("adds rows, reorders them, and removes them", async () => {
    const user = userEvent.setup()
    renderDialog(makeService())
    const dialog = await screen.findByRole("dialog", { name: "Add environment variable" })
    await user.click(within(dialog).getByRole("button", { name: "Multiple variables" }))
    await user.type(within(dialog).getByLabelText("Variable 1 name"), "FIRST")
    await user.click(within(dialog).getByRole("button", { name: "Add another variable" }))
    await user.type(within(dialog).getByLabelText("Variable 2 name"), "SECOND")
    // Reorder: SECOND (row 2) moves up ahead of FIRST (row 1).
    await user.click(within(dialog).getByRole("button", { name: "Move variable 2 up" }))
    expect(within(dialog).getByLabelText("Variable 1 name")).toHaveValue("SECOND")
    expect(within(dialog).getByLabelText("Variable 2 name")).toHaveValue("FIRST")
    await user.click(within(dialog).getByRole("button", { name: "Remove variable 2" }))
    expect(within(dialog).queryByLabelText("Variable 2 name")).not.toBeInTheDocument()
  })

  it("flags duplicate names inside the batch and blocks submit", async () => {
    const user = userEvent.setup()
    const service = makeService()
    renderDialog(service)
    const dialog = await screen.findByRole("dialog", { name: "Add environment variable" })
    await user.click(within(dialog).getByRole("button", { name: "Multiple variables" }))
    await user.type(within(dialog).getByLabelText("Variable 1 name"), "API_TOKEN")
    await user.type(within(dialog).getByLabelText("Variable 1 value"), "one")
    await user.click(within(dialog).getByRole("button", { name: "Add another variable" }))
    await user.type(within(dialog).getByLabelText("Variable 2 name"), "api_token")
    await user.type(within(dialog).getByLabelText("Variable 2 value"), "two")
    await user.click(within(dialog).getByRole("button", { name: "Add 2 variables" }))
    expect(await within(dialog).findByText("Duplicate name in this batch.")).toBeInTheDocument()
    expect(service.addVariables).not.toHaveBeenCalled()
  })

  it("flags a batch name that already exists in the environment", async () => {
    const user = userEvent.setup()
    const service = makeService()
    renderDialog(service, { existingNames: ["API_TOKEN"] })
    const dialog = await screen.findByRole("dialog", { name: "Add environment variable" })
    await user.click(within(dialog).getByRole("button", { name: "Multiple variables" }))
    await user.type(within(dialog).getByLabelText("Variable 1 name"), "API_TOKEN")
    await user.type(within(dialog).getByLabelText("Variable 1 value"), "one")
    await user.click(within(dialog).getByRole("button", { name: "Add 1 variable" }))
    expect(
      await within(dialog).findByText(/already exists in this environment/),
    ).toBeInTheDocument()
    expect(service.addVariables).not.toHaveBeenCalled()
  })

  it("submits one atomic batch with per-row values and flags", async () => {
    const user = userEvent.setup()
    const onSaved = vi.fn()
    const service = makeService()
    renderDialog(service, { onSaved })
    const dialog = await screen.findByRole("dialog", { name: "Add environment variable" })
    await user.click(within(dialog).getByRole("button", { name: "Multiple variables" }))
    await user.type(within(dialog).getByLabelText("Variable 1 name"), "FIRST")
    await user.type(within(dialog).getByLabelText("Variable 1 value"), "value-one")
    await user.click(within(dialog).getByRole("button", { name: "Add another variable" }))
    await user.type(within(dialog).getByLabelText("Variable 2 name"), "SECOND")
    await user.type(within(dialog).getByLabelText("Variable 2 value"), "value-two")
    await user.click(within(dialog).getByRole("button", { name: "Add 2 variables" }))
    await waitFor(() =>
      expect(service.addVariables).toHaveBeenCalledWith("Backend", "dev", [
        {
          variable: "FIRST",
          source: { value: "value-one" },
          sensitive: true,
          required: false,
        },
        {
          variable: "SECOND",
          source: { value: "value-two" },
          sensitive: true,
          required: false,
        },
      ]),
    )
    expect(onSaved).toHaveBeenCalledOnce()
  })

  it("reports a backend batch failure without claiming success", async () => {
    const user = userEvent.setup()
    const onSaved = vi.fn()
    const service = makeService({
      addVariables: vi.fn(async () => {
        throw new Error("A variable with this name already exists.")
      }),
    })
    renderDialog(service, { onSaved })
    const dialog = await screen.findByRole("dialog", { name: "Add environment variable" })
    await user.click(within(dialog).getByRole("button", { name: "Multiple variables" }))
    await user.type(within(dialog).getByLabelText("Variable 1 name"), "ONLY")
    await user.type(within(dialog).getByLabelText("Variable 1 value"), "value")
    await user.click(within(dialog).getByRole("button", { name: "Add 1 variable" }))
    expect(
      await within(dialog).findByText(/already exists/),
    ).toBeInTheDocument()
    expect(onSaved).not.toHaveBeenCalled()
  })
})
