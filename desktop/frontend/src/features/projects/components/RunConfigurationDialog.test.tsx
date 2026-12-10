import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import type {
  EnvironmentSummary,
  ProjectsService,
  RunConfigurationSummary,
} from "../service"
import { RunConfigurationDialog } from "./RunConfigurationDialog"

const environments: EnvironmentSummary[] = [
  {
    id: "env_dev", projectId: "project_1", vaultId: "vault_1", name: "dev",
    variableCount: 1, sensitiveCount: 0, revision: 1,
    createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z", isDefault: true,
  },
  {
    id: "env_prod", projectId: "project_1", vaultId: "vault_1", name: "prod",
    variableCount: 2, sensitiveCount: 1, revision: 2,
    createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z", isDefault: false,
  },
]

const existing: RunConfigurationSummary = {
  id: "runconfig_1", projectId: "project_1", vaultId: "vault_1", name: "Dev server",
  executable: "npm", arguments: ["run", "dev"], workingDirectory: "apps/web",
  environments: ["dev"], isDefault: true, revision: 3,
  createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z",
}

function makeService(overrides: Partial<ProjectsService> = {}): ProjectsService {
  return {
    createRunConfiguration: vi.fn(async () => ({ projectId: "project_1", runConfigurationId: "runconfig_new", runConfigurationRevision: 0, vaultRevision: 7 })),
    updateRunConfiguration: vi.fn(async () => ({ projectId: "project_1", runConfigurationId: "runconfig_1", runConfigurationRevision: 4, vaultRevision: 8 })),
    ...overrides,
  } as unknown as ProjectsService
}

describe("run configuration dialog", () => {
  it("creates a configuration with ordered environments and a directory segment", async () => {
    const service = makeService()
    const user = userEvent.setup()
    const onSaved = vi.fn()
    render(
      <RunConfigurationDialog
        request={{ kind: "create" }}
        project="Demo"
        environments={environments}
        service={service}
        onClose={vi.fn()}
        onSaved={onSaved}
      />,
    )
    await user.type(screen.getByLabelText("Name"), "Web server")
    await user.type(screen.getByLabelText("Executable"), "npm")
    await user.type(screen.getByLabelText(/Arguments/), "run{enter}start")
    await user.type(screen.getByLabelText(/Working directory segment/), "apps/web")
    await user.click(screen.getByRole("checkbox", { name: "prod" }))
    await user.click(screen.getByRole("checkbox", { name: "dev" }))
    await user.click(screen.getByRole("button", { name: "Create configuration" }))
    expect(service.createRunConfiguration).toHaveBeenCalledWith("Demo", {
      name: "Web server",
      description: undefined,
      executable: "npm",
      arguments: ["run", "start"],
      workingDirectory: "apps/web",
      environments: ["prod", "dev"],
      timeoutMs: undefined,
      conflictStrategy: "reject",
      isDefault: false,
    })
    expect(onSaved).toHaveBeenCalled()
  })

  it("edits with revision and only changed fields, clearing the directory when emptied", async () => {
    const service = makeService()
    const user = userEvent.setup()
    render(
      <RunConfigurationDialog
        request={{ kind: "edit", configuration: existing }}
        project="Demo"
        environments={environments}
        service={service}
        onClose={vi.fn()}
        onSaved={vi.fn()}
      />,
    )
    const directory = screen.getByLabelText(/Working directory segment/)
    await user.clear(directory)
    await user.click(screen.getByRole("button", { name: "Save changes" }))
    expect(service.updateRunConfiguration).toHaveBeenCalledWith(
      "Demo",
      "runconfig_1",
      expect.objectContaining({ revision: 3, clearWorkingDirectory: true, environments: ["dev"] }),
    )
  })

  it("blocks saving without an executable or environments", async () => {
    const user = userEvent.setup()
    render(
      <RunConfigurationDialog
        request={{ kind: "create" }}
        project="Demo"
        environments={environments}
        service={makeService()}
        onClose={vi.fn()}
        onSaved={vi.fn()}
      />,
    )
    await user.type(screen.getByLabelText("Name"), "Incomplete")
    expect(screen.getByRole("button", { name: "Create configuration" })).toBeDisabled()
  })
})
