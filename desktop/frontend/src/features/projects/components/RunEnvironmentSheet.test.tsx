import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import type {
  EnvironmentSummary,
  ProjectsService,
  RunConfigurationSummary,
  RunPreview,
} from "../service"
import { RunEnvironmentSheet } from "./RunEnvironmentSheet"

const environments: EnvironmentSummary[] = [
  {
    id: "env_dev", projectId: "project_1", vaultId: "vault_1", name: "dev",
    variableCount: 2, sensitiveCount: 1, revision: 1,
    createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z", isDefault: true,
  },
]

const configuration: RunConfigurationSummary = {
  id: "runconfig_1", projectId: "project_1", vaultId: "vault_1", name: "Dev server",
  executable: "npm", arguments: ["run", "dev"], environments: ["dev"],
  conflictStrategy: "lastWins", isDefault: true, revision: 2,
  createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z",
}

const preview: RunPreview = {
  vaultId: "vault_1", projectId: "project_1", projectName: "Demo",
  environmentIds: ["env_dev"], environmentNames: ["dev"], environmentRevisions: [1],
  executable: "echo", resolvedExecutable: "/bin/echo", arguments: ["hello"],
  workingDirectory: "/work/demo", workingDirectorySource: "project",
  authorizedVariableCount: 2, deliveredVariableCount: 0, overriddenVariableCount: 0,
  conflictStrategy: "reject",
  sourceKinds: [{ sourceKind: "direct", count: 2 }],
  sensitiveVariableCount: 1, credentialReferenceCount: 0,
}

function makeService(overrides: Partial<ProjectsService> = {}): ProjectsService {
  return {
    listRunConfigurations: vi.fn(async () => [configuration]),
    previewRun: vi.fn(async () => preview),
    run: vi.fn(async () => ({ executionId: "exec_1", status: "completed", exitCode: 0 })),
    pickProjectDirectory: vi.fn(async () => "/work/picked"),
    ...overrides,
  } as unknown as ProjectsService
}

function renderSheet(service: ProjectsService, runConfigurationId?: string) {
  return render(
    <RunEnvironmentSheet
      open
      onOpenChange={vi.fn()}
      service={service}
      project="Demo"
      environments={environments}
      activeEnvironment={environments[0]}
      runConfigurationId={runConfigurationId}
      onExecuted={vi.fn()}
    />,
  )
}

describe("run panel", () => {
  it("preflights through the engine, then runs only after confirmation", async () => {
    const service = makeService()
    const user = userEvent.setup()
    renderSheet(service)

    await user.type(screen.getByLabelText("Command"), "echo hello")
    // Debounced preflight resolves and unblocks Run.
    const runButton = await screen.findByRole("button", { name: /^Run$/ })
    await waitFor(() => expect(runButton).not.toBeDisabled())
    expect(service.previewRun).toHaveBeenCalledWith(
      expect.objectContaining({ executable: "echo", arguments: ["hello"], environments: ["dev"], confirmed: false }),
    )
    expect(screen.getByText("/work/demo")).toBeInTheDocument()

    await user.click(runButton)
    await user.click(await screen.findByRole("button", { name: "Confirm & Run" }))
    await waitFor(() =>
      expect(service.run).toHaveBeenCalledWith(
        expect.objectContaining({ executable: "echo", confirmed: true }),
      ),
    )
  })

  it("blocks the run when preflight fails", async () => {
    const service = makeService({
      previewRun: vi.fn(async () => {
        throw new Error("Working directory does not exist.")
      }),
    })
    const user = userEvent.setup()
    renderSheet(service)

    await user.type(screen.getByLabelText("Command"), "echo hello")
    expect(await screen.findByText(/Preflight blocked this run/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /^Run$/ })).toBeDisabled()
    expect(service.run).not.toHaveBeenCalled()
  })

  it("locks the definition when opened from a saved configuration", async () => {
    const service = makeService()
    renderSheet(service, "runconfig_1")

    expect(await screen.findByDisplayValue("npm run dev")).toBeDisabled()
    expect(screen.getByText(/saved definition is authoritative/)).toBeInTheDocument()
    await waitFor(() =>
      expect(service.previewRun).toHaveBeenCalledWith(
        expect.objectContaining({ runConfigurationId: "runconfig_1" }),
      ),
    )
  })

  it("sends a one-time working directory override without persisting it", async () => {
    const service = makeService()
    const user = userEvent.setup()
    renderSheet(service)

    await user.type(screen.getByLabelText("Command"), "echo hello")
    await user.click(screen.getByRole("button", { name: /Browse/ }))
    await waitFor(() =>
      expect(service.previewRun).toHaveBeenCalledWith(
        expect.objectContaining({ workingDirectory: "/work/picked" }),
      ),
    )
  })
})
