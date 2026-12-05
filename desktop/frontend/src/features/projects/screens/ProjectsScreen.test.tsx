import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import type { CredentialService } from "@/features/credentials/service"
import type {
  EnvironmentDetails,
  EnvironmentSummary,
  EnvironmentVariable,
  ProjectSummary,
  ProjectsService,
} from "../service"
import { ProjectsScreen } from "./ProjectsScreen"

const NOW = "2026-01-01T00:00:00.000Z"
const project: ProjectSummary = {
  id: "project_1",
  vaultId: "vault_1",
  name: "Backend",
  description: "Backend services",
  defaultEnvironmentId: "env_dev",
  environmentCount: 2,
  variableCount: 1,
  revision: 1,
  createdAt: NOW,
  updatedAt: NOW,
}
const dev: EnvironmentSummary = {
  id: "env_dev",
  projectId: project.id,
  vaultId: project.vaultId,
  name: "dev",
  variableCount: 1,
  sensitiveCount: 1,
  revision: 1,
  createdAt: NOW,
  updatedAt: NOW,
  isDefault: true,
}
const prod: EnvironmentSummary = {
  ...dev,
  id: "env_prod",
  name: "prod",
  isDefault: false,
  variableCount: 0,
  sensitiveCount: 0,
}
const variable: EnvironmentVariable = {
  id: "var_1",
  name: "API_TOKEN",
  sourceKind: "credentialReference",
  credentialId: "item_1",
  fieldKey: "value",
  sensitive: true,
  required: true,
  revision: 1,
  createdAt: NOW,
  updatedAt: NOW,
  empty: false,
}

function environmentDetails(environment: EnvironmentSummary, variables: EnvironmentVariable[]): EnvironmentDetails {
  return { environment, variables, revisionHistory: ["rev-1"] }
}

function makeService(overrides: Partial<ProjectsService> = {}): ProjectsService {
  return {
    isBackendAvailable: () => true,
    listProjects: vi.fn(async () => [project]),
    getProject: vi.fn(async () => ({ project, environments: [dev, prod] })),
    getEnvironment: vi.fn(async (_project: string, name: string) =>
      name === "prod" ? environmentDetails(prod, []) : environmentDetails(dev, [variable]),
    ),
    validateEnvironment: vi.fn(async (_project: string, name: string) => ({
      environmentId: name === "prod" ? prod.id : dev.id,
      valid: name !== "dev",
      issues:
        name === "dev"
          ? [{ variableName: "API_TOKEN", code: "missing-credential", message: "The referenced credential no longer exists.", severity: "error" }]
          : [],
    })),
    ...overrides,
  } as unknown as ProjectsService
}

const credentialService = {} as CredentialService

describe("projects workspace screen", () => {
  it("loads the selected project, default environment, variables and broken-reference status", async () => {
    render(<ProjectsScreen service={makeService()} credentialService={credentialService} />)
    expect(await screen.findByText("API_TOKEN")).toBeInTheDocument()
    expect(screen.getByRole("heading", { name: "Backend" })).toBeInTheDocument()
    expect(screen.getByRole("tab", { name: /dev/ })).toHaveAttribute("aria-selected", "true")
    expect(screen.getByText("broken reference")).toBeInTheDocument()
    // Source metadata only: the reference identity is shown, never a secret.
    expect(screen.getByText("item_1")).toBeInTheDocument()
    expect(screen.queryByText(/secret-canary/)).not.toBeInTheDocument()
  })

  it("renders the saved project icon and color beside the name in the sidebar and header", async () => {
    const marked: ProjectSummary = { ...project, icon: "server", color: "#2563eb" }
    render(
      <ProjectsScreen
        service={makeService({
          listProjects: vi.fn(async () => [marked]),
          getProject: vi.fn(async () => ({ project: marked, environments: [dev, prod] })),
        })}
        credentialService={credentialService}
      />,
    )
    await screen.findByText("API_TOKEN")

    // One mark in the sidebar row, one in the selected project header.
    expect(screen.getAllByText("server")).toHaveLength(2)
    expect(screen.getAllByTitle("#2563eb")).toHaveLength(2)
  })

  it("switches environments from the backend tab list", async () => {
    const service = makeService()
    const user = userEvent.setup()
    render(<ProjectsScreen service={service} credentialService={credentialService} />)
    await screen.findByText("API_TOKEN")
    await user.click(screen.getByRole("tab", { name: /prod/ }))
    await waitFor(() => expect(service.getEnvironment).toHaveBeenCalledWith("Backend", "prod"))
    expect(await screen.findByText("No variables in this environment")).toBeInTheDocument()
  })

  it("filters the variable table by search and clears an empty result", async () => {
    const user = userEvent.setup()
    render(<ProjectsScreen service={makeService()} credentialService={credentialService} />)
    await screen.findByText("API_TOKEN")
    await user.type(screen.getByRole("textbox", { name: "Search variables" }), "missing")
    expect(screen.queryByText("API_TOKEN")).not.toBeInTheDocument()
    expect(screen.getByText("No variables match the search")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Clear search" }))
    expect(await screen.findByText("API_TOKEN")).toBeInTheDocument()
  })

  it("asks before discarding a dirty variable editor", async () => {
    const user = userEvent.setup()
    render(<ProjectsScreen service={makeService()} credentialService={credentialService} />)
    await screen.findByText("API_TOKEN")
    await user.click(screen.getByRole("button", { name: "Variable" }))
    const dialog = await screen.findByRole("dialog", { name: "Add environment variable" })
    await user.type(within(dialog).getByLabelText("Name"), "NEW_VAR")
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }))
    expect(await screen.findByText("Discard unsaved changes?")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Keep editing" }))
    expect(screen.getByRole("dialog", { name: "Add environment variable" })).toBeInTheDocument()
  })

  it("opens the reusable variable editor from the table", async () => {
    const user = userEvent.setup()
    render(<ProjectsScreen service={makeService()} credentialService={credentialService} />)
    await screen.findByText("API_TOKEN")
    await user.click(screen.getByRole("button", { name: "Variable" }))
    expect(await screen.findByRole("dialog", { name: "Add environment variable" })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Direct value" })).toHaveAttribute("aria-pressed", "true")
    expect(screen.getByRole("button", { name: "Credential reference" })).toHaveAttribute("aria-pressed", "false")
  })

  it("reports backend failures instead of showing fabricated rows", async () => {
    render(
      <ProjectsScreen
        service={makeService({ listProjects: vi.fn(async () => { throw new Error("backend offline") }) })}
        credentialService={credentialService}
      />,
    )
    expect(await screen.findByText("backend offline")).toBeInTheDocument()
    expect(screen.queryByText("API_TOKEN")).not.toBeInTheDocument()
  })
})
