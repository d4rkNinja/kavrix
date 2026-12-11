import { cleanup, fireEvent, render, screen } from "@testing-library/react"
import { beforeAll, describe, expect, it, vi } from "vitest"

import { SidebarProvider } from "@/components/ui/sidebar"
import type { EnvironmentSummary, ProjectSummary } from "@/features/projects/service"

import { ProjectNavigation } from "./ProjectNavigation"
import type { ProjectEnvironmentsEntry } from "./use-project-environments"

beforeAll(() => {
  if (!("getAnimations" in Element.prototype)) {
    Object.defineProperty(Element.prototype, "getAnimations", {
      configurable: true,
      writable: true,
      value: () => [],
    })
  }
})

const api = {
  id: "project_api",
  vaultId: "vault_1",
  name: "API service",
  description: "Backend service environments.",
  defaultEnvironmentId: "env_prod",
  environmentCount: 2,
  variableCount: 5,
  revision: 4,
  createdAt: "2024-01-01T00:00:00.000Z",
  updatedAt: "2024-01-01T00:00:00.000Z",
} satisfies ProjectSummary

const web = {
  id: "project_web",
  vaultId: "vault_1",
  name: "Web console",
  description: "Console environments.",
  defaultEnvironmentId: "env_staging",
  environmentCount: 2,
  variableCount: 3,
  revision: 3,
  createdAt: "2024-01-01T00:00:00.000Z",
  updatedAt: "2024-01-01T00:00:00.000Z",
} satisfies ProjectSummary

function env(
  id: string,
  projectId: string,
  name: string,
  extra: Partial<EnvironmentSummary> = {},
): EnvironmentSummary {
  return {
    id,
    projectId,
    vaultId: "vault_1",
    name,
    variableCount: 0,
    sensitiveCount: 0,
    revision: 1,
    createdAt: "2024-01-01T00:00:00.000Z",
    updatedAt: "2024-01-01T00:00:00.000Z",
    isDefault: false,
    ...extra,
  }
}

const dev = env("env_dev", api.id, "development", { variableCount: 2, sensitiveCount: 1 })
const prod = env("env_prod", api.id, "production", {
  variableCount: 3,
  sensitiveCount: 2,
  isDefault: true,
})
const staging = env("env_staging", web.id, "staging", {
  variableCount: 2,
  sensitiveCount: 1,
  isDefault: true,
})
const preview = env("env_preview", web.id, "preview", { variableCount: 1 })

function readyEnvironments(): Record<string, ProjectEnvironmentsEntry> {
  return {
    [api.id]: { status: "ready", environments: [dev, prod] },
    [web.id]: { status: "ready", environments: [staging, preview] },
  }
}

function renderNavigation(
  overrides: {
    projects?: ProjectSummary[]
    loading?: boolean
    error?: string | null
    destination?: "dashboard" | "inventory" | "workspace"
    selectedProject?: string
    selectedEnvironment?: string | null
    environmentsByProject?: Record<string, ProjectEnvironmentsEntry>
    vaultId?: string
  } = {},
) {
  const onAction = vi.fn()
  const onSelectProject = vi.fn()
  const onSelectEnvironment = vi.fn()
  const onLoadEnvironments = vi.fn()
  const onEnsureEnvironments = vi.fn(async () => undefined)
  render(
    <SidebarProvider>
      <ProjectNavigation
      projects={overrides.projects ?? [api, web]}
      loading={overrides.loading ?? false}
      error={overrides.error ?? null}
      destination={overrides.destination ?? "workspace"}
      vaultId={overrides.vaultId ?? "vault_1"}
      selectedProject={overrides.selectedProject ?? ""}
      selectedEnvironment={overrides.selectedEnvironment ?? null}
      onSelectProject={onSelectProject}
      onSelectEnvironment={onSelectEnvironment}
      environmentsByProject={overrides.environmentsByProject ?? readyEnvironments()}
      onLoadEnvironments={onLoadEnvironments}
      onEnsureEnvironments={onEnsureEnvironments}
      onOpenDashboard={() => {}}
      onOpenAllProjects={() => {}}
      onCreate={() => {}}
      onAction={onAction}
      />
    </SidebarProvider>,
  )
  return { onAction, onSelectProject, onSelectEnvironment, onLoadEnvironments, onEnsureEnvironments }
}

function rowButton(label: string): HTMLElement {
  const button = screen.getByRole("button", { name: label })
  return button
}

describe("ProjectNavigation states", () => {
  it("renders loading, empty, and error states without claiming an empty vault", () => {
    renderNavigation({ loading: true })
    expect(screen.getByText("Projects")).toBeInTheDocument()
    // The skeleton is the only project row while loading.
    expect(screen.queryByRole("button", { name: "Expand API service" })).not.toBeInTheDocument()
    cleanup()

    renderNavigation({ projects: [] })
    expect(screen.getByText("No projects yet")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /Create project/i })).toBeInTheDocument()
  })

  it("renders the inventory error honestly instead of the empty state", () => {
    renderNavigation({ projects: [], error: "Projects could not be loaded." })
    expect(screen.getByText("Projects could not be loaded.")).toBeInTheDocument()
    expect(screen.queryByText("No projects yet")).not.toBeInTheDocument()
  })
})

describe("ProjectNavigation explorer", () => {
  it("expands a project to reveal environments and loads them lazily", () => {
    const { onLoadEnvironments } = renderNavigation()

    // Deterministic: environments render after expand, not before.
    expect(screen.queryByText("development")).not.toBeInTheDocument()
    fireEvent.click(rowButton("Expand API service"))
    expect(onLoadEnvironments).toHaveBeenCalledWith(api.id)
    expect(screen.getByText("development")).toBeInTheDocument()
    expect(screen.getByText("production")).toBeInTheDocument()
    expect(rowButton("Collapse API service")).toHaveAttribute("aria-expanded", "true")

    // Collapsing hides the rows again but keeps the cache loaded.
    fireEvent.click(rowButton("Collapse API service"))
    expect(screen.queryByText("development")).not.toBeInTheDocument()
  })

  it("selects an environment row, emitting the open action once", () => {
    const { onAction, onSelectEnvironment } = renderNavigation()
    fireEvent.click(rowButton("Expand Web console"))
    fireEvent.click(screen.getByText("staging"))
    expect(onSelectEnvironment).toHaveBeenCalledTimes(1)
    expect(onSelectEnvironment).toHaveBeenCalledWith(web.name, staging.name)
    expect(onAction).toHaveBeenCalledTimes(1)
    expect(onAction).toHaveBeenCalledWith({
      kind: "open-environment",
      project: web,
      environment: staging,
    })
  })

  it("search reveals matching environments and clearing restores the full list", () => {
    const { onEnsureEnvironments } = renderNavigation()
    const search = screen.getByLabelText("Search projects and environments")

    fireEvent.change(search, { target: { value: "staging" } })
    expect(onEnsureEnvironments).toHaveBeenCalled()
    expect(screen.getByText("staging")).toBeInTheDocument()
    expect(screen.queryByText("API service")).not.toBeInTheDocument()

    fireEvent.keyDown(search, { key: "Escape" })
    expect(screen.getByText("API service")).toBeInTheDocument()
    expect(screen.getByText("Web console")).toBeInTheDocument()
  })

  it("offers Clear search from the filtered-empty state", () => {
    renderNavigation()
    const search = screen.getByLabelText("Search projects and environments")
    fireEvent.change(search, { target: { value: "no-such-thing" } })
    expect(screen.getByText(/No project or environment matches the search/)).toBeInTheDocument()
    fireEvent.click(screen.getAllByRole("button", { name: "Clear search" })[1])
    expect(screen.getByText("API service")).toBeInTheDocument()
  })


  it("persists expansion per vault without permanently expanding other vault branches", () => {
    localStorage.clear()
    const first = renderNavigation({ vaultId: "vault_1" })
    fireEvent.click(rowButton("Expand API service"))
    expect(screen.getByText("development")).toBeInTheDocument()
    cleanup()

    renderNavigation({ vaultId: "vault_2" })
    expect(screen.queryByText("development")).not.toBeInTheDocument()
    cleanup()

    renderNavigation({ vaultId: "vault_1" })
    expect(screen.getByText("development")).toBeInTheDocument()
    expect(first.onLoadEnvironments).toHaveBeenCalled()
  })

  it("syncs expansion and highlight from the selected project/environment", () => {
    const { onLoadEnvironments } = renderNavigation({
      selectedProject: web.name,
      selectedEnvironment: staging.name,
      destination: "inventory",
    })

    // External selection expands the project and lazily loads its envs.
    expect(onLoadEnvironments).toHaveBeenCalledWith(web.id)
    expect(screen.getByText("staging")).toBeInTheDocument()

    // Associated-but-not-active: ring highlight, distinct from aria-current.
    const projectRow = rowButton("Web console (current project)")
    expect(projectRow).toHaveAttribute("aria-label", "Web console (current project)")
    expect(projectRow.className).toContain("ring-primary")
    expect(projectRow).not.toHaveAttribute("aria-current")
  })

  it("marks the selected environment current only in the workspace destination", () => {
    renderNavigation({
      selectedProject: api.name,
      selectedEnvironment: dev.name,
      destination: "workspace",
    })
    const envRow = screen.getByText("development").closest("button")
    expect(envRow).toHaveAttribute("aria-current", "page")
  })
})

describe("ProjectNavigation context menus", () => {
  it("emits project actions from the project menu", async () => {
    const { onAction } = renderNavigation()
    fireEvent.contextMenu(screen.getByText("Web console"))
    expect(await screen.findByRole("menu")).toBeInTheDocument()
    for (const label of [
      "Open project",
      "New environment",
      "Rename / edit project…",
      "Duplicate project…",
      "View project usage",
      "Delete project…",
    ]) {
      expect(screen.getByRole("menuitem", { name: label })).toBeInTheDocument()
    }
    fireEvent.click(screen.getByRole("menuitem", { name: "Duplicate project…" }))
    expect(onAction).toHaveBeenCalledWith({ kind: "duplicate-project", project: web })
  })

  it("emits environment actions with a distinct execution-history item", async () => {
    const { onAction } = renderNavigation()
    fireEvent.click(rowButton("Expand API service"))
    fireEvent.contextMenu(screen.getByText("development"))
    expect(await screen.findByRole("menu")).toBeInTheDocument()
    for (const label of [
      "Open environment",
      "Rename environment…",
      "Clone environment…",
      "Set as default environment",
      "View execution history",
      "Delete environment…",
    ]) {
      expect(screen.getByRole("menuitem", { name: label })).toBeInTheDocument()
    }
    fireEvent.click(screen.getByRole("menuitem", { name: "View execution history" }))
    expect(onAction).toHaveBeenCalledWith({
      kind: "environment-usage",
      project: api,
      environment: dev,
    })
  })

  it("disables Set as default for the environment that is already default", async () => {
    renderNavigation()
    fireEvent.click(rowButton("Expand API service"))
    fireEvent.contextMenu(screen.getByText("production"))
    expect(await screen.findByRole("menu")).toBeInTheDocument()
    expect(screen.getByRole("menuitem", { name: "Set as default environment" })).toHaveAttribute(
      "data-disabled",
    )
  })
})

describe("ProjectNavigation keyboard navigation", () => {
  it("moves focus across visible rows and toggles expansion with arrows", () => {
    renderNavigation()
    // Row focus is tracked through the row buttons' onFocus (jsdom does not
    // reliably fire React onFocus from .focus()), so dispatch explicitly.
    const apiRow = rowButton("API service")
    fireEvent.focus(apiRow)
    expect(apiRow).toHaveAttribute("data-focused", "true")

    fireEvent.keyDown(apiRow, { key: "ArrowDown" })
    const webRow = rowButton("Web console")
    expect(webRow).toHaveAttribute("data-focused", "true")

    fireEvent.keyDown(webRow, { key: "ArrowUp" })
    expect(apiRow).toHaveAttribute("data-focused", "true")

    fireEvent.keyDown(apiRow, { key: "ArrowRight" })
    expect(screen.getByText("development")).toBeInTheDocument()
    fireEvent.keyDown(apiRow, { key: "ArrowLeft" })
    expect(screen.queryByText("development")).not.toBeInTheDocument()
  })
})
