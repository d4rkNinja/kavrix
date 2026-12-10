import { useState } from "react"
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest"

import type { ProjectSummary, ProjectsService } from "../service"
import { ProjectDialog, type ProjectDialogRequest } from "./ProjectDialog"

beforeAll(() => {
  if (!("getAnimations" in Element.prototype)) {
    Object.defineProperty(Element.prototype, "getAnimations", {
      configurable: true,
      writable: true,
      value: () => [],
    })
  }
})

afterEach(() => {
  cleanup()
  window.localStorage.clear()
})

const NOW = "2026-01-01T00:00:00.000Z"

function makeProject(overrides: Partial<ProjectSummary> = {}): ProjectSummary {
  return {
    id: "project_1",
    vaultId: "vault_1",
    name: "Backend",
    description: "Backend services",
    environmentCount: 2,
    variableCount: 5,
    revision: 3,
    createdAt: NOW,
    updatedAt: NOW,
    ...overrides,
  }
}

function makeService(overrides: Partial<ProjectsService> = {}): ProjectsService {
  return {
    isBackendAvailable: () => true,
    createProject: vi.fn(async () => ({ projectId: "project_new", projectRevision: 0, vaultRevision: 9 })),
    updateProject: vi.fn(async () => ({ projectId: "project_1", projectRevision: 4, vaultRevision: 9 })),
    getProject: vi.fn(async () => ({ project: makeProject(), environments: [] })),
    ...overrides,
  } as unknown as ProjectsService
}

function Harness({
  initial,
  service,
}: {
  initial: ProjectDialogRequest
  service: ProjectsService
}) {
  const [request, setRequest] = useState<ProjectDialogRequest | null>(initial)
  return (
    <ProjectDialog
      request={request}
      environments={[]}
      service={service}
      onClose={() => setRequest(null)}
      onChanged={() => setRequest(null)}
    />
  )
}

function renderDialog(request: ProjectDialogRequest, service: ProjectsService = makeService()) {
  render(<Harness initial={request} service={service} />)
  return service
}

describe("ProjectDialog appearance pickers", () => {
  it("creates a project with a picked icon and color, never a typed identifier", async () => {
    const user = userEvent.setup()
    const service = renderDialog({ kind: "create" })
    await user.type(screen.getByLabelText("Name"), "Frontend")

    // Icon: glyph trigger, search the catalog, select by label.
    await user.click(screen.getByRole("button", { name: /Icon \(optional\): No icon/ }))
    await user.type(await screen.findByLabelText("Search icons"), "database")
    await user.click(await screen.findByRole("radio", { name: "Database" }))

    // Color: palette swatch by accessible name.
    fireEvent.click(screen.getByRole("radio", { name: "Blue" }))

    await user.click(screen.getByRole("button", { name: "Create project" }))
    await waitFor(() =>
      expect(service.createProject).toHaveBeenCalledWith(
        "Frontend",
        undefined,
        "database",
        "#3b82f6",
      ),
    )
  })

  it("edits only changed appearance fields and clears with explicit flags", async () => {
    const user = userEvent.setup()
    const existing = makeProject({ icon: "server", color: "#3b82f6" })
    const service = renderDialog({ kind: "edit", project: existing })

    // Trigger shows the glyph label, not the raw "server" identifier text.
    expect(screen.getByRole("button", { name: /Icon \(optional\): Server/ })).toBeInTheDocument()
    expect(screen.getByRole("radio", { name: "Blue" })).toHaveAttribute("aria-checked", "true")

    // Clear both via the pickers' no-selection controls.
    await user.click(screen.getByRole("button", { name: /Icon \(optional\): Server/ }))
    await user.click(await screen.findByRole("button", { name: "No icon" }))
    fireEvent.click(screen.getByRole("radio", { name: "No color" }))

    await user.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() =>
      expect(service.updateProject).toHaveBeenCalledWith("Backend", {
        name: undefined,
        description: "Backend services",
        clearIcon: true,
        clearColor: true,
      }),
    )
  })

  it("sends no appearance fields when nothing changed on edit", async () => {
    const user = userEvent.setup()
    const existing = makeProject({ icon: "server", color: "#3b82f6" })
    const service = renderDialog({ kind: "edit", project: existing })
    await user.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() =>
      expect(service.updateProject).toHaveBeenCalledWith("Backend", {
        name: undefined,
        description: "Backend services",
      }),
    )
  })

  it("keeps a legacy off-palette color checked instead of dropping it", () => {
    const existing = makeProject({ color: "brand-blue" })
    renderDialog({ kind: "edit", project: existing })
    expect(screen.getByRole("radio", { name: "Custom color" })).toHaveAttribute("aria-checked", "true")
  })
})
