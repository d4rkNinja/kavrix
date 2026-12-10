import { fireEvent, render, screen } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import type { DashboardService } from "../service"
import { ProjectsDashboardScreen } from "./ProjectsDashboardScreen"
import { projectsDashboard } from "../__fixtures__/dashboard"

function fakeService(
  dashboard: typeof projectsDashboard = projectsDashboard,
): DashboardService {
  return {
    credentialsDashboard: vi.fn(),
    projectsDashboard: vi.fn(async () => dashboard),
  } as unknown as DashboardService
}

describe("ProjectsDashboardScreen", () => {
  beforeEach(() => {
    localStorage.clear()
  })

  it("renders the success denominator and coverage, and deep-links to Usage", async () => {
    const onOpenUsage = vi.fn()
    render(
      <ProjectsDashboardScreen
        service={fakeService()}
        vaultId="vault-1"
        vaultLabel="Work"
        projects={[]}
        onOpenExecution={vi.fn()}
        onOpenUsage={onOpenUsage}
      />,
    )
    expect(await screen.findByText(/Retained 1 of 2,000 usage events/)).toBeInTheDocument()
    const buttons = await screen.findAllByRole("button", { name: /Open in Usage/i })
    expect(buttons.length).toBeGreaterThan(0)
    fireEvent.click(buttons[0])
    expect(onOpenUsage).toHaveBeenCalled()
  })

  it("shows onboarding guidance instead of zero charts when no projects exist", async () => {
    const onOpenInventory = vi.fn()
    const empty = {
      ...projectsDashboard,
      overview: { ...projectsDashboard.overview, totalProjects: 0 },
    }
    render(
      <ProjectsDashboardScreen
        service={fakeService(empty)}
        vaultId="vault-1"
        projects={[]}
        onOpenExecution={vi.fn()}
        onOpenInventory={onOpenInventory}
      />,
    )
    const create = await screen.findByRole("button", { name: /Create first project/i })
    fireEvent.click(create)
    expect(onOpenInventory).toHaveBeenCalledTimes(1)
  })
})
