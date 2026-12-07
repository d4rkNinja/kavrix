import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import { formatTimestamp } from "@/lib/format"
import type { ProjectsService, UsageExecution, UsageStats } from "../service"
import { UsageScreen } from "./UsageScreen"

const execution: UsageExecution = {
  id: "exec_1",
  projectId: "project_1",
  projectName: "Backend",
  environmentNames: ["dev"],
  executable: "/bin/echo",
  status: "completed",
  requestedAt: "2026-01-01T00:00:00.000Z",
  durationMs: 12,
  exitCode: 0,
}

const stats: UsageStats = {
  totalEvents: 3,
  totalExecutions: 1,
  byProject: [{ id: "project_1", count: 1 }],
  byEnvironment: [],
  byCredential: [],
  byStatus: [{ id: "completed", count: 1 }],
  firstEventAt: "2026-01-01T00:00:00.000Z",
  lastEventAt: "2026-01-01T00:01:00.000Z",
}

function makeService(overrides: Partial<ProjectsService> = {}): ProjectsService {
  return {
    isBackendAvailable: () => true,
    usageStats: vi.fn(async () => stats),
    listProjects: vi.fn(async () => []),
    listExecutions: vi.fn(async () => [execution]),
    ...overrides,
  } as unknown as ProjectsService
}

describe("usage screen", () => {
  it("renders only backend-provided statistics and execution rows", async () => {
    render(<UsageScreen service={makeService()} />)
    expect(await screen.findByText("/bin/echo")).toBeInTheDocument()
    expect(screen.getByText("3")).toBeInTheDocument()
    expect(screen.getByText("managed runs recorded")).toBeInTheDocument()
    expect(screen.getByText(`first ${formatTimestamp(stats.firstEventAt)}`)).toBeInTheDocument()
    expect(screen.queryByText(/2026-01-01T00:00:00/)).not.toBeInTheDocument()
    expect(screen.getByText("completed")).toBeInTheDocument()
    expect(screen.getByText("12 ms")).toBeInTheDocument()
  })

  it("reports unavailable statistics instead of fabricating zero counts", async () => {
    const service = makeService({
      usageStats: vi.fn(async () => { throw new Error("stats offline") }),
      listExecutions: vi.fn(async () => { throw new Error("executions offline") }),
    })
    render(<UsageScreen service={service} />)
    expect(await screen.findByText("Usage could not be loaded")).toBeInTheDocument()
    expect(screen.getAllByText("unavailable")).toHaveLength(4)
    expect(screen.queryByText("0")).not.toBeInTheDocument()
    expect(await screen.findByText("Executions could not be loaded")).toBeInTheDocument()
  })

  it("shows the empty state when the backend returns no executions", async () => {
    render(<UsageScreen service={makeService({ listExecutions: vi.fn(async () => []) })} />)
    expect(await screen.findByText("No executions recorded")).toBeInTheDocument()
  })

  it("starts pre-filtered when opened from a project", async () => {
    const listExecutions = vi.fn(async () => [execution])
    render(
      <UsageScreen
        service={makeService({ listExecutions })}
        initialProjectId="project_1"
      />,
    )
    await screen.findByText("/bin/echo")
    expect(listExecutions).toHaveBeenCalledWith(expect.objectContaining({ projectId: "project_1" }))
  })

  it("filters rows by search and clears back to the full list", async () => {
    const user = userEvent.setup()
    render(<UsageScreen service={makeService()} />)
    await screen.findByText("/bin/echo")
    await user.type(screen.getByRole("textbox", { name: "Search executions" }), "no-such-run")
    expect(screen.queryByText("/bin/echo")).not.toBeInTheDocument()
    expect(screen.getByText("No executions match the filters")).toBeInTheDocument()
    await user.click(screen.getAllByRole("button", { name: "Clear filters" })[0])
    expect(await screen.findByText("/bin/echo")).toBeInTheDocument()
  })

  it("renders real execution fields through the data table without selection affordances", async () => {
    render(<UsageScreen service={makeService()} />)
    await screen.findByText("/bin/echo")
    expect(screen.getByText("Backend")).toBeInTheDocument()
    expect(screen.getByText("dev")).toBeInTheDocument()
    expect(screen.queryAllByRole("checkbox")).toHaveLength(0)
  })

  it("sorts the rendered execution rows from a table header", async () => {
    const user = userEvent.setup()
    const executions: UsageExecution[] = [
      { ...execution, id: "exec_2", executable: "/bin/zeta" },
      { ...execution, id: "exec_1", executable: "/bin/alpha" },
    ]
    render(<UsageScreen service={makeService({ listExecutions: vi.fn(async () => executions) })} />)
    await screen.findByText("/bin/zeta")
    await user.click(screen.getByRole("button", { name: "Operation" }))
    const operationLinks = screen.getAllByRole("button", { name: /^Open execution details for/ })
    expect(operationLinks.map((link) => link.textContent)).toEqual(["/bin/alpha", "/bin/zeta"])
  })

  it("sorts the full result set, not only the visible page", async () => {
    const user = userEvent.setup()
    // Twelve rows in descending order: the first page holds run-11..run-02.
    // A page-local sort would leave run-00/run-01 off screen entirely.
    const executions: UsageExecution[] = Array.from({ length: 12 }, (_, index) => ({
      ...execution,
      id: `exec_${index}`,
      executable: `/bin/run-${String(index).padStart(2, "0")}`,
    })).reverse()
    render(<UsageScreen service={makeService({ listExecutions: vi.fn(async () => executions) })} />)
    await screen.findByText("/bin/run-11")
    await user.click(screen.getByRole("button", { name: "Operation" }))
    const operationLinks = screen.getAllByRole("button", { name: /^Open execution details for/ })
    expect(operationLinks.map((link) => link.textContent)).toEqual(
      Array.from({ length: 10 }, (_, index) => `/bin/run-${String(index).padStart(2, "0")}`),
    )
  })
})
