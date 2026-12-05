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
})
