import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import { formatTimestamp } from "@/lib/format"
import { credentialsDashboard as credFixture, projectsDashboard as projFixture } from "@/features/dashboard/__fixtures__/dashboard"
import type { ProjectsDashboard } from "@/features/dashboard/contracts"
import type { DashboardService } from "@/features/dashboard/service"
import type { ProjectsService, UsageEvent, UsageExecution, UsageStats } from "../service"
import { UsageScreen, buildActivityExport } from "./UsageScreen"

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

const event: UsageEvent = {
  id: "event_1",
  executionId: "exec_1",
  sequence: 1,
  eventType: "execution-requested",
  resourceType: "execution",
  resourceId: "exec_1",
  projectId: "project_1",
  vaultId: "vault_1",
  status: "requested",
  timestamp: "2026-01-01T00:00:00.000Z",
}

function makeService(overrides: Partial<ProjectsService> = {}): ProjectsService {
  return {
    isBackendAvailable: () => true,
    usageStats: vi.fn(async () => stats),
    listProjects: vi.fn(async () => []),
    listExecutions: vi.fn(async () => [execution]),
    listUsageEvents: vi.fn(async () => ({ items: [event] })),
    ...overrides,
  } as unknown as ProjectsService
}

function makeDashboardService(overrides: Partial<DashboardService> = {}): DashboardService {
  return {
    isBackendAvailable: () => true,
    projectsDashboard: vi.fn(async () => projFixture),
    credentialsDashboard: vi.fn(async () => credFixture),
    ...overrides,
  } as unknown as DashboardService
}

describe("usage screen", () => {
  it("renders only backend-provided statistics and execution rows", async () => {
    const user = userEvent.setup()
    render(<UsageScreen service={makeService()} dashboardService={makeDashboardService()} />)
    expect(await screen.findByText("/bin/echo")).toBeInTheDocument()
    // Overview metrics come from the analytics dashboards, not invented totals.
    expect(screen.getAllByText("Completed").length).toBeGreaterThan(0)
    expect(screen.queryByText("Credential references")).not.toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "More metrics" }))
    expect(screen.getByText("Credential references")).toBeInTheDocument()
    expect(screen.getByText(`first ${formatTimestamp(stats.firstEventAt)}`)).toBeInTheDocument()
    expect(screen.queryByText(/2026-01-01T00:00:00/)).not.toBeInTheDocument()
    expect(screen.getByText("completed")).toBeInTheDocument()
    expect(screen.getByText("12 ms")).toBeInTheDocument()
    // Coverage honesty is stated on the screen, never hidden behind zeros.
    expect(screen.getByText(/denied is a lower bound/)).toBeInTheDocument()
  })

  it("requests the explorer with the selected period instead of filtering a full history", async () => {
    const listExecutions = vi.fn(async () => [execution])
    render(
      <UsageScreen
        service={makeService({ listExecutions })}
        dashboardService={makeDashboardService()}
      />,
    )
    await screen.findByText("/bin/echo")
    expect(listExecutions).toHaveBeenCalledWith(
      expect.objectContaining({ since: expect.any(String), until: expect.any(String) }),
    )
  })

  it("reports unavailable statistics instead of fabricating zero counts", async () => {
    const service = makeService({
      usageStats: vi.fn(async () => { throw new Error("stats offline") }),
      listExecutions: vi.fn(async () => { throw new Error("executions offline") }),
    })
    const dashboardService = makeDashboardService({
      projectsDashboard: vi.fn(async () => { throw new Error("analytics offline") }),
      credentialsDashboard: vi.fn(async () => { throw new Error("analytics offline") }),
    })
    render(<UsageScreen service={service} dashboardService={dashboardService} />)
    expect(await screen.findByText("Some usage data could not be loaded")).toBeInTheDocument()
    expect(await screen.findByText("Executions could not be loaded")).toBeInTheDocument()
    expect(screen.getAllByText("unavailable").length).toBeGreaterThan(0)
    expect(screen.queryByText("0")).not.toBeInTheDocument()
  })

  it("shows the first-run empty state with next actions when nothing is recorded", async () => {
    const user = userEvent.setup()
    const onOpenProjects = vi.fn()
    render(
      <UsageScreen
        service={makeService({
          usageStats: vi.fn(async () => ({ ...stats, totalEvents: 0, totalExecutions: 0 })),
          listExecutions: vi.fn(async () => []),
        })}
        dashboardService={makeDashboardService()}
        onOpenProjects={onOpenProjects}
      />,
    )
    expect(await screen.findByText("No activity recorded yet")).toBeInTheDocument()
    expect(screen.getByText(/Credential reveal and copy/)).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Open projects workspace" }))
    expect(onOpenProjects).toHaveBeenCalledTimes(1)
  })

  it("starts pre-filtered when opened from a project", async () => {
    const listExecutions = vi.fn(async () => [execution])
    render(
      <UsageScreen
        service={makeService({ listExecutions })}
        dashboardService={makeDashboardService()}
        initialProjectId="project_1"
      />,
    )
    await screen.findByText("/bin/echo")
    expect(listExecutions).toHaveBeenCalledWith(expect.objectContaining({ projectId: "project_1" }))
  })

  it("filters rows by search and clears back to the full list", async () => {
    const user = userEvent.setup()
    render(<UsageScreen service={makeService()} dashboardService={makeDashboardService()} />)
    await screen.findByText("/bin/echo")
    await user.type(screen.getByRole("textbox", { name: "Search executions" }), "no-such-run")
    expect(screen.queryByText("/bin/echo")).not.toBeInTheDocument()
    expect(screen.getByText("No executions match the filters")).toBeInTheDocument()
    await user.click(screen.getAllByRole("button", { name: "Clear filters" })[0])
    expect(await screen.findByText("/bin/echo")).toBeInTheDocument()
  })

  it("renders real execution fields through the table without selection affordances", async () => {
    render(<UsageScreen service={makeService()} dashboardService={makeDashboardService()} />)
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
    render(
      <UsageScreen
        service={makeService({ listExecutions: vi.fn(async () => executions) })}
        dashboardService={makeDashboardService()}
      />,
    )
    await screen.findByText("/bin/zeta")
    await user.click(screen.getByRole("button", { name: "Executable" }))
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
    render(
      <UsageScreen
        service={makeService({ listExecutions: vi.fn(async () => executions) })}
        dashboardService={makeDashboardService()}
      />,
    )
    await screen.findByText("/bin/run-11")
    await user.click(screen.getByRole("button", { name: "Executable" }))
    const operationLinks = screen.getAllByRole("button", { name: /^Open execution details for/ })
    expect(operationLinks.map((link) => link.textContent)).toEqual(
      Array.from({ length: 10 }, (_, index) => `/bin/run-${String(index).padStart(2, "0")}`),
    )
  })

  it("lists timeline events in the Events view and paginates with the cursor", async () => {
    const user = userEvent.setup()
    const second: UsageEvent = { ...event, id: "event_2", sequence: 2, eventType: "process-started", status: "running" }
    const listUsageEvents = vi
      .fn<ProjectsService["listUsageEvents"]>()
      .mockResolvedValueOnce({ items: [event], nextCursor: "cursor-1" })
      .mockResolvedValueOnce({ items: [second] })
    render(
      <UsageScreen
        service={makeService({ listUsageEvents })}
        dashboardService={makeDashboardService()}
      />,
    )
    await screen.findByText("/bin/echo")
    await user.click(screen.getByRole("tab", { name: "All activity" }))
    expect(await screen.findByText("execution-requested")).toBeInTheDocument()
    expect(listUsageEvents).toHaveBeenCalledWith(expect.objectContaining({ limit: 50 }))
    await user.click(screen.getByRole("button", { name: "Load more events" }))
    expect(await screen.findByText("process-started")).toBeInTheDocument()
    expect(listUsageEvents).toHaveBeenLastCalledWith(expect.objectContaining({ cursor: "cursor-1" }))
  })

  it("states the agent and policy coverage gaps instead of empty charts", async () => {
    const user = userEvent.setup()
    render(<UsageScreen service={makeService()} dashboardService={makeDashboardService()} />)
    await screen.findByText("/bin/echo")
    await user.click(screen.getByRole("tab", { name: "Agents" }))
    expect(await screen.findByText("No agent-attributed executions recorded")).toBeInTheDocument()
    await user.click(screen.getByRole("tab", { name: "Policy" }))
    expect(await screen.findByText("No recorded policy denials in this period")).toBeInTheDocument()
    expect(screen.getByText(/Attempts rejected before a durable execution context exists/)).toBeInTheDocument()
    await user.click(screen.getByRole("tab", { name: "Secret injections" }))
    const table = await screen.findByRole("table")
    expect(within(table).getByText("API key")).toBeInTheDocument()
  })

  it("shows removable filter chips and a live match count", async () => {
    const user = userEvent.setup()
    const listProjects = vi.fn<ProjectsService["listProjects"]>(async () => [
      {
        id: "project_1",
        vaultId: "vault_1",
        name: "Backend",
        description: "",
        environmentCount: 1,
        variableCount: 1,
        revision: 1,
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
    ])
    const listEnvironments = vi.fn<ProjectsService["listEnvironments"]>(async () => [
      {
        id: "env_1",
        projectId: "project_1",
        vaultId: "vault_1",
        name: "dev",
        variableCount: 1,
        sensitiveCount: 0,
        revision: 1,
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
        isDefault: true,
      },
    ])
    render(
      <UsageScreen
        service={makeService({ listProjects, listEnvironments })}
        dashboardService={makeDashboardService()}
        initialProjectId="project_1"
      />,
    )
    await screen.findByText("/bin/echo")
    expect(await screen.findByText(/Project: Backend/)).toBeInTheDocument()
    expect(screen.getByText(/execution.*match/)).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Remove filter Project: Backend" }))
    expect(screen.queryByText(/Project: Backend/)).not.toBeInTheDocument()
  })

  it("labels unfinished records as unverified, never as confirmed running processes", async () => {
    const user = userEvent.setup()
    const activeDashboard: ProjectsDashboard = {
      ...projFixture,
      range: projFixture.range as ProjectsDashboard["range"],
      overview: { ...projFixture.overview, activeExecutions: 1 },
      active: [
        {
          executionId: "exec_running",
          projectId: "proj-1",
          projectName: "Checkout",
          environmentNames: ["Development"],
          executable: "node server.js",
          status: "running",
          processId: null,
          runnerProcessId: 42,
          agentId: null,
          requestedAt: "2026-01-01T00:00:00.000Z",
          startedAt: "2026-01-01T00:00:01.000Z",
          ageMs: 120_000,
          stale: true,
        },
      ],
    }
    render(
      <UsageScreen
        service={makeService()}
        dashboardService={makeDashboardService({
          projectsDashboard: vi.fn(async () => activeDashboard),
        })}
      />,
    )
    await screen.findByText("/bin/echo")
    expect(screen.getByText("Unfinished")).toBeInTheDocument()
    await user.click(screen.getByRole("tab", { name: "Unfinished records" }))
    expect(await screen.findByText("stale — unverified")).toBeInTheDocument()
    expect(screen.getByText(/not proof a process is alive|does not verify process liveness/)).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /stop|restart/i })).not.toBeInTheDocument()
  })

  it("opens the inspection drawer with identity, injection, and policy sections", async () => {
    const user = userEvent.setup()
    const getExecution = vi.fn(async () => ({
      execution: {
        ...execution,
        correlationId: "corr-1",
        profileId: "profile-1",
        requestSource: "desktop",
        runConfigurationId: "runconfig_1",
        conflictStrategy: "lastWins" as const,
        overriddenVariableCount: 1,
        arguments: ["--serve"],
        workingDirectory: "C:\\work\\api",
        environmentIds: ["env-1"],
        environmentRevisions: [3],
        credentialReferences: [{ credentialId: "cred-1", credentialRevision: 2, fieldKey: "password" }],
        authorizedVariableCount: 3,
        deliveredVariableCount: 2,
        runnerProcessId: 99,
      },
      timeline: [event],
    }))
    render(
      <UsageScreen
        service={makeService({ getExecution: getExecution as never })}
        dashboardService={makeDashboardService()}
      />,
    )
    await screen.findByText("/bin/echo")
    await user.click(screen.getByRole("button", { name: "Open execution details for /bin/echo" }))
    expect(await screen.findByText("Execution context")).toBeInTheDocument()
    expect(screen.getByText("Secret injection")).toBeInTheDocument()
    expect(screen.getByText("Policy evaluation")).toBeInTheDocument()
    expect(screen.getByText(/not stored on execution records/)).toBeInTheDocument()
    expect(screen.getByText(/lastWins/)).toBeInTheDocument()
    expect(screen.getByText(/1 overridden/)).toBeInTheDocument()
    expect(screen.getByText("corr-1")).toBeInTheDocument()
  })

  it("exports sanitized metadata only, in csv and markdown", () => {
    const hostile: UsageExecution = {
      ...execution,
      id: "exec_hostile",
      projectName: "Backend | prod",
      executable: "echo \"hi\"\nrm -rf /",
      status: "failed",
    }
    const csv = buildActivityExport([hostile], "csv", { exportedAt: "2026-01-02T00:00:00.000Z" })
    expect(csv.fileName).toBe("kavrix-runtime-activity-2026-01-02.csv")
    expect(csv.contents).not.toContain("\nrm -rf")
    expect(csv.contents).toContain('"echo ""hi""rm -rf /"')
    // Coverage honesty travels with the export, not just the screen.
    expect(csv.contents).toContain("Denied attempts rejected before")
    expect(csv.contents).toContain("Absence of a row")

    const markdown = buildActivityExport([hostile], "markdown", {
      exportedAt: "2026-01-02T00:00:00.000Z",
    })
    expect(markdown.contents.startsWith("# Kavrix Runtime Activity export")).toBe(true)
    expect(markdown.contents).toContain("Backend \\| prod")

    const json = buildActivityExport([], "json", { exportedAt: "2026-01-02T00:00:00.000Z" })
    expect(JSON.parse(json.contents).executions).toEqual([])
  })

  it("orders charts by mode: credential usage first in credential mode", async () => {
    render(
      <UsageScreen service={makeService()} dashboardService={makeDashboardService()} mode="credentials" />,
    )
    await screen.findByText("/bin/echo")
    const headings = screen.getAllByRole("heading", { level: 3 }).map((node) => node.textContent)
    expect(headings.indexOf("Credential usage ranking")).toBeLessThan(headings.indexOf("Execution activity"))
    expect(headings.indexOf("Execution activity")).toBeGreaterThan(-1)
  })
})
