import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import type { CompareReport, EnvironmentSummary, ProjectsService } from "../service"
import { CompareEnvironmentSheet } from "./CompareEnvironmentSheet"

const NOW = "2026-01-01T00:00:00.000Z"
const left: EnvironmentSummary = {
  id: "env_dev",
  projectId: "project_1",
  vaultId: "vault_1",
  name: "dev",
  variableCount: 3,
  sensitiveCount: 1,
  revision: 1,
  createdAt: NOW,
  updatedAt: NOW,
  isDefault: true,
}
const right: EnvironmentSummary = {
  ...left,
  id: "env_prod",
  name: "prod",
  isDefault: false,
}

const report: CompareReport = {
  leftEnvironmentId: "env_dev",
  rightEnvironmentId: "env_prod",
  differences: 2,
  generatedAt: NOW,
  entries: [
    { variableName: "SAME_VAR", state: "same", valueChanged: false, sensitivityChanged: false },
    { variableName: "CHANGED_VAR", state: "changed", valueChanged: true, sensitivityChanged: false },
    { variableName: "LEFT_VAR", state: "left-only", valueChanged: true, sensitivityChanged: false },
  ],
}

function makeService(overrides: Partial<ProjectsService> = {}): ProjectsService {
  return {
    isBackendAvailable: () => true,
    compareEnvironments: vi.fn(async () => report),
    ...overrides,
  } as unknown as ProjectsService
}

async function openAndCompare(user: ReturnType<typeof userEvent.setup>) {
  render(
    <CompareEnvironmentSheet
      open
      project="Backend"
      environment={left}
      environments={[left, right]}
      service={makeService()}
      onOpenChange={vi.fn()}
    />,
  )
  const sheet = await screen.findByRole("dialog", { name: /Compare environments/ })
  await user.click(within(sheet).getByRole("combobox", { name: "Compare with" }))
  await user.click(await screen.findByRole("option", { name: "prod" }))
  await user.click(within(sheet).getByRole("button", { name: "Compare" }))
  return sheet
}

describe("CompareEnvironmentSheet", () => {
  it("summarizes states and hides unchanged rows until asked", async () => {
    const user = userEvent.setup()
    const sheet = await openAndCompare(user)

    expect(
      await within(sheet).findByText(/1 same · 1 changed · 1 only in dev · 0 only in prod/),
    ).toBeInTheDocument()
    // Unchanged rows are hidden by default.
    expect(within(sheet).queryByText("SAME_VAR")).not.toBeInTheDocument()
    expect(within(sheet).getByText("CHANGED_VAR")).toBeInTheDocument()
    expect(within(sheet).getByText("LEFT_VAR")).toBeInTheDocument()

    await user.click(within(sheet).getByRole("checkbox", { name: "Show unchanged variables" }))
    expect(within(sheet).getByText("SAME_VAR")).toBeInTheDocument()
  })

  it("renders an unknown engine state plainly instead of implying a class", async () => {
    const user = userEvent.setup()
    const service = makeService({
      compareEnvironments: vi.fn(async () => ({
        ...report,
        differences: 3,
        entries: [
          ...report.entries,
          {
            variableName: "MYSTERY_VAR",
            state: "drifted",
            valueChanged: true,
            sensitivityChanged: false,
          },
        ],
      })),
    })
    render(
      <CompareEnvironmentSheet
        open
        project="Backend"
        environment={left}
        environments={[left, right]}
        service={service}
        onOpenChange={vi.fn()}
      />,
    )
    const sheet = await screen.findByRole("dialog", { name: /Compare environments/ })
    await user.click(within(sheet).getByRole("combobox", { name: "Compare with" }))
    await user.click(await screen.findByRole("option", { name: "prod" }))
    await user.click(within(sheet).getByRole("button", { name: "Compare" }))
    expect(await within(sheet).findByText("Unknown")).toBeInTheDocument()
    expect(within(sheet).queryByText("drifted")).not.toBeInTheDocument()
    await waitFor(() => expect(within(sheet).getByText(/1 unknown/)).toBeInTheDocument())
  })
})
