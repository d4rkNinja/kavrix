import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it } from "vitest"

import type { CredentialsDashboard, ProjectsDashboard } from "@/features/dashboard/contracts"
import type { DashboardService } from "@/features/dashboard/service"
import { deriveVaultNotifications } from "./model"
import { NotificationsButton } from "./NotificationsButton"

const generatedAt = "2026-12-10T12:00:00.000Z"

function credentialsDashboard(health: CredentialsDashboard["health"]): CredentialsDashboard {
  return {
    generatedAt,
    health,
  } as CredentialsDashboard
}

function projectsDashboard(attention: ProjectsDashboard["attention"]): ProjectsDashboard {
  return {
    generatedAt,
    attention,
  } as ProjectsDashboard
}

function service(
  credentials: CredentialsDashboard,
  projects: ProjectsDashboard,
): DashboardService {
  return {
    isBackendAvailable: () => true,
    credentialsDashboard: async () => credentials,
    projectsDashboard: async () => projects,
  }
}

describe("deriveVaultNotifications", () => {
  it("projects engine attention findings without inventing rows", () => {
    const items = deriveVaultNotifications(
      credentialsDashboard([
        {
          credentialId: "cred_1",
          name: "Production database",
          kind: "expired",
          detail: "Expired 2026-12-01.",
        },
      ]),
      projectsDashboard([
        {
          projectId: "project_1",
          projectName: "API service",
          kind: "no-environments",
          severity: "info",
          detail: "Project has no environments configured.",
          action: "Create an environment for this project.",
        },
      ]),
    )

    expect(items).toHaveLength(2)
    expect(items[0]).toMatchObject({
      source: "Credentials",
      severity: "critical",
      title: "Production database",
      detail: "Expired 2026-12-01.",
    })
    expect(items[1]).toMatchObject({
      source: "Projects",
      severity: "info",
      title: "API service",
      action: "Create an environment for this project.",
    })
  })
})

describe("NotificationsButton", () => {
  it("opens from the titlebar icon and shows real analytics findings", async () => {
    const user = userEvent.setup()
    render(
      <NotificationsButton
        service={service(
          credentialsDashboard([
            {
              credentialId: "cred_1",
              name: "Production database",
              kind: "rotation-due",
              detail: "Rotation due.",
            },
          ]),
          projectsDashboard([
            {
              projectId: "project_1",
              projectName: "API service",
              kind: "missing-credential-reference",
              severity: "critical",
              detail: "Environment 'production' variable 'DATABASE_URL' references a credential that no longer exists.",
              action: "Open the environment and repair or replace the credential reference.",
            },
          ]),
        )}
      />,
    )

    await user.click(screen.getByRole("button", { name: "Show notifications" }))

    expect(await screen.findByText("Notifications")).toBeInTheDocument()
    expect(screen.getByText("Production database")).toBeInTheDocument()
    expect(screen.getByText("Rotation due.")).toBeInTheDocument()
    expect(screen.getByText("API service")).toBeInTheDocument()
    expect(screen.getByText(/repair or replace the credential reference/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Refresh notifications" })).toBeInTheDocument()
  })

  it("shows an honest empty state when analytics report no attention findings", async () => {
    const user = userEvent.setup()
    render(<NotificationsButton service={service(credentialsDashboard([]), projectsDashboard([]))} />)

    await user.click(screen.getByRole("button", { name: "Show notifications" }))

    expect(await screen.findByText("No attention findings")).toBeInTheDocument()
  })

  it("shows an error state instead of fabricating notifications", async () => {
    const user = userEvent.setup()
    const failing: DashboardService = {
      isBackendAvailable: () => true,
      credentialsDashboard: async () => {
        throw new Error("Vault is locked")
      },
      projectsDashboard: async () => projectsDashboard([]),
    }
    render(<NotificationsButton service={failing} />)

    await user.click(screen.getByRole("button", { name: "Show notifications" }))

    expect(await screen.findByText("Notifications are unavailable")).toBeInTheDocument()
    expect(screen.getByText("Vault is locked")).toBeInTheDocument()
  })
})
