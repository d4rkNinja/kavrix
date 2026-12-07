import { render, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import type { DashboardService } from "../service"
import { CredentialsDashboardScreen } from "./CredentialsDashboardScreen"
import { credentialsDashboard } from "../__fixtures__/dashboard"

function fakeService(overrides: Partial<DashboardService> = {}): DashboardService {
  return {
    credentialsDashboard: vi.fn(async () => credentialsDashboard),
    projectsDashboard: vi.fn(),
    ...overrides,
  } as unknown as DashboardService
}

describe("CredentialsDashboardScreen", () => {
  it("renders recorded metrics and rankings from the service", async () => {
    const service = fakeService()
    render(<CredentialsDashboardScreen service={service} vaultId="vault-1" vaultLabel="Work" />)
    expect((await screen.findAllByText("API key")).length).toBeGreaterThan(0)
    expect(screen.getByText("Credentials dashboard")).toBeInTheDocument()
    expect(screen.getByText("Work")).toBeInTheDocument()
    expect(screen.getByText("Not enough activity for a trend")).toBeInTheDocument()
    expect(screen.queryByText("Operation distribution")).not.toBeInTheDocument()
    expect(service.credentialsDashboard).toHaveBeenCalledWith(
      expect.objectContaining({ vaultId: "vault-1", bucket: "day" }),
    )
  })

  it("shows an honest error instead of placeholder data", async () => {
    const service = fakeService({
      credentialsDashboard: vi.fn(async () => {
        throw new Error("vault is locked")
      }),
    })
    render(<CredentialsDashboardScreen service={service} vaultId="vault-1" />)
    expect(await screen.findByText(/locked/i)).toBeInTheDocument()
    expect(screen.queryByText("API key")).not.toBeInTheDocument()
  })
})
