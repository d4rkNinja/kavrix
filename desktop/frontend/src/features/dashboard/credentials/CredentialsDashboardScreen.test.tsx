import { fireEvent, render, screen } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import type { DashboardService } from "../service"
import { CredentialsDashboardScreen } from "./CredentialsDashboardScreen"
import { credentialsDashboard } from "../__fixtures__/dashboard"
import { CREDENTIALS_LAYOUT_KEY } from "../shared/customization"

function fakeService(overrides: Partial<DashboardService> = {}): DashboardService {
  return {
    credentialsDashboard: vi.fn(async () => credentialsDashboard),
    projectsDashboard: vi.fn(),
    ...overrides,
  } as unknown as DashboardService
}

describe("CredentialsDashboardScreen", () => {
  beforeEach(() => {
    localStorage.clear()
  })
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

  it("shows retention coverage and deep-links into Usage", async () => {
    const onOpenUsage = vi.fn()
    const service = fakeService()
    render(
      <CredentialsDashboardScreen
        service={service}
        vaultId="vault-1"
        onOpenUsage={onOpenUsage}
      />,
    )
    expect(await screen.findByText(/Retained 1 of 2,000 usage events/)).toBeInTheDocument()
    const buttons = await screen.findAllByRole("button", { name: /Open in Usage/i })
    expect(buttons.length).toBeGreaterThan(0)
    fireEvent.click(buttons[0])
    expect(onOpenUsage).toHaveBeenCalled()
  })

  it("persists widget visibility from the customize dialog locally", async () => {
    const service = fakeService()
    render(<CredentialsDashboardScreen service={service} vaultId="vault-1" />)
    const customize = await screen.findByRole("button", { name: /Customize dashboard/i })
    fireEvent.click(customize)
    const hide = await screen.findByRole("button", { name: /^Hide Field types$/i })
    fireEvent.click(hide)
    const stored = JSON.parse(localStorage.getItem(CREDENTIALS_LAYOUT_KEY) ?? "{}") as {
      hidden?: string[]
      order?: string[]
    }
    expect(stored.hidden?.length).toBe(1)
    expect(stored.order?.length).toBeGreaterThan(0)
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
