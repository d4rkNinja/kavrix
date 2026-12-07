import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

import { CredentialUsageSection } from "./components/CredentialUsageSection"
import type { CredentialUsageReader } from "./usage"

function reader(overrides: Partial<CredentialUsageReader> = {}): CredentialUsageReader {
  return {
    listCredentialUsage: vi.fn(async () => [
      {
        id: "event_1",
        eventType: "execution-started",
        status: "running",
        timestamp: "2026-01-01T00:00:00.000Z",
        projectId: "project_1",
      },
      {
        id: "event_2",
        eventType: "execution-completed",
        status: "completed",
        timestamp: "2026-01-01T00:00:01.000Z",
      },
    ]),
    ...overrides,
  }
}

describe("credential usage section", () => {
  it("renders only metadata events returned by the usage reader", async () => {
    const usageReader = reader()
    render(<CredentialUsageSection credentialId="item_1" reader={usageReader} />)
    expect(await screen.findByText("execution-started")).toBeInTheDocument()
    expect(screen.getByText("execution-completed")).toBeInTheDocument()
    expect(usageReader.listCredentialUsage).toHaveBeenCalledWith("item_1", 5)
    expect(screen.queryByText(/secret/i)).not.toBeInTheDocument()
  })

  it("refreshes on demand", async () => {
    const usageReader = reader()
    render(<CredentialUsageSection credentialId="item_1" reader={usageReader} />)
    await screen.findByText("execution-started")
    fireEvent.click(screen.getByRole("button", { name: "Refresh usage" }))
    await waitFor(() => expect(usageReader.listCredentialUsage).toHaveBeenCalledTimes(2))
  })

  it("reports reader failures without fabricating events", async () => {
    render(
      <CredentialUsageSection
        credentialId="item_1"
        reader={reader({ listCredentialUsage: vi.fn(async () => { throw new Error("usage unavailable") }) })}
      />,
    )
    expect(await screen.findByText("usage unavailable")).toBeInTheDocument()
  })

  it("states availability honestly when no reader is wired", () => {
    render(<CredentialUsageSection credentialId="item_1" />)
    // Without a reader there is no usage source in this window; the section
    // must say so rather than implying data exists elsewhere.
    expect(screen.getByText(/Usage metadata is unavailable in this window/)).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Refresh usage" })).not.toBeInTheDocument()
  })
})
