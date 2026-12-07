import { describe, expect, it, vi } from "vitest"
import { createTauriDashboardService } from "./service"
import { END, START, credentialsDashboard, projectsDashboard } from "./__fixtures__/dashboard"

function serviceReturning(response: unknown) {
  const invokeFn = vi.fn(async () => response)
  return {
    invokeFn,
    service: createTauriDashboardService({ invokeFn: invokeFn as never, isTauriFn: () => true }),
  }
}

describe("typed dashboard transport", () => {
  it("invokes the narrow analytics command and parses recorded fields", async () => {
    const { invokeFn, service } = serviceReturning(credentialsDashboard)
    const result = await service.credentialsDashboard({
      vaultId: "vault-1",
      since: START,
      until: END,
      bucket: "day",
      forecastMetric: "executions",
      forecastThreshold: 10,
    })
    expect(invokeFn).toHaveBeenCalledWith("analytics_credentials_dashboard", {
      request: {
        vaultId: "vault-1",
        since: START,
        until: END,
        bucket: "day",
        forecastMetric: "executions",
        forecastThreshold: 10,
      },
    })
    expect(result.overview.totalCredentials).toBe(1)
    expect(result.series.buckets[0]?.reveals).toBe(1)
    expect(result.ranking[0]?.name).toBe("API key")
  })

  it("keeps stable environment identity and honest missing labels", async () => {
    const { service } = serviceReturning(projectsDashboard)
    const result = await service.projectsDashboard({ vaultId: "vault-1", projectId: "proj-1" })
    expect(result.environments[0]?.id).toBe("proj-1::env-1")
    expect(result.environments[0]?.missing).toBe(true)
    expect(result.forecast.enabled).toBe(false)
    expect(result.agents[0]?.source).toBe("unknown")
  })

  it("sends project and agent filters verbatim", async () => {
    const { invokeFn, service } = serviceReturning(projectsDashboard)
    await service.projectsDashboard({ projectId: "proj-1", environmentId: "env-1", agentId: "agent-a" })
    expect(invokeFn).toHaveBeenCalledWith("analytics_projects_dashboard", {
      request: { projectId: "proj-1", environmentId: "env-1", agentId: "agent-a" },
    })
  })

  it("fails closed on a malformed dashboard response", async () => {
    const { service } = serviceReturning({ ...credentialsDashboard, series: undefined })
    await expect(service.credentialsDashboard()).rejects.toMatchObject({
      code: "MALFORMED_RESPONSE",
    })
  })

  it("rejects negative counts and non-canonical timestamps", async () => {
    const negative = {
      ...credentialsDashboard,
      overview: { ...credentialsDashboard.overview, totalCredentials: -1 },
    }
    await expect(serviceReturning(negative).service.credentialsDashboard()).rejects.toMatchObject({
      code: "MALFORMED_RESPONSE",
    })
    const timestamp = {
      ...credentialsDashboard,
      generatedAt: "2026-01-01 00:00:00",
    }
    await expect(serviceReturning(timestamp).service.credentialsDashboard()).rejects.toMatchObject({
      code: "MALFORMED_RESPONSE",
    })
  })

  it("reports backend unavailability without inventing data", async () => {
    const service = createTauriDashboardService({
      invokeFn: vi.fn() as never,
      isTauriFn: () => false,
    })
    await expect(service.projectsDashboard()).rejects.toMatchObject({
      code: "BACKEND_UNAVAILABLE",
    })
  })
})
