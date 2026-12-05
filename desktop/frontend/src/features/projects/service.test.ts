import { describe, expect, it, vi } from "vitest"
import { createTauriProjectsService, sanitizeUsageMetadata } from "./service"

function serviceReturning(response: unknown) {
  return createTauriProjectsService({ invokeFn: vi.fn(async () => response) as never, isTauriFn: () => true })
}

const projectRow = {
  id: "project_00000000-0000-4000-8000-000000000000", vaultId: "vault_00000000-0000-4000-8000-000000000000",
  name: "Demo", environmentCount: 1, variableCount: 0, revision: 0,
  createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z",
}
const environmentRow = {
  id: "env_00000000-0000-4000-8000-000000000000", projectId: projectRow.id, vaultId: projectRow.vaultId,
  name: "dev", variableCount: 1, sensitiveCount: 1, revision: 1,
  createdAt: projectRow.createdAt, updatedAt: projectRow.updatedAt, isDefault: true,
}
const variableRow = {
  id: "var_00000000-0000-4000-8000-000000000000", name: "API_TOKEN", sourceKind: "credentialReference",
  credentialId: "item_00000000-0000-4000-8000-000000000000", fieldKey: "value", sensitive: true,
  required: true, revision: 0, createdAt: projectRow.createdAt, updatedAt: projectRow.updatedAt, empty: false,
}
const eventRow = {
  id: "event_00000000-0000-4000-8000-000000000000", executionId: "exec_00000000-0000-4000-8000-000000000000",
  sequence: 1, eventType: "execution-started", resourceType: "execution", vaultId: projectRow.vaultId,
  status: "running", timestamp: projectRow.createdAt,
}

describe("typed projects service transport", () => {
  it("invokes project list with the narrow command and validates rows", async () => {
    const invokeFn = vi.fn(async () => ({ items: [projectRow], total: 1 }))
    const service = createTauriProjectsService({ invokeFn: invokeFn as never, isTauriFn: () => true })
    await expect(service.listProjects()).resolves.toHaveLength(1)
    expect(invokeFn).toHaveBeenCalledWith("project_list", { request: {} })
  })

  it("passes exact argv and explicit confirmation to execution without shell parsing", async () => {
    const invokeFn = vi.fn(async () => ({ executionId: "exec_1", status: "completed", exitCode: 0, stdout: "hello\n", stderr: "" }))
    const service = createTauriProjectsService({ invokeFn: invokeFn as never, isTauriFn: () => true })
    const input = { project: "Demo", environments: ["dev", "prod"], executable: "/bin/echo", arguments: ["two words", "--flag=value"], confirmed: true }
    await expect(service.run(input)).resolves.toMatchObject({ status: "completed", stdout: "hello\n" })
    expect(invokeFn).toHaveBeenCalledWith("execution_run", { request: { project: "Demo", environments: ["dev", "prod"], executable: "/bin/echo", arguments: ["two words", "--flag=value"], confirmed: true } })
  })

  it("rejects variable responses that disclose direct values", async () => {
    await expect(serviceReturning({ environment: environmentRow, variables: [{ ...variableRow, value: "secret-canary" }] }).getEnvironment("Demo", "dev")).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
  })

  it("rejects hostile control characters in captured output", async () => {
    await expect(serviceReturning({ executionId: "exec_1", status: "completed", stdout: "bad\u001b[2J" }).run({ project: "Demo", environments: ["dev"], executable: "x", arguments: [], confirmed: false })).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
  })

  it("parses environment details with bounded revision history and no values", async () => {
    const service = serviceReturning({ environment: environmentRow, variables: [variableRow], revisionHistory: ["rev-1", "rev-2"] })
    await expect(service.getEnvironment("Demo", "dev")).resolves.toMatchObject({ revisionHistory: ["rev-1", "rev-2"] })
  })

  it("sends the exact reference fields for variable updates", async () => {
    const invokeFn = vi.fn(async () => ({ projectId: projectRow.id, environmentId: environmentRow.id, environmentRevision: 2, vaultRevision: 9 }))
    const service = createTauriProjectsService({ invokeFn: invokeFn as never, isTauriFn: () => true })
    await expect(service.updateVariable("Demo", "dev", "API_TOKEN", { rename: "API_KEY", credentialId: "item_1", fieldKey: "value", sensitive: false, required: true, description: "rotated" })).resolves.toMatchObject({ environmentRevision: 2, vaultRevision: 9 })
    expect(invokeFn).toHaveBeenCalledWith("environment_variable_update", { request: { project: "Demo", environment: "dev", variable: "API_TOKEN", rename: "API_KEY", credentialId: "item_1", fieldKey: "value", sensitive: false, required: true, description: "rotated" } })
  })

  it("validates import previews strictly", async () => {
    const preview = { valid: true, errors: [], variables: [{ name: "A", action: "create", conflict: false, sensitive: true }], total: 1, newCount: 1, existingCount: 0, conflictCount: 0 }
    await expect(serviceReturning(preview).importPreview("Demo", "dev", "A=1")).resolves.toMatchObject({ total: 1, newCount: 1 })
    await expect(serviceReturning({ ...preview, variables: [{ name: "A", action: "create" }] }).importPreview("Demo", "dev", "A=1")).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
  })

  it("parses comparison reports and rejects negative counts", async () => {
    const report = { leftEnvironmentId: "env_1", rightEnvironmentId: "env_2", differences: 1, generatedAt: projectRow.createdAt, entries: [{ variableName: "A", state: "changed", valueChanged: true, sensitivityChanged: false }] }
    await expect(serviceReturning(report).compareEnvironments("Demo", "dev", "prod")).resolves.toMatchObject({ differences: 1 })
    await expect(serviceReturning({ ...report, differences: -1 }).compareEnvironments("Demo", "dev", "prod")).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
  })

  it("parses validation issues without values", async () => {
    const report = { environmentId: environmentRow.id, valid: false, issues: [{ variableName: "A", code: "missing-credential", message: "The referenced credential no longer exists.", severity: "error" }] }
    await expect(serviceReturning(report).validateEnvironment("Demo", "dev")).resolves.toMatchObject({ valid: false })
    await expect(serviceReturning({ ...report, issues: [{ code: "x", message: "m" }] }).validateEnvironment("Demo", "dev")).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
  })

  it("parses execution details with a timeline and never accepts values", async () => {
    const execution = {
      ...eventRow, id: "exec_1", projectId: projectRow.id, projectName: "Demo", environmentNames: ["dev"],
      executable: "/bin/echo", status: "completed", requestedAt: projectRow.createdAt, arguments: ["hello"],
      workingDirectory: "/tmp", environmentIds: [environmentRow.id], environmentRevisions: [1],
      credentialReferences: [{ credentialId: "item_1", credentialRevision: 2, fieldKey: "value" }],
      authorizedVariableCount: 1, deliveredVariableCount: 1, runnerProcessId: 42, timeline: [eventRow],
    }
    await expect(serviceReturning({ execution }).getExecution("exec_1")).resolves.toMatchObject({ timeline: [expect.objectContaining({ eventType: "execution-started" })] })
    const withValue = { ...execution, timeline: [{ ...eventRow, value: "canary" }] }
    await expect(serviceReturning({ execution: withValue }).getExecution("exec_1")).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
  })

  it("invokes usage stats without a request envelope and parses count tuples", async () => {
    const invokeFn = vi.fn(async () => ({ totalEvents: 3, totalExecutions: 1, byProject: [[projectRow.id, 1]], byEnvironment: [], byCredential: [], byStatus: [["completed", 1]], firstEventAt: projectRow.createdAt, lastEventAt: projectRow.createdAt }))
    const service = createTauriProjectsService({ invokeFn: invokeFn as never, isTauriFn: () => true })
    await expect(service.usageStats()).resolves.toMatchObject({ totalExecutions: 1, byStatus: [{ id: "completed", count: 1 }] })
    expect(invokeFn).toHaveBeenCalledWith("usage_stats")
  })

  it("validates removal receipts", async () => {
    await expect(serviceReturning({ removed: true, projectId: projectRow.id, vaultRevision: 4 }).removeProject("Demo")).resolves.toMatchObject({ removed: true })
    await expect(serviceReturning({ removed: false, vaultRevision: 4 }).removeProject("Demo")).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
  })

  it("fails closed outside Tauri without invoking commands", async () => {
    const invokeFn = vi.fn()
    const service = createTauriProjectsService({ invokeFn: invokeFn as never, isTauriFn: () => false })
    await expect(service.listProjects()).rejects.toMatchObject({ category: "backend-unavailable" })
    expect(invokeFn).not.toHaveBeenCalled()
  })
})

describe("usage metadata sanitization", () => {
  it("drops secret-bearing keys, control characters and excessive depth", () => {
    expect(
      sanitizeUsageMetadata({
        event: "started",
        token: "canary",
        nested: { value: "canary", ok: true },
        hostile: "bad\u001b[2J",
        deep: { a: { b: { c: { d: "too deep" } } } },
      }),
    ).toEqual({ event: "started", nested: { ok: true }, hostile: "bad[2J", deep: { a: { b: {} } } })
  })
})
