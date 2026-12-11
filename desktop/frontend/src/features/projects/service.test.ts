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

  it("rejects variable rows with an unknown source kind", async () => {
    await expect(serviceReturning({ environment: environmentRow, variables: [{ ...variableRow, sourceKind: "inline" }] }).getEnvironment("Demo", "dev")).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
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
    const preview = { valid: true, errors: [], variables: [{ name: "A", action: "create", conflict: false, sensitive: true, empty: false }], total: 1, newCount: 1, existingCount: 0, conflictCount: 0 }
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

  it("parses an engine execution preview including tuple source kinds", async () => {
    const invokeFn = vi.fn(async () => ({
      vaultId: projectRow.vaultId, projectId: projectRow.id, projectName: "Demo",
      environmentIds: [environmentRow.id], environmentNames: ["dev"], environmentRevisions: [1],
      executable: "/bin/echo", resolvedExecutable: "/bin/echo", arguments: ["hello"],
      workingDirectory: "/work/demo", workingDirectorySource: "project",
      authorizedVariableCount: 2, deliveredVariableCount: 0, overriddenVariableCount: 1,
      conflictStrategy: "lastWins", runConfigurationId: "runconfig_1", runConfigurationName: "Dev",
      sourceKinds: [["direct", 1], ["credentialReference", 1]],
      sensitiveVariableCount: 1, credentialReferenceCount: 1,
    }))
    const service = createTauriProjectsService({ invokeFn: invokeFn as never, isTauriFn: () => true })
    await expect(service.previewRun({ project: "Demo", environments: ["dev"], executable: "/bin/echo", arguments: ["hello"], confirmed: false, workingDirectory: "/work/demo", runConfigurationId: "runconfig_1", conflictStrategy: "lastWins" })).resolves.toMatchObject({
      workingDirectorySource: "project", overriddenVariableCount: 1, conflictStrategy: "lastWins",
      sourceKinds: [{ sourceKind: "direct", count: 1 }, { sourceKind: "credentialReference", count: 1 }],
    })
    expect(invokeFn).toHaveBeenCalledWith("execution_preview", { request: { project: "Demo", environments: ["dev"], executable: "/bin/echo", arguments: ["hello"], confirmed: false, workingDirectory: "/work/demo", runConfigurationId: "runconfig_1", conflictStrategy: "lastWins" } })
  })

  it("rejects previews with an unknown working-directory source tier", async () => {
    const service = serviceReturning({ workingDirectorySource: "process", conflictStrategy: "reject" })
    await expect(service.previewRun({ project: "Demo", environments: ["dev"], executable: "x", arguments: [], confirmed: false })).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
  })

  it("serializes run-configuration create and clear-flag updates strictly", async () => {
    const invokeFn = vi.fn(async () => ({ projectId: projectRow.id, runConfigurationId: "runconfig_1", runConfigurationRevision: 2, vaultRevision: 11 }))
    const service = createTauriProjectsService({ invokeFn: invokeFn as never, isTauriFn: () => true })
    await expect(service.createRunConfiguration("Demo", { name: "Dev", executable: "/bin/echo", arguments: ["hi"], workingDirectory: "apps/web", environments: ["dev"], timeoutMs: 1000, conflictStrategy: "lastWins", isDefault: true })).resolves.toMatchObject({ runConfigurationRevision: 2 })
    expect(invokeFn).toHaveBeenLastCalledWith("run_configuration_create", { request: { project: "Demo", name: "Dev", description: null, executable: "/bin/echo", arguments: ["hi"], workingDirectory: "apps/web", environments: ["dev"], timeoutMs: 1000, conflictStrategy: "lastWins", isDefault: true } })
    await service.updateRunConfiguration("Demo", "runconfig_1", { revision: 2, clearWorkingDirectory: true, workingDirectory: "ignored", clearTimeoutMs: true, timeoutMs: 5, clearConflictStrategy: true, conflictStrategy: "reject" })
    expect(invokeFn).toHaveBeenLastCalledWith("run_configuration_update", { request: { project: "Demo", runConfiguration: "runconfig_1", revision: 2, clearWorkingDirectory: true, clearTimeoutMs: true, clearConflictStrategy: true } })
  })

  it("parses project roots and the native picker purpose", async () => {
    const invokeFn = vi.fn(async (command: string) => command === "project_pick_directory" ? { path: "/work/demo" } : { projectId: projectRow.id, path: "/work/demo" })
    const service = createTauriProjectsService({ invokeFn: invokeFn as never, isTauriFn: () => true })
    await expect(service.setProjectRoot("Demo", "/work/demo")).resolves.toEqual({ projectId: projectRow.id, path: "/work/demo" })
    await expect(service.pickProjectDirectory("/work")).resolves.toBe("/work/demo")
    expect(invokeFn).toHaveBeenLastCalledWith("project_pick_directory", { request: { purpose: "project-root-directory", defaultPath: "/work" } })
  })

  it("rejects execution rows with an unknown conflict strategy", async () => {
    const invokeFn = vi.fn(async () => ({ items: [{ ...projectRow, id: "exec_1", projectName: "Demo", environmentNames: ["dev"], executable: "x", status: "completed", requestedAt: projectRow.createdAt, conflictStrategy: "merge" }] }))
    const service = createTauriProjectsService({ invokeFn: invokeFn as never, isTauriFn: () => true })
    await expect(service.listExecutions()).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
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
