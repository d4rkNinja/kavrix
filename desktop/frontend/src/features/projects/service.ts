import { invoke as tauriInvoke, isTauri as detectTauri } from "@tauri-apps/api/core"
import { CredentialServiceError } from "@/features/credentials/service"

/**
 * Typed transport for the project/environment/usage Tauri commands.
 *
 * Every response is parsed field by field with bounds before it reaches React:
 * malformed or unexpectedly-shaped backend data fails closed into a
 * `CredentialServiceError` instead of rendering. No response parser accepts a
 * plaintext variable value, credential secret, or captured secret output.
 */

export interface ProjectSummary {
  id: string
  vaultId: string
  name: string
  description?: string
  icon?: string
  color?: string
  defaultEnvironmentId?: string
  environmentCount: number
  variableCount: number
  revision: number
  createdAt: string
  updatedAt: string
  lastUsedAt?: string
}

export interface EnvironmentSummary {
  id: string
  projectId: string
  vaultId: string
  name: string
  description?: string
  variableCount: number
  sensitiveCount: number
  revision: number
  createdAt: string
  updatedAt: string
  isDefault: boolean
}

export interface EnvironmentVariable {
  id: string
  name: string
  sourceKind: string
  credentialId?: string
  fieldKey?: string
  sensitive: boolean
  description?: string
  required: boolean
  revision: number
  createdAt: string
  updatedAt: string
  empty: boolean
}

export interface EnvironmentDetails {
  environment: EnvironmentSummary
  variables: EnvironmentVariable[]
  revisionHistory: string[]
}

export interface UsageExecution {
  id: string
  projectId: string
  projectName: string
  environmentNames: string[]
  executable: string
  status: string
  requestedAt: string
  completedAt?: string
  durationMs?: number
  exitCode?: number
  failureClassification?: string
}

export type SafeMetadataValue =
  | string
  | number
  | boolean
  | null
  | SafeMetadataValue[]
  | { [key: string]: SafeMetadataValue }

export interface UsageEvent {
  id: string
  executionId?: string
  sequence: number
  eventType: string
  resourceType: string
  resourceId?: string
  projectId?: string
  environmentId?: string
  credentialId?: string
  vaultId: string
  profileId?: string
  agentId?: string
  status: string
  timestamp: string
  metadata?: SafeMetadataValue
}

export interface UsageEventPage {
  items: UsageEvent[]
  nextCursor?: string
}

export interface UsageCount {
  id: string
  count: number
}

export interface UsageStats {
  totalEvents: number
  totalExecutions: number
  byProject: UsageCount[]
  byEnvironment: UsageCount[]
  byCredential: UsageCount[]
  byStatus: UsageCount[]
  firstEventAt?: string
  lastEventAt?: string
}

export interface ExecutionCredentialReference {
  credentialId: string
  credentialRevision: number
  fieldKey: string
}

export interface ExecutionDetails {
  execution: UsageExecution & {
    arguments: string[]
    workingDirectory: string
    environmentIds: string[]
    environmentRevisions: number[]
    credentialReferences: ExecutionCredentialReference[]
    authorizedVariableCount: number
    deliveredVariableCount: number
    terminationReason?: string
    cleanupOutcome?: string
    processId?: number
    runnerProcessId: number
  }
  timeline: UsageEvent[]
}

export interface MutationReceipt {
  projectId?: string
  environmentId?: string
  projectRevision?: number
  environmentRevision?: number
  vaultRevision: number
}

export interface RemovalReceipt {
  removed: true
  projectId?: string
  environmentId?: string
  vaultRevision: number
}

export interface ImportPreviewVariable {
  name: string
  action: string
  conflict: boolean
  sensitive: boolean
}

export interface ImportPreview {
  valid: boolean
  errors: string[]
  variables: ImportPreviewVariable[]
  total: number
  newCount: number
  existingCount: number
  conflictCount: number
}

export interface ImportReceipt extends MutationReceipt {
  added: number
  updated: number
  skipped: number
}

export interface CompareEntry {
  variableName: string
  state: string
  valueChanged: boolean
  sensitivityChanged: boolean
}

export interface CompareReport {
  leftEnvironmentId: string
  rightEnvironmentId: string
  differences: number
  generatedAt: string
  entries: CompareEntry[]
}

export interface ValidationIssue {
  variableName?: string
  code: string
  message: string
  severity: string
}

export interface ValidationReport {
  environmentId: string
  valid: boolean
  issues: ValidationIssue[]
}

export type ConflictStrategy = "reject" | "skip" | "replace"

export interface VariableSourceInput {
  value?: string
  credentialId?: string
  fieldKey?: string
}

export interface VariableUpdateInput {
  rename?: string
  value?: string
  credentialId?: string
  fieldKey?: string
  sensitive?: boolean
  required?: boolean
  description?: string
  clearValue?: boolean
}

export interface ExecutionFilters {
  projectId?: string
  environmentId?: string
  agentId?: string
  limit?: number
}

export interface UsageEventFilters extends ExecutionFilters {
  credentialId?: string
  executionId?: string
  cursor?: string
}

export interface RunInput {
  project: string
  environments: string[]
  executable: string
  arguments: string[]
  confirmed: boolean
  timeoutMs?: number
}

export interface RunResult {
  executionId: string
  status: string
  exitCode?: number
  stdout?: string
  stderr?: string
  timedOut?: boolean
  outputLimit?: boolean
  durationMs?: number
}

export interface ProjectsService {
  isBackendAvailable(): boolean
  listProjects(query?: string): Promise<ProjectSummary[]>
  getProject(project: string): Promise<{ project: ProjectSummary; environments: EnvironmentSummary[] }>
  createProject(name: string, description?: string, icon?: string, color?: string): Promise<MutationReceipt>
  updateProject(project: string, patch: { name?: string; description?: string; icon?: string; color?: string }): Promise<MutationReceipt>
  removeProject(project: string): Promise<RemovalReceipt>
  duplicateProject(project: string, name: string): Promise<MutationReceipt>
  setDefaultEnvironment(project: string, environment?: string): Promise<MutationReceipt>
  listEnvironments(project: string): Promise<EnvironmentSummary[]>
  getEnvironment(project: string, environment: string): Promise<EnvironmentDetails>
  createEnvironment(project: string, name: string, description?: string): Promise<MutationReceipt>
  updateEnvironment(project: string, environment: string, patch: { name?: string; description?: string }): Promise<MutationReceipt>
  removeEnvironment(project: string, environment: string): Promise<RemovalReceipt>
  cloneEnvironment(project: string, environment: string, name: string): Promise<MutationReceipt>
  importPreview(project: string, environment: string, content: string, conflictStrategy?: ConflictStrategy): Promise<ImportPreview>
  importEnvironment(project: string, environment: string, content: string, conflictStrategy?: ConflictStrategy): Promise<ImportReceipt>
  compareEnvironments(project: string, environment: string, otherEnvironment: string): Promise<CompareReport>
  validateEnvironment(project: string, environment: string): Promise<ValidationReport>
  addVariable(project: string, environment: string, input: { variable: string; source: VariableSourceInput; sensitive?: boolean; required?: boolean; description?: string }): Promise<MutationReceipt>
  addDirectVariable(project: string, environment: string, variable: string, value: string): Promise<MutationReceipt>
  updateVariable(project: string, environment: string, variable: string, update: VariableUpdateInput): Promise<MutationReceipt>
  removeVariable(project: string, environment: string, variable: string): Promise<MutationReceipt>
  listExecutions(filters?: ExecutionFilters): Promise<UsageExecution[]>
  listUsageEvents(filters?: UsageEventFilters): Promise<UsageEventPage>
  listCredentialUsage(credentialId: string, limit?: number): Promise<UsageEvent[]>
  usageStats(): Promise<UsageStats>
  getExecution(executionId: string): Promise<ExecutionDetails>
  getExecutionTrace(executionId: string): Promise<ExecutionDetails>
  run(input: RunInput): Promise<RunResult>
}

type Rec = Record<string, unknown>

function unavailable() {
  return new CredentialServiceError({
    category: "backend-unavailable",
    code: "BACKEND_UNAVAILABLE",
    message: "The Kavrix backend is not connected to this window.",
  })
}

function malformed(operation: string) {
  return new CredentialServiceError({
    category: "internal",
    code: "MALFORMED_RESPONSE",
    message: `The backend returned a malformed response for ${operation}.`,
  })
}

function normalize(error: unknown): CredentialServiceError {
  if (error instanceof CredentialServiceError) return error
  if (typeof error === "object" && error !== null) {
    const value = error as Rec
    if (typeof value.category === "string" && typeof value.message === "string") {
      return new CredentialServiceError({
        category: value.category as never,
        code: typeof value.code === "string" ? value.code : value.category.toUpperCase(),
        message: value.message,
      })
    }
  }
  return new CredentialServiceError({
    category: "internal",
    code: "INTERNAL",
    message: error instanceof Error ? error.message : "The project operation failed.",
  })
}

function rec(value: unknown, operation: string): Rec {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw malformed(operation)
  return value as Rec
}

function text(value: unknown, operation: string, max = 4096): string {
  if (typeof value !== "string" || value.length > max || /[\u0000-\u001f\u007f-\u009f]/.test(value)) {
    throw malformed(operation)
  }
  return value
}

function optText(value: unknown, operation: string, max = 4096): string | undefined {
  return value == null ? undefined : text(value, operation, max)
}

function num(value: unknown, operation: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw malformed(operation)
  return value
}

function optNum(value: unknown, operation: string): number | undefined {
  return value == null ? undefined : num(value, operation)
}

function bool(value: unknown, operation: string): boolean {
  if (typeof value !== "boolean") throw malformed(operation)
  return value
}

function array(value: unknown, operation: string, max: number): unknown[] {
  if (!Array.isArray(value) || value.length > max) throw malformed(operation)
  return value
}

function textArray(value: unknown, operation: string, maxItems: number, maxLength = 4096): string[] {
  return array(value, operation, maxItems).map((item) => text(item, operation, maxLength))
}

function project(value: unknown, operation: string): ProjectSummary {
  const v = rec(value, operation)
  return {
    id: text(v.id, operation, 128),
    vaultId: text(v.vaultId, operation, 128),
    name: text(v.name, operation, 256),
    description: optText(v.description, operation, 1024),
    icon: optText(v.icon, operation, 64),
    color: optText(v.color, operation, 64),
    defaultEnvironmentId: optText(v.defaultEnvironmentId, operation, 128),
    environmentCount: num(v.environmentCount, operation),
    variableCount: num(v.variableCount, operation),
    revision: num(v.revision, operation),
    createdAt: text(v.createdAt, operation, 64),
    updatedAt: text(v.updatedAt, operation, 64),
    lastUsedAt: optText(v.lastUsedAt, operation, 64),
  }
}

function environment(value: unknown, operation: string): EnvironmentSummary {
  const v = rec(value, operation)
  return {
    id: text(v.id, operation, 128),
    projectId: text(v.projectId, operation, 128),
    vaultId: text(v.vaultId, operation, 128),
    name: text(v.name, operation, 128),
    description: optText(v.description, operation, 1024),
    variableCount: num(v.variableCount, operation),
    sensitiveCount: num(v.sensitiveCount, operation),
    revision: num(v.revision, operation),
    createdAt: text(v.createdAt, operation, 64),
    updatedAt: text(v.updatedAt, operation, 64),
    isDefault: bool(v.isDefault, operation),
  }
}

function variable(value: unknown, operation: string): EnvironmentVariable {
  const v = rec(value, operation)
  if ("value" in v) throw malformed(operation)
  return {
    id: text(v.id, operation, 128),
    name: text(v.name, operation, 256),
    sourceKind: text(v.sourceKind, operation, 64),
    credentialId: optText(v.credentialId, operation, 128),
    fieldKey: optText(v.fieldKey, operation, 128),
    sensitive: bool(v.sensitive, operation),
    description: optText(v.description, operation, 512),
    required: bool(v.required, operation),
    revision: num(v.revision, operation),
    createdAt: text(v.createdAt, operation, 64),
    updatedAt: text(v.updatedAt, operation, 64),
    empty: bool(v.empty, operation),
  }
}

function execution(value: unknown, operation: string): UsageExecution {
  const v = rec(value, operation)
  return {
    id: text(v.id, operation, 128),
    projectId: text(v.projectId, operation, 128),
    projectName: text(v.projectName, operation, 256),
    environmentNames: textArray(v.environmentNames, operation, 8, 128),
    executable: text(v.executable, operation),
    status: text(v.status, operation, 64),
    requestedAt: text(v.requestedAt, operation, 64),
    completedAt: optText(v.completedAt, operation, 64),
    durationMs: optNum(v.durationMs, operation),
    exitCode: optNum(v.exitCode, operation),
    failureClassification: optText(v.failureClassification, operation, 128),
  }
}

const SENSITIVE_METADATA_KEY = /(secret|value|token|passphrase|password|credential|key|stdout|stderr|argv|environment)/i
const SAFE_METADATA_KEY = /^[A-Za-z0-9_-]{1,64}$/

/** Conservative render-time sanitization for hostile backend metadata. */
export function sanitizeUsageMetadata(value: unknown, depth = 0): SafeMetadataValue | undefined {
  if (depth > 3) return undefined
  if (value === null || typeof value === "boolean") return value
  if (typeof value === "number") return Number.isFinite(value) ? value : undefined
  if (typeof value === "string") {
    const cleaned = Array.from(value)
      .filter((character) => {
        const code = character.codePointAt(0) ?? 0
        return code >= 32 && (code < 127 || code > 159)
      })
      .join("")
      .slice(0, 512)
    return cleaned
  }
  if (Array.isArray(value)) {
    return value
      .slice(0, 50)
      .map((item) => sanitizeUsageMetadata(item, depth + 1))
      .filter((item): item is SafeMetadataValue => item !== undefined)
  }
  if (typeof value === "object" && value !== null) {
    const result: Record<string, SafeMetadataValue> = {}
    let count = 0
    for (const [key, item] of Object.entries(value as Rec)) {
      if (count >= 50) break
      if (!SAFE_METADATA_KEY.test(key) || SENSITIVE_METADATA_KEY.test(key)) continue
      const sanitized = sanitizeUsageMetadata(item, depth + 1)
      if (sanitized !== undefined) {
        result[key] = sanitized
        count += 1
      }
    }
    return result
  }
  return undefined
}

function usageEvent(value: unknown, operation: string): UsageEvent {
  const v = rec(value, operation)
  if ("value" in v) throw malformed(operation)
  const metadata = "metadata" in v && v.metadata != null ? sanitizeUsageMetadata(v.metadata) : undefined
  return {
    id: text(v.id, operation, 128),
    executionId: optText(v.executionId, operation, 128),
    sequence: num(v.sequence, operation),
    eventType: text(v.eventType, operation, 64),
    resourceType: text(v.resourceType, operation, 64),
    resourceId: optText(v.resourceId, operation, 128),
    projectId: optText(v.projectId, operation, 128),
    environmentId: optText(v.environmentId, operation, 128),
    credentialId: optText(v.credentialId, operation, 128),
    vaultId: text(v.vaultId, operation, 128),
    profileId: optText(v.profileId, operation, 128),
    agentId: optText(v.agentId, operation, 128),
    status: text(v.status, operation, 32),
    timestamp: text(v.timestamp, operation, 64),
    metadata,
  }
}

function usageCounts(value: unknown, operation: string): UsageCount[] {
  return array(value, operation, 10_000).map((entry) => {
    const pair = array(entry, operation, 2)
    return { id: text(pair[0], operation, 256), count: num(pair[1], operation) }
  })
}

function receipt(value: unknown, operation: string): MutationReceipt {
  const v = rec(value, operation)
  return {
    projectId: optText(v.projectId, operation, 128),
    environmentId: optText(v.environmentId, operation, 128),
    projectRevision: optNum(v.projectRevision, operation),
    environmentRevision: optNum(v.environmentRevision, operation),
    vaultRevision: num(v.vaultRevision, operation),
  }
}

function removal(value: unknown, operation: string): RemovalReceipt {
  const v = rec(value, operation)
  if (v.removed !== true) throw malformed(operation)
  return {
    removed: true,
    projectId: optText(v.projectId, operation, 128),
    environmentId: optText(v.environmentId, operation, 128),
    vaultRevision: num(v.vaultRevision, operation),
  }
}

function outputText(value: unknown, operation: string): string | undefined {
  if (value == null) return undefined
  if (typeof value !== "string" || value.length > 100_000 || /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/.test(value)) {
    throw malformed(operation)
  }
  return value
}

export interface ProjectsTransport {
  invokeFn?: typeof tauriInvoke
  isTauriFn?: typeof detectTauri
}

export function createTauriProjectsService(transport: ProjectsTransport = {}): ProjectsService {
  const invokeFn = transport.invokeFn ?? tauriInvoke
  const isTauriFn = transport.isTauriFn ?? detectTauri

  async function call<T>(
    _operation: string,
    command: string,
    args: Rec | undefined,
    parse: (value: unknown) => T,
  ): Promise<T> {
    if (!isTauriFn()) throw unavailable()
    try {
      return parse(await invokeFn(command, args ? { request: args } : undefined))
    } catch (error) {
      throw normalize(error)
    }
  }

  async function addVariable(
    projectName: string,
    environmentName: string,
    input: { variable: string; source: VariableSourceInput; sensitive?: boolean; required?: boolean; description?: string },
  ): Promise<MutationReceipt> {
    const request: Rec = {
      project: projectName,
      environment: environmentName,
      variable: input.variable,
      sensitive: input.sensitive ?? true,
      required: input.required ?? false,
      description: input.description || null,
    }
    if (input.source.credentialId) {
      request.credentialId = input.source.credentialId
      request.fieldKey = input.source.fieldKey
    } else {
      request.value = input.source.value ?? ""
    }
    return call("variable add", "environment_variable_add", request, (value) => receipt(value, "variable add"))
  }

  async function listUsageEvents(filters: UsageEventFilters = {}): Promise<UsageEventPage> {
    return call("usage events", "usage_list", {
      limit: filters.limit ?? 50,
      projectId: filters.projectId,
      environmentId: filters.environmentId,
      credentialId: filters.credentialId,
      executionId: filters.executionId,
      agentId: filters.agentId,
      cursor: filters.cursor,
    }, (value) => {
      const root = rec(value, "usage events")
      return {
        items: array(root.items, "usage events", 200).map((item) => usageEvent(item, "usage events")),
        nextCursor: optText(root.nextCursor, "usage events", 256),
      }
    })
  }

  return {
    isBackendAvailable() {
      return isTauriFn()
    },
    async listProjects(query) {
      const request: Rec = {}
      if (query?.trim()) request.query = query.trim()
      return call("project list", "project_list", request, (value) => {
        const root = rec(value, "project list")
        return array(root.items, "project list", 1000).map((item) => project(item, "project list"))
      })
    },
    async getProject(projectName) {
      return call("project get", "project_get", { project: projectName }, (value) => {
        const root = rec(value, "project get")
        return {
          project: project(root.project, "project get"),
          environments: array(root.environments, "project get", 256).map((item) => environment(item, "project get")),
        }
      })
    },
    async createProject(name, description, icon, color) {
      return call("project create", "project_create", { name, description: description || null, icon: icon || null, color: color || null }, (value) => receipt(value, "project create"))
    },
    async updateProject(projectName, patch) {
      return call("project update", "project_update", { project: projectName, ...patch }, (value) => receipt(value, "project update"))
    },
    async removeProject(projectName) {
      return call("project remove", "project_remove", { project: projectName }, (value) => removal(value, "project remove"))
    },
    async duplicateProject(projectName, name) {
      return call("project duplicate", "project_duplicate", { project: projectName, name }, (value) => receipt(value, "project duplicate"))
    },
    async setDefaultEnvironment(projectName, environmentName) {
      return call("project default environment", "project_set_default_environment", environmentName ? { project: projectName, environment: environmentName } : { project: projectName }, (value) => receipt(value, "project default environment"))
    },
    async listEnvironments(projectName) {
      return call("environment list", "environment_list", { project: projectName }, (value) => {
        const root = rec(value, "environment list")
        return array(root.items, "environment list", 256).map((item) => environment(item, "environment list"))
      })
    },
    async getEnvironment(projectName, environmentName) {
      return call("environment get", "environment_get", { project: projectName, environment: environmentName }, (value) => {
        const root = rec(value, "environment get")
        return {
          environment: environment(root.environment, "environment get"),
          variables: array(root.variables, "environment get", 1000).map((item) => variable(item, "environment get")),
          revisionHistory: root.revisionHistory == null ? [] : textArray(root.revisionHistory, "environment get", 1000, 256),
        }
      })
    },
    async createEnvironment(projectName, name, description) {
      return call("environment create", "environment_create", { project: projectName, name, description: description || null }, (value) => receipt(value, "environment create"))
    },
    async updateEnvironment(projectName, environmentName, patch) {
      return call("environment update", "environment_update", { project: projectName, environment: environmentName, ...patch }, (value) => receipt(value, "environment update"))
    },
    async removeEnvironment(projectName, environmentName) {
      return call("environment remove", "environment_remove", { project: projectName, environment: environmentName }, (value) => removal(value, "environment remove"))
    },
    async cloneEnvironment(projectName, environmentName, name) {
      return call("environment clone", "environment_clone", { project: projectName, environment: environmentName, name }, (value) => receipt(value, "environment clone"))
    },
    async importPreview(projectName, environmentName, content, conflictStrategy) {
      return call("environment import preview", "environment_import_preview", { project: projectName, environment: environmentName, content, conflictStrategy: conflictStrategy ?? "reject" }, (value) => {
        const operation = "environment import preview"
        const v = rec(value, operation)
        return {
          valid: bool(v.valid, operation),
          errors: textArray(v.errors, operation, 500, 1024),
          variables: array(v.variables, operation, 2000).map((item) => {
            const row = rec(item, operation)
            return {
              name: text(row.name, operation, 256),
              action: text(row.action, operation, 64),
              conflict: bool(row.conflict, operation),
              sensitive: bool(row.sensitive, operation),
            }
          }),
          total: num(v.total, operation),
          newCount: num(v.newCount, operation),
          existingCount: num(v.existingCount, operation),
          conflictCount: num(v.conflictCount, operation),
        }
      })
    },
    async importEnvironment(projectName, environmentName, content, conflictStrategy) {
      return call("environment import", "environment_import", { project: projectName, environment: environmentName, content, conflictStrategy: conflictStrategy ?? "reject" }, (value) => {
        const operation = "environment import"
        const v = rec(value, operation)
        return { ...receipt(value, operation), added: num(v.added, operation), updated: num(v.updated, operation), skipped: num(v.skipped, operation) }
      })
    },
    async compareEnvironments(projectName, environmentName, otherEnvironment) {
      return call("environment compare", "environment_compare", { project: projectName, environment: environmentName, otherEnvironment }, (value) => {
        const operation = "environment compare"
        const v = rec(value, operation)
        return {
          leftEnvironmentId: text(v.leftEnvironmentId, operation, 128),
          rightEnvironmentId: text(v.rightEnvironmentId, operation, 128),
          differences: num(v.differences, operation),
          generatedAt: text(v.generatedAt, operation, 64),
          entries: array(v.entries, operation, 2000).map((item) => {
            const row = rec(item, operation)
            return {
              variableName: text(row.variableName, operation, 256),
              state: text(row.state, operation, 64),
              valueChanged: bool(row.valueChanged, operation),
              sensitivityChanged: bool(row.sensitivityChanged, operation),
            }
          }),
        }
      })
    },
    async validateEnvironment(projectName, environmentName) {
      return call("environment validate", "environment_validate", { project: projectName, environment: environmentName }, (value) => {
        const operation = "environment validate"
        const v = rec(value, operation)
        return {
          environmentId: text(v.environmentId, operation, 128),
          valid: bool(v.valid, operation),
          issues: array(v.issues, operation, 1000).map((item) => {
            const row = rec(item, operation)
            return {
              variableName: optText(row.variableName, operation, 256),
              code: text(row.code, operation, 128),
              message: text(row.message, operation, 1024),
              severity: text(row.severity, operation, 32),
            }
          }),
        }
      })
    },
    addVariable,
    async addDirectVariable(projectName, environmentName, variableName, value) {
      return addVariable(projectName, environmentName, { variable: variableName, source: { value } })
    },
    async updateVariable(projectName, environmentName, variableName, update) {
      const request: Rec = { project: projectName, environment: environmentName, variable: variableName }
      if (update.rename !== undefined) request.rename = update.rename
      if (update.value !== undefined) request.value = update.value
      if (update.credentialId !== undefined) request.credentialId = update.credentialId
      if (update.fieldKey !== undefined) request.fieldKey = update.fieldKey
      if (update.sensitive !== undefined) request.sensitive = update.sensitive
      if (update.required !== undefined) request.required = update.required
      if (update.description !== undefined) request.description = update.description
      if (update.clearValue !== undefined) request.clearValue = update.clearValue
      return call("variable update", "environment_variable_update", request, (value) => receipt(value, "variable update"))
    },
    async removeVariable(projectName, environmentName, variableName) {
      return call("variable remove", "environment_variable_remove", { project: projectName, environment: environmentName, variable: variableName }, (value) => receipt(value, "variable remove"))
    },
    async listExecutions(filters = {}) {
      return call("usage list", "usage_list", { executions: true, limit: filters.limit ?? 200, projectId: filters.projectId, environmentId: filters.environmentId, agentId: filters.agentId }, (value) => {
        const root = rec(value, "usage list")
        return array(root.items, "usage list", 500).map((item) => execution(item, "usage list"))
      })
    },
    listUsageEvents,
    async listCredentialUsage(credentialId, limit = 20) {
      return (await listUsageEvents({ credentialId, limit })).items
    },
    async usageStats() {
      if (!isTauriFn()) throw unavailable()
      try {
        return parseStats(await invokeFn("usage_stats"))
      } catch (error) {
        throw normalize(error)
      }
    },
    async getExecution(executionId) {
      return call("usage execution", "usage_get_execution", { executionId }, (value) => parseExecutionDetails(value, "usage execution"))
    },
    async getExecutionTrace(executionId) {
      return call("usage trace", "usage_trace", { executionId }, (value) => parseExecutionDetails(value, "usage trace"))
    },
    async run(input) {
      const request: Rec = {
        project: input.project,
        environments: input.environments,
        executable: input.executable,
        arguments: input.arguments,
        confirmed: input.confirmed,
      }
      if (input.timeoutMs !== undefined) request.timeoutMs = input.timeoutMs
      return call("execution run", "execution_run", request, (value) => {
        const root = rec(value, "execution run")
        return {
          executionId: text(root.executionId, "execution run", 128),
          status: text(root.status, "execution run", 64),
          exitCode: root.exitCode == null ? undefined : num(root.exitCode, "execution run"),
          stdout: outputText(root.stdout, "execution run"),
          stderr: outputText(root.stderr, "execution run"),
          timedOut: root.timedOut == null ? undefined : bool(root.timedOut, "execution run"),
          outputLimit: root.outputLimit == null ? undefined : bool(root.outputLimit, "execution run"),
          durationMs: optNum(root.durationMs, "execution run"),
        }
      })
    },
  }
}

function parseStats(value: unknown): UsageStats {
  const operation = "usage stats"
  const v = rec(value, operation)
  return {
    totalEvents: num(v.totalEvents, operation),
    totalExecutions: num(v.totalExecutions, operation),
    byProject: usageCounts(v.byProject, operation),
    byEnvironment: usageCounts(v.byEnvironment, operation),
    byCredential: usageCounts(v.byCredential, operation),
    byStatus: usageCounts(v.byStatus, operation),
    firstEventAt: optText(v.firstEventAt, operation, 64),
    lastEventAt: optText(v.lastEventAt, operation, 64),
  }
}

function parseExecutionDetails(value: unknown, operation: string): ExecutionDetails {
  const root = rec(value, operation)
  const exec = rec(root.execution, operation)
  const summary = execution(exec, operation)
  const timelineValue = "timeline" in exec ? exec.timeline : root.timeline
  return {
    execution: {
      ...summary,
      arguments: textArray(exec.arguments, operation, 128),
      workingDirectory: text(exec.workingDirectory, operation, 4096),
      environmentIds: textArray(exec.environmentIds, operation, 8, 128),
      environmentRevisions: array(exec.environmentRevisions, operation, 8).map((item) => num(item, operation)),
      credentialReferences: array(exec.credentialReferences, operation, 1000).map((item) => {
        const row = rec(item, operation)
        return {
          credentialId: text(row.credentialId, operation, 128),
          credentialRevision: num(row.credentialRevision, operation),
          fieldKey: text(row.fieldKey, operation, 128),
        }
      }),
      authorizedVariableCount: num(exec.authorizedVariableCount, operation),
      deliveredVariableCount: num(exec.deliveredVariableCount, operation),
      terminationReason: optText(exec.terminationReason, operation, 128),
      cleanupOutcome: optText(exec.cleanupOutcome, operation, 128),
      processId: optNum(exec.processId, operation),
      runnerProcessId: num(exec.runnerProcessId, operation),
    },
    timeline: array(timelineValue, operation, 128).map((item) => usageEvent(item, operation)),
  }
}
