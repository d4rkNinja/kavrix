import { invoke as tauriInvoke, isTauri as detectTauri } from "@tauri-apps/api/core"
import { CredentialServiceError } from "@/features/credentials/service"
import type {
  ActiveExecutionRow,
  ActivityHeatmap,
  AgentUsageRow,
  AnalyticsRange,
  AnalyticsSeries,
  AnalyticsTotals,
  CategoryCount,
  CoverageSummary,
  CredentialActivityRow,
  CredentialDependencyEdge,
  CredentialUsageRow,
  CredentialsDashboard,
  CredentialsOverview,
  DashboardRequest,
  DistributionGroup,
  DistributionRow,
  DurationStats,
  EnvironmentUsageRow,
  ExecutionRow,
  ExpiryBuckets,
  FailureClassRow,
  ForecastPoint,
  HealthFinding,
  HeatmapCell,
  LifecycleBucket,
  LifecycleSeries,
  OutcomeBucket,
  OutcomeCount,
  OutcomeSeries,
  PolicyDenialGroup,
  ProjectConfigSummary,
  ProjectFinding,
  ProjectUsageRow,
  EnvironmentConfigRow,
  ExecutableUsageRow,
  ProjectHeatmaps,
  ProjectsDashboard,
  ProjectsOverview,
  RetentionSummary,
  RotationSummary,
  SeriesBucket,
  SourceCount,
  ThresholdCrossing,
  UsageForecast,
} from "./contracts"

/**
 * Typed transport for the shared analytics commands.
 *
 * Every response is validated field by field with bounds before it reaches
 * React. A malformed response fails closed into a `CredentialServiceError`
 * instead of rendering a partial or invented statistic.
 */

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
    message: error instanceof Error ? error.message : "The analytics operation failed.",
  })
}

function rec(value: unknown, operation: string): Rec {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw malformed(operation)
  return value as Rec
}

function text(value: unknown, operation: string, max = 4096): string {
  if (typeof value !== "string" || value.length > max || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/.test(value)) {
    throw malformed(operation)
  }
  return value
}

function optText(value: unknown, operation: string, max = 4096): string | null {
  if (value == null) return null
  return text(value, operation, max)
}

function count(value: unknown, operation: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw malformed(operation)
  return value
}

function optCount(value: unknown, operation: string): number | null {
  if (value == null) return null
  return count(value, operation)
}

function fraction(value: unknown, operation: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) throw malformed(operation)
  return value
}

function bool(value: unknown, operation: string): boolean {
  if (typeof value !== "boolean") throw malformed(operation)
  return value
}

function array(value: unknown, operation: string, max: number): unknown[] {
  if (!Array.isArray(value) || value.length > max) throw malformed(operation)
  return value
}

function textArray(value: unknown, operation: string, maxItems: number, maxLength = 256): string[] {
  return array(value, operation, maxItems).map((entry) => text(entry, operation, maxLength))
}

function timestamp(value: unknown, operation: string): string {
  const parsed = text(value, operation, 64)
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(parsed)) throw malformed(operation)
  return parsed
}

function optTimestamp(value: unknown, operation: string): string | null {
  if (value == null) return null
  return timestamp(value, operation)
}

function range(value: unknown, operation: string): AnalyticsRange {
  const v = rec(value, operation)
  const bucket = text(v.bucket, operation, 8)
  if (bucket !== "hour" && bucket !== "day") throw malformed(operation)
  return { since: timestamp(v.since, operation), until: timestamp(v.until, operation), bucket }
}

function totals(value: unknown, operation: string): AnalyticsTotals {
  const v = rec(value, operation)
  return {
    events: count(v.events, operation),
    executions: count(v.executions, operation),
    deliveries: count(v.deliveries, operation),
    denied: count(v.denied, operation),
    durationMs: count(v.durationMs, operation),
    references: count(v.references, operation),
  }
}

function seriesBucket(value: unknown, operation: string): SeriesBucket {
  const v = rec(value, operation)
  return {
    start: timestamp(v.start, operation),
    label: text(v.label, operation, 32),
    ...totals(v, operation),
    reveals: count(v.reveals, operation),
    copies: count(v.copies, operation),
  }
}

function series(value: unknown, operation: string): AnalyticsSeries {
  const v = rec(value, operation)
  return {
    buckets: array(v.buckets, operation, 2_200).map((entry) => seriesBucket(entry, operation)),
    totals: totals(v.totals, operation),
    previous: v.previous == null ? null : totals(v.previous, operation),
    average: fraction(v.average, operation),
    peak: count(v.peak, operation),
    peakStart: optTimestamp(v.peakStart, operation),
  }
}

function categories(value: unknown, operation: string, max = 64): CategoryCount[] {
  return array(value, operation, max).map((entry) => {
    const v = rec(entry, operation)
    return {
      id: text(v.id, operation, 128),
      label: text(v.label, operation, 128),
      count: count(v.count, operation),
    }
  })
}

function retention(value: unknown, operation: string): RetentionSummary {
  const v = rec(value, operation)
  return {
    retainedEvents: count(v.retainedEvents, operation),
    maxEvents: count(v.maxEvents, operation),
    retainedExecutions: count(v.retainedExecutions, operation),
    maxExecutions: count(v.maxExecutions, operation),
  }
}

function heatmapCell(value: unknown, operation: string): HeatmapCell {
  const v = rec(value, operation)
  return { date: text(v.date, operation, 10), count: count(v.count, operation) }
}

function heatmap(value: unknown, operation: string): ActivityHeatmap {
  const v = rec(value, operation)
  return {
    cells: array(v.cells, operation, 400).map((entry) => heatmapCell(entry, operation)),
    max: count(v.max, operation),
  }
}

function credentialsOverview(value: unknown, operation: string): CredentialsOverview {
  const v = rec(value, operation)
  return {
    totalCredentials: count(v.totalCredentials, operation),
    recordedReferences: count(v.recordedReferences, operation),
    credentialsReferenced: count(v.credentialsReferenced, operation),
    deniedExecutions: count(v.deniedExecutions, operation),
    attention: count(v.attention, operation),
    projectReferenced: count(v.projectReferenced, operation),
    lastRecordedAt: optTimestamp(v.lastRecordedAt, operation),
    totalSecureNotes: count(v.totalSecureNotes, operation),
    noRecordedUsage: count(v.noRecordedUsage, operation),
    expiringSoon: count(v.expiringSoon, operation),
    rotationOverdue: count(v.rotationOverdue, operation),
    recordedDeniedAttempts: count(v.recordedDeniedAttempts, operation),
  }
}

function distributionRow(value: unknown, operation: string): DistributionRow {
  const v = rec(value, operation)
  return {
    id: text(v.id, operation, 256),
    label: text(v.label, operation, 256),
    count: count(v.count, operation),
    total: count(v.total, operation),
    truncated: bool(v.truncated, operation),
  }
}

function distributionGroup(value: unknown, operation: string): DistributionGroup {
  const v = rec(value, operation)
  return {
    id: text(v.id, operation, 64),
    label: text(v.label, operation, 128),
    unit: text(v.unit, operation, 32),
    rows: array(v.rows, operation, 64).map((entry) => distributionRow(entry, operation)),
    truncated: bool(v.truncated, operation),
  }
}

function coverageSummary(value: unknown, operation: string): CoverageSummary {
  const v = rec(value, operation)
  return {
    retainedEvents: count(v.retainedEvents, operation),
    maxEvents: count(v.maxEvents, operation),
    retainedExecutions: count(v.retainedExecutions, operation),
    maxExecutions: count(v.maxExecutions, operation),
    earliestEventAt: optTimestamp(v.earliestEventAt, operation),
    earliestExecutionAt: optTimestamp(v.earliestExecutionAt, operation),
    executionsAtCap: bool(v.executionsAtCap, operation),
    eventsAtCap: bool(v.eventsAtCap, operation),
    windowStartCovered: bool(v.windowStartCovered, operation),
    windowEndCovered: bool(v.windowEndCovered, operation),
  }
}

function sourceCount(value: unknown, operation: string): SourceCount {
  const v = rec(value, operation)
  return {
    id: text(v.id, operation, 64),
    label: text(v.label, operation, 128),
    executions: count(v.executions, operation),
    deliveries: count(v.deliveries, operation),
    denied: count(v.denied, operation),
    references: count(v.references, operation),
  }
}

function lifecycleBucket(value: unknown, operation: string): LifecycleBucket {
  const v = rec(value, operation)
  return {
    start: timestamp(v.start, operation),
    label: text(v.label, operation, 32),
    created: count(v.created, operation),
    updated: count(v.updated, operation),
    deleted: count(v.deleted, operation),
  }
}

function lifecycleSeries(value: unknown, operation: string): LifecycleSeries {
  const v = rec(value, operation)
  return {
    buckets: array(v.buckets, operation, 2_200).map((entry) => lifecycleBucket(entry, operation)),
    includeDeletedHistory: bool(v.includeDeletedHistory, operation),
    snapshotBounded: bool(v.snapshotBounded, operation),
  }
}

function expiryBuckets(value: unknown, operation: string): ExpiryBuckets {
  const v = rec(value, operation)
  return {
    expired: count(v.expired, operation),
    within7Days: count(v.within7Days, operation),
    within30Days: count(v.within30Days, operation),
    within90Days: count(v.within90Days, operation),
    later: count(v.later, operation),
    noExpiry: count(v.noExpiry, operation),
    total: count(v.total, operation),
  }
}

function rotationSummary(value: unknown, operation: string): RotationSummary {
  const v = rec(value, operation)
  return {
    overdue: count(v.overdue, operation),
    dueSoon: count(v.dueSoon, operation),
    current: count(v.current, operation),
    noInterval: count(v.noInterval, operation),
    total: count(v.total, operation),
    intervalBased: bool(v.intervalBased, operation),
  }
}

function credentialUsageRow(value: unknown, operation: string): CredentialUsageRow {
  const v = rec(value, operation)
  return {
    credentialId: text(v.credentialId, operation, 256),
    name: text(v.name, operation, 256),
    templateId: text(v.templateId, operation, 128),
    references: count(v.references, operation),
    projects: count(v.projects, operation),
    lastRecordedAt: optTimestamp(v.lastRecordedAt, operation),
  }
}

function healthFinding(value: unknown, operation: string): HealthFinding {
  const v = rec(value, operation)
  return {
    credentialId: text(v.credentialId, operation, 256),
    name: text(v.name, operation, 256),
    kind: text(v.kind, operation, 64),
    detail: text(v.detail, operation, 512),
  }
}

function activityRow(value: unknown, operation: string): CredentialActivityRow {
  const v = rec(value, operation)
  return {
    timestamp: timestamp(v.timestamp, operation),
    credentialId: optText(v.credentialId, operation, 256),
    credentialName: optText(v.credentialName, operation, 256),
    operation: text(v.operation, operation, 64),
    source: text(v.source, operation, 64),
    result: text(v.result, operation, 64),
  }
}

export function parseCredentialsDashboard(value: unknown): CredentialsDashboard {
  const operation = "credentials dashboard"
  const v = rec(value, operation)
  return {
    generatedAt: timestamp(v.generatedAt, operation),
    range: range(v.range, operation),
    overview: credentialsOverview(v.overview, operation),
    series: series(v.series, operation),
    distribution: categories(v.distribution, operation),
    ranking: array(v.ranking, operation, 20).map((entry) => credentialUsageRow(entry, operation)),
    health: array(v.health, operation, 10_000).map((entry) => healthFinding(entry, operation)),
    heatmap: heatmap(v.heatmap, operation),
    recent: array(v.recent, operation, 20).map((entry) => activityRow(entry, operation)),
    retention: retention(v.retention, operation),
    coverage: coverageSummary(v.coverage, operation),
    distributions: array(v.distributions, operation, 8).map((entry) =>
      distributionGroup(entry, operation),
    ),
    sources: array(v.sources, operation, 32).map((entry) => sourceCount(entry, operation)),
    lifecycle: lifecycleSeries(v.lifecycle, operation),
    expiry: expiryBuckets(v.expiry, operation),
    rotation: rotationSummary(v.rotation, operation),
    healthDistribution: categories(v.healthDistribution, operation),
    topCredentialIds: textArray(v.topCredentialIds, operation, 20, 256),
  }
}

function projectsOverview(value: unknown, operation: string): ProjectsOverview {
  const v = rec(value, operation)
  return {
    totalProjects: count(v.totalProjects, operation),
    totalEnvironments: count(v.totalEnvironments, operation),
    executions: count(v.executions, operation),
    deliveries: count(v.deliveries, operation),
    denied: count(v.denied, operation),
    references: count(v.references, operation),
    activeExecutions: count(v.activeExecutions, operation),
    attention: count(v.attention, operation),
    lastRecordedAt: optTimestamp(v.lastRecordedAt, operation),
    successfulExecutions: count(v.successfulExecutions, operation),
    failedExecutions: count(v.failedExecutions, operation),
    finishedExecutions: count(v.finishedExecutions, operation),
    linkedCredentials: count(v.linkedCredentials, operation),
    recordedAgentIdentities: count(v.recordedAgentIdentities, operation),
    unattributedExecutions: count(v.unattributedExecutions, operation),
    successRate: v.successRate == null ? null : fraction(v.successRate, operation),
  }
}

function outcomeBucket(value: unknown, operation: string): OutcomeBucket {
  const v = rec(value, operation)
  return {
    start: timestamp(v.start, operation),
    label: text(v.label, operation, 32),
    completed: count(v.completed, operation),
    failed: count(v.failed, operation),
    denied: count(v.denied, operation),
    cancelled: count(v.cancelled, operation),
    timedOut: count(v.timedOut, operation),
    interrupted: count(v.interrupted, operation),
    terminated: count(v.terminated, operation),
    active: count(v.active, operation),
    other: count(v.other, operation),
  }
}

function outcomeSeries(value: unknown, operation: string): OutcomeSeries {
  const v = rec(value, operation)
  return {
    buckets: array(v.buckets, operation, 2_200).map((entry) => outcomeBucket(entry, operation)),
  }
}

function projectConfigSummary(value: unknown, operation: string): ProjectConfigSummary {
  const v = rec(value, operation)
  return {
    projectId: text(v.projectId, operation, 256),
    name: text(v.name, operation, 256),
    icon: optText(v.icon, operation, 256),
    environments: count(v.environments, operation),
    configuredVariables: count(v.configuredVariables, operation),
    directValues: count(v.directValues, operation),
    credentialReferences: count(v.credentialReferences, operation),
    unresolvedReferences: count(v.unresolvedReferences, operation),
    resolvedReferences: count(v.resolvedReferences, operation),
    linkedCredentials: count(v.linkedCredentials, operation),
    recordedExecutions: count(v.recordedExecutions, operation),
    lastRecordedAt: optTimestamp(v.lastRecordedAt, operation),
    findings: count(v.findings, operation),
  }
}

function failureClassRow(value: unknown, operation: string): FailureClassRow {
  const v = rec(value, operation)
  return {
    id: text(v.id, operation, 128),
    label: text(v.label, operation, 128),
    count: count(v.count, operation),
  }
}

function credentialDependencyEdge(value: unknown, operation: string): CredentialDependencyEdge {
  const v = rec(value, operation)
  return {
    credentialId: text(v.credentialId, operation, 256),
    credentialName: text(v.credentialName, operation, 256),
    projectId: text(v.projectId, operation, 256),
    projectName: text(v.projectName, operation, 256),
    references: count(v.references, operation),
    executions: count(v.executions, operation),
    lastRecordedAt: optTimestamp(v.lastRecordedAt, operation),
  }
}

function policyDenialGroup(value: unknown, operation: string): PolicyDenialGroup {
  const v = rec(value, operation)
  return {
    id: text(v.id, operation, 512),
    label: text(v.label, operation, 512),
    denied: count(v.denied, operation),
  }
}

function projectUsageRow(value: unknown, operation: string): ProjectUsageRow {
  const v = rec(value, operation)
  return {
    projectId: text(v.projectId, operation, 256),
    name: text(v.name, operation, 256),
    executions: count(v.executions, operation),
    deliveries: count(v.deliveries, operation),
    denied: count(v.denied, operation),
    durationMs: count(v.durationMs, operation),
    lastRecordedAt: optTimestamp(v.lastRecordedAt, operation),
  }
}

function environmentUsageRow(value: unknown, operation: string): EnvironmentUsageRow {
  const v = rec(value, operation)
  return {
    id: text(v.id, operation, 1_024),
    projectId: text(v.projectId, operation, 256),
    projectName: text(v.projectName, operation, 256),
    environmentId: text(v.environmentId, operation, 256),
    environmentName: text(v.environmentName, operation, 256),
    executions: count(v.executions, operation),
    successful: count(v.successful, operation),
    failed: count(v.failed, operation),
    denied: count(v.denied, operation),
    configuredVariables: count(v.configuredVariables, operation),
    credentialReferences: count(v.credentialReferences, operation),
    missing: bool(v.missing, operation),
  }
}

function agentUsageRow(value: unknown, operation: string): AgentUsageRow {
  const v = rec(value, operation)
  return {
    agentId: optText(v.agentId, operation, 256),
    label: text(v.label, operation, 256),
    source: text(v.source, operation, 32),
    executions: count(v.executions, operation),
    successful: count(v.successful, operation),
    deliveries: count(v.deliveries, operation),
    denied: count(v.denied, operation),
    references: count(v.references, operation),
    lastRecordedAt: optTimestamp(v.lastRecordedAt, operation),
  }
}

function durationStats(value: unknown, operation: string): DurationStats {
  const v = rec(value, operation)
  return {
    recorded: count(v.recorded, operation),
    medianMs: optCount(v.medianMs, operation),
    averageMs: optCount(v.averageMs, operation),
    p95Ms: optCount(v.p95Ms, operation),
    longestMs: optCount(v.longestMs, operation),
    buckets: categories(v.buckets, operation, 16),
  }
}

function activeExecution(value: unknown, operation: string): ActiveExecutionRow {
  const v = rec(value, operation)
  return {
    executionId: text(v.executionId, operation, 256),
    projectId: text(v.projectId, operation, 256),
    projectName: text(v.projectName, operation, 256),
    environmentNames: textArray(v.environmentNames, operation, 8),
    executable: text(v.executable, operation, 4096),
    status: text(v.status, operation, 64),
    processId: optCount(v.processId, operation),
    runnerProcessId: count(v.runnerProcessId, operation),
    agentId: optText(v.agentId, operation, 256),
    requestedAt: timestamp(v.requestedAt, operation),
    startedAt: optTimestamp(v.startedAt, operation),
    ageMs: count(v.ageMs, operation),
    stale: bool(v.stale, operation),
  }
}

function forecastPoint(value: unknown, operation: string): ForecastPoint {
  const v = rec(value, operation)
  return {
    start: timestamp(v.start, operation),
    label: text(v.label, operation, 32),
    actual: optCount(v.actual, operation),
    projected: optCount(v.projected, operation),
  }
}

function thresholdCrossing(value: unknown, operation: string): ThresholdCrossing {
  const v = rec(value, operation)
  return { timestamp: timestamp(v.timestamp, operation), projected: bool(v.projected, operation) }
}

function usageForecast(value: unknown, operation: string): UsageForecast {
  const v = rec(value, operation)
  return {
    metric: text(v.metric, operation, 32),
    enabled: bool(v.enabled, operation),
    reason: optText(v.reason, operation, 256),
    observed: count(v.observed, operation),
    elapsedFraction: fraction(v.elapsedFraction, operation),
    projectedTotal: count(v.projectedTotal, operation),
    likelyLow: count(v.likelyLow, operation),
    likelyHigh: count(v.likelyHigh, operation),
    threshold: optCount(v.threshold, operation),
    thresholdCrossing: v.thresholdCrossing == null ? null : thresholdCrossing(v.thresholdCrossing, operation),
    points: array(v.points, operation, 2_200).map((entry) => forecastPoint(entry, operation)),
  }
}

function projectFinding(value: unknown, operation: string): ProjectFinding {
  const v = rec(value, operation)
  return {
    projectId: text(v.projectId, operation, 256),
    projectName: text(v.projectName, operation, 256),
    kind: text(v.kind, operation, 64),
    severity: text(v.severity, operation, 16),
    detail: text(v.detail, operation, 1_024),
    action: text(v.action, operation, 1_024),
  }
}

function executionRow(value: unknown, operation: string): ExecutionRow {
  const v = rec(value, operation)
  return {
    executionId: text(v.executionId, operation, 256),
    projectId: text(v.projectId, operation, 256),
    projectName: text(v.projectName, operation, 256),
    status: text(v.status, operation, 64),
    requestedAt: timestamp(v.requestedAt, operation),
    startedAt: optTimestamp(v.startedAt, operation),
    completedAt: optTimestamp(v.completedAt, operation),
    durationMs: optCount(v.durationMs, operation),
    agentId: optText(v.agentId, operation, 256),
    environmentNames: textArray(v.environmentNames, operation, 8),
    executable: text(v.executable, operation, 4096),
  }
}

function outcomeCount(value: unknown, operation: string): OutcomeCount {
  const v = rec(value, operation)
  return {
    id: text(v.id, operation, 64),
    label: text(v.label, operation, 64),
    count: count(v.count, operation),
    active: bool(v.active, operation),
  }
}


function environmentConfigRow(value: unknown, operation: string): EnvironmentConfigRow {
  const v = rec(value, operation)
  return {
    id: text(v.id, operation, 1_024),
    projectId: text(v.projectId, operation, 256),
    projectName: text(v.projectName, operation, 256),
    environmentId: text(v.environmentId, operation, 256),
    environmentName: text(v.environmentName, operation, 256),
    configuredVariables: count(v.configuredVariables, operation),
    directValues: count(v.directValues, operation),
    credentialReferences: count(v.credentialReferences, operation),
    unresolvedReferences: count(v.unresolvedReferences, operation),
    resolvedReferences: count(v.resolvedReferences, operation),
  }
}

function executableUsageRow(value: unknown, operation: string): ExecutableUsageRow {
  const v = rec(value, operation)
  return {
    executable: text(v.executable, operation, 4096),
    executions: count(v.executions, operation),
    successful: count(v.successful, operation),
    denied: count(v.denied, operation),
    references: count(v.references, operation),
    lastRecordedAt: optTimestamp(v.lastRecordedAt, operation),
  }
}

function projectHeatmaps(value: unknown, operation: string): ProjectHeatmaps {
  const v = rec(value, operation)
  return {
    executions: heatmap(v.executions, operation),
    injections: heatmap(v.injections, operation),
    denials: heatmap(v.denials, operation),
  }
}

export function parseProjectsDashboard(value: unknown): ProjectsDashboard {
  const operation = "projects dashboard"
  const v = rec(value, operation)
  return {
    generatedAt: timestamp(v.generatedAt, operation),
    range: range(v.range, operation),
    overview: projectsOverview(v.overview, operation),
    series: series(v.series, operation),
    heatmap: heatmap(v.heatmap, operation),
    outcomes: array(v.outcomes, operation, 16).map((entry) => outcomeCount(entry, operation)),
    projects: array(v.projects, operation, 1_000).map((entry) => projectUsageRow(entry, operation)),
    environments: array(v.environments, operation, 10_000).map((entry) => environmentUsageRow(entry, operation)),
    agents: array(v.agents, operation, 1_000).map((entry) => agentUsageRow(entry, operation)),
    duration: durationStats(v.duration, operation),
    active: array(v.active, operation, 500).map((entry) => activeExecution(entry, operation)),
    forecast: usageForecast(v.forecast, operation),
    attention: array(v.attention, operation, 10_000).map((entry) => projectFinding(entry, operation)),
    recent: array(v.recent, operation, 20).map((entry) => executionRow(entry, operation)),
    retention: retention(v.retention, operation),
    coverage: coverageSummary(v.coverage, operation),
    outcomeSeries: outcomeSeries(v.outcomeSeries, operation),
    configurations: array(v.configurations, operation, 1_000).map((entry) =>
      projectConfigSummary(entry, operation),
    ),
    failureClasses: array(v.failureClasses, operation, 64).map((entry) =>
      failureClassRow(entry, operation),
    ),
    dependencies: array(v.dependencies, operation, 200).map((entry) =>
      credentialDependencyEdge(entry, operation),
    ),
    policyDenials: array(v.policyDenials, operation, 64).map((entry) =>
      policyDenialGroup(entry, operation),
    ),
    environmentInventory: array(v.environmentInventory, operation, 10_000).map((entry) =>
      environmentConfigRow(entry, operation),
    ),
    executables: array(v.executables, operation, 24).map((entry) => executableUsageRow(entry, operation)),
    heatmaps: projectHeatmaps(v.heatmaps, operation),
    findingDistribution: categories(v.findingDistribution, operation, 64),
  }
}

function requestArgs(request: DashboardRequest): Rec {
  const args: Rec = {}
  if (request.vaultId) args.vaultId = request.vaultId
  if (request.since) args.since = request.since
  if (request.until) args.until = request.until
  if (request.bucket) args.bucket = request.bucket
  if (request.projectId) args.projectId = request.projectId
  if (request.environmentId) args.environmentId = request.environmentId
  if (request.agentId) args.agentId = request.agentId
  if (request.outcome) args.outcome = request.outcome
  if (request.forecastMetric) args.forecastMetric = request.forecastMetric
  if (request.forecastThreshold !== undefined) args.forecastThreshold = request.forecastThreshold
  return args
}

export interface DashboardService {
  isBackendAvailable(): boolean
  credentialsDashboard(request?: DashboardRequest): Promise<CredentialsDashboard>
  projectsDashboard(request?: DashboardRequest): Promise<ProjectsDashboard>
}

export interface DashboardTransport {
  invokeFn?: typeof tauriInvoke
  isTauriFn?: typeof detectTauri
}

export function createTauriDashboardService(transport: DashboardTransport = {}): DashboardService {
  const invokeFn = transport.invokeFn ?? tauriInvoke
  const isTauriFn = transport.isTauriFn ?? detectTauri

  async function call<T>(command: string, request: DashboardRequest, parse: (value: unknown) => T): Promise<T> {
    if (!isTauriFn()) throw unavailable()
    try {
      return parse(await invokeFn(command, { request: requestArgs(request) }))
    } catch (error) {
      throw normalize(error)
    }
  }

  return {
    isBackendAvailable() {
      return isTauriFn()
    },
    credentialsDashboard(request = {}) {
      return call("analytics_credentials_dashboard", request, parseCredentialsDashboard)
    },
    projectsDashboard(request = {}) {
      return call("analytics_projects_dashboard", request, parseProjectsDashboard)
    },
  }
}
