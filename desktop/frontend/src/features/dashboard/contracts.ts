/**
 * Typed contracts for the shared Rust analytics service.
 *
 * These mirror the camelCase serialization of the read-only aggregation
 * outputs in `src/modules/activity/analytics.rs`. They carry counts, labels,
 * stable identities, and timestamps only: no secret value, environment value,
 * or captured output has a field here.
 */

export type AnalyticsBucket = "hour" | "day"

export interface AnalyticsRange {
  since: string
  until: string
  bucket: AnalyticsBucket
}

export interface AnalyticsTotals {
  events: number
  executions: number
  deliveries: number
  denied: number
  durationMs: number
  references: number
}

export interface SeriesBucket extends AnalyticsTotals {
  start: string
  label: string
  reveals: number
  copies: number
}

export interface AnalyticsSeries {
  buckets: SeriesBucket[]
  totals: AnalyticsTotals
  previous: AnalyticsTotals | null
  average: number
  peak: number
  peakStart: string | null
}

export interface CategoryCount {
  id: string
  label: string
  count: number
}

export interface RetentionSummary {
  retainedEvents: number
  maxEvents: number
  retainedExecutions: number
  maxExecutions: number
}

export interface HeatmapCell {
  date: string
  count: number
}

export interface ActivityHeatmap {
  cells: HeatmapCell[]
  max: number
}

export interface CredentialsOverview {
  totalCredentials: number
  recordedReferences: number
  credentialsReferenced: number
  deniedExecutions: number
  attention: number
  projectReferenced: number
  lastRecordedAt: string | null
}

export interface CredentialUsageRow {
  credentialId: string
  name: string
  templateId: string
  references: number
  projects: number
  lastRecordedAt: string | null
}

export interface HealthFinding {
  credentialId: string
  name: string
  kind: string
  detail: string
}

export interface CredentialActivityRow {
  timestamp: string
  credentialId: string | null
  credentialName: string | null
  operation: string
  source: string
  result: string
}

export interface CredentialsDashboard {
  generatedAt: string
  range: AnalyticsRange
  overview: CredentialsOverview
  series: AnalyticsSeries
  distribution: CategoryCount[]
  ranking: CredentialUsageRow[]
  health: HealthFinding[]
  heatmap: ActivityHeatmap
  recent: CredentialActivityRow[]
  retention: RetentionSummary
}

export interface ProjectsOverview {
  totalProjects: number
  totalEnvironments: number
  executions: number
  deliveries: number
  denied: number
  references: number
  activeExecutions: number
  attention: number
  lastRecordedAt: string | null
}

export interface ProjectUsageRow {
  projectId: string
  name: string
  executions: number
  deliveries: number
  denied: number
  durationMs: number
  lastRecordedAt: string | null
}

export interface EnvironmentUsageRow {
  id: string
  projectId: string
  projectName: string
  environmentId: string
  environmentName: string
  executions: number
  configuredVariables: number
  credentialReferences: number
  missing: boolean
}

export interface AgentUsageRow {
  agentId: string | null
  label: string
  source: string
  executions: number
  deliveries: number
  denied: number
  lastRecordedAt: string | null
}

export interface DurationStats {
  recorded: number
  medianMs: number | null
  averageMs: number | null
  p95Ms: number | null
  longestMs: number | null
  buckets: CategoryCount[]
}

export interface ActiveExecutionRow {
  executionId: string
  projectId: string
  projectName: string
  environmentNames: string[]
  executable: string
  status: string
  processId: number | null
  runnerProcessId: number
  agentId: string | null
  requestedAt: string
  startedAt: string | null
  ageMs: number
  stale: boolean
}

export interface ForecastPoint {
  start: string
  label: string
  actual: number | null
  projected: number | null
}

export interface ThresholdCrossing {
  timestamp: string
  projected: boolean
}

export interface UsageForecast {
  metric: string
  enabled: boolean
  reason: string | null
  observed: number
  elapsedFraction: number
  projectedTotal: number
  likelyLow: number
  likelyHigh: number
  threshold: number | null
  thresholdCrossing: ThresholdCrossing | null
  points: ForecastPoint[]
}

export interface ProjectFinding {
  projectId: string
  projectName: string
  kind: string
  detail: string
}

export interface ExecutionRow {
  executionId: string
  projectId: string
  projectName: string
  status: string
  requestedAt: string
  durationMs: number | null
  agentId: string | null
  environmentNames: string[]
  executable: string
}

export interface ProjectsDashboard {
  generatedAt: string
  range: AnalyticsRange
  overview: ProjectsOverview
  series: AnalyticsSeries
  heatmap: ActivityHeatmap
  outcomes: OutcomeCount[]
  projects: ProjectUsageRow[]
  environments: EnvironmentUsageRow[]
  agents: AgentUsageRow[]
  duration: DurationStats
  active: ActiveExecutionRow[]
  forecast: UsageForecast
  attention: ProjectFinding[]
  recent: ExecutionRow[]
  retention: RetentionSummary
}

export interface OutcomeCount {
  id: string
  label: string
  count: number
  active: boolean
}

export type ForecastMetric = "executions" | "deliveries" | "denied" | "duration" | "references"

export interface DashboardRequest {
  vaultId?: string
  since?: string
  until?: string
  bucket?: AnalyticsBucket
  projectId?: string
  environmentId?: string
  agentId?: string
  forecastMetric?: ForecastMetric
  forecastThreshold?: number
}
