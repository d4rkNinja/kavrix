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
  totalSecureNotes: number
  noRecordedUsage: number
  expiringSoon: number
  rotationOverdue: number
  recordedDeniedAttempts: number
}

export interface DistributionRow {
  id: string
  label: string
  count: number
  total: number
  truncated: boolean
}

export interface DistributionGroup {
  id: string
  label: string
  unit: string
  rows: DistributionRow[]
  truncated: boolean
}

export interface CoverageSummary {
  retainedEvents: number
  maxEvents: number
  retainedExecutions: number
  maxExecutions: number
  earliestEventAt: string | null
  earliestExecutionAt: string | null
  executionsAtCap: boolean
  eventsAtCap: boolean
  windowStartCovered: boolean
  windowEndCovered: boolean
}

export interface SourceCount {
  id: string
  label: string
  executions: number
  deliveries: number
  denied: number
  references: number
}

export interface LifecycleBucket {
  start: string
  label: string
  created: number
  updated: number
  deleted: number
}

export interface LifecycleSeries {
  buckets: LifecycleBucket[]
  includeDeletedHistory: boolean
  snapshotBounded: boolean
}

export interface ExpiryBuckets {
  expired: number
  within7Days: number
  within30Days: number
  within90Days: number
  later: number
  noExpiry: number
  total: number
}

export interface RotationSummary {
  overdue: number
  dueSoon: number
  current: number
  noInterval: number
  total: number
  intervalBased: boolean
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
  coverage: CoverageSummary
  distributions: DistributionGroup[]
  sources: SourceCount[]
  lifecycle: LifecycleSeries
  expiry: ExpiryBuckets
  rotation: RotationSummary
  healthDistribution: CategoryCount[]
  topCredentialIds: string[]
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
  successfulExecutions: number
  failedExecutions: number
  finishedExecutions: number
  linkedCredentials: number
  recordedAgentIdentities: number
  unattributedExecutions: number
  successRate: number | null
}

export interface OutcomeBucket {
  start: string
  label: string
  completed: number
  failed: number
  denied: number
  cancelled: number
  timedOut: number
  interrupted: number
  terminated: number
  active: number
  other: number
}

export interface OutcomeSeries {
  buckets: OutcomeBucket[]
}

export interface ProjectConfigSummary {
  projectId: string
  name: string
  icon: string | null
  environments: number
  configuredVariables: number
  directValues: number
  credentialReferences: number
  unresolvedReferences: number
  resolvedReferences: number
  linkedCredentials: number
  recordedExecutions: number
  lastRecordedAt: string | null
  findings: number
}

export interface FailureClassRow {
  id: string
  label: string
  count: number
}

export interface CredentialDependencyEdge {
  credentialId: string
  credentialName: string
  projectId: string
  projectName: string
  references: number
  executions: number
  lastRecordedAt: string | null
}

export interface PolicyDenialGroup {
  id: string
  label: string
  denied: number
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
  successful: number
  failed: number
  denied: number
  configuredVariables: number
  credentialReferences: number
  missing: boolean
}

export interface AgentUsageRow {
  agentId: string | null
  label: string
  source: string
  executions: number
  successful: number
  deliveries: number
  denied: number
  references: number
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
  severity: "info" | "warning" | "critical" | string
  detail: string
  action: string
}

export interface ExecutionRow {
  executionId: string
  projectId: string
  projectName: string
  status: string
  requestedAt: string
  startedAt: string | null
  completedAt: string | null
  durationMs: number | null
  agentId: string | null
  environmentNames: string[]
  executable: string
}

export interface EnvironmentConfigRow {
  id: string
  projectId: string
  projectName: string
  environmentId: string
  environmentName: string
  configuredVariables: number
  directValues: number
  credentialReferences: number
  unresolvedReferences: number
  resolvedReferences: number
}

export interface ExecutableUsageRow {
  executable: string
  executions: number
  successful: number
  denied: number
  references: number
  lastRecordedAt: string | null
}

export interface ProjectHeatmaps {
  executions: ActivityHeatmap
  injections: ActivityHeatmap
  denials: ActivityHeatmap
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
  coverage: CoverageSummary
  outcomeSeries: OutcomeSeries
  configurations: ProjectConfigSummary[]
  failureClasses: FailureClassRow[]
  dependencies: CredentialDependencyEdge[]
  policyDenials: PolicyDenialGroup[]
  environmentInventory: EnvironmentConfigRow[]
  executables: ExecutableUsageRow[]
  heatmaps: ProjectHeatmaps
  findingDistribution: CategoryCount[]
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
  outcome?: string
  forecastMetric?: ForecastMetric
  forecastThreshold?: number
}
