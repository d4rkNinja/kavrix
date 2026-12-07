export const START = "2026-01-01T00:00:00.000Z"
export const END = "2026-01-08T00:00:00.000Z"

const totals = {
  events: 2,
  executions: 1,
  deliveries: 1,
  denied: 0,
  durationMs: 1500,
  references: 1,
}

export const series = {
  buckets: [{ start: START, label: "01-01", ...totals, reveals: 1, copies: 0 }],
  totals,
  previous: null,
  average: 1,
  peak: 1,
  peakStart: START,
}

export const credentialsDashboard = {
  generatedAt: END,
  range: { since: START, until: END, bucket: "day" },
  overview: {
    totalCredentials: 1,
    recordedReferences: 1,
    credentialsReferenced: 1,
    deniedExecutions: 0,
    attention: 0,
    projectReferenced: 0,
    lastRecordedAt: null,
  },
  series,
  distribution: [{ id: "injection", label: "Injection", count: 1 }],
  ranking: [
    {
      credentialId: "cred-1",
      name: "API key",
      templateId: "api-key",
      references: 1,
      projects: 1,
      lastRecordedAt: START,
    },
  ],
  health: [],
  heatmap: {
    cells: [
      { date: "2026-01-01", count: 1 },
      { date: "2026-01-02", count: 4 },
      { date: "2026-01-03", count: 2 },
      { date: "2026-01-04", count: 7 },
      { date: "2026-01-05", count: 3 },
      { date: "2026-01-06", count: 5 },
      { date: "2026-01-07", count: 0 },
      { date: "2026-01-08", count: 0 },
    ],
    max: 7,
  },
  recent: [
    {
      timestamp: START,
      credentialId: "cred-1",
      credentialName: "API key",
      operation: "injection",
      source: "execution",
      result: "completed",
    },
  ],
  retention: { retainedEvents: 1, maxEvents: 2000, retainedExecutions: 1, maxExecutions: 500 },
}

export const projectsDashboard = {
  generatedAt: END,
  range: { since: START, until: END, bucket: "day" },
  overview: {
    totalProjects: 1,
    totalEnvironments: 1,
    executions: 1,
    deliveries: 1,
    denied: 0,
    references: 1,
    activeExecutions: 0,
    attention: 0,
    lastRecordedAt: START,
  },
  series,
  heatmap: {
    cells: [
      { date: "2026-01-01", count: 1 },
      { date: "2026-01-02", count: 0 },
      { date: "2026-01-03", count: 1 },
      { date: "2026-01-04", count: 1 },
      { date: "2026-01-05", count: 0 },
      { date: "2026-01-06", count: 1 },
      { date: "2026-01-07", count: 0 },
      { date: "2026-01-08", count: 0 },
    ],
    max: 1,
  },
  outcomes: [{ id: "completed", label: "Completed", count: 1, active: false }],
  projects: [
    {
      projectId: "proj-1",
      name: "Checkout",
      executions: 1,
      deliveries: 1,
      denied: 0,
      durationMs: 1500,
      lastRecordedAt: START,
    },
  ],
  environments: [
    {
      id: "proj-1::env-1",
      projectId: "proj-1",
      projectName: "Checkout",
      environmentId: "env-1",
      environmentName: "Renamed environment",
      executions: 1,
      configuredVariables: 2,
      credentialReferences: 1,
      missing: true,
    },
  ],
  agents: [
    {
      agentId: null,
      label: "No agent identity",
      source: "unknown",
      executions: 1,
      deliveries: 1,
      denied: 0,
      lastRecordedAt: START,
    },
  ],
  duration: {
    recorded: 1,
    medianMs: 1500,
    averageMs: 1500,
    p95Ms: 1500,
    longestMs: 1500,
    buckets: [{ id: "1-5s", label: "1-5s", count: 1 }],
  },
  active: [],
  forecast: {
    metric: "executions",
    enabled: false,
    reason: "Not enough recorded activity in this period.",
    observed: 1,
    elapsedFraction: 0.5,
    projectedTotal: 2,
    likelyLow: 1,
    likelyHigh: 3,
    threshold: null,
    thresholdCrossing: null,
    points: [{ start: START, label: "01-01", actual: 1, projected: null }],
  },
  attention: [],
  recent: [
    {
      executionId: "exec-1",
      projectId: "proj-1",
      projectName: "Checkout",
      status: "completed",
      requestedAt: START,
      durationMs: 1500,
      agentId: null,
      environmentNames: ["Development"],
      executable: "node",
    },
  ],
  retention: { retainedEvents: 1, maxEvents: 2000, retainedExecutions: 1, maxExecutions: 500 },
}
