import type { CredentialsDashboard, ProjectsDashboard } from "@/features/dashboard/contracts"

export type NotificationSeverity = "critical" | "warning" | "info"

export interface VaultNotification {
  id: string
  source: "Credentials" | "Projects"
  severity: NotificationSeverity
  title: string
  detail: string
  action: string | null
}

const criticalCredentialKinds = new Set(["expired", "missing-required-field"])
const warningCredentialKinds = new Set(["expiring", "rotation-due", "rotation-overdue"])

function credentialSeverity(kind: string): NotificationSeverity {
  if (criticalCredentialKinds.has(kind)) return "critical"
  if (warningCredentialKinds.has(kind)) return "warning"
  return "info"
}

function projectSeverity(severity: string): NotificationSeverity {
  return severity === "critical" || severity === "warning" ? severity : "info"
}

function severityRank(severity: NotificationSeverity): number {
  return severity === "critical" ? 0 : severity === "warning" ? 1 : 2
}

/**
 * Shapes the engine's existing attention findings for the notification center.
 * No notification state, count, or severity is invented here: rows are direct
 * projections of the typed analytics findings, sorted only for presentation.
 */
export function deriveVaultNotifications(
  credentials: CredentialsDashboard,
  projects: ProjectsDashboard,
): VaultNotification[] {
  const credentialItems = credentials.health.map((finding) => ({
    id: `credential:${finding.credentialId}:${finding.kind}`,
    source: "Credentials" as const,
    severity: credentialSeverity(finding.kind),
    title: finding.name,
    detail: finding.detail,
    action: null,
  }))
  const projectItems = projects.attention.map((finding) => ({
    id: `project:${finding.projectId}:${finding.kind}:${finding.detail}`,
    source: "Projects" as const,
    severity: projectSeverity(finding.severity),
    title: finding.projectName,
    detail: finding.detail,
    action: finding.action,
  }))

  return [...credentialItems, ...projectItems].sort(
    (left, right) =>
      severityRank(left.severity) - severityRank(right.severity) ||
      left.source.localeCompare(right.source) ||
      left.title.localeCompare(right.title) ||
      left.detail.localeCompare(right.detail),
  )
}
