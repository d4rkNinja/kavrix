import { Star } from "lucide-react"

import { DetailItem, DetailList } from "@/components/layout/section"
import { formatTimestamp } from "@/lib/format"
import type {
  EnvironmentDetails,
  EnvironmentSummary,
  EnvironmentVariable,
  ProjectSummary,
} from "../service"

/**
 * Read-only project overview: facts from the engine summaries plus the
 * dependency picture of the currently loaded environment (referenced
 * credentials by count and resolved name). Nothing here is computed from
 * secret material; names come from the screen's metadata-only resolution.
 */
export function ProjectOverviewSection({
  project,
  environments,
  environmentDetails,
  projectRoot,
  credentialNames,
  onOpenCredential,
}: {
  project: ProjectSummary
  environments: EnvironmentSummary[]
  environmentDetails: EnvironmentDetails | null
  projectRoot?: string | null
  /** Resolved referenced credential id → name (metadata only). */
  credentialNames?: ReadonlyMap<string, string>
  /** Navigate to a referenced credential in the credentials workspace. */
  onOpenCredential?: (credentialId: string) => void
}) {
  const defaultEnvironment = environments.find(
    (item) => item.id === project.defaultEnvironmentId,
  )
  const referencedCredentials = referencedCredentialSummary(
    environmentDetails?.variables ?? [],
    credentialNames,
  )

  return (
    <div className="grid gap-4 p-4">
      <DetailList columns={3} className="text-xs">
        <DetailItem mono label="Environments" value={project.environmentCount} />
        <DetailItem mono label="Variables across environments" value={project.variableCount} />
        <DetailItem label="Default environment" value={defaultEnvironment?.name ?? "none"} />
        <DetailItem mono label="Working directory segment" value={project.workingDirectory ?? "project root"} />
        <DetailItem mono label="Machine-local root" value={projectRoot ?? "not mapped"} />
        <DetailItem mono label="Revision" value={project.revision} />
        <DetailItem mono label="Created" value={formatTimestamp(project.createdAt)} />
        <DetailItem mono label="Updated" value={formatTimestamp(project.updatedAt)} />
        <DetailItem label="Last used" value={project.lastUsedAt ? formatTimestamp(project.lastUsedAt) : "never"} />
      </DetailList>

      <div className="grid gap-1.5">
        <h2 className="text-sm font-medium">Environments</h2>
        {environments.length === 0 ? (
          <p className="text-sm text-muted-foreground">No environments yet.</p>
        ) : (
          <ul className="grid gap-1">
            {environments.map((environment) => (
              <li
                key={environment.id}
                className="flex flex-wrap items-center gap-2 rounded-surface border px-3 py-2 text-sm"
              >
                <span className="font-medium">{environment.name}</span>
                {environment.isDefault ? (
                  <Star className="size-3.5 fill-current text-muted-foreground" aria-label="Default environment" />
                ) : null}
                <span className="text-xs text-muted-foreground">
                  {environment.variableCount} variable{environment.variableCount === 1 ? "" : "s"}
                  {environment.sensitiveCount > 0
                    ? ` · ${environment.sensitiveCount} sensitive`
                    : ""}
                  {environment.workingDirectory ? ` · dir ${environment.workingDirectory}` : ""}
                </span>
                {environment.description ? (
                  <span className="min-w-0 truncate text-xs text-muted-foreground">
                    {environment.description}
                  </span>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </div>

      {environmentDetails ? (
        <div className="grid gap-1.5">
          <h2 className="text-sm font-medium">
            Dependencies in {environmentDetails.environment.name}
          </h2>
          {referencedCredentials.count === 0 ? (
            <p className="text-sm text-muted-foreground">
              No credential references in this environment; every variable is stored directly.
            </p>
          ) : (
            <div className="grid gap-1">
              <p className="text-sm text-muted-foreground">
                {referencedCredentials.count} referenced credential
                {referencedCredentials.count === 1 ? "" : "s"}:
              </p>
              <ul className="flex flex-wrap gap-x-3 gap-y-1 text-sm">
                {referencedCredentials.entries.map((entry) => (
                  <li key={entry.id}>
                    {onOpenCredential ? (
                      <button
                        type="button"
                        className="underline-offset-2 hover:underline"
                        aria-label={`Open credential ${entry.name}`}
                        onClick={() => onOpenCredential(entry.id)}
                      >
                        {entry.name}
                      </button>
                    ) : (
                      entry.name
                    )}
                    <span className="text-xs text-muted-foreground">
                      {" "}
                      ({entry.variableCount} variable{entry.variableCount === 1 ? "" : "s"})
                    </span>
                  </li>
                ))}
              </ul>
              <p className="text-xs text-muted-foreground">
                A broken reference blocks execution and is reported by validation.
              </p>
            </div>
          )}
        </div>
      ) : null}
    </div>
  )
}

function referencedCredentialSummary(
  variables: EnvironmentVariable[],
  credentialNames?: ReadonlyMap<string, string>,
) {
  const byId = new Map<string, { id: string; name: string; variableCount: number }>()
  for (const variable of variables) {
    if (variable.sourceKind !== "credentialReference" || !variable.credentialId) continue
    const existing = byId.get(variable.credentialId)
    if (existing) {
      existing.variableCount += 1
    } else {
      byId.set(variable.credentialId, {
        id: variable.credentialId,
        name: credentialNames?.get(variable.credentialId) ?? variable.credentialId,
        variableCount: 1,
      })
    }
  }
  const entries = [...byId.values()].sort((left, right) => left.name.localeCompare(right.name))
  return { count: entries.length, entries }
}
