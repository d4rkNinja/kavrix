import type { CredentialSummary } from "@/features/credentials/contracts"
import type { OrganizationService, TagDetails, TagMutationReceipt } from "./contracts"

/**
 * Shared organization operation invocation points. Hover actions, toolbar
 * buttons, dialogs, and context menus must all funnel through these helpers
 * (or through the dialogs that use them) so no parallel handler logic can
 * diverge. The Rust engine remains authoritative for every rule; these
 * helpers only assemble the typed IPC requests.
 */

/** Approved tag color palette shared by the tag manager and context menus. */
export const TAG_COLORS = [
  "", "#ef4444", "#f97316", "#eab308", "#22c55e",
  "#06b6d4", "#3b82f6", "#8b5cf6", "#ec4899", "#64748b",
]

/** Set or clear a tag color. The empty string clears the color. */
export function updateTagColor(
  service: OrganizationService,
  tag: TagDetails,
  color: string,
): Promise<TagMutationReceipt> {
  return service.tagUpdate({
    reference: tag.id,
    expectedRevision: tag.revision,
    ...(color === "" ? { clearColor: true } : { color }),
  })
}

/**
 * Move credentials into a folder (or to the vault root when no folder is
 * given) as one atomic engine operation with per-credential revision
 * preconditions.
 */
export function moveCredentialsToFolder(
  service: OrganizationService,
  items: CredentialSummary[],
  targetFolder?: string,
) {
  return service.credentialMove({
    references: items.map((item) => ({ id: item.id })),
    ...(targetFolder ? { targetFolder } : {}),
    expectedRevisions: items.map((item) => item.revision),
  })
}

/**
 * Assign or unassign tags on a set of credentials. The engine exposes
 * per-credential association mutation, so the operation loops per credential
 * and partial failures are aggregated and surfaced rather than hidden.
 */
export async function mutateTagsOnCredentials(
  service: OrganizationService,
  items: CredentialSummary[],
  tags: string[],
  assign: boolean,
): Promise<void> {
  const failures: string[] = []
  for (const item of items) {
    try {
      const request = {
        credential: { id: item.id } as { id: string },
        tags,
        expectedRevision: item.revision,
      }
      if (assign) await service.tagAssign(request)
      else await service.tagUnassign(request)
    } catch (cause) {
      failures.push(`${item.name}: ${cause instanceof Error ? cause.message : "failed"}`)
    }
  }
  if (failures.length > 0) {
    throw new Error(`Some credentials could not be updated — ${failures.join("; ")}`)
  }
}
