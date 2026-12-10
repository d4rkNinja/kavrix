import { ChevronRight } from "lucide-react"

import type { FolderDetails } from "@/features/organization/contracts"

/**
 * Ancestor chain for a folder, derived from the flattened folder set by
 * following `parentId` links. The engine exposes no ancestor-id array, so
 * this is presentation-only derivation over already-loaded folder metadata.
 */
export function folderAncestors(
  folderId: string | null | undefined,
  folders: FolderDetails[],
): FolderDetails[] {
  if (!folderId) return []
  const byId = new Map(folders.map((folder) => [folder.id, folder]))
  const chain: FolderDetails[] = []
  const seen = new Set<string>()
  let current = byId.get(folderId)
  while (current && !seen.has(current.id)) {
    seen.add(current.id)
    chain.unshift(current)
    current = current.parentId ? byId.get(current.parentId) : undefined
  }
  return chain
}

export interface CredentialBreadcrumbItem {
  id: string
  label: string
  title: string
  /** Stable folder id for click handling; null for vault root. */
  folderId: string | null
}

/**
 * Breadcrumb trail for the selected credential: button for the vault root,
 * one button per ancestor folder (root-first), and the credential name as
 * the current (non-actionable) item. Clicking a folder segment navigates
 * the location filter there by stable id; the credential segment does
 * nothing. Vault identity is shown via the caller-supplied label prop.
 */
export function CredentialBreadcrumb({
  vaultLabel,
  folders,
  folderId,
  credentialName,
  onOpenFolder,
}: {
  vaultLabel?: string
  folders: FolderDetails[]
  folderId?: string | null
  credentialName: string
  /**
   * Invoked with the folder details for a clicked folder segment, or null
   * when the vault-root segment is clicked (navigates to "all").
   */
  onOpenFolder(folder: FolderDetails | null): void
}) {
  const ancestors = folderAncestors(folderId, folders)
  const items: CredentialBreadcrumbItem[] = [
    {
      id: "root",
      label: "Vault root",
      title: vaultLabel ? `Vault root — ${vaultLabel}` : "Vault root",
      folderId: null,
    },
    ...ancestors.map((folder) => ({
      id: folder.id,
      label: folder.name,
      title: folder.path,
      folderId: folder.id,
    })),
  ]

  return (
    <nav aria-label={`Location of ${credentialName}`} className="min-w-0">
      <ol className="flex flex-wrap items-center gap-0.5 text-xs text-muted-foreground">
        {items.map((item, index) => (
          <li key={item.id} className="flex min-w-0 items-center gap-0.5">
            {index > 0 ? (
              <ChevronRight className="size-3 shrink-0" aria-hidden="true" />
            ) : null}
            <button
              type="button"
              title={item.title}
              onClick={() =>
                onOpenFolder(
                  item.folderId
                    ? (folders.find((folder) => folder.id === item.folderId) ?? null)
                    : null,
                )
              }
              className="max-w-40 truncate rounded-sm px-1 py-0.5 transition-colors hover:bg-hover hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none motion-reduce:transition-none"
            >
              {item.label}
            </button>
          </li>
        ))}
        <li className="flex min-w-0 items-center gap-0.5">
          <ChevronRight className="size-3 shrink-0" aria-hidden="true" />
          <span aria-current="page" className="max-w-56 truncate px-1 py-0.5 font-medium text-foreground" title={credentialName}>
            {credentialName}
          </span>
        </li>
      </ol>
    </nav>
  )
}
