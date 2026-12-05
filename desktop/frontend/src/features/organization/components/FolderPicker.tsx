import { useEffect, useMemo, useState } from "react"

import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import type { FolderTreeNode, OrganizationService } from "../contracts"

function flatten(nodes: FolderTreeNode[], depth: number, out: { id: string; path: string; depth: number }[]) {
  for (const node of nodes) {
    out.push({ id: node.folder.id, path: node.folder.path, depth })
    flatten(node.children, depth + 1, out)
  }
}

/**
 * Accessible folder selection using a native select with indentation. The
 * Rust engine remains authoritative for hierarchy validation; this control
 * only chooses a folder reference (or vault root).
 */
export function FolderPicker({
  service,
  value,
  onChange,
  disabled,
  id,
  excludeFolderId,
  refreshKey,
}: {
  service: OrganizationService
  value: string
  onChange(folderId: string): void
  disabled?: boolean
  id?: string
  /** Folder whose subtree must not be offered (moving a folder into itself). */
  excludeFolderId?: string
  /** Increment to reload the tree after external mutations. */
  refreshKey?: number
}) {
  const [tree, setTree] = useState<FolderTreeNode[]>([])

  useEffect(() => {
    let cancelled = false
    service
      .folderTree()
      .then((nodes) => {
        if (!cancelled) setTree(nodes)
      })
      .catch(() => {
        if (!cancelled) setTree([])
      })
    return () => {
      cancelled = true
    }
  }, [service, refreshKey])

  const options = useMemo(() => {
    const flat: { id: string; path: string; depth: number }[] = []
    flatten(tree, 0, flat)
    if (!excludeFolderId) return flat
    // The engine authoritatively rejects descendant moves; hiding the source
    // folder itself is a UX convenience only (descendants remain selectable
    // but fail closed in Rust).
    return flat.filter((folder) => folder.id !== excludeFolderId)
  }, [tree, excludeFolderId])

  return (
    <NativeSelect
      id={id}
      aria-label={id ? undefined : "Folder"}
      className="w-full"
      disabled={disabled}
      value={value}
      onChange={(event) => onChange(event.target.value)}
    >
      <NativeSelectOption value="">Vault root</NativeSelectOption>
      {options.map((folder) => (
        <NativeSelectOption key={folder.id} value={folder.id}>
          {"\u00a0".repeat(folder.depth * 2)}
          {folder.path}
        </NativeSelectOption>
      ))}
    </NativeSelect>
  )
}
