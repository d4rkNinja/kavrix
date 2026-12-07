import { useEffect, useMemo, useState } from "react"

import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import type { FolderTreeNode, OrganizationService } from "../contracts"

/**
 * Internal item value representing the vault root. The shared engine's folder
 * vocabulary uses the empty string (absent parent) for the root, but the Base
 * UI select treats values serializing to "" as "no selection", so the root
 * needs a stable non-empty sentinel. It can never collide with a real folder
 * id because the engine generates ids as `folder_`-prefixed UUIDs. The sentinel
 * never leaves presentation code: `onChange` always receives the engine value.
 */
export const FOLDER_ROOT_VALUE = "root"

function flatten(nodes: FolderTreeNode[], depth: number, out: { id: string; path: string; depth: number }[]) {
  for (const node of nodes) {
    out.push({ id: node.folder.id, path: node.folder.path, depth })
    flatten(node.children, depth + 1, out)
  }
}

function indentedLabel(folder: { path: string; depth: number }): string {
  // Non-breaking spaces: leading regular whitespace would collapse in HTML.
  return `${"\u00a0".repeat(folder.depth * 2)}${folder.path}`
}

/**
 * Accessible folder selection using the shared styled select with indentation.
 * The Rust engine remains authoritative for hierarchy validation; this control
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

  const selected = value === "" ? null : (options.find((folder) => folder.id === value) ?? null)

  return (
    <Select
      value={value === "" ? FOLDER_ROOT_VALUE : value}
      onValueChange={(next) => onChange(!next || next === FOLDER_ROOT_VALUE ? "" : next)}
      disabled={disabled}
    >
      <SelectTrigger id={id} aria-label={id ? undefined : "Folder"} className="w-full">
        {/*
         * The label is rendered explicitly because Base UI prints the raw
         * value otherwise; an unmatched id (tree still loading) renders blank,
         * mirroring the previous native select exactly.
         */}
        <SelectValue>
          {value === "" ? "Vault root" : selected ? indentedLabel(selected) : ""}
        </SelectValue>
      </SelectTrigger>
      <SelectContent>
        <SelectItem value={FOLDER_ROOT_VALUE}>Vault root</SelectItem>
        {options.map((folder) => (
          <SelectItem key={folder.id} value={folder.id} label={folder.path}>
            {indentedLabel(folder)}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}
