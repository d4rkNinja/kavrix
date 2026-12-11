import { useEffect, useMemo, useRef, useState, type CSSProperties } from "react"
import { Check, ChevronRight, FolderPlus } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover"
import { cn } from "@/lib/utils"
import type { FolderTreeNode, OrganizationService } from "../contracts"

/**
 * Internal item value representing the vault root. The shared engine's folder
 * vocabulary uses the empty string (absent parent) for the root, but popover
 * hierarchies need a stable non-empty sentinel. It can never collide with a
 * real folder id because the engine generates ids as `folder_`-prefixed UUIDs.
 * The sentinel never leaves presentation code: `onChange` always receives the
 * engine value ("" for root).
 */
export const FOLDER_ROOT_VALUE = "root"

interface FolderOption {
  id: string
  path: string
  depth: number
}

/**
 * All folders in tree order. `excludeFolderId` hides only that folder itself
 * (moving a folder into itself); its descendants stay selectable and the
 * engine rejects descendant targets fail-closed — the established contract.
 */
export function flattenFolderTree(
  nodes: FolderTreeNode[],
  excludeFolderId?: string,
): FolderOption[] {
  const flat: FolderOption[] = []
  const visit = (list: FolderTreeNode[], depth: number) => {
    for (const node of list) {
      if (!(excludeFolderId && node.folder.id === excludeFolderId)) {
        flat.push({ id: node.folder.id, path: node.folder.path, depth })
      }
      visit(node.children, depth + 1)
    }
  }
  visit(nodes, 0)
  return flat
}

/**
 * One hierarchy row in the folder popover. Indentation communicates depth;
 * search matches rows in the flat list regardless of expansion state.
 */
function FolderRow({
  label,
  depth,
  selected,
  folderId,
  onPick,
}: {
  label: string
  depth: number
  selected: boolean
  folderId: string
  onPick(folderId: string): void
}) {
  return (
    <button
      type="button"
      role="option"
      aria-selected={selected}
      onClick={() => onPick(folderId)}
      className={cn(
        "flex w-full items-center gap-1.5 rounded-md py-1.5 pl-(--folder-indent) pr-2 text-left text-sm transition-colors hover:bg-hover motion-reduce:transition-none",
        selected && "bg-accent text-accent-foreground",
      )}
      style={{ "--folder-indent": `${depth * 16 + 8}px` } as CSSProperties}
    >
      {selected ? (
        <Check className="size-3.5 shrink-0" aria-hidden="true" />
      ) : (
        <span className="size-3.5 shrink-0" aria-hidden="true" />
      )}
      <span className="min-w-0 truncate" title={label}>
        {label}
      </span>
    </button>
  )
}

/**
 * Accessible hierarchical folder selector: vault root plus every nested
 * folder in a searchable popover with indentation, keyboard navigation
 * (arrow keys move through the visible rows, Enter selects, Escape closes),
 * and an optional inline "create folder here" flow that preselects the new
 * folder by its stable id. The Rust engine remains authoritative for
 * hierarchy validation; this control only chooses a folder reference.
 */
export function FolderPicker({
  service,
  value,
  onChange,
  disabled,
  id,
  excludeFolderId,
  refreshKey,
  allowCreate = false,
  createLabel = "New folder",
}: {
  service: OrganizationService
  /** Engine folder id; "" means vault root. */
  value: string
  onChange(folderId: string): void
  disabled?: boolean
  id?: string
  /** Folder whose subtree must not be offered (moving a folder into itself). */
  excludeFolderId?: string
  /** Increment to reload the tree after external mutations. */
  refreshKey?: number
  /** Offer an inline "create folder" action inside the popover. */
  allowCreate?: boolean
  createLabel?: string
}) {
  const [tree, setTree] = useState<FolderTreeNode[]>([])
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState("")
  const [highlight, setHighlight] = useState(0)
  const [creating, setCreating] = useState(false)
  const [newName, setNewName] = useState("")
  const [createBusy, setCreateBusy] = useState(false)
  const [createError, setCreateError] = useState<string | null>(null)
  const listRef = useRef<HTMLDivElement | null>(null)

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

  const options = useMemo(
    () => flattenFolderTree(tree, excludeFolderId),
    [tree, excludeFolderId],
  )

  const selectedOption = value === "" ? null : (options.find((folder) => folder.id === value) ?? null)
  const triggerLabel = value === "" ? "Vault root" : (selectedOption?.path ?? "Vault root")

  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase()
    const rows: Array<{ id: string; label: string; depth: number }> = [
      { id: "", label: "Vault root", depth: 0 },
      ...options.map((folder) => ({ id: folder.id, label: folder.path, depth: folder.depth })),
    ]
    if (!needle) return rows
    return rows.filter((row) => row.label.toLowerCase().includes(needle))
  }, [options, query])

  function pick(folderId: string) {
    onChange(folderId)
    setOpen(false)
    setQuery("")
  }

  function handleListKeyDown(event: React.KeyboardEvent) {
    if (event.key === "ArrowDown") {
      event.preventDefault()
      setHighlight((current) => Math.min(visible.length - 1, current + 1))
    } else if (event.key === "ArrowUp") {
      event.preventDefault()
      setHighlight((current) => Math.max(0, current - 1))
    } else if (event.key === "Enter") {
      event.preventDefault()
      const row = visible[highlight]
      if (row) pick(row.id)
    } else if (event.key === "Escape") {
      setOpen(false)
    }
  }

  async function createFolder() {
    const name = newName.trim()
    if (!name || createBusy) return
    setCreateBusy(true)
    setCreateError(null)
    try {
      // The engine receipt carries the new folder's stable id; preselect it
      // immediately so creation never loses the user's place.
      const receipt = await service.folderCreate({
        name,
        ...(value ? { parent: value } : {}),
      })
      setNewName("")
      setCreating(false)
      const refreshed = await service.folderTree()
      setTree(refreshed)
      pick(receipt.folderId)
    } catch (cause) {
      setCreateError(cause instanceof Error ? cause.message : "The folder could not be created.")
    } finally {
      setCreateBusy(false)
    }
  }

  return (
    <Popover
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (next) {
          setQuery("")
          setHighlight(visible.findIndex((row) => row.id === value))
          setCreating(false)
          setCreateError(null)
        }
      }}
    >
      <PopoverTrigger
        render={
          <Button
            type="button"
            variant="outline"
            id={id}
            disabled={disabled}
            aria-label={id ? undefined : "Folder"}
            className="w-full justify-between"
          />
        }
      >
        <span className="min-w-0 truncate text-left">{triggerLabel}</span>
        <ChevronRight className="size-4 shrink-0 rotate-90 text-muted-foreground" aria-hidden="true" />
      </PopoverTrigger>
      <PopoverContent align="start" className="w-72 max-w-(--available-width) p-2">
        <div className="grid gap-1.5">
          <Input
            value={query}
            onChange={(event) => {
              setQuery(event.target.value)
              setHighlight(0)
            }}
            placeholder="Search folders"
            aria-label="Search folders"
            role="combobox"
            aria-expanded={open}
            aria-controls="folder-picker-listbox"
            aria-activedescendant={visible[highlight] ? `folder-option-${visible[highlight].id || "root"}` : undefined}
            onKeyDown={handleListKeyDown}
          />
          <div
            ref={listRef}
            id="folder-picker-listbox"
            role="listbox"
            aria-label="Folders"
            tabIndex={-1}
            className="max-h-64 overflow-x-clip overflow-y-auto"
            onKeyDown={handleListKeyDown}
          >
            {visible.map((row, index) => (
              <div
                key={row.id || "root"}
                id={`folder-option-${row.id || "root"}`}
                data-highlighted={index === highlight}
                onMouseEnter={() => setHighlight(index)}
              >
                <FolderRow
                  label={row.label}
                  depth={row.depth}
                  selected={row.id === value}
                  folderId={row.id}
                  onPick={pick}
                />
              </div>
            ))}
            {visible.length === 0 ? (
              <p className="px-2 py-2 text-sm text-muted-foreground">No matching folders.</p>
            ) : null}
          </div>
          {allowCreate ? (
            creating ? (
              <div className="grid gap-1.5 border-t pt-1.5">
                <Input
                  value={newName}
                  onChange={(event) => setNewName(event.target.value)}
                  placeholder="Folder name"
                  aria-label="New folder name"
                  maxLength={256}
                  autoFocus
                  onKeyDown={(event) => {
                    if (event.key === "Enter") {
                      event.preventDefault()
                      void createFolder()
                    }
                  }}
                />
                {createError ? <p role="alert" className="text-xs text-destructive">{createError}</p> : null}
                <div className="flex items-center justify-end gap-2">
                  <Button type="button" variant="ghost" size="sm" onClick={() => setCreating(false)}>
                    Cancel
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    disabled={!newName.trim() || createBusy}
                    onClick={() => void createFolder()}
                  >
                    {createBusy ? "Creating…" : "Create folder"}
                  </Button>
                </div>
              </div>
            ) : (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="justify-start"
                onClick={() => setCreating(true)}
              >
                <FolderPlus className="size-4" aria-hidden="true" /> {createLabel}
              </Button>
            )
          ) : null}
        </div>
      </PopoverContent>
    </Popover>
  )
}
