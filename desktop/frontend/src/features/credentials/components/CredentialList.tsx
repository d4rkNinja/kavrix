import { useRef } from "react"
import { CalendarClock, Folder, KeyRound, Plus } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"

import { Badge } from "@/components/ui/badge"
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty"
import { Skeleton } from "@/components/ui/skeleton"
import { cn } from "@/lib/utils"
import { formatTimestamp } from "@/lib/format"
import type { FolderDetails, TagDetails } from "@/features/organization/contracts"
import { TagBadge } from "@/features/organization/components/TagBadge"
import type { CredentialSummary } from "../contracts"
import type { CredentialListDensity } from "../workspace-layout"
import { CredentialRowContextMenu, type CredentialRowMenuActions } from "./CredentialRowContextMenu"

function isExpiringSoon(iso: string | undefined): boolean {
  if (!iso) return false
  const when = Date.parse(iso)
  if (!Number.isFinite(when)) return false
  const horizon = Date.now() + 30 * 24 * 60 * 60 * 1000
  return when <= horizon
}

function isExpired(iso: string | undefined): boolean {
  if (!iso) return false
  const when = Date.parse(iso)
  return Number.isFinite(when) && when < Date.now()
}

export function CredentialListItem({
  item,
  selected,
  checked,
  selectionMode,
  density = "comfortable",
  foldersById,
  tagsById,
  tabIndex,
  rowRef,
  onToggleChecked,
  onSelect,
  menuActions,
}: {
  item: CredentialSummary
  selected: boolean
  checked?: boolean
  selectionMode?: boolean
  density?: CredentialListDensity
  foldersById?: Map<string, FolderDetails>
  tagsById?: Map<string, TagDetails>
  tabIndex?: number
  rowRef?: (node: HTMLButtonElement | null) => void
  onToggleChecked?: (checked: boolean) => void
  onSelect: () => void
  menuActions?: CredentialRowMenuActions
}) {
  const compact = density === "compact"
  const folder = item.folderId ? foldersById?.get(item.folderId) : undefined
  const folderLabel = folder ? folder.path : "Vault root"
  const managedTags = item.tagIds
    .map((id) => tagsById?.get(id))
    .filter((tag): tag is TagDetails => Boolean(tag))
  const legacyTags = item.tags.filter(
    (name) => !managedTags.some((tag) => tag.name === name),
  )
  const expired = isExpired(item.expiresAt)
  const expiringSoon = !expired && isExpiringSoon(item.expiresAt)

  const row = (
    <div
      className={cn(
        "flex w-full items-center gap-2 rounded-md px-2 transition-colors hover:bg-hover active:bg-hover motion-reduce:transition-none",
        compact ? "py-1" : "py-1.5",
        selected && "bg-accent",
      )}
    >
      {selectionMode && onToggleChecked ? (
        <Checkbox
          aria-label={`Select ${item.name} for bulk actions`}
          checked={checked ?? false}
          onCheckedChange={(value) => onToggleChecked(value === true)}
          className="shrink-0"
        />
      ) : null}
      <Button
        ref={rowRef}
        type="button"
        variant="ghost"
        tabIndex={tabIndex}
        onClick={onSelect}
        draggable
        onDragStart={(event) => {
          event.dataTransfer.setData("application/x-kavrix-credential-id", item.id)
          event.dataTransfer.effectAllowed = "move"
        }}
        aria-current={selected ? "true" : undefined}
        className="h-auto min-w-0 flex-1 justify-start gap-2 overflow-hidden rounded-sm px-1 py-1 text-left font-normal"
      >
        <KeyRound className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
        <span className="min-w-0 flex-1">
          <span className="block truncate text-sm" title={item.name}>{item.name}</span>
          {!compact ? (
            <span className="mt-0.5 flex min-w-0 items-center gap-1.5 overflow-hidden text-xs text-muted-foreground">
              <span className="flex min-w-0 items-center gap-1" title={folderLabel}>
                <Folder className="size-3 shrink-0" aria-hidden="true" />
                <span className="min-w-0 truncate">{folderLabel}</span>
              </span>
              {managedTags.length > 0 || legacyTags.length > 0 ? (
                <span className="flex min-w-0 items-center gap-1 overflow-hidden">
                  {managedTags.slice(0, 3).map((tag) => (
                    <TagBadge key={tag.id} tag={tag} className="max-w-20 shrink-0">
                      <span className="truncate" title={tag.name}>{tag.name}</span>
                    </TagBadge>
                  ))}
                  {legacyTags.slice(0, 2).map((name) => (
                    <Badge key={name} variant="outline" className="max-w-20 shrink-0">
                      <span className="truncate" title={name}>{name}</span>
                    </Badge>
                  ))}
                  {managedTags.length + legacyTags.length > 5 ? (
                    <span className="shrink-0">+{managedTags.length + legacyTags.length - 5}</span>
                  ) : null}
                </span>
              ) : null}
            </span>
          ) : null}
        </span>
        <span className="flex shrink-0 items-center gap-1.5">
          {expired ? (
            <Badge variant="destructive" title={`Expired ${item.expiresAt}`}>
              <CalendarClock className="size-3" aria-hidden="true" /> expired
            </Badge>
          ) : expiringSoon ? (
            <Badge variant="secondary" title={`Expires ${item.expiresAt}`}>
              <CalendarClock className="size-3" aria-hidden="true" /> expiring
            </Badge>
          ) : null}
          {item.deletedAt ? <Badge variant="secondary">removed</Badge> : null}
          <span className="hidden text-right text-xs text-muted-foreground sm:block">
            <span className="font-technical tabular-nums">{formatTimestamp(item.updatedAt)}</span>
          </span>
        </span>
      </Button>
    </div>
  )
  if (!menuActions) return row
  return <CredentialRowContextMenu item={item} actions={menuActions} row={row} />
}

export function CredentialList({
  items,
  loading,
  selectedId,
  selectionMode,
  checkedIds,
  density = "comfortable",
  foldersById,
  tagsById,
  filtered = false,
  onToggleChecked,
  onSelect,
  onCreate,
  onClearFilters,
  menuActions,
}: {
  items: CredentialSummary[] | null
  loading: boolean
  selectedId?: string
  selectionMode?: boolean
  checkedIds?: ReadonlySet<string>
  density?: CredentialListDensity
  foldersById?: Map<string, FolderDetails>
  tagsById?: Map<string, TagDetails>
  /** Whether a search or organization filter is narrowing the collection. */
  filtered?: boolean
  onToggleChecked?: (item: CredentialSummary, checked: boolean) => void
  onSelect: (item: CredentialSummary) => void
  onCreate?: () => void
  onClearFilters?: () => void
  menuActions?: CredentialRowMenuActions
}) {
  const rowRefs = useRef(new Map<string, HTMLButtonElement>())
  if (loading && items === null) {
    return (
      <div className="grid gap-2 p-2" aria-busy="true" aria-label="Loading credentials">
        {Array.from({ length: 6 }, (_, index) => (
          <Skeleton key={index} className="h-12 w-full" />
        ))}
      </div>
    )
  }
  if (!items || items.length === 0) {
    return (
      <Empty className="m-2">
        <EmptyHeader>
          <EmptyTitle>{filtered ? "No credentials match" : "No credentials yet"}</EmptyTitle>
          <EmptyDescription>
            {filtered
              ? "Adjust the search, folder, or tag filters to see stored credentials."
              : "Create a credential to store it in this vault."}
          </EmptyDescription>
        </EmptyHeader>
        {filtered ? (
          onClearFilters ? (
            <EmptyContent>
              <Button type="button" size="sm" variant="outline" onClick={onClearFilters}>
                Clear filters
              </Button>
            </EmptyContent>
          ) : null
        ) : onCreate ? (
          <EmptyContent>
            <Button type="button" size="sm" onClick={onCreate}>
              <Plus className="size-4" aria-hidden="true" /> New credential
            </Button>
          </EmptyContent>
        ) : null}
      </Empty>
    )
  }
  const listItems = items
  const activeIndex = listItems.findIndex((item) => item.id === selectedId)
  const tabbableIndex = activeIndex === -1 ? 0 : activeIndex

  function focusRow(id: string) {
    requestAnimationFrame(() => rowRefs.current.get(id)?.focus())
  }

  function selectRow(item: CredentialSummary) {
    onSelect(item)
    focusRow(item.id)
  }

  function moveSelection(delta: number) {
    const currentIndex = listItems.findIndex((item) => item.id === selectedId)
    const nextIndex =
      currentIndex === -1
        ? delta > 0
          ? 0
          : listItems.length - 1
        : Math.min(listItems.length - 1, Math.max(0, currentIndex + delta))
    selectRow(listItems[nextIndex])
  }

  return (
    <ul
      className="grid gap-0.5 p-2"
      aria-label="Credentials"
      onKeyDown={(event) => {
        if (event.key === "ArrowDown") {
          event.preventDefault()
          moveSelection(1)
        } else if (event.key === "ArrowUp") {
          event.preventDefault()
          moveSelection(-1)
        } else if (event.key === "Home") {
          event.preventDefault()
          selectRow(listItems[0])
        } else if (event.key === "End") {
          event.preventDefault()
          selectRow(listItems[listItems.length - 1])
        }
      }}
    >
      {listItems.map((item, index) => (
        <li key={item.id}>
          <CredentialListItem
            item={item}
            selected={item.id === selectedId}
            density={density}
            foldersById={foldersById}
            tagsById={tagsById}
            tabIndex={index === tabbableIndex ? 0 : -1}
            rowRef={(node) => {
              if (node) rowRefs.current.set(item.id, node)
              else rowRefs.current.delete(item.id)
            }}
            {...(selectionMode && checkedIds && onToggleChecked
              ? {
                  selectionMode: true,
                  checked: checkedIds.has(item.id),
                  onToggleChecked: (checked: boolean) => onToggleChecked(item, checked),
                }
              : {})}
            onSelect={() => onSelect(item)}
            {...(menuActions ? { menuActions } : {})}
          />
        </li>
      ))}
    </ul>
  )
}
