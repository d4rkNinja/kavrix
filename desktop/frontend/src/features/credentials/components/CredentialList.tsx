import { KeyRound } from "lucide-react"

import { Checkbox } from "@/components/ui/checkbox"

import { Badge } from "@/components/ui/badge"
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { Skeleton } from "@/components/ui/skeleton"
import { cn } from "@/lib/utils"
import type { CredentialSummary } from "../contracts"
import { CredentialRowContextMenu, type CredentialRowMenuActions } from "./CredentialRowContextMenu"

export function CredentialListItem({
  item,
  selected,
  checked,
  onToggleChecked,
  onSelect,
  menuActions,
}: {
  item: CredentialSummary
  selected: boolean
  checked?: boolean
  onToggleChecked?: (checked: boolean) => void
  onSelect: () => void
  menuActions?: CredentialRowMenuActions
}) {
  const row = (
    <button
      type="button"
      onClick={onSelect}
      draggable
      onDragStart={(event) => {
        event.dataTransfer.setData("application/x-kavrix-credential-id", item.id)
        event.dataTransfer.effectAllowed = "move"
      }}
      aria-current={selected ? "true" : undefined}
      className={cn(
        "flex w-full items-center gap-3 rounded-md px-3 py-2 text-left transition-colors hover:bg-accent motion-reduce:transition-none",
        selected && "bg-accent",
      )}
    >
      {onToggleChecked ? (
        <span onClick={(event) => event.stopPropagation()} onKeyDown={(event) => event.stopPropagation()}>
          <Checkbox
            aria-label={`Select ${item.name} for bulk actions`}
            checked={checked ?? false}
            onCheckedChange={(value) => onToggleChecked(value === true)}
          />
        </span>
      ) : null}
      <KeyRound className="size-4 shrink-0 text-muted-foreground" />
      <span className="min-w-0 flex-1">
        <span className="block truncate text-sm font-medium">{item.name}</span>
        <span className="block truncate text-xs text-muted-foreground">
          {item.templateId}
        </span>
      </span>
      {item.deletedAt ? <Badge variant="secondary">removed</Badge> : null}
    </button>
  )
  if (!menuActions) return row
  return <CredentialRowContextMenu item={item} actions={menuActions} row={row} />
}

export function CredentialList({
  items,
  loading,
  selectedId,
  checkedIds,
  onToggleChecked,
  onSelect,
  menuActions,
}: {
  items: CredentialSummary[] | null
  loading: boolean
  selectedId?: string
  checkedIds?: ReadonlySet<string>
  onToggleChecked?: (item: CredentialSummary, checked: boolean) => void
  onSelect: (item: CredentialSummary) => void
  menuActions?: CredentialRowMenuActions
}) {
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
          <EmptyTitle>No credentials</EmptyTitle>
          <EmptyDescription>
            No credentials match the current filters. Create one to get started.
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
    )
  }
  const listItems = items

  function moveSelection(delta: number) {
    const currentIndex = listItems.findIndex((item) => item.id === selectedId)
    const nextIndex =
      currentIndex === -1
        ? delta > 0
          ? 0
          : listItems.length - 1
        : Math.min(listItems.length - 1, Math.max(0, currentIndex + delta))
    onSelect(listItems[nextIndex])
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
          onSelect(listItems[0])
        } else if (event.key === "End") {
          event.preventDefault()
          onSelect(listItems[listItems.length - 1])
        }
      }}
    >
      {listItems.map((item) => (
        <li key={item.id}>
          <CredentialListItem
            item={item}
            selected={item.id === selectedId}
            {...(checkedIds && onToggleChecked
              ? {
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
