import { useRef } from "react"
import {
  Braces,
  Database,
  FileKey,
  KeyRound,
  NotebookText,
  Plus,
  Terminal,
  UserRound,
} from "lucide-react"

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
import type { CredentialSummary } from "../contracts"
import { CredentialRowContextMenu, type CredentialRowMenuActions } from "./CredentialRowContextMenu"

/**
 * Credential-type icon. Templates are identified by their stable backend id;
 * an unknown future template keeps the generic key rather than inventing a
 * misleading category.
 */
function CredentialTypeIcon({ templateId }: { templateId: string }) {
  const Icon = templateId.includes("database")
    ? Database
    : templateId.includes("ssh") || templateId.includes("terminal")
      ? Terminal
      : templateId.includes("certificate")
        ? FileKey
        : templateId.includes("note")
          ? NotebookText
          : templateId.includes("login") || templateId.includes("user")
            ? UserRound
            : templateId.includes("environment")
              ? Braces
              : KeyRound
  return <Icon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
}

export function CredentialListItem({
  item,
  selected,
  checked,
  selectionMode,
  templateLabel,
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
  templateLabel?: string
  tabIndex?: number
  rowRef?: (node: HTMLButtonElement | null) => void
  onToggleChecked?: (checked: boolean) => void
  onSelect: () => void
  menuActions?: CredentialRowMenuActions
}) {
  const row = (
    <div
      className={cn(
        "flex w-full items-center gap-2 rounded-md px-2 py-1.5 transition-colors hover:bg-hover active:bg-hover motion-reduce:transition-none",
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
        className="h-auto min-w-0 flex-1 justify-start gap-2 rounded-sm px-1 py-1 text-left font-normal"
      >
        <CredentialTypeIcon templateId={item.templateId} />
        <span className="min-w-0 flex-1">
          <span className="block truncate text-sm" title={item.name}>{item.name}</span>
          <span className="block truncate text-xs text-muted-foreground" title={templateLabel ?? item.templateId}>
            {templateLabel ?? item.templateId}
          </span>
        </span>
        <span className="hidden shrink-0 text-right text-xs text-muted-foreground sm:block">
          <span className="font-technical tabular-nums">{formatTimestamp(item.updatedAt)}</span>
        </span>
        {item.deletedAt ? <Badge variant="secondary">removed</Badge> : null}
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
  templateLabels,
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
  templateLabels?: Readonly<Record<string, string>>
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
              : "Create a credential or import existing secrets."}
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
            templateLabel={templateLabels?.[item.templateId]}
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
