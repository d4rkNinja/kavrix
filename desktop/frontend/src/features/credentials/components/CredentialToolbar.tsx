import {
  ArrowUpDown,
  Check,
  ListChecks,
  ListFilter,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Search,
} from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import type {
  CredentialSortDirection,
  CredentialSortKey,
  CredentialTemplateMetadata,
} from "../contracts"

const SORT_OPTIONS: ReadonlyArray<{
  label: string
  sort: CredentialSortKey
  direction: CredentialSortDirection
}> = [
  { label: "Name A–Z", sort: "name", direction: "ascending" },
  { label: "Name Z–A", sort: "name", direction: "descending" },
  { label: "Type", sort: "template", direction: "ascending" },
  { label: "Recently updated", sort: "updatedAt", direction: "descending" },
  { label: "Recently created", sort: "createdAt", direction: "descending" },
]

/**
 * Compact credentials toolbar: one primary action, a wide search field, and
 * filter/sort/overflow controls. Vault identity lives in the application
 * sidebar because it is a security boundary, not a list filter.
 */
export function CredentialToolbar({
  title,
  query,
  templateId,
  sort,
  direction,
  templates,
  refreshing,
  selectionMode,
  onQueryChange,
  onTemplateChange,
  onSortChange,
  onRefresh,
  onCreate,
  onToggleSelectionMode,
}: {
  title: string
  query: string
  templateId?: string
  sort: CredentialSortKey
  direction: CredentialSortDirection
  templates: CredentialTemplateMetadata[]
  refreshing: boolean
  selectionMode: boolean
  onQueryChange: (value: string) => void
  onTemplateChange: (value: string | undefined) => void
  onSortChange: (sort: CredentialSortKey, direction: CredentialSortDirection) => void
  onRefresh: () => void
  onCreate: () => void
  onToggleSelectionMode: () => void
}) {
  const activeTemplate = templates.find((template) => template.id === templateId)
  return (
    <div className="flex flex-wrap items-center gap-2 border-b px-5 py-2">
      <h2 className="mr-1 truncate text-sm font-semibold">{title}</h2>
      <div className="relative min-w-48 flex-1 sm:max-w-64">
        <Search
          className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
          aria-hidden="true"
        />
        <Input
          value={query}
          onChange={(event) => onQueryChange(event.target.value)}
          placeholder="Search credentials"
          aria-label="Search credentials"
          className="h-8 pl-8 text-sm"
        />
      </div>
      <div className="flex items-center gap-2">
        <Popover>
          <PopoverTrigger
            render={
              <Button type="button" variant="outline" size="sm" aria-label="Filter by credential type" />
            }
          >
            <ListFilter className="size-4" aria-hidden="true" />
            <span className="hidden sm:inline">
              {activeTemplate?.displayName ?? "Filter"}
            </span>
          </PopoverTrigger>
          <PopoverContent align="end" className="w-60 p-2">
            <div className="grid gap-0.5">
              <Button
                type="button"
                variant={templateId ? "ghost" : "secondary"}
                size="sm"
                className="justify-start"
                onClick={() => onTemplateChange(undefined)}
              >
                All types
                {!templateId ? <Check className="ml-auto size-4" aria-hidden="true" /> : null}
              </Button>
              {templates.map((template) => (
                <Button
                  key={template.id}
                  type="button"
                  variant={templateId === template.id ? "secondary" : "ghost"}
                  size="sm"
                  className="justify-start gap-2"
                  onClick={() => onTemplateChange(template.id)}
                >
                  <span className="truncate">{template.displayName}</span>
                  {templateId === template.id ? (
                    <Check className="ml-auto size-4" aria-hidden="true" />
                  ) : null}
                </Button>
              ))}
            </div>
          </PopoverContent>
        </Popover>
        <DropdownMenu>
          <DropdownMenuTrigger
            render={<Button type="button" variant="outline" size="sm" aria-label="Sort credentials" />}
          >
            <ArrowUpDown className="size-4" aria-hidden="true" />
            <span className="hidden sm:inline">Sort</span>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-48">
            {SORT_OPTIONS.map((option) => {
              const active = option.sort === sort && option.direction === direction
              return (
                <DropdownMenuItem
                  key={`${option.sort}:${option.direction}`}
                  onClick={() => onSortChange(option.sort, option.direction)}
                >
                  {option.label}
                  {active ? <Check className="ml-auto size-4" aria-hidden="true" /> : null}
                </DropdownMenuItem>
              )
            })}
          </DropdownMenuContent>
        </DropdownMenu>
        <DropdownMenu>
          <DropdownMenuTrigger
            render={<Button type="button" variant="outline" size="icon-sm" aria-label="More credential actions" />}
          >
            <MoreHorizontal aria-hidden="true" />
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-52">
            <DropdownMenuItem onClick={onRefresh} disabled={refreshing}>
              <RefreshCw
                className={refreshing ? "animate-spin motion-reduce:animate-none" : undefined}
                aria-hidden="true"
              />
              Refresh
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={onToggleSelectionMode}>
              <ListChecks aria-hidden="true" />
              {selectionMode ? "Exit selection" : "Select multiple"}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
        <Button type="button" size="sm" onClick={onCreate}>
          <Plus className="size-4" aria-hidden="true" />
          New credential
        </Button>
      </div>
    </div>
  )
}
