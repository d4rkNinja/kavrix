import {
  ArrowUpDown,
  Check,
  List,
  ListChecks,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Search,
  Rows3,
} from "lucide-react"

import { Toolbar } from "@/components/layout/section"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import type {
  CredentialSortDirection,
  CredentialSortKey,
} from "../contracts"
import type { CredentialListDensity } from "../workspace-layout"

const SORT_OPTIONS: ReadonlyArray<{
  label: string
  sort: CredentialSortKey
  direction: CredentialSortDirection
}> = [
  { label: "Name A–Z", sort: "name", direction: "ascending" },
  { label: "Name Z–A", sort: "name", direction: "descending" },
  { label: "Recently updated", sort: "updatedAt", direction: "descending" },
  { label: "Recently created", sort: "createdAt", direction: "descending" },
]

/**
 * Compact credentials toolbar: one primary action, a wide search field, and
 * sort/overflow controls. Vault identity lives in the application sidebar
 * because it is a security boundary, not a list filter.
 */
export function CredentialToolbar({
  title,
  query,
  sort,
  direction,
  refreshing,
  selectionMode,
  density,
  onQueryChange,
  onSortChange,
  onRefresh,
  onCreate,
  onToggleSelectionMode,
  onDensityChange,
}: {
  title: string
  query: string
  sort: CredentialSortKey
  direction: CredentialSortDirection
  refreshing: boolean
  selectionMode: boolean
  density?: CredentialListDensity
  onQueryChange: (value: string) => void
  onSortChange: (sort: CredentialSortKey, direction: CredentialSortDirection) => void
  onRefresh: () => void
  onCreate: () => void
  onToggleSelectionMode: () => void
  onDensityChange?: (density: CredentialListDensity) => void
}) {
  return (
    <Toolbar>
      <h2 className="mr-1 truncate text-sm font-semibold">{title}</h2>
      <div className="relative min-w-0 flex-1 basis-48 sm:max-w-64">
        <Search
          className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
          aria-hidden="true"
        />
        <Input
          value={query}
          onChange={(event) => onQueryChange(event.target.value)}
          placeholder="Search credentials"
          aria-label="Search credentials"
          className="pl-8 text-sm"
        />
      </div>
      <div className="flex items-center gap-2">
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
            {density && onDensityChange ? (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={() => onDensityChange("comfortable")}>
                  {density === "comfortable" ? (
                    <Check aria-hidden="true" />
                  ) : (
                    <Rows3 aria-hidden="true" />
                  )}
                  Comfortable rows
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => onDensityChange("compact")}>
                  {density === "compact" ? <Check aria-hidden="true" /> : <List aria-hidden="true" />}
                  Compact rows
                </DropdownMenuItem>
              </>
            ) : null}
          </DropdownMenuContent>
        </DropdownMenu>
        <Button type="button" size="sm" onClick={onCreate}>
          <Plus className="size-4" aria-hidden="true" />
          New credential
        </Button>
      </div>
    </Toolbar>
  )
}
