import { useEffect, useId, useMemo, useRef, useState } from "react"
import { Ban, Check, ChevronDown } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover"
import { cn } from "@/lib/utils"
import {
  catalogEntry,
  iconLabel,
  iconsByCategory,
  readIconRecents,
  rememberIcon,
  searchIcons,
  type IconCatalogEntry,
} from "./icon-catalog"
import { EntityIcon } from "./EntityIcon"

/**
 * Searchable Lucide icon selector for entity identity. The trigger always
 * shows a glyph (never the raw stored identifier); the popover offers
 * search across labels/keywords, category groups, recently used icons
 * (non-sensitive local preference), and a "No icon" reset. Selection
 * emits the stable catalog id (`""` for none) and records it as recent.
 *
 * Keyboard: the grid is a radiogroup with roving focus — arrow keys move,
 * Home/End jump, Enter/Space select. Escape closes the popover (Base UI
 * popover semantics); focus returns to the trigger on selection.
 */
export function IconPicker({
  value,
  disabled,
  ariaLabel = "Icon",
  onChange,
}: {
  /** Selected icon id (`""` for none); legacy values render the default glyph. */
  value: string
  disabled?: boolean
  /** Accessible name for the trigger and radiogroup. */
  ariaLabel?: string
  onChange(icon: string): void
}) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState("")
  const [recents, setRecents] = useState<string[]>([])
  const triggerRef = useRef<HTMLButtonElement | null>(null)
  const searchRef = useRef<HTMLInputElement | null>(null)
  const gridRefs = useRef<Array<HTMLButtonElement | null>>([])
  const reactId = useId().replace(/[^a-zA-Z0-9_-]/g, "")
  const searchId = `icon-picker-search-${reactId}`

  const results = useMemo(() => searchIcons(query), [query])
  const groups = useMemo(() => iconsByCategory(results), [results])
  const recentEntries = useMemo(
    () =>
      recents
        .map((id) => catalogEntry(id))
        .filter((entry): entry is IconCatalogEntry => entry !== undefined),
    [recents],
  )
  const searching = query.trim().length > 0

  useEffect(() => {
    if (open) {
      setRecents(readIconRecents())
      // Focus search on open so typing filters immediately; the grid
      // remains reachable by Tab and arrow keys from the first cell.
      const timer = window.setTimeout(() => searchRef.current?.focus(), 0)
      return () => window.clearTimeout(timer)
    }
    setQuery("")
    return undefined
  }, [open])

  function pick(id: string) {
    onChange(id)
    if (id) rememberIcon(id)
    setOpen(false)
    triggerRef.current?.focus()
  }

  /** Flat visible order for roving focus: recents (when shown), then groups. */
  const flatEntries: IconCatalogEntry[] = searching
    ? results
    : [...recentEntries, ...results]

  function focusCell(index: number) {
    const clamped = Math.max(0, Math.min(flatEntries.length - 1, index))
    gridRefs.current[clamped]?.focus()
  }

  function onCellKeyDown(event: React.KeyboardEvent, index: number) {
    const columns = 6
    let next: number | null = null
    if (event.key === "ArrowRight") next = index + 1
    else if (event.key === "ArrowLeft") next = index - 1
    else if (event.key === "ArrowDown") next = index + columns
    else if (event.key === "ArrowUp") next = index - columns
    else if (event.key === "Home") next = 0
    else if (event.key === "End") next = flatEntries.length - 1
    if (next === null) return
    event.preventDefault()
    const target = Math.max(0, Math.min(flatEntries.length - 1, next))
    focusCell(target)
  }

  const activeFlatIndex = flatEntries.findIndex((icon) => icon.id === value)

  function renderCell(icon: IconCatalogEntry, flatIndex: number) {
    const Glyph = icon.component
    const active = value === icon.id
    return (
      <Button
        key={icon.id}
        type="button"
        role="radio"
        aria-checked={active}
        aria-label={icon.label}
        title={icon.label}
        variant="ghost"
        size="icon-sm"
        disabled={disabled}
        ref={(element) => {
          gridRefs.current[flatIndex] = element
        }}
        tabIndex={active || (activeFlatIndex < 0 && flatIndex === 0) ? 0 : -1}
        onClick={() => pick(icon.id)}
        onKeyDown={(event) => onCellKeyDown(event, flatIndex)}
        className={cn(
          "relative rounded-md",
          active && "bg-accent text-accent-foreground ring-1 ring-ring",
        )}
      >
        <Glyph className="size-4" aria-hidden="true" />
        {active ? (
          <Check className="absolute right-0.5 bottom-0.5 size-3" aria-hidden="true" />
        ) : null}
      </Button>
    )
  }

  let flatIndex = -1

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger
        render={
          <Button
            ref={triggerRef}
            type="button"
            variant="outline"
            disabled={disabled}
            className="w-full justify-start gap-2"
            aria-label={`${ariaLabel}: ${iconLabel(value || undefined)}`}
          />
        }
      >
        <EntityIcon icon={value || undefined} className="size-4" />
        <span className={cn("flex-1 text-left", !value && "text-muted-foreground")}>
          {iconLabel(value || undefined)}
        </span>
        <ChevronDown className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
      </PopoverTrigger>
      <PopoverContent align="start" className="w-80 p-3">
        <div className="grid gap-2">
          <div className="grid gap-1.5">
            <label htmlFor={searchId} className="text-xs font-medium text-muted-foreground">
              Search icons
            </label>
            <Input
              id={searchId}
              ref={searchRef}
              value={query}
              placeholder="Server, database, shield…"
              aria-label="Search icons"
              autoComplete="off"
              onChange={(event) => setQuery(event.target.value)}
            />
          </div>

          <div
            role="radiogroup"
            aria-label={ariaLabel}
            className="grid gap-3"
            onKeyDown={(event) => {
              if (event.key === "Home" || event.key === "End") event.preventDefault()
            }}
          >
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={disabled}
              aria-label="No icon"
              title="No icon"
              onClick={() => pick("")}
              className={cn(
                "justify-start gap-2",
                value === "" && "bg-accent text-accent-foreground",
              )}
            >
              <Ban className="size-4 text-muted-foreground" aria-hidden="true" />
              No icon
              {value === "" ? (
                <Check className="ml-auto size-3.5" aria-hidden="true" />
              ) : null}
            </Button>

            {searching ? null : recentEntries.length > 0 ? (
              <div className="grid gap-1.5">
                <p className="text-xs font-medium text-muted-foreground">Recent</p>
                <div className="grid grid-cols-6 gap-0.5">
                  {recentEntries.map((icon) => {
                    flatIndex += 1
                    return renderCell(icon, flatIndex)
                  })}
                </div>
              </div>
            ) : null}

            {results.length === 0 ? (
              <p className="py-4 text-center text-sm text-muted-foreground">
                No icons match “{query.trim()}”.
              </p>
            ) : (
              <div className="max-h-64 overflow-x-clip overflow-y-auto pr-1 [scrollbar-gutter:stable]">
                <div className="grid gap-3">
                  {groups.map((group) => (
                    <div key={group.category} className="grid gap-1.5">
                      <p className="text-xs font-medium text-muted-foreground">
                        {group.category}
                      </p>
                      <div className="grid grid-cols-6 gap-0.5">
                        {group.items.map((icon) => {
                          flatIndex += 1
                          return renderCell(icon, flatIndex)
                        })}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </PopoverContent>
    </Popover>
  )
}
