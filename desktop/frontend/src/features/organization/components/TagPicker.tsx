import { useEffect, useMemo, useRef, useState } from "react"
import { Plus, X } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { cn } from "@/lib/utils"
import type { OrganizationService, TagDetails } from "../contracts"

/**
 * Reusable managed-tag picker. Displays selected tags as removable chips and
 * offers existing vault tags filtered by a search box, with inline creation.
 * All persistence and normalization decisions remain in the Rust engine; this
 * component only collects tag names.
 */
export function TagPicker({
  service,
  selected,
  onChange,
  disabled,
  id,
}: {
  service: OrganizationService
  selected: string[]
  onChange(tags: string[]): void
  disabled?: boolean
  id?: string
}) {
  const [available, setAvailable] = useState<TagDetails[]>([])
  const [query, setQuery] = useState("")
  const [open, setOpen] = useState(false)
  const [highlight, setHighlight] = useState(0)
  const rootRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    let cancelled = false
    service
      .tagList()
      .then((tags) => {
        if (!cancelled) setAvailable(tags)
      })
      .catch(() => {
        if (!cancelled) setAvailable([])
      })
    return () => {
      cancelled = true
    }
  }, [service])

  useEffect(() => {
    function closeOnOutside(event: MouseEvent) {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) {
        setOpen(false)
      }
    }
    document.addEventListener("mousedown", closeOnOutside)
    return () => document.removeEventListener("mousedown", closeOnOutside)
  }, [])

  const selectedNormalized = useMemo(
    () => new Set(selected.map((tag) => tag.trim().toLowerCase())),
    [selected],
  )
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return available
      .filter((tag) => !selectedNormalized.has(tag.normalizedName))
      .filter((tag) => needle === "" || tag.name.toLowerCase().includes(needle))
      .slice(0, 20)
  }, [available, query, selectedNormalized])

  const trimmedQuery = query.trim()
  const canCreate =
    trimmedQuery.length > 0 &&
    trimmedQuery.length <= 128 &&
    !selectedNormalized.has(trimmedQuery.toLowerCase()) &&
    !available.some((tag) => tag.normalizedName === trimmedQuery.toLowerCase())

  function add(tagName: string) {
    const name = tagName.trim()
    if (name === "" || selectedNormalized.has(name.toLowerCase())) return
    onChange([...selected, name])
    setQuery("")
    setHighlight(0)
  }

  function remove(tagName: string) {
    onChange(selected.filter((tag) => tag !== tagName))
  }

  const optionCount = filtered.length + (canCreate ? 1 : 0)

  function onKeyDown(event: React.KeyboardEvent) {
    if (event.key === "ArrowDown") {
      event.preventDefault()
      setOpen(true)
      setHighlight((index) => Math.min(index + 1, Math.max(optionCount - 1, 0)))
    } else if (event.key === "ArrowUp") {
      event.preventDefault()
      setHighlight((index) => Math.max(index - 1, 0))
    } else if (event.key === "Enter") {
      if (!open || optionCount === 0) return
      event.preventDefault()
      if (highlight < filtered.length) {
        add(filtered[highlight].name)
      } else if (canCreate) {
        add(trimmedQuery)
      }
    } else if (event.key === "Escape") {
      setOpen(false)
    } else if (event.key === "Backspace" && query === "" && selected.length > 0) {
      remove(selected[selected.length - 1])
    }
  }

  return (
    <div ref={rootRef} className="relative">
      <div
        className={cn(
          "flex min-h-8 w-full flex-wrap items-center gap-1 rounded-lg border border-input bg-transparent px-1.5 py-1 text-sm focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/50 dark:bg-input/30",
          disabled && "opacity-50",
        )}
      >
        {selected.map((tag) => (
          <Badge key={tag} variant="secondary" className="gap-0.5">
            {tag}
            {!disabled ? (
              <button
                type="button"
                aria-label={`Remove tag ${tag}`}
                className="rounded-full hover:text-destructive"
                onClick={() => remove(tag)}
              >
                <X className="size-3" />
              </button>
            ) : null}
          </Badge>
        ))}
        <Input
          id={id}
          value={query}
          disabled={disabled}
          placeholder={selected.length === 0 ? "Add tags…" : ""}
          className="h-6 min-w-16 flex-1 border-0 bg-transparent px-1 shadow-none focus-visible:ring-0 dark:bg-transparent"
          onChange={(event) => {
            setQuery(event.target.value)
            setOpen(true)
            setHighlight(0)
          }}
          onFocus={() => setOpen(true)}
          onKeyDown={onKeyDown}
          role="combobox"
          aria-expanded={open}
          aria-label="Search or create tags"
        />
      </div>
      {open && optionCount > 0 ? (
        <div
          role="listbox"
          className="absolute z-50 mt-1 max-h-56 w-full overflow-y-auto rounded-md border bg-popover p-1 shadow-md"
        >
          {filtered.map((tag, index) => (
            <button
              key={tag.id}
              type="button"
              role="option"
              aria-selected={index === highlight}
              className={cn(
                "flex w-full items-center gap-2 rounded-sm px-2 py-1 text-left text-sm",
                index === highlight && "bg-accent",
              )}
              onMouseEnter={() => setHighlight(index)}
              onClick={() => add(tag.name)}
            >
              {tag.color ? (
                <span className="size-2 rounded-full" style={{ backgroundColor: tag.color }} />
              ) : null}
              <span className="min-w-0 flex-1 truncate">{tag.name}</span>
              <span className="text-xs text-muted-foreground">{tag.usageCount}</span>
            </button>
          ))}
          {canCreate ? (
            <button
              type="button"
              role="option"
              aria-selected={highlight === filtered.length}
              className={cn(
                "flex w-full items-center gap-2 rounded-sm px-2 py-1 text-left text-sm",
                highlight === filtered.length && "bg-accent",
              )}
              onMouseEnter={() => setHighlight(filtered.length)}
              onClick={() => add(trimmedQuery)}
            >
              <Plus className="size-3.5" />
              <span>
                Create <span className="font-medium">{trimmedQuery}</span>
              </span>
            </button>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}
