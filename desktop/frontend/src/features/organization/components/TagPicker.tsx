import { useEffect, useMemo, useState } from "react"
import type { CSSProperties } from "react"
import { Plus, X } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Combobox,
  ComboboxChip,
  ComboboxChips,
  ComboboxChipsInput,
  ComboboxContent,
  ComboboxItem,
  ComboboxList,
  useComboboxAnchor,
} from "@/components/ui/combobox"
import { cn } from "@/lib/utils"
import type { OrganizationService, TagDetails } from "../contracts"
import { tagBadgeForeground } from "../tag-color"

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
  const anchor = useComboboxAnchor()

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

  const optionNames = [...filtered.map((tag) => tag.name), ...(canCreate ? [trimmedQuery] : [])]

  function remove(tagName: string) {
    onChange(selected.filter((tag) => tag !== tagName))
  }

  return (
    <Combobox
      multiple
      items={optionNames}
      filter={null}
      value={selected}
      onValueChange={(next) => {
        onChange(next)
        setQuery("")
      }}
      inputValue={query}
      onInputValueChange={(next) => {
        setQuery(next)
        setOpen(true)
      }}
      open={open}
      onOpenChange={(next) => setOpen(next)}
    >
      <ComboboxChips ref={anchor} className={cn(disabled && "opacity-50")}>
        {selected.map((tag) => {
          const details = available.find((item) => item.normalizedName === tag.trim().toLowerCase())
          return (
            <ComboboxChip
                key={tag}
                showRemove={false}
                className={details?.color ? "border-(--tag-badge-bg) bg-(--tag-badge-bg) text-(--tag-badge-fg)" : undefined}
                style={
                  details?.color
                    ? ({
                        "--tag-badge-bg": details.color,
                        "--tag-badge-fg": tagBadgeForeground(details.color),
                      } as CSSProperties)
                    : undefined
                }
              >
              {tag}
              {!disabled ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`Remove tag ${tag}`}
                  className="-ml-1 rounded-full opacity-70 hover:bg-transparent hover:opacity-100"
                  onClick={() => remove(tag)}
                >
                  <X className="size-3" />
                </Button>
              ) : null}
            </ComboboxChip>
          )
        })}
        <ComboboxChipsInput
          id={id}
          disabled={disabled}
          placeholder={selected.length === 0 ? "Add tags…" : ""}
          className="h-6 min-w-16 flex-1 border-0 bg-transparent px-1 shadow-none focus-visible:ring-0 dark:bg-transparent"
          aria-label="Search or create tags"
          onFocus={() => setOpen(true)}
        />
      </ComboboxChips>
      <ComboboxContent anchor={anchor}>
        <ComboboxList>
          {filtered.map((tag) => (
            <ComboboxItem key={tag.id} value={tag.name}>
              {tag.color ? (
                <span
                  className="size-2 rounded-full bg-(--tag-color)"
                  style={{ "--tag-color": tag.color } as CSSProperties}
                />
              ) : null}
              <span className="min-w-0 flex-1 truncate">{tag.name}</span>
              <span className="text-xs text-muted-foreground">{tag.usageCount}</span>
            </ComboboxItem>
          ))}
          {canCreate ? (
            <ComboboxItem value={trimmedQuery}>
              <Plus className="size-3.5" />
              <span>
                Create <span className="font-medium">{trimmedQuery}</span>
              </span>
            </ComboboxItem>
          ) : null}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  )
}
