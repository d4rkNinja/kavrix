import { useCallback, useEffect, useMemo, useState } from "react"
import type { CSSProperties } from "react"
import { Plus, X } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import {
  Combobox,
  ComboboxChip,
  ComboboxChips,
  ComboboxChipsInput,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxItem,
  ComboboxList,
  useComboboxAnchor,
} from "@/components/ui/combobox"
import { cn } from "@/lib/utils"
import type { OrganizationService, TagDetails } from "../contracts"
import { safeCssColor } from "@/components/pickers"
import { tagBadgeForeground } from "../tag-color"
import { normalizeTagName } from "../tag-name"

/** Maximum tags the engine accepts on one credential. */
const MAX_TAGS_PER_ITEM = 100

/**
 * Reusable managed-tag picker. Displays selected tags as removable chips and
 * offers existing vault tags filtered by search. Inline "create" only adds
 * the name to the parent form's value — the engine materializes it (with no
 * color) when the parent saves, exactly like every other caller. Filters
 * pass `allowCreate={false}` so they never offer a phantom create.
 * All persistence and normalization decisions remain in the Rust engine.
 */
export function TagPicker({
  service,
  selected,
  onChange,
  disabled,
  allowCreate = true,
  id,
}: {
  service: OrganizationService
  selected: string[]
  onChange(tags: string[]): void
  disabled?: boolean
  /**
   * Whether typing an unknown name offers inline creation. Defaults to
   * true (credential/note forms). Read-only surfaces — filters — must set
   * false: a filter name only references existing tags, and the engine
   * errors on unknown filter tags.
   */
  allowCreate?: boolean
  id?: string
}) {
  const [available, setAvailable] = useState<TagDetails[]>([])
  const [loadError, setLoadError] = useState<string | null>(null)
  const [query, setQuery] = useState("")
  const [open, setOpen] = useState(false)
  const anchor = useComboboxAnchor()

  const load = useCallback(() => {
    let cancelled = false
    service
      .tagList()
      .then((tags) => {
        if (cancelled) return
        setAvailable(tags)
        setLoadError(null)
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setAvailable([])
        setLoadError(cause instanceof Error ? cause.message : "Tags could not be loaded.")
      })
    return () => {
      cancelled = true
    }
  }, [service])

  useEffect(() => load(), [load])

  const selectedNormalized = useMemo(
    () => new Set(selected.map((tag) => normalizeTagName(tag))),
    [selected],
  )
  const atLimit = selected.length >= MAX_TAGS_PER_ITEM
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return available
      .filter((tag) => !selectedNormalized.has(tag.normalizedName))
      .filter((tag) => needle === "" || tag.name.toLowerCase().includes(needle))
      .slice(0, 20)
  }, [available, query, selectedNormalized])

  const trimmedQuery = query.trim()
  const normalizedQuery = normalizeTagName(query)
  const canCreate =
    allowCreate &&
    !atLimit &&
    trimmedQuery.length > 0 &&
    new TextEncoder().encode(trimmedQuery).length <= 64 &&
    normalizedQuery.length > 0 &&
    !selectedNormalized.has(normalizedQuery) &&
    !available.some((tag) => tag.normalizedName === normalizedQuery)

  const optionNames = [...filtered.map((tag) => tag.name), ...(canCreate ? [trimmedQuery] : [])]

  function remove(tagName: string) {
    onChange(selected.filter((tag) => tag !== tagName))
  }

  return (
    <div className="grid gap-1.5">
    <Combobox
      multiple
      items={optionNames}
      filter={null}
      value={selected}
      onValueChange={(next) => {
        onChange(next.slice(0, MAX_TAGS_PER_ITEM))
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
          const details = available.find((item) => item.normalizedName === normalizeTagName(tag))
          const surfaceColor = safeCssColor(details?.color)
          return (
            <ComboboxChip
                key={tag}
                showRemove={false}
                className={surfaceColor ? "tag-badge-surface" : undefined}
                style={
                  surfaceColor
                    ? ({
                        "--tag-badge-bg": surfaceColor,
                        "--tag-badge-fg": tagBadgeForeground(surfaceColor),
                      } as CSSProperties)
                    : undefined
                }
              >
              <span className="max-w-48 truncate" title={tag}>{tag}</span>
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
          disabled={disabled || atLimit}
          placeholder={selected.length === 0 ? "Add tags…" : ""}
          className="h-6 min-w-16 flex-1 border-0 bg-transparent px-1 shadow-none focus-visible:ring-0 dark:bg-transparent"
          aria-label="Search or create tags"
          onFocus={() => setOpen(true)}
        />
      </ComboboxChips>
      <ComboboxContent anchor={anchor} className="w-72 max-w-(--available-width)">
        <ComboboxList>
          {filtered.map((tag) => (
            <ComboboxItem key={tag.id} value={tag.name}>
              {safeCssColor(tag.color) ? (
                <span
                  className="size-2 shrink-0 rounded-full bg-(--tag-color)"
                  style={{ "--tag-color": safeCssColor(tag.color) ?? "transparent" } as CSSProperties}
                />
              ) : null}
              <span className="min-w-0 flex-1 truncate">{tag.name}</span>
              <span className="shrink-0 text-xs text-muted-foreground">
                {tag.usageCount} credential{tag.usageCount === 1 ? "" : "s"}
                {tag.noteUsageCount > 0 ? `, ${tag.noteUsageCount} note${tag.noteUsageCount === 1 ? "" : "s"}` : ""}
              </span>
            </ComboboxItem>
          ))}
          {canCreate ? (
            <ComboboxItem value={trimmedQuery}>
              <Plus className="size-3.5 shrink-0" />
              <span className="min-w-0 truncate">
                Create <span className="font-medium">{trimmedQuery}</span>
              </span>
            </ComboboxItem>
          ) : null}
          {filtered.length === 0 && !canCreate ? (
            <ComboboxEmpty>
              {loadError
                ? "Tags could not be loaded."
                : atLimit
                  ? `Maximum of ${MAX_TAGS_PER_ITEM} tags reached.`
                  : available.length === 0
                    ? allowCreate
                      ? "No tags yet. Type a name to create one."
                      : "No tags yet."
                    : "No matching tags."}
            </ComboboxEmpty>
          ) : null}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
    {atLimit ? (
      <p className="text-xs text-muted-foreground" role="status">
        Maximum of {MAX_TAGS_PER_ITEM} tags reached. Remove one to add another.
      </p>
    ) : null}
    {loadError ? (
      <Alert variant="destructive">
        <AlertDescription className="flex items-center justify-between gap-2">
          <span>Tags could not be loaded. {loadError}</span>
          <Button type="button" variant="outline" size="xs" onClick={() => load()}>
            Retry
          </Button>
        </AlertDescription>
      </Alert>
    ) : null}
    </div>
  )
}
