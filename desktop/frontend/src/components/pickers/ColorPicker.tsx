import { useId, useRef, useState, type CSSProperties, type ReactNode } from "react"
import { Ban, Check, ChevronDown, RotateCcw } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import { Input } from "@/components/ui/input"
import { cn } from "@/lib/utils"
import {
  colorLabel,
  colorOptions,
  isHexColor,
  normalizeHexColor,
  safeCssColor,
} from "./color-palette"

/**
 * System-wide color selector speaking the shared entity color vocabulary:
 * `""` = no color, curated palette hexes, a preserved legacy off-palette
 * value, and (only inside the advanced section) a custom `#rrggbb` hex.
 * Callers map `""` onto their engine contract (omit on create / `clearColor`
 * on update). The palette, labels, and normalization live in
 * `color-palette.ts` so no feature keeps a private copy.
 *
 * Keyboard: the swatch row is a radiogroup — arrow keys move between
 * swatches, Home/End jump to the ends, Enter/Space select. The native
 * `type="color"` control inside Advanced is the system picker; the hex
 * text field beside it accepts `#rrggbb` with an optional leading `#`.
 */
export function ColorPicker({
  value,
  disabled,
  ariaLabel = "Color",
  showPreview = false,
  preview,
  onChange,
}: {
  /** Selected color (`""` for none). */
  value: string
  disabled?: boolean
  /** Accessible name for the radiogroup. */
  ariaLabel?: string
  /** Render the `Preview` row with `preview` content (entity preview). */
  showPreview?: boolean
  /** Live entity preview node, rendered beside the "Preview" label. */
  preview?: ReactNode
  onChange(color: string): void
}) {
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [customHex, setCustomHex] = useState("")
  const [hexError, setHexError] = useState<string | null>(null)
  const swatchRefs = useRef<Array<HTMLButtonElement | null>>([])
  const reactId = useId().replace(/[^a-zA-Z0-9_-]/g, "")
  const hexInputId = `color-custom-hex-${reactId}`
  const hexErrorId = `color-custom-hex-error-${reactId}`

  const options = colorOptions(value || undefined)
  // Rendered order includes the "No color" sentinel first, so keyboard
  // indexes run over ["", ...options]; swatchRefs mirrors that order.
  const allValues = ["", ...options]
  const activeIndex = allValues.findIndex((color) => color === value)

  function applyHex(raw: string) {
    const normalized = normalizeHexColor(raw)
    if (!normalized) {
      setHexError("Enter a six-digit hex color, for example #3b82f6.")
      return
    }
    setHexError(null)
    setCustomHex(normalized)
    onChange(normalized)
  }

  function focusSwatch(index: number) {
    const clamped = Math.max(0, Math.min(allValues.length - 1, index))
    swatchRefs.current[clamped]?.focus()
  }

  function onSwatchKeyDown(event: React.KeyboardEvent, index: number) {
    let next: number | null = null
    if (event.key === "ArrowRight" || event.key === "ArrowDown") next = index + 1
    else if (event.key === "ArrowLeft" || event.key === "ArrowUp") next = index - 1
    else if (event.key === "Home") next = 0
    else if (event.key === "End") next = allValues.length - 1
    if (next === null) return
    event.preventDefault()
    const target = ((next % allValues.length) + allValues.length) % allValues.length
    focusSwatch(target)
    onChange(allValues[target])
  }

  return (
    <div className="grid gap-2">
      <div
        role="radiogroup"
        aria-label={ariaLabel}
        className="flex flex-wrap items-center gap-1"
        onKeyDown={(event) => {
          // Arrow-key handling lives on each swatch button; this wrapper
          // keeps the group from scrolling the page on Home/End.
          if (event.key === "Home" || event.key === "End") event.preventDefault()
        }}
      >
        <Button
          type="button"
          role="radio"
          aria-checked={value === ""}
          aria-label="No color"
          title="No color"
          variant="ghost"
          size="icon-sm"
          disabled={disabled}
          ref={(element) => {
            swatchRefs.current[0] = element
          }}
          tabIndex={value === "" ? 0 : -1}
          onClick={() => onChange("")}
          onKeyDown={(event) => onSwatchKeyDown(event, 0)}
          className={cn(
            "rounded-full",
            value === "" && "ring-2 ring-ring ring-offset-2 ring-offset-popover",
          )}
        >
          <Ban className="size-3.5 text-muted-foreground" aria-hidden="true" />
          {value === "" ? <Check className="sr-only" aria-hidden="true" /> : null}
        </Button>
        {options.map((color, index) => {
          const active = value === color
          const label = colorLabel(color)
          return (
            <Button
              key={color}
              type="button"
              role="radio"
              aria-checked={active}
              aria-label={label}
              title={label}
              variant="ghost"
              size="icon-sm"
              disabled={disabled}
              ref={(element) => {
                swatchRefs.current[index + 1] = element
              }}
              tabIndex={active ? 0 : -1}
              onClick={() => onChange(color)}
              onKeyDown={(event) => onSwatchKeyDown(event, index + 1)}
              className={cn(
                "rounded-full",
                active && "ring-2 ring-ring ring-offset-2 ring-offset-popover",
              )}
            >
              <span
                className="size-3.5 rounded-full border bg-(--swatch-color)"
                style={{ "--swatch-color": safeCssColor(color) ?? "transparent" } as CSSProperties}
              />
              {active ? <Check className="sr-only" aria-hidden="true" /> : null}
            </Button>
          )
        })}
        <span className="pl-1 text-xs text-muted-foreground" aria-live="polite">
          {colorLabel(value || undefined)}
        </span>
        {value ? (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            disabled={disabled}
            onClick={() => onChange("")}
            aria-label="Reset color"
            title="Reset to no color"
          >
            <RotateCcw className="size-3.5" aria-hidden="true" />
            Reset
          </Button>
        ) : null}
      </div>

      <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
        <CollapsibleTrigger
          variant="inline"
          disabled={disabled}
          onClick={() => {
            if (!advancedOpen && isHexColor(value)) {
              setCustomHex(normalizeHexColor(value) ?? "")
            }
          }}
        >
          <ChevronDown
            className={cn("size-3.5 transition-transform", advancedOpen && "rotate-180")}
            aria-hidden="true"
          />
          Custom color
        </CollapsibleTrigger>
        <CollapsibleContent>
          <div className="grid gap-2 pt-2">
            <div className="flex items-center gap-2">
              <Input
                id={hexInputId}
                value={customHex}
                disabled={disabled}
                placeholder="#3b82f6"
                aria-label="Custom hex color"
                aria-invalid={hexError ? true : undefined}
                aria-describedby={hexError ? hexErrorId : undefined}
                maxLength={7}
                autoComplete="off"
                spellCheck={false}
                className="w-28 font-mono"
                onChange={(event) => {
                  setCustomHex(event.target.value)
                  if (hexError && isHexColor(event.target.value)) setHexError(null)
                }}
                onBlur={() => {
                  if (customHex.trim()) applyHex(customHex)
                }}
                onKeyDown={(event) => {
                  if (event.key === "Enter") {
                    event.preventDefault()
                    applyHex(customHex)
                  }
                }}
              />
              <input
                type="color"
                aria-label="Pick a custom color"
                disabled={disabled}
                value={isHexColor(value) ? (normalizeHexColor(value) ?? "#000000") : "#000000"}
                className="size-8 shrink-0 cursor-pointer rounded-control border border-input bg-transparent p-0.5 disabled:cursor-not-allowed disabled:opacity-50"
                onChange={(event) => {
                  setCustomHex(event.target.value)
                  setHexError(null)
                  onChange(event.target.value)
                }}
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={disabled || !customHex.trim()}
                onClick={() => applyHex(customHex)}
              >
                Use hex
              </Button>
            </div>
            {hexError ? (
              <p id={hexErrorId} className="text-xs text-destructive" role="alert">
                {hexError}
              </p>
            ) : (
              <p className="text-xs text-muted-foreground">
                Six-digit hex, for example #3b82f6. Stored as-is in the vault.
              </p>
            )}
          </div>
        </CollapsibleContent>
      </Collapsible>

      {showPreview && preview ? (
        <div className="flex items-center gap-2">
          <span className="text-xs text-muted-foreground">Preview</span>
          {preview}
        </div>
      ) : null}
      {/* activeIndex is retained for roving-focus bookkeeping in tests. */}
      <span className="sr-only" data-active-index={activeIndex} />
    </div>
  )
}
