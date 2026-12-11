import { useCallback, useEffect, useMemo, useState } from "react"
import { CalendarRange } from "lucide-react"

import type { DateRange } from "react-day-picker"

import { Button } from "@/components/ui/button"
import { Calendar } from "@/components/ui/calendar"
import { formatPickedDateTime } from "@/components/ui/date-time-picker"
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import type { DashboardRequest } from "../contracts"

export type RangePreset = "today" | "24h" | "7d" | "30d" | "90d" | "custom"

export const RANGE_PRESETS: Array<{ id: RangePreset; label: string }> = [
  { id: "today", label: "Today" },
  { id: "24h", label: "Last 24 hours" },
  { id: "7d", label: "Last 7 days" },
  { id: "30d", label: "Last 30 days" },
  { id: "90d", label: "Last 90 days" },
  { id: "custom", label: "Custom range" },
]

const HOUR_MS = 3_600_000
const DAY_MS = 86_400_000

function parseLocalDate(value: string): Date | undefined {
  if (!value) return undefined
  const [year, month, day] = value.split("-").map(Number)
  if (!year || !month || !day) return undefined
  return new Date(year, month - 1, day)
}

function dateInputValue(date: Date): string {
  const year = date.getFullYear()
  const month = String(date.getMonth() + 1).padStart(2, "0")
  const day = String(date.getDate()).padStart(2, "0")
  return `${year}-${month}-${day}`
}

function rangeLabel(draft: { since: string; until: string }): string {
  const format = (value: string) =>
    formatPickedDateTime(value, false) || value
  if (draft.since && draft.until) return `${format(draft.since)} → ${format(draft.until)}`
  if (draft.since) return `${format(draft.since)} → end date`
  return "Choose dates"
}

/**
 * Maps a preset to the bounded analytics request.
 *
 * Returns undefined for an incomplete or inverted custom range so the
 * dashboard keeps its previous data instead of querying an invalid window.
 */
export function rangeRequest(
  preset: RangePreset,
  custom: { since: string; until: string } | null,
  now: number,
): DashboardRequest | undefined {
  if (preset === "custom") {
    if (!custom?.since || !custom.until) return undefined
    const since = new Date(`${custom.since}T00:00:00`).getTime()
    const until = new Date(`${custom.until}T23:59:59.999`).getTime()
    if (!Number.isFinite(since) || !Number.isFinite(until) || since >= until) return undefined
    const span = until - since
    if (span > 90 * DAY_MS) return undefined
    return {
      since: new Date(since).toISOString(),
      until: new Date(until).toISOString(),
      bucket: span > 2 * DAY_MS ? "day" : "hour",
    }
  }
  let since: number
  if (preset === "today") {
    const midnight = new Date(now)
    midnight.setHours(0, 0, 0, 0)
    since = midnight.getTime()
  } else if (preset === "24h") {
    since = now - DAY_MS
  } else if (preset === "30d") {
    since = now - 30 * DAY_MS
  } else if (preset === "90d") {
    since = now - 90 * DAY_MS
  } else {
    since = now - 7 * DAY_MS
  }
  // Just after local midnight "Today" would otherwise be a zero-length window.
  if (now - since < HOUR_MS) since = now - HOUR_MS
  return {
    since: new Date(since).toISOString(),
    until: new Date(now).toISOString(),
    bucket: now - since > 2 * DAY_MS ? "day" : "hour",
  }
}

export function useDashboardRange(initial: RangePreset = "7d") {
  const [preset, setPresetState] = useState<RangePreset>(initial)
  const [custom, setCustom] = useState<{ since: string; until: string } | null>(null)
  const [now, setNow] = useState(() => Date.now())
  const request = useMemo(() => rangeRequest(preset, custom, now), [preset, custom, now])

  const setPreset = useCallback((next: RangePreset) => {
    setPresetState(next)
    setNow(Date.now())
  }, [])
  const refresh = useCallback(() => setNow(Date.now()), [])

  return { preset, setPreset, custom, setCustom, request, refresh }
}

/** Date-range control; changing it only refetches data, never reloads the app. */
export function DashboardRangeFilter({
  preset,
  onPresetChange,
  custom,
  onCustomChange,
}: {
  preset: RangePreset
  onPresetChange: (next: RangePreset) => void
  custom: { since: string; until: string } | null
  onCustomChange: (next: { since: string; until: string } | null) => void
}) {
  const [draft, setDraft] = useState(custom ?? { since: "", until: "" })
  const [calendarOpen, setCalendarOpen] = useState(false)

  useEffect(() => {
    setDraft(custom ?? { since: "", until: "" })
  }, [custom])
  const invalid =
    preset === "custom" &&
    (!draft.since || !draft.until || draft.since > draft.until)

  return (
    <div className="flex flex-wrap items-end gap-2">
      <div className="grid gap-1">
        <span className="text-xs text-muted-foreground">Period</span>
        <Select value={preset} onValueChange={(value) => onPresetChange(value as RangePreset)}>
          <SelectTrigger size="sm" className="w-40 max-w-full min-w-0" aria-label="Dashboard period">
            <CalendarRange className="size-3.5 text-muted-foreground" aria-hidden="true" />
            <SelectValue>{RANGE_PRESETS.find((item) => item.id === preset)?.label ?? "Period"}</SelectValue>
          </SelectTrigger>
          <SelectContent>
            {RANGE_PRESETS.map((item) => (
              <SelectItem key={item.id} value={item.id}>
                {item.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      {preset === "custom" ? (
        <div className="flex flex-wrap items-end gap-2">
          <div className="grid gap-1">
            <span className="text-xs text-muted-foreground">Dates</span>
            <Popover open={calendarOpen} onOpenChange={setCalendarOpen}>
              <PopoverTrigger
                render={
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="w-56 max-w-full min-w-0 justify-start font-normal"
                    aria-label="Choose custom date range"
                  />
                }
              >
                <CalendarRange className="size-3.5 text-muted-foreground" aria-hidden="true" />
                <span className="truncate">{rangeLabel(draft)}</span>
              </PopoverTrigger>
              <PopoverContent align="start" className="w-auto max-w-[calc(100vw-2rem)] p-1">
                <Calendar
                  mode="range"
                  // Two months only where the viewport can hold them; at the
                  // smallest supported windows one month avoids the popover
                  // colliding across the workspace. Matching the window is
                  // deliberate here: popovers position against the viewport.
                  numberOfMonths={typeof window !== "undefined" && window.innerWidth >= 760 ? 2 : 1}
                  selected={{
                    from: parseLocalDate(draft.since),
                    to: parseLocalDate(draft.until),
                  }}
                  defaultMonth={parseLocalDate(draft.since) ?? new Date()}
                  onSelect={(range: DateRange | undefined) => {
                    setDraft({
                      since: range?.from ? dateInputValue(range.from) : "",
                      until: range?.to ? dateInputValue(range.to) : "",
                    })
                  }}
                />
              </PopoverContent>
            </Popover>
          </div>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={invalid}
            onClick={() => {
              onCustomChange(draft)
              setCalendarOpen(false)
            }}
          >
            Apply
          </Button>
          {invalid ? (
            <p className="text-xs text-destructive" role="alert">
              Choose a start and end date within 90 days, start first.
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}

/** One labelled select for dashboard filters backed by real records. */
export function DashboardFilterSelect({
  label,
  value,
  onChange,
  options,
  allLabel,
  disabled,
}: {
  label: string
  value: string
  onChange: (next: string) => void
  options: Array<{ value: string; label: string }>
  allLabel: string
  disabled?: boolean
}) {
  return (
    <div className="grid gap-1">
      <span className="text-xs text-muted-foreground">{label}</span>
      <Select value={value || "all"} onValueChange={(next) => onChange(!next || next === "all" ? "" : next)}>
        <SelectTrigger size="sm" className="w-44 max-w-full min-w-0" aria-label={label} disabled={disabled}>
          <SelectValue>
            {value ? (options.find((option) => option.value === value)?.label ?? allLabel) : allLabel}
          </SelectValue>
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="all">{allLabel}</SelectItem>
          {options.map((option) => (
            <SelectItem key={option.value} value={option.value}>
              {option.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  )
}
