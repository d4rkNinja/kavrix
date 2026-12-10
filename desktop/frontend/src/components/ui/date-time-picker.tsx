import * as React from "react"
import { CalendarIcon, XIcon } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Calendar } from "@/components/ui/calendar"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover"
import { cn } from "cn"

/**
 * Shared date/time selection built on the shadcn `Calendar` (react-day-picker)
 * inside a `Popover`. Users pick a day visually and set the time in real
 * hour/minute/second controls; no raw timestamp text is ever typed.
 *
 * The component is controlled by ISO 8601 UTC strings at second precision
 * (`YYYY-MM-DDTHH:mm:ssZ`, the canonical engine shape without milliseconds)
 * or by `YYYY-MM-DD` date-only strings for date fields. Conversion to and
 * from the local timezone happens here so callers only handle the stored
 * contract value. Time controls work in local wall time and are emitted
 * back as UTC, matching what the engine stores for expirations.
 */

export function isIsoDateTimeString(value: string): boolean {
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(value)
}

export function isIsoDateString(value: string): boolean {
  return /^\d{4}-\d{2}-\d{2}$/.test(value)
}

function pad2(value: number): string {
  return String(value).padStart(2, "0")
}

/** Local wall-time parts of a stored UTC timestamp (or date-only value). */
function localParts(value: string, withTime: boolean): {
  date: Date | undefined
  hours: string
  minutes: string
  seconds: string
} {
  const fallback = {
    date: undefined,
    hours: "00",
    minutes: "00",
    seconds: "00",
  }
  if (!value) return fallback
  const parsed = withTime ? new Date(value) : new Date(`${value}T00:00:00`)
  if (Number.isNaN(parsed.getTime())) return fallback
  if (withTime) {
    return {
      date: parsed,
      hours: pad2(parsed.getHours()),
      minutes: pad2(parsed.getMinutes()),
      seconds: pad2(parsed.getSeconds()),
    }
  }
  return { date: parsed, hours: "00", minutes: "00", seconds: "00" }
}

function toUtcIsoOrDate(
  date: Date,
  hours: string,
  minutes: string,
  seconds: string,
  withTime: boolean,
): string {
  if (!withTime) {
    return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`
  }
  const local = new Date(date)
  local.setHours(
    Number.parseInt(hours || "0", 10),
    Number.parseInt(minutes || "0", 10),
    Number.parseInt(seconds || "0", 10),
    0,
  )
  return local.toISOString().replace(/\.\d{3}Z$/, "Z")
}

/** Human-readable trigger label in local time; never the raw stored string. */
export function formatPickedDateTime(value: string, withTime: boolean): string {
  if (!value) return ""
  const parsed = withTime ? new Date(value) : new Date(`${value}T00:00:00`)
  if (Number.isNaN(parsed.getTime())) return value
  const datePart = parsed.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  })
  if (!withTime) return datePart
  const timePart = parsed.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  })
  return `${datePart} ${timePart}`
}

const TIME_FIELDS = [
  { key: "hours", label: "Hour", max: 23 },
  { key: "minutes", label: "Minute", max: 59 },
  { key: "seconds", label: "Second", max: 59 },
] as const

type TimeKey = (typeof TIME_FIELDS)[number]["key"]

export function DateTimePicker({
  id,
  value: stored,
  onChange,
  withTime = true,
  clearable = false,
  disabled = false,
  placeholder = "Pick a date",
  ariaLabel,
  className,
}: {
  /** Stored ISO value (UTC datetime or `YYYY-MM-DD` date), empty when unset. */
  value: string
  onChange: (next: string) => void
  /** Show hour/minute/second controls; date-only fields pass `false`. */
  withTime?: boolean
  /** Show a clear (×) affordance that emits the empty value. */
  clearable?: boolean
  disabled?: boolean
  placeholder?: string
  ariaLabel?: string
  className?: string
  id?: string
}) {
  const [open, setOpen] = React.useState(false)
  const [draftDate, setDraftDate] = React.useState<Date | undefined>(undefined)
  const [time, setTime] = React.useState<Record<TimeKey, string>>({
    hours: "00",
    minutes: "00",
    seconds: "00",
  })

  function openPicker() {
    const next = localParts(stored, withTime)
    setDraftDate(next.date)
    setTime({ hours: next.hours, minutes: next.minutes, seconds: next.seconds })
    setOpen(true)
  }

  function emit(date: Date, nextTime: Record<TimeKey, string>) {
    onChange(
      toUtcIsoOrDate(date, nextTime.hours, nextTime.minutes, nextTime.seconds, withTime),
    )
  }

  function setTimeField(key: TimeKey, raw: string, max: number) {
    const digits = raw.replace(/\D/g, "").slice(0, 2)
    const next = { ...time, [key]: digits }
    setTime(next)
    if (draftDate && digits.length > 0 && Number.parseInt(digits, 10) <= max) {
      emit(draftDate, next)
    }
  }

  const label = formatPickedDateTime(stored, withTime)

  return (
    <div className={cn("flex items-center gap-1.5", className)}>
      <Popover
        open={open}
        onOpenChange={(next) => {
          if (next) openPicker()
          setOpen(next)
        }}
      >
        <PopoverTrigger
          render={
            <Button
              id={id}
              type="button"
              variant="outline"
              disabled={disabled}
              aria-label={ariaLabel}
              className="h-(--density-control) flex-1 justify-start font-normal"
            />
          }
        >
          <CalendarIcon className="size-4 text-muted-foreground" aria-hidden="true" />
          <span className={cn("truncate", !label && "text-muted-foreground")}>
            {label || placeholder}
          </span>
        </PopoverTrigger>
        <PopoverContent align="start" className="w-auto p-2">
          <Calendar
            mode="single"
            selected={draftDate}
            defaultMonth={draftDate ?? new Date()}
            onSelect={(date) => {
              setDraftDate(date)
              if (date) {
                emit(date, time)
                if (!withTime) setOpen(false)
              }
            }}
          />
          {withTime ? (
            <div className="grid gap-2 border-t pt-2">
              <div className="flex items-end gap-2 px-1">
                {TIME_FIELDS.map((field) => (
                  <div key={field.key} className="grid gap-1">
                    <Label htmlFor={`${id ?? "datetime-picker"}-${field.key}`} className="text-xs">
                      {field.label}
                    </Label>
                    <Input
                      id={`${id ?? "datetime-picker"}-${field.key}`}
                      value={time[field.key]}
                      inputMode="numeric"
                      autoComplete="off"
                      className="w-16 text-center tabular-nums"
                      aria-label={field.label}
                      onFocus={(event) => event.currentTarget.select()}
                      onChange={(event) =>
                        setTimeField(field.key, event.target.value, field.max)
                      }
                    />
                  </div>
                ))}
                <span className="pb-2 text-xs text-muted-foreground">local time</span>
              </div>
              <div className="flex justify-end gap-2 px-1 pb-1">
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => setOpen(false)}
                >
                  Done
                </Button>
              </div>
            </div>
          ) : null}
        </PopoverContent>
      </Popover>
      {clearable && stored ? (
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          disabled={disabled}
          aria-label="Clear date"
          onClick={() => {
            setDraftDate(undefined)
            onChange("")
          }}
        >
          <XIcon aria-hidden="true" />
        </Button>
      ) : null}
    </div>
  )
}
