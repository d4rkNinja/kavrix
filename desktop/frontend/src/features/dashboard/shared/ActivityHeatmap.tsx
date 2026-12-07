import type { ActivityHeatmap as HeatmapData, AnalyticsRange, HeatmapCell } from "../contracts"
import { EmptyAnalytics } from "./EmptyAnalytics"

const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
const DAY_MS = 24 * 60 * 60 * 1000
const LEVELS = 4

function utcDayStart(timestamp: string): number | null {
  const ms = Date.parse(timestamp)
  return Number.isNaN(ms) ? null : ms - (ms % DAY_MS)
}

function dateKey(dayMs: number): string {
  return new Date(dayMs).toISOString().slice(0, 10)
}

/**
 * Returns every UTC day in the analytics window. The Rust service already
 * returns zero-count days, but sparse fixtures and older responses are densified
 * here from the authoritative response range; missing days are therefore real
 * zero-activity days inside the selected window, never synthetic activity.
 */
function denseCells(heatmap: HeatmapData, range: AnalyticsRange): HeatmapCell[] {
  const start = utcDayStart(range.since)
  const end = utcDayStart(range.until)
  if (start === null || end === null || end < start) return heatmap.cells

  const counts = new Map<string, number>()
  for (const cell of heatmap.cells) counts.set(cell.date, (counts.get(cell.date) ?? 0) + cell.count)

  const days: HeatmapCell[] = []
  for (let day = start; day <= end && days.length < 400; day += DAY_MS) {
    const date = dateKey(day)
    days.push({ date, count: counts.get(date) ?? 0 })
  }
  return days
}

/** Calendar heatmap of recorded activity; zero-activity days remain visible. */
export function ActivityHeatmap({ heatmap, range }: { heatmap: HeatmapData; range: AnalyticsRange }) {
  if (heatmap.cells.length === 0) {
    return <EmptyAnalytics title="No activity calendar" description="No records in this period." />
  }

  const cells = denseCells(heatmap, range)
  const first = utcDayStart(`${cells[0]?.date}T00:00:00.000Z`) ?? 0
  const offset = (new Date(first).getUTCDay() + 6) % 7
  const slots: Array<HeatmapCell | null> = [
    ...Array.from({ length: offset }, () => null),
    ...cells,
  ]
  while (slots.length % 7 !== 0) slots.push(null)

  const total = cells.reduce((sum, cell) => sum + cell.count, 0)
  const max = Math.max(heatmap.max, ...cells.map((cell) => cell.count), 0)
  const firstDate = cells[0]?.date ?? ""
  const lastDate = cells[cells.length - 1]?.date ?? ""
  const summary = `${firstDate} to ${lastDate}: ${total} recorded, busiest day ${max}`

  return (
    <figure className="grid gap-2">
      <div
        className="overflow-x-auto pb-1 focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
        role="region"
        aria-label={`Activity calendar. ${summary}`}
        tabIndex={0}
      >
        <div className="grid grid-cols-7 gap-1">
          {WEEKDAYS.map((day) => (
            <span key={day} className="pb-0.5 text-center font-technical text-micro text-muted-foreground">
              {day}
            </span>
          ))}
          {slots.map((cell, index) =>
            cell ? (
              <div
                key={cell.date}
                role="img"
                aria-label={`${cell.date}: ${cell.count} recorded`}
                title={`${cell.date}: ${cell.count} recorded`}
                className="grid min-h-9 content-between justify-items-center gap-1 border border-border bg-muted p-1"
              >
                <span className="font-technical text-micro leading-none text-muted-foreground">
                  {Number(cell.date.slice(8, 10))}
                </span>
                <span className="flex gap-px" aria-hidden="true">
                  {Array.from({ length: LEVELS }, (_, level) => {
                    const lit = cell.count > 0 && max > 0 && level < Math.max(1, Math.ceil((cell.count / max) * LEVELS))
                    return <span key={level} className={lit ? "size-1 bg-foreground" : "size-1 bg-muted-foreground/30"} />
                  })}
                </span>
              </div>
            ) : (
              <span key={`empty-${index}`} className="min-h-9" aria-hidden="true" />
            ),
          )}
        </div>
      </div>
      <figcaption className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
        <span>{summary}</span>
        <span>0–4 segments per day, scaled to the busiest day</span>
      </figcaption>
    </figure>
  )
}
