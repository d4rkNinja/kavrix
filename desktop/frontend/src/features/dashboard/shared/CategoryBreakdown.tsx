import type { CSSProperties } from "react"
import type { CategoryCount } from "../contracts"
import { EmptyAnalytics } from "./EmptyAnalytics"
import { SEMANTIC_COLORS } from "./chart-config"

const MAX_ROWS = 8

/**
 * Compact categorical composition for narrow dashboard panels.
 *
 * Unlike a donut or a full chart canvas, this remains legible when there is
 * only one recorded category: one proportional strip plus exact counts.
 */
export function CategoryBreakdown({
  rows,
  colors,
  ariaLabel,
  emptyTitle = "Nothing recorded",
  emptyDescription = "No records in this period.",
}: {
  rows: CategoryCount[]
  colors: Record<string, string>
  ariaLabel: string
  emptyTitle?: string
  emptyDescription?: string
}) {
  if (rows.length === 0) return <EmptyAnalytics title={emptyTitle} description={emptyDescription} />

  const ranked = [...rows].sort((left, right) => right.count - left.count)
  const visible = ranked.slice(0, MAX_ROWS)
  const remainder = ranked.slice(MAX_ROWS)
  const categories =
    remainder.length === 0
      ? visible
      : [
          ...visible,
          {
            id: "__other",
            label: `Other (${remainder.length})`,
            count: remainder.reduce((sum, row) => sum + row.count, 0),
          },
        ]
  const total = categories.reduce((sum, row) => sum + row.count, 0)
  if (total <= 0) return <EmptyAnalytics title={emptyTitle} description={emptyDescription} />
  const summary = categories.map((row) => `${row.label}: ${row.count}`).join(", ")

  return (
    <div className="grid gap-3">
      <div className="flex h-3 w-full gap-0.5 overflow-hidden bg-muted" role="img" aria-label={`${ariaLabel}: ${summary}`}>
        {categories.map((row) => (
          <div
            key={row.id}
            title={`${row.label}: ${row.count}`}
            className="h-full w-(--category-width) bg-(--category-color)"
            style={{
              "--category-width": `${(row.count / total) * 100}%`,
              "--category-color": colors[row.id] ?? SEMANTIC_COLORS.muted,
            } as CSSProperties}
          />
        ))}
      </div>
      <ul className="grid gap-1">
        {categories.map((row) => {
          const color = colors[row.id] ?? SEMANTIC_COLORS.muted
          return (
            <li key={row.id} className="flex items-center gap-2 text-xs">
              <span
                className="size-2 shrink-0 rounded-xs bg-(--swatch)"
                style={{ "--swatch": color } as CSSProperties}
                aria-hidden="true"
              />
              <span className="min-w-0 flex-1 truncate">{row.label}</span>
              <span className="font-mono tabular-nums text-muted-foreground">{row.count}</span>
              <span className="w-10 text-right font-mono text-micro tabular-nums text-muted-foreground">
                {Math.round((row.count / total) * 100)}%
              </span>
            </li>
          )
        })}
      </ul>
      {remainder.length > 0 ? (
        <p className="text-xs text-muted-foreground">The smallest {remainder.length} categories are grouped as Other.</p>
      ) : null}
    </div>
  )
}
