import { cn } from "@/lib/utils"

export interface Metric {
  id: string
  label: string
  value: string
  hint?: string
  /** Use compact technical type for timestamps and identifiers rather than display numerals. */
  compact?: boolean
  /** `attention` marks a real unresolved condition, never decoration. */
  tone?: "default" | "attention"
}

/**
 * Compact overview metrics in dot-matrix display type.
 *
 * A definition list with hairline dividers instead of a wall of cards. Every
 * value is a recorded count supplied by the caller; values render in the
 * display face while labels stay in interface type for readability.
 */
export function MetricSummary({
  metrics,
  columns = 6,
  className,
}: {
  metrics: Metric[]
  /** Wide-layout column count; small screens always collapse to two columns. */
  columns?: 2 | 3 | 4 | 6
  className?: string
}) {
  const columnClass = {
    2: "@min-[28rem]:grid-cols-2",
    3: "@min-[36rem]:grid-cols-3",
    4: "@min-[28rem]:grid-cols-2 @min-[62rem]:grid-cols-4",
    6: "@min-[45rem]:grid-cols-3 @min-[75rem]:grid-cols-6",
  }[columns]
  return (
    <dl
      data-slot="metric-summary"
      className={cn(
        "grid min-w-0 grid-cols-2 overflow-hidden rounded-surface border bg-card",
        columnClass,
        className,
      )}
    >
      {metrics.map((metric, index) => {
        // Hairline dividers that follow the wrapped grid. `divide-x` is
        // wrong here: it borders every cell after the first, so wrapped
        // rows paint a stray vertical rule past the panel edge. Instead:
        // every cell after the first in a row gets a left rule, and every
        // cell below the first row gets a top rule; the rules are stated
        // per column count so they re-flow with the container.
        const odd = index % 2 === 1
        const classes = cn(
          "grid min-w-0 gap-0.5 border-border px-3 py-2",
          odd && "border-l",
          index > 0 && "border-t",
          columns === 2 && index % 2 === 0 && index > 0 && "@min-[28rem]:border-t-0",
          columns === 3 && index >= 2 && "@min-[36rem]:border-t",
          columns === 3 && index % 3 !== 0 && "@min-[36rem]:border-l",
          columns === 3 && index % 3 === 0 && index > 0 && "@min-[36rem]:border-l-0",
          columns === 3 && index % 3 === 0 && index > 0 && "@min-[36rem]:border-t",
          columns === 4 && index % 2 === 0 && index > 0 && "@min-[28rem]:border-l-0 @min-[28rem]:border-t",
          columns === 4 && index % 4 !== 0 && "@min-[62rem]:border-l",
          columns === 4 && index % 4 === 0 && index > 0 && "@min-[62rem]:border-l-0",
          columns === 4 && index >= 4 && "@min-[62rem]:border-t",
          columns === 6 && index >= 3 && "@min-[45rem]:border-t",
          columns === 6 && index % 3 === 0 && index > 0 && "@min-[45rem]:border-l-0",
          columns === 6 && index % 3 !== 0 && "@min-[45rem]:border-l",
          columns === 6 && index % 6 !== 0 && "@min-[75rem]:border-l",
          columns === 6 && index % 6 === 0 && index > 0 && "@min-[75rem]:border-l-0",
          columns === 6 && index >= 6 && "@min-[75rem]:border-t",
        )
        return (
          <div key={metric.id} className={classes}>
            <dt className="min-w-0 truncate text-xs text-muted-foreground">{metric.label}</dt>
            <dd
              className={cn(
                "min-w-0",
                metric.compact
                  ? "font-technical text-xs leading-5 font-medium break-words tabular-nums"
                  : "font-display text-metric font-medium tracking-wide tabular-nums",
                metric.tone === "attention" && "text-destructive",
              )}
            >
              {metric.value}
              {metric.hint ? (
                <span className="block min-w-0 truncate font-sans text-xs font-normal text-muted-foreground">
                  {metric.hint}
                </span>
              ) : null}
            </dd>
          </div>
        )
      })}
    </dl>
  )
}
