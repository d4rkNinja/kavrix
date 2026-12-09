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
    2: "sm:grid-cols-2",
    3: "sm:grid-cols-3",
    4: "sm:grid-cols-2 xl:grid-cols-4",
    6: "sm:grid-cols-3 xl:grid-cols-6",
  }[columns]
  return (
    <dl
      className={cn(
        "grid grid-cols-2 divide-x divide-y overflow-hidden rounded-surface border",
        columnClass,
        className,
      )}
    >
      {metrics.map((metric) => (
        <div key={metric.id} className="grid gap-0.5 px-3 py-2">
          <dt className="truncate text-xs text-muted-foreground">{metric.label}</dt>
          <dd
            className={cn(
              metric.compact
                ? "font-technical text-xs leading-5 font-medium break-words tabular-nums"
                : "font-display text-metric font-medium tracking-wide tabular-nums",
              metric.tone === "attention" && "text-destructive",
            )}
          >
            {metric.value}
            {metric.hint ? (
              <span className="block truncate font-sans text-xs font-normal text-muted-foreground">
                {metric.hint}
              </span>
            ) : null}
          </dd>
        </div>
      ))}
    </dl>
  )
}
