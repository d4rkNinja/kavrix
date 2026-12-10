import type { CSSProperties } from "react"
import { Cell, Pie, PieChart } from "recharts"

import { ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart"
import type { CategoryCount } from "../contracts"
import { EmptyAnalytics } from "./EmptyAnalytics"
import { SEMANTIC_COLORS, chartConfig } from "./chart-config"
import { chartSeriesKey } from "./TimeSeriesChart"

/**
 * Donut for one small categorical breakdown with an explicit legend.
 *
 * Only use it when the categories are few and the composition is the
 * question; ranked comparisons belong in DistributionChart. Categories past
 * the cap are grouped into one `Other` slice so the legend stays readable and
 * every slice keeps a distinct color.
 */
const MAX_SLICES = 8

export function DonutChart({
  rows,
  colors,
  centerLabel,
  centerLabelSingular,
  height = 200,
  ariaLabel,
}: {
  rows: CategoryCount[]
  colors: Record<string, string>
  centerLabel: string
  /** Optional singular form for a total of exactly one. */
  centerLabelSingular?: string
  height?: number
  ariaLabel: string
}) {
  if (rows.length === 0) {
    return <EmptyAnalytics title="Nothing recorded" description="No records in this period." />
  }
  const ranked = [...rows].sort((a, b) => b.count - a.count)
  const visible = ranked.slice(0, MAX_SLICES)
  const remaining = ranked.slice(MAX_SLICES)
  const slices: CategoryCount[] =
    remaining.length === 0
      ? visible
      : [
          ...visible,
          {
            id: "other",
            label: `Other (${remaining.length})`,
            count: remaining.reduce((sum, row) => sum + row.count, 0),
          },
        ]
  const total = slices.reduce((sum, row) => sum + row.count, 0)
  const config = chartConfig(
    slices.map((row) => ({
      id: chartSeriesKey(row.id),
      label: row.label,
      color: colors[row.id] ?? SEMANTIC_COLORS.muted,
    })),
  )
  return (
    <div className="flex flex-col gap-3 @xs:flex-row @xs:items-center">
      <div
        className="relative mx-auto h-(--donut-height) w-full max-w-52"
        style={{ "--donut-height": `${height}px` } as CSSProperties}
      >
        <ChartContainer config={config} className="aspect-square h-full w-full" role="img" aria-label={ariaLabel}>
          <PieChart>
            <ChartTooltip cursor={false} content={<ChartTooltipContent nameKey="label" hideLabel />} />
            <Pie
              data={slices}
              dataKey="count"
              nameKey="label"
              innerRadius="58%"
              outerRadius="82%"
              strokeWidth={2}
              stroke="var(--background)"
            >
              {slices.map((row) => (
                <Cell key={row.id} fill={`var(--color-${chartSeriesKey(row.id)})`} />
              ))}
            </Pie>
          </PieChart>
        </ChartContainer>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-mono text-lg font-medium tabular-nums">{total}</span>
          <span className="text-xs text-muted-foreground">
            {total === 1 ? (centerLabelSingular ?? centerLabel) : centerLabel}
          </span>
        </div>
      </div>
      <div className="grid min-w-0 flex-1 gap-1">
        <ul className="grid min-w-0 gap-1">
          {slices.map((row) => {
            const swatch = colors[row.id] ?? SEMANTIC_COLORS.muted
            return (
              <li key={row.id} className="flex items-center gap-2 text-xs">
                <span
                  className="size-2 shrink-0 rounded-xs bg-(--swatch)"
                  style={{ "--swatch": swatch } as CSSProperties}
                  aria-hidden="true"
                />
                <span className="min-w-0 flex-1 truncate">{row.label}</span>
                <span className="font-mono tabular-nums text-muted-foreground">{row.count}</span>
              </li>
            )
          })}
        </ul>
        {remaining.length > 0 ? (
          <p className="text-xs text-muted-foreground">
            The smallest {remaining.length} categories are grouped as Other.
          </p>
        ) : null}
      </div>
    </div>
  )
}
