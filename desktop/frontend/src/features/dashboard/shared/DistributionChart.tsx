import type { CSSProperties } from "react"
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts"

import { ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart"
import type { CategoryCount } from "../contracts"
import { EmptyAnalytics } from "./EmptyAnalytics"
import { AXIS_PROPS, GRID_PROPS, SEMANTIC_COLORS, chartConfig } from "./chart-config"

/** Horizontal distribution for ranked categories. */
export function DistributionChart({
  rows,
  color = SEMANTIC_COLORS.recorded,
  height,
  emptyTitle = "Nothing recorded",
  emptyDescription = "No records in this period.",
  ariaLabel,
  maxRows = 12,
}: {
  rows: CategoryCount[]
  color?: string
  height?: number
  emptyTitle?: string
  emptyDescription?: string
  ariaLabel: string
  maxRows?: number
}) {
  if (rows.length === 0) {
    return <EmptyAnalytics title={emptyTitle} description={emptyDescription} />
  }
  const sorted = rows.slice().sort((left, right) => right.count - left.count)
  if (sorted.length === 1) {
    const only = sorted[0]
    return (
      <div className="grid gap-1" role="img" aria-label={`${ariaLabel}: ${only.label}, ${only.count} recorded`}>
        <div className="flex items-baseline justify-between gap-3 border-b pb-2">
          <span className="min-w-0 truncate text-sm">{only.label}</span>
          <span className="font-mono text-sm tabular-nums">{only.count}</span>
        </div>
        <p className="text-xs text-muted-foreground">Only one recorded category in this period.</p>
      </div>
    )
  }
  const shown = sorted.slice(0, maxRows)
  const remainder = sorted.slice(maxRows)
  const chartRows =
    remainder.length > 0
      ? [
          ...shown,
          {
            id: "__remainder",
            label: `Other (${remainder.length})`,
            count: remainder.reduce((sum, row) => sum + row.count, 0),
          },
        ]
      : shown
  const chartHeight = height ?? Math.max(160, chartRows.length * 32 + 16)
  const config = chartConfig([{ id: "count", label: "Recorded", color }])
  return (
    <ChartContainer
      config={config}
      className="aspect-auto h-(--chart-height) w-full"
      style={{ "--chart-height": `${chartHeight}px` } as CSSProperties}
      role="img"
      aria-label={
        remainder.length > 0
          ? `${ariaLabel}. Showing the top ${shown.length} of ${rows.length} categories.`
          : ariaLabel
      }
    >
      <BarChart data={chartRows} layout="vertical" margin={{ left: 4, right: 16, top: 4, bottom: 4 }}>
        <CartesianGrid {...GRID_PROPS} horizontal={false} />
        <XAxis type="number" hide />
        <YAxis
          type="category"
          dataKey="label"
          width={160}
          tickFormatter={(value: string) =>
            value.length > 24 ? `${value.slice(0, 23)}…` : value
          }
          {...AXIS_PROPS}
        />
        <ChartTooltip cursor={false} content={<ChartTooltipContent />} />
        <Bar dataKey="count" fill={SEMANTIC_COLORS.recorded} radius={3} />
      </BarChart>
    </ChartContainer>
  )
}
