import { useMemo, type CSSProperties } from "react"
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts"

import { ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart"
import type { CategoryCount, DistributionRow } from "../contracts"
import { EmptyAnalytics } from "./EmptyAnalytics"
import { AXIS_PROPS, GRID_PROPS, SEMANTIC_COLORS, chartConfig } from "./chart-config"
import { chartSeriesKey } from "./TimeSeriesChart"

export interface GroupedDistributionSeries {
  id: string
  label: string
  color?: string
  values: Record<string, number>
}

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
  const config = useMemo(
    () => chartConfig([{ id: "count", label: "Recorded", color }]),
    [color],
  )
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
        <Bar dataKey="count" fill={`var(--color-count)`} radius={3} isAnimationActive={false} />
      </BarChart>
    </ChartContainer>
  )
}

/**
 * Ranked horizontal bars for one counted dimension where every row carries
 * its dimension total. Counts are fields, credentials, or associations
 * exactly as the engine labelled the unit; shares never mix units.
 */
export function DistributionRowsChart({
  rows,
  unit,
  total,
  truncated,
  onSelect,
  ariaLabel,
  maxRows = 12,
}: {
  rows: DistributionRow[]
  unit: string
  total: number
  truncated?: boolean
  /** Called with the stable row id when a row is clicked. */
  onSelect?: (id: string) => void
  ariaLabel: string
  maxRows?: number
}) {
  const config = useMemo(() => chartConfig([{ id: "count", label: "Recorded" }]), [])
  if (rows.length === 0) {
    return <EmptyAnalytics title="Nothing recorded" description="No records for this dimension." />
  }
  const sorted = rows.slice().sort((left, right) => right.count - left.count)
  if (sorted.length === 1) {
    const only = sorted[0]
    return (
      <div className="grid gap-1" role="img" aria-label={`${ariaLabel}: ${only.label}, ${only.count} of ${total} ${unit}`}>
        <div className="flex items-baseline justify-between gap-3 border-b pb-2">
          <span className="min-w-0 truncate text-sm">{only.label}</span>
          <span className="font-mono text-sm tabular-nums">
            {only.count}
            <span className="text-muted-foreground"> of {total} {unit}</span>
          </span>
        </div>
      </div>
    )
  }
  const shown = sorted.slice(0, maxRows)
  const remainder = sorted.slice(maxRows)
  const chartRows = [
    ...shown.map((row) => ({ id: row.id, label: row.label, count: row.count })),
    ...(remainder.length > 0
      ? [
          {
            id: "__remainder",
            label: `Other (${remainder.length})`,
            count: remainder.reduce((sum, row) => sum + row.count, 0),
          },
        ]
      : []),
  ]
  const chartHeight = Math.max(160, chartRows.length * 32 + 16)
  return (
    <div className="grid gap-2">
      <ChartContainer
        config={config}
        className="aspect-auto h-(--chart-height) w-full"
        style={{ "--chart-height": `${chartHeight}px` } as CSSProperties}
        role="img"
        aria-label={`${ariaLabel}. ${shown.length} of ${rows.length} categories shown.`}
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
          <Bar
            dataKey="count"
            fill="var(--color-count)"
            radius={3}
            isAnimationActive={false}
            onClick={onSelect ? (entry: { id?: string }) => entry.id && onSelect(entry.id) : undefined}
            className={onSelect ? "cursor-pointer" : undefined}
          />
        </BarChart>
      </ChartContainer>
      {truncated || remainder.length > 0 ? (
        <p className="text-xs text-muted-foreground">
          Showing the top {shown.length} of {total} {unit}.
        </p>
      ) : null}
    </div>
  )
}

/**
 * Grouped horizontal bars: several measured series per category on one axis.
 * Used where the unit is identical across series (for example executions,
 * deliveries, and denials per project).
 */
export function GroupedDistributionChart({
  categories,
  series,
  ariaLabel,
  maxRows = 12,
  stacked = false,
  onSelectCategory,
}: {
  categories: Array<{ id: string; label: string }>
  series: GroupedDistributionSeries[]
  ariaLabel: string
  maxRows?: number
  /** Stack series into one composition bar instead of grouped bars. */
  stacked?: boolean
  /** Called with the stable category id when a bar segment is selected. */
  onSelectCategory?: (id: string) => void
}) {
  const config = useMemo(
    () =>
      chartConfig(
        series.map((entry) => ({
          id: chartSeriesKey(entry.id),
          label: entry.label,
          color: entry.color,
        })),
      ),
    [series],
  )
  if (categories.length === 0) {
    return <EmptyAnalytics title="Nothing recorded" description="No records in this period." />
  }
  const chartRows = categories.slice(0, maxRows).map((category) => {
    const row: Record<string, string | number> = { id: category.id, label: category.label }
    for (const entry of series) {
      row[chartSeriesKey(entry.id)] = entry.values[category.id] ?? 0
    }
    return row
  })
  const chartHeight = Math.max(160, chartRows.length * 36 + 16)
  return (
    <div className="grid gap-2">
      <ChartContainer
        config={config}
        className="aspect-auto h-(--chart-height) w-full"
        style={{ "--chart-height": `${chartHeight}px` } as CSSProperties}
        role="img"
        aria-label={ariaLabel}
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
          {series.map((entry, index) => {
            const key = chartSeriesKey(entry.id)
            return (
              <Bar
                key={entry.id}
                dataKey={key}
                fill={`var(--color-${key})`}
                radius={!stacked || index === series.length - 1 ? [0, 3, 3, 0] : [0, 0, 0, 0]}
                stackId={stacked ? "stack" : undefined}
                isAnimationActive={false}
                onClick={onSelectCategory ? (entry: { id?: string }) => entry.id && onSelectCategory(entry.id) : undefined}
                className={onSelectCategory ? "cursor-pointer" : undefined}
              />
            )
          })}
        </BarChart>
      </ChartContainer>
      <ul className="flex flex-wrap gap-x-4 gap-y-1">
        {series.map((entry) => (
          <li key={entry.id} className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <span
              aria-hidden="true"
              className="size-2.5 rounded-xs bg-(--series-color)"
              style={{ "--series-color": entry.color ?? SEMANTIC_COLORS.recorded } as CSSProperties}
            />
            {entry.label}
          </li>
        ))}
      </ul>
    </div>
  )
}
