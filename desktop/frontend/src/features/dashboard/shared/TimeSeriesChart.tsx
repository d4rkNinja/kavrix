import { useMemo, type CSSProperties } from "react"
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  XAxis,
  YAxis,
} from "recharts"

import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart"
import { AXIS_PROPS, GRID_PROPS, chartConfig } from "./chart-config"

export interface TimeSeriesSeries {
  id: string
  label: string
  color?: string
}

/** Series ids become CSS custom-property names (`--color-<key>`); sanitize. */
export function chartSeriesKey(id: string): string {
  const key = id.replace(/[^a-zA-Z0-9_-]/g, "-")
  return key.length > 0 ? key : "series"
}

/**
 * Reusable area, line, or bar time series.
 *
 * `xKey` should be a unique bucket timestamp; the visible tick text comes from
 * `label`, so hourly buckets with repeated clock labels never collide.
 */
export function TimeSeriesChart({
  points,
  series,
  kind = "area",
  height = 240,
  xKey = "label",
  valueFormatter,
  tickFormatter,
  ariaLabel,
  stacked = false,
  hiddenSeries,
}: {
  points: Array<Record<string, string | number>>
  series: TimeSeriesSeries[]
  kind?: "area" | "line" | "bar"
  height?: number
  xKey?: string
  valueFormatter?: (value: number) => string
  tickFormatter?: (value: number) => string
  ariaLabel: string
  /** Stack bar/area series onto one axis instead of grouping them. */
  stacked?: boolean
  /** Series ids excluded from rendering (interactive legend filtering). */
  hiddenSeries?: ReadonlySet<string>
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
  const keyedPoints = useMemo(
    () =>
      points.map((point) => {
        const next: Record<string, string | number> = { ...point }
        for (const entry of series) {
          const key = chartSeriesKey(entry.id)
          if (key !== entry.id && entry.id in point) {
            next[key] = point[entry.id]
          }
        }
        return next
      }),
    [points, series],
  )
  const labels = new Map(keyedPoints.map((point) => [String(point[xKey]), String(point.label ?? point[xKey])]))
  const tick = (value: unknown) => labels.get(String(value)) ?? String(value)
  const tooltipFormatter = valueFormatter
    ? (value: unknown) => valueFormatter(Number(value))
    : undefined
  const visibleSeries = series.filter((entry) => !hiddenSeries?.has(entry.id))
  const stackId = stacked ? "dashboard-stack" : undefined

  const seriesNodes = visibleSeries.map((entry) => {
    const key = chartSeriesKey(entry.id)
    return kind === "bar" ? (
      <Bar
        key={entry.id}
        dataKey={key}
        stackId={stackId}
        fill={`var(--color-${key})`}
        radius={stacked ? [0, 0, 0, 0] : [3, 3, 0, 0]}
        isAnimationActive={false}
      />
    ) : kind === "line" ? (
      <Line
        key={entry.id}
        dataKey={key}
        type="monotone"
        stroke={`var(--color-${key})`}
        strokeWidth={2}
        dot={false}
        isAnimationActive={false}
      />
    ) : (
      <Area
        key={entry.id}
        dataKey={key}
        stackId={stackId}
        type="monotone"
        fill={`var(--color-${key})`}
        fillOpacity={0.15}
        stroke={`var(--color-${key})`}
        strokeWidth={2}
        isAnimationActive={false}
      />
    )
  })

  const body = (
    <>
      <CartesianGrid {...GRID_PROPS} />
      <XAxis dataKey={xKey} {...AXIS_PROPS} minTickGap={24} tickFormatter={tick} />
      <YAxis
        {...AXIS_PROPS}
        width={tickFormatter ? 56 : 40}
        allowDecimals={false}
        tickFormatter={tickFormatter ?? valueFormatter}
      />
      <ChartTooltip
        cursor={false}
        content={<ChartTooltipContent formatter={tooltipFormatter} />}
      />
      {seriesNodes}
    </>
  )

  return (
    <ChartContainer
      config={config}
      className="aspect-auto h-(--chart-height) w-full"
      style={{ "--chart-height": `${height}px` } as CSSProperties}
      role="img"
      aria-label={ariaLabel}
    >
      {kind === "bar" ? (
        <BarChart data={keyedPoints} margin={{ left: 0, right: 8, top: 8, bottom: 0 }}>
          {body}
        </BarChart>
      ) : kind === "line" ? (
        <LineChart data={keyedPoints} margin={{ left: 0, right: 8, top: 8, bottom: 0 }}>
          {body}
        </LineChart>
      ) : (
        <AreaChart data={keyedPoints} margin={{ left: 0, right: 8, top: 8, bottom: 0 }}>
          {body}
        </AreaChart>
      )}
    </ChartContainer>
  )
}
