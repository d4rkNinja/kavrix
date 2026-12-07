import type { CSSProperties } from "react"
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
}: {
  points: Array<Record<string, string | number>>
  series: TimeSeriesSeries[]
  kind?: "area" | "line" | "bar"
  height?: number
  xKey?: string
  valueFormatter?: (value: number) => string
  tickFormatter?: (value: number) => string
  ariaLabel: string
}) {
  const config = chartConfig(series)
  const labels = new Map(points.map((point) => [String(point[xKey]), String(point.label ?? point[xKey])]))
  const tick = (value: unknown) => labels.get(String(value)) ?? String(value)
  const tooltipFormatter = valueFormatter
    ? (value: unknown) => valueFormatter(Number(value))
    : undefined

  const seriesNodes = series.map((entry) =>
    kind === "bar" ? (
      <Bar key={entry.id} dataKey={entry.id} fill={`var(--color-${entry.id})`} radius={[3, 3, 0, 0]} />
    ) : kind === "line" ? (
      <Line
        key={entry.id}
        dataKey={entry.id}
        type="monotone"
        stroke={`var(--color-${entry.id})`}
        strokeWidth={2}
        dot={false}
      />
    ) : (
      <Area
        key={entry.id}
        dataKey={entry.id}
        type="monotone"
        fill={`var(--color-${entry.id})`}
        fillOpacity={0.15}
        stroke={`var(--color-${entry.id})`}
        strokeWidth={2}
      />
    ),
  )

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
        <BarChart data={points} margin={{ left: 0, right: 8, top: 8, bottom: 0 }}>
          {body}
        </BarChart>
      ) : kind === "line" ? (
        <LineChart data={points} margin={{ left: 0, right: 8, top: 8, bottom: 0 }}>
          {body}
        </LineChart>
      ) : (
        <AreaChart data={points} margin={{ left: 0, right: 8, top: 8, bottom: 0 }}>
          {body}
        </AreaChart>
      )}
    </ChartContainer>
  )
}
