import {
  Area,
  CartesianGrid,
  ComposedChart,
  Line,
  ReferenceLine,
  XAxis,
  YAxis,
} from "recharts"

import { DetailItem, DetailList } from "@/components/layout/section"
import { ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart"
import type { UsageForecast } from "../contracts"
import { EmptyAnalytics } from "./EmptyAnalytics"
import { AXIS_PROPS, GRID_PROPS, SEMANTIC_COLORS, chartConfig } from "./chart-config"
import { formatTimestamp } from "./format"

/**
 * Actual activity against a dashed projection.
 *
 * The projection only appears when the Rust service enabled it: enough
 * recorded activity and a meaningful elapsed fraction of the period. The
 * threshold is a monitoring preference, not an authorization decision.
 */
export function ForecastChart({ forecast }: { forecast: UsageForecast }) {
  if (!forecast.enabled) {
    return (
      <EmptyAnalytics
        title="Forecast unavailable"
        description={forecast.reason ?? "Not enough recorded activity to project this period."}
      />
    )
  }
  const points = forecast.points.map((point) => ({
    start: point.start,
    label: point.label,
    actual: point.actual,
    projected: point.projected,
  }))
  const labels = new Map(points.map((point) => [point.start, point.label]))
  const marker = [...points].reverse().find((point) => point.actual != null)?.start
  const config = chartConfig([
    { id: "actual", label: "Recorded", color: SEMANTIC_COLORS.recorded },
    { id: "projected", label: "Projected", color: SEMANTIC_COLORS.projected },
    { id: "threshold", label: "Threshold", color: SEMANTIC_COLORS.threshold },
  ])

  return (
    <div className="grid gap-3">
      <ChartContainer
        config={config}
        className="aspect-auto h-56 w-full"
        role="img"
        aria-label={`Forecast: ${forecast.observed} recorded so far, projected ${forecast.projectedTotal} by period end, likely range ${forecast.likelyLow} to ${forecast.likelyHigh}`}
      >
        <ComposedChart data={points} margin={{ left: 0, right: 8, top: 8, bottom: 0 }}>
          <CartesianGrid {...GRID_PROPS} />
          <XAxis
            dataKey="start"
            {...AXIS_PROPS}
            minTickGap={24}
            tickFormatter={(value) => labels.get(String(value)) ?? String(value)}
          />
          <YAxis {...AXIS_PROPS} width={40} allowDecimals={false} />
          <ChartTooltip cursor={false} content={<ChartTooltipContent />} />
          {forecast.threshold != null ? (
            <ReferenceLine
              y={forecast.threshold}
              stroke={SEMANTIC_COLORS.threshold}
              strokeDasharray="2 4"
              label={{
                value: `Threshold ${forecast.threshold}`,
                position: "insideTopRight",
                fontSize: 10,
                fill: "var(--muted-foreground)",
              }}
            />
          ) : null}
          {marker ? (
            <ReferenceLine
              x={marker}
              stroke="var(--border)"
              strokeDasharray="2 2"
              label={{ value: "Now", position: "insideTopLeft", fontSize: 10, fill: "var(--muted-foreground)" }}
            />
          ) : null}
          <Area
            dataKey="actual"
            type="monotone"
            fill={SEMANTIC_COLORS.recorded}
            fillOpacity={0.15}
            stroke={SEMANTIC_COLORS.recorded}
            strokeWidth={2}
            connectNulls={false}
          />
          <Line
            dataKey="projected"
            type="monotone"
            stroke={SEMANTIC_COLORS.projected}
            strokeDasharray="4 4"
            strokeWidth={2}
            dot={false}
            connectNulls={false}
          />
        </ComposedChart>
      </ChartContainer>
      <DetailList columns={4} className="gap-y-1 text-xs">
        <DetailItem mono label="Recorded" value={forecast.observed} />
        <DetailItem mono label="Projected end" value={forecast.projectedTotal} />
        <DetailItem mono label="Likely range" value={`${forecast.likelyLow}–${forecast.likelyHigh}`} />
        <DetailItem
          mono
          label="Threshold"
          value={forecast.threshold == null
            ? "Not set"
            : forecast.thresholdCrossing
              ? `${forecast.thresholdCrossing.projected ? "Projected" : "Reached"} ${formatTimestamp(forecast.thresholdCrossing.timestamp)}`
              : `${forecast.threshold} (not crossed)`}
        />
      </DetailList>
      <p className="text-xs text-muted-foreground">
        Projection extrapolates the recorded rate over the elapsed period with an 80% interval from the
        observed count. It is an estimate, not a measurement, and thresholds never grant or deny access.
      </p>
    </div>
  )
}
