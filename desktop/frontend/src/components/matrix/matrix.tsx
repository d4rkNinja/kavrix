import type { CSSProperties } from "react"
import { useId } from "react"

import { cn } from "@/lib/utils"

function clamp01(value: number): number {
  if (Number.isNaN(value)) return 0
  return Math.min(1, Math.max(0, value))
}

/**
 * Dot-matrix numerical display. Renders a real value in display type inside
 * a hairline frame with an optional label. The value always comes from the
 * caller (engine data); this component never invents numbers.
 */
export function MatrixNumber({
  value,
  label,
  className,
}: {
  value: string
  label?: string
  className?: string
}) {
  return (
    <div className={cn("rounded-surface border border-border bg-card px-3 py-2", className)}>
      {label ? (
        <div className="text-xs font-medium text-muted-foreground">
          {label}
        </div>
      ) : null}
      <div
        role="img"
        className="font-display text-metric leading-none font-medium tracking-wide tabular-nums"
        aria-label={label ? `${label}: ${value}` : value}
      >
        {value}
      </div>
    </div>
  )
}

/**
 * Segmented progress: N discrete blocks, `filled` of them lit.
 * Pure CSS; no canvas. No ambient animation — state is static per render.
 */
export function SegmentedProgress({
  filled,
  total = 12,
  label,
  className,
}: {
  filled: number
  total?: number
  label?: string
  className?: string
}) {
  const lit = Math.min(total, Math.max(0, Math.round(filled)))
  return (
    <div className={className} role="img" aria-label={label ?? `Progress ${lit} of ${total}`}>
      <div className="flex gap-0.75" aria-hidden="true">
        {Array.from({ length: total }, (_, index) => (
          <span
            key={index}
            className={cn(
              "matrix-segment border",
              index < lit ? "border-primary bg-primary" : "border-border bg-transparent",
            )}
          />
        ))}
      </div>
      {label ? <div className="mt-1 text-xs text-muted-foreground">{label}</div> : null}
    </div>
  )
}

/**
 * Pixel histogram: vertical bars rendered as stacked dot cells.
 * `values` are normalized 0..1 by the caller from real data.
 */
export function PixelHistogram({
  values,
  rows = 5,
  label,
  className,
}: {
  values: number[]
  rows?: number
  label?: string
  className?: string
}) {
  return (
    <div className={className} role="img" aria-label={label ?? `Histogram of ${values.length} buckets`}>
      <div className="flex items-end gap-1" aria-hidden="true">
        {values.map((raw, column) => {
          const lit = Math.round(clamp01(raw) * rows)
          return (
            <div key={column} className="flex flex-col-reverse gap-0.5">
              {Array.from({ length: rows }, (_, row) => (
                <span
                  key={row}
                  className={cn("matrix-cell", row < lit ? "bg-foreground" : "bg-border")}
                />
              ))}
            </div>
          )
        })}
      </div>
      {label ? <div className="mt-1 text-xs text-muted-foreground">{label}</div> : null}
    </div>
  )
}


/**
 * Segmented activity chart: the primary dot-matrix time series.
 *
 * Every column is one returned bucket and every lit cell is a quantized share
 * of that bucket's real value. Quantization is purely visual; exact values are
 * exposed in the column tooltip and accessible summary. No synthetic points or
 * interpolation are ever inserted.
 */
export function SegmentedActivityChart({
  points,
  rows = 8,
  label,
  formatValue = (value: number) => String(value),
  emptyLabel = "No activity recorded in this period.",
  className,
}: {
  points: { label: string; value: number }[]
  rows?: number
  label: string
  formatValue?: (value: number) => string
  emptyLabel?: string
  className?: string
}) {
  const total = points.reduce((sum, point) => sum + point.value, 0)
  const max = Math.max(0, ...points.map((point) => point.value))
  if (points.length === 0 || total <= 0 || max <= 0) {
    return <p className={cn("text-xs text-muted-foreground", className)}>{emptyLabel}</p>
  }
  const peakIndex = points.findIndex((point) => point.value === max)
  const peak = points[peakIndex]
  const summary = `${label}: ${formatValue(total)} total across ${points.length} buckets. Peak ${formatValue(max)} at ${peak.label}.`
  const axisIndexes = new Set([0, Math.floor((points.length - 1) / 2), points.length - 1])

  return (
    <figure className={cn("grid gap-2", className)}>
      <div
        className="flex min-w-0 items-end gap-1 overflow-x-auto pb-1 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none"
        role="img"
        aria-label={summary}
        tabIndex={0}
      >
        {points.map((point, index) => {
          const lit = point.value <= 0 ? 0 : Math.max(1, Math.round((point.value / max) * rows))
          return (
            <div
              key={`${point.label}-${index}`}
              className="grid min-w-2 flex-1 gap-1"
              title={`${point.label}: ${formatValue(point.value)}`}
              aria-hidden="true"
            >
              <div className="flex flex-col-reverse gap-0.5">
                {Array.from({ length: rows }, (_, row) => (
                  <span
                    key={row}
                    className={cn("matrix-chart-cell", row < lit ? "bg-foreground" : "bg-border/50")}
                  />
                ))}
              </div>
            </div>
          )
        })}
      </div>
      <div className="flex justify-between gap-3 font-technical text-micro text-muted-foreground" aria-hidden="true">
        {Array.from(axisIndexes).sort((left, right) => left - right).map((index) => (
          <span key={index} className="truncate">{points[index].label}</span>
        ))}
      </div>
      <figcaption className="sr-only">{summary}</figcaption>
    </figure>
  )
}

/**
 * Matrix health grid: a compact dot grid where each cell is ok/warn/bad.
 * Statuses pair color with shape (bad cells render as squares, ok as dots)
 * so state never depends on color alone.
 */
export type HealthCell = "ok" | "warn" | "bad" | "idle"

const HEALTH_LABEL: Record<HealthCell, string> = {
  ok: "healthy",
  warn: "warning",
  bad: "fault",
  idle: "idle",
}

export function HealthMatrix({
  cells,
  columns = 8,
  label,
  className,
}: {
  cells: HealthCell[]
  columns?: number
  label?: string
  className?: string
}) {
  const faults = cells.filter((cell) => cell === "bad").length
  return (
    <div className={className}>
      <div
        className="health-matrix"
        style={{ "--columns": columns } as CSSProperties}
        role="img"
        aria-label={label ?? `System health: ${faults} faults of ${cells.length} checks`}
      >
        {cells.map((cell, index) => (
          <span
            key={index}
            title={HEALTH_LABEL[cell]}
            className={cn(
              "matrix-health-cell",
              cell === "ok" && "rounded-full bg-status-active",
              cell === "warn" && "rounded-full bg-status-warning",
              cell === "bad" && "bg-status-error",
              cell === "idle" && "rounded-full bg-border",
            )}
          />
        ))}
      </div>
      {label ? <div className="mt-1 text-xs text-muted-foreground">{label}</div> : null}
    </div>
  )
}

/**
 * Dot-grid loader: a small stepping dot field. Rendered only while loading
 * and honors the motion setting (static dots when motion is reduced/off).
 */
export function DotGridLoader({
  label = "Loading",
  className,
}: {
  label?: string
  className?: string
}) {
  const cells = Array.from({ length: 15 }, (_, index) => index)
  return (
    <div className={cn("inline-flex items-center gap-2", className)} role="status" aria-label={label}>
      <div className="matrix-loader" aria-hidden="true">
        {cells.map((index) => (
          <span
            key={index}
            className="matrix-loader-dot bg-foreground"
            style={{ "--delay": `${(index % 5) * 90 + Math.floor(index / 5) * 45}ms` } as CSSProperties}
          />
        ))}
      </div>
      <span className="text-xs text-muted-foreground">{label}</span>
    </div>
  )
}

/**
 * Vault lock mark: a dot-matrix padlock that reflects the real auth lifecycle.
 *
 * Purely presentational, so it is hidden from assistive technology (status
 * text elsewhere carries the state). The `state` prop mirrors what the engine
 * has actually reported:
 *
 * - `idle` — the staggered assembly loop rests and repeats (identity only).
 * - `processing` — dots pulse in place while the Rust unlock is in flight.
 * - `success` — every dot is lit; rendered only after the engine confirmed.
 * - `error` — dots dim to a flat rest level after a failed attempt.
 *
 * Reduced/off motion kills every animation variant (see `.matrix-lock-dot`).
 */
const LOCK_GLYPH = [
  "..###..",
  ".#...#.",
  ".#...#.",
  "#######",
  "###.###",
  "###.###",
  "#######",
] as const

export type LockMatrixState = "idle" | "processing" | "success" | "error"

export function LockMatrix({
  state = "idle",
  className,
}: {
  state?: LockMatrixState
  className?: string
}) {
  return (
    <div
      className={cn("inline-grid grid-cols-7 gap-1", className)}
      aria-hidden="true"
      data-state={state}
    >
      {LOCK_GLYPH.flatMap((row, y) =>
        [...row].map((cell, x) => (
          <span
            key={`${y}-${x}`}
            className={cn(
              "matrix-pixel",
              cell === "#" ? "matrix-lock-dot bg-foreground" : "bg-border/60",
            )}
            style={
              cell === "#"
                ? ({ "--delay": `${(y + x) * 35}ms` } as CSSProperties)
                : undefined
            }
          />
        )),
      )}
    </div>
  )
}

/**
 * Segmented activity strip: horizontal outcome segments proportional to
 * real counts (allowed/denied/warning). Zero-data renders an honest empty
 * note, never placeholder segments.
 */
export function OutcomeStrip({
  segments,
  className,
}: {
  segments: { kind: "allowed" | "denied" | "warning" | "idle"; value: number; label: string }[]
  className?: string
}) {
  const total = segments.reduce((sum, segment) => sum + segment.value, 0)
  const id = useId()
  if (total <= 0) {
    return <p className={cn("text-xs text-muted-foreground", className)}>No activity recorded.</p>
  }
  return (
    <div className={className}>
      <div className="flex h-2 w-full gap-0.5 overflow-hidden" role="img" aria-labelledby={id}>
        {segments.map((segment) => (
          <span
            key={segment.label}
            title={`${segment.label}: ${segment.value}`}
            style={{ "--share": `${(segment.value / total) * 100}%` } as CSSProperties}
            className={cn(
              "outcome-segment",
              segment.kind === "allowed" && "bg-status-allowed",
              segment.kind === "denied" && "bg-status-error",
              segment.kind === "warning" && "bg-status-warning",
              segment.kind === "idle" && "bg-border",
            )}
          />
        ))}
      </div>
      <div id={id} className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
        {segments.map((segment) => (
          <span key={segment.label}>
            {segment.label}: <span className="font-technical">{segment.value}</span>
          </span>
        ))}
      </div>
    </div>
  )
}
