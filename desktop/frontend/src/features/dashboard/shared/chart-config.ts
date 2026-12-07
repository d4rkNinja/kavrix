import type { ChartConfig } from "@/components/ui/chart"

/**
 * One semantic color mapping for every dashboard chart.
 *
 * Series identity, not decoration, picks the color: recorded activity uses the
 * primary ink, denials and failures use the destructive token, and inactive or
 * projected values use muted ink. Both themes follow the same mapping because
 * the tokens themselves are theme-aware.
 */
export const SEMANTIC_COLORS = {
  recorded: "var(--chart-1)",
  secondary: "var(--chart-2)",
  tertiary: "var(--chart-3)",
  quaternary: "var(--chart-4)",
  muted: "var(--chart-5)",
  denied: "var(--destructive)",
  delivered: "var(--chart-2)",
  projected: "var(--muted-foreground)",
  threshold: "var(--destructive)",
  grid: "var(--border)",
} as const

/** Stable outcome identity to semantic color; never arbitrary per-chart colors. */
export const OUTCOME_COLORS: Record<string, string> = {
  completed: SEMANTIC_COLORS.recorded,
  failed: SEMANTIC_COLORS.denied,
  denied: SEMANTIC_COLORS.denied,
  cancelled: SEMANTIC_COLORS.muted,
  "timed-out": SEMANTIC_COLORS.quaternary,
  interrupted: SEMANTIC_COLORS.tertiary,
  terminated: SEMANTIC_COLORS.secondary,
  active: SEMANTIC_COLORS.delivered,
  other: SEMANTIC_COLORS.muted,
}

export const OPERATION_COLORS: Record<string, string> = {
  injection: SEMANTIC_COLORS.recorded,
  reveal: SEMANTIC_COLORS.secondary,
  copy: SEMANTIC_COLORS.tertiary,
  "history-reveal": SEMANTIC_COLORS.quaternary,
  "reference-resolution": SEMANTIC_COLORS.muted,
  denied: SEMANTIC_COLORS.denied,
  created: SEMANTIC_COLORS.secondary,
  updated: SEMANTIC_COLORS.muted,
}

export function chartConfig(entries: Array<{ id: string; label: string; color?: string }>): ChartConfig {
  return Object.fromEntries(
    entries.map((entry) => [
      entry.id,
      { label: entry.label, color: entry.color ?? SEMANTIC_COLORS.recorded },
    ]),
  )
}

/** Shared axis treatment so every chart reads as one system. */
export const AXIS_PROPS = {
  tickLine: false,
  axisLine: false,
  tickMargin: 8,
  fontSize: 11,
  stroke: "var(--border)",
  // Axis text is text: border ink would be invisible on Carbon.
  tick: { fill: "var(--muted-foreground)" },
} as const

export const GRID_PROPS = {
  vertical: false,
  stroke: "var(--border)",
  strokeDasharray: "3 3",
} as const
