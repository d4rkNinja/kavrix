import type { CSSProperties } from "react"
import type { OutcomeCount } from "../contracts"
import { EmptyAnalytics } from "./EmptyAnalytics"
import { OUTCOME_COLORS, SEMANTIC_COLORS } from "./chart-config"

/** Execution outcome composition; active work is separated from finished work. */
export function StackedOutcomeChart({ outcomes }: { outcomes: OutcomeCount[] }) {
  const finished = outcomes.filter((outcome) => !outcome.active)
  const active = outcomes.filter((outcome) => outcome.active)
  const total = finished.reduce((sum, outcome) => sum + outcome.count, 0)
  if (total === 0 && active.length === 0) {
    return <EmptyAnalytics title="No executions recorded" description="No managed execution ran in this period." />
  }
  const summary = outcomes
    .map((outcome) => `${outcome.label}: ${outcome.count}`)
    .join(", ")
  return (
    <div className="grid gap-3">
      {total > 0 ? (
        <div
          className="flex h-3 w-full gap-0.5 overflow-hidden bg-muted"
          role="img"
          aria-label={`Execution outcomes: ${summary}`}
        >
          {finished.map((outcome) => {
            const color = OUTCOME_COLORS[outcome.id] ?? SEMANTIC_COLORS.muted
            return (
              <div
                key={outcome.id}
                title={`${outcome.label}: ${outcome.count}`}
                className="h-full w-(--outcome-width) bg-(--outcome-color)"
                style={{
                  "--outcome-width": `${(outcome.count / total) * 100}%`,
                  "--outcome-color": color,
                } as CSSProperties}
              />
            )
          })}
        </div>
      ) : null}
      <ul className="flex flex-wrap gap-x-4 gap-y-1">
        {outcomes.map((outcome) => {
          const color = OUTCOME_COLORS[outcome.id] ?? SEMANTIC_COLORS.muted
          return (
            <li key={outcome.id} className="flex items-center gap-1.5 text-xs">
              <span
                className="size-2 shrink-0 rounded-xs bg-(--swatch)"
                style={{ "--swatch": color } as CSSProperties}
                aria-hidden="true"
              />
              <span>{outcome.label}</span>
              <span className="font-mono tabular-nums text-muted-foreground">{outcome.count}</span>
              {outcome.active ? (
                <span className="rounded border px-1 text-xs uppercase tracking-wide text-muted-foreground">
                  Active
                </span>
              ) : null}
            </li>
          )
        })}
      </ul>
      {active.length > 0 ? (
        <p className="text-xs text-muted-foreground">
          Active work is listed separately and is never counted as a finished outcome.
        </p>
      ) : null}
    </div>
  )
}
