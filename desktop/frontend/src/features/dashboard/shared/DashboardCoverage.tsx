import type { CoverageSummary } from "../contracts"
import { formatCount, formatTimestamp } from "./format"

/**
 * Retention and coverage disclosure for a dashboard.
 *
 * Retained events/executions are bounded in the vault payload, so figures for
 * long windows or all-time views can undercount. The engine reports the
 * earliest retained record and whether it sits at the retention cap; this
 * footer states the same facts instead of presenting partial coverage as a
 * complete zero.
 */
export function DashboardCoverage({ coverage }: { coverage: CoverageSummary }) {
  const atCap = coverage.executionsAtCap || coverage.eventsAtCap
  const earliest = coverage.earliestExecutionAt ?? coverage.earliestEventAt
  return (
    <p className="text-xs text-muted-foreground">
      Retained {formatCount(coverage.retainedEvents)} of {formatCount(coverage.maxEvents)} usage
      events and {formatCount(coverage.retainedExecutions)} of{" "}
      {formatCount(coverage.maxExecutions)} executions in this vault.
      {earliest
        ? ` Earliest retained record: ${formatTimestamp(earliest)}.`
        : " No retained records yet."}{" "}
      {atCap
        ? "The vault is at its retention cap, so older records have been compacted and long periods may undercount."
        : "Older records are compacted by the vault, so long periods may undercount."}
      {!coverage.windowStartCovered
        ? " The earliest retained record starts after this period begins, so the start of the period may be undercounted."
        : ""}
    </p>
  )
}
