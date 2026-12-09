import type { ReactNode } from "react"
import { ChartNoAxesColumn } from "lucide-react"

/**
 * Honest empty or unavailable state.
 *
 * Dashboards show this instead of zero-filled charts when the vault holds no
 * records for the period, so an empty history never looks like measured zero
 * activity.
 */
export function EmptyAnalytics({
  title,
  description,
  action,
}: {
  title: string
  description: string
  action?: ReactNode
}) {
  return (
    <div className="flex min-h-32 flex-col items-center justify-center gap-1.5 rounded-lg border border-dashed px-3 py-5 text-center">
      <ChartNoAxesColumn className="size-4 text-muted-foreground" aria-hidden="true" />
      <p className="text-sm font-medium">{title}</p>
      <p className="max-w-sm text-xs text-muted-foreground">{description}</p>
      {action}
    </div>
  )
}
