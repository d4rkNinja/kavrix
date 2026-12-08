import type { ReactNode } from "react"
import { RefreshCw } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { cn } from "@/lib/utils"
import { formatTimestamp } from "./format"

/**
 * Shared dashboard header: title, vault context, real last-updated time,
 * refresh, and the filter row. Date changes never remount the application.
 */
export function DashboardHeader({
  title,
  description,
  vaultLabel,
  updatedAt,
  refreshing,
  onRefresh,
  children,
  className,
}: {
  title: string
  description: string
  vaultLabel?: string
  updatedAt: string | null
  refreshing: boolean
  onRefresh: () => void
  children?: ReactNode
  className?: string
}) {
  return (
    <header className={cn("flex flex-col gap-3 border-b px-5 py-4 lg:px-6", className)}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-0.5">
          <h1 className="text-lg font-semibold tracking-tight">{title}</h1>
          <p className="max-w-prose text-xs text-muted-foreground">{description}</p>
        </div>
        <div className="flex items-center gap-2">
          <p className="text-xs text-muted-foreground" aria-live="polite">
            {vaultLabel ? <span className="mr-2 font-mono">{vaultLabel}</span> : null}
            Updated {formatTimestamp(updatedAt)}
          </p>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onRefresh}
            disabled={refreshing}
            aria-label="Refresh dashboard"
          >
            {refreshing ? <Spinner className="size-3.5" /> : <RefreshCw className="size-3.5" />}
            Refresh
          </Button>
        </div>
      </div>
      {children ? <div className="flex flex-wrap items-end gap-2">{children}</div> : null}
    </header>
  )
}
