import type { ReactNode } from "react"
import { RefreshCw } from "lucide-react"

import { PageHeader } from "@/components/layout/page"
import { Button } from "@/components/ui/button"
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
    <PageHeader
      title={title}
      description={description}
      className={className}
      meta={
        <p className="text-xs text-muted-foreground tabular-nums" aria-live="polite">
          {vaultLabel ? <span className="mr-2 font-technical">{vaultLabel}</span> : null}
          Updated {formatTimestamp(updatedAt)}
        </p>
      }
      actions={
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={onRefresh}
          loading={refreshing}
          aria-label="Refresh dashboard"
        >
          {!refreshing ? <RefreshCw className="size-3.5" /> : null}
          Refresh
        </Button>
      }
    >
      {children}
    </PageHeader>
  )
}
