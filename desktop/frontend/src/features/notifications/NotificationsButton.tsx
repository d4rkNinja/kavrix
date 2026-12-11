import { useEffect, useMemo, useState } from "react"
import { Bell, CircleAlert, Info, RefreshCw, TriangleAlert } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover"
import { Spinner } from "@/components/ui/spinner"
import {
  createTauriDashboardService,
  type DashboardService,
} from "@/features/dashboard/service"
import { cn } from "@/lib/utils"
import {
  deriveVaultNotifications,
  type NotificationSeverity,
  type VaultNotification,
} from "./model"

type LoadState =
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "ready"; items: VaultNotification[]; generatedAt: string }

const severityIcons = {
  critical: TriangleAlert,
  warning: CircleAlert,
  info: Info,
} as const

const severityLabels = {
  critical: "Critical",
  warning: "Warning",
  info: "Info",
} as const

function severityClass(severity: NotificationSeverity): string {
  if (severity === "critical") return "text-destructive"
  if (severity === "warning") return "text-foreground"
  return "text-muted-foreground"
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Notifications could not be loaded."
}

/**
 * Titlebar notification center.
 *
 * The panel is deliberately lazy: opening it asks the shared analytics service
 * for the same attention findings shown by the dashboards. It never keeps a
 * fabricated unread count and never renders demo rows outside the dev preview.
 */
export function NotificationsButton({ service }: { service?: DashboardService }) {
  const fallbackService = useMemo(() => createTauriDashboardService(), [])
  const dashboardService = service ?? fallbackService
  const [open, setOpen] = useState(false)
  const [refreshNonce, setRefreshNonce] = useState(0)
  const [state, setState] = useState<LoadState>({ status: "loading" })

  useEffect(() => {
    if (!open) return
    let cancelled = false
    Promise.all([
      dashboardService.credentialsDashboard(),
      dashboardService.projectsDashboard(),
    ])
      .then(([credentials, projects]) => {
        if (cancelled) return
        setState({
          status: "ready",
          items: deriveVaultNotifications(credentials, projects),
          generatedAt:
            credentials.generatedAt > projects.generatedAt
              ? credentials.generatedAt
              : projects.generatedAt,
        })
      })
      .catch((error) => {
        if (!cancelled) setState({ status: "error", message: errorMessage(error) })
      })
    return () => {
      cancelled = true
    }
  }, [open, dashboardService, refreshNonce])

  return (
    <Popover
      open={open}
      onOpenChange={(nextOpen) => {
        setOpen(nextOpen)
        if (nextOpen) setState({ status: "loading" })
      }}
    >
      <PopoverTrigger
        render={
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            aria-label="Show notifications"
            className="mr-1"
            onDoubleClick={(event) => event.stopPropagation()}
          />
        }
      >
        <Bell aria-hidden="true" />
      </PopoverTrigger>
      <PopoverContent
        align="end"
        sideOffset={8}
        className="w-[min(24rem,calc(100vw-2rem))]"
      >
        <PopoverHeader>
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <PopoverTitle>Notifications</PopoverTitle>
              <PopoverDescription>
                Attention findings from the unlocked vault.
              </PopoverDescription>
            </div>
            <Button
              type="button"
              variant="ghost"
              size="xs"
              aria-label="Refresh notifications"
              disabled={state.status === "loading"}
              onClick={() => {
                setState({ status: "loading" })
                setRefreshNonce((nonce) => nonce + 1)
              }}
            >
              <RefreshCw aria-hidden="true" />
              Refresh
            </Button>
          </div>
        </PopoverHeader>
        <div className="max-h-96 overflow-y-auto" aria-live="polite">
          {state.status === "loading" ? (
            <div className="flex items-center justify-center gap-2 px-4 py-8 text-sm text-muted-foreground">
              <Spinner className="size-4" />
              Loading notifications
            </div>
          ) : state.status === "error" ? (
            <div className="px-4 py-5" role="alert">
              <p className="text-sm font-medium text-foreground">Notifications are unavailable</p>
              <p className="mt-1 text-sm text-muted-foreground">{state.message}</p>
              <p className="mt-2 text-xs text-muted-foreground">
                Unlock the vault, then refresh. No notification content is stored in the window.
              </p>
            </div>
          ) : state.items.length === 0 ? (
            <div className="px-4 py-6">
              <p className="text-sm font-medium text-foreground">No attention findings</p>
              <p className="mt-1 text-sm text-muted-foreground">
                The current vault analytics did not report expired credentials, rotation findings,
                denied executions, stale executions, or broken project references.
              </p>
            </div>
          ) : (
            <ul className="divide-y divide-border">
              {state.items.map((item) => {
                const Icon = severityIcons[item.severity]
                return (
                  <li key={item.id} className="flex gap-3 px-4 py-3">
                    <Icon
                      aria-hidden="true"
                      className={cn("mt-0.5 size-4 shrink-0", severityClass(item.severity))}
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-baseline justify-between gap-3">
                        <p className="truncate text-sm font-medium text-foreground">{item.title}</p>
                        <span className={cn("shrink-0 text-xs", severityClass(item.severity))}>
                          {severityLabels[item.severity]}
                        </span>
                      </div>
                      <p className="mt-1 text-sm text-muted-foreground">{item.detail}</p>
                      {item.action ? (
                        <p className="mt-1 text-xs text-muted-foreground">{item.action}</p>
                      ) : null}
                      <p className="mt-2 text-xs text-muted-foreground">{item.source}</p>
                    </div>
                  </li>
                )
              })}
            </ul>
          )}
        </div>
        {state.status === "ready" ? (
          <p className="border-t border-border px-4 py-2 text-xs text-muted-foreground">
            Updated {new Date(state.generatedAt).toLocaleString()}
          </p>
        ) : null}
      </PopoverContent>
    </Popover>
  )
}
