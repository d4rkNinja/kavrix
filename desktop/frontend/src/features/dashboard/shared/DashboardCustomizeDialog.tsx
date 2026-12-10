import { ArrowDown, ArrowUp, Eye, EyeOff, RotateCcw } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import type { RangePreset } from "./DashboardFilters"
import { moveWidget, type DashboardLayout, type DashboardWidgetDef } from "./customization"

const RANGE_LABELS: Record<RangePreset, string> = {
  today: "Today",
  "24h": "Last 24 hours",
  "7d": "Last 7 days",
  "30d": "Last 30 days",
  "90d": "Last 90 days",
  custom: "Custom",
}

/**
 * Widget visibility, order, and preferred default range. Presentation-only:
 * preferences persist on this device and never reach the vault or imply
 * authorization.
 */
export function DashboardCustomizeDialog({
  open,
  onOpenChange,
  widgets,
  layout,
  onChange,
  onReset,
  title,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  widgets: DashboardWidgetDef[]
  layout: DashboardLayout
  onChange: (layout: DashboardLayout) => void
  onReset: () => void
  title: string
}) {
  const byId = new Map(widgets.map((widget) => [widget.widgetId, widget]))

  function toggle(widgetId: string) {
    const hidden = layout.hidden.includes(widgetId)
      ? layout.hidden.filter((id) => id !== widgetId)
      : [...layout.hidden, widgetId]
    onChange({ ...layout, hidden })
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85vh] overflow-x-clip overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            Choose which panels appear and their order. Preferences are stored on this device only;
            they never change vault data or access.
          </DialogDescription>
        </DialogHeader>

        <div className="grid gap-3">
          <div className="flex items-center justify-between gap-3">
            <label htmlFor="dashboard-default-range" className="text-sm font-medium">
              Default range
            </label>
            <Select
              value={layout.defaultRange}
              onValueChange={(value) =>
                onChange({ ...layout, defaultRange: value as RangePreset })
              }
            >
              <SelectTrigger id="dashboard-default-range" size="sm" className="w-40">
                <SelectValue>{RANGE_LABELS[layout.defaultRange]}</SelectValue>
              </SelectTrigger>
              <SelectContent>
                {(Object.keys(RANGE_LABELS) as RangePreset[]).map((preset) => (
                  <SelectItem key={preset} value={preset}>
                    {RANGE_LABELS[preset]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <ul className="grid gap-1">
            {layout.order.map((widgetId, index) => {
              const widget = byId.get(widgetId)
              if (!widget) return null
              const hidden = layout.hidden.includes(widgetId)
              return (
                <li
                  key={widgetId}
                  className="flex min-w-0 items-center gap-2 border-b py-2 last:border-0"
                >
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium">{widget.title}</p>
                    <p className="truncate text-xs text-muted-foreground">{widget.telemetryHint}</p>
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={`Move ${widget.title} up`}
                    disabled={index === 0}
                    onClick={() => onChange({ ...layout, order: moveWidget(layout.order, widgetId, -1) })}
                  >
                    <ArrowUp className="size-3.5" aria-hidden="true" />
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={`Move ${widget.title} down`}
                    disabled={index === layout.order.length - 1}
                    onClick={() => onChange({ ...layout, order: moveWidget(layout.order, widgetId, 1) })}
                  >
                    <ArrowDown className="size-3.5" aria-hidden="true" />
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={hidden ? `Show ${widget.title}` : `Hide ${widget.title}`}
                    aria-pressed={!hidden}
                    onClick={() => toggle(widgetId)}
                  >
                    {hidden ? (
                      <EyeOff className="size-3.5" aria-hidden="true" />
                    ) : (
                      <Eye className="size-3.5" aria-hidden="true" />
                    )}
                  </Button>
                </li>
              )
            })}
          </ul>
        </div>

        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              onReset()
              onOpenChange(false)
            }}
          >
            <RotateCcw className="size-3.5" aria-hidden="true" />
            Reset to defaults
          </Button>
          <Button type="button" size="sm" onClick={() => onOpenChange(false)}>
            Done
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
