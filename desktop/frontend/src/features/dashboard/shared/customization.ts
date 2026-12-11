import { useCallback, useState } from "react"

import type { RangePreset } from "./DashboardFilters"

/**
 * Presentation-only dashboard customization.
 *
 * Widget visibility/order and the preferred default range persist locally on
 * this device, independent of any vault. They never store vault filters,
 * selections, or anything that could imply authorization.
 */

export interface DashboardWidgetDef {
  widgetId: string
  title: string
  description: string
  telemetryHint: string
}

export interface DashboardLayout {
  hidden: string[]
  order: string[]
  defaultRange: RangePreset
}

const RANGE_PRESETS: RangePreset[] = ["today", "24h", "7d", "30d", "90d", "custom"]

export const CREDENTIALS_LAYOUT_KEY = "kavrix.dashboard.credentials-layout.v1"
export const PROJECTS_LAYOUT_KEY = "kavrix.dashboard.projects-layout.v1"

export function parseDashboardLayout(
  raw: string | null,
  defaults: string[],
  defaultHidden: string[] = [],
): DashboardLayout {
  const fallback: DashboardLayout = {
    hidden: defaultHidden.filter((id) => defaults.includes(id)),
    order: [...defaults],
    defaultRange: "7d",
  }
  if (!raw) return fallback
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>
    const hidden = Array.isArray(parsed.hidden)
      ? parsed.hidden.filter((entry): entry is string => typeof entry === "string")
      : fallback.hidden
    const order = Array.isArray(parsed.order)
      ? parsed.order.filter((entry): entry is string => typeof entry === "string")
      : []
    const defaultRange = RANGE_PRESETS.includes(parsed.defaultRange as RangePreset)
      ? (parsed.defaultRange as RangePreset)
      : "7d"
    const known = new Set(defaults)
    const orderedKnown = order.filter((id) => known.has(id))
    const missing = defaults.filter((id) => !orderedKnown.includes(id))
    return {
      hidden: hidden.filter((id) => known.has(id)),
      order: [...orderedKnown, ...missing],
      defaultRange,
    }
  } catch {
    return fallback
  }
}

export function readDashboardLayout(
  key: string,
  defaults: string[],
  defaultHidden: string[] = [],
): DashboardLayout {
  try {
    return parseDashboardLayout(localStorage.getItem(key), defaults, defaultHidden)
  } catch {
    return {
      hidden: defaultHidden.filter((id) => defaults.includes(id)),
      order: [...defaults],
      defaultRange: "7d",
    }
  }
}

export function writeDashboardLayout(key: string, layout: DashboardLayout) {
  try {
    localStorage.setItem(key, JSON.stringify(layout))
  } catch {
    // A storage failure only loses the preference for the next session.
  }
}

export function useDashboardLayout(key: string, defaults: string[], defaultHidden: string[] = []) {
  const [layout, setLayout] = useState<DashboardLayout>(() =>
    readDashboardLayout(key, defaults, defaultHidden),
  )

  const update = useCallback(
    (next: DashboardLayout) => {
      setLayout(next)
      writeDashboardLayout(key, next)
    },
    [key],
  )

  const reset = useCallback(() => {
    update({
      hidden: defaultHidden.filter((id) => defaults.includes(id)),
      order: [...defaults],
      defaultRange: "7d",
    })
  }, [defaults, defaultHidden, update])

  return { layout, update, reset }
}

export function moveWidget(order: string[], widgetId: string, direction: -1 | 1): string[] {
  const index = order.indexOf(widgetId)
  const target = index + direction
  if (index < 0 || target < 0 || target >= order.length) return order
  const next = [...order]
  const [moved] = next.splice(index, 1)
  next.splice(target, 0, moved)
  return next
}
