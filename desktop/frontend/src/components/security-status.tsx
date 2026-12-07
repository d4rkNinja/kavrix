import { Check, CircleDot, Clock, Lock, OctagonAlert, TriangleAlert, X } from "lucide-react"
import type { LucideIcon } from "lucide-react"

import { cn } from "@/lib/utils"

/**
 * Security status vocabulary shared by every surface.
 *
 * The engine supplies the status; this component only decides how it reads.
 * Every status pairs its semantic color with an icon and a text label, so the
 * meaning survives color-blindness, grayscale, and the terminal.
 */
export type SecurityStatusKind =
  | "allowed"
  | "denied"
  | "warning"
  | "error"
  | "locked"
  | "expired"
  | "active"

const STATUS: Record<
  SecurityStatusKind,
  { label: string; icon: LucideIcon; className: string }
> = {
  allowed: { label: "Allowed", icon: Check, className: "text-status-allowed" },
  denied: { label: "Denied", icon: X, className: "text-status-denied" },
  warning: { label: "Warning", icon: TriangleAlert, className: "text-status-warning" },
  error: { label: "Error", icon: OctagonAlert, className: "text-status-error" },
  locked: { label: "Locked", icon: Lock, className: "text-status-locked" },
  expired: { label: "Expired", icon: Clock, className: "text-status-expired" },
  active: { label: "Active", icon: CircleDot, className: "text-status-active" },
}

export function SecurityStatus({
  status,
  label,
  className,
}: {
  status: SecurityStatusKind
  /** Overrides the default word while keeping the status icon and color. */
  label?: string
  className?: string
}) {
  const meta = STATUS[status]
  const Icon = meta.icon
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 text-xs font-medium whitespace-nowrap",
        meta.className,
        className,
      )}
    >
      <Icon className="size-3 shrink-0" aria-hidden="true" />
      {label ?? meta.label}
    </span>
  )
}
