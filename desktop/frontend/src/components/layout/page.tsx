import type { ReactNode } from "react"

import { cn } from "@/lib/utils"

/**
 * Shared page-level layout primitives.
 *
 * Every workspace screen uses the same gutter, heading scale, and section
 * rhythm so navigation never changes the page geometry. These are layout
 * primitives only: they carry no data or authorization behavior.
 */
export function Page({
  children,
  className,
  scroll = true,
}: {
  children: ReactNode
  className?: string
  /** Set false when the page owns an internal scroll region. */
  scroll?: boolean
}) {
  return (
    <div
      className={cn(
        "flex min-h-0 flex-1 flex-col",
        scroll ? "overflow-y-auto" : "overflow-hidden",
        className,
      )}
    >
      {children}
    </div>
  )
}

export function PageHeader({
  title,
  description,
  actions,
  meta,
  children,
  className,
}: {
  title: ReactNode
  description?: ReactNode
  actions?: ReactNode
  meta?: ReactNode
  children?: ReactNode
  className?: string
}) {
  return (
    <header
      className={cn(
        "flex shrink-0 flex-col gap-3 border-b px-5 py-4 lg:px-6",
        className,
      )}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h1 className="text-2xl leading-tight font-semibold tracking-tight text-balance">
            {title}
          </h1>
          {description ? (
            <p className="max-w-prose text-sm leading-5 text-muted-foreground">
              {description}
            </p>
          ) : null}
        </div>
        {actions || meta ? (
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            {meta}
            {actions}
          </div>
        ) : null}
      </div>
      {children ? (
        <div className="flex flex-wrap items-end gap-2">{children}</div>
      ) : null}
    </header>
  )
}

export function PageBody({
  children,
  className,
}: {
  children: ReactNode
  className?: string
}) {
  return (
    <div className={cn("flex min-h-0 flex-1 flex-col gap-6 px-5 py-5 lg:px-6", className)}>
      {children}
    </div>
  )
}
