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
        "flex min-h-0 min-w-0 flex-1 flex-col",
        scroll ? "overflow-x-clip overflow-y-auto" : "overflow-hidden",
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
  title?: ReactNode
  description?: ReactNode
  actions?: ReactNode
  meta?: ReactNode
  children?: ReactNode
  className?: string
}) {
  // Title-less headers render raw children (project detail, record strips):
  // the caller owns the inner layout while the primitive owns the inset.
  if (!title && !description && !actions && !meta) {
    return (
      <header
        className={cn(
          "flex shrink-0 flex-wrap items-start gap-3 border-b px-(--spacing-page-x) py-3 lg:px-(--spacing-page-x-lg)",
          className,
        )}
      >
        {children}
      </header>
    )
  }
  return (
    <header
      className={cn(
        "flex shrink-0 flex-col gap-2 border-b px-(--spacing-page-x) py-3 lg:px-(--spacing-page-x-lg)",
        className,
      )}
    >
      {title || description || actions || meta ? (
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-0.5">
            {title ? (
              <h1 className="text-page-title font-semibold tracking-tight text-balance">
                {title}
              </h1>
            ) : null}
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
      ) : null}
      {children ? (
        <div className="flex flex-wrap items-end gap-2">{children}</div>
      ) : null}
    </header>
  )
}

export function PageBody({
  children,
  className,
  flush = false,
}: {
  children: ReactNode
  className?: string
  /**
   * Flush bodies sit inside an already-padded scroll region (list/detail
   * panes): they keep the section rhythm but must not re-apply the page
   * inset, which would double the shell-to-content distance.
   */
  flush?: boolean
}) {
  return (
    <div
      className={cn(
        "flex min-h-0 flex-1 flex-col gap-4 py-3",
        flush ? null : "px-(--spacing-page-x) lg:px-(--spacing-page-x-lg)",
        className,
      )}
    >
      {children}
    </div>
  )
}
