import type { ReactNode } from "react"

import { cn } from "@/lib/utils"

/**
 * Titled content region without a card wrapper.
 *
 * Hierarchy comes from the heading and spacing, not another rounded border.
 * Use `divided` between stacked sections and `surface` only when a genuine
 * bounded data region (a table, chart plot, or code block) needs an edge.
 */
export function Section({
  title,
  description,
  actions,
  children,
  divided = false,
  surface = false,
  className,
  id,
}: {
  title?: ReactNode
  description?: ReactNode
  actions?: ReactNode
  children: ReactNode
  divided?: boolean
  surface?: boolean
  className?: string
  id?: string
}) {
  const headingId = id ? `${id}-heading` : undefined
  return (
    <section
      aria-labelledby={title ? headingId : undefined}
      className={cn(
        "flex min-w-0 flex-col gap-3",
        divided && "border-t pt-4",
        className,
      )}
    >
      {title || actions ? (
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-0.5">
            {title ? (
              <h2 id={headingId} className="text-section-title font-semibold">
                {title}
              </h2>
            ) : null}
            {description ? (
              <p className="max-w-prose text-sm leading-5 text-muted-foreground">
                {description}
              </p>
            ) : null}
          </div>
          {actions ? (
            <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>
          ) : null}
        </div>
      ) : null}
      <div
        className={cn(
          "min-w-0",
          surface && "overflow-hidden rounded-lg border bg-card",
        )}
      >
        {children}
      </div>
    </section>
  )
}

/** Single-row control strip. Keep primary actions here, not in a second bar. */
export function Toolbar({
  children,
  className,
}: {
  children: ReactNode
  className?: string
}) {
  return (
    <div
      className={cn(
        "flex shrink-0 flex-wrap items-center gap-2 border-b px-(--spacing-page-x) py-2",
        className,
      )}
    >
      {children}
    </div>
  )
}

/** Label/value pairs for metadata. Values use mono only when technical. */
export function DetailList({
  children,
  className,
  columns = 1,
}: {
  children: ReactNode
  className?: string
  columns?: 1 | 2 | 3 | 4
}) {
  return (
    <dl
      className={cn(
        "grid gap-x-6 gap-y-3 text-sm",
        columns === 2 && "@min-[28rem]:grid-cols-2",
        columns === 3 && "@min-[28rem]:grid-cols-2 @min-[52rem]:grid-cols-3",
        columns === 4 && "@min-[28rem]:grid-cols-2 @min-[52rem]:grid-cols-4",
        className,
      )}
    >
      {children}
    </dl>
  )
}

export function DetailItem({
  label,
  value,
  mono = false,
  className,
}: {
  label: ReactNode
  value: ReactNode
  mono?: boolean
  className?: string
}) {
  return (
    <div className={cn("min-w-0", className)}>
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd
        className={cn(
          "mt-0.5 min-w-0 break-words",
          mono && "font-mono text-xs",
        )}
      >
        {value}
      </dd>
    </div>
  )
}
