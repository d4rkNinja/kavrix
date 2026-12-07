import { useId, type ReactNode } from "react"

import { cn } from "@/lib/utils"

/**
 * Section frame for one analytical question.
 *
 * Headings and descriptions carry the hierarchy; the frame is a bordered
 * region, not another card, so several charts on a page never read as card
 * soup.
 */
export function ChartFrame({
  title,
  description,
  actions,
  children,
  footer,
  className,
}: {
  title: string
  description?: string
  actions?: ReactNode
  children: ReactNode
  footer?: ReactNode
  className?: string
}) {
  const id = useId()
  return (
    <section
      aria-labelledby={id}
      className={cn("@container flex min-w-0 flex-col gap-3 rounded-lg border bg-card/40 p-4", className)}
    >
      <header className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 space-y-0.5">
          <h3 id={id} className="text-sm font-medium">
            {title}
          </h3>
          {description ? <p className="max-w-prose text-xs text-muted-foreground">{description}</p> : null}
        </div>
        {actions ? <div className="flex items-center gap-2">{actions}</div> : null}
      </header>
      <div className="min-w-0">{children}</div>
      {footer ? <div className="text-xs text-muted-foreground">{footer}</div> : null}
    </section>
  )
}
