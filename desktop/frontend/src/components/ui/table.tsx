import * as React from "react"
import { cn } from "cn"

/**
 * Table primitive contract: the wrapper owns horizontal scrolling ONLY
 * when a consumer passes `wide` (genuinely wide technical tables). By
 * default the table fills its container and cells must truncate
 * (`max-w-*` + `truncate` on the content, `min-w-0` on the cell) so the
 * app never gains an accidental horizontal scrollbar. `stickyHeader`
 * pins the header to the nearest vertical scroller's top; place the
 * table inside that scroller (e.g. VariableTable's region), not inside
 * another horizontal scroller.
 */
function Table({
  className,
  wide = false,
  stickyHeader = false,
  ...props
}: React.ComponentProps<"table"> & {
  /** Opt-in intrinsic min-content width + local horizontal scroll. */
  wide?: boolean
  /** Pin the header row to the top of the enclosing vertical scroller. */
  stickyHeader?: boolean
}) {
  return (
    <div
      data-slot="table-container"
      tabIndex={0}
      data-wide={wide || undefined}
      data-sticky-header={stickyHeader || undefined}
      className={cn(
        "relative w-full min-w-0 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none",
        wide && "overflow-x-auto",
      )}
    >
      <table
        data-slot="table"
        className={cn(
          "w-full caption-bottom text-sm",
          wide && "min-w-max",
          stickyHeader && "[&_thead]:sticky [&_thead]:top-0 [&_thead]:z-10 [&_thead]:bg-card",
          className
        )}
        {...props}
      />
    </div>
  )
}

function TableHeader({ className, ...props }: React.ComponentProps<"thead">) {
  return (
    <thead
      data-slot="table-header"
      className={cn("[&_tr]:border-b", className)}
      {...props}
    />
  )
}

function TableBody({ className, ...props }: React.ComponentProps<"tbody">) {
  return (
    <tbody
      data-slot="table-body"
      className={cn("[&_tr:last-child]:border-0", className)}
      {...props}
    />
  )
}

function TableFooter({ className, ...props }: React.ComponentProps<"tfoot">) {
  return (
    <tfoot
      data-slot="table-footer"
      className={cn(
        "border-t bg-muted/50 font-medium [&>tr]:last:border-b-0",
        className
      )}
      {...props}
    />
  )
}

function TableRow({ className, ...props }: React.ComponentProps<"tr">) {
  return (
    <tr
      data-slot="table-row"
      className={cn(
        "border-b transition-colors hover:bg-hover has-aria-expanded:bg-muted/50 data-[state=selected]:bg-muted",
        className
      )}
      {...props}
    />
  )
}

function TableHead({ className, ...props }: React.ComponentProps<"th">) {
  return (
    <th
      data-slot="table-head"
      className={cn(
        "h-(--density-row) min-w-0 px-2.5 text-left align-middle font-medium whitespace-nowrap text-foreground [&:has([role=checkbox])]:pr-0",
        className
      )}
      {...props}
    />
  )
}

function TableCell({ className, ...props }: React.ComponentProps<"td">) {
  return (
    <td
      data-slot="table-cell"
      className={cn(
        "min-w-0 px-2.5 py-(--density-pad) align-middle [&:has([role=checkbox])]:pr-0",
        className
      )}
      {...props}
    />
  )
}

function TableCaption({
  className,
  ...props
}: React.ComponentProps<"caption">) {
  return (
    <caption
      data-slot="table-caption"
      className={cn("mt-4 text-sm text-muted-foreground", className)}
      {...props}
    />
  )
}

export {
  Table,
  TableHeader,
  TableBody,
  TableFooter,
  TableHead,
  TableRow,
  TableCell,
  TableCaption,
}
