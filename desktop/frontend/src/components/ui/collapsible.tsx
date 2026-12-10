import { Collapsible as CollapsiblePrimitive } from "@base-ui/react/collapsible"
import { cn } from "cn"

function Collapsible({
  className,
  ...props
}: CollapsiblePrimitive.Root.Props) {
  return (
    <CollapsiblePrimitive.Root
      data-slot="collapsible"
      className={cn("flex w-full flex-col", className)}
      {...props}
    />
  )
}

// One trigger, three explicit geometries. `row` is the full-width padded
// row (the default); `inline` is a compact text disclosure whose padding
// is offset by a negative margin so label/chevron sit on the text edge
// while the focus ring keeps breathing room; `icon` is a fixed square
// chevron-only trigger. Padding lives here only — call sites never add
// px-0 overrides, which tailwind-merge would silently apply.
function CollapsibleTrigger({
  className,
  variant = "row",
  ...props
}: CollapsiblePrimitive.Trigger.Props & {
  variant?: "row" | "inline" | "icon"
}) {
  const variantClass =
    variant === "row"
      ? "flex w-full items-center justify-between gap-3 rounded-control px-3 py-2.5 text-left text-sm font-medium hover:bg-hover"
      : variant === "inline"
        ? "inline-flex items-center gap-1.5 rounded-md px-2 -mx-2 py-1 text-control font-medium text-muted-foreground hover:bg-hover hover:text-foreground"
        : "inline-flex size-8 shrink-0 items-center justify-center rounded-md hover:bg-hover"
  return (
    <CollapsiblePrimitive.Trigger
      data-slot="collapsible-trigger"
      data-variant={variant}
      className={cn(
        variantClass,
        "cursor-pointer transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/50 motion-reduce:transition-none [&_svg]:shrink-0",
        className
      )}
      {...props}
    />
  )
}

function CollapsibleContent({
  className,
  ...props
}: CollapsiblePrimitive.Panel.Props) {
  return (
    <CollapsiblePrimitive.Panel
      data-slot="collapsible-content"
      // Measured-height reveal (the accordion exception): Base UI sets the
      // panel height, this transitions it. Same mechanism the vendored
      // trace primitive uses; replacing it would reintroduce the snap.
      className={cn(
        "h-(--collapsible-panel-height) min-w-0 overflow-hidden transition-[height] duration-(--motion-layout) ease-(--ease-enter) data-ending-style:h-0 data-starting-style:h-0 motion-reduce:transition-none",
        className,
      )}
      {...props}
    />
  )
}

export { Collapsible, CollapsibleTrigger, CollapsibleContent }
