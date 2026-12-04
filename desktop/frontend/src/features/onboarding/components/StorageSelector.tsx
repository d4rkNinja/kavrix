import { useState } from "react"
import { ChevronDown, Cloud, HardDrive } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import type { OnboardingStorageType } from "../contracts"
import { cn } from "@/lib/utils"
import { OnboardingTooltip } from "./OnboardingTooltip"

export function StorageSelector({
  value,
  disabled = false,
  onChange,
}: {
  value: OnboardingStorageType
  disabled?: boolean
  onChange: (value: OnboardingStorageType) => void
}) {
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const mongoOpen = advancedOpen || value === "mongodb"

  return (
    <div className="flex flex-col gap-3">
      <RadioGroup
        value={value}
        disabled={disabled}
        onValueChange={(nextValue) => {
          if (nextValue === "local" || nextValue === "mongodb") {
            onChange(nextValue)
          }
        }}
        className="gap-3"
        aria-label="Storage type"
      >
        <label
          className={cn(
            "flex cursor-pointer items-start gap-3 rounded-xl border bg-card p-3 transition-colors outline-none hover:bg-accent/50 has-focus-visible:border-ring has-focus-visible:ring-3 has-focus-visible:ring-ring/50 has-disabled:cursor-not-allowed has-disabled:opacity-60 motion-reduce:transition-none",
            value === "local" && "border-primary/50 bg-primary/5",
          )}
        >
          <RadioGroupItem
            value="local"
            aria-label="Use a local encrypted container"
            className="mt-1"
          />
          <span className="flex min-w-0 flex-1 items-start gap-3">
            <span className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-secondary text-secondary-foreground">
              <HardDrive className="size-4" aria-hidden="true" />
            </span>
            <span className="min-w-0 flex-1">
              <span className="flex flex-wrap items-center gap-2 text-sm font-medium">
                Local encrypted container
                <Badge variant="secondary">Default</Badge>
              </span>
              <span className="mt-1 block text-sm leading-5 text-muted-foreground">
                Keeps the encrypted database on this device. Best for a first
                installation and does not require a remote service.
              </span>
            </span>
          </span>
        </label>

        <Collapsible open={mongoOpen} onOpenChange={setAdvancedOpen}>
          <div className="flex items-center gap-1">
            <CollapsibleTrigger
              type="button"
              className="flex min-w-0 flex-1 items-center justify-between rounded-lg border border-dashed px-3 py-2 text-left text-sm font-medium transition-colors outline-none hover:bg-muted focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 motion-reduce:transition-none"
            >
              <span>Advanced storage: zero-knowledge MongoDB</span>
              <ChevronDown
                className={cn(
                  "size-4 transition-transform motion-reduce:transition-none",
                  mongoOpen && "rotate-180",
                )}
                aria-hidden="true"
              />
            </CollapsibleTrigger>
            <OnboardingTooltip
              label="About zero-knowledge MongoDB"
              content="MongoDB stores opaque encrypted records only. It cannot decrypt vault contents, but it can withhold or delete data. Kavrix checks transport encryption and transaction support before using it."
            />
          </div>
          <CollapsibleContent className="pt-3 data-open:animate-in data-open:fade-in-0 motion-reduce:animate-none">
            <label
              className={cn(
                "flex cursor-pointer items-start gap-3 rounded-xl border bg-card p-3 transition-colors outline-none hover:bg-accent/50 has-focus-visible:border-ring has-focus-visible:ring-3 has-focus-visible:ring-ring/50 has-disabled:cursor-not-allowed has-disabled:opacity-60 motion-reduce:transition-none",
                value === "mongodb" && "border-primary/50 bg-primary/5",
              )}
            >
              <RadioGroupItem
                value="mongodb"
                aria-label="Use zero-knowledge MongoDB storage"
                className="mt-1"
              />
              <span className="flex min-w-0 flex-1 items-start gap-3">
                <span className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-secondary text-secondary-foreground">
                  <Cloud className="size-4" aria-hidden="true" />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex flex-wrap items-center gap-2 text-sm font-medium">
                    User-managed MongoDB
                    <Badge variant="outline">Advanced</Badge>
                  </span>
                  <span className="mt-1 block text-sm leading-5 text-muted-foreground">
                    Uses your own MongoDB deployment, which must support
                    transactions. Records are encrypted before they leave this
                    device, and the connection URI is never written to the
                    profile configuration or browser storage.
                  </span>
                </span>
              </span>
            </label>
          </CollapsibleContent>
        </Collapsible>
      </RadioGroup>
    </div>
  )
}
