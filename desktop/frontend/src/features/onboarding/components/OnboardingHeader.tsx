import { Info } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover"
import { cn } from "@/lib/utils"
import type { OnboardingBackendProbeState } from "../contracts"

/**
 * Compact onboarding toolbar.
 *
 * Branding, theme, and window controls belong to the app title bar above, so
 * this row only carries setup-specific connection state and contextual help.
 * It has no border or nested header container of its own.
 */
export function OnboardingHeader({
  backendPhase,
}: {
  backendPhase: OnboardingBackendProbeState["phase"]
}) {
  const connection =
    backendPhase === "available"
      ? null
      : backendPhase === "checking"
        ? { label: "Connecting to the Kavrix engine", tone: "muted" as const }
        : backendPhase === "degraded"
          ? { label: "Limited engine availability", tone: "muted" as const }
          : { label: "Kavrix engine unavailable", tone: "destructive" as const }

  return (
    <div className="flex h-11 items-center justify-end gap-1">
      {connection ? (
        <span
          className={cn(
            "mr-auto flex items-center gap-2 text-xs",
            connection.tone === "destructive"
              ? "text-destructive"
              : "text-muted-foreground",
          )}
          role="status"
        >
          <span
            className={cn(
              "size-1.5 rounded-full",
              connection.tone === "destructive"
                ? "bg-destructive"
                : "bg-muted-foreground",
            )}
            aria-hidden="true"
          />
          {connection.label}
        </span>
      ) : null}

      <Popover>
        <PopoverTrigger
          render={
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              aria-label="How this setup works"
            />
          }
        >
          <Info aria-hidden="true" />
        </PopoverTrigger>
        <PopoverContent align="end" className="w-80">
          <PopoverHeader>
            <PopoverTitle>How this setup works</PopoverTitle>
            <PopoverDescription>
              This window guides you through the steps, but the Kavrix engine
              performs all validation, encryption, storage, and verification.
              Nothing is created or approved by this window alone.
            </PopoverDescription>
          </PopoverHeader>
          <p className="text-xs leading-5 text-muted-foreground">
            A connected indicator means only that the window can reach the
            engine; it does not mean every setup operation is available in this
            build.
          </p>
        </PopoverContent>
      </Popover>

    </div>
  )
}
