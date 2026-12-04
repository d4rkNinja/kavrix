import { Info, Moon, ShieldCheck, Sun } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover"
import type { OnboardingBackendProbeState } from "../contracts"
import type { ColorTheme } from "../hooks/use-color-theme"

function backendBadge(phase: OnboardingBackendProbeState["phase"]): {
 label: string
 variant: "outline" | "secondary" | "destructive"
} {
  switch (phase) {
    case "checking":
      return { label: "Connecting", variant: "secondary" }
    case "available":
      return { label: "Backend connected", variant: "outline" }
    case "degraded":
      return { label: "Limited backend", variant: "secondary" }
    case "unavailable":
      return { label: "Backend unavailable", variant: "destructive" }
  }
}

export function OnboardingHeader({
  backendPhase,
  theme,
  onToggleTheme,
}: {
  backendPhase: OnboardingBackendProbeState["phase"]
  theme: ColorTheme
  onToggleTheme: () => void
}) {
  const badge = backendBadge(backendPhase)
  const nextTheme = theme === "dark" ? "light" : "dark"

  return (
    <header className="border-b bg-background/95 px-4 py-4 backdrop-blur sm:px-6">
      <div className="mx-auto flex w-full max-w-7xl flex-wrap items-center gap-3">
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex size-10 shrink-0 items-center justify-center rounded-xl border bg-card shadow-xs">
            <ShieldCheck className="size-5" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <p className="text-sm font-semibold tracking-tight">Kavrix setup</p>
            <p className="truncate text-xs text-muted-foreground">
              Local-first secrets firewall onboarding
            </p>
          </div>
        </div>

        <div className="ml-auto flex items-center gap-2">
          <Badge variant={badge.variant}>{badge.label}</Badge>
          <Popover>
            <PopoverTrigger
              aria-label="How this setup works"
              className="inline-flex size-8 items-center justify-center rounded-lg text-muted-foreground transition-colors outline-none hover:bg-muted hover:text-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 motion-reduce:transition-none"
            >
              <Info className="size-4" aria-hidden="true" />
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80">
              <PopoverHeader>
                <PopoverTitle>How this setup works</PopoverTitle>
                <PopoverDescription>
                  This window guides you through the steps, but the Kavrix
                  backend performs all validation, encryption, storage, and
                  verification. Nothing is created or approved by this window
                  alone.
                </PopoverDescription>
              </PopoverHeader>
              <p className="text-xs leading-5 text-muted-foreground">
                A connected badge means only that the window can reach the
                backend; it does not mean every setup operation is available in
                this build.
              </p>
            </PopoverContent>
          </Popover>
          <Button
            type="button"
            variant="outline"
            size="icon"
            aria-label={`Switch to ${nextTheme} theme`}
            onClick={onToggleTheme}
          >
            {theme === "dark" ? (
              <Sun className="size-4" aria-hidden="true" />
            ) : (
              <Moon className="size-4" aria-hidden="true" />
            )}
          </Button>
        </div>
      </div>
    </header>
  )
}
