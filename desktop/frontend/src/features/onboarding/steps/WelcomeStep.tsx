import { ChevronDown, Code2, FolderOpen, KeyRound, LifeBuoy, Sparkles } from "lucide-react"

import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import type { OnboardingDraft, OnboardingMode } from "../contracts"
import { cn } from "@/lib/utils"

const OPTION_CLASS =
  "flex cursor-pointer items-start gap-3 rounded-surface border bg-card p-3 transition-colors outline-none hover:bg-hover has-focus-visible:ring-2 has-focus-visible:ring-ring/50 has-disabled:cursor-not-allowed has-disabled:opacity-60 motion-reduce:transition-none"
const ICON_CLASS =
  "flex size-9 shrink-0 items-center justify-center rounded-control bg-secondary text-secondary-foreground"

const capabilities = [
  {
    icon: KeyRound,
    title: "One encrypted vault",
    description:
      "Credentials and project environments share encrypted storage. The engine encrypts before anything is written.",
  },
  {
    icon: Code2,
    title: "Scoped execution",
    description:
      "Run projects with temporary environment injection. Values never appear in command arguments.",
  },
  {
    icon: LifeBuoy,
    title: "Independent recovery",
    description:
      "A separate recovery kit and passphrase restore access if the master passphrase is lost.",
  },
]

export function WelcomeStep({
  draft,
  disabled = false,
  onDraftChange,
}: {
  draft: OnboardingDraft
  disabled?: boolean
  onDraftChange: (patch: Partial<OnboardingDraft>) => void
}) {
  return (
    <div className="flex flex-col gap-4">
      <RadioGroup
        value={draft.mode}
        disabled={disabled}
        onValueChange={(nextValue) => {
          if (nextValue === "create" || nextValue === "existing") {
            onDraftChange({ mode: nextValue as OnboardingMode })
          }
        }}
        className="gap-3"
        aria-label="Setup type"
      >
        <label
          className={cn(
            OPTION_CLASS,
            draft.mode === "create" && "border-primary/50 bg-primary/5",
          )}
        >
          <RadioGroupItem value="create" aria-label="Create a new vault" className="mt-1" />
          <span className="flex min-w-0 flex-1 items-start gap-3">
            <span className={ICON_CLASS}>
              <Sparkles className="size-4" aria-hidden="true" />
            </span>
            <span className="min-w-0 flex-1">
              <span className="flex flex-wrap items-center gap-2 text-sm font-medium">
                Create a new vault
              </span>
              <span className="mt-1 block text-sm leading-5 text-muted-foreground">
                Initialize a brand-new encrypted vault, owner key, and recovery
                kit on this device.
              </span>
            </span>
          </span>
        </label>

        <label
          className={cn(
            OPTION_CLASS,
            draft.mode === "existing" && "border-primary/50 bg-primary/5",
          )}
        >
          <RadioGroupItem value="existing" aria-label="Use an existing vault" className="mt-1" />
          <span className="flex min-w-0 flex-1 items-start gap-3">
            <span className={ICON_CLASS}>
              <FolderOpen className="size-4" aria-hidden="true" />
            </span>
            <span className="min-w-0 flex-1">
              <span className="flex flex-wrap items-center gap-2 text-sm font-medium">
                Use an existing vault
              </span>
              <span className="mt-1 block text-sm leading-5 text-muted-foreground">
                Register a vault you already initialized (for example on another
                machine) by giving its container path, owner key file, and
                master passphrase. Nothing is created or overwritten.
              </span>
            </span>
          </span>
        </label>
      </RadioGroup>

      <ul className="flex flex-col gap-4">
        {capabilities.map((item) => (
          <li key={item.title} className="flex items-start gap-3">
            <span className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-md border bg-card text-muted-foreground">
              <item.icon className="size-4" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <h2 className="text-sm font-medium">{item.title}</h2>
              <p className="mt-0.5 text-sm leading-5 text-muted-foreground">
                {item.description}
              </p>
            </div>
          </li>
        ))}
      </ul>

      <Collapsible>
        <CollapsibleTrigger type="button" variant="inline">
          <ChevronDown
            className="size-3.5 transition-transform group-data-[panel-open]:rotate-180 motion-reduce:transition-none"
            aria-hidden="true"
          />
          How passphrases are handled in this window
        </CollapsibleTrigger>
        <CollapsibleContent className="pt-2">
          <p className="max-w-2xl text-xs leading-5 text-muted-foreground">
            Passphrases exist in this window&rsquo;s memory while you type them.
            The form clears them as soon as initialization finishes or fails,
            but no application can guarantee erasure of every copy made by the
            operating system or the window runtime. They are never written to
            browser storage, logs, or progress events.
          </p>
        </CollapsibleContent>
      </Collapsible>
    </div>
  )
}
