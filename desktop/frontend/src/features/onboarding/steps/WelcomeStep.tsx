import { ChevronDown, Code2, KeyRound, LifeBuoy } from "lucide-react"

import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible"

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

export function WelcomeStep() {
  return (
    <div className="flex flex-col gap-6">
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
        <CollapsibleTrigger
          type="button"
          className="group flex cursor-pointer items-center gap-1.5 text-xs font-medium text-muted-foreground outline-none transition-colors hover:bg-hover hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/50 motion-reduce:transition-none"
        >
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
