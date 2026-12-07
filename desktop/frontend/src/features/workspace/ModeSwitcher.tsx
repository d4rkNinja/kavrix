import { type KeyboardEvent } from "react"
import { FolderGit2, KeyRound } from "lucide-react"

import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import type { VaultMode } from "./use-vault-mode"

const SEGMENTS = [
  {
    id: "credentials",
    label: "Credentials",
    icon: KeyRound,
  },
  {
    id: "projects",
    label: "Projects",
    icon: FolderGit2,
  },
] as const

/**
 * Primary workspace switcher for the unlocked vault.
 *
 * Credentials and Projects are different workspaces over the same vault
 * session, so this is a full-width segmented control, not a table filter.
 * It is a real tablist and renders no counts it cannot verify.
 */
export function ModeSwitcher({
  mode,
  onRequestMode,
}: {
  mode: VaultMode
  /** Returns true when the mode switched immediately. */
  onRequestMode: (next: VaultMode) => boolean
}) {
  function onKeyDown(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const last = SEGMENTS.length - 1
    let next: number | null = null
    if (event.key === "ArrowRight" || event.key === "ArrowDown") next = index === last ? 0 : index + 1
    else if (event.key === "ArrowLeft" || event.key === "ArrowUp") next = index === 0 ? last : index - 1
    else if (event.key === "Home") next = 0
    else if (event.key === "End") next = last
    if (next === null) return
    event.preventDefault()
    const target = SEGMENTS[next]
    // A dirty panel parks the switch behind a guard: keep focus on the
    // currently selected tab so roving tabindex never lands on an
    // unselected segment.
    if (onRequestMode(target.id)) {
      document.getElementById(`vault-mode-tab-${target.id}`)?.focus()
    }
  }

  return (
    <Tabs
      value={mode}
      onValueChange={(value) => onRequestMode(value as VaultMode)}
      className="w-full gap-0"
    >
      <TabsList
        aria-label="Vault workspace mode"
        className="grid h-11 w-full grid-cols-2 gap-1 rounded-lg border bg-muted/40 p-1 group-data-[collapsible=icon]:h-auto group-data-[collapsible=icon]:grid-cols-1"
      >
        {SEGMENTS.map((segment, index) => {
          const Icon = segment.icon
          return (
            <TabsTrigger
              key={segment.id}
              value={segment.id}
              id={`vault-mode-tab-${segment.id}`}
              aria-controls="vault-workspace-panel"
              onKeyDown={(event) => onKeyDown(event, index)}
              className="h-full min-w-0 gap-1.5 rounded-md px-2 text-xs font-medium data-[state=active]:shadow-sm"
            >
              <Icon aria-hidden="true" className="size-4 shrink-0" />
              <span className="truncate group-data-[collapsible=icon]:sr-only">{segment.label}</span>
            </TabsTrigger>
          )
        })}
      </TabsList>
    </Tabs>
  )
}
