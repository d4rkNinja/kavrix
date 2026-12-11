import { useState } from "react"
import { Check, ChevronsUpDown, ShieldCheck, Vault } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@/components/ui/command"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { cn } from "@/lib/utils"
import type { VaultSummary } from "@/features/credentials/contracts"

/**
 * Vault identity and switcher for the application shell.
 *
 * The vault is the parent security boundary of both workspaces, so this
 * control never acts as a list filter. Switching is a deliberate re-unlock:
 * the shell confirms, locks the session, and returns to the unlock screen for
 * the chosen vault. Labels come from the authenticated catalog (post-unlock
 * only); the raw id appears solely as a tooltip, never as the name.
 */
export function VaultSelector({
  vaults,
  activeVaultId,
  vaultNames,
  onRequestSwitch,
}: {
  vaults: VaultSummary[]
  activeVaultId?: string
  /** Post-unlock vault labels by id. Missing ids render as "Active vault". */
  vaultNames?: Record<string, string>
  onRequestSwitch: (vaultId: string) => void
}) {
  const [open, setOpen] = useState(false)
  const labelFor = (id: string) => vaultNames?.[id] ?? (id === activeVaultId ? "Active vault" : "Vault")
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger
        render={
          <Button
            type="button"
            variant="ghost"
            aria-label={`${labelFor(activeVaultId ?? "")}, unlocked. Open vault switcher.`}
            title={activeVaultId ? `Vault ${activeVaultId} — unlocked. Switch vault` : "Switch vault"}
            className="relative h-auto w-full justify-between gap-2 rounded-md px-2 py-1.5 group-data-[collapsible=icon]:size-9 group-data-[collapsible=icon]:justify-center group-data-[collapsible=icon]:p-0"
          />
        }
      >
        <span className="flex min-w-0 items-center gap-2">
          <span className="flex size-4 shrink-0 items-center justify-center text-sidebar-foreground">
            <Vault className="size-4" aria-hidden="true" />
          </span>
          <span className="grid min-w-0 text-left leading-tight group-data-[collapsible=icon]:hidden">
            <span
              className="truncate text-xs font-medium"
              title={activeVaultId ?? undefined}
            >
              {activeVaultId ? labelFor(activeVaultId) : "No vault selected"}
            </span>
            <span className="flex items-center gap-1 text-xs text-muted-foreground">
              <ShieldCheck className="size-3" aria-hidden="true" /> Unlocked
            </span>
          </span>
        </span>
        <ChevronsUpDown
          className="size-3.5 shrink-0 text-muted-foreground group-data-[collapsible=icon]:hidden"
          aria-hidden="true"
        />
        {/* Icon rail legibility: the vault mark reads as identity; a small
            shield glyph (paired with the trigger title/aria-label above,
            never color alone) says the session is unlocked. */}
        <ShieldCheck
          aria-hidden="true"
          className={cn(
            "absolute top-1 right-1 hidden size-3 text-muted-foreground",
            "group-data-[collapsible=icon]:block",
          )}
        />
      </PopoverTrigger>
      <PopoverContent align="start" className="w-72 p-0">
        <Command>
          <CommandInput placeholder="Search vaults…" />
          <CommandList>
            <CommandEmpty>No vault found.</CommandEmpty>
            <CommandGroup heading="Vaults">
              {vaults.map((vault) => (
                <CommandItem
                  key={vault.id}
                  value={vault.id}
                  onSelect={() => {
                    setOpen(false)
                    if (vault.id !== activeVaultId) onRequestSwitch(vault.id)
                  }}
                >
                  <Vault className="size-4" aria-hidden="true" />
                  <span className="truncate text-xs" title={vault.id}>
                    {labelFor(vault.id)}
                  </span>
                  {vault.id === activeVaultId ? (
                    <Check className="ml-auto size-4" aria-hidden="true" />
                  ) : null}
                </CommandItem>
              ))}
            </CommandGroup>
          </CommandList>
        </Command>
        <p className="border-t px-3 py-2 text-xs text-muted-foreground">
          Switching vault locks this session and asks for the master passphrase again.
        </p>
      </PopoverContent>
    </Popover>
  )
}
