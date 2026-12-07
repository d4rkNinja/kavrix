import { Activity, FileText, FolderKanban, KeyRound, LayoutDashboard, Lock, Plus, Settings2, ShieldCheck, StickyNote } from "lucide-react"

import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandShortcut,
} from "@/components/ui/command"

export type WorkspaceCommand =
  | "credentials-dashboard"
  | "credentials-all"
  | "notes"
  | "templates"
  | "projects-dashboard"
  | "projects-all"
  | "usage"
  | "security"
  | "settings"
  | "create-project"
  | "lock"

const navigation: { id: WorkspaceCommand; label: string; icon: typeof LayoutDashboard }[] = [
  { id: "credentials-dashboard", label: "Credentials dashboard", icon: LayoutDashboard },
  { id: "credentials-all", label: "All credentials", icon: KeyRound },
  { id: "notes", label: "Secure notes", icon: StickyNote },
  { id: "templates", label: "Credential templates", icon: FileText },
  { id: "projects-dashboard", label: "Projects dashboard", icon: LayoutDashboard },
  { id: "projects-all", label: "All projects", icon: FolderKanban },
  { id: "usage", label: "Usage", icon: Activity },
  { id: "security", label: "Security", icon: ShieldCheck },
  { id: "settings", label: "Settings", icon: Settings2 },
]

/** Global command palette. Every entry invokes a real shell navigation or action. */
export function WorkspaceCommandPalette({
  open,
  onOpenChange,
  onCommand,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onCommand: (command: WorkspaceCommand) => void
}) {
  function run(command: WorkspaceCommand) {
    onOpenChange(false)
    onCommand(command)
  }

  return (
    <CommandDialog
      open={open}
      onOpenChange={onOpenChange}
      title="Kavrix command palette"
      description="Navigate workspaces or run a shell action"
    >
      <CommandInput placeholder="Type a command or search…" aria-label="Command search" />
      <CommandList>
        <CommandEmpty>No matching command.</CommandEmpty>
        <CommandGroup heading="Navigate">
          {navigation.map(({ id, label, icon: Icon }) => (
            <CommandItem key={id} value={label} onSelect={() => run(id)}>
              <Icon aria-hidden="true" />
              {label}
            </CommandItem>
          ))}
        </CommandGroup>
        <CommandGroup heading="Actions">
          <CommandItem value="Create project" onSelect={() => run("create-project")}>
            <Plus aria-hidden="true" />
            Create project
          </CommandItem>
          <CommandItem value="Lock vault" onSelect={() => run("lock")}>
            <Lock aria-hidden="true" />
            Lock vault
            <CommandShortcut>immediate</CommandShortcut>
          </CommandItem>
        </CommandGroup>
      </CommandList>
    </CommandDialog>
  )
}
