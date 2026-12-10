import { useState } from "react"
import { Bot, Copy, MoreHorizontal, Pencil, Plus, Search, Star, Trash2 } from "lucide-react"

import { Toolbar } from "@/components/layout/section"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { cn } from "@/lib/utils"
import type { EnvironmentSummary } from "../service"

export interface EnvironmentTabActions {
  onSelect: (environment: EnvironmentSummary) => void
  onCreate: () => void
  onRename: (environment: EnvironmentSummary) => void
  onClone: (environment: EnvironmentSummary) => void
  onRemove: (environment: EnvironmentSummary) => void
  onSetDefault: (environment: EnvironmentSummary) => void
  onAgentInstructions?: (environment: EnvironmentSummary) => void
}

/**
 * Dynamic environment tab strip. Tabs come from the backend list; every action
 * (select/create/rename/clone/remove/default) is wired to a real handler, and
 * long lists get an overflow search instead of silently hiding entries.
 */
export function EnvironmentTabs({
  environments,
  activeId,
  actions,
  disabled,
}: {
  environments: EnvironmentSummary[]
  activeId?: string
  actions: EnvironmentTabActions
  disabled?: boolean
}) {
  const [overflowQuery, setOverflowQuery] = useState("")
  const overflowing = environments.length > 5
  const filtered = environments.filter((environment) =>
    environment.name.toLowerCase().includes(overflowQuery.trim().toLowerCase()),
  )

  function menu(environment: EnvironmentSummary) {
    return (
      <DropdownMenu>
        <DropdownMenuTrigger
          render={
            <Button
              type="button"
              variant="ghost"
              size="icon-xs"
              aria-label={`Actions for ${environment.name}`}
              disabled={disabled}
            />
          }
        >
          <MoreHorizontal />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-48">
          <DropdownMenuLabel className="truncate">{environment.name}</DropdownMenuLabel>
          <DropdownMenuItem onClick={() => actions.onRename(environment)}>
            <Pencil /> Rename
          </DropdownMenuItem>
          <DropdownMenuItem onClick={() => actions.onClone(environment)}>
            <Copy /> Clone
          </DropdownMenuItem>
          <DropdownMenuItem
            disabled={environment.isDefault}
            onClick={() => actions.onSetDefault(environment)}
          >
            <Star /> {environment.isDefault ? "Default environment" : "Set as default"}
          </DropdownMenuItem>
          {actions.onAgentInstructions ? (
            <DropdownMenuItem onClick={() => actions.onAgentInstructions?.(environment)}>
              <Bot /> Copy agent instructions
            </DropdownMenuItem>
          ) : null}
          <DropdownMenuSeparator />
          <DropdownMenuItem variant="destructive" onClick={() => actions.onRemove(environment)}>
            <Trash2 /> Remove
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    )
  }

  return (
    <Toolbar className="gap-1">
      <Tabs
        value={activeId ?? ""}
        onValueChange={(value) => {
          const environment = environments.find((item) => item.id === value)
          if (environment) actions.onSelect(environment)
        }}
        className="min-w-0 flex-1 gap-0"
      >
        <TabsList
          aria-label="Environments"
          className="min-w-0 flex-1 justify-start gap-1 overflow-x-auto bg-transparent p-0"
        >
          {environments.map((environment) => {
            const active = environment.id === activeId
            return (
              <div
                key={environment.id}
                className={cn(
                  "flex shrink-0 items-center rounded-md border text-sm transition-colors motion-reduce:transition-none",
                  active
                    ? "border-border bg-secondary text-secondary-foreground"
                    : "border-transparent text-muted-foreground",
                )}
              >
                <TabsTrigger
                  value={environment.id}
                  aria-controls={active ? "environment-panel" : undefined}
                  id={`environment-tab-${environment.id}`}
                  className="flex-none gap-1.5 rounded-l-lg py-1.5 pr-1 pl-2.5"
                >
                  {environment.isDefault ? (
                    <Star
                      className="size-3 shrink-0 fill-current text-muted-foreground"
                      aria-label="Default environment"
                    />
                  ) : null}
                  <span className="max-w-40 truncate">{environment.name}</span>
                </TabsTrigger>
                {menu(environment)}
              </div>
            )
          })}
          {environments.length === 0 ? (
            <span className="px-2 text-xs text-muted-foreground">No environments yet.</span>
          ) : null}
        </TabsList>
      </Tabs>
      {overflowing ? (
        <Popover>
          <PopoverTrigger render={<Button type="button" variant="ghost" size="icon-sm" aria-label="Search environments" />}>
            <Search />
          </PopoverTrigger>
          <PopoverContent align="end" className="w-64 p-2">
            <Input
              aria-label="Search environments"
              placeholder="Search environments…"
              value={overflowQuery}
              onChange={(event) => setOverflowQuery(event.target.value)}
            />
            <div className="grid max-h-64 gap-0.5 overflow-x-clip overflow-y-auto">
              {filtered.map((environment) => (
                <div key={environment.id} className="flex items-center gap-1">
                  <Button
                    type="button"
                    variant={environment.id === activeId ? "secondary" : "ghost"}
                    size="sm"
                    className="min-w-0 flex-1 justify-start"
                    onClick={() => actions.onSelect(environment)}
                  >
                    <span className="truncate">{environment.name}</span>
                    {environment.isDefault ? <Star className="ml-auto size-3 fill-current" /> : null}
                  </Button>
                  {menu(environment)}
                </div>
              ))}
              {filtered.length === 0 ? (
                <p className="px-2 py-3 text-xs text-muted-foreground">No matching environment.</p>
              ) : null}
            </div>
          </PopoverContent>
        </Popover>
      ) : null}
      <Button type="button" variant="ghost" size="sm" disabled={disabled} onClick={actions.onCreate}>
        <Plus /> Environment
      </Button>
    </Toolbar>
  )
}
