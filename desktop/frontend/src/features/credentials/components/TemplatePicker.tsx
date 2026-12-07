import { useMemo, useState } from "react"
import { Search } from "lucide-react"

import { Button } from "@/components/ui/button"
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "@/components/ui/empty"
import { Input } from "@/components/ui/input"
import { ScrollArea } from "@/components/ui/scroll-area"
import { cn } from "@/lib/utils"
import type { CredentialTemplateMetadata } from "../contracts"

export function TemplatePicker({
  templates,
  selectedId,
  onSelect,
  className,
  appearance = "card",
}: {
  templates: CredentialTemplateMetadata[]
  selectedId?: string
  onSelect: (templateId: string) => void
  className?: string
  /** `plain` drops the per-row card border for use inside dialogs. */
  appearance?: "card" | "plain"
}) {
  const [query, setQuery] = useState("")
  const grouped = useMemo(() => {
    const lowered = query.trim().toLowerCase()
    const filtered = templates.filter(
      (template) =>
        lowered.length === 0 ||
        template.displayName.toLowerCase().includes(lowered) ||
        template.description.toLowerCase().includes(lowered) ||
        template.category.toLowerCase().includes(lowered),
    )
    const groups = new Map<string, CredentialTemplateMetadata[]>()
    for (const template of filtered) {
      const list = groups.get(template.category) ?? []
      list.push(template)
      groups.set(template.category, list)
    }
    return [...groups.entries()].sort(([a], [b]) => a.localeCompare(b))
  }, [templates, query])

  return (
    <div className={cn("flex min-h-0 min-w-0 flex-col gap-2", className)}>
      <div className="relative shrink-0">
        <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
        <Input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Search templates"
          aria-label="Search templates"
          className="pl-8"
        />
      </div>
      <ScrollArea className="min-h-0 min-w-0 flex-1">
        <div className="grid min-w-0 gap-3 pr-3">
          {grouped.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>No templates match</EmptyTitle>
                <EmptyDescription>
                  No template name, description, or category matches “{query.trim()}”.
                </EmptyDescription>
              </EmptyHeader>
              <EmptyContent>
                <Button type="button" variant="outline" size="sm" onClick={() => setQuery("")}>
                  Clear search
                </Button>
              </EmptyContent>
            </Empty>
          ) : null}
          {grouped.map(([category, items]) => (
            <section key={category} className="min-w-0">
              <h3 className="mb-1 text-xs font-medium text-muted-foreground">
                {category}
              </h3>
              <ul className="grid min-w-0 gap-1">
                {items.map((template) => (
                  <li key={template.id} className="min-w-0">
                    <Button
                      type="button"
                      variant={appearance === "plain" ? "ghost" : "outline"}
                      onClick={() => onSelect(template.id)}
                      aria-pressed={template.id === selectedId}
                      className={cn(
                        "h-auto w-full min-w-0 justify-start gap-2 px-3 py-2 text-left font-normal",
                        appearance === "plain" && "border-0",
                        template.id === selectedId && "bg-accent",
                      )}
                    >
                      <span className="min-w-0">
                        <span className="block truncate text-sm font-medium">
                          {template.displayName}
                        </span>
                        <span className="block truncate text-xs text-muted-foreground">
                          {template.description}
                        </span>
                      </span>
                    </Button>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>
      </ScrollArea>
    </div>
  )
}
