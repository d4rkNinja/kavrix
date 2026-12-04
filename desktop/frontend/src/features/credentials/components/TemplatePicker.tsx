import { useMemo, useState } from "react"
import { Search } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { ScrollArea } from "@/components/ui/scroll-area"
import { cn } from "@/lib/utils"
import type { CredentialTemplateMetadata } from "../contracts"

export function TemplatePicker({
  templates,
  selectedId,
  onSelect,
}: {
  templates: CredentialTemplateMetadata[]
  selectedId?: string
  onSelect: (templateId: string) => void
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
    <div className="grid gap-2">
      <div className="relative">
        <Search className="absolute left-2.5 top-2.5 size-4 text-muted-foreground" />
        <Input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Search templates"
          aria-label="Search templates"
          className="pl-8"
        />
      </div>
      <ScrollArea className="h-72">
        <div className="grid gap-3 pr-3">
          {grouped.length === 0 ? (
            <p className="py-6 text-center text-sm text-muted-foreground">
              No templates match.
            </p>
          ) : null}
          {grouped.map(([category, items]) => (
            <section key={category}>
              <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                {category}
              </h3>
              <ul className="grid gap-1">
                {items.map((template) => (
                  <li key={template.id}>
                    <button
                      type="button"
                      onClick={() => onSelect(template.id)}
                      aria-pressed={template.id === selectedId}
                      className={cn(
                        "flex w-full items-center justify-between gap-2 rounded-md border px-3 py-2 text-left transition-colors hover:bg-accent motion-reduce:transition-none",
                        template.id === selectedId && "border-primary bg-accent",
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
                      {template.customFieldsAllowed ? (
                        <Badge variant="outline">custom fields</Badge>
                      ) : null}
                    </button>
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
