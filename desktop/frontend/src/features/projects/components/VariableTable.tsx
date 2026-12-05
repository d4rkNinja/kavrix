import { useMemo, useState } from "react"
import { KeyRound, LockKeyhole, Pencil, Plus, Search, Trash2, TriangleAlert } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { Input } from "@/components/ui/input"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import type { EnvironmentVariable, ValidationIssue } from "../service"

export function VariableTable({
  variables,
  issues,
  selected,
  onSelectedChange,
  onAdd,
  onEdit,
  onRemove,
  onBulkRemove,
  validated,
  disabled,
}: {
  variables: EnvironmentVariable[]
  issues: Map<string, ValidationIssue[]>
  selected: ReadonlySet<string>
  onSelectedChange: (next: ReadonlySet<string>) => void
  onAdd: () => void
  onEdit: (variable: EnvironmentVariable) => void
  onRemove: (variable: EnvironmentVariable) => void
  onBulkRemove: (variables: EnvironmentVariable[]) => void
  /** Whether a validation report exists for this environment. */
  validated?: boolean
  disabled?: boolean
}) {
  const [query, setQuery] = useState("")
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    if (!needle) return variables
    return variables.filter((variable) =>
      [variable.name, variable.description, variable.fieldKey, variable.credentialId, variable.sourceKind]
        .filter((value): value is string => typeof value === "string")
        .some((value) => value.toLowerCase().includes(needle)),
    )
  }, [variables, query])
  const allSelected = filtered.length > 0 && filtered.every((variable) => selected.has(variable.id))
  const selectedVariables = variables.filter((variable) => selected.has(variable.id))

  function toggleAll(checked: boolean) {
    const next = new Set(selected)
    for (const variable of filtered) {
      if (checked) next.add(variable.id)
      else next.delete(variable.id)
    }
    onSelectedChange(next)
  }

  function toggleOne(id: string, checked: boolean) {
    const next = new Set(selected)
    if (checked) next.add(id)
    else next.delete(id)
    onSelectedChange(next)
  }

  return (
    <div className="flex min-h-0 flex-col">
      <div className="flex flex-wrap items-center gap-2 px-3 py-2">
        <div className="relative min-w-48 flex-1 sm:max-w-72">
          <Search className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            aria-label="Search variables"
            placeholder="Search variables…"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="h-7 pl-7 text-xs"
          />
        </div>
        <span className="text-xs text-muted-foreground">
          {filtered.length === variables.length
            ? `${variables.length} variables`
            : `${filtered.length} of ${variables.length}`}
        </span>
        <div className="flex-1" />
        {selectedVariables.length > 0 ? (
          <>
            <Button type="button" variant="destructive" size="sm" disabled={disabled} onClick={() => onBulkRemove(selectedVariables)}>
              <Trash2 /> Remove {selectedVariables.length} selected
            </Button>
            <Button type="button" variant="ghost" size="sm" onClick={() => onSelectedChange(new Set())}>
              Clear
            </Button>
          </>
        ) : null}
        <Button type="button" size="sm" disabled={disabled} onClick={onAdd}>
          <Plus /> Variable
        </Button>
      </div>
      <div className="min-h-0 flex-1 overflow-auto max-xl:overflow-visible">
        {variables.length === 0 ? (
          <Empty className="m-3">
            <EmptyHeader>
              <EmptyTitle>No variables in this environment</EmptyTitle>
              <EmptyDescription>
                Add a direct encrypted value or a reference to an existing credential field.
              </EmptyDescription>
            </EmptyHeader>
            <Button type="button" size="sm" onClick={onAdd}>
              <Plus /> Add the first variable
            </Button>
          </Empty>
        ) : filtered.length === 0 ? (
          <Empty className="m-3">
            <EmptyHeader>
              <EmptyTitle>No variables match the search</EmptyTitle>
              <EmptyDescription>Clear the search to see all {variables.length} variables again.</EmptyDescription>
            </EmptyHeader>
            <Button type="button" variant="outline" size="sm" onClick={() => setQuery("")}>
              Clear search
            </Button>
          </Empty>
        ) : (
          <Table>
            <TableHeader className="sticky top-0 z-1 bg-background">
              <TableRow>
                <TableHead className="w-8">
                  <Checkbox
                    aria-label="Select all visible variables"
                    checked={allSelected}
                    onCheckedChange={(checked) => toggleAll(checked === true)}
                  />
                </TableHead>
                <TableHead>Name</TableHead>
                <TableHead className="hidden 2xl:table-cell">Source</TableHead>
                <TableHead className="hidden md:table-cell">Flags</TableHead>
                {validated ? <TableHead className="hidden md:table-cell">Status</TableHead> : null}
                <TableHead className="w-20 text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((variable) => {
                const variableIssues = issues.get(variable.name) ?? []
                const worst = variableIssues.find((issue) => issue.severity === "error") ?? variableIssues[0]
                return (
                  <TableRow key={variable.id} data-state={selected.has(variable.id) ? "selected" : undefined}>
                    <TableCell>
                      <Checkbox
                        aria-label={`Select ${variable.name}`}
                        checked={selected.has(variable.id)}
                        onCheckedChange={(checked) => toggleOne(variable.id, checked === true)}
                      />
                    </TableCell>
                    <TableCell>
                      <div className="font-mono text-xs font-medium">{variable.name}</div>
                      {variable.description ? (
                        <div className="max-w-64 truncate text-xs text-muted-foreground">{variable.description}</div>
                      ) : null}
                      <div className="mt-0.5 flex items-center gap-1.5 md:hidden">
                        {variable.sensitive ? (
                          <span className="flex items-center gap-0.5 text-xs text-muted-foreground" title="Sensitive value">
                            <LockKeyhole className="size-3" aria-hidden="true" />
                            <span className="sr-only">Sensitive</span>
                          </span>
                        ) : null}
                        {variable.required ? (
                          <span className="text-xs text-muted-foreground" title="Required">required</span>
                        ) : null}
                        {worst ? (
                          <TriangleAlert
                            className={worst.severity === "error" ? "size-3 text-destructive" : "size-3 text-muted-foreground"}
                            aria-label={worst.message}
                          />
                        ) : null}
                      </div>
                    </TableCell>
                    <TableCell className="hidden max-w-44 2xl:table-cell">
                      {variable.sourceKind === "credentialReference" ? (
                        <span className="flex min-w-0 items-center gap-1 text-xs">
                          <KeyRound className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
                          <span className="truncate font-mono">{variable.fieldKey ?? "field"}</span>
                          <span className="max-w-28 truncate text-muted-foreground">
                            {variable.credentialId}
                          </span>
                        </span>
                      ) : (
                        <span className="flex min-w-0 items-center gap-1 text-xs text-muted-foreground">
                          <LockKeyhole className="size-3.5 shrink-0" aria-hidden="true" />
                          <span className="truncate">
                            {variable.empty ? "Direct value (empty)" : "Direct encrypted value"}
                          </span>
                          {variable.empty ? null : <span aria-hidden="true" className="font-mono tracking-widest">••••••</span>}
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="hidden md:table-cell">
                      <div className="flex flex-wrap gap-1">
                        {variable.sensitive ? (
                          <Badge variant="secondary">{variable.sourceKind === "credentialReference" ? "inherited policy" : "sensitive"}</Badge>
                        ) : null}
                        {variable.required ? <Badge variant="outline">required</Badge> : null}
                      </div>
                    </TableCell>
                    {validated ? (
                      <TableCell className="hidden md:table-cell">
                        {worst ? (
                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <Badge variant={worst.severity === "error" ? "destructive" : "outline"} className="gap-1" />
                              }
                            >
                              <TriangleAlert className="size-3" />
                              {worst.severity === "error" ? "broken reference" : "warning"}
                            </TooltipTrigger>
                            <TooltipContent>{worst.message}</TooltipContent>
                          </Tooltip>
                        ) : (
                          <span className="text-xs text-muted-foreground">ok</span>
                        )}
                      </TableCell>
                    ) : null}
                    <TableCell className="text-right">
                      <Button type="button" variant="ghost" size="icon-xs" aria-label={`Edit ${variable.name}`} disabled={disabled} onClick={() => onEdit(variable)}>
                        <Pencil />
                      </Button>
                      <Button type="button" variant="ghost" size="icon-xs" aria-label={`Remove ${variable.name}`} disabled={disabled} onClick={() => onRemove(variable)}>
                        <Trash2 />
                      </Button>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        )}
      </div>
    </div>
  )
}
