import { useMemo, useState } from "react"
import {
  Check,
  Copy,
  KeyRound,
  ListChecks,
  LockKeyhole,
  MoreHorizontal,
  Pencil,
  Plus,
  Search,
  Trash2,
  TriangleAlert,
} from "lucide-react"

import { Toolbar } from "@/components/layout/section"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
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

/**
 * Environment variables table.
 *
 * Values are always masked: the workspace never requests plaintext to fill a
 * cell. Sensitivity is the only additional value metadata shown, and a row
 * only carries a warning marker when validation actually reported a problem.
 */
export function VariableTable({
  variables,
  issues,
  selected,
  onSelectedChange,
  onAdd,
  onEdit,
  onRemove,
  onBulkRemove,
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
  disabled?: boolean
}) {
  const [query, setQuery] = useState("")
  const [selectionMode, setSelectionMode] = useState(false)
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const clipboardAvailable = typeof navigator !== "undefined" && Boolean(navigator.clipboard)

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
  const someSelected = filtered.some((variable) => selected.has(variable.id))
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

  async function copyName(variable: EnvironmentVariable) {
    if (!clipboardAvailable) return
    try {
      await navigator.clipboard.writeText(variable.name)
      setCopiedId(variable.id)
      window.setTimeout(() => setCopiedId((current) => (current === variable.id ? null : current)), 1200)
    } catch {
      setCopiedId(null)
    }
  }

  function exitSelection() {
    onSelectedChange(new Set())
    setSelectionMode(false)
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <Toolbar className="border-b-0">
        <div className="relative min-w-48 flex-1 sm:max-w-72">
          <Search
            className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            aria-label="Search variables"
            placeholder="Search variables…"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="pl-7 text-xs"
          />
        </div>
        <span className="text-xs text-muted-foreground">
          {filtered.length === variables.length
            ? `${variables.length} variable${variables.length === 1 ? "" : "s"}`
            : `${filtered.length} of ${variables.length}`}
        </span>
        <div className="flex-1" />
        {selectionMode ? (
          <>
            <span className="text-xs text-muted-foreground">{selected.size} selected</span>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              disabled={disabled || selectedVariables.length === 0}
              onClick={() => onBulkRemove(selectedVariables)}
            >
              <Trash2 /> Remove
            </Button>
            <Button type="button" variant="ghost" size="sm" onClick={exitSelection}>
              Done
            </Button>
          </>
        ) : (
          <>
            <Button type="button" variant="outline" size="sm" onClick={() => setSelectionMode(true)}>
              <ListChecks /> Select
            </Button>
            <Button type="button" size="sm" disabled={disabled} onClick={onAdd}>
              <Plus /> Variable
            </Button>
          </>
        )}
      </Toolbar>
      <div className="min-h-0 min-w-0 flex-1 overflow-x-clip overflow-y-auto">
        {variables.length === 0 ? (
          <Empty className="mx-3 my-3 lg:mx-4">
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
          <Empty className="mx-3 my-3 lg:mx-4">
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
                {selectionMode ? (
                  <TableHead className="w-8">
                    <Checkbox
                      aria-label="Select all visible variables"
                      checked={allSelected}
                      indeterminate={someSelected && !allSelected}
                      onCheckedChange={(checked) => toggleAll(checked === true)}
                    />
                  </TableHead>
                ) : null}
                <TableHead>Variable</TableHead>
                <TableHead className="w-28">Value</TableHead>
                <TableHead>Source</TableHead>
                <TableHead className="w-12 text-right">
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((variable) => {
                const variableIssues = issues.get(variable.name) ?? []
                const worst =
                  variableIssues.find((issue) => issue.severity === "error") ?? variableIssues[0]
                const issueLabel = worst
                  ? worst.code === "missing-credential"
                    ? "broken reference"
                    : worst.severity === "error"
                      ? "invalid"
                      : "warning"
                  : null
                return (
                  <TableRow
                    key={variable.id}
                    data-state={selected.has(variable.id) ? "selected" : undefined}
                  >
                    {selectionMode ? (
                      <TableCell>
                        <Checkbox
                          aria-label={`Select ${variable.name}`}
                          checked={selected.has(variable.id)}
                          onCheckedChange={(checked) => toggleOne(variable.id, checked === true)}
                        />
                      </TableCell>
                    ) : null}
                    <TableCell className="max-w-72">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <span className="min-w-0 truncate font-mono text-xs font-medium" title={variable.name}>{variable.name}</span>
                        {worst ? (
                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <TriangleAlert
                                  className={
                                    worst.severity === "error"
                                      ? "size-3.5 shrink-0 text-destructive"
                                      : "size-3.5 shrink-0 text-muted-foreground"
                                  }
                                  aria-label={worst.message}
                                />
                              }
                            />
                            <TooltipContent className="max-w-xs">{worst.message}</TooltipContent>
                          </Tooltip>
                        ) : null}
                        {issueLabel ? (
                          <span
                            className={
                              worst.severity === "error"
                                ? "shrink-0 text-xs font-medium text-destructive"
                                : "shrink-0 text-xs text-muted-foreground"
                            }
                          >
                            {issueLabel}
                          </span>
                        ) : null}
                      </div>
                      {variable.description ? (
                        <div className="max-w-64 truncate text-xs text-muted-foreground" title={variable.description}>
                          {variable.description}
                        </div>
                      ) : null}
                    </TableCell>
                    <TableCell>
                      <span className="flex items-center gap-1 font-mono text-xs text-muted-foreground">
                        {variable.sensitive ? (
                          <LockKeyhole className="size-3 shrink-0" aria-hidden="true" />
                        ) : null}
                        {variable.empty ? (
                          <span className="font-sans">Empty</span>
                        ) : (
                          <>
                            <span aria-hidden="true" className="">
                              ••••••
                            </span>
                            <span className="sr-only">
                              {variable.sensitive ? "Sensitive value, masked" : "Value, masked"}
                            </span>
                          </>
                        )}
                      </span>
                    </TableCell>
                    <TableCell className="max-w-56">
                      {variable.sourceKind === "credentialReference" ? (
                        <>
                          <span className="flex items-center gap-1 text-xs">
                            <KeyRound className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
                            Reference
                          </span>
                          <span
                            className="block truncate font-mono text-xs text-muted-foreground"
                            title={`${variable.fieldKey ?? "field"} · ${variable.credentialId ?? "credential"}`}
                          >
                            <span>{variable.fieldKey ?? "field"}</span>
                            <span aria-hidden="true"> · </span>
                            <span>{variable.credentialId ?? "credential"}</span>
                          </span>
                        </>
                      ) : (
                        <span className="flex items-center gap-1 text-xs text-muted-foreground">
                          Direct
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      <DropdownMenu>
                        <DropdownMenuTrigger
                          render={
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-xs"
                              aria-label={`Actions for ${variable.name}`}
                              disabled={disabled}
                            />
                          }
                        >
                          <MoreHorizontal />
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end" className="w-44">
                          <DropdownMenuItem onClick={() => onEdit(variable)}>
                            <Pencil /> Edit
                          </DropdownMenuItem>
                          {clipboardAvailable ? (
                            <DropdownMenuItem onClick={() => void copyName(variable)}>
                              {copiedId === variable.id ? <Check /> : <Copy />} Copy name
                            </DropdownMenuItem>
                          ) : null}
                          <DropdownMenuSeparator />
                          <DropdownMenuItem variant="destructive" onClick={() => onRemove(variable)}>
                            <Trash2 /> Remove
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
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
