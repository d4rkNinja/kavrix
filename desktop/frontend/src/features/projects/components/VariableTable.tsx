import { useEffect, useMemo, useState } from "react"
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Check,
  Copy,
  CopyPlus,
  ExternalLink,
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
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import type { CredentialService } from "@/features/credentials/service"
import { formatTimestamp } from "@/lib/format"
import type { EnvironmentVariable, ValidationIssue } from "../service"

type SourceFilter = "all" | "direct" | "credentialReference"
type SortKey = "name" | "source" | "flags" | "updated"
type SortDirection = "asc" | "desc"

/**
 * Environment variables table.
 *
 * Values are always masked: the workspace never requests plaintext to fill a
 * cell. Rows carry the variable name, masked/empty indicator, source with
 * the referenced credential name and field key, sensitivity/required
 * markers, and engine validation findings. Sorting and filtering are
 * presentation-only over metadata the engine already projects.
 */
export function VariableTable({
  variables,
  issues,
  selected,
  onSelectedChange,
  onAdd,
  onImport,
  onEdit,
  onDuplicate,
  onRemove,
  onBulkRemove,
  disabled,
  credentialService,
  credentialNames: providedCredentialNames,
  onOpenCredential,
}: {
  variables: EnvironmentVariable[]
  issues: Map<string, ValidationIssue[]>
  selected: ReadonlySet<string>
  onSelectedChange: (next: ReadonlySet<string>) => void
  onAdd: () => void
  /** Opens the authoritative .env import flow for this environment. */
  onImport?: () => void
  onEdit: (variable: EnvironmentVariable) => void
  onDuplicate?: (variable: EnvironmentVariable) => void
  onRemove: (variable: EnvironmentVariable) => void
  onBulkRemove: (variables: EnvironmentVariable[]) => void
  disabled?: boolean
  /** Optional metadata-only lookup for referenced credential names. */
  credentialService?: CredentialService
  /**
   * Externally resolved credential id → name map (metadata only). When
   * provided, it is authoritative for display and the internal lookup is
   * skipped; the screen resolves once and shares it with other surfaces.
   */
  credentialNames?: ReadonlyMap<string, string>
  /** Navigate to a referenced credential in the credentials workspace. */
  onOpenCredential?: (credentialId: string) => void
}) {
  const [query, setQuery] = useState("")
  const [selectionMode, setSelectionMode] = useState(false)
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>("all")
  const [requiredOnly, setRequiredOnly] = useState(false)
  const [sortKey, setSortKey] = useState<SortKey>("name")
  const [sortDirection, setSortDirection] = useState<SortDirection>("asc")
  const [credentialNames, setCredentialNames] = useState<Map<string, string>>(new Map())
  const clipboardAvailable = typeof navigator !== "undefined" && Boolean(navigator.clipboard)

  // Resolve referenced credential ids to human names (metadata only, one
  // batched list call per distinct id set). Unknown ids stay as ids.
  const referencedIds = useMemo(
    () =>
      [
        ...new Set(
          variables
            .filter((variable) => variable.sourceKind === "credentialReference" && variable.credentialId)
            .map((variable) => variable.credentialId as string),
        ),
      ].sort(),
    [variables],
  )

  useEffect(() => {
    if (providedCredentialNames || !credentialService || referencedIds.length === 0) return
    let cancelled = false
    const missing = referencedIds.filter((id) => !credentialNames.has(id))
    if (missing.length === 0) return
    void (async () => {
      try {
        const page = await credentialService.list({
          limit: 100,
          sort: "name",
          direction: "ascending",
        })
        if (cancelled) return
        setCredentialNames((current) => {
          const next = new Map(current)
          for (const credential of page.items) {
            if (missing.includes(credential.id)) next.set(credential.id, credential.name)
          }
          // Leave the rest unresolved: the row falls back to the id.
          return next
        })
      } catch {
        // Metadata lookup is best-effort; rows still show the stored id.
      }
    })()
    return () => {
      cancelled = true
    }
    // credentialNames intentionally excluded: missing set drives the fetch.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [credentialService, referencedIds, providedCredentialNames])

  // Provided (screen-resolved) names win; otherwise the internal lookup.
  const resolvedCredentialNames = providedCredentialNames ?? credentialNames

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    let rows = needle
      ? variables.filter((variable) => {
          const credentialName = variable.credentialId
            ? resolvedCredentialNames.get(variable.credentialId)
            : undefined
          return [
            variable.name,
            variable.description,
            variable.fieldKey,
            variable.credentialId,
            credentialName,
            variable.sourceKind,
          ]
            .filter((value): value is string => typeof value === "string")
            .some((value) => value.toLowerCase().includes(needle))
        })
      : [...variables]
    if (sourceFilter !== "all") {
      rows = rows.filter((variable) => variable.sourceKind === sourceFilter)
    }
    if (requiredOnly) rows = rows.filter((variable) => variable.required)
    const direction = sortDirection === "asc" ? 1 : -1
    const rank = (variable: EnvironmentVariable) => {
      switch (sortKey) {
        case "source":
          return variable.sourceKind === "credentialReference" ? 1 : 0
        case "flags":
          return (variable.sensitive ? 2 : 0) + (variable.required ? 1 : 0)
        case "updated":
          return variable.updatedAt
        default:
          return variable.name.toLowerCase()
      }
    }
    rows.sort((a, b) => {
      if (sortKey === "name" || sortKey === "updated") {
        const compared = String(rank(a)).localeCompare(String(rank(b)))
        return compared !== 0 ? compared * direction : a.name.localeCompare(b.name)
      }
      const compared = Number(rank(a)) - Number(rank(b))
      return compared !== 0 ? compared * direction : a.name.localeCompare(b.name)
    })
    return rows
  }, [variables, query, sourceFilter, requiredOnly, sortKey, sortDirection, resolvedCredentialNames])

  const allSelected = filtered.length > 0 && filtered.every((variable) => selected.has(variable.id))
  const someSelected = filtered.some((variable) => selected.has(variable.id))
  const selectedVariables = variables.filter((variable) => selected.has(variable.id))

  function clearFilters() {
    setQuery("")
    setSourceFilter("all")
    setRequiredOnly(false)
  }

  function toggleSort(key: SortKey) {
    if (sortKey === key) {
      setSortDirection((current) => (current === "asc" ? "desc" : "asc"))
    } else {
      setSortKey(key)
      setSortDirection("asc")
    }
  }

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

  function sortHeader(label: string, key: SortKey) {
    const active = sortKey === key
    return (
      <Button
        type="button"
        variant="ghost"
        size="xs"
        className="-ml-1 gap-1"
        aria-label={`Sort by ${label}${active ? `, ${sortDirection === "asc" ? "ascending" : "descending"}` : ""}`}
        onClick={() => toggleSort(key)}
      >
        {label}
        {active ? (
          sortDirection === "asc" ? (
            <ArrowUp aria-hidden="true" />
          ) : (
            <ArrowDown aria-hidden="true" />
          )
        ) : (
          <ArrowUpDown aria-hidden="true" className="opacity-50" />
        )}
      </Button>
    )
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <Toolbar className="border-b-0">
        <div className="relative min-w-0 flex-1 basis-48 sm:max-w-72">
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
        <Select
          value={sourceFilter}
          onValueChange={(value) => setSourceFilter((value as SourceFilter | undefined) ?? "all")}
        >
          <SelectTrigger aria-label="Filter by source" className="w-36 max-w-full min-w-0">
            <SelectValue>
              {sourceFilter === "all"
                ? "All sources"
                : sourceFilter === "direct"
                  ? "Direct values"
                  : "Credential references"}
            </SelectValue>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All sources</SelectItem>
            <SelectItem value="direct">Direct values</SelectItem>
            <SelectItem value="credentialReference">Credential references</SelectItem>
          </SelectContent>
        </Select>
        <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
          <Checkbox
            checked={requiredOnly}
            onCheckedChange={(checked) => setRequiredOnly(checked === true)}
          />
          Required only
        </label>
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
            <div className="flex flex-wrap justify-center gap-2">
              <Button type="button" size="sm" onClick={onAdd}>
                <Plus /> Add the first variable
              </Button>
              {onImport ? (
                <Button type="button" variant="outline" size="sm" onClick={onImport}>
                  Import .env
                </Button>
              ) : null}
            </div>
          </Empty>
        ) : filtered.length === 0 ? (
          <Empty className="mx-3 my-3 lg:mx-4">
            <EmptyHeader>
              <EmptyTitle>No variables match the current filters</EmptyTitle>
              <EmptyDescription>
                Clear the search and filters to see all {variables.length} variables again.
              </EmptyDescription>
            </EmptyHeader>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={clearFilters}
            >
              Clear search and filters
            </Button>
          </Empty>
        ) : (
          <Table stickyHeader>
            <TableHeader className="bg-card">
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
                <TableHead>{sortHeader("Variable", "name")}</TableHead>
                <TableHead className="w-36">Value state</TableHead>
                <TableHead>{sortHeader("Source", "source")}</TableHead>
                <TableHead className="w-28">{sortHeader("Flags", "flags")}</TableHead>
                <TableHead className="w-28">{sortHeader("Updated", "updated")}</TableHead>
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
                  ? worst.code === "missing-credential-reference" || worst.code === "missing-credential"
                    ? "broken reference"
                    : worst.code === "required-empty"
                      ? "required empty"
                      : worst.severity === "error"
                        ? "invalid"
                        : "warning"
                  : null
                const credentialName = variable.credentialId
                  ? (resolvedCredentialNames.get(variable.credentialId) ?? variable.credentialId)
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
                        {variable.sourceKind === "credentialReference" ? (
                          <span className="font-sans">Resolves at runtime</span>
                        ) : variable.empty ? (
                          <span className="font-sans">Empty</span>
                        ) : (
                          <>
                            <span aria-hidden="true">••••••</span>
                            <span className="sr-only">
                              {variable.sensitive ? "Sensitive write-only value, masked" : "Write-only value, masked"}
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
                            className="block truncate text-xs text-muted-foreground"
                            title={
                              credentialName
                                ? `${credentialName} · ${variable.fieldKey ?? "field"}`
                                : (variable.fieldKey ?? "field")
                            }
                          >
                            {onOpenCredential && variable.credentialId ? (
                              <button
                                type="button"
                                className="font-medium text-foreground underline-offset-2 hover:underline"
                                aria-label={`Open credential ${credentialName ?? "referenced credential"}`}
                                onClick={() => onOpenCredential(variable.credentialId as string)}
                              >
                                {credentialName ?? "Credential"}
                              </button>
                            ) : (
                              <span className="font-medium text-foreground">{credentialName ?? "Credential"}</span>
                            )}
                            <span aria-hidden="true"> · </span>
                            <span className="font-mono">{variable.fieldKey ?? "field"}</span>
                          </span>
                        </>
                      ) : (
                        <span className="flex items-center gap-1 text-xs text-muted-foreground">
                          Direct
                        </span>
                      )}
                    </TableCell>
                    <TableCell>
                      <span className="flex flex-wrap gap-1">
                        {variable.sensitive ? (
                          <span className="rounded-sm border px-1 py-px text-xs text-muted-foreground">
                            Sensitive
                          </span>
                        ) : null}
                        {variable.required ? (
                          <span className="rounded-sm border px-1 py-px text-xs text-muted-foreground">
                            Required
                          </span>
                        ) : null}
                        {!variable.sensitive && !variable.required ? (
                          <span className="text-xs text-muted-foreground">—</span>
                        ) : null}
                      </span>
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {formatTimestamp(variable.updatedAt)}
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
                          {onOpenCredential && variable.credentialId ? (
                            <DropdownMenuItem onClick={() => onOpenCredential(variable.credentialId as string)}>
                              <ExternalLink /> Open credential
                            </DropdownMenuItem>
                          ) : null}
                          {onDuplicate ? (
                            <DropdownMenuItem onClick={() => onDuplicate(variable)}>
                              <CopyPlus /> Duplicate
                            </DropdownMenuItem>
                          ) : null}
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
