import { useEffect, useMemo, useState } from "react"
import { ArrowLeftRight } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Label } from "@/components/ui/label"
import { formatTimestamp } from "@/lib/format"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import type { CompareEntry, CompareReport, EnvironmentSummary, ProjectsService } from "../service"

const KNOWN_STATES = new Set(["same", "changed", "left-only", "right-only"])

function stateLabel(entry: CompareEntry): string {
  // The engine emits exactly four states. An unknown state is contract
  // drift: show it plainly instead of implying a difference class.
  return KNOWN_STATES.has(entry.state) ? entry.state : "Unknown"
}

/**
 * Metadata-only environment comparison. The engine compares direct values
 * and reference identities without returning plaintext; this sheet renders
 * only its report, hides unchanged rows behind a filter, and never claims
 * secret equality beyond what the engine computed.
 */
export function CompareEnvironmentSheet({
  open,
  project,
  environment,
  environments,
  service,
  onOpenChange,
}: {
  open: boolean
  project: string
  environment: EnvironmentSummary | null
  environments: EnvironmentSummary[]
  service: ProjectsService
  onOpenChange: (open: boolean) => void
}) {
  const [other, setOther] = useState("")
  const [report, setReport] = useState<CompareReport | null>(null)
  const [showSame, setShowSame] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (open) {
      setOther("")
      setReport(null)
      setShowSame(false)
      setError(null)
    }
  }, [open])

  async function compare() {
    if (!environment || !other) return
    setBusy(true)
    setError(null)
    try {
      setReport(await service.compareEnvironments(project, environment.name, other))
      setShowSame(false)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The comparison failed.")
    } finally {
      setBusy(false)
    }
  }

  const candidates = environments.filter((item) => item.name !== environment?.name)

  const summary = useMemo(() => {
    if (!report) return null
    const counts = { same: 0, changed: 0, leftOnly: 0, rightOnly: 0, unknown: 0 }
    for (const entry of report.entries) {
      if (entry.state === "same") counts.same += 1
      else if (entry.state === "changed") counts.changed += 1
      else if (entry.state === "left-only") counts.leftOnly += 1
      else if (entry.state === "right-only") counts.rightOnly += 1
      else counts.unknown += 1
    }
    return counts
  }, [report])

  const visibleEntries = useMemo(() => {
    if (!report) return []
    return showSame
      ? report.entries
      : report.entries.filter((entry) => entry.state !== "same")
  }, [report, showSame])

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="w-full sm:max-w-xl">
        <SheetHeader>
          <SheetTitle className="flex items-center gap-2">
            <ArrowLeftRight className="size-4" /> Compare environments
          </SheetTitle>
          <SheetDescription>
            Metadata-only comparison of {environment?.name ?? "the selected environment"} against another
            environment in {project}. Secret values are never returned.
          </SheetDescription>
        </SheetHeader>
        <SheetBody>
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor="compare-other">Compare with</Label>
            <Select
              value={other}
              onValueChange={(value) => {
                setOther(value ?? "")
                setReport(null)
              }}
            >
              <SelectTrigger id="compare-other" className="w-full">
                <SelectValue placeholder="Choose an environment" />
              </SelectTrigger>
              <SelectContent>
                {candidates.map((item) => (
                  <SelectItem key={item.id} value={item.name}>
                    {item.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
          {report && summary ? (
            <div className="grid gap-2">
              <div className="flex flex-wrap gap-2 text-xs">
                <Badge variant="outline">{report.differences} differences</Badge>
                <Badge variant="outline">{report.entries.length} entries</Badge>
                <span className="text-muted-foreground">generated {formatTimestamp(report.generatedAt)}</span>
              </div>
              <p className="text-xs text-muted-foreground">
                {summary.same} same · {summary.changed} changed · {summary.leftOnly} only in{" "}
                {environment?.name ?? "left"} · {summary.rightOnly} only in {other}
                {summary.unknown > 0 ? ` · ${summary.unknown} unknown` : ""}
              </p>
              {summary.same > 0 ? (
                <label className="flex items-center gap-2 text-xs text-muted-foreground">
                  <Checkbox
                    checked={showSame}
                    onCheckedChange={(checked) => setShowSame(checked === true)}
                  />
                  Show unchanged variables
                </label>
              ) : null}
              {report.entries.length === 0 ? (
                <p className="rounded-lg border p-3 text-xs text-muted-foreground">
                  Neither environment has variables to compare.
                </p>
              ) : visibleEntries.length === 0 ? (
                <p className="rounded-lg border p-3 text-xs text-muted-foreground">
                  Every compared variable is the same in both environments.
                </p>
              ) : (
              <div className="rounded-lg border text-xs">
                <Table>
                  <TableHeader className="sticky top-0 bg-muted">
                    <TableRow>
                      <TableHead>Variable</TableHead>
                      <TableHead>State</TableHead>
                      <TableHead>Value changed</TableHead>
                      <TableHead>Sensitivity changed</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {visibleEntries.map((entry) => (
                      <TableRow key={entry.variableName}>
                        <TableCell className="font-mono">{entry.variableName}</TableCell>
                        <TableCell>
                          <Badge variant={entry.state === "same" ? "outline" : "secondary"}>
                            {stateLabel(entry)}
                          </Badge>
                        </TableCell>
                        <TableCell>{entry.valueChanged ? "yes" : "no"}</TableCell>
                        <TableCell>{entry.sensitivityChanged ? "yes" : "no"}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              )}
            </div>
          ) : null}
        </div>
        </SheetBody>
        <SheetFooter>
          <Button type="button" disabled={busy || !environment || !other} onClick={() => void compare()}>
            {busy ? "Comparing…" : "Compare"}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}
