import { useEffect, useState } from "react"
import { ArrowLeftRight } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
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
import type { CompareReport, EnvironmentSummary, ProjectsService } from "../service"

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
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (open) {
      setOther("")
      setReport(null)
      setError(null)
    }
  }, [open])

  async function compare() {
    if (!environment || !other) return
    setBusy(true)
    setError(null)
    try {
      setReport(await service.compareEnvironments(project, environment.name, other))
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The comparison failed.")
    } finally {
      setBusy(false)
    }
  }

  const candidates = environments.filter((item) => item.name !== environment?.name)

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
          {report ? (
            <div className="grid gap-2">
              <div className="flex flex-wrap gap-2 text-xs">
                <Badge variant="outline">{report.differences} differences</Badge>
                <Badge variant="outline">{report.entries.length} entries</Badge>
                <span className="text-muted-foreground">generated {formatTimestamp(report.generatedAt)}</span>
              </div>
              {report.entries.length === 0 ? (
                <p className="rounded-lg border p-3 text-xs text-muted-foreground">
                  Neither environment has variables to compare.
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
                    {report.entries.map((entry) => (
                      <TableRow key={entry.variableName}>
                        <TableCell className="font-mono">{entry.variableName}</TableCell>
                        <TableCell>
                          <Badge variant={entry.state === "same" ? "outline" : "secondary"}>{entry.state}</Badge>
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
