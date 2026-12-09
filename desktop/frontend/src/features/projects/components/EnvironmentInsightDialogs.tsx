import { History, ShieldCheck, TriangleAlert } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import type { ValidationReport } from "../service"

/** Opaque non-secret revision anchors; no variable values are ever included. */
export function RevisionHistoryDialog({
  open,
  environmentName,
  history,
  onOpenChange,
}: {
  open: boolean
  environmentName: string
  history: string[]
  onOpenChange: (open: boolean) => void
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <History className="size-4" /> Revision history
          </DialogTitle>
          <DialogDescription>
            Bounded non-secret revision anchors for {environmentName}. Values are never part of this history.
          </DialogDescription>
        </DialogHeader>
        {history.length === 0 ? (
          <p className="text-sm text-muted-foreground">No revisions recorded yet.</p>
        ) : (
          <ol className="max-h-72 overflow-y-auto overflow-x-clip rounded-lg border font-mono text-xs">
            {history.map((revision, index) => (
              <li key={`${index}-${revision}`} className="flex items-center gap-2 border-b px-2 py-1.5 last:border-0">
                <span className="w-6 shrink-0 text-right text-muted-foreground">{index + 1}</span>
                <span className="min-w-0 flex-1 truncate">{revision}</span>
              </li>
            ))}
          </ol>
        )}
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function ValidationReportDialog({
  open,
  report,
  busy,
  onRun,
  onOpenChange,
}: {
  open: boolean
  report: ValidationReport | null
  busy: boolean
  onRun: () => void
  onOpenChange: (open: boolean) => void
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="xl" className="dialog-frame">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ShieldCheck className="size-4" /> Environment validation
          </DialogTitle>
          <DialogDescription>
            Server-side reference, name and policy validation. No variable value is read.
          </DialogDescription>
        </DialogHeader>
        <div className="dialog-scroll">
        {report ? (
          <div className="grid gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={report.valid ? "secondary" : "destructive"}>
                {report.valid ? "Valid" : "Invalid"}
              </Badge>
              <Badge variant="outline">{report.issues.length} issues</Badge>
              <span className="min-w-0 font-mono text-xs break-all text-muted-foreground">{report.environmentId}</span>
            </div>
            {report.issues.length === 0 ? (
              <p className="rounded-lg border p-3 text-sm text-muted-foreground">
                No issues were reported for this environment.
              </p>
            ) : (
              <ul className="grid gap-1.5">
                {report.issues.map((issue, index) => (
                  <li
                    key={`${index}-${issue.code}-${issue.variableName ?? ""}`}
                    className="flex items-start gap-2 rounded-lg border p-2 text-xs"
                  >
                    <TriangleAlert
                      className={issue.severity === "error" ? "mt-0.5 size-3.5 text-destructive" : "mt-0.5 size-3.5 text-muted-foreground"}
                    />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge variant={issue.severity === "error" ? "destructive" : "outline"}>
                          {issue.severity}
                        </Badge>
                        <span className="min-w-0 font-mono break-all">{issue.code}</span>
                        {issue.variableName ? (
                          <span className="min-w-0 font-mono break-all text-muted-foreground">{issue.variableName}</span>
                        ) : null}
                      </div>
                      <p className="mt-0.5 text-muted-foreground">{issue.message}</p>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        ) : (
          <p className="text-sm text-muted-foreground">
            {busy ? "Validating…" : "No validation has been run for this environment yet."}
          </p>
        )}
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            Close
          </Button>
          <Button type="button" disabled={busy} onClick={onRun}>
            {busy ? "Validating…" : "Run validation"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
