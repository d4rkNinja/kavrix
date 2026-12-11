import { useCallback, useEffect, useState } from "react"
import { ArrowUpRight, RefreshCw, ScrollText } from "lucide-react"

import { DetailItem, DetailList } from "@/components/layout/section"
import { formatTimestamp } from "@/lib/format"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { SegmentedProgress } from "@/components/matrix/matrix"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"
import type { ExecutionDetails, ProjectsService } from "../service"
import { executionStatusVariant, recordedOutcomeVariant } from "@/lib/execution-status"

/**
 * Execution detail with the real stored timeline. Every field comes from the
 * typed usage response; no placeholder events or synthetic durations exist.
 */
export function ExecutionDetailSheet({
  executionId,
  service,
  onOpenChange,
  onOpenProject,
}: {
  executionId: string | null
  service: ProjectsService
  onOpenChange: (open: boolean) => void
  /** Navigates to the project that owns this execution. */
  onOpenProject?: (projectName: string) => void
}) {
  const [details, setDetails] = useState<ExecutionDetails | null>(null)
  const [loading, setLoading] = useState(false)
  const [tracing, setTracing] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(
    async (mode: "detail" | "trace" = "detail") => {
      if (!executionId) return
      if (mode === "trace") setTracing(true)
      else setLoading(true)
      setError(null)
      try {
        const result =
          mode === "trace"
            ? await service.getExecutionTrace(executionId)
            : await service.getExecution(executionId)
        setDetails(result)
      } catch (cause) {
        setError(cause instanceof Error ? cause.message : "The execution could not be loaded.")
      } finally {
        setLoading(false)
        setTracing(false)
      }
    },
    [executionId, service],
  )

  useEffect(() => {
    if (executionId) {
      setDetails(null)
      void load()
    }
  }, [executionId, load])

  const timeline = details ? details.timeline.slice().sort((left, right) => left.sequence - right.sequence) : []
  const execution = details?.execution

  return (
    <Sheet open={executionId !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="w-full sm:max-w-2xl">
        <SheetHeader>
          <SheetTitle className="flex items-center gap-2">
            <ScrollText className="size-4" /> Execution detail
          </SheetTitle>
          <SheetDescription title={executionId ?? undefined} className="truncate font-mono">{executionId}</SheetDescription>
        </SheetHeader>
        <SheetBody className="grid gap-4">
          {loading ? (
            <div className="grid gap-2" aria-busy="true">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-20 w-full" />
              <Skeleton className="h-10 w-2/3" />
            </div>
          ) : error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : execution ? (
            <>
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge variant={executionStatusVariant(execution.status)}>{execution.status}</Badge>
                {execution.exitCode !== undefined ? <Badge variant="outline">exit {execution.exitCode}</Badge> : null}
                {execution.durationMs !== undefined ? <Badge variant="outline">{execution.durationMs} ms</Badge> : null}
                {execution.failureClassification ? <Badge variant="destructive">{execution.failureClassification}</Badge> : null}
                {execution.terminationReason ? <Badge variant="outline">terminated: {execution.terminationReason}</Badge> : null}
                {execution.cleanupOutcome ? <Badge variant="outline">cleanup: {execution.cleanupOutcome}</Badge> : null}
              </div>
              <section className="grid gap-2 rounded-lg border p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-xs font-medium">Variable delivery</h4>
                  <span className="font-technical text-xs text-muted-foreground">
                    {execution.deliveredVariableCount} of {execution.authorizedVariableCount} authorized
                  </span>
                </div>
                {execution.authorizedVariableCount > 0 ? (
                  <SegmentedProgress
                    filled={Math.round(
                      (execution.deliveredVariableCount / execution.authorizedVariableCount) * 16,
                    )}
                    total={16}
                    label={`${execution.deliveredVariableCount} of ${execution.authorizedVariableCount} authorized variables delivered`}
                  />
                ) : (
                  <p className="text-xs text-muted-foreground">
                    No variables were authorized for this execution.
                  </p>
                )}
              </section>
              <div className="rounded-lg border p-3">
                <DetailList columns={3}>
                  <DetailItem
                    label="Project"
                    value={(
                      <span className="flex min-w-0 items-center gap-1">
                        <span title={execution.projectName} className="truncate">{execution.projectName}</span>
                        {onOpenProject ? (
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-xs"
                            aria-label={`Open project ${execution.projectName}`}
                            onClick={() => onOpenProject(execution.projectName)}
                          >
                            <ArrowUpRight />
                          </Button>
                        ) : null}
                      </span>
                    )}
                  />
                  <DetailItem label="Environments" value={execution.environmentNames.join(", ") || "—"} />
                  <DetailItem mono label="Executable" value={execution.executable} />
                  <DetailItem mono label="Requested" value={formatTimestamp(execution.requestedAt)} />
                  <DetailItem mono label="Completed" value={formatTimestamp(execution.completedAt)} />
                  <DetailItem mono label="Runner pid" value={execution.runnerProcessId ?? "—"} />
                  <DetailItem mono label="Child pid" value={execution.processId ?? "—"} />
                  <DetailItem mono label="Authorized vars" value={execution.authorizedVariableCount} />
                  <DetailItem mono label="Delivered vars" value={execution.deliveredVariableCount} />
                </DetailList>
              </div>
              <section className="grid gap-1">
                <h4 className="text-xs font-medium">Execution context</h4>
                <div className="rounded-lg border p-3">
                  <DetailList columns={2}>
                    <DetailItem label="Status" value={execution.status} />
                    <DetailItem label="Started" value={execution.startedAt ? formatTimestamp(execution.startedAt) : "—"} />
                    <DetailItem label="Duration" value={execution.durationMs !== undefined ? `${execution.durationMs} ms` : "—"} />
                    <DetailItem label="Exit code" value={execution.exitCode ?? "—"} />
                    <DetailItem mono label="Correlation id" value={execution.correlationId ?? "—"} />
                    <DetailItem mono label="Request source" value={execution.requestSource ?? "—"} />
                    <DetailItem mono label="Profile" value={execution.profileId ?? "—"} />
                    <DetailItem label="Agent" value={execution.agentId ?? "Not recorded"} />
                    <DetailItem
                      label="Run configuration"
                      value={execution.runConfigurationId ? (
                        <span title={execution.runConfigurationId} className="font-mono text-xs">
                          {execution.runConfigurationName ?? execution.runConfigurationId}
                        </span>
                      ) : (
                        "Ad-hoc"
                      )}
                    />
                    <DetailItem label="Conflict strategy" value={execution.conflictStrategy ?? "—"} />
                    <DetailItem
                      label="Overridden variables"
                      value={
                        execution.overriddenVariableCount !== undefined
                          ? `${execution.overriddenVariableCount} overridden`
                          : "—"
                      }
                    />
                    <DetailItem
                      label="Failure classification"
                      value={execution.failureClassification ?? "—"}
                    />
                  </DetailList>
                </div>
                <p className="text-xs text-muted-foreground">
                  The working directory below is the authorized directory recorded for this run.
                  Profile is shown as the recorded correlation identity only when the engine stored
                  one; it is not a credential and grants nothing.
                </p>
              </section>
              <section className="grid gap-1">
                <h4 className="text-xs font-medium">Arguments (exact argv)</h4>
                <pre className="max-h-24 overflow-auto rounded-lg bg-muted p-2 font-mono text-xs break-all whitespace-pre-wrap">
                  {execution.arguments.length === 0 ? "(none)" : execution.arguments.join("\n")}
                </pre>
                <h4 className="text-xs font-medium">Working directory</h4>
                <p title={execution.workingDirectory || undefined} className="truncate font-mono text-xs text-muted-foreground">{execution.workingDirectory || "—"}</p>
              </section>
              <section className="grid gap-1">
                <h4 className="text-xs font-medium">Environment bindings</h4>
                <ul className="grid gap-1 text-xs">
                  {execution.environmentIds.map((id, index) => (
                    <li key={id} className="flex items-center gap-2 rounded border px-2 py-1">
                      <span title={id} className="truncate font-mono">{id}</span>
                      <Badge variant="outline" className="ml-auto">rev {execution.environmentRevisions[index] ?? "?"}</Badge>
                    </li>
                  ))}
                  {execution.environmentIds.length === 0 ? <li className="text-muted-foreground">No environment bindings recorded.</li> : null}
                </ul>
              </section>
              <section className="grid gap-1">
                <h4 className="text-xs font-medium">Secret injection</h4>
                <p className="text-xs text-muted-foreground">
                  Credential references delivered to this process (identities only — values are
                  never stored or shown).
                </p>
                <ul className="grid gap-1 text-xs">
                  {execution.credentialReferences.map((reference) => (
                    <li key={`${reference.credentialId}-${reference.fieldKey}`} className="flex min-w-0 items-center gap-2 rounded border px-2 py-1">
                      <span title={reference.credentialId} className="truncate font-mono">{reference.credentialId}</span>
                      <span className="font-mono text-muted-foreground">{reference.fieldKey}</span>
                      <Badge variant="outline" className="ml-auto shrink-0">rev {reference.credentialRevision}</Badge>
                    </li>
                  ))}
                  {execution.credentialReferences.length === 0 ? <li className="text-muted-foreground">No credential references recorded.</li> : null}
                </ul>
              </section>
              <section className="grid gap-1">
                <h4 className="text-xs font-medium">Policy evaluation</h4>
                <p className="rounded-lg border p-3 text-xs text-muted-foreground">
                  Authorization ran inside the engine before this execution was permitted. A
                  per-decision policy trace is not stored on execution records — the recorded
                  status ({execution.status}) and failure classification are the evidence available.
                  Attempts rejected before a durable execution context exists are not persisted,
                  so their absence here is not proof that nothing was denied.
                </p>
              </section>
              <section className="grid gap-1">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-medium">Timeline ({timeline.length})</h4>
                  <Button type="button" variant="ghost" size="xs" disabled={tracing} onClick={() => void load("trace")}>
                    <RefreshCw className={tracing ? "animate-spin motion-reduce:animate-none" : undefined} /> Reload trace
                  </Button>
                </div>
                {timeline.length === 0 ? (
                  <p className="rounded border p-2 text-xs text-muted-foreground">No timeline events stored for this execution.</p>
                ) : (
                  <ol className="grid gap-1.5">
                    {timeline.map((event) => (
                      <li key={event.id} className="rounded-lg border p-2 text-xs">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="flex size-5 items-center justify-center rounded-full bg-muted font-mono text-xs">
                            {event.sequence}
                          </span>
                          <span className="font-medium">{event.eventType}</span>
                          <Badge variant={recordedOutcomeVariant(event.status)}>{event.status}</Badge>
                          <span className="ml-auto text-xs text-muted-foreground">{formatTimestamp(event.timestamp)}</span>
                        </div>
                        <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-xs text-muted-foreground">
                          <span>resource: {event.resourceType}</span>
                          {event.resourceId ? <span>id: {event.resourceId}</span> : null}
                          {event.projectId ? <span>project: {event.projectId}</span> : null}
                          {event.environmentId ? <span>env: {event.environmentId}</span> : null}
                          {event.credentialId ? <span>credential: {event.credentialId}</span> : null}
                          {event.agentId ? <span>agent: {event.agentId}</span> : null}
                        </div>
                        {event.metadata !== undefined ? (
                          <pre className="mt-1 max-h-24 overflow-auto rounded bg-muted p-1.5 font-mono text-xs break-all whitespace-pre-wrap">
                            {JSON.stringify(event.metadata, null, 2)}
                          </pre>
                        ) : null}
                      </li>
                    ))}
                  </ol>
                )}
              </section>
            </>
          ) : null}
        </SheetBody>
        <SheetFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            Close
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}
