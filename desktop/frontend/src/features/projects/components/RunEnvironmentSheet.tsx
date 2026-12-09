import { useEffect, useMemo, useState } from "react"
import { ChevronRight, Play, SquareTerminal } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import {
  CodeBlock,
  CodeBlockActions,
  CodeBlockContent,
  CodeBlockCopyButton,
  CodeBlockHeader,
  CodeBlockTitle,
} from "@/components/ui/code-block"
import { Button } from "@/components/ui/button"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"
import { Textarea } from "@/components/ui/textarea"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { sanitizeDisplayText } from "@/features/onboarding/contracts/validation"
import { cn } from "@/lib/utils"
import type { EnvironmentSummary, ProjectsService, RunResult } from "../service"
import { CommandPreview } from "./CommandPreview"
import { ExecutionReviewDialog } from "./ExecutionReviewDialog"
import { buildCommand, formatCommandLine, parseCommandLine } from "./command-line"
import { executionStatusVariant } from "@/lib/execution-status"

function argumentLines(text: string): string[] {
  return text
    .split("\n")
    // One exact argument per line: only the line terminator is removed,
    // never the operator's leading or trailing spaces.
    .map((line) => (line.endsWith("\r") ? line.slice(0, -1) : line))
    .filter((line) => line.trim().length > 0)
    .slice(0, 128)
}

/**
 * Focused execution workflow. Nothing here is permanently docked in the
 * project workspace: configuration opens on demand, advanced capabilities are
 * progressively disclosed, and the review step is a human confirmation that
 * never substitutes for Rust-side authorization.
 */
export function RunEnvironmentSheet({
  open,
  onOpenChange,
  service,
  project,
  environments,
  activeEnvironment,
  onExecuted,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  service: ProjectsService
  project: string
  environments: EnvironmentSummary[]
  activeEnvironment: EnvironmentSummary | null
  onExecuted: () => void
}) {
  const [selected, setSelected] = useState<string[]>([])
  const [commandText, setCommandText] = useState("")
  const [commandError, setCommandError] = useState<string | null>(null)
  const [executable, setExecutable] = useState("")
  const [argumentText, setArgumentText] = useState("")
  const [timeoutSeconds, setTimeoutSeconds] = useState("")
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [reviewOpen, setReviewOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<RunResult | null>(null)
  const [error, setError] = useState<string | null>(null)

  // A fresh session each time the sheet opens: no sticky executable, timeout,
  // or authorization from a previous run.
  useEffect(() => {
    if (!open) return
    setSelected(activeEnvironment ? [activeEnvironment.name] : [])
    setCommandText("")
    setCommandError(null)
    setExecutable("")
    setArgumentText("")
    setTimeoutSeconds("")
    setAdvancedOpen(false)
    setReviewOpen(false)
    setResult(null)
    setError(null)
    // Initialization is tied to opening the sheet; refreshing the active
    // environment while it is open must not discard the operator's input.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  const argumentsList = useMemo(() => argumentLines(argumentText), [argumentText])
  const parsedTimeout = timeoutSeconds.trim() ? Number(timeoutSeconds.trim()) : undefined
  const timeoutValid =
    parsedTimeout === undefined ||
    (Number.isSafeInteger(parsedTimeout) && parsedTimeout > 0 && parsedTimeout <= 86_400)
  const command = useMemo(
    () =>
      buildCommand({
        project,
        environments: selected,
        executable: executable || "<executable>",
        arguments: argumentsList,
      }),
    [project, selected, executable, argumentsList],
  )
  const canReview =
    executable.trim().length > 0 &&
    selected.length > 0 &&
    timeoutValid &&
    commandError === null &&
    !busy

  function updateStructured(nextExecutable: string, nextArguments: string[]) {
    setExecutable(nextExecutable)
    setArgumentText(nextArguments.join("\n"))
    setCommandText(formatCommandLine(nextExecutable, nextArguments))
    setCommandError(null)
  }

  function onCommandChange(value: string) {
    setCommandText(value)
    if (!value.trim()) {
      setCommandError(null)
      return
    }
    const parsed = parseCommandLine(value)
    if (parsed.ok) {
      setExecutable(parsed.executable)
      setArgumentText(parsed.arguments.join("\n"))
      setCommandError(null)
    } else {
      setCommandError(parsed.error)
    }
  }

  async function run() {
    setReviewOpen(false)
    setBusy(true)
    setError(null)
    setResult(null)
    try {
      const outcome = await service.run({
        project,
        environments: selected,
        executable: executable.trim(),
        arguments: argumentsList,
        confirmed: true,
        ...(parsedTimeout !== undefined ? { timeoutMs: parsedTimeout * 1000 } : {}),
      })
      setResult(outcome)
      onExecuted()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The command could not be executed.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 sm:max-w-xl">
        <SheetHeader className="border-b">
          <SheetTitle className="flex items-center gap-2">
            <SquareTerminal className="size-4" aria-hidden="true" /> Run Environment
          </SheetTitle>
          <SheetDescription className="truncate" title={`${project}${activeEnvironment ? ` / ${activeEnvironment.name}` : ""}`}>
            {project}
            {activeEnvironment ? ` / ${activeEnvironment.name}` : ""}
          </SheetDescription>
        </SheetHeader>
        <SheetBody className="grid gap-4">
          <div className="grid gap-1.5">
            <Label htmlFor="run-command">Command</Label>
            <Input
              id="run-command"
              placeholder="npm run start"
              className="font-mono text-sm"
              value={commandText}
              onChange={(event) => onCommandChange(event.target.value)}
              spellCheck={false}
              autoComplete="off"
              aria-invalid={commandError !== null}
              aria-describedby={commandError ? "run-command-error" : "run-command-hint"}
            />
            <p id="run-command-hint" className="text-xs text-muted-foreground">
              Parsed into an executable and an exact argument vector. Pipes, redirection, command
              substitution, and variable expansion are rejected because Kavrix never invokes a shell.
            </p>
            {commandError ? (
              <p id="run-command-error" role="alert" className="text-xs text-destructive">
                {commandError}
              </p>
            ) : null}
          </div>

          <div className="grid gap-1.5">
            <Label id="run-environments-label">Environments (in order)</Label>
            <ToggleGroup
              multiple
              value={selected}
              onValueChange={(values) => {
                // Keep press order: retained environments keep their
                // position, newly pressed ones append. The engine receives
                // this order.
                setSelected((current) => {
                  const kept = current.filter((name) => values.includes(name))
                  const added = values.filter((name) => !current.includes(name))
                  return [...kept, ...added]
                })
              }}
              variant="outline"
              size="sm"
              aria-labelledby="run-environments-label"
              className="flex flex-wrap gap-1"
            >
              {environments.map((environment) => {
                const order = selected.indexOf(environment.name)
                return (
                  <ToggleGroupItem
                    key={environment.id}
                    value={environment.name}
                    className="rounded-full text-xs"
                  >
                    {environment.name}
                    {order >= 0 && selected.length > 1 ? (
                      <span className="ml-1 tabular-nums text-muted-foreground">{order + 1}</span>
                    ) : null}
                  </ToggleGroupItem>
                )
              })}
            </ToggleGroup>
            {environments.length === 0 ? (
              <span className="text-xs text-muted-foreground">Create an environment first.</span>
            ) : null}
          </div>

          <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
            <CollapsibleTrigger
              variant="inline"
              render={<Button type="button" variant="ghost" size="sm" className="justify-start" />}
            >
              <ChevronRight
                className={cn("size-4 transition-transform", advancedOpen && "rotate-90")}
                aria-hidden="true"
              />
              Advanced options
            </CollapsibleTrigger>
            <CollapsibleContent className="grid gap-4 pt-3">
              <div className="grid gap-1.5">
                <Label htmlFor="run-executable">Executable</Label>
                <Input
                  id="run-executable"
                  placeholder="/bin/echo"
                  className="font-mono text-xs"
                  value={executable}
                  onChange={(event) => updateStructured(event.target.value, argumentsList)}
                  spellCheck={false}
                  autoComplete="off"
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="run-arguments">Arguments (one exact argument per line)</Label>
                <Textarea
                  id="run-arguments"
                  rows={3}
                  className="font-mono text-xs"
                  placeholder={"hello world\n--flag=value"}
                  value={argumentText}
                  onChange={(event) => {
                    const next = argumentLines(event.target.value)
                    setArgumentText(event.target.value)
                    setCommandText(formatCommandLine(executable, next))
                    setCommandError(null)
                  }}
                  spellCheck={false}
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="run-timeout">Timeout in seconds (optional)</Label>
                <Input
                  id="run-timeout"
                  inputMode="numeric"
                  placeholder="default"
                  aria-invalid={!timeoutValid}
                  aria-describedby={!timeoutValid ? "run-timeout-error" : "run-timeout-hint"}
                  value={timeoutSeconds}
                  onChange={(event) => setTimeoutSeconds(event.target.value.replace(/[^0-9]/g, ""))}
                />
                <p id="run-timeout-hint" className="text-xs text-muted-foreground">
                  Converted to milliseconds for the Rust engine.
                </p>
                {!timeoutValid ? (
                  <p id="run-timeout-error" className="text-xs text-destructive">
                    Enter a positive whole number of seconds.
                  </p>
                ) : null}
              </div>
            </CollapsibleContent>
          </Collapsible>

          <CommandPreview command={command} />

          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
          {result ? (
            <div className="grid gap-1.5 border-t pt-3 text-xs">
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge variant={executionStatusVariant(result.status)}>{result.status}</Badge>
                {result.exitCode !== undefined ? <Badge variant="outline">exit {result.exitCode}</Badge> : null}
                {result.durationMs !== undefined ? <Badge variant="outline">{result.durationMs} ms</Badge> : null}
                {result.timedOut ? <Badge variant="destructive">timed out</Badge> : null}
                {result.outputLimit ? <Badge variant="destructive">output limit</Badge> : null}
              </div>
              <span className="truncate font-mono text-xs text-muted-foreground" title={result.executionId}>{result.executionId}</span>
              {result.stdout ? (
                <CodeBlock size="sm">
                  <CodeBlockHeader className="py-2">
                    <CodeBlockTitle>stdout</CodeBlockTitle>
                    <CodeBlockActions>
                      <CodeBlockCopyButton value={sanitizeDisplayText(result.stdout, 8192)} />
                    </CodeBlockActions>
                  </CodeBlockHeader>
                  <CodeBlockContent wrap className="max-h-32">
                    {sanitizeDisplayText(result.stdout, 8192)}
                  </CodeBlockContent>
                </CodeBlock>
              ) : null}
              {result.stderr ? (
                <CodeBlock size="sm">
                  <CodeBlockHeader className="py-2">
                    <CodeBlockTitle>stderr</CodeBlockTitle>
                    <CodeBlockActions>
                      <CodeBlockCopyButton value={sanitizeDisplayText(result.stderr, 8192)} />
                    </CodeBlockActions>
                  </CodeBlockHeader>
                  <CodeBlockContent wrap className="max-h-32">
                    {sanitizeDisplayText(result.stderr, 8192)}
                  </CodeBlockContent>
                </CodeBlock>
              ) : null}
              <p className="text-xs text-muted-foreground">
                Delivery to the process is recorded; whether the application consumed the values is not
                observable from here.
              </p>
            </div>
          ) : null}

          <div className="flex items-center justify-end gap-2">
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              Close
            </Button>
            <Button type="button" disabled={!canReview} onClick={() => setReviewOpen(true)}>
              <Play /> {busy ? "Running…" : "Run Environment"}
            </Button>
          </div>
          {!canReview && !busy ? (
            <p className="text-right text-xs text-muted-foreground" role="status">
              {!executable.trim()
                ? "Enter an executable to run."
                : commandError
                  ? "Fix the command before running."
                  : selected.length === 0
                    ? "Select at least one environment."
                    : !timeoutValid
                      ? "Enter a valid timeout in seconds."
                      : "Complete the required fields to run."}
            </p>
          ) : null}
        </SheetBody>

        <ExecutionReviewDialog
          open={reviewOpen}
          onOpenChange={setReviewOpen}
          project={project}
          environments={selected}
          command={command}
          onConfirm={() => void run()}
        />
      </SheetContent>
    </Sheet>
  )
}
