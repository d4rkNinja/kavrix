import { useEffect, useMemo, useState } from "react"
import { Check, Copy, Play, SquareTerminal } from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { sanitizeDisplayText } from "@/features/onboarding/contracts/validation"
import type { EnvironmentSummary, ProjectsService, RunResult } from "../service"
import { executionStatusVariant } from "./execution-status"

/** Display-only POSIX quoting. Execution always uses an argv array, never a shell. */
export function quoteArgument(value: string): string {
  if (value.length > 0 && /^[A-Za-z0-9_./:=@%+-]+$/.test(value)) return value
  return `'${value.replaceAll("'", `'\\''`)}'`
}

export function buildCommand(input: {
  project: string
  environments: string[]
  executable: string
  arguments: string[]
}): string {
  const parts = ["kavrix", "run", "--project", quoteArgument(input.project)]
  for (const environment of input.environments) {
    parts.push("--environment", quoteArgument(environment))
  }
  parts.push("--confirm", "--", quoteArgument(input.executable), ...input.arguments.map(quoteArgument))
  return parts.join(" ")
}

/**
 * Builds the equivalent CLI invocation and can run it through the same typed
 * execution service. The preview is display-only; the run request carries an
 * exact argv array.
 */
export function ExecutionBuilder({
  service,
  project,
  environments,
  activeEnvironment,
  onExecuted,
}: {
  service: ProjectsService
  project: string
  environments: EnvironmentSummary[]
  activeEnvironment: EnvironmentSummary | null
  onExecuted: () => void
}) {
  const [selected, setSelected] = useState<string[]>([])
  const [executable, setExecutable] = useState("")
  const [argumentText, setArgumentText] = useState("")
  const [timeoutMs, setTimeoutMs] = useState("")
  // Consent is bound to the exact inputs the operator reviewed, not to a
  // sticky boolean: editing any field or completing a run requires a fresh
  // explicit authorization before environment values are injected again.
  const [confirmedFor, setConfirmedFor] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<RunResult | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  const activeName = activeEnvironment?.name
  useEffect(() => {
    setSelected(activeName ? [activeName] : [])
  }, [activeName, project])

  const argumentsList = useMemo(
    () =>
      argumentText
        .split("\n")
        // One exact argument per line: only the line terminator is removed,
        // never the operator's leading or trailing spaces.
        .map((line) => (line.endsWith("\r") ? line.slice(0, -1) : line))
        .filter((line) => line.trim().length > 0)
        .slice(0, 128),
    [argumentText],
  )
  const runSignature = JSON.stringify({
    selected,
    executable: executable.trim(),
    arguments: argumentsList,
    timeoutMs: timeoutMs.trim(),
  })
  const confirmed = confirmedFor === runSignature
  const command = useMemo(
    () => buildCommand({ project, environments: selected, executable: executable || "<executable>", arguments: argumentsList }),
    [project, selected, executable, argumentsList],
  )
  const parsedTimeout = timeoutMs.trim() ? Number(timeoutMs.trim()) : undefined
  const timeoutValid =
    parsedTimeout === undefined || (Number.isSafeInteger(parsedTimeout) && parsedTimeout > 0)
  const canRun = executable.trim().length > 0 && selected.length > 0 && confirmed && timeoutValid && !busy
  const clipboardAvailable = typeof navigator !== "undefined" && Boolean(navigator.clipboard)

  async function run() {
    if (!timeoutValid) {
      setError("The timeout must be a positive whole number of milliseconds.")
      return
    }
    setBusy(true)
    setError(null)
    setResult(null)
    try {
      const outcome = await service.run({
        project,
        environments: selected,
        executable: executable.trim(),
        arguments: argumentsList,
        confirmed,
        timeoutMs: parsedTimeout,
      })
      setResult(outcome)
      onExecuted()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The command could not be executed.")
    } finally {
      setBusy(false)
      // One authorization per run, never a standing grant.
      setConfirmedFor(null)
    }
  }

  async function copyCommand() {
    if (!clipboardAvailable) return
    try {
      await navigator.clipboard.writeText(command)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    } catch {
      setCopied(false)
    }
  }

  return (
    <section aria-label="Execution command builder" className="flex min-h-0 flex-col border-t max-xl:shrink-0 xl:border-t-0 xl:border-l">
      <div className="flex items-center gap-2 border-b px-3 py-2">
        <SquareTerminal className="size-4 text-muted-foreground" aria-hidden="true" />
        <h3 className="text-sm font-medium">Run command</h3>
        <div className="flex-1" />
        <Badge variant="outline" className="text-xs">argv, no shell</Badge>
      </div>
      <div className="grid min-h-0 gap-3 overflow-y-auto p-3 max-xl:overflow-visible">
        <div className="grid gap-1.5">
          <Label id="run-environments-label">Environments (in order)</Label>
          <ToggleGroup
            multiple
            value={selected}
            onValueChange={(values) => {
              // Keep press order: retained environments keep their position,
              // newly pressed ones append. The engine receives this order.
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
                <ToggleGroupItem key={environment.id} value={environment.name} className="rounded-full text-xs">
                  {order >= 0 ? <Check className="size-3" aria-hidden="true" /> : null}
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
        <div className="grid gap-1.5">
          <Label htmlFor="run-executable">Executable</Label>
          <Input
            id="run-executable"
            placeholder="/bin/echo"
            className="font-mono text-xs"
            value={executable}
            onChange={(event) => setExecutable(event.target.value)}
            spellCheck={false}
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
            onChange={(event) => setArgumentText(event.target.value)}
            spellCheck={false}
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor="run-timeout">Timeout in milliseconds (optional)</Label>
          <Input
            id="run-timeout"
            inputMode="numeric"
            placeholder="default"
            aria-invalid={!timeoutValid}
            aria-describedby={!timeoutValid ? "run-timeout-error" : undefined}
            value={timeoutMs}
            onChange={(event) => setTimeoutMs(event.target.value.replace(/[^0-9]/g, ""))}
          />
          {!timeoutValid ? (
            <p id="run-timeout-error" className="text-xs text-destructive">
              Enter a positive whole number of milliseconds.
            </p>
          ) : null}
        </div>
        <div className="grid gap-1.5">
          <div className="flex items-center justify-between gap-2">
            <Label>Equivalent CLI command</Label>
            {clipboardAvailable ? (
              <Button type="button" variant="ghost" size="xs" onClick={() => void copyCommand()}>
                {copied ? <Check /> : <Copy />} {copied ? "Copied" : "Copy"}
              </Button>
            ) : null}
          </div>
          <pre className="max-h-32 overflow-auto rounded-lg bg-muted p-2 font-mono text-xs whitespace-pre">
            {sanitizeDisplayText(command, 4096)}
          </pre>
          <p className="text-xs text-muted-foreground">
            Display only. The desktop run sends the executable and arguments as an argv array without a shell.
          </p>
        </div>
        <label className="flex items-start gap-2 text-xs text-muted-foreground">
          <Checkbox
            aria-label="Confirm managed execution"
            checked={confirmed}
            onCheckedChange={(checked) => setConfirmedFor(checked === true ? runSignature : null)}
            className="mt-0.5"
          />
          I explicitly authorize injecting the selected environment values into this child process, including
          sensitive credential references whose reveal policy requires confirmation.
        </label>
        {error ? <p role="alert" className="text-sm text-destructive">{error}</p> : null}
        {result ? (
          <div className="grid gap-1.5 rounded-lg border p-2 text-xs">
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge variant={executionStatusVariant(result.status)}>{result.status}</Badge>
              {result.exitCode !== undefined ? <Badge variant="outline">exit {result.exitCode}</Badge> : null}
              {result.durationMs !== undefined ? <Badge variant="outline">{result.durationMs} ms</Badge> : null}
              {result.timedOut ? <Badge variant="destructive">timed out</Badge> : null}
              {result.outputLimit ? <Badge variant="destructive">output limit</Badge> : null}
            </div>
            <span className="font-mono text-xs text-muted-foreground">{result.executionId}</span>
            {result.stdout ? (
              <div>
                <p className="font-medium">stdout</p>
                <pre className="max-h-32 overflow-auto rounded bg-muted p-1.5 whitespace-pre-wrap">{sanitizeDisplayText(result.stdout, 8192)}</pre>
              </div>
            ) : null}
            {result.stderr ? (
              <div>
                <p className="font-medium">stderr</p>
                <pre className="max-h-32 overflow-auto rounded bg-muted p-1.5 whitespace-pre-wrap">{sanitizeDisplayText(result.stderr, 8192)}</pre>
              </div>
            ) : null}
          </div>
        ) : null}
        <Button type="button" disabled={!canRun} onClick={() => void run()}>
          <Play /> {busy ? "Running…" : "Run with these environments"}
        </Button>
        {!canRun && !busy ? (
          <p className="text-xs text-muted-foreground">
            Enter an executable, keep at least one environment selected, and confirm the injection to run.
          </p>
        ) : null}
      </div>
    </section>
  )
}
