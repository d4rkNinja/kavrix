import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { Bot, ChevronRight, FolderOpen, Play, Save, SquareTerminal } from "lucide-react"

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
import { Textarea } from "@/components/ui/textarea"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { sanitizeDisplayText } from "@/features/onboarding/contracts/validation"
import { cn } from "@/lib/utils"
import type {
  EnvironmentSummary,
  ExecutionConflictStrategy,
  ProjectsService,
  RunConfigurationSummary,
  RunInput,
  RunPreview,
  RunResult,
} from "../service"
import { AgentInstructionsDialog } from "./AgentInstructionsDialog"
import { CommandPreview } from "./CommandPreview"
import { ExecutionReviewDialog } from "./ExecutionReviewDialog"
import { RunConfigurationDialog, type RunConfigurationDialogRequest } from "./RunConfigurationDialog"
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

const WORKING_DIRECTORY_SOURCE_LABEL: Record<RunPreview["workingDirectorySource"], string> = {
  oneTime: "one-time override",
  runConfiguration: "run configuration",
  environment: "environment",
  project: "project",
}

/**
 * Focused execution workflow. Nothing here is permanently docked in the
 * project workspace: configuration opens on demand, advanced capabilities are
 * progressively disclosed, and the review step is a human confirmation that
 * never substitutes for Rust-side authorization.
 *
 * A saved run configuration, when chosen, is authoritative in the engine:
 * the definition fields lock and the request carries only its id (plus an
 * optional one-time working-directory override, which outranks every saved
 * tier). Preflight asks the engine to resolve the plan without executing;
 * it is advisory only — the actual run revalidates everything engine-side.
 */
export function RunEnvironmentSheet({
  open,
  onOpenChange,
  service,
  project,
  projectWorkingDirectorySegment,
  environments,
  activeEnvironment,
  runConfigurationId,
  onExecuted,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  service: ProjectsService
  project: string
  /** Portable project segment for the agent-instructions prompt (metadata). */
  projectWorkingDirectorySegment?: string | null
  environments: EnvironmentSummary[]
  activeEnvironment: EnvironmentSummary | null
  /** Saved configuration to run as-is; its definition is authoritative. */
  runConfigurationId?: string
  onExecuted: () => void
}) {
  const [selected, setSelected] = useState<string[]>([])
  const [commandText, setCommandText] = useState("")
  const [commandError, setCommandError] = useState<string | null>(null)
  const [executable, setExecutable] = useState("")
  const [argumentText, setArgumentText] = useState("")
  const [timeoutSeconds, setTimeoutSeconds] = useState("")
  const [workingDirectory, setWorkingDirectory] = useState("")
  const [strategy, setStrategy] = useState<ExecutionConflictStrategy>("reject")
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [reviewOpen, setReviewOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<RunResult | null>(null)
  const [error, setError] = useState<string | null>(null)

  const [configurations, setConfigurations] = useState<RunConfigurationSummary[]>([])
  const [selectedConfigId, setSelectedConfigId] = useState<string | undefined>(undefined)
  const [saveOpen, setSaveOpen] = useState(false)
  const [agentOpen, setAgentOpen] = useState(false)

  const [preview, setPreview] = useState<RunPreview | null>(null)
  const [previewBusy, setPreviewBusy] = useState(false)
  const [previewError, setPreviewError] = useState<string | null>(null)
  const [cliDryRun, setCliDryRun] = useState(false)
  const previewSequence = useRef(0)

  const selectedConfig = configurations.find((row) => row.id === selectedConfigId)
  const locked = selectedConfig !== undefined

  // A fresh session each time the sheet opens: no sticky executable, timeout,
  // or authorization from a previous run. Saved configurations reload so the
  // picker never shows a stale definition, and an opener-supplied
  // configuration (from the Run configurations section) starts selected.
  useEffect(() => {
    if (!open) return
    setSelected(activeEnvironment ? [activeEnvironment.name] : [])
    setCommandText("")
    setCommandError(null)
    setExecutable("")
    setArgumentText("")
    setTimeoutSeconds("")
    setWorkingDirectory("")
    setStrategy("reject")
    setAdvancedOpen(false)
    setReviewOpen(false)
    setSaveOpen(false)
    setAgentOpen(false)
    setResult(null)
    setError(null)
    setPreview(null)
    setPreviewError(null)
    setCliDryRun(false)
    setSelectedConfigId(runConfigurationId)
    let cancelled = false
    service
      .listRunConfigurations?.(project)
      .then((rows) => {
        if (cancelled) return
        setConfigurations(rows)
        if (runConfigurationId) {
          const saved = rows.find((row) => row.id === runConfigurationId)
          if (saved) applyConfiguration(saved)
        }
      })
      .catch(() => {
        if (!cancelled) setConfigurations([])
      })
    return () => {
      cancelled = true
    }
    // Initialization is tied to opening the sheet; refreshing the active
    // environment while it is open must not discard the operator's input.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  function applyConfiguration(saved: RunConfigurationSummary) {
    setSelected(saved.environments)
    setExecutable(saved.executable)
    setArgumentText(saved.arguments.join("\n"))
    setCommandText(formatCommandLine(saved.executable, saved.arguments))
    setCommandError(null)
    setStrategy(saved.conflictStrategy ?? "reject")
    setTimeoutSeconds(
      saved.timeoutMs !== undefined ? String(Math.round(saved.timeoutMs / 1000)) : "",
    )
    setPreview(null)
    setPreviewError(null)
  }

  function chooseConfiguration(value: string | null) {
    if (!value || value === "adhoc") {
      setSelectedConfigId(undefined)
      setPreview(null)
      setPreviewError(null)
      return
    }
    const saved = configurations.find((row) => row.id === value)
    if (!saved) return
    setSelectedConfigId(saved.id)
    applyConfiguration(saved)
  }

  const argumentsList = useMemo(() => argumentLines(argumentText), [argumentText])
  const parsedTimeout = timeoutSeconds.trim() ? Number(timeoutSeconds.trim()) : undefined
  const timeoutValid =
    parsedTimeout === undefined ||
    (Number.isSafeInteger(parsedTimeout) && parsedTimeout > 0 && parsedTimeout <= 86_400)
  const trimmedWorkingDirectory = workingDirectory.trim()

  const runInput = useCallback((): RunInput => ({
    project,
    environments: selected,
    executable: executable.trim(),
    arguments: argumentsList,
    confirmed: false,
    ...(parsedTimeout !== undefined ? { timeoutMs: parsedTimeout * 1000 } : {}),
    ...(trimmedWorkingDirectory ? { workingDirectory: trimmedWorkingDirectory } : {}),
    ...(locked ? { runConfigurationId: selectedConfigId } : { conflictStrategy: strategy }),
  }), [project, selected, executable, argumentsList, parsedTimeout, trimmedWorkingDirectory, locked, selectedConfigId, strategy])

  const inputComplete =
    executable.trim().length > 0 &&
    selected.length > 0 &&
    timeoutValid &&
    commandError === null

  // Engine preflight: resolves executable, working directory, and variable
  // counts without executing. Advisory only — the run itself revalidates.
  const checkPreview = useCallback(async () => {
    const sequence = ++previewSequence.current
    setPreviewBusy(true)
    setPreviewError(null)
    try {
      const outcome = await service.previewRun(runInput())
      if (sequence !== previewSequence.current) return
      setPreview(outcome)
    } catch (cause) {
      if (sequence !== previewSequence.current) return
      setPreview(null)
      setPreviewError(
        cause instanceof Error ? cause.message : "The engine could not preview this run.",
      )
    } finally {
      if (sequence === previewSequence.current) setPreviewBusy(false)
    }
  }, [service, runInput])

  useEffect(() => {
    if (!open || !inputComplete) {
      previewSequence.current += 1
      setPreview(null)
      setPreviewError(null)
      setPreviewBusy(false)
      return
    }
    const timer = window.setTimeout(() => void checkPreview(), 400)
    return () => window.clearTimeout(timer)
  }, [open, inputComplete, checkPreview])

  const command = useMemo(
    () =>
      buildCommand({
        project,
        environments: selected,
        executable: executable || "<executable>",
        arguments: argumentsList,
        ...(trimmedWorkingDirectory ? { workingDirectory: trimmedWorkingDirectory } : {}),
        ...(locked ? { runConfigurationId: selectedConfigId } : { conflictStrategy: strategy }),
        dryRun: cliDryRun,
      }),
    [project, selected, executable, argumentsList, trimmedWorkingDirectory, locked, selectedConfigId, strategy, cliDryRun],
  )
  const canRun =
    inputComplete &&
    preview !== null &&
    previewError === null &&
    !previewBusy &&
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

  async function pickWorkingDirectory() {
    setError(null)
    try {
      const picked = await service.pickProjectDirectory(trimmedWorkingDirectory || undefined)
      if (picked) setWorkingDirectory(picked)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The directory picker could not be opened.")
    }
  }

  async function run() {
    setReviewOpen(false)
    setBusy(true)
    setError(null)
    setResult(null)
    try {
      const outcome = await service.run({ ...runInput(), confirmed: true })
      setResult(outcome)
      onExecuted()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The command could not be executed.")
    } finally {
      setBusy(false)
    }
  }

  const savePreset: RunConfigurationDialogRequest | null =
    saveOpen && !locked
      ? {
          kind: "create",
          preset: {
            executable: executable.trim(),
            arguments: argumentsList,
            environments: selected,
            timeoutMs: parsedTimeout !== undefined ? parsedTimeout * 1000 : undefined,
            conflictStrategy: strategy,
          },
        }
      : null

  const agentEnvironment = environments.find((item) => item.name === selected[0])

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 sm:max-w-xl">
        <SheetHeader className="border-b">
          <SheetTitle className="flex items-center gap-2">
            <SquareTerminal className="size-4" aria-hidden="true" /> Run
          </SheetTitle>
          <SheetDescription className="truncate" title={`${project}${activeEnvironment ? ` / ${activeEnvironment.name}` : ""}`}>
            {project}
            {activeEnvironment ? ` / ${activeEnvironment.name}` : ""}
          </SheetDescription>
        </SheetHeader>
        <SheetBody className="grid gap-4">
          <div className="grid gap-1.5">
            <Label htmlFor="run-configuration">Run configuration</Label>
            <Select
              value={selectedConfigId ?? "adhoc"}
              onValueChange={chooseConfiguration}
              disabled={busy}
            >
              <SelectTrigger id="run-configuration" className="w-full">
                <SelectValue>
                  {locked ? selectedConfig.name : "Ad-hoc command"}
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="adhoc">Ad-hoc command</SelectItem>
                {configurations.map((configuration) => (
                  <SelectItem key={configuration.id} value={configuration.id}>
                    {configuration.name}
                    {configuration.isDefault ? " (default)" : ""}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {locked ? (
              <p className="text-xs text-muted-foreground">
                The saved definition is authoritative: the engine runs it exactly as stored. Edit it in
                Run configurations to change it, or choose Ad-hoc command to compose a one-off run.
              </p>
            ) : (
              <p className="text-xs text-muted-foreground">
                Compose a one-off command, or pick a saved configuration to run it as stored.
              </p>
            )}
          </div>

          <div className="grid gap-1.5">
            <Label htmlFor="run-command">Command</Label>
            <Input
              id="run-command"
              placeholder="npm run start"
              className="font-mono text-sm"
              value={commandText}
              onChange={(event) => onCommandChange(event.target.value)}
              disabled={locked || busy}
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
              disabled={locked || busy}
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

          <div className="grid gap-1.5">
            <Label htmlFor="run-working-directory">Working directory (one-time override)</Label>
            <div className="flex gap-2">
              <Input
                id="run-working-directory"
                placeholder="Absolute path, e.g. C:\work\api-service"
                className="font-mono text-xs"
                value={workingDirectory}
                onChange={(event) => setWorkingDirectory(event.target.value)}
                disabled={busy}
                spellCheck={false}
                autoComplete="off"
                maxLength={4096}
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() => void pickWorkingDirectory()}
              >
                <FolderOpen /> Browse…
              </Button>
              {workingDirectory ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  disabled={busy}
                  onClick={() => setWorkingDirectory("")}
                >
                  Clear
                </Button>
              ) : null}
            </div>
            <p className="text-xs text-muted-foreground">
              An absolute directory for this run only; it is never saved. Without one, the order is run
              configuration, environment, then project directory. Kavrix never substitutes its own directory.
            </p>
          </div>

          <div className="grid gap-1.5">
            <Label htmlFor="run-conflict-strategy">Same-name variable conflicts</Label>
            <Select
              value={strategy}
              onValueChange={(value) => setStrategy(value === "lastWins" ? "lastWins" : "reject")}
              disabled={locked || busy}
            >
              <SelectTrigger id="run-conflict-strategy" className="w-full sm:w-72">
                <SelectValue>
                  {strategy === "lastWins" ? "Last environment wins" : "Reject the run"}
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="reject">Reject the run</SelectItem>
                <SelectItem value="lastWins">Last environment wins</SelectItem>
              </SelectContent>
            </Select>
            {locked ? (
              <p className="text-xs text-muted-foreground">
                From the saved configuration. Variable values are never compared; only which definition is delivered.
              </p>
            ) : (
              <p className="text-xs text-muted-foreground">
                Applies when two selected environments define the same variable name.
              </p>
            )}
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
                  disabled={locked || busy}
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
                  disabled={locked || busy}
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
                  disabled={locked || busy}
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

          <div className="grid gap-1.5 border-t pt-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium">Engine preflight</span>
              <Button
                type="button"
                variant="outline"
                size="xs"
                disabled={!inputComplete || previewBusy || busy}
                onClick={() => void checkPreview()}
              >
                {previewBusy ? "Checking…" : "Check again"}
              </Button>
            </div>
            {!inputComplete ? (
              <p className="text-xs text-muted-foreground" role="status">
                {!executable.trim()
                  ? "Enter an executable to run a preflight check."
                  : commandError
                    ? "Fix the command before preflight."
                    : selected.length === 0
                      ? "Select at least one environment."
                      : "Enter a valid timeout in seconds."}
              </p>
            ) : previewError ? (
              <Alert variant="destructive">
                <AlertDescription>
                  <span className="font-medium">Preflight blocked this run.</span> {previewError}
                </AlertDescription>
              </Alert>
            ) : preview ? (
              <div className="grid gap-1 text-xs">
                <p>
                  <span className="font-medium">Executable:</span>{" "}
                  <span className="font-mono">{sanitizeDisplayText(preview.resolvedExecutable ?? preview.executable, 512)}</span>
                </p>
                <p>
                  <span className="font-medium">Working directory:</span>{" "}
                  <span className="font-mono">{sanitizeDisplayText(preview.workingDirectory, 512)}</span>{" "}
                  <span className="text-muted-foreground">({WORKING_DIRECTORY_SOURCE_LABEL[preview.workingDirectorySource]})</span>
                </p>
                <p>
                  <span className="font-medium">Environments:</span> {preview.environmentNames.join(" → ")}
                </p>
                <p>
                  <span className="font-medium">Variables:</span> {preview.authorizedVariableCount} authorized
                  {preview.sensitiveVariableCount > 0
                    ? ` · ${preview.sensitiveVariableCount} sensitive`
                    : ""}
                  {preview.credentialReferenceCount > 0
                    ? ` · ${preview.credentialReferenceCount} from credential references`
                    : ""}
                  {preview.overriddenVariableCount > 0
                    ? ` · ${preview.overriddenVariableCount} overridden by a later environment`
                    : ""}
                </p>
                <p className="text-muted-foreground">
                  Nothing has executed. Preflight resolves the plan only; the engine revalidates
                  authentication, policy, and references again when you run.
                </p>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground" role="status">
                {previewBusy ? "Asking the engine to resolve this run…" : "Preflight has not run yet."}
              </p>
            )}
          </div>

          <div className="grid gap-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-medium">CLI equivalent</span>
              <div className="ml-auto flex gap-1" role="group" aria-label="CLI command form">
                <Button
                  type="button"
                  variant={cliDryRun ? "outline" : "secondary"}
                  size="xs"
                  aria-pressed={!cliDryRun}
                  onClick={() => setCliDryRun(false)}
                >
                  Run (--confirm)
                </Button>
                <Button
                  type="button"
                  variant={cliDryRun ? "secondary" : "outline"}
                  size="xs"
                  aria-pressed={cliDryRun}
                  onClick={() => setCliDryRun(true)}
                >
                  Preview (--dry-run)
                </Button>
              </div>
            </div>
            <CommandPreview command={command} label={cliDryRun ? "Dry-run command" : "Run command"} />
          </div>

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
        </SheetBody>

        <SheetFooter className="border-t">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={locked || busy || !inputComplete}
              onClick={() => setSaveOpen(true)}
            >
              <Save /> Save as configuration
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={!agentEnvironment || busy}
              onClick={() => setAgentOpen(true)}
            >
              <Bot /> Agent instructions
            </Button>
            <div className="ml-auto flex items-center gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => onOpenChange(false)}>
                Cancel
              </Button>
              <Button type="button" size="sm" disabled={!canRun} onClick={() => setReviewOpen(true)}>
                <Play /> {busy ? "Running…" : "Run"}
              </Button>
            </div>
          </div>
          {!canRun && !busy ? (
            <p className="text-right text-xs text-muted-foreground" role="status">
              {!executable.trim()
                ? "Enter an executable to run."
                : commandError
                  ? "Fix the command before running."
                  : selected.length === 0
                    ? "Select at least one environment."
                    : !timeoutValid
                      ? "Enter a valid timeout in seconds."
                      : previewError
                        ? "Resolve the preflight problem above to run."
                        : previewBusy
                          ? "Waiting for the engine preflight…"
                          : "Complete the required fields to run."}
            </p>
          ) : null}
        </SheetFooter>

        <ExecutionReviewDialog
          open={reviewOpen}
          onOpenChange={setReviewOpen}
          project={project}
          environments={selected}
          command={command}
          workingDirectory={preview?.workingDirectory}
          variableCount={preview?.authorizedVariableCount}
          onConfirm={() => void run()}
        />

        <RunConfigurationDialog
          request={savePreset}
          project={project}
          environments={environments}
          service={service}
          onClose={() => setSaveOpen(false)}
          onSaved={() => {
            setSaveOpen(false)
            void service.listRunConfigurations?.(project).then(setConfigurations).catch(() => undefined)
          }}
        />

        {agentEnvironment ? (
          <AgentInstructionsDialog
            open={agentOpen}
            onOpenChange={setAgentOpen}
            onRegenerate={() => void service.listRunConfigurations?.(project).then(setConfigurations).catch(() => undefined)}
            input={{
              projectName: project,
              environmentName: agentEnvironment.name,
              environmentDescription: agentEnvironment.description ?? null,
              projectWorkingDirectorySegment: projectWorkingDirectorySegment ?? null,
              environmentWorkingDirectorySegment: agentEnvironment.workingDirectory ?? null,
              runConfigurations: configurations.map((item) => ({
                name: item.name,
                isDefault: item.isDefault,
              })),
            }}
          />
        ) : null}
      </SheetContent>
    </Sheet>
  )
}
