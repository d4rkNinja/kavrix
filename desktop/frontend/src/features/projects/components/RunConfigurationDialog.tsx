import { useEffect, useState } from "react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import type {
  EnvironmentSummary,
  ExecutionConflictStrategy,
  ProjectsService,
  RunConfigurationSummary,
} from "../service"

export type RunConfigurationDialogRequest =
  | { kind: "create"; preset?: Partial<RunConfigurationSummary> }
  | { kind: "edit"; configuration: RunConfigurationSummary }

/**
 * Create/edit one reusable run configuration. The form edits only the
 * saved definition (executable, argv, environment names, portable
 * working-directory segment, strategy, timeout, default flag). It never
 * accepts a secret value: arguments are operator text the engine
 * bounds-checks and refuses at plan time if they contain a resolved
 * secret. The engine remains authoritative for every rule; this form
 * only shapes the request.
 */
export function RunConfigurationDialog({
  request,
  project,
  environments,
  service,
  onClose,
  onSaved,
}: {
  request: RunConfigurationDialogRequest | null
  project: string
  environments: EnvironmentSummary[]
  service: ProjectsService
  onClose: () => void
  onSaved: () => void
}) {
  const editing = request?.kind === "edit" ? request.configuration : null
  const preset = request?.kind === "create" ? request.preset : undefined

  const [name, setName] = useState("")
  const [description, setDescription] = useState("")
  const [executable, setExecutable] = useState("")
  const [argumentText, setArgumentText] = useState("")
  const [workingDirectory, setWorkingDirectory] = useState("")
  const [selected, setSelected] = useState<string[]>([])
  const [strategy, setStrategy] = useState<ExecutionConflictStrategy>("reject")
  const [timeoutSeconds, setTimeoutSeconds] = useState("")
  const [isDefault, setIsDefault] = useState(false)
  const [directoryTouched, setDirectoryTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!request) return
    const source = editing ?? preset
    setName(source?.name ?? "")
    setDescription(source?.description ?? "")
    setExecutable(source?.executable ?? "")
    setArgumentText(source?.arguments?.join("\n") ?? "")
    setWorkingDirectory(source?.workingDirectory ?? "")
    setSelected(source?.environments ?? [])
    setStrategy(source?.conflictStrategy ?? "reject")
    setTimeoutSeconds(
      source?.timeoutMs !== undefined ? String(Math.round(source.timeoutMs / 1000)) : "",
    )
    setIsDefault(source?.isDefault ?? false)
    setDirectoryTouched(false)
    setBusy(false)
    setError(null)
  }, [request, editing, preset])

  if (!request) return null

  const argumentsList = argumentText
    .split("\n")
    .map((line) => (line.endsWith("\r") ? line.slice(0, -1) : line))
    .filter((line) => line.trim().length > 0)
    .slice(0, 128)

  const trimmedTimeout = timeoutSeconds.trim()
  const parsedTimeoutSeconds = trimmedTimeout ? Number(trimmedTimeout) : undefined
  const timeoutValid =
    parsedTimeoutSeconds === undefined ||
    (Number.isSafeInteger(parsedTimeoutSeconds) &&
      parsedTimeoutSeconds > 0 &&
      parsedTimeoutSeconds <= 86_400)

  const formValid =
    name.trim().length > 0 &&
    executable.trim().length > 0 &&
    selected.length > 0 &&
    selected.length <= 8 &&
    timeoutValid

  async function submit() {
    if (!formValid) return
    setBusy(true)
    setError(null)
    try {
      if (editing) {
        await service.updateRunConfiguration(project, editing.id, {
          revision: editing.revision,
          name: name.trim() !== editing.name ? name.trim() : undefined,
          description: description !== (editing.description ?? "") ? description : undefined,
          executable: executable.trim() !== editing.executable ? executable.trim() : undefined,
          arguments:
            argumentsList.join("\u0000") !== (editing.arguments ?? []).join("\u0000")
              ? argumentsList
              : undefined,
          ...(directoryTouched
            ? workingDirectory.trim()
              ? { workingDirectory: workingDirectory.trim() }
              : { clearWorkingDirectory: true }
            : {}),
          environments: selected,
          timeoutMs:
            parsedTimeoutSeconds !== undefined
              ? parsedTimeoutSeconds * 1000
              : editing.timeoutMs !== undefined
                ? editing.timeoutMs
                : undefined,
          conflictStrategy:
            strategy !== (editing.conflictStrategy ?? "reject") ? strategy : undefined,
          isDefault: isDefault !== editing.isDefault ? isDefault : undefined,
        })
      } else {
        await service.createRunConfiguration(project, {
          name: name.trim(),
          description: description || undefined,
          executable: executable.trim(),
          arguments: argumentsList,
          workingDirectory: workingDirectory.trim() || undefined,
          environments: selected,
          timeoutMs:
            parsedTimeoutSeconds !== undefined ? parsedTimeoutSeconds * 1000 : undefined,
          conflictStrategy: strategy,
          isDefault,
        })
      }
      onSaved()
      onClose()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The run configuration could not be saved.")
    } finally {
      setBusy(false)
    }
  }

  const title = editing ? `Edit ${editing.name}` : "New run configuration"

  return (
    <Dialog open onOpenChange={(open) => { if (!open && !busy) onClose() }}>
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            A saved, reusable command for this project. Arguments are plain text; never paste a secret
            value here — secrets are injected from environments at run time.
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor="run-config-name">Name</Label>
            <Input
              id="run-config-name"
              value={name}
              onChange={(event) => setName(event.target.value)}
              placeholder="Production server"
              autoComplete="off"
              maxLength={128}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="run-config-description">Description (optional)</Label>
            <Textarea
              id="run-config-description"
              rows={2}
              maxLength={1024}
              value={description}
              onChange={(event) => setDescription(event.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="run-config-executable">Executable</Label>
            <Input
              id="run-config-executable"
              value={executable}
              onChange={(event) => setExecutable(event.target.value)}
              placeholder="npm"
              className="font-mono text-xs"
              autoComplete="off"
              spellCheck={false}
            />
            <p className="text-xs text-muted-foreground">
              An executable name or path. Kavrix never runs a shell, so pipes and redirects are not part of the command.
            </p>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="run-config-arguments">Arguments (one exact argument per line)</Label>
            <Textarea
              id="run-config-arguments"
              rows={3}
              className="font-mono text-xs"
              placeholder={"run start"}
              value={argumentText}
              onChange={(event) => setArgumentText(event.target.value)}
              spellCheck={false}
            />
          </div>
          <div className="grid gap-1.5">
            <Label id="run-config-environments-label">Environments (in order, 1–8)</Label>
            <div className="flex flex-wrap gap-1" role="group" aria-labelledby="run-config-environments-label">
              {environments.map((environment) => {
                const order = selected.indexOf(environment.name)
                const checked = order >= 0
                return (
                  <label
                    key={environment.id}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs hover:bg-hover"
                  >
                    <Checkbox
                      checked={checked}
                      onCheckedChange={(next) => {
                        setSelected((current) =>
                          next === true
                            ? [...current, environment.name]
                            : current.filter((item) => item !== environment.name),
                        )
                      }}
                      aria-label={environment.name}
                    />
                    {environment.name}
                    {checked && selected.length > 1 ? (
                      <span className="tabular-nums text-muted-foreground">{order + 1}</span>
                    ) : null}
                  </label>
                )
              })}
            </div>
            {environments.length === 0 ? (
              <p className="text-xs text-muted-foreground">Create an environment first.</p>
            ) : null}
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor="run-config-working-directory">Working directory segment (optional)</Label>
              <Input
                id="run-config-working-directory"
                value={workingDirectory}
                onChange={(event) => {
                  setWorkingDirectory(event.target.value)
                  setDirectoryTouched(true)
                }}
                placeholder="apps/api"
                className="font-mono text-xs"
                autoComplete="off"
                spellCheck={false}
                maxLength={1024}
              />
              <p className="text-xs text-muted-foreground">
                Relative to this project&apos;s directory on this machine. Leave blank to inherit the environment or project directory.
              </p>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="run-config-timeout">Timeout in seconds (optional)</Label>
              <Input
                id="run-config-timeout"
                inputMode="numeric"
                value={timeoutSeconds}
                onChange={(event) => setTimeoutSeconds(event.target.value.replace(/[^0-9]/g, ""))}
                placeholder="default"
                aria-invalid={!timeoutValid}
                aria-describedby={!timeoutValid ? "run-config-timeout-error" : undefined}
              />
              {!timeoutValid ? (
                <p id="run-config-timeout-error" role="alert" className="text-xs text-destructive">
                  Enter a positive whole number of seconds, up to 86400.
                </p>
              ) : null}
            </div>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="run-config-strategy">Same-name variable conflicts</Label>
            <Select
              value={strategy}
              onValueChange={(value) => setStrategy(value === "lastWins" ? "lastWins" : "reject")}
            >
              <SelectTrigger id="run-config-strategy" className="w-full sm:w-72">
                <SelectValue>
                  {strategy === "lastWins" ? "Last environment wins" : "Reject the run"}
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="reject">Reject the run</SelectItem>
                <SelectItem value="lastWins">Last environment wins</SelectItem>
              </SelectContent>
            </Select>
            <p className="text-xs text-muted-foreground">
              Applies when two selected environments define the same variable name. The run summary always reports how many were overridden; values are never compared.
            </p>
          </div>
          <label className="flex cursor-pointer items-center gap-2 text-sm">
            <Checkbox checked={isDefault} onCheckedChange={(next) => setIsDefault(next === true)} />
            Default configuration for this project
          </label>
        </div>
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        <DialogFooter>
          <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button type="button" disabled={busy || !formValid} onClick={() => void submit()}>
            {busy ? "Saving…" : editing ? "Save changes" : "Create configuration"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
