import { useCallback, useEffect, useState } from "react"
import { Copy, Pencil, Play, Plus, Star, Trash2 } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { toast } from "@/components/ui/toast"
import { formatTimestamp } from "@/lib/format"
import type {
  EnvironmentSummary,
  ProjectsService,
  RunConfigurationSummary,
} from "../service"
import { RunConfigurationDialog, type RunConfigurationDialogRequest } from "./RunConfigurationDialog"

/**
 * Run configurations for the open project: saved executable + argv +
 * ordered environments + directory segment + strategy + timeout. Every
 * action calls the engine; nothing here executes anything (execution
 * happens in the run panel, which revalidates through the engine).
 */
export function RunConfigurationsSection({
  service,
  project,
  environments,
  onRunConfiguration,
}: {
  service: ProjectsService
  project: string
  environments: EnvironmentSummary[]
  /** Opens the run panel prefilled from a saved configuration. */
  onRunConfiguration: (configuration: RunConfigurationSummary) => void
}) {
  const [configurations, setConfigurations] = useState<RunConfigurationSummary[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [dialog, setDialog] = useState<RunConfigurationDialogRequest | null>(null)
  const [toRemove, setToRemove] = useState<RunConfigurationSummary | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)

  const refresh = useCallback(async () => {
    try {
      setConfigurations(await service.listRunConfigurations(project))
      setError(null)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Run configurations could not be loaded.")
    }
  }, [service, project])

  useEffect(() => {
    void refresh()
  }, [refresh])

  async function remove(configuration: RunConfigurationSummary) {
    setBusyId(configuration.id)
    try {
      await service.removeRunConfiguration(project, configuration.id)
      setToRemove(null)
      toast.add({ title: `Removed run configuration ${configuration.name}.` })
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The run configuration could not be removed.")
    } finally {
      setBusyId(null)
    }
  }

  async function duplicate(configuration: RunConfigurationSummary) {
    setBusyId(configuration.id)
    try {
      await service.duplicateRunConfiguration(project, configuration.id, `${configuration.name} copy`)
      toast.add({ title: `Duplicated ${configuration.name}.` })
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The run configuration could not be duplicated.")
    } finally {
      setBusyId(null)
    }
  }

  async function setDefault(configuration: RunConfigurationSummary) {
    setBusyId(configuration.id)
    try {
      await service.updateRunConfiguration(project, configuration.id, {
        revision: configuration.revision,
        isDefault: true,
      })
      toast.add({ title: `${configuration.name} is now the default configuration.` })
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The default configuration could not be changed.")
    } finally {
      setBusyId(null)
    }
  }

  return (
    <div className="grid gap-3 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="max-w-prose text-sm text-muted-foreground">
          Reusable saved commands. Running one revalidates everything in the engine before anything starts.
        </p>
        <Button type="button" size="sm" onClick={() => setDialog({ kind: "create" })}>
          <Plus /> New configuration
        </Button>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}
      {configurations === null && !error ? (
        <div className="grid gap-2" aria-busy="true">
          <Skeleton className="h-16 w-full" />
          <Skeleton className="h-16 w-full" />
        </div>
      ) : configurations && configurations.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          No run configurations yet. Create one to save a command you run often.
        </p>
      ) : (
        <ul className="grid gap-2">
          {(configurations ?? []).map((configuration) => (
            <li
              key={configuration.id}
              className="flex flex-wrap items-center gap-3 rounded-surface border px-3 py-2"
            >
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="truncate text-sm font-medium">{configuration.name}</span>
                  {configuration.isDefault ? (
                    <Badge variant="secondary">
                      <Star className="fill-current" /> Default
                    </Badge>
                  ) : null}
                  <span className="truncate font-mono text-xs text-muted-foreground">
                    {configuration.executable}
                    {configuration.arguments.length > 0 ? ` ${configuration.arguments.join(" ")}` : ""}
                  </span>
                </div>
                <p className="mt-0.5 truncate text-xs text-muted-foreground">
                  {configuration.environments.join(" → ")}
                  {configuration.workingDirectory ? ` · dir ${configuration.workingDirectory}` : ""}
                  {configuration.timeoutMs !== undefined ? ` · ${Math.round(configuration.timeoutMs / 1000)}s timeout` : ""}
                  {` · updated ${formatTimestamp(configuration.updatedAt)}`}
                </p>
                {configuration.description ? (
                  <p className="mt-0.5 truncate text-xs text-muted-foreground">{configuration.description}</p>
                ) : null}
              </div>
              <div className="flex shrink-0 items-center gap-1">
                <Button
                  type="button"
                  size="sm"
                  onClick={() => onRunConfiguration(configuration)}
                >
                  <Play /> Run
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label={`Edit ${configuration.name}`}
                  disabled={busyId === configuration.id}
                  onClick={() => setDialog({ kind: "edit", configuration })}
                >
                  <Pencil />
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label={`Duplicate ${configuration.name}`}
                  disabled={busyId === configuration.id}
                  onClick={() => void duplicate(configuration)}
                >
                  <Copy />
                </Button>
                {!configuration.isDefault ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={`Make ${configuration.name} the default`}
                    disabled={busyId === configuration.id}
                    onClick={() => void setDefault(configuration)}
                  >
                    <Star />
                  </Button>
                ) : null}
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label={`Remove ${configuration.name}`}
                  disabled={busyId === configuration.id}
                  onClick={() => setToRemove(configuration)}
                >
                  <Trash2 />
                </Button>
              </div>
            </li>
          ))}
        </ul>
      )}

      <RunConfigurationDialog
        request={dialog}
        project={project}
        environments={environments}
        service={service}
        onClose={() => setDialog(null)}
        onSaved={() => {
          toast.add({ title: "Run configuration saved." })
          void refresh()
        }}
      />

      <AlertDialog open={toRemove !== null} onOpenChange={(open) => { if (!open && busyId === null) setToRemove(null) }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove run configuration {toRemove?.name}?</AlertDialogTitle>
            <AlertDialogDescription>
              The saved definition is deleted from this vault. Past execution records keep their evidence.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busyId !== null}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={busyId !== null}
              onClick={(event) => {
                event.preventDefault()
                if (toRemove) void remove(toRemove)
              }}
            >
              {busyId !== null ? "Removing…" : "Remove configuration"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
