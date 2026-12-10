import { useEffect, useState } from "react"
import { FolderOpen, Pencil, Trash2 } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { toast } from "@/components/ui/toast"
import { sanitizeDisplayText } from "@/features/onboarding/contracts/validation"
import type { EnvironmentSummary, ProjectSummary, ProjectsService } from "../service"

/**
 * Project settings: identity edits (through the shared project dialog),
 * default environment, the portable working-directory segment, and the
 * machine-local root mapping. The segment is relative and portable; the
 * absolute root never leaves this machine's protected local store.
 */
export function ProjectSettingsSection({
  service,
  project,
  environments,
  onEditProject,
  onRemoveProject,
  onChanged,
}: {
  service: ProjectsService
  project: ProjectSummary
  environments: EnvironmentSummary[]
  onEditProject: () => void
  onRemoveProject: () => void
  onChanged: (selectEnvironment?: string) => void
}) {
  const [segment, setSegment] = useState(project.workingDirectory ?? "")
  const [rootPath, setRootPath] = useState<string | null>(null)
  const [manualRoot, setManualRoot] = useState("")
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    setSegment(project.workingDirectory ?? "")
  }, [project.workingDirectory])

  useEffect(() => {
    let cancelled = false
    service
      .getProjectRoot?.(project.name)
      .then((result) => {
        if (!cancelled) setRootPath(result.path ?? null)
      })
      .catch(() => {
        if (!cancelled) setRootPath(null)
      })
    return () => {
      cancelled = true
    }
  }, [service, project.name])

  const segmentChanged = segment.trim() !== (project.workingDirectory ?? "")
  const defaultEnvironmentId = environments.find(
    (item) => item.id === project.defaultEnvironmentId,
  )?.id

  async function saveSegment() {
    setBusy(true)
    setError(null)
    try {
      await service.updateProject(project.name, {
        ...(segment.trim()
          ? { workingDirectory: segment.trim() }
          : { clearWorkingDirectory: true }),
      })
      toast.add({ title: "Working directory saved." })
      onChanged()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The working directory could not be saved.")
    } finally {
      setBusy(false)
    }
  }

  async function saveRoot(path: string) {
    setBusy(true)
    setError(null)
    try {
      const result = await service.setProjectRoot(project.name, path)
      setRootPath(result.path ?? path)
      toast.add({ title: "Project directory saved on this machine." })
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The project directory could not be saved.")
    } finally {
      setBusy(false)
    }
  }

  async function clearRoot() {
    setBusy(true)
    setError(null)
    try {
      await service.clearProjectRoot(project.name)
      setRootPath(null)
      toast.add({ title: "Project directory mapping removed." })
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The project directory mapping could not be removed.")
    } finally {
      setBusy(false)
    }
  }

  async function pickRoot() {
    setBusy(true)
    setError(null)
    try {
      const picked = await service.pickProjectDirectory(rootPath ?? undefined)
      if (picked) await saveRoot(picked)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The directory picker could not be opened.")
    } finally {
      setBusy(false)
    }
  }

  async function changeDefaultEnvironment(environmentId: string) {
    const environment = environments.find((item) => item.id === environmentId)
    setBusy(true)
    setError(null)
    try {
      await service.setDefaultEnvironment(project.name, environment?.name ?? undefined)
      toast.add({ title: "Default environment updated." })
      onChanged(environment?.name)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The default environment could not be changed.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid max-w-2xl gap-5 p-4">
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}

      <section className="grid gap-2">
        <h2 className="text-sm font-medium">Project</h2>
        <p className="text-sm text-muted-foreground">
          Name, description, icon, and color for {project.name}.
        </p>
        <div>
          <Button type="button" variant="outline" size="sm" onClick={onEditProject}>
            <Pencil /> Edit project
          </Button>
        </div>
      </section>

      <section className="grid gap-2 border-t pt-4">
        <h2 className="text-sm font-medium">Default environment</h2>
        <div className="grid gap-1.5">
          <Label htmlFor="project-settings-default-environment">Preselected when this project opens</Label>
          <Select
            value={defaultEnvironmentId ?? "none"}
            onValueChange={(value) => void changeDefaultEnvironment(!value || value === "none" ? "" : value)}
            disabled={busy}
          >
            <SelectTrigger id="project-settings-default-environment" className="w-full sm:w-72">
              <SelectValue placeholder="No default">
                {environments.find((item) => item.id === defaultEnvironmentId)?.name ?? "No default"}
              </SelectValue>
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="none">No default</SelectItem>
              {environments.map((environment) => (
                <SelectItem key={environment.id} value={environment.id}>
                  {environment.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </section>

      <section className="grid gap-2 border-t pt-4">
        <h2 className="text-sm font-medium">Working directory</h2>
        <p className="text-sm text-muted-foreground">
          A portable relative segment stored in the vault, resolved below this project&apos;s directory
          on the current machine. Clearing it falls back to the project root itself. Kavrix never substitutes
          its own process directory.
        </p>
        <div className="flex flex-wrap items-end gap-2">
          <div className="grid min-w-56 flex-1 gap-1.5">
            <Label htmlFor="project-settings-segment">Project segment</Label>
            <Input
              id="project-settings-segment"
              value={segment}
              onChange={(event) => setSegment(event.target.value)}
              placeholder="project root"
              className="font-mono text-xs"
              autoComplete="off"
              spellCheck={false}
              maxLength={1024}
            />
          </div>
          <Button
            type="button"
            size="sm"
            disabled={busy || !segmentChanged}
            onClick={() => void saveSegment()}
          >
            Save segment
          </Button>
        </div>
      </section>

      <section className="grid gap-2 border-t pt-4">
        <h2 className="text-sm font-medium">Project directory on this machine</h2>
        <p className="text-sm text-muted-foreground">
          The absolute directory this project lives in here. Stored only in this machine&apos;s protected
          local mappings — never in the shared vault. Fixing a missing mapping never recreates a project.
        </p>
        <p className="truncate font-mono text-xs" title={rootPath ?? undefined}>
          {rootPath ? sanitizeDisplayText(rootPath, 512) : "Not mapped — runs with a directory segment will ask for one."}
        </p>
        <div className="flex flex-wrap items-end gap-2">
          <div className="grid min-w-56 flex-1 gap-1.5">
            <Label htmlFor="project-settings-root">Absolute path</Label>
            <Input
              id="project-settings-root"
              value={manualRoot}
              onChange={(event) => setManualRoot(event.target.value)}
              placeholder="C:\\work\\api-service"
              className="font-mono text-xs"
              autoComplete="off"
              spellCheck={false}
              maxLength={4096}
            />
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={busy}
            onClick={() => void pickRoot()}
          >
            <FolderOpen /> Browse…
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={busy || !manualRoot.trim()}
            onClick={() => void saveRoot(manualRoot.trim())}
          >
            Save path
          </Button>
          {rootPath ? (
            <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void clearRoot()}>
              Clear mapping
            </Button>
          ) : null}
        </div>
      </section>

      <section className="grid gap-2 border-t pt-4">
        <h2 className="text-sm font-medium">Danger zone</h2>
        <p className="text-sm text-muted-foreground">
          Removing a project deletes its environments and run configurations from the vault. The backend
          refuses while recorded usage still references it.
        </p>
        <div>
          <Button type="button" variant="destructive" size="sm" onClick={onRemoveProject}>
            <Trash2 /> Remove project
          </Button>
        </div>
      </section>
    </div>
  )
}
