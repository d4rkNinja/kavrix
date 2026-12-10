import { useEffect, useState } from "react"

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
import { Button } from "@/components/ui/button"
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
import { EntityAppearanceEditor } from "@/components/pickers"
import type { EnvironmentSummary, ProjectSummary, ProjectsService } from "../service"

export type ProjectDialogRequest =
  | { kind: "create" }
  | { kind: "edit"; project: ProjectSummary }
  | { kind: "duplicate"; project: ProjectSummary }
  | { kind: "remove"; project: ProjectSummary }
  | { kind: "default-environment"; project: ProjectSummary }

export function ProjectDialog({
  request,
  environments,
  service,
  onClose,
  onChanged,
}: {
  request: ProjectDialogRequest | null
  environments: EnvironmentSummary[]
  service: ProjectsService
  onClose: () => void
  onChanged: (selectProject?: string) => void
}) {
  const [name, setName] = useState("")
  const [description, setDescription] = useState("")
  const [icon, setIcon] = useState("")
  const [color, setColor] = useState("")
  const [defaultEnvironment, setDefaultEnvironment] = useState("")
  const [availableEnvironments, setAvailableEnvironments] = useState<EnvironmentSummary[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [nameError, setNameError] = useState<string | null>(null)

  const project = request && request.kind !== "create" ? request.project : null

  const defaultEnvironmentProject = request?.kind === "default-environment" ? request.project.name : null
  useEffect(() => {
    if (!defaultEnvironmentProject) return
    let cancelled = false
    service
      .getProject(defaultEnvironmentProject)
      .then((details) => { if (!cancelled) setAvailableEnvironments(details.environments) })
      .catch(() => {
        if (!cancelled) {
          setAvailableEnvironments([])
          setError("The environments for this project could not be loaded.")
        }
      })
    return () => { cancelled = true }
  }, [defaultEnvironmentProject, service])

  useEffect(() => {
    if (!request) return
    setName(request.kind === "duplicate" ? `${request.project.name} copy` : request.kind === "create" ? "" : (project?.name ?? ""))
    setDescription(project?.description ?? "")
    setIcon(project?.icon ?? "")
    setColor(project?.color ?? "")
    setDefaultEnvironment(project?.defaultEnvironmentId ?? "")
    setBusy(false)
    setError(null)
    setNameError(null)
  }, [request, project])

  function validateName(): boolean {
    if (!name.trim()) {
      setNameError("A project name is required.")
      return false
    }
    setNameError(null)
    return true
  }

  async function submit() {
    if (!request) return
    if (!validateName()) return
    const trimmed = name.trim()
    setBusy(true)
    setError(null)
    try {
      if (request.kind === "create") {
        await service.createProject(trimmed, description || undefined, icon || undefined, color || undefined)
        onChanged(trimmed)
      } else if (request.kind === "edit") {
        // Shared picker vocabulary: "" = none. Only changed fields are sent;
        // clearing sends the explicit clear flag so the stored value is
        // actually unset (previously an empty field meant "keep").
        const iconChanged = icon !== (request.project.icon ?? "")
        const colorChanged = color !== (request.project.color ?? "")
        await service.updateProject(request.project.name, {
          name: trimmed !== request.project.name ? trimmed : undefined,
          description,
          ...(iconChanged ? (icon ? { icon } : { clearIcon: true }) : {}),
          ...(colorChanged ? (color ? { color } : { clearColor: true }) : {}),
        })
        onChanged(trimmed)
      } else if (request.kind === "duplicate") {
        await service.duplicateProject(request.project.name, trimmed)
        onChanged(trimmed)
      } else if (request.kind === "default-environment") {
        await service.setDefaultEnvironment(request.project.name, defaultEnvironment || undefined)
        onChanged(request.project.name)
      }
      onClose()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The project operation failed.")
    } finally {
      setBusy(false)
    }
  }

  if (!request) return null

  if (request.kind === "remove") {
    return (
      <AlertDialog open onOpenChange={(open) => { if (!open && !busy) onClose() }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove project {request.project.name}?</AlertDialogTitle>
            <AlertDialogDescription>
              The project and its environments are deleted from the encrypted vault. The backend refuses this
              when recorded usage still references the project. This cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          {error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : null}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={busy}
              onClick={(event) => {
                event.preventDefault()
                setBusy(true)
                setError(null)
                service
                  .removeProject(request.project.name)
                  .then(() => {
                    onChanged()
                    onClose()
                  })
                  .catch((cause: unknown) => {
                    setError(cause instanceof Error ? cause.message : "The project could not be removed.")
                  })
                  .finally(() => setBusy(false))
              }}
            >
              {busy ? "Removing…" : "Remove project"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    )
  }

  const title =
    request.kind === "create"
      ? "New project"
      : request.kind === "edit"
        ? `Edit ${request.project.name}`
        : request.kind === "duplicate"
          ? `Duplicate ${request.project.name}`
          : `Default environment for ${request.project.name}`

  return (
    <Dialog open onOpenChange={(open) => { if (!open && !busy) onClose() }}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            {request.kind === "default-environment"
              ? "The default environment is preselected when this project is opened."
              : "Projects are peer vault workspaces, not credential folders. Names are normalized for uniqueness by the backend."}
          </DialogDescription>
        </DialogHeader>
        {request.kind === "default-environment" ? (
          <div className="grid gap-1.5">
            <Label htmlFor="project-default-environment">Default environment</Label>
            <Select
              value={defaultEnvironment || "none"}
              onValueChange={(value) => setDefaultEnvironment(!value || value === "none" ? "" : value)}
            >
              <SelectTrigger id="project-default-environment" className="w-full">
                <SelectValue placeholder="No default">{defaultEnvironment ? (request.kind === "default-environment" ? availableEnvironments : environments).find((environment) => environment.id === defaultEnvironment)?.name : "No default"}</SelectValue>
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="none">No default</SelectItem>
                {(request.kind === "default-environment" ? availableEnvironments : environments).map((environment) => (
                  <SelectItem key={environment.id} value={environment.id}>
                    {environment.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        ) : (
          <div className="grid gap-3">
            <div className="grid gap-1.5">
              <Label htmlFor="project-name">Name</Label>
              <Input
                id="project-name"
                value={name}
                onChange={(event) => {
                  setName(event.target.value)
                  if (nameError) setNameError(null)
                }}
                onBlur={validateName}
                aria-invalid={nameError !== null}
                aria-describedby={nameError ? "project-name-error" : undefined}
                placeholder="Backend API"
                autoComplete="off"
              />
              {nameError ? (
                <p id="project-name-error" className="text-xs text-destructive">{nameError}</p>
              ) : null}
            </div>
            {request.kind !== "duplicate" ? (
              <>
                <div className="grid gap-1.5">
                  <Label htmlFor="project-description">Description (optional)</Label>
                  <Textarea
                    id="project-description"
                    rows={2}
                    maxLength={1024}
                    value={description}
                    onChange={(event) => setDescription(event.target.value)}
                  />
                </div>
                <EntityAppearanceEditor
                  icon={icon}
                  color={color}
                  entityName={name}
                  disabled={busy}
                  iconLabelText="Icon (optional)"
                  colorLabelText="Color (optional)"
                  onIconChange={setIcon}
                  onColorChange={setColor}
                />
              </>
            ) : null}
          </div>
        )}
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        <DialogFooter>
          <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button type="button" disabled={busy} onClick={() => void submit()}>
            {busy ? "Saving…" : request.kind === "create" ? "Create project" : request.kind === "duplicate" ? "Duplicate" : "Save"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
