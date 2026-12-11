import { Plus, Star } from "lucide-react"

import { PageBody } from "@/components/layout/page"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { EntityIcon } from "@/components/pickers"
import type { ProjectSummary } from "@/features/projects/service"
import { EmptyAnalytics, formatTimestamp } from "../shared"

/**
 * All Projects inventory.
 *
 * Lists only recorded project metadata from the project service; counts are
 * the backend's real environment and variable counts.
 */
export function ProjectsInventory({
  projects,
  loading,
  onOpenProject,
  onCreate,
}: {
  projects: ProjectSummary[]
  loading: boolean
  onOpenProject: (name: string) => void
  onCreate: () => void
}) {
  return (
    <PageBody flush className="min-h-0 min-w-0 flex-1 overflow-x-clip overflow-y-auto">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-panel-title font-semibold">All Projects</h2>
          <p className="text-xs text-muted-foreground">
            Every project in this vault with its recorded environments and variables.
          </p>
        </div>
        <Button type="button" size="sm" onClick={onCreate}>
          <Plus aria-hidden="true" /> New project
        </Button>
      </div>
      {loading ? (
        <div className="grid gap-2" aria-busy="true">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-10 w-full" />
        </div>
      ) : projects.length === 0 ? (
        <EmptyAnalytics
          title="No projects yet"
          description="Create a project to group environments and variables."
          action={
            <Button type="button" size="sm" variant="outline" className="mt-2" onClick={onCreate}>
              Create project
            </Button>
          }
        />
      ) : (
        <div className="min-w-0 overflow-hidden rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Project</TableHead>
                <TableHead className="text-right">Environments</TableHead>
                <TableHead className="text-right">Variables</TableHead>
                <TableHead>Updated</TableHead>
                <TableHead className="text-right">Open</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {projects.map((project) => (
                <TableRow key={project.id}>
                  <TableCell className="max-w-64 text-xs">
                    <span className="flex items-center gap-1.5">
                      <EntityIcon icon={project.icon} color={project.color} className="size-3.5" />
                      <span className="truncate font-medium">{project.name}</span>
                      {project.defaultEnvironmentId ? (
                        <Star
                          className="size-3 shrink-0 fill-current text-muted-foreground"
                          aria-label="Has a default environment"
                        />
                      ) : null}
                    </span>
                    {project.description ? (
                      <span className="block truncate text-muted-foreground">{project.description}</span>
                    ) : null}
                  </TableCell>
                  <TableCell className="text-right font-mono text-xs tabular-nums">
                    {project.environmentCount}
                  </TableCell>
                  <TableCell className="text-right font-mono text-xs tabular-nums">
                    {project.variableCount}
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    {formatTimestamp(project.updatedAt)}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button type="button" variant="ghost" size="sm" onClick={() => onOpenProject(project.name)}>
                      Open
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </PageBody>
  )
}
