import { useMemo, useState } from "react"
import { FolderGit2, LayoutDashboard, Plus, Search } from "lucide-react"

import { Input } from "@/components/ui/input"
import { ScrollArea } from "@/components/ui/scroll-area"
import { Skeleton } from "@/components/ui/skeleton"
import {
  SidebarGroup,
  SidebarGroupAction,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar"
import type { ProjectSummary } from "@/features/projects/service"

/**
 * Contextual project navigation for the application sidebar.
 *
 * It only selects projects and opens the create flow; project mutation
 * actions stay in the project header so there is one implementation of each
 * operation. Collapsed to icons, every destination and project stays
 * reachable through the shared sidebar primitives and their tooltips.
 */
export type ProjectsDestination = "dashboard" | "inventory" | "workspace"

export function ProjectNavigation({
  projects,
  loading,
  destination,
  selectedProject,
  onSelectProject,
  onOpenDashboard,
  onOpenAllProjects,
  onCreate,
}: {
  projects: ProjectSummary[]
  loading: boolean
  destination: ProjectsDestination
  selectedProject: string
  onSelectProject: (name: string) => void
  onOpenDashboard: () => void
  onOpenAllProjects: () => void
  onCreate: () => void
}) {
  const [query, setQuery] = useState("")
  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase()
    if (!needle) return projects
    return projects.filter((project) =>
      [project.name, project.description].some((value) => value?.toLowerCase().includes(needle)),
    )
  }, [projects, query])

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <SidebarGroup className="shrink-0 pb-0">
        <SidebarGroupContent>
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton
                isActive={destination === "dashboard"}
                aria-current={destination === "dashboard" ? "page" : undefined}
                tooltip="Projects dashboard"
                onClick={onOpenDashboard}
              >
                <LayoutDashboard aria-hidden="true" />
                <span className="group-data-[collapsible=icon]:sr-only">Dashboard</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
            <SidebarMenuItem>
              <SidebarMenuButton
                isActive={destination === "inventory"}
                aria-current={destination === "inventory" ? "page" : undefined}
                tooltip="All projects"
                onClick={onOpenAllProjects}
              >
                <FolderGit2 aria-hidden="true" />
                <span className="group-data-[collapsible=icon]:sr-only">All Projects</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarGroupContent>
      </SidebarGroup>

      <div className="px-4 pb-2 group-data-[collapsible=icon]:hidden">
        <div className="relative">
          <Search
            className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            aria-label="Search projects"
            placeholder="Search projects…"
            className="h-8 pl-7 text-xs"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
        </div>
      </div>

      <SidebarGroup className="min-h-0 flex-1 pt-0">
        <SidebarGroupLabel>Projects</SidebarGroupLabel>
        <SidebarGroupAction aria-label="New project" onClick={onCreate}>
          <Plus />
        </SidebarGroupAction>
        <SidebarGroupContent className="min-h-0">
          <ScrollArea className="h-full">
            <SidebarMenu>
              {loading ? (
                <SidebarMenuItem aria-busy="true">
                  <Skeleton className="h-8 w-full" />
                </SidebarMenuItem>
              ) : visible.length === 0 ? (
                <li className="px-2 py-3 text-xs text-muted-foreground group-data-[collapsible=icon]:hidden">
                  {projects.length === 0
                    ? "No projects yet. Create one to group environments."
                    : "No project matches the search."}
                </li>
              ) : (
                visible.map((project) => {
                  const active = destination === "workspace" && project.name === selectedProject
                  return (
                    <SidebarMenuItem key={project.id}>
                      <SidebarMenuButton
                        isActive={active}
                        aria-current={active ? "page" : undefined}
                        tooltip={project.name}
                        onClick={() => onSelectProject(project.name)}
                      >
                        <FolderGit2 aria-hidden="true" />
                        <span className="group-data-[collapsible=icon]:sr-only">{project.name}</span>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  )
                })
              )}
            </SidebarMenu>
          </ScrollArea>
        </SidebarGroupContent>
      </SidebarGroup>
    </div>
  )
}
