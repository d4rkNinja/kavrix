import { useCallback, useEffect, useRef, useState } from "react"

import type { ProjectSummary, ProjectsService } from "@/features/projects/service"

/**
 * One authoritative project inventory shared by the sidebar navigation and
 * the projects workspace, so both render the same metadata and a mode entry
 * costs a single list request.
 */
export function useProjectInventory(service: ProjectsService, enabled: boolean) {
  const [projects, setProjects] = useState<ProjectSummary[]>([])
  const [loading, setLoading] = useState(enabled)
  const [error, setError] = useState<string | null>(null)
  const request = useRef(0)

  const reload = useCallback(async () => {
    const requestId = ++request.current
    setLoading(true)
    try {
      const rows = await service.listProjects()
      if (requestId !== request.current) return
      setProjects(rows)
      setError(null)
    } catch (cause) {
      if (requestId === request.current) {
        setError(cause instanceof Error ? cause.message : "Projects could not be loaded.")
      }
    } finally {
      if (requestId === request.current) setLoading(false)
    }
  }, [service])

  useEffect(() => {
    if (enabled) void reload()
  }, [enabled, reload])

  return { projects, loading, error, reload }
}
