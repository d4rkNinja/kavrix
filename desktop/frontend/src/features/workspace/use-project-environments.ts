import { useCallback, useEffect, useRef, useState } from "react"

import type { EnvironmentSummary, ProjectsService } from "@/features/projects/service"

/**
 * Lazy per-project environment cache for the projects sidebar explorer.
 *
 * The engine has no "list projects with environments" operation
 * (`project_list` returns summaries only), so loading every project's
 * environments up front would cost one vault read per project. Instead the
 * sidebar asks for one project's environments when it expands that project
 * (or when a search needs to match environment names), and results are
 * cached here until the inventory changes.
 *
 * `isDefault` is derived from `project.defaultEnvironmentId` rather than
 * trusted from `project_get` (which always reports false on that path).
 */
export type ProjectEnvironmentsEntry =
  | { status: "loading" }
  | { status: "ready"; environments: EnvironmentSummary[] }
  | { status: "error"; message: string }

type ProjectKey = { id: string; name: string; defaultEnvironmentId?: string }

function withDerivedDefault(
  environments: EnvironmentSummary[],
  defaultEnvironmentId?: string,
): EnvironmentSummary[] {
  if (!defaultEnvironmentId) return environments
  return environments.map((environment) => ({
    ...environment,
    isDefault: environment.id === defaultEnvironmentId,
  }))
}

export function useProjectEnvironments(
  service: ProjectsService,
  enabled: boolean,
  projectKeys: readonly ProjectKey[],
  inventoryRevision: number,
) {
  const [cache, setCache] = useState<Record<string, ProjectEnvironmentsEntry>>({})
  const cacheRef = useRef<Record<string, ProjectEnvironmentsEntry>>({})
  const inFlight = useRef(new Set<string>())
  const keyById = useRef(new Map<string, ProjectKey>())

  useEffect(() => {
    keyById.current = new Map(projectKeys.map((project) => [project.id, project]))
  }, [projectKeys])

  const publish = useCallback(
    (projectId: string, entry: ProjectEnvironmentsEntry) => {
      cacheRef.current = { ...cacheRef.current, [projectId]: entry }
      setCache(cacheRef.current)
    },
    [],
  )

  const load = useCallback(
    async (projectId: string) => {
      if (inFlight.current.has(projectId)) return
      if (cacheRef.current[projectId]?.status === "ready") return
      const project = keyById.current.get(projectId)
      if (!project) return
      inFlight.current.add(projectId)
      publish(projectId, { status: "loading" })
      try {
        const rows = await service.listEnvironments(project.name)
        const latest = keyById.current.get(projectId)
        publish(projectId, {
          status: "ready",
          environments: withDerivedDefault(rows, latest?.defaultEnvironmentId),
        })
      } catch (cause) {
        publish(projectId, {
          status: "error",
          message:
            cause instanceof Error ? cause.message : "Environments could not be loaded.",
        })
      } finally {
        inFlight.current.delete(projectId)
      }
    },
    [publish, service],
  )

  // Any inventory mutation (create/rename/duplicate/remove/default change,
  // environment CRUD via the detail screen) bumps the revision and drops
  // the cache; expanded projects refetch on demand.
  useEffect(() => {
    cacheRef.current = {}
    inFlight.current.clear()
    setCache({})
  }, [inventoryRevision])

  useEffect(() => {
    if (!enabled) {
      cacheRef.current = {}
      inFlight.current.clear()
      setCache({})
    }
  }, [enabled])

  const ensureAll = useCallback(async () => {
    await Promise.all(projectKeys.map((project) => load(project.id)))
  }, [load, projectKeys])

  return { cache, load, ensureAll }
}
