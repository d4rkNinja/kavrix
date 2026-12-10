import { useCallback, useEffect, useRef, useState } from "react"

import type { DatabaseStatus, ProfileSummary, StorageService, VaultMetadata } from "../contracts"

/**
 * Shared data owner for the Settings sections.
 *
 * Profiles and database status are lock-safe (readable without unlocking);
 * vaults require the unlocked session, so a vault-list failure is reported
 * independently and never presented as an empty vault list.
 */
export function useSettingsData(service: StorageService) {
  const [profiles, setProfiles] = useState<ProfileSummary[]>([])
  const [database, setDatabase] = useState<DatabaseStatus | null>(null)
  const [vaults, setVaults] = useState<VaultMetadata[]>([])
  const [vaultsError, setVaultsError] = useState<string | null>(null)
  const [profilesError, setProfilesError] = useState<string | null>(null)
  const [databaseError, setDatabaseError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const operationRef = useRef(0)

  const refresh = useCallback(async () => {
    const operation = ++operationRef.current
    setBusy(true)
    setError(null)
    setProfilesError(null)
    setDatabaseError(null)
    setVaultsError(null)
    const [profilesResult, databaseResult, vaultsResult] = await Promise.allSettled([
      service.listProfiles(),
      service.databaseStatus(),
      service.listVaults(),
    ])
    if (operation !== operationRef.current) return
    if (profilesResult.status === "fulfilled") setProfiles(profilesResult.value)
    else {
      setProfiles([])
      setProfilesError(
        profilesResult.reason instanceof Error
          ? profilesResult.reason.message
          : "Profiles could not be loaded.",
      )
    }
    if (databaseResult.status === "fulfilled") setDatabase(databaseResult.value)
    else {
      setDatabase(null)
      setDatabaseError(
        databaseResult.reason instanceof Error
          ? databaseResult.reason.message
          : "Database status could not be loaded.",
      )
    }
    if (vaultsResult.status === "fulfilled") setVaults(vaultsResult.value)
    else {
      setVaults([])
      setVaultsError(
        vaultsResult.reason instanceof Error
          ? vaultsResult.reason.message
          : "Vaults could not be loaded.",
      )
    }
    setLoading(false)
    setBusy(false)
  }, [service])

  useEffect(() => {
    void refresh()
  }, [refresh])

  /**
   * Runs one mutation, then reloads from the engine. Returns true only after
   * the engine confirmed the operation, so callers can close dialogs.
   */
  const run = useCallback(
    async (action: () => Promise<void>): Promise<boolean> => {
      setBusy(true)
      setError(null)
      try {
        await action()
      } catch (cause) {
        setBusy(false)
        setError(cause instanceof Error ? cause.message : "The storage operation failed.")
        return false
      }
      await refresh()
      return true
    },
    [refresh],
  )

  return {
    profiles,
    database,
    vaults,
    vaultsError,
    profilesError,
    databaseError,
    loading,
    busy,
    error,
    refresh,
    run,
  }
}

export type SettingsData = ReturnType<typeof useSettingsData>
