import { invoke as tauriInvoke, isTauri } from "@tauri-apps/api/core"
import type {
  DatabasePingResult,
  DatabaseStatus,
  ProfileSummary,
  StorageService,
  VaultMetadata,
} from "./contracts"

function unavailable(): never {
  throw new Error("The Kavrix backend is not connected to this window.")
}

async function invoke<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauri()) unavailable()
  return (await tauriInvoke(command, args)) as T
}

export function createTauriStorageService(): StorageService {
  return {
    listProfiles: () => invoke<ProfileSummary[]>("profile_list"),
    databaseStatus: () => invoke<DatabaseStatus>("database_status"),
    async pingDatabase(mongoUri?: string) {
      return await invoke<DatabasePingResult>("database_ping", {
        request: {
          mongoUri: mongoUri ?? null,
          allowInsecureTransport: false,
        },
      })
    },
    async useProfile(profileId) {
      return await invoke<ProfileSummary>("profile_use", { request: { profileId } })
    },
    async removeProfile(profileId) {
      await invoke("profile_remove", { request: { profileId } })
    },
    listVaults: () => invoke<VaultMetadata[]>("vault_admin_list"),
    async createVault(name) {
      await invoke("vault_admin_create", { request: { name } })
    },
    async useVault(vaultId) {
      await invoke("vault_admin_use", { request: { vaultId } })
    },
    async renameVault(vaultId, newName) {
      await invoke("vault_admin_rename", { request: { vaultId, newName } })
    },
    async removeVault(vaultId, confirmationName, expectedRevision) {
      await invoke("vault_admin_remove", {
        request: {
          vaultId,
          confirmationName,
          expectedVaultRevision: expectedRevision,
        },
      })
    },
  }
}
