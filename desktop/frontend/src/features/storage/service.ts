import { invoke as tauriInvoke, isTauri } from "@tauri-apps/api/core"
import type {
  DatabasePingResult,
  DatabaseStatus,
  ProfileSummary,
  RegisterProfileInput,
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

function profileSummary(value: unknown, operation: string): ProfileSummary {
  const record = value as Record<string, unknown> | null
  if (
    record === null ||
    typeof record !== "object" ||
    typeof record.id !== "string" ||
    typeof record.current !== "boolean" ||
    typeof record.keyFile !== "string" ||
    typeof record.storage !== "object" ||
    record.storage === null ||
    typeof record.keyFilePresent !== "boolean" ||
    typeof record.storagePresent !== "boolean"
  ) {
    throw new Error(`The ${operation} response was malformed.`)
  }
  // The Rust transport is secret-free by construction; refuse to surface a
  // response that violates that contract instead of rendering it.
  if ("passphrase" in record || "mongoUri" in record) {
    throw new Error(`The ${operation} response violated the secret-free contract.`)
  }
  return value as ProfileSummary
}

export function createTauriStorageService(): StorageService {
  return {
    listProfiles: () => invoke<ProfileSummary[]>("profile_list"),
    async profileStatus(profileId) {
      const value: unknown = await invoke("profile_status", {
        request: { profileId: profileId ?? null },
      })
      return profileSummary(value, "profile_status")
    },
    async registerProfile(input: RegisterProfileInput) {
      const value: unknown = await invoke("profile_register", {
        request: {
          profileId: input.profileId,
          kind: input.kind,
          dataFile: input.dataFile ?? null,
          database: input.database ?? null,
          databaseCollection: input.databaseCollection ?? null,
          vaultCollection: input.vaultCollection ?? null,
          allowInsecureTransport: input.allowInsecureTransport ?? null,
          keyFile: input.keyFile,
          passphrase: input.passphrase,
          mongoUri: input.mongoUri ?? null,
          configDir: input.configDir ?? null,
        },
      })
      return profileSummary(value, "profile_register")
    },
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
