export type StorageRouting = {
  kind: string
  dataFile?: string | null
  database?: string | null
  databaseCollection?: string | null
  vaultCollection?: string | null
}

export type ProfileSummary = {
  id: string
  current: boolean
  keyFile: string
  storage: StorageRouting
  databaseId?: string | null
  defaultVaultId?: string | null
  keyFilePresent: boolean
  storagePresent: boolean
}

export type DatabaseStatus = {
  profileId: string
  backend: string
  databaseId?: string | null
  defaultVaultId?: string | null
  storageLocation: string
  storagePresent: boolean
  databasePresent: boolean
  databaseRevision?: number | null
  vaultCount?: number | null
  malformed: boolean
  detail: string
}

export type VaultMetadata = {
  id: string
  databaseId: string
  name: string
  active: boolean
  default: boolean
  createdAt: string
  updatedAt: string
  vaultRevision: number
  databaseRevision: number
  credentialCount: number
  folderCount: number
  tagCount: number
  noteCount: number
  historyCount: number
}

export type DatabasePingResult = {
  ok: boolean
  transactionCapable: boolean
  detail: string
}

export type RegisterProfileInput = {
  profileId: string
  kind: string
  dataFile?: string | null
  database?: string | null
  databaseCollection?: string | null
  vaultCollection?: string | null
  allowInsecureTransport?: boolean | null
  keyFile: string
  passphrase: string
  mongoUri?: string | null
  configDir?: string | null
}

export interface StorageService {
  listProfiles(): Promise<ProfileSummary[]>
  profileStatus(profileId?: string | null): Promise<ProfileSummary>
  registerProfile(input: RegisterProfileInput): Promise<ProfileSummary>
  databaseStatus(): Promise<DatabaseStatus>
  pingDatabase(mongoUri?: string): Promise<DatabasePingResult>
  useProfile(profileId: string): Promise<ProfileSummary>
  removeProfile(profileId: string): Promise<void>
  listVaults(): Promise<VaultMetadata[]>
  createVault(name: string): Promise<void>
  useVault(vaultId: string): Promise<void>
  renameVault(vaultId: string, newName: string): Promise<void>
  removeVault(vaultId: string, confirmationName: string, expectedRevision: number): Promise<void>
}
