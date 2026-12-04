export type SecurityErrorCategory =
  | "validation"
  | "not-found"
  | "conflict"
  | "authentication"
  | "binding"
  | "integrity"
  | "unsafe"
  | "storage"
  | "ambiguous"
  | "unsupported"
  | "confirmation-required"
  | "internal"
  | "backend-unavailable"

export interface KeyContextInput {
  profileId?: string
  configDir?: string
  keyFile?: string
  mongoUri?: string
  allowInsecureTransport?: boolean
}

export interface KeyStatus {
  profileId: string
  keyFile: string
  fileExists: boolean
  fileProtected: boolean
  formatVersion: number | null
  databaseId: string | null
  keySlotId: string | null
  databaseBindingMatchesProfile: boolean | null
  kdfMemoryKib: number | null
  kdfPasses: number | null
  kdfParallelism: number | null
  kdfParametersSupported: boolean
  armorValid: boolean
  anchorFile: string
  anchorExists: boolean
  anchorProtected: boolean
  authentication: string
  warnings: string[]
}

export interface KeyVerification {
  profileId: string
  databaseId: string
  keySlotId: string
  formatVersion: number
  fileValidated: boolean
  passphraseAuthenticated: boolean
  bindingVerified: boolean
  databaseAccessVerified: boolean
  catalogVerified: boolean
  vaultCount: number
  vaultsVerified: boolean
  anchorVerified: boolean
  databaseRevision: number
}

export interface KeyOperationReceipt {
  profileId: string
  databaseId: string
  keySlotId: string
  keyFile: string
  formatVersion: number
  verified: boolean
  semantics: string
}

export interface CryptoRange {
  minimum: number
  maximum: number
}

export interface CryptoInformation {
  authenticatedEncryption: string
  keyDerivation: string
  purposeDerivation: string
  revisionAuthentication: string
  integrityDigest: string
  randomness: string
  keyBytes: number
  nonceBytes: number
  authenticationTagBytes: number
  argon2idSaltBytes: number
  hkdfSaltBytes: number
  argon2idMemoryKibRange: CryptoRange
  argon2idPassesRange: CryptoRange
  argon2idParallelismRange: CryptoRange
  maximumEnvelopeCiphertextBytes: number
  databaseEnvelopeFormat: string
  ownerKeyFileVersions: number[]
  revisionAnchorFormatVersion: number
}

export interface SecurityStatus {
  crypto: CryptoInformation
  key: KeyStatus
  integrityVerification: string
  warnings: string[]
}

export interface SecurityInspection {
  status: SecurityStatus
  vaultIsolation: string
  keyHierarchy: string
  inspectionAuthenticated: boolean
}

export interface SecurityVerification {
  key: KeyVerification
  revisionAnchorVerified: boolean
  catalogVerified: boolean
  vaultsVerified: boolean
  result: string
}

export interface SecurityIntegrityStatus {
  integrityVerification: string
  keyFile: string
  armorValid: boolean
  databaseBindingMatchesProfile: boolean | null
  anchorFile: string
  anchorExists: boolean
  anchorProtected: boolean
  warnings: string[]
}

export interface SecretOperationRequest {
  context?: KeyContextInput
  passphrase: string
}

export interface ChangePassphraseRequest {
  context?: KeyContextInput
  currentPassphrase: string
  newPassphrase: string
  newPassphraseConfirmation: string
  confirmRewrap: boolean
}

export interface CopyProtectedKeyRequest {
  context?: KeyContextInput
  currentPassphrase: string
  destination: string
  destinationPassphrase: string
  destinationPassphraseConfirmation: string
  overwrite: boolean
  confirmSameAuthority: boolean
  confirmOverwrite: boolean
}

export interface CreateShareKeyRequest {
  context?: KeyContextInput
  currentPassphrase: string
  destination: string
  sharePassphrase: string
  sharePassphraseConfirmation: string
  confirmWholeDatabaseAccess: boolean
}

export interface SecurityService {
  isBackendAvailable: () => boolean
  status: (context?: KeyContextInput) => Promise<SecurityStatus>
  inspect: (context?: KeyContextInput) => Promise<SecurityInspection>
  verify: (request: SecretOperationRequest) => Promise<SecurityVerification>
  cryptoInformation: () => Promise<CryptoInformation>
  integrityStatus: (context?: KeyContextInput) => Promise<SecurityIntegrityStatus>
  keyStatus: (context?: KeyContextInput) => Promise<KeyStatus>
  keyVerify: (request: SecretOperationRequest) => Promise<KeyVerification>
  changePassphrase: (request: ChangePassphraseRequest) => Promise<KeyOperationReceipt>
  copyProtected: (request: CopyProtectedKeyRequest) => Promise<KeyOperationReceipt>
  createShare: (request: CreateShareKeyRequest) => Promise<KeyOperationReceipt>
}
