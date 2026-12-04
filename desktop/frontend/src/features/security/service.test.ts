import { describe, expect, it, vi } from "vitest"

import type { CryptoInformation, KeyStatus } from "./contracts"
import { SecurityServiceError, createTauriSecurityService } from "./service"

const cryptoFixture: CryptoInformation = {
  authenticatedEncryption: "XChaCha20-Poly1305",
  keyDerivation: "Argon2id",
  purposeDerivation: "HKDF-SHA256",
  revisionAuthentication: "HMAC-SHA256",
  integrityDigest: "SHA-256",
  randomness: "operating-system-csprng",
  keyBytes: 32,
  nonceBytes: 24,
  authenticationTagBytes: 16,
  argon2idSaltBytes: 32,
  hkdfSaltBytes: 32,
  argon2idMemoryKibRange: { minimum: 8192, maximum: 1048576 },
  argon2idPassesRange: { minimum: 1, maximum: 8 },
  argon2idParallelismRange: { minimum: 1, maximum: 4 },
  maximumEnvelopeCiphertextBytes: 1048576,
  databaseEnvelopeFormat: "kavrix-db-envelope-v1",
  ownerKeyFileVersions: [1, 2],
  revisionAnchorFormatVersion: 1,
}

const keyStatusFixture: KeyStatus = {
  profileId: "default",
  keyFile: "/test/config/profiles/default/owner.key",
  fileExists: true,
  fileProtected: true,
  formatVersion: 1,
  databaseId: "database-id",
  keySlotId: "key-slot-id",
  databaseBindingMatchesProfile: true,
  kdfMemoryKib: 65536,
  kdfPasses: 3,
  kdfParallelism: 1,
  kdfParametersSupported: true,
  armorValid: true,
  anchorFile: "/test/config/profiles/default/revision-anchor",
  anchorExists: true,
  anchorProtected: true,
  authentication: "not-run",
  warnings: [],
}

const receiptFixture = {
  profileId: "default",
  databaseId: "database-id",
  keySlotId: "key-slot-id",
  keyFile: "/test/share.key",
  formatVersion: 2,
  verified: true,
  semantics: "whole-database-share-key-one-time-bootstrap",
}

function serviceWith(invokeFn: ReturnType<typeof vi.fn>) {
  return createTauriSecurityService({ invokeFn: invokeFn as never, isTauriFn: () => true })
}

describe("security desktop IPC service", () => {
  it("invokes the exact typed command names with camelCase requests", async () => {
    const invoke = vi.fn(async (command: string) => {
      if (command === "key_status") return keyStatusFixture
      if (command === "security_crypto_information") return cryptoFixture
      if (command === "key_create_share") return receiptFixture
      throw new Error(`unexpected ${command}`)
    })
    const service = serviceWith(invoke)

    await service.keyStatus({ profileId: "default" })
    await service.cryptoInformation()
    await service.createShare({
      currentPassphrase: "owner-secret",
      destination: "/test/share.key",
      sharePassphrase: "share-secret",
      sharePassphraseConfirmation: "share-secret",
      confirmWholeDatabaseAccess: true,
    })

    expect(invoke).toHaveBeenNthCalledWith(1, "key_status", { request: { context: { profileId: "default" } } })
    expect(invoke).toHaveBeenNthCalledWith(2, "security_crypto_information")
    expect(invoke).toHaveBeenNthCalledWith(3, "key_create_share", {
      request: expect.objectContaining({
        destination: "/test/share.key",
        confirmWholeDatabaseAccess: true,
      }),
    })
  })

  it("rejects responses carrying secret-looking keys", async () => {
    const invoke = vi.fn(async () => ({ ...keyStatusFixture, passphrase: "owner-secret" }))
    await expect(serviceWith(invoke).keyStatus({})).rejects.toMatchObject({
      category: "internal",
      code: "MALFORMED_RESPONSE",
    })
  })

  it("rejects unexpected response fields", async () => {
    const invoke = vi.fn(async () => ({ ...cryptoFixture, extra: true }))
    await expect(serviceWith(invoke).cryptoInformation()).rejects.toBeInstanceOf(SecurityServiceError)
  })

  it("normalizes typed backend failures and reports unavailable backends", async () => {
    const typed = vi.fn(async () => {
      throw { category: "authentication", code: "AUTHENTICATION", message: "authentication failed" }
    })
    await expect(serviceWith(typed).keyVerify({ passphrase: "x" })).rejects.toMatchObject({
      category: "authentication",
      message: "authentication failed",
    })

    const unavailable = createTauriSecurityService({ invokeFn: vi.fn() as never, isTauriFn: () => false })
    await expect(unavailable.keyStatus({})).rejects.toMatchObject({ category: "backend-unavailable" })
  })
})
