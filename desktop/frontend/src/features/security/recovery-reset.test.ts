import { describe, expect, it, vi } from "vitest"

import {
  KEY_RECOVERY_RESET_OPERATION,
  buildKeyRecoveryResetPayload,
  createKeyRecoveryResetClient,
  parseKeyRecoveryResetResult,
} from "./recovery-reset"

describe("key recovery reset desktop IPC client", () => {
  it("builds the exact typed wire payload with owner-replacement confirmation", () => {
    expect(
      buildKeyRecoveryResetPayload({
        context: {
          profileId: "default",
          configDir: "/config",
          keyFile: "/keys/owner.key",
          mongoUri: "mongodb://localhost/db",
          allowInsecureTransport: true,
        },
        recoveryFile: "/keys/recovery.key",
        recoveryPassphrase: "recovery-secret",
        newPassphrase: "new-secret",
        newPassphraseConfirmation: "new-secret",
      }),
    ).toEqual({
      request: {
        context: {
          profileId: "default",
          configDir: "/config",
          keyFile: "/keys/owner.key",
          mongoUri: "mongodb://localhost/db",
          allowInsecureTransport: true,
        },
        recoveryFile: "/keys/recovery.key",
        recoveryPassphrase: "recovery-secret",
        newPassphrase: "new-secret",
        newPassphraseConfirmation: "new-secret",
        confirmOwnerReplacement: true,
      },
    })
  })

  it("invokes key_recovery_reset and parses a verified secret-free receipt", async () => {
    const invoke = vi.fn(async () => ({
      verified: true,
      profileId: "default",
      databaseId: "db",
      keySlotId: "slot",
      keyFile: "/keys/owner.key",
      formatVersion: 1,
      semantics: "recovery-owner-key-rotation-not-database-root-rotation",
    }))
    const client = createKeyRecoveryResetClient({ invokeFn: invoke as never, isTauriFn: () => true })

    await expect(
      client.resetMasterPassphrase({
        recoveryFile: "/keys/recovery.key",
        recoveryPassphrase: "recovery-secret",
        newPassphrase: "new-secret",
        newPassphraseConfirmation: "new-secret",
      }),
    ).resolves.toMatchObject({ verified: true, semantics: "recovery-owner-key-rotation-not-database-root-rotation" })
    expect(invoke).toHaveBeenCalledWith(
      KEY_RECOVERY_RESET_OPERATION,
      expect.objectContaining({
        request: expect.objectContaining({ confirmOwnerReplacement: true }),
      }),
    )
  })

  it("rejects unverified, unexpected, and secret-bearing responses", () => {
    expect(() => parseKeyRecoveryResetResult({ verified: false })).toThrowError(
      /did not verify/i,
    )
    expect(() => parseKeyRecoveryResetResult({ verified: true, extra: true })).toThrowError(
      /malformed response/i,
    )
    expect(() =>
      parseKeyRecoveryResetResult({ verified: true, newPassphrase: "secret" }),
    ).toThrowError(/malformed response/i)
  })

  it("fails closed outside the Tauri backend transport", async () => {
    const client = createKeyRecoveryResetClient({ invokeFn: vi.fn() as never, isTauriFn: () => false })
    await expect(
      client.resetMasterPassphrase({
        recoveryFile: "/keys/recovery.key",
        recoveryPassphrase: "recovery-secret",
        newPassphrase: "new-secret",
        newPassphraseConfirmation: "new-secret",
      }),
    ).rejects.toMatchObject({ category: "backend-unavailable" })
  })
})
