import { beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  isTauri: vi.fn(() => true),
}))

import { invoke } from "@tauri-apps/api/core"
import { createTauriStorageService } from "./service"

const profileFixture = {
  id: "work",
  current: true,
  keyFile: "C:\\vaults\\work.key",
  storage: { kind: "file", dataFile: "C:\\vaults\\work.vault" },
  databaseId: null,
  defaultVaultId: null,
  keyFilePresent: true,
  storagePresent: true,
}

describe("storage service profile operations", () => {
  beforeEach(() => {
    vi.mocked(invoke).mockReset()
  })

  it("profile_status invokes the exact command and returns the summary", async () => {
    vi.mocked(invoke).mockResolvedValue(profileFixture)
    const service = createTauriStorageService()
    await expect(service.profileStatus("work")).resolves.toEqual(profileFixture)
    expect(invoke).toHaveBeenCalledWith("profile_status", {
      request: { profileId: "work" },
    })
  })

  it("profile_register sends camelCase transport fields and parses the receipt", async () => {
    vi.mocked(invoke).mockResolvedValue(profileFixture)
    const service = createTauriStorageService()
    await expect(
      service.registerProfile({
        profileId: "work",
        kind: "file",
        dataFile: "C:\\vaults\\work.vault",
        keyFile: "C:\\vaults\\work.key",
        passphrase: "test-passphrase",
      }),
    ).resolves.toEqual(profileFixture)
    expect(invoke).toHaveBeenCalledWith("profile_register", {
      request: {
        profileId: "work",
        kind: "file",
        dataFile: "C:\\vaults\\work.vault",
        database: null,
        databaseCollection: null,
        vaultCollection: null,
        allowInsecureTransport: null,
        keyFile: "C:\\vaults\\work.key",
        passphrase: "test-passphrase",
        mongoUri: null,
        configDir: null,
      },
    })
  })

  it("rejects a response that violates the secret-free contract", async () => {
    vi.mocked(invoke).mockResolvedValue({ ...profileFixture, passphrase: "leaked" })
    const service = createTauriStorageService()
    await expect(service.profileStatus("work")).rejects.toThrow(/secret-free/)
  })
})
