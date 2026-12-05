import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { describe, expect, it, vi } from "vitest"

import type { DatabaseStatus, ProfileSummary, StorageService, VaultMetadata } from "../contracts"
import { StorageScreen } from "./StorageScreen"

const NOW = "2026-01-01T00:00:00.000Z"

const database: DatabaseStatus = {
  profileId: "default",
  backend: "memory",
  storageLocation: "memory",
  storagePresent: true,
  databasePresent: true,
  databaseRevision: 4,
  vaultCount: 1,
  malformed: false,
  detail: "ok",
}

const profile: ProfileSummary = {
  id: "default",
  current: true,
  keyFile: "/test/owner.key",
  storage: { kind: "memory" },
  keyFilePresent: true,
  storagePresent: true,
}

const vault: VaultMetadata = {
  id: "vault_1",
  databaseId: "database_1",
  name: "Work",
  active: false,
  default: false,
  createdAt: NOW,
  updatedAt: NOW,
  vaultRevision: 4,
  databaseRevision: 4,
  credentialCount: 2,
  folderCount: 1,
  tagCount: 0,
  noteCount: 0,
  historyCount: 0,
}

function makeService(overrides: Partial<StorageService> = {}): StorageService {
  return {
    listProfiles: vi.fn(async () => [profile]),
    databaseStatus: vi.fn(async () => database),
    listVaults: vi.fn(async () => [vault]),
    removeVault: vi.fn(async () => undefined),
    removeProfile: vi.fn(async () => undefined),
    ...overrides,
  } as unknown as StorageService
}

describe("storage screen", () => {
  it("requires an explicit confirmation with the exact vault name before removal", async () => {
    const service = makeService()
    const user = userEvent.setup()
    render(<StorageScreen service={service} onProfileChanged={vi.fn()} onVaultChanged={vi.fn()} />)
    await screen.findByText("Work")

    await user.click(screen.getByRole("button", { name: "Remove vault" }))
    const dialog = await screen.findByRole("alertdialog")
    expect(within(dialog).getByText("Remove vault Work?")).toBeInTheDocument()
    expect(service.removeVault).not.toHaveBeenCalled()

    await user.click(within(dialog).getByRole("button", { name: "Cancel" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(service.removeVault).not.toHaveBeenCalled()

    await user.click(screen.getByRole("button", { name: "Remove vault" }))
    const confirm = await screen.findByRole("alertdialog")
    await user.click(within(confirm).getByRole("button", { name: "Remove vault" }))
    await waitFor(() => expect(service.removeVault).toHaveBeenCalledWith("vault_1", "Work", 4))
  })

  it("keeps the encrypted database and reports profiles honestly", async () => {
    render(<StorageScreen service={makeService()} onProfileChanged={vi.fn()} onVaultChanged={vi.fn()} />)
    expect(await screen.findByText("/test/owner.key")).toBeInTheDocument()
    expect(screen.getByText("current")).toBeInTheDocument()
    expect(screen.getByText(/preserves the underlying encrypted database/i)).toBeInTheDocument()
  })

  it("surfaces a vault listing failure instead of an empty list and retries", async () => {
    const listVaults = vi
      .fn<StorageService["listVaults"]>()
      .mockRejectedValueOnce(new Error("vault listing unavailable"))
      .mockResolvedValueOnce([vault])
    const user = userEvent.setup()
    render(
      <StorageScreen
        service={makeService({ listVaults })}
        onProfileChanged={vi.fn()}
        onVaultChanged={vi.fn()}
      />,
    )

    expect(await screen.findByText(/vault listing unavailable/)).toBeInTheDocument()
    expect(screen.queryByText("No vaults registered.")).not.toBeInTheDocument()

    await user.click(screen.getByRole("button", { name: "Retry" }))
    expect(await screen.findByText("Work")).toBeInTheDocument()
    expect(screen.queryByText(/vault listing unavailable/)).not.toBeInTheDocument()
  })
})
