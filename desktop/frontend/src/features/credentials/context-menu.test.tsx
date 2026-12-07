import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest"

import { invoke } from "@tauri-apps/api/core"
import type { CredentialService } from "./service"
import type { CredentialDetails, CredentialField, CredentialReference, CredentialSummary } from "./contracts"
import { CredentialsScreen } from "./screens/CredentialsScreen"

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async () => ({ items: [] })),
  isTauri: vi.fn(() => true),
}))

beforeAll(() => {
  if (!("getAnimations" in Element.prototype)) {
    Object.defineProperty(Element.prototype, "getAnimations", {
      configurable: true,
      writable: true,
      value: () => [],
    })
  }
})

const field: CredentialField = {
  id: "f1",
  key: "password",
  label: "Password",
  fieldType: "password",
  origin: "template",
  required: true,
  sensitive: true,
  repeatable: false,
  copyable: true,
  searchableLocally: false,
  showInPreview: false,
  copyPolicy: "confirm",
  revealPolicy: "confirm",
  reauthenticationPolicy: "never",
  exportPolicy: "never",
  sortOrder: 0,
  validation: { allowedSchemes: [] },
  valueState: { kind: "present", redacted: true, elementCount: 1 },
}

function summary(id: string, name: string, extra: Partial<CredentialSummary> = {}): CredentialSummary {
  return {
    id,
    vaultId: "vault_1",
    name,
    templateId: "login",
    tags: [],
    tagIds: [],
    createdAt: "2024-01-01T00:00:00.000Z",
    updatedAt: "2024-01-01T00:00:00.000Z",
    revision: 3,
    ...extra,
  }
}

function detailsOf(item: CredentialSummary): CredentialDetails {
  return {
    ...item,
    templateVersion: 1,
    fields: [field],
    favorite: false,
    productionSensitive: false,
  }
}

function makeService(items: CredentialSummary[], overrides: Partial<CredentialService> = {}): CredentialService {
  return {
    isBackendAvailable: () => true,
    status: vi.fn(async () => ({ locked: false, vaultId: "vault_1" })),
    unlock: vi.fn(),
    lock: vi.fn(async () => {}),
    list: vi.fn(async () => ({ items, total: items.length, offset: 0, limit: 100 })),
    vaults: vi.fn(async () => []),
    get: vi.fn(async ({ reference }: { reference: CredentialReference }) => {
      const found = ("id" in reference ? items.find((item) => item.id === reference.id) : undefined) ?? items[0]
      return detailsOf(found)
    }),
    metadata: vi.fn(async () => items[0]),
    duplicateCheck: vi.fn(async () => []),
    create: vi.fn(),
    update: vi.fn(),
    rename: vi.fn(async () => ({ credentialId: "item_1", credentialRevision: 4, vaultRevision: 4 })),
    remove: vi.fn(async () => ({ credentialId: "item_1", credentialRevision: 4, vaultRevision: 4 })),
    duplicate: vi.fn(async () => ({ credentialId: "item_copy", credentialRevision: 0, vaultRevision: 4 })),
    revealField: vi.fn(async () => ({ kind: "secret", value: "x" }) as never),
    copyField: vi.fn(async () => {}),
    fieldAdd: vi.fn(),
    fieldUpdate: vi.fn(),
    fieldUpdateLabel: vi.fn(),
    fieldRemove: vi.fn(),
    fieldReorder: vi.fn(),
    templateList: vi.fn(async () => []),
    templateGet: vi.fn(),
    templateValidate: vi.fn(),
    templateCreate: vi.fn(async () => {}),
    templateUpdate: vi.fn(async () => {}),
    templateRemove: vi.fn(async () => {}),
    ...overrides,
  }
}

beforeEach(() => {
  vi.mocked(invoke).mockImplementation(async () => ({ items: [] }))
})

async function renderScreen(items: CredentialSummary[], overrides: Partial<CredentialService> = {}) {
  const service = makeService(items, overrides)
  render(<CredentialsScreen service={service} organizationSelection={{ kind: "all" }} />)
  await waitFor(() => expect(screen.getByText(items[0].name)).toBeInTheDocument())
  return service
}

async function enterSelectionMode(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole("button", { name: "More credential actions" }))
  await user.click(await screen.findByRole("menuitem", { name: "Select multiple" }))
}

function rowOf(name: string): HTMLElement {
  const list = screen.getByRole("list", { name: "Credentials" })
  const label = within(list).getByText(name)
  const row = label.closest("button")
  if (!row) throw new Error(`no row button for ${name}`)
  return row
}

describe("credential row context menu", () => {
  it("opens on right-click with the single-credential operation set", async () => {
    await renderScreen([summary("item_1", "Router admin")])
    fireEvent.contextMenu(rowOf("Router admin"))
    await waitFor(() => expect(screen.getByRole("menu")).toBeInTheDocument())
    for (const label of [
      "Open",
      "Edit fields…",
      "Rename…",
      "Duplicate…",
      "Move to folder…",
      "Move to vault root",
      "Add tags…",
      "Remove tags…",
      "Remove…",
    ]) {
      expect(screen.getByRole("menuitem", { name: label })).toBeInTheDocument()
    }
  })

  it("selects the row when the menu opens", async () => {
    await renderScreen([summary("item_1", "Router admin")])
    fireEvent.contextMenu(rowOf("Router admin"))
    await waitFor(() => expect(screen.getByRole("menu")).toBeInTheDocument())
    // The open menu aria-hides the background; closing it reveals the selection outcome.
    fireEvent.keyDown(document, { key: "Escape" })
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Router admin" })).toBeInTheDocument(),
    )
  })

  it("disables move-to-root for credentials already at the vault root and remove-tags when untagged", async () => {
    await renderScreen([summary("item_1", "Router admin")])
    fireEvent.contextMenu(rowOf("Router admin"))
    await waitFor(() => expect(screen.getByRole("menu")).toBeInTheDocument())
    expect(screen.getByRole("menuitem", { name: "Move to vault root" })).toHaveAttribute("data-disabled")
    expect(screen.getByRole("menuitem", { name: "Remove tags…" })).toHaveAttribute("data-disabled")
  })

  it("enables move-to-root and remove-tags for organized credentials", async () => {
    await renderScreen([summary("item_1", "Router admin", { folderId: "folder_1", tags: ["prod"] })])
    fireEvent.contextMenu(rowOf("Router admin"))
    await waitFor(() => expect(screen.getByRole("menu")).toBeInTheDocument())
    expect(screen.getByRole("menuitem", { name: "Move to vault root" })).not.toHaveAttribute("data-disabled")
    expect(screen.getByRole("menuitem", { name: "Remove tags…" })).not.toHaveAttribute("data-disabled")
  })

  it("routes rename through the same confirmation dialog as the details-pane button", async () => {
    const user = userEvent.setup()
    const service = await renderScreen([summary("item_1", "Router admin")])
    // Context menu path.
    fireEvent.contextMenu(rowOf("Router admin"))
    await user.click(await screen.findByRole("menuitem", { name: "Rename…" }))
    expect(await screen.findByText("Rename credential")).toBeInTheDocument()
    const input = screen.getByLabelText("Name")
    expect(input).toHaveValue("Router admin")
    await user.clear(input)
    await user.type(input, "Router primary")
    await user.click(screen.getByRole("button", { name: "Rename credential" }))
    await waitFor(() =>
      expect(service.rename).toHaveBeenCalledWith({
        reference: { id: "item_1" },
        vaultId: "vault_1",
        expectedRevision: 3,
        newName: "Router primary",
      }),
    )
    // Details-pane button path opens the same single dialog.
    await waitFor(() => expect(screen.getByRole("heading", { name: "Router admin" })).toBeInTheDocument())
    await user.click(screen.getByRole("button", { name: "Rename" }))
    expect(await screen.findByText("Rename credential")).toBeInTheDocument()
    expect(screen.getByLabelText("Name")).toHaveValue("Router admin")
  })

  it("routes duplicate through the shared authorized confirmation", async () => {
    const user = userEvent.setup()
    const service = await renderScreen([summary("item_1", "Router admin")])
    fireEvent.contextMenu(rowOf("Router admin"))
    await user.click(await screen.findByRole("menuitem", { name: "Duplicate…" }))
    expect(await screen.findByText("Duplicate credential")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Duplicate credential" }))
    await waitFor(() =>
      expect(service.duplicate).toHaveBeenCalledWith({
        reference: { id: "item_1" },
        vaultId: "vault_1",
        newName: "Router admin copy",
        authorized: true,
      }),
    )
  })

  it("never bypasses the exact-name removal confirmation", async () => {
    const user = userEvent.setup()
    const service = await renderScreen([summary("item_1", "Router admin")])
    fireEvent.contextMenu(rowOf("Router admin"))
    await user.click(await screen.findByRole("menuitem", { name: "Remove…" }))
    expect(await screen.findByText("Remove credential")).toBeInTheDocument()
    expect(service.remove).not.toHaveBeenCalled()
    const confirmButton = screen.getByRole("button", { name: "Remove credential" })
    expect(confirmButton).toBeDisabled()
    await user.type(screen.getByLabelText("Confirm name"), "Wrong name")
    expect(confirmButton).toBeDisabled()
    await user.clear(screen.getByLabelText("Confirm name"))
    await user.type(screen.getByLabelText("Confirm name"), "Router admin")
    expect(screen.getByRole("button", { name: "Remove credential" })).toBeEnabled()
    await user.click(screen.getByRole("button", { name: "Remove credential" }))
    await waitFor(() =>
      expect(service.remove).toHaveBeenCalledWith({
        reference: { id: "item_1" },
        vaultId: "vault_1",
        expectedRevision: 3,
        confirmationName: "Router admin",
      }),
    )
  })

  it("moves a credential to the vault root through the shared atomic IPC operation", async () => {
    const user = userEvent.setup()
    await renderScreen([summary("item_1", "Router admin", { folderId: "folder_1" })])
    vi.mocked(invoke).mockImplementation(async (command: string) => {
      if (command === "credential_bulk_move") return { credentialIds: ["item_1"], vaultRevision: 5 }
      return { items: [] }
    })
    fireEvent.contextMenu(rowOf("Router admin"))
    await user.click(await screen.findByRole("menuitem", { name: "Move to vault root" }))
    await waitFor(() =>
      expect(vi.mocked(invoke)).toHaveBeenCalledWith("credential_bulk_move", {
        request: expect.objectContaining({
          references: [{ id: "item_1" }],
          expectedRevisions: [3],
        }),
      }),
    )
    const moveCall = vi.mocked(invoke).mock.calls.find((call) => call[0] === "credential_bulk_move")
    expect(moveCall).toBeDefined()
    expect((moveCall?.[1] as { request: Record<string, unknown> }).request).not.toHaveProperty("targetFolder")
  })

  it("opens the same shared move dialog as the bulk-action bar", async () => {
    const user = userEvent.setup()
    const items = [summary("item_1", "Router admin"), summary("item_2", "Switch admin", { folderId: "folder_1" })]
    await renderScreen(items)
    await enterSelectionMode(user)
    // Context menu path on a single row.
    fireEvent.contextMenu(rowOf("Router admin"))
    await user.click(await screen.findByRole("menuitem", { name: "Move to folder…" }))
    expect(await screen.findByText("Move credentials")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Cancel" }))
    // Bulk-action bar path: check both rows, then use the bar button.
    await user.click(screen.getByRole("checkbox", { name: "Select Router admin for bulk actions" }))
    await user.click(screen.getByRole("checkbox", { name: "Select Switch admin for bulk actions" }))
    await user.click(screen.getByRole("button", { name: "Move to folder" }))
    expect(await screen.findByText("Move credentials")).toBeInTheDocument()
  })

  it("shows bulk operations exactly matching the bulk bar when the row is inside the multi-selection", async () => {
    const user = userEvent.setup()
    const items = [summary("item_1", "Router admin"), summary("item_2", "Switch admin", { folderId: "folder_1" })]
    await renderScreen(items)
    await enterSelectionMode(user)
    await user.click(screen.getByRole("checkbox", { name: "Select Router admin for bulk actions" }))
    await user.click(screen.getByRole("checkbox", { name: "Select Switch admin for bulk actions" }))
    fireEvent.contextMenu(rowOf("Router admin"))
    await waitFor(() => expect(screen.getByRole("menu")).toBeInTheDocument())
    expect(screen.getByText("2 credentials selected")).toBeInTheDocument()
    expect(screen.getByRole("menuitem", { name: "Move to folder…" })).toBeInTheDocument()
    expect(screen.getByRole("menuitem", { name: "Move to vault root" })).toBeInTheDocument()
    expect(screen.getByRole("menuitem", { name: "Add tags…" })).toBeInTheDocument()
    expect(screen.getByRole("menuitem", { name: "Remove tags…" })).toBeInTheDocument()
    expect(screen.getByRole("menuitem", { name: "Clear selection" })).toBeInTheDocument()
    // Single-credential operations are absent in the multi-selection menu.
    expect(screen.queryByRole("menuitem", { name: "Open" })).toBeNull()
    expect(screen.queryByRole("menuitem", { name: "Rename…" })).toBeNull()
  })

  it("bulk move to root targets every selected credential atomically", async () => {
    const user = userEvent.setup()
    const items = [summary("item_1", "Router admin", { folderId: "folder_1" }), summary("item_2", "Switch admin", { folderId: "folder_1" })]
    await renderScreen(items)
    await enterSelectionMode(user)
    vi.mocked(invoke).mockImplementation(async (command: string) => {
      if (command === "credential_bulk_move") return { credentialIds: ["item_1", "item_2"], vaultRevision: 6 }
      return { items: [] }
    })
    await user.click(screen.getByRole("checkbox", { name: "Select Router admin for bulk actions" }))
    await user.click(screen.getByRole("checkbox", { name: "Select Switch admin for bulk actions" }))
    fireEvent.contextMenu(rowOf("Switch admin"))
    await user.click(await screen.findByRole("menuitem", { name: "Move to vault root" }))
    await waitFor(() =>
      expect(vi.mocked(invoke)).toHaveBeenCalledWith("credential_bulk_move", {
        request: expect.objectContaining({
          references: [{ id: "item_1" }, { id: "item_2" }],
          expectedRevisions: [3, 3],
        }),
      }),
    )
  })

  it("preserves the multi-selection when the right-clicked row is inside it", async () => {
    const user = userEvent.setup()
    const items = [summary("item_1", "Router admin"), summary("item_2", "Switch admin")]
    await renderScreen(items)
    await enterSelectionMode(user)
    await user.click(screen.getByRole("checkbox", { name: "Select Router admin for bulk actions" }))
    await user.click(screen.getByRole("checkbox", { name: "Select Switch admin for bulk actions" }))
    fireEvent.contextMenu(rowOf("Router admin"))
    await waitFor(() => expect(screen.getByRole("menu")).toBeInTheDocument())
    fireEvent.keyDown(document, { key: "Escape" })
    await waitFor(() => expect(screen.getByText(/2\s+selected/)).toBeInTheDocument())
    expect(screen.getByRole("checkbox", { name: "Select Switch admin for bulk actions" })).toBeChecked()
    expect(screen.getByRole("checkbox", { name: "Select Router admin for bulk actions" })).toBeChecked()
  })

  it("collapses the selection to the row when right-clicking outside the multi-selection", async () => {
    const user = userEvent.setup()
    const items = [
      summary("item_1", "Router admin"),
      summary("item_2", "Switch admin"),
      summary("item_3", "Firewall admin"),
    ]
    await renderScreen(items)
    await enterSelectionMode(user)
    await user.click(screen.getByRole("checkbox", { name: "Select Router admin for bulk actions" }))
    await user.click(screen.getByRole("checkbox", { name: "Select Switch admin for bulk actions" }))
    fireEvent.contextMenu(rowOf("Firewall admin"))
    await waitFor(() => expect(screen.getByRole("menu")).toBeInTheDocument())
    // Single-credential operations are offered for the collapsed target.
    expect(screen.getByRole("menuitem", { name: "Open" })).toBeInTheDocument()
    fireEvent.keyDown(document, { key: "Escape" })
    await waitFor(() =>
      expect(screen.getByRole("checkbox", { name: "Select Firewall admin for bulk actions" })).toBeChecked(),
    )
    expect(screen.getByRole("checkbox", { name: "Select Router admin for bulk actions" })).not.toBeChecked()
    expect(screen.getByRole("checkbox", { name: "Select Switch admin for bulk actions" })).not.toBeChecked()
  })

  it("clear selection empties the multi-selection", async () => {
    const user = userEvent.setup()
    const items = [summary("item_1", "Router admin"), summary("item_2", "Switch admin")]
    await renderScreen(items)
    await enterSelectionMode(user)
    await user.click(screen.getByRole("checkbox", { name: "Select Router admin for bulk actions" }))
    await user.click(screen.getByRole("checkbox", { name: "Select Switch admin for bulk actions" }))
    fireEvent.contextMenu(rowOf("Router admin"))
    await user.click(await screen.findByRole("menuitem", { name: "Clear selection" }))
    await waitFor(() =>
      expect(screen.getByRole("checkbox", { name: "Select Router admin for bulk actions" })).not.toBeChecked(),
    )
    expect(screen.getByRole("checkbox", { name: "Select Switch admin for bulk actions" })).not.toBeChecked()
  })

  it("invokes the row click selection through the Open menu item", async () => {
    const user = userEvent.setup()
    const items = [summary("item_1", "Router admin"), summary("item_2", "Switch admin")]
    const service = await renderScreen(items)
    fireEvent.contextMenu(rowOf("Switch admin"))
    await user.click(await screen.findByRole("menuitem", { name: "Open" }))
    await waitFor(() =>
      expect(service.get).toHaveBeenCalledWith(
        expect.objectContaining({ reference: { id: "item_2" } }),
      ),
    )
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Switch admin" })).toBeInTheDocument(),
    )
  })

  it("does not regress row drag-and-drop data", async () => {
    await renderScreen([summary("item_1", "Router admin")])
    const row = rowOf("Router admin")
    const data = new Map<string, string>()
    const dataTransfer = {
      setData: (type: string, value: string) => data.set(type, value),
      getData: (type: string) => data.get(type) ?? "",
      effectAllowed: "",
    }
    fireEvent.dragStart(row, { dataTransfer })
    expect(data.get("application/x-kavrix-credential-id")).toBe("item_1")
  })
})
