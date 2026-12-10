import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeAll, describe, expect, it, vi } from "vitest"

import { OrganizationSidebar, type OrganizationSelection } from "./components/OrganizationSidebar"
import type { FolderDetails, FolderTreeNode, OrganizationService, TagDetails } from "./contracts"

beforeAll(() => {
  if (!("getAnimations" in Element.prototype)) {
    Object.defineProperty(Element.prototype, "getAnimations", {
      configurable: true,
      writable: true,
      value: () => [],
    })
  }
})

function folder(id: string, name: string, extra: Partial<FolderDetails> = {}): FolderDetails {
  return {
    id,
    name,
    path: `/${name}`,
    sortOrder: 0,
    credentialCount: 2,
    childCount: 0,
    revision: 5,
    createdAt: "2024-01-01T00:00:00.000Z",
    updatedAt: "2024-01-01T00:00:00.000Z",
    ...extra,
  }
}

function tag(id: string, name: string, extra: Partial<TagDetails> = {}): TagDetails {
  return {
    id,
    name,
    normalizedName: name.toLowerCase(),
    usageCount: 3,
    noteUsageCount: 0,
    revision: 7,
    createdAt: "2024-01-01T00:00:00.000Z",
    updatedAt: "2024-01-01T00:00:00.000Z",
    ...extra,
  }
}

const infra = folder("folder_1", "Infrastructure")
const prod = tag("tag_1", "prod")
const legacy = tag("tag_2", "legacy")

function makeService(overrides: Partial<OrganizationService> = {}): OrganizationService {
  const tree: FolderTreeNode[] = [{ folder: infra, children: [] }]
  return {
    isBackendAvailable: () => true,
    folderTree: vi.fn(async () => tree),
    folderCreate: vi.fn(async () => ({ folderId: "folder_new", folderRevision: 0, vaultRevision: 9, affectedFolders: 0, affectedCredentials: 0, affectedNotes: 0 })),
    folderUpdate: vi.fn(async () => ({ folderId: "folder_1", folderRevision: 6, vaultRevision: 9, affectedFolders: 0, affectedCredentials: 0, affectedNotes: 0 })),
    folderMove: vi.fn(async () => ({ folderId: "folder_1", folderRevision: 6, vaultRevision: 9, affectedFolders: 0, affectedCredentials: 0, affectedNotes: 0 })),
    folderRemove: vi.fn(async () => ({ folderId: "folder_1", folderRevision: 6, vaultRevision: 9, affectedFolders: 0, affectedCredentials: 0, affectedNotes: 0 })),
    tagList: vi.fn(async () => [prod, legacy]),
    tagCreate: vi.fn(async () => ({ tagId: "tag_new", tagRevision: 0, vaultRevision: 9, affectedCredentials: 0, affectedNotes: 0 })),
    tagUpdate: vi.fn(async () => ({ tagId: "tag_1", tagRevision: 8, vaultRevision: 9, affectedCredentials: 0, affectedNotes: 0 })),
    tagAssign: vi.fn(),
    tagMerge: vi.fn(async () => ({ tagId: "tag_2", tagRevision: 8, vaultRevision: 9, affectedCredentials: 3, affectedNotes: 0 })),
    tagUnassign: vi.fn(),
    tagRemove: vi.fn(async () => ({ tagId: "tag_1", tagRevision: 8, vaultRevision: 9, affectedCredentials: 3, affectedNotes: 0 })),
    credentialMove: vi.fn(async () => ({ credentialIds: [], vaultRevision: 9 })),
    ...overrides,
  }
}

async function renderSidebar(service = makeService(), selection: OrganizationSelection = { kind: "all" }) {
  const onSelect = vi.fn()
  const onChanged = vi.fn()
  const onCreateCredential = vi.fn()
  render(
    <OrganizationSidebar
      service={service}
      selection={selection}
      section="credentials"
      onSectionChange={() => {}}
      onSelect={onSelect}
      onCreateCredential={onCreateCredential}
      onChanged={onChanged}
    />,
  )
  await waitFor(() => expect(screen.getByText("Infrastructure")).toBeInTheDocument())
  await waitFor(() => expect(screen.getByText("prod")).toBeInTheDocument())
  return { service, onSelect, onChanged, onCreateCredential }
}

function folderRow(name: string): HTMLElement {
  const label = screen.getByText(name)
  const row = label.closest("button")
  if (!row) throw new Error(`no folder row for ${name}`)
  return row
}

function tagBadge(name: string): HTMLElement {
  const badges = screen.getAllByText(name)
  for (const badge of badges) {
    const row = badge.closest("button")
    if (row) return row
  }
  throw new Error(`no tag badge for ${name}`)
}

describe("folder context menu", () => {
  it("opens on right-click with the folder operation set", async () => {
    await renderSidebar()
    fireEvent.contextMenu(folderRow("Infrastructure"))
    await waitFor(() => expect(screen.getByRole("menu")).toBeInTheDocument())
    for (const label of ["Filter by folder", "New credential here", "New subfolder", "Rename…", "Move to new parent…", "Remove folder…"]) {
      expect(screen.getByRole("menuitem", { name: label })).toBeInTheDocument()
    }
    // Removal is styled destructive, consistent with the destructive hover action.
    expect(screen.getByRole("menuitem", { name: "Remove folder…" })).toHaveAttribute("data-variant", "destructive")
  })

  it("offers clear filter instead of filter when the folder is already selected", async () => {
    await renderSidebar(makeService(), { kind: "folder", folder: infra })
    fireEvent.contextMenu(folderRow("Infrastructure"))
    await waitFor(() => expect(screen.getByRole("menuitem", { name: "Clear filter" })).toBeInTheDocument())
    expect(screen.queryByRole("menuitem", { name: "Filter by folder" })).toBeNull()
  })

  it("filter by folder invokes the same selection handler as clicking the row", async () => {
    const user = userEvent.setup()
    const { onSelect } = await renderSidebar()
    fireEvent.contextMenu(folderRow("Infrastructure"))
    await user.click(await screen.findByRole("menuitem", { name: "Filter by folder" }))
    expect(onSelect).toHaveBeenCalledWith({ kind: "folder", folder: infra })
  })

  it("new credential here invokes the create callback with the exact folder", async () => {
    const user = userEvent.setup()
    const { onCreateCredential } = await renderSidebar()
    fireEvent.contextMenu(folderRow("Infrastructure"))
    await user.click(await screen.findByRole("menuitem", { name: "New credential here" }))
    expect(onCreateCredential).toHaveBeenCalledTimes(1)
    expect(onCreateCredential).toHaveBeenCalledWith(infra)
  })

  it("new subfolder opens the shared create-folder editor with the parent prefilled", async () => {
    const user = userEvent.setup()
    const { service } = await renderSidebar()
    fireEvent.contextMenu(folderRow("Infrastructure"))
    await user.click(await screen.findByRole("menuitem", { name: "New subfolder" }))
    // The exact dialog the toolbar create-folder button opens.
    expect(await screen.findByText("Create folder")).toBeInTheDocument()
    // The styled select trigger displays the prefilled parent's path.
    expect(screen.getByLabelText("Parent folder")).toHaveTextContent("/Infrastructure")
    await user.type(screen.getByLabelText("Name"), "Routers")
    await user.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() =>
      expect(service.folderCreate).toHaveBeenCalledWith({ name: "Routers", parent: "folder_1" }),
    )
  })

  it("choosing vault root in the parent dropdown submits no parent", async () => {
    const user = userEvent.setup()
    const { service } = await renderSidebar()
    fireEvent.contextMenu(folderRow("Infrastructure"))
    await user.click(await screen.findByRole("menuitem", { name: "New subfolder" }))
    expect(await screen.findByText("Create folder")).toBeInTheDocument()
    expect(screen.getByLabelText("Parent folder")).toHaveTextContent("/Infrastructure")
    // Selecting the root maps back to the engine's empty parent vocabulary.
    await user.click(screen.getByLabelText("Parent folder"))
    await user.click(await screen.findByRole("option", { name: "Vault root" }))
    expect(screen.getByLabelText("Parent folder")).toHaveTextContent("Vault root")
    await user.type(screen.getByLabelText("Name"), "Top level")
    await user.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() => expect(service.folderCreate).toHaveBeenCalledWith({ name: "Top level" }))
  })

  it("choosing a folder in the parent dropdown submits its folder id", async () => {
    const user = userEvent.setup()
    const { service } = await renderSidebar()
    await user.click(screen.getByRole("button", { name: "Create folder" }))
    expect(await screen.findByText("Create folder")).toBeInTheDocument()
    // The default parent is the vault root.
    expect(screen.getByLabelText("Parent folder")).toHaveTextContent("Vault root")
    await user.click(screen.getByLabelText("Parent folder"))
    await user.click(await screen.findByRole("option", { name: "/Infrastructure" }))
    await user.type(screen.getByLabelText("Name"), "Nested")
    await user.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() =>
      expect(service.folderCreate).toHaveBeenCalledWith({ name: "Nested", parent: "folder_1" }),
    )
  })

  it("rename opens the same editor the hover rename button uses, prefilled with the name", async () => {
    const user = userEvent.setup()
    const { service } = await renderSidebar()
    fireEvent.contextMenu(folderRow("Infrastructure"))
    await user.click(await screen.findByRole("menuitem", { name: "Rename…" }))
    expect(await screen.findByText("Rename folder")).toBeInTheDocument()
    const input = screen.getByLabelText("Name")
    expect(input).toHaveValue("Infrastructure")
    await user.clear(input)
    await user.type(input, "Core infrastructure")
    await user.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() =>
      expect(service.folderUpdate).toHaveBeenCalledWith({
        reference: "folder_1",
        expectedRevision: 5,
        name: "Core infrastructure",
      }),
    )
  })

  it("move to new parent opens the shared folder move dialog", async () => {
    const user = userEvent.setup()
    await renderSidebar()
    fireEvent.contextMenu(folderRow("Infrastructure"))
    await user.click(await screen.findByRole("menuitem", { name: "Move to new parent…" }))
    expect(await screen.findByRole("heading", { name: "Move folder" })).toBeInTheDocument()
  })

  it("folder editor picks icon and color through the shared pickers on create", async () => {
    const user = userEvent.setup()
    const { service } = await renderSidebar()
    await user.click(screen.getByRole("button", { name: "Create folder" }))
    expect(await screen.findByText("Create folder")).toBeInTheDocument()
    await user.type(screen.getByLabelText("Name"), "Network")
    await user.click(screen.getByRole("button", { name: /Icon \(optional\): No icon/ }))
    await user.type(await screen.findByLabelText("Search icons"), "globe")
    await user.click(await screen.findByRole("radio", { name: "Globe" }))
    fireEvent.click(screen.getByRole("radio", { name: "Green" }))
    await user.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() =>
      expect(service.folderCreate).toHaveBeenCalledWith({
        name: "Network",
        icon: "globe",
        color: "#22c55e",
      }),
    )
  })

  it("folder rename clears icon and color with explicit flags when reset in the pickers", async () => {
    const user = userEvent.setup()
    const marked = folder("folder_1", "Infrastructure", { icon: "server", color: "#3b82f6" })
    const service = makeService()
    ;(service.folderTree as ReturnType<typeof vi.fn>).mockResolvedValue([{ folder: marked, children: [] }])
    await renderSidebar(service)
    fireEvent.contextMenu(folderRow("Infrastructure"))
    await user.click(await screen.findByRole("menuitem", { name: "Rename…" }))
    expect(await screen.findByText("Rename folder")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: /Icon \(optional\): Server/ }))
    await user.click(await screen.findByRole("button", { name: "No icon" }))
    fireEvent.click(screen.getByRole("radio", { name: "No color" }))
    await user.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() =>
      expect(service.folderUpdate).toHaveBeenCalledWith({
        reference: "folder_1",
        expectedRevision: 5,
        name: "Infrastructure",
        clearIcon: true,
        clearColor: true,
      }),
    )
  })

  it("removal always routes through the strategy confirmation and never fires directly", async () => {
    const user = userEvent.setup()
    const { service } = await renderSidebar()
    fireEvent.contextMenu(folderRow("Infrastructure"))
    await user.click(await screen.findByRole("menuitem", { name: "Remove folder…" }))
    expect(await screen.findByText("Remove folder?")).toBeInTheDocument()
    expect(service.folderRemove).not.toHaveBeenCalled()
    await user.click(screen.getByLabelText("Content handling"))
    await user.click(await screen.findByRole("option", { name: "Only if empty" }))
    await user.click(screen.getByRole("button", { name: "Remove folder" }))
    await waitFor(() =>
      expect(service.folderRemove).toHaveBeenCalledWith({
        reference: "folder_1",
        expectedRevision: 5,
        strategy: "empty",
        confirmed: false,
      }),
    )
  })

  it("recursive removal requires the explicit strategy choice and confirms destructively", async () => {
    const user = userEvent.setup()
    const { service } = await renderSidebar()
    fireEvent.contextMenu(folderRow("Infrastructure"))
    await user.click(await screen.findByRole("menuitem", { name: "Remove folder…" }))
    await user.click(await screen.findByLabelText("Content handling"))
    await user.click(await screen.findByRole("option", { name: "Recursively archive contents" }))
    await user.click(screen.getByRole("button", { name: "Remove folder" }))
    await waitFor(() =>
      expect(service.folderRemove).toHaveBeenCalledWith({
        reference: "folder_1",
        expectedRevision: 5,
        strategy: "recursive",
        confirmed: true,
      }),
    )
  })
})

describe("tag context menu", () => {
  it("opens on right-click with the tag operation set", async () => {
    await renderSidebar()
    fireEvent.contextMenu(tagBadge("prod"))
    await waitFor(() => expect(screen.getByRole("menu")).toBeInTheDocument())
    expect(screen.getByRole("menuitem", { name: "Filter by tag" })).toBeInTheDocument()
    expect(screen.getByRole("menuitem", { name: "Rename…" })).toBeInTheDocument()
    expect(screen.getByRole("menuitem", { name: "Change color" })).toBeInTheDocument()
    expect(screen.getByRole("menuitem", { name: "Merge into another tag…" })).toBeInTheDocument()
    expect(screen.getByRole("menuitem", { name: "Remove tag…" })).toBeInTheDocument()
    expect(screen.getByRole("menuitem", { name: "Remove tag…" })).toHaveAttribute("data-variant", "destructive")
  })

  it("filter by tag invokes the same selection handler as clicking the badge", async () => {
    const user = userEvent.setup()
    const { onSelect } = await renderSidebar()
    fireEvent.contextMenu(tagBadge("prod"))
    await user.click(await screen.findByRole("menuitem", { name: "Filter by tag" }))
    expect(onSelect).toHaveBeenCalledWith({ kind: "tag", tag: prod })
  })

  it("rename opens the shared editor prefilled, same as double-clicking the badge", async () => {
    const user = userEvent.setup()
    const { service } = await renderSidebar()
    fireEvent.contextMenu(tagBadge("prod"))
    await user.click(await screen.findByRole("menuitem", { name: "Rename…" }))
    expect(await screen.findByText("Edit tag")).toBeInTheDocument()
    const input = screen.getByLabelText("Tag name")
    expect(input).toHaveValue("prod")
    await user.clear(input)
    await user.type(input, "production")
    await user.click(screen.getByRole("button", { name: "Save changes" }))
    await waitFor(() =>
      expect(service.tagUpdate).toHaveBeenCalledWith({
        reference: "tag_1",
        expectedRevision: 7,
        name: "production",
      }),
    )
  })

  it("change color submenu uses the shared palette operation", async () => {
    const { service } = await renderSidebar()
    fireEvent.contextMenu(tagBadge("prod"))
    const trigger = await screen.findByRole("menuitem", { name: "Change color" })
    fireEvent.pointerEnter(trigger)
    fireEvent.pointerMove(trigger)
    fireEvent.mouseMove(trigger)
    fireEvent.mouseOver(trigger)
    const colorItem = await screen.findByRole("menuitem", { name: "Blue" }, { timeout: 3000 })
    fireEvent.click(colorItem)
    await waitFor(() =>
      expect(service.tagUpdate).toHaveBeenCalledWith({
        reference: "tag_1",
        expectedRevision: 7,
        color: "#3b82f6",
      }),
    )
  })

  it("clearing the color passes clearColor through the same operation", async () => {
    const { service } = await renderSidebar()
    fireEvent.contextMenu(tagBadge("prod"))
    const trigger = await screen.findByRole("menuitem", { name: "Change color" })
    fireEvent.pointerEnter(trigger)
    fireEvent.pointerMove(trigger)
    fireEvent.mouseMove(trigger)
    fireEvent.mouseOver(trigger)
    // The active color carries a Check icon, so match the prefix.
    const clearItem = await screen.findByRole("menuitem", { name: /No color/ }, { timeout: 3000 })
    fireEvent.click(clearItem)
    await waitFor(() =>
      expect(service.tagUpdate).toHaveBeenCalledWith({
        reference: "tag_1",
        expectedRevision: 7,
        clearColor: true,
      }),
    )
  })

  it("merge opens the tag manager with the merge confirmation already engaged", async () => {
    const user = userEvent.setup()
    const { service } = await renderSidebar()
    fireEvent.contextMenu(tagBadge("prod"))
    await user.click(await screen.findByRole("menuitem", { name: "Merge into another tag…" }))
    // The manager opens and the merge confirmation — the exact dialog the
    // manager's own merge row button produces — is already engaged.
    expect(await screen.findByText("Manage tags")).toBeInTheDocument()
    expect(await screen.findByText("Merge tag")).toBeInTheDocument()
    expect(service.tagMerge).not.toHaveBeenCalled()
    // Searchable radiogroup target list replaces the old select dropdown.
    await user.click(await screen.findByRole("radio", { name: /legacy/ }))
    await user.click(screen.getByRole("button", { name: "Merge tags" }))
    await waitFor(() =>
      expect(service.tagMerge).toHaveBeenCalledWith({
        source: "tag_1",
        target: "tag_2",
        expectedRevision: 7,
      }),
    )
  })

  it("remove opens the tag manager removal confirmation and requires explicit confirmation", async () => {
    const user = userEvent.setup()
    const { service } = await renderSidebar()
    fireEvent.contextMenu(tagBadge("prod"))
    await user.click(await screen.findByRole("menuitem", { name: "Remove tag…" }))
    expect(await screen.findByText("Manage tags")).toBeInTheDocument()
    expect(await screen.findByText("Remove tag?")).toBeInTheDocument()
    expect(service.tagRemove).not.toHaveBeenCalled()
    await user.click(screen.getByRole("button", { name: "Remove tag" }))
    await waitFor(() =>
      expect(service.tagRemove).toHaveBeenCalledWith({
        reference: "tag_1",
        expectedRevision: 7,
        confirmed: true,
      }),
    )
  })
})
