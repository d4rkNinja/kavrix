import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeAll, describe, expect, it, vi } from "vitest"

import type { FolderDetails, FolderTreeNode, OrganizationService } from "../contracts"
import { FolderPicker } from "./FolderPicker"

beforeAll(() => {
  if (!("getAnimations" in Element.prototype)) {
    Object.defineProperty(Element.prototype, "getAnimations", {
      configurable: true,
      writable: true,
      value: () => [],
    })
  }
})

function folder(id: string, name: string, path: string): FolderDetails {
  return {
    id,
    name,
    path,
    sortOrder: 0,
    credentialCount: 0,
    childCount: 0,
    revision: 0,
    createdAt: "2024-01-01T00:00:00.000Z",
    updatedAt: "2024-01-01T00:00:00.000Z",
  }
}

const infra = folder("folder_1", "Infrastructure", "/Infrastructure")
const routers = folder("folder_2", "Routers", "/Infrastructure/Routers")

function fakeService(tree: FolderTreeNode[]): OrganizationService {
  return {
    isBackendAvailable: () => true,
    folderTree: vi.fn(async () => tree),
  } as unknown as OrganizationService
}

const tree: FolderTreeNode[] = [
  { folder: infra, children: [{ folder: routers, children: [] }] },
]

describe("FolderPicker", () => {
  it("selecting a folder option passes its engine folder id to onChange", async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    render(<FolderPicker service={fakeService(tree)} value="" onChange={onChange} />)
    await waitFor(() => expect(screen.getByRole("button", { name: "Folder" })).toHaveTextContent("Vault root"))
    await user.click(screen.getByRole("button", { name: "Folder" }))
    await user.click(await screen.findByRole("option", { name: "/Infrastructure" }))
    expect(onChange).toHaveBeenCalledWith("folder_1")
  })

  it("selecting the vault root maps back to the empty string", async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    render(<FolderPicker service={fakeService(tree)} value="folder_1" onChange={onChange} />)
    await waitFor(() => expect(screen.getByRole("button", { name: "Folder" })).toHaveTextContent("/Infrastructure"))
    await user.click(screen.getByRole("button", { name: "Folder" }))
    await user.click(await screen.findByRole("option", { name: "Vault root" }))
    expect(onChange).toHaveBeenCalledWith("")
  })

  it("renders the current folder path before the popup is ever opened", async () => {
    render(<FolderPicker service={fakeService(tree)} value="folder_2" onChange={() => {}} />)
    // Nested paths keep their hierarchy in the trigger, and the trigger
    // never falls back to the raw folder id.
    await waitFor(() => expect(screen.getByRole("button", { name: "Folder" })).toHaveTextContent("/Infrastructure/Routers"))
    expect(screen.getByRole("button", { name: "Folder" })).not.toHaveTextContent("folder_2")
  })

  it("excludes the moving folder itself but keeps the vault root available", async () => {
    const user = userEvent.setup()
    render(<FolderPicker service={fakeService(tree)} value="" onChange={() => {}} excludeFolderId="folder_1" />)
    await waitFor(() => expect(screen.getByRole("button", { name: "Folder" })).toHaveTextContent("Vault root"))
    await user.click(screen.getByRole("button", { name: "Folder" }))
    await screen.findByRole("option", { name: "Vault root" })
    expect(screen.queryByRole("option", { name: "/Infrastructure" })).toBeNull()
    expect(screen.getByRole("option", { name: /Routers/ })).toBeInTheDocument()
  })

  it("honours the disabled state on the trigger", async () => {
    render(<FolderPicker service={fakeService(tree)} value="" onChange={() => {}} disabled />)
    await waitFor(() => expect(screen.getByRole("button", { name: "Folder" })).toHaveTextContent("Vault root"))
    expect(screen.getByRole("button", { name: "Folder" })).toBeDisabled()
  })

  it("searches folders by path", async () => {
    const user = userEvent.setup()
    render(<FolderPicker service={fakeService(tree)} value="" onChange={() => {}} />)
    await waitFor(() => expect(screen.getByRole("button", { name: "Folder" })).toHaveTextContent("Vault root"))
    await user.click(screen.getByRole("button", { name: "Folder" }))
    await screen.findByRole("option", { name: "/Infrastructure" })
    await user.type(screen.getByLabelText("Search folders"), "routers")
    expect(screen.getByRole("option", { name: "/Infrastructure/Routers" })).toBeInTheDocument()
    expect(screen.queryByRole("option", { name: "/Infrastructure" })).toBeNull()
  })

  it("creates a folder inline and preselects it by stable id", async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    const service = {
      isBackendAvailable: () => true,
      folderTree: vi.fn(async () => tree),
      folderCreate: vi.fn(async () => ({
        folderId: "folder_new",
        folderRevision: 0,
        vaultRevision: 7,
        affectedFolders: 0,
        affectedCredentials: 0,
        affectedNotes: 0,
      })),
    } as unknown as OrganizationService
    render(<FolderPicker service={service} value="" onChange={onChange} allowCreate />)
    await waitFor(() => expect(screen.getByRole("button", { name: "Folder" })).toHaveTextContent("Vault root"))
    await user.click(screen.getByRole("button", { name: "Folder" }))
    await screen.findByRole("option", { name: "Vault root" })
    await user.click(screen.getByRole("button", { name: "New folder" }))
    await user.type(screen.getByLabelText("New folder name"), "Staging")
    await user.click(screen.getByRole("button", { name: "Create folder" }))
    expect(service.folderCreate).toHaveBeenCalledWith({ name: "Staging" })
    expect(onChange).toHaveBeenCalledWith("folder_new")
  })

  it("arrow keys move through rows and Enter selects", async () => {
    const onChange = vi.fn()
    render(<FolderPicker service={fakeService(tree)} value="" onChange={onChange} />)
    await waitFor(() => expect(screen.getByRole("button", { name: "Folder" })).toHaveTextContent("Vault root"))
    fireEvent.click(screen.getByRole("button", { name: "Folder" }))
    const search = await screen.findByLabelText("Search folders")
    fireEvent.keyDown(search, { key: "ArrowDown" })
    fireEvent.keyDown(search, { key: "Enter" })
    expect(onChange).toHaveBeenCalledWith("folder_1")
  })
})
