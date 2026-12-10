import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest"

import { invoke } from "@tauri-apps/api/core"
import type { CredentialDetails } from "@/features/credentials/contracts"
import type { NoteMetadata, NoteService } from "./contracts"
import { SecureNotesScreen } from "./screens/SecureNotesScreen"
import { AttachedNotes } from "./components/AttachedNotes"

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

function note(id: string, title: string, extra: Partial<NoteMetadata> = {}): NoteMetadata {
  return {
    id,
    title,
    format: "plain",
    sensitivity: "standard",
    tags: [],
    tagIds: [],
    pinned: false,
    revision: 2,
    createdAt: "2024-01-01T00:00:00.000Z",
    updatedAt: "2024-01-01T00:00:00.000Z",
    ...extra,
  }
}

function makeNoteService(notes: NoteMetadata[], overrides: Partial<NoteService> = {}): NoteService {
  return {
    isBackendAvailable: () => true,
    list: vi.fn(async () => notes),
    listArchived: vi.fn(async () => [] as NoteMetadata[]),
    listForCredential: vi.fn(async () => notes),
    create: vi.fn(async () => ({ noteId: "note_new", noteRevision: 0, vaultRevision: 4 })),
    update: vi.fn(async () => ({ noteId: notes[0]?.id ?? "note_1", noteRevision: 3, vaultRevision: 4 })),
    reveal: vi.fn(async () => "secret content"),
    copy: vi.fn(async () => {}),
    pin: vi.fn(async () => ({ noteId: "note_1", noteRevision: 3, vaultRevision: 4 })),
    unpin: vi.fn(async () => ({ noteId: "note_1", noteRevision: 3, vaultRevision: 4 })),
    remove: vi.fn(async () => ({ noteId: "note_1", noteRevision: 3, vaultRevision: 4 })),
    duplicate: vi.fn(async () => ({ noteId: "note_copy", noteRevision: 0, vaultRevision: 5 })),
    historyList: vi.fn(async () => []),
    historyReveal: vi.fn(async () => "earlier content"),
    historyRestore: vi.fn(async () => ({ noteId: "note_1", noteRevision: 4, vaultRevision: 6 })),
    restoreArchived: vi.fn(async () => ({ noteId: "note_1", noteRevision: 4, vaultRevision: 6 })),
    ...overrides,
  }
}

beforeEach(() => {
  vi.mocked(invoke).mockImplementation(async () => ({ items: [] }))
})

async function renderScreen(service: NoteService, firstTitle = "Recovery procedure") {
  render(<SecureNotesScreen service={service} />)
  await waitFor(() => expect(screen.getByText(firstTitle)).toBeInTheDocument())
}

function rowOf(title: string): HTMLElement {
  const label = screen.getByText(title)
  const row = label.closest("button")
  if (!row) throw new Error(`no note row for ${title}`)
  return row
}

const standalone = note("note_1", "Recovery procedure")
const attached = note("note_2", "Router note", { credentialId: "cred_1" })

describe("secure notes screen context menu", () => {
  it("opens on right-click with the full operation set for standalone notes", async () => {
    await renderScreen(makeNoteService([standalone]))
    fireEvent.contextMenu(rowOf("Recovery procedure"))
    await waitFor(() => expect(screen.getByRole("menu")).toBeInTheDocument())
    for (const label of ["Open", "Edit…", "Rename…", "Reveal content…", "Copy content…", "Pin", "Folder & tags…", "Remove…"]) {
      expect(screen.getByRole("menuitem", { name: label })).toBeInTheDocument()
    }
    expect(screen.getByRole("menuitem", { name: "Remove…" })).toHaveAttribute("data-variant", "destructive")
  })

  it("omits folder and tag assignment for credential-attached notes", async () => {
    await renderScreen(makeNoteService([attached]), "Router note")
    fireEvent.contextMenu(rowOf("Router note"))
    await waitFor(() => expect(screen.getByRole("menu")).toBeInTheDocument())
    expect(screen.getByRole("menuitem", { name: "Open" })).toBeInTheDocument()
    expect(screen.getByRole("menuitem", { name: "Rename…" })).toBeInTheDocument()
    // Attached notes inherit organization from their credential and the engine
    // rejects direct folder/tag mutation, so the item must not be offered.
    expect(screen.queryByRole("menuitem", { name: "Folder & tags…" })).toBeNull()
  })

  it("selects the note when the menu opens", async () => {
    await renderScreen(makeNoteService([standalone]))
    fireEvent.contextMenu(rowOf("Recovery procedure"))
    await waitFor(() => expect(screen.getByRole("menu")).toBeInTheDocument())
    fireEvent.keyDown(document, { key: "Escape" })
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Recovery procedure" })).toBeInTheDocument(),
    )
  })

  it("reveal routes through the explicit confirmation before any plaintext operation", async () => {
    const user = userEvent.setup()
    const service = makeNoteService([standalone])
    await renderScreen(service)
    fireEvent.contextMenu(rowOf("Recovery procedure"))
    await user.click(await screen.findByRole("menuitem", { name: "Reveal content…" }))
    expect(await screen.findByText("Reveal secure note?")).toBeInTheDocument()
    expect(service.reveal).not.toHaveBeenCalled()
    await user.click(screen.getByRole("button", { name: "Reveal note" }))
    await waitFor(() =>
      expect(service.reveal).toHaveBeenCalledWith({ reference: "note_1", confirmed: true }),
    )
  })

  it("copy routes through the clipboard confirmation", async () => {
    const user = userEvent.setup()
    const service = makeNoteService([standalone])
    await renderScreen(service)
    fireEvent.contextMenu(rowOf("Recovery procedure"))
    await user.click(await screen.findByRole("menuitem", { name: "Copy content…" }))
    expect(await screen.findByText("Copy secure note?")).toBeInTheDocument()
    expect(service.copy).not.toHaveBeenCalled()
    await user.click(screen.getByRole("button", { name: "Copy note" }))
    await waitFor(() =>
      expect(service.copy).toHaveBeenCalledWith({ reference: "note_1", confirmed: true, autoClearSeconds: 45 }),
    )
  })

  it("removal never bypasses the destructive confirmation", async () => {
    const user = userEvent.setup()
    const service = makeNoteService([standalone])
    await renderScreen(service)
    fireEvent.contextMenu(rowOf("Recovery procedure"))
    await user.click(await screen.findByRole("menuitem", { name: "Remove…" }))
    expect(await screen.findByText("Remove secure note?")).toBeInTheDocument()
    expect(service.remove).not.toHaveBeenCalled()
    await user.click(screen.getByRole("button", { name: "Remove note" }))
    await waitFor(() =>
      expect(service.remove).toHaveBeenCalledWith({ reference: "note_1", expectedRevision: 2, confirmed: true }),
    )
  })

  it("pin invokes the same direct operation as the detail-pane pin button", async () => {
    const user = userEvent.setup()
    const service = makeNoteService([standalone])
    await renderScreen(service)
    fireEvent.contextMenu(rowOf("Recovery procedure"))
    await user.click(await screen.findByRole("menuitem", { name: "Pin" }))
    await waitFor(() => expect(service.pin).toHaveBeenCalledWith({ reference: "note_1" }))
  })

  it("rename uses the shared note-update operation without any credential reference", async () => {
    const user = userEvent.setup()
    const service = makeNoteService([attached])
    await renderScreen(service, "Router note")
    fireEvent.contextMenu(rowOf("Router note"))
    await user.click(await screen.findByRole("menuitem", { name: "Rename…" }))
    expect(await screen.findByText("Rename secure note")).toBeInTheDocument()
    const input = screen.getByLabelText("Title")
    expect(input).toHaveValue("Router note")
    await user.clear(input)
    await user.type(input, "Router runbook")
    await user.click(screen.getByRole("button", { name: "Rename" }))
    await waitFor(() =>
      expect(service.update).toHaveBeenCalledWith({
        reference: "note_2",
        expectedRevision: 2,
        title: "Router runbook",
      }),
    )
    const request = vi.mocked(service.update).mock.calls[0][0] as Record<string, unknown>
    expect(request).not.toHaveProperty("credential")
    expect(request).not.toHaveProperty("content")
  })

  it("folder and tags opens the organization dialog using the same update operation", async () => {
    const user = userEvent.setup()
    const service = makeNoteService([standalone])
    await renderScreen(service)
    fireEvent.contextMenu(rowOf("Recovery procedure"))
    await user.click(await screen.findByRole("menuitem", { name: "Folder & tags…" }))
    expect(await screen.findByText("Note folder and tags")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Save organization" }))
    await waitFor(() =>
      expect(service.update).toHaveBeenCalledWith({
        reference: "note_1",
        expectedRevision: 2,
        clearFolder: true,
        tags: [],
      }),
    )
    const request = vi.mocked(service.update).mock.calls[0][0] as Record<string, unknown>
    expect(request).not.toHaveProperty("content")
  })
})

describe("attached notes context menu", () => {
  const credential = {
    id: "cred_1",
    vaultId: "vault_1",
    name: "Router admin",
    templateId: "login",
    templateVersion: 1,
    tags: [],
    tagIds: [],
    fields: [],
    favorite: false,
    productionSensitive: false,
    createdAt: "2024-01-01T00:00:00.000Z",
    updatedAt: "2024-01-01T00:00:00.000Z",
    revision: 3,
  } as CredentialDetails

  async function renderAttached(service: NoteService) {
    render(<AttachedNotes credential={credential} service={service} />)
    await waitFor(() => expect(screen.getByText("Router note")).toBeInTheDocument())
  }

  function attachedRow(title: string): HTMLElement {
    const label = screen.getByText(title)
    const row = label.closest("div.flex.items-center")
    if (!row) throw new Error(`no attached note row for ${title}`)
    return row as HTMLElement
  }

  it("opens on right-click with the attached-note operation set and no organization items", async () => {
    await renderAttached(makeNoteService([attached]))
    fireEvent.contextMenu(attachedRow("Router note"))
    await waitFor(() => expect(screen.getByRole("menu")).toBeInTheDocument())
    for (const label of ["Open", "Edit…", "Rename…", "Reveal content…", "Copy content…", "Pin", "Remove…"]) {
      expect(screen.getByRole("menuitem", { name: label })).toBeInTheDocument()
    }
    expect(screen.queryByRole("menuitem", { name: "Folder & tags…" })).toBeNull()
    expect(screen.getByRole("menuitem", { name: "Remove…" })).toHaveAttribute("data-variant", "destructive")
  })

  it("rename passes the credential reference so the engine scopes the mutation", async () => {
    const user = userEvent.setup()
    const service = makeNoteService([attached])
    await renderAttached(service)
    fireEvent.contextMenu(attachedRow("Router note"))
    await user.click(await screen.findByRole("menuitem", { name: "Rename…" }))
    expect(await screen.findByText("Rename secure note")).toBeInTheDocument()
    const input = screen.getByLabelText("Title")
    await user.clear(input)
    await user.type(input, "Runbook")
    await user.click(screen.getByRole("button", { name: "Rename" }))
    await waitFor(() =>
      expect(service.update).toHaveBeenCalledWith({
        reference: "note_2",
        credential: { id: "cred_1" },
        expectedRevision: 2,
        title: "Runbook",
      }),
    )
  })

  it("reveal passes through the confirmation with the credential reference", async () => {
    const user = userEvent.setup()
    const service = makeNoteService([attached])
    await renderAttached(service)
    fireEvent.contextMenu(attachedRow("Router note"))
    await user.click(await screen.findByRole("menuitem", { name: "Reveal content…" }))
    expect(await screen.findByText("Reveal secure note?")).toBeInTheDocument()
    expect(service.reveal).not.toHaveBeenCalled()
    await user.click(screen.getByRole("button", { name: "Reveal note" }))
    await waitFor(() =>
      expect(service.reveal).toHaveBeenCalledWith({
        reference: "note_2",
        credential: { id: "cred_1" },
        confirmed: true,
      }),
    )
  })

  it("removal passes through the destructive confirmation with the credential reference", async () => {
    const user = userEvent.setup()
    const service = makeNoteService([attached])
    await renderAttached(service)
    fireEvent.contextMenu(attachedRow("Router note"))
    await user.click(await screen.findByRole("menuitem", { name: "Remove…" }))
    expect(await screen.findByText("Remove secure note?")).toBeInTheDocument()
    expect(service.remove).not.toHaveBeenCalled()
    await user.click(screen.getByRole("button", { name: "Remove note" }))
    await waitFor(() =>
      expect(service.remove).toHaveBeenCalledWith({
        reference: "note_2",
        credential: { id: "cred_1" },
        expectedRevision: 2,
        confirmed: true,
      }),
    )
  })
})
