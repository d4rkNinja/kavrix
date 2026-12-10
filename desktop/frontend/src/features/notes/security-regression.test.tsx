import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest"

import { invoke } from "@tauri-apps/api/core"
import type { NoteMetadata, NoteService } from "./contracts"
import { SecureNotesScreen } from "./screens/SecureNotesScreen"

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

beforeEach(() => {
  vi.mocked(invoke).mockImplementation(async () => ({ items: [] }))
})

function note(id: string, title: string, extra: Partial<NoteMetadata> = {}): NoteMetadata {
  return {
    id,
    title,
    format: "plain",
    sensitivity: "sensitive",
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

async function renderAndOpen(service: NoteService, title: string) {
  render(<SecureNotesScreen service={service} />)
  await waitFor(() => expect(screen.getByText(title)).toBeInTheDocument())
  await userEvent.click(screen.getByText(title))
}

describe("sensitive edit authorization (security regression)", () => {
  it("does not load plaintext when Edit is clicked on a sensitive note", async () => {
    const service = makeNoteService([note("note_1", "Recovery procedure")])
    await renderAndOpen(service, "Recovery procedure")
    await userEvent.click(screen.getByRole("button", { name: "Edit" }))
    expect(service.reveal).not.toHaveBeenCalled()
    expect(screen.getByText("Edit sensitive note?")).toBeInTheDocument()
  })

  it("loads plaintext only after explicit confirmation", async () => {
    const service = makeNoteService([note("note_1", "Recovery procedure")])
    await renderAndOpen(service, "Recovery procedure")
    await userEvent.click(screen.getByRole("button", { name: "Edit" }))
    await userEvent.click(screen.getByRole("button", { name: "Edit note" }))
    await waitFor(() => expect(service.reveal).toHaveBeenCalledWith({ reference: "note_1", confirmed: true }))
    await waitFor(() => expect(screen.getByLabelText("Content")).toHaveValue("secret content"))
  })

  it("does not gate edits of standard notes", async () => {
    const service = makeNoteService([note("note_1", "Ops runbook", { sensitivity: "standard" })])
    await renderAndOpen(service, "Ops runbook")
    await userEvent.click(screen.getByRole("button", { name: "Edit" }))
    await waitFor(() => expect(service.reveal).toHaveBeenCalled())
    expect(screen.queryByText("Edit sensitive note?")).not.toBeInTheDocument()
  })
})

describe("sensitivity downgrade authorization (security regression)", () => {
  async function openSensitiveEditor(service: NoteService) {
    await renderAndOpen(service, "Recovery procedure")
    await userEvent.click(screen.getByRole("button", { name: "Edit" }))
    await userEvent.click(screen.getByRole("button", { name: "Edit note" }))
    await waitFor(() => expect(screen.getByLabelText("Content")).toHaveValue("secret content"))
  }

  it("refuses to silently save a downgrade and demands explicit approval", async () => {
    const service = makeNoteService([note("note_1", "Recovery procedure")])
    await openSensitiveEditor(service)
    await userEvent.click(screen.getByText("Sensitive content"))
    await userEvent.click(screen.getByRole("button", { name: "Save note" }))
    expect(service.update).not.toHaveBeenCalled()
    expect(screen.getByText("Remove sensitive protection?")).toBeInTheDocument()
  })

  it("sends confirmSensitivityDowngrade only after the operator confirms", async () => {
    const service = makeNoteService([note("note_1", "Recovery procedure")])
    await openSensitiveEditor(service)
    await userEvent.click(screen.getByText("Sensitive content"))
    await userEvent.click(screen.getByRole("button", { name: "Save note" }))
    await userEvent.click(screen.getByRole("button", { name: "Confirm downgrade" }))
    await waitFor(() =>
      expect(service.update).toHaveBeenCalledWith(expect.objectContaining({ confirmSensitivityDowngrade: true }))
    )
  })

  it("keep-sensitive cancels the downgrade without saving", async () => {
    const service = makeNoteService([note("note_1", "Recovery procedure")])
    await openSensitiveEditor(service)
    await userEvent.click(screen.getByText("Sensitive content"))
    await userEvent.click(screen.getByRole("button", { name: "Save note" }))
    await userEvent.click(screen.getByRole("button", { name: "Keep sensitive" }))
    expect(service.update).not.toHaveBeenCalled()
    expect(screen.queryByText("Remove sensitive protection?")).not.toBeInTheDocument()
  })
})

describe("editor plaintext lifecycle (security regression)", () => {
  /*
   * The workspace editor is a pane, not a modal: there is no Cancel button.
   * The pane's Close control routes through the same dirty guard. A
   * discarded draft must never repopulate a later editor session.
   */
  it("does not repopulate a new editor with a previously cancelled draft", async () => {
    const service = makeNoteService([note("note_1", "Recovery procedure")])
    render(<SecureNotesScreen service={service} />)
    await waitFor(() => expect(screen.getByText("Recovery procedure")).toBeInTheDocument())
    await userEvent.click(screen.getAllByRole("button", { name: "New note" })[0])
    const textarea = await screen.findByLabelText("Content")
    await userEvent.type(textarea, "draft secret text")
    await userEvent.click(screen.getByRole("button", { name: "Close" }))
    expect(screen.getByText("Unsaved note draft")).toBeInTheDocument()
    await userEvent.click(screen.getByRole("button", { name: "Discard draft" }))
    await userEvent.click(screen.getAllByRole("button", { name: "New note" })[0])
    const reopened = await screen.findByLabelText("Content")
    expect(reopened).toHaveValue("")
  })

  it("keeps the draft open when the discard guard is cancelled", async () => {
    const service = makeNoteService([note("note_1", "Recovery procedure")])
    render(<SecureNotesScreen service={service} />)
    await waitFor(() => expect(screen.getByText("Recovery procedure")).toBeInTheDocument())
    await userEvent.click(screen.getAllByRole("button", { name: "New note" })[0])
    const textarea = await screen.findByLabelText("Content")
    await userEvent.type(textarea, "draft secret text")
    await userEvent.click(screen.getByRole("button", { name: "Close" }))
    expect(screen.getByText("Unsaved note draft")).toBeInTheDocument()
    await userEvent.click(screen.getByRole("button", { name: "Keep editing" }))
    expect(screen.getByLabelText("Content")).toHaveValue("draft secret text")
  })

  it("drops the draft when the guard resolves via Discard draft", async () => {
    const service = makeNoteService([note("note_1", "Recovery procedure")])
    render(<SecureNotesScreen service={service} />)
    await waitFor(() => expect(screen.getByText("Recovery procedure")).toBeInTheDocument())
    await userEvent.click(screen.getAllByRole("button", { name: "New note" })[0])
    const textarea = await screen.findByLabelText("Content")
    await userEvent.type(textarea, "another secret draft")
    await userEvent.click(screen.getByRole("button", { name: "Close" }))
    await userEvent.click(screen.getByRole("button", { name: "Discard draft" }))
    await waitFor(() => expect(screen.queryByLabelText("Content")).not.toBeInTheDocument())
    expect(service.create).not.toHaveBeenCalled()
  })
})

describe("secure notes empty state", () => {
  it("offers the create action when no notes exist", async () => {
    render(<SecureNotesScreen service={makeNoteService([])} />)
    expect(await screen.findByText("No secure notes")).toBeInTheDocument()
    const empty = screen.getByText("No secure notes").closest("[data-slot='empty']")
    expect(empty).not.toBeNull()
    await userEvent.click(within(empty as HTMLElement).getByRole("button", { name: "New note" }))
    // The workspace opens the editor pane inline (no modal title); the
    // empty content editor with its title field is the create surface.
    expect(await screen.findByLabelText("Content")).toBeInTheDocument()
    expect(screen.getByLabelText("Title")).toBeInTheDocument()
  })

  it("distinguishes a filtered-empty list from a truly empty vault", async () => {
    /*
     * Title search is a server-side filter (the engine owns it); this mock
     * honors the query argument the way the engine does so the filtered
     * state is reachable. The assertion under test is the UI state split:
     * filtered-empty must offer Clear filters and never claim the vault is
     * empty.
     */
    const all = [note("note_1", "Recovery procedure")]
    const service = makeNoteService(all, {
      list: vi.fn(async (request: { query?: string } = {}) =>
        request.query ? all.filter((row) => row.title.toLowerCase().includes(request.query!.toLowerCase())) : all,
      ),
    })
    render(<SecureNotesScreen service={service} />)
    await waitFor(() => expect(screen.getByText("Recovery procedure")).toBeInTheDocument())
    const search = screen.getByPlaceholderText("Search note titles")
    await userEvent.type(search, "no-such-title")
    expect((await screen.findByText("No notes match these filters", undefined, { timeout: 3000 })).textContent).toContain("No notes match")
    expect(screen.queryByText("No secure notes")).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }))
    await waitFor(() => expect(screen.getByText("Recovery procedure")).toBeInTheDocument())
  })
})
