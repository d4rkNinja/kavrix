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
    listForCredential: vi.fn(async () => notes),
    create: vi.fn(),
    update: vi.fn(async () => ({ noteId: notes[0]?.id ?? "note_1", noteRevision: 3, vaultRevision: 4 })),
    reveal: vi.fn(async () => "secret content"),
    copy: vi.fn(async () => {}),
    pin: vi.fn(async () => ({ noteId: "note_1", noteRevision: 3, vaultRevision: 4 })),
    unpin: vi.fn(async () => ({ noteId: "note_1", noteRevision: 3, vaultRevision: 4 })),
    remove: vi.fn(async () => ({ noteId: "note_1", noteRevision: 3, vaultRevision: 4 })),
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
  it("does not repopulate a new editor with a previously cancelled draft", async () => {
    const service = makeNoteService([note("note_1", "Recovery procedure")])
    render(<SecureNotesScreen service={service} />)
    await waitFor(() => expect(screen.getByText("Recovery procedure")).toBeInTheDocument())
    await userEvent.click(screen.getByRole("button", { name: "New note" }))
    const textarea = await screen.findByLabelText("Content")
    await userEvent.type(textarea, "draft secret text")
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }))
    expect(screen.getByText("Discard note draft?")).toBeInTheDocument()
    await userEvent.click(screen.getByRole("button", { name: "Discard draft" }))
    await userEvent.click(screen.getByRole("button", { name: "New note" }))
    const reopened = await screen.findByLabelText("Content")
    expect(reopened).toHaveValue("")
  })

  it("keeps the draft open when the discard guard is cancelled", async () => {
    const service = makeNoteService([note("note_1", "Recovery procedure")])
    render(<SecureNotesScreen service={service} />)
    await waitFor(() => expect(screen.getByText("Recovery procedure")).toBeInTheDocument())
    await userEvent.click(screen.getByRole("button", { name: "New note" }))
    const textarea = await screen.findByLabelText("Content")
    await userEvent.type(textarea, "draft secret text")
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }))
    expect(screen.getByText("Discard note draft?")).toBeInTheDocument()
    await userEvent.click(screen.getByRole("button", { name: "Keep editing" }))
    expect(screen.getByLabelText("Content")).toHaveValue("draft secret text")
  })
})

describe("secure notes empty state", () => {
  it("offers the create action when no notes exist", async () => {
    render(<SecureNotesScreen service={makeNoteService([])} />)
    expect(await screen.findByText("No secure notes")).toBeInTheDocument()
    const empty = screen.getByText("No secure notes").closest("[data-slot='empty']")
    expect(empty).not.toBeNull()
    await userEvent.click(within(empty as HTMLElement).getByRole("button", { name: "New note" }))
    expect(await screen.findByText("New secure note")).toBeInTheDocument()
  })
})
