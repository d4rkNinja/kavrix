import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeAll, describe, expect, it, vi } from "vitest"

import { invoke } from "@tauri-apps/api/core"
import type { NoteMetadata, NoteService } from "../contracts"
import { NoteEditorPane } from "./NoteEditorPane"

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

function markdownNote(extra: Partial<NoteMetadata> = {}): NoteMetadata {
  return {
    id: "note_1",
    title: "Runbook",
    format: "markdown",
    sensitivity: "standard",
    tags: [],
    tagIds: [],
    pinned: false,
    revision: 2,
    createdAt: "2026-12-01T00:00:00Z",
    updatedAt: "2026-12-01T00:00:00Z",
    ...extra,
  }
}

function makeService(overrides: Partial<NoteService> = {}): NoteService {
  return {
    isBackendAvailable: () => true,
    list: vi.fn(async () => []),
    listArchived: vi.fn(async () => []),
    listForCredential: vi.fn(async () => []),
    create: vi.fn(async () => ({ noteId: "note_new", noteRevision: 0, vaultRevision: 4 })),
    update: vi.fn(async () => ({ noteId: "note_1", noteRevision: 3, vaultRevision: 4 })),
    reveal: vi.fn(async () => ""),
    copy: vi.fn(async () => {}),
    pin: vi.fn(async () => ({ noteId: "note_1", noteRevision: 3, vaultRevision: 4 })),
    unpin: vi.fn(async () => ({ noteId: "note_1", noteRevision: 3, vaultRevision: 4 })),
    remove: vi.fn(async () => ({ noteId: "note_1", noteRevision: 3, vaultRevision: 4 })),
    duplicate: vi.fn(async () => ({ noteId: "note_copy", noteRevision: 0, vaultRevision: 5 })),
    historyList: vi.fn(async () => []),
    historyReveal: vi.fn(async () => ""),
    historyRestore: vi.fn(async () => ({ noteId: "note_1", noteRevision: 4, vaultRevision: 6 })),
    restoreArchived: vi.fn(async () => ({ noteId: "note_1", noteRevision: 4, vaultRevision: 6 })),
    ...overrides,
  }
}

function renderPane(service: NoteService, content = "") {
  return render(
    <NoteEditorPane
      service={service}
      existing={markdownNote()}
      initialContent={content}
      onSaved={vi.fn()}
    />,
  )
}

describe("NoteEditorPane formatting", () => {
  it("wraps the selection with bold markers from the toolbar", async () => {
    renderPane(makeService(), "hello world")
    const textarea = screen.getByLabelText("Content") as HTMLTextAreaElement
    textarea.focus()
    textarea.setSelectionRange(0, 5)
    await userEvent.click(screen.getByRole("button", { name: "Bold" }))
    await waitFor(() => expect(textarea).toHaveValue("**hello** world"))
  })

  it("continues a bulleted list when Enter is pressed at the end of an item", async () => {
    renderPane(makeService(), "- first")
    const textarea = screen.getByLabelText("Content") as HTMLTextAreaElement
    textarea.focus()
    textarea.setSelectionRange(textarea.value.length, textarea.value.length)
    await userEvent.keyboard("{Enter}")
    await waitFor(() => expect(textarea.value).toContain("- first\n- "))
  })

  it("exits the list when Enter is pressed on an empty item", async () => {
    renderPane(makeService(), "- first\n- ")
    const textarea = screen.getByLabelText("Content") as HTMLTextAreaElement
    textarea.focus()
    textarea.setSelectionRange(textarea.value.length, textarea.value.length)
    await userEvent.keyboard("{Enter}")
    await waitFor(() => expect(textarea.value).toBe("- first\n"))
  })

  it("preserves content across edit, preview, and split switches", async () => {
    renderPane(makeService(), "# Heading\n\nbody text")
    await userEvent.click(screen.getByRole("button", { name: "Preview" }))
    expect(await screen.findByRole("heading", { name: "Heading" })).toBeInTheDocument()
    await userEvent.click(screen.getByRole("button", { name: "Split view" }))
    const textarea = await screen.findByLabelText("Content")
    expect(textarea).toHaveValue("# Heading\n\nbody text")
    await userEvent.click(screen.getByRole("button", { name: "Edit" }))
    expect(screen.getByLabelText("Content")).toHaveValue("# Heading\n\nbody text")
  })
})

describe("NoteEditorPane find-in-note", () => {
  it("cycles through matches and reports the count", async () => {
    renderPane(makeService(), "alpha beta alpha gamma alpha")
    await userEvent.click(screen.getByRole("button", { name: "Find in note" }))
    const input = await screen.findByLabelText("Find in note")
    await userEvent.type(input, "alpha")
    await userEvent.keyboard("{Enter}")
    expect(await screen.findByText("1 of 3")).toBeInTheDocument()
    const textarea = screen.getByLabelText("Content") as HTMLTextAreaElement
    expect(textarea.value.slice(textarea.selectionStart, textarea.selectionEnd).toLowerCase()).toBe("alpha")
    // runFind moves focus to the textarea (so the selection is visible);
    // pressing Enter there stays within the current line context, so drive
    // the next cycle through the Next-match control instead.
    await userEvent.click(screen.getByRole("button", { name: "Next match" }))
    expect(await screen.findByText("2 of 3")).toBeInTheDocument()
    expect(textarea.value.slice(textarea.selectionStart, textarea.selectionEnd).toLowerCase()).toBe("alpha")
  })

  it("reports not-found for an absent query", async () => {
    renderPane(makeService(), "nothing here")
    await userEvent.click(screen.getByRole("button", { name: "Find in note" }))
    const input = await screen.findByLabelText("Find in note")
    await userEvent.type(input, "zzzz")
    await userEvent.keyboard("{Enter}")
    expect(await screen.findByText(/not found/)).toBeInTheDocument()
  })
})

describe("NoteEditorPane save states", () => {
  it("saves through the service and reports Saved", async () => {
    const service = makeService()
    const onSaved = vi.fn()
    render(
      <NoteEditorPane
        service={service}
        existing={markdownNote()}
        initialContent="original"
        onSaved={onSaved}
      />,
    )
    const textarea = screen.getByLabelText("Content")
    await userEvent.clear(textarea)
    await userEvent.type(textarea, "updated body")
    expect(await screen.findByText("Unsaved changes")).toBeInTheDocument()
    await userEvent.click(screen.getByRole("button", { name: "Save note" }))
    await waitFor(() =>
      expect(service.update).toHaveBeenCalledWith(
        expect.objectContaining({ reference: "note_1", expectedRevision: 2 }),
      ),
    )
    await waitFor(() => expect(onSaved).toHaveBeenCalled())
  })

  it("shows Save failed and keeps the draft when the engine rejects", async () => {
    const service = makeService({
      update: vi.fn(async () => {
        throw new Error("revision conflict")
      }),
    })
    renderPane(service, "original")
    const textarea = screen.getByLabelText("Content")
    await userEvent.type(textarea, " edit")
    await userEvent.click(screen.getByRole("button", { name: "Save note" }))
    expect(await screen.findByText("Save failed")).toBeInTheDocument()
    expect(screen.getByLabelText("Content")).toHaveValue("original edit")
  })

  it("never writes draft content to localStorage", async () => {
    const before = window.localStorage.length
    renderPane(makeService(), "highly secret draft text")
    const textarea = screen.getByLabelText("Content")
    await userEvent.type(textarea, " more secret")
    expect(window.localStorage.length).toBe(before)
    const stored = Object.values(window.localStorage)
    expect(stored.join(" ")).not.toContain("highly secret")
  })
})

describe("NoteEditorPane templates", () => {
  it("seeds a new note from a template and asks before replacing typed text", async () => {
    render(
      <NoteEditorPane
        service={makeService()}
        existing={null}
        initialContent=""
        onSaved={vi.fn()}
      />,
    )
    // Properties panel starts open and holds the template picker. The
    // Base UI select trigger takes its accessible name from the visible
    // selected value ("Blank note"), so query by combobox role.
    const textarea = screen.getByLabelText("Content")
    await userEvent.type(textarea, "my own words")
    const templateSelect = await screen.findByRole("combobox", { name: /Blank note|Template/ })
    await userEvent.click(templateSelect)
    const option = await screen.findByRole("option", { name: /Incident response/ })
    await userEvent.click(option)
    expect(await screen.findByText("Replace current draft with template?")).toBeInTheDocument()
    await userEvent.click(screen.getByRole("button", { name: "Keep current text" }))
    expect(textarea).toHaveValue("my own words")
  })
})

describe("NoteEditorPane keyboard save", () => {
  it("saves on Ctrl+S from inside the textarea", async () => {
    const service = makeService()
    renderPane(service, "original")
    const textarea = screen.getByLabelText("Content")
    await userEvent.type(textarea, " edit")
    textarea.focus()
    await userEvent.keyboard("{Control>}s{/Control}")
    await waitFor(() => expect(service.update).toHaveBeenCalled())
  })
})

void invoke
