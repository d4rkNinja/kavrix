import { describe, expect, it, vi } from "vitest"

import { createTauriNoteService } from "./service"

function serviceWith(response: unknown) {
  return createTauriNoteService({
    isTauriFn: () => true,
    invokeFn: vi.fn(async () => response) as never,
  })
}

const VALID_ENTRY = {
  versionId: "history_note_1",
  sourceRevision: 2,
  createdAt: "2026-12-01T00:00:00Z",
  changeCategory: "content",
  changeSummary: "Edited note content",
  changedFields: ["content"],
  restoredFromVersion: null,
  sensitivity: "sensitive",
  archivedAt: null,
}

describe("note history response parsing", () => {
  it("accepts secret-free history metadata", async () => {
    const service = serviceWith({ items: [VALID_ENTRY] })
    const rows = await service.historyList({ reference: "note_1" })
    expect(rows).toHaveLength(1)
    expect(rows[0]?.versionId).toBe("history_note_1")
    expect(rows[0]?.changedFields).toEqual(["content"])
  })

  it("rejects history entries carrying a content key", async () => {
    const service = serviceWith({ items: [{ ...VALID_ENTRY, content: "plaintext leak" }] })
    await expect(service.historyList({ reference: "note_1" })).rejects.toMatchObject({
      code: "MALFORMED_RESPONSE",
    })
  })

  it("rejects history entries carrying a note or item payload key", async () => {
    const withNote = serviceWith({ items: [{ ...VALID_ENTRY, note: { title: "x" } }] })
    await expect(withNote.historyList({ reference: "note_1" })).rejects.toMatchObject({
      code: "MALFORMED_RESPONSE",
    })
    const withItem = serviceWith({ items: [{ ...VALID_ENTRY, item: { title: "x" } }] })
    await expect(withItem.historyList({ reference: "note_1" })).rejects.toMatchObject({
      code: "MALFORMED_RESPONSE",
    })
  })

  it("rejects list responses longer than the history bound", async () => {
    const service = serviceWith({ items: Array.from({ length: 501 }, () => VALID_ENTRY) })
    await expect(service.historyList({ reference: "note_1" })).rejects.toMatchObject({
      code: "MALFORMED_RESPONSE",
    })
  })
})

describe("note list response parsing", () => {
  it("rejects note metadata carrying a content key", async () => {
    const service = serviceWith({
      items: [
        {
          id: "note_1",
          title: "Leak",
          format: "plain",
          sensitivity: "standard",
          tags: [],
          tagIds: [],
          pinned: false,
          revision: 1,
          createdAt: "2026-12-01T00:00:00Z",
          updatedAt: "2026-12-01T00:00:00Z",
          content: "should never be here",
        },
      ],
    })
    await expect(service.list()).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
  })
})
