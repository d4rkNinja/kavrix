import { describe, expect, it, vi } from "vitest"

import { createTauriOrganizationService, type OrganizationService } from "./index"

function makeService(responses: Record<string, unknown>) {
  const invokeFn = vi.fn(async (command: string, args?: unknown) => {
    if (!(command in responses)) {
      throw { category: "internal", code: "X", message: `unexpected ${command}` }
    }
    const response = responses[command]
    if (typeof response === "object" && response !== null && "category" in response) {
      throw response
    }
    return typeof response === "function" ? (response as (a: unknown) => unknown)(args) : response
  })
  return {
    service: createTauriOrganizationService({ invokeFn: invokeFn as never, isTauriFn: () => true }),
    invokeFn,
  }
}

const tagReceipt = {
  tagId: "tag_1",
  tagRevision: 1,
  vaultRevision: 4,
  affectedCredentials: 2,
  affectedNotes: 0,
}

describe("organization service contracts", () => {
  it("sends tag merge with expected revision", async () => {
    const { service, invokeFn } = makeService({ tag_merge: tagReceipt })
    const receipt = await service.tagMerge({ source: "tag_old", target: "tag_new", expectedRevision: 3 })
    expect(receipt.tagId).toBe("tag_1")
    expect(invokeFn).toHaveBeenCalledWith("tag_merge", {
      request: { source: "tag_old", target: "tag_new", expectedRevision: 3 },
    })
  })

  it("parses folder tree recursively", async () => {
    const folder = {
      id: "f1", parentId: null, name: "Development", path: "Development",
      sortOrder: 0, credentialCount: 2, childCount: 1, revision: 0,
      createdAt: "2024-01-01T00:00:00.000Z", updatedAt: "2024-01-01T00:00:00.000Z",
    }
    const child = { ...folder, id: "f2", parentId: "f1", name: "Production", path: "Development/Production", childCount: 0 }
    const { service } = makeService({
      folder_tree: { items: [{ folder, children: [{ folder: child, children: [] }] }] },
    })
    const tree = await service.folderTree()
    expect(tree).toHaveLength(1)
    expect(tree[0].folder.name).toBe("Development")
    expect(tree[0].children[0].folder.path).toBe("Development/Production")
  })

  it("rejects malformed receipts", async () => {
    const { service } = makeService({ tag_create: { tagId: 42 } })
    await expect(service.tagCreate({ name: "prod" })).rejects.toMatchObject({
      code: "MALFORMED_RESPONSE",
    })
  })

  it("sends atomic bulk credential move with revisions", async () => {
    const { service, invokeFn } = makeService({
      credential_bulk_move: { credentialIds: ["c1", "c2"], vaultRevision: 9 },
    })
    const result = await service.credentialMove({
      references: [{ id: "c1" }, { id: "c2" }],
      targetFolder: "f1",
      expectedRevisions: [1, 2],
    })
    expect(result.credentialIds).toEqual(["c1", "c2"])
    expect(invokeFn).toHaveBeenCalledWith("credential_bulk_move", {
      request: {
        references: [{ id: "c1" }, { id: "c2" }],
        targetFolder: "f1",
        expectedRevisions: [1, 2],
      },
    })
  })

  it("normalizes backend errors", async () => {
    const { service } = makeService({
      folder_tree: { category: "ambiguous", code: "AMBIGUOUS", message: "multiple folders match" },
    })
    await expect(service.folderTree()).rejects.toMatchObject({
      category: "ambiguous",
      message: "multiple folders match",
    })
  })
})

describe("note service contracts", () => {
  it("parses metadata and rejects embedded content", async () => {
    const { createTauriNoteService } = await import("@/features/notes")
    const invokeFn = vi.fn(async () => ({
      items: [{
        id: "n1", title: "Runbook", format: "markdown", sensitivity: "sensitive",
        tags: ["prod"], tagIds: ["t1"], pinned: true, revision: 0,
        createdAt: "2024-01-01T00:00:00.000Z", updatedAt: "2024-01-01T00:00:00.000Z",
      }],
    }))
    const service = createTauriNoteService({ invokeFn: invokeFn as never, isTauriFn: () => true })
    const notes = await service.list()
    expect(notes[0].title).toBe("Runbook")
    expect(notes[0].pinned).toBe(true)

    const leaking = vi.fn(async () => ({
      items: [{
        id: "n1", title: "Runbook", format: "plain", sensitivity: "sensitive",
        tags: [], tagIds: [], pinned: false, revision: 0,
        createdAt: "2024-01-01T00:00:00.000Z", updatedAt: "2024-01-01T00:00:00.000Z",
        content: "must never appear in metadata",
      }],
    }))
    const leakingService = createTauriNoteService({ invokeFn: leaking as never, isTauriFn: () => true })
    await expect(leakingService.list()).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
  })
})

// Type-level smoke: the exported interface stays structurally complete.
const _typecheck: OrganizationService | null = null
void _typecheck
