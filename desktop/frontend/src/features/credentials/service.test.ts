import { describe, expect, it, vi } from "vitest"

import {
  CredentialServiceError,
  createTauriCredentialService,
  type CredentialService,
} from "./service"
import type {
  CredentialDetails,
  CredentialListPage,
  CredentialSummary,
  RevealedFieldValue,
} from "./contracts"

function makeService(responses: Record<string, unknown>): CredentialService {
  const invokeFn = vi.fn(async (command: string) => {
    if (!(command in responses)) {
      throw { category: "internal", code: "X", message: "unexpected" }
    }
    const response = responses[command]
    if (response instanceof Error) {
      throw response
    }
    if (
      typeof response === "object" &&
      response !== null &&
      "category" in response &&
      "code" in response &&
      "message" in response &&
      !("locked" in response)
    ) {
      throw response
    }
    return response
  })
  return createTauriCredentialService({
    invokeFn: invokeFn as never,
    isTauriFn: () => true,
  })
}

const summary: CredentialSummary = {
  id: "item_1",
  vaultId: "vault_1",
  name: "Example",
  templateId: "login",
  tags: [],
  tagIds: [],
  createdAt: "2024-01-01T00:00:00.000Z",
  updatedAt: "2024-01-01T00:00:00.000Z",
  revision: 0,
}

describe("credential service contract parsing", () => {
  it("parses presence flags on the access status", async () => {
    const service = makeService({
      credential_status: {
        locked: true,
        storageKind: "local",
        storageLocation: "D:\\kavrix\\dwe.vault",
        storageFilePresent: false,
        keyFilePresent: true,
      },
    })
    const status = await service.status()
    expect(status.locked).toBe(true)
    expect(status.storageFilePresent).toBe(false)
    expect(status.keyFilePresent).toBe(true)
  })

  it("rejects non-boolean presence flags on the access status", async () => {
    for (const flags of [
      { storageFilePresent: "false" },
      { keyFilePresent: 0 },
    ]) {
      const service = makeService({
        credential_status: { locked: true, ...flags },
      })
      await expect(service.status()).rejects.toMatchObject({
        code: "MALFORMED_RESPONSE",
      })
    }
  })

  it("omits presence flags when the engine does not report them", async () => {
    const service = makeService({
      credential_status: { locked: false, storageKind: "mongodb" },
    })
    const status = await service.status()
    expect(status).not.toHaveProperty("storageFilePresent")
    expect(status).not.toHaveProperty("keyFilePresent")
  })

  it("parses a valid list page", async () => {
    const service = makeService({
      credential_list: { items: [summary], total: 1, offset: 0, limit: 100 },
    })
    const page: CredentialListPage = await service.list({})
    expect(page.items[0].name).toBe("Example")
    expect(page.total).toBe(1)
  })

  it("rejects responses containing secret-looking keys", async () => {
    const service = makeService({
      credential_list: { items: [summary], total: 1, offset: 0, limit: 100, value: "leak" },
    })
    await expect(service.list({})).rejects.toMatchObject({
      category: "internal",
      code: "MALFORMED_RESPONSE",
    })
  })

  it("rejects malformed summaries", async () => {
    const service = makeService({
      credential_list: { items: [{ id: "x" }], total: 1, offset: 0, limit: 100 },
    })
    await expect(service.list({})).rejects.toMatchObject({
      code: "MALFORMED_RESPONSE",
    })
  })

  it("maps typed backend errors", async () => {
    const service = makeService({
      credential_unlock: { category: "authentication", code: "AUTHENTICATION", message: "nope" },
    })
    await expect(
      service.unlock({ passphrase: "x" }),
    ).rejects.toMatchObject({ category: "authentication" })
  })

  it("parses confirmed reveal responses only", async () => {
    const service = makeService({
      credential_reveal_field: { kind: "secret", value: "s3cr3t" },
    })
    const revealed: RevealedFieldValue = await service.revealField({
      reference: { id: "item_1" },
      fieldKey: "password",
      confirmed: true,
    })
    expect(revealed).toEqual({ kind: "secret", value: "s3cr3t" })
  })

  it("rejects reveal responses with unknown kinds", async () => {
    const service = makeService({
      credential_reveal_field: { kind: "bogus", value: "x" },
    })
    await expect(
      service.revealField({ reference: { id: "i" }, fieldKey: "k", confirmed: true }),
    ).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
  })

  it("surfaces backend-unavailable outside Tauri", async () => {
    const service = createTauriCredentialService({ isTauriFn: () => false })
    await expect(service.status()).rejects.toBeInstanceOf(CredentialServiceError)
    await expect(service.status()).rejects.toMatchObject({
      category: "backend-unavailable",
    })
  })

  it("parses details with fields carrying only value-state metadata", async () => {
    const details: CredentialDetails = {
      ...summary,
      description: "d",
      templateVersion: 1,
      fields: [
        {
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
        },
      ],
      favorite: false,
      productionSensitive: true,
    }
    const service = makeService({ credential_get: details })
    const parsed = await service.get({ reference: { id: "item_1" } })
    expect(parsed.fields[0].valueState).toEqual({
      kind: "present",
      redacted: true,
      elementCount: 1,
    })
  })

  it("parses draft validation results", async () => {
    const service = makeService({
      credential_validate_draft: {
        valid: false,
        issues: [{ field: "name", code: "INVALID_NAME", message: "bad name" }],
      },
    })
    const result = await service.validateDraft({ name: "x" })
    expect(result.valid).toBe(false)
    expect(result.issues[0].code).toBe("INVALID_NAME")
  })

  it("parses an explicit empty reveal without inventing a value", async () => {
    const service = makeService({
      credential_reveal_field: { kind: "empty" },
    })
    await expect(
      service.revealField({ reference: { id: "i" }, fieldKey: "k", confirmed: true }),
    ).resolves.toEqual({ kind: "empty" })
  })

  it("preserves numeric and boolean reveal types", async () => {
    const invokeFn = vi.fn(async (command: string) =>
      command === "credential_reveal_field" ? { kind: "number", value: 42.5 } : {},
    )
    const service = createTauriCredentialService({
      invokeFn: invokeFn as never,
      isTauriFn: () => true,
    })
    await expect(
      service.revealField({ reference: { id: "i" }, fieldKey: "port", confirmed: true }),
    ).resolves.toEqual({ kind: "number", value: 42.5 })
  })

  it("rejects scalar reveal values with the wrong runtime type", async () => {
    const service = makeService({
      credential_reveal_field: { kind: "number", value: "42" },
    })
    await expect(
      service.revealField({ reference: { id: "i" }, fieldKey: "port", confirmed: true }),
    ).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
  })

  it("invokes no-request operations without a request wrapper", async () => {
    const invokeFn = vi.fn(async (command: string) => {
      if (command === "credential_status") {
        return { locked: false }
      }
      if (command === "credential_vaults") {
        return { vaults: [] }
      }
      if (command === "credential_validate_draft") {
        return { valid: true, issues: [] }
      }
      throw new Error(`unexpected ${command}`)
    })
    const service = createTauriCredentialService({
      invokeFn: invokeFn as never,
      isTauriFn: () => true,
    })
    await service.status()
    await service.vaults()
    await service.validateDraft({ name: "x" })
    expect(invokeFn).toHaveBeenNthCalledWith(1, "credential_status")
    expect(invokeFn).toHaveBeenNthCalledWith(2, "credential_vaults")
    expect(invokeFn).toHaveBeenNthCalledWith(3, "credential_validate_draft", {
      request: { name: "x" },
    })
  })

  it("sends field label updates to the typed relabel command and parses receipts strictly", async () => {
    const invokeFn = vi.fn(async (command: string) => {
      if (command === "credential_field_update_label") {
        return { credentialId: "item_1", credentialRevision: 2, vaultRevision: 4 }
      }
      throw new Error(`unexpected ${command}`)
    })
    const service = createTauriCredentialService({
      invokeFn: invokeFn as never,
      isTauriFn: () => true,
    })
    const receipt = await service.fieldUpdateLabel({
      vaultId: "vault_1",
      reference: { id: "item_1" },
      expectedRevision: 1,
      fieldKey: "api_token",
      newLabel: "Secondary token",
    })
    expect(receipt).toEqual({ credentialId: "item_1", credentialRevision: 2, vaultRevision: 4 })
    expect(invokeFn).toHaveBeenCalledWith("credential_field_update_label", {
      request: {
        vaultId: "vault_1",
        reference: { id: "item_1" },
        expectedRevision: 1,
        fieldKey: "api_token",
        newLabel: "Secondary token",
      },
    })
  })

  it("rejects malformed relabel receipts", async () => {
    const service = makeService({
      credential_field_update_label: { credentialId: "item_1" },
    })
    await expect(
      service.fieldUpdateLabel({
        reference: { id: "item_1" },
        expectedRevision: 1,
        fieldKey: "api_token",
        newLabel: "x",
      }),
    ).rejects.toMatchObject({ code: "MALFORMED_RESPONSE" })
  })

})
