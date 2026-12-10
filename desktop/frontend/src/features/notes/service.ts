import { invoke as tauriInvoke, isTauri as detectTauri } from "@tauri-apps/api/core"

import { CredentialServiceError } from "@/features/credentials/service"
import { NOTE_OPERATIONS, type NoteHistoryEntry, type NoteMetadata, type NoteMutationReceipt, type NoteService } from "./contracts"

type RecordValue = Record<string, unknown>

function backendUnavailable() {
  return new CredentialServiceError({ category: "backend-unavailable", code: "BACKEND_UNAVAILABLE", message: "The Kavrix backend is not connected to this window." })
}
function malformed(operation: string) {
  return new CredentialServiceError({ category: "internal", code: "MALFORMED_RESPONSE", message: `The backend returned a malformed response for ${operation}.` })
}
function normalize(error: unknown): CredentialServiceError {
  if (error instanceof CredentialServiceError) return error
  if (typeof error === "object" && error !== null) {
    const value = error as RecordValue
    if (typeof value.category === "string" && typeof value.message === "string") {
      return new CredentialServiceError({ category: value.category as never, code: typeof value.code === "string" ? value.code : value.category.toUpperCase(), message: value.message })
    }
  }
  return new CredentialServiceError({ category: "internal", code: "INTERNAL", message: error instanceof Error ? error.message : "The secure-note operation failed." })
}
function record(value: unknown, operation: string): RecordValue {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw malformed(operation)
  return value as RecordValue
}
function text(value: unknown, operation: string, max = 1024): string {
  if (typeof value !== "string" || value.length > max) throw malformed(operation)
  return value
}
function optionalText(value: unknown, operation: string, max = 1024): string | undefined {
  return value === undefined || value === null ? undefined : text(value, operation, max)
}
function count(value: unknown, operation: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw malformed(operation)
  return value
}
function booleanValue(value: unknown, operation: string): boolean {
  if (typeof value !== "boolean") throw malformed(operation)
  return value
}
function stringArray(value: unknown, operation: string): string[] {
  if (!Array.isArray(value) || value.length > 100) throw malformed(operation)
  return value.map((item) => text(item, operation, 128))
}
function parseNote(value: unknown, operation: string): NoteMetadata {
  const item = record(value, operation)
  if ("content" in item) throw malformed(operation)
  return {
    id: text(item.id, operation, 128),
    credentialId: optionalText(item.credentialId, operation, 128),
    folderId: optionalText(item.folderId, operation, 128),
    title: text(item.title, operation, 256),
    format: text(item.format, operation, 32),
    sensitivity: text(item.sensitivity, operation, 32),
    tags: stringArray(item.tags, operation),
    tagIds: stringArray(item.tagIds, operation),
    pinned: booleanValue(item.pinned, operation),
    revision: count(item.revision, operation),
    createdAt: text(item.createdAt, operation, 64),
    updatedAt: text(item.updatedAt, operation, 64),
  }
}
function parseReceipt(value: unknown, operation: string): NoteMutationReceipt {
  const item = record(value, operation)
  return { noteId: text(item.noteId, operation, 128), noteRevision: count(item.noteRevision, operation), vaultRevision: count(item.vaultRevision, operation) }
}
function parseList(value: unknown, operation: string): NoteMetadata[] {
  const root = record(value, operation)
  if (!Array.isArray(root.items) || root.items.length > 10_000) throw malformed(operation)
  return root.items.map((item) => parseNote(item, operation))
}
function parseHistoryEntry(value: unknown, operation: string): NoteHistoryEntry {
  const item = record(value, operation)
  // History metadata is secret-free by construction; any content key means
  // the response is not the contract the engine promises.
  if ("content" in item || "note" in item || "item" in item) throw malformed(operation)
  return {
    versionId: text(item.versionId, operation, 128),
    sourceRevision: count(item.sourceRevision, operation),
    createdAt: text(item.createdAt, operation, 64),
    changeCategory: text(item.changeCategory, operation, 64),
    changeSummary: text(item.changeSummary, operation, 512),
    changedFields: stringArray(item.changedFields, operation),
    restoredFromVersion: optionalText(item.restoredFromVersion, operation, 128) ?? null,
    sensitivity: text(item.sensitivity, operation, 32),
    archivedAt: optionalText(item.archivedAt, operation, 64) ?? null,
  }
}
function parseHistoryList(value: unknown, operation: string): NoteHistoryEntry[] {
  const root = record(value, operation)
  if (!Array.isArray(root.items) || root.items.length > 500) throw malformed(operation)
  return root.items.map((item) => parseHistoryEntry(item, operation))
}

export interface NoteServiceDependencies {
  invokeFn?: typeof tauriInvoke
  isTauriFn?: () => boolean
}

export function createTauriNoteService(dependencies: NoteServiceDependencies = {}): NoteService {
  const invokeFn = dependencies.invokeFn ?? tauriInvoke
  const isTauriFn = dependencies.isTauriFn ?? detectTauri
  async function invoke<T>(operation: string, request: unknown, parse: (value: unknown, operation: string) => T): Promise<T> {
    if (!isTauriFn()) throw backendUnavailable()
    try {
      const response: unknown = request === undefined ? await invokeFn(operation) : await invokeFn(operation, { request })
      return parse(response, operation)
    } catch (error) {
      throw normalize(error)
    }
  }
  const pinRequest = (input: { vaultId?: string; reference: string; credential?: { id: string } | { name: string } }, pinned: boolean) => ({ ...input, pinned })
  return {
    isBackendAvailable: () => isTauriFn(),
    list: (request = {}) => invoke(NOTE_OPERATIONS.list, request, parseList),
    listArchived: (request = {}) => invoke(NOTE_OPERATIONS.listArchived, request, parseList),
    listForCredential: (credential, vaultId) => invoke(NOTE_OPERATIONS.listForCredential, { credential, vaultId }, parseList),
    create: (input) => invoke(NOTE_OPERATIONS.create, input, parseReceipt),
    update: (input) => invoke(NOTE_OPERATIONS.update, input, parseReceipt),
    reveal: async (input) => {
      const value = await invoke(NOTE_OPERATIONS.revealContent, input, (response, operation) => record(response, operation))
      return text(value.content, NOTE_OPERATIONS.revealContent, 1_048_576)
    },
    copy: async (input) => {
      await invoke(NOTE_OPERATIONS.copyContent, input, (value, operation) => {
        const root = record(value, operation)
        if (root.copied !== true) throw malformed(operation)
        return true
      })
    },
    pin: (input) => invoke(NOTE_OPERATIONS.pin, pinRequest(input, true), parseReceipt),
    unpin: (input) => invoke(NOTE_OPERATIONS.unpin, pinRequest(input, false), parseReceipt),
    remove: (input) => invoke(NOTE_OPERATIONS.remove, input, parseReceipt),
    duplicate: (input) => invoke(NOTE_OPERATIONS.duplicate, input, parseReceipt),
    historyList: (input) => invoke(NOTE_OPERATIONS.historyList, input, parseHistoryList),
    historyReveal: async (input) => {
      const value = await invoke(NOTE_OPERATIONS.historyReveal, input, (response, operation) => record(response, operation))
      return text(value.content, NOTE_OPERATIONS.historyReveal, 1_048_576)
    },
    historyRestore: (input) => invoke(NOTE_OPERATIONS.historyRestore, input, parseReceipt),
    restoreArchived: (input) => invoke(NOTE_OPERATIONS.restoreArchived, input, parseReceipt),
  }
}
