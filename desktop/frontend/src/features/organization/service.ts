import { invoke as tauriInvoke, isTauri as detectTauri } from "@tauri-apps/api/core"

import { CredentialServiceError } from "@/features/credentials/service"
import {
  ORGANIZATION_OPERATIONS,
  type FolderDetails,
  type FolderMutationReceipt,
  type FolderTreeNode,
  type OrganizationService,
  type TagDetails,
  type TagMutationReceipt,
} from "./contracts"

type RecordValue = Record<string, unknown>

function backendUnavailable(): CredentialServiceError {
  return new CredentialServiceError({
    category: "backend-unavailable",
    code: "BACKEND_UNAVAILABLE",
    message: "The Kavrix backend is not connected to this window.",
  })
}

function malformed(operation: string): CredentialServiceError {
  return new CredentialServiceError({
    category: "internal",
    code: "MALFORMED_RESPONSE",
    message: `The backend returned a malformed response for ${operation}.`,
  })
}

function normalizeError(error: unknown): CredentialServiceError {
  if (error instanceof CredentialServiceError) return error
  if (typeof error === "object" && error !== null) {
    const record = error as RecordValue
    if (typeof record.category === "string" && typeof record.message === "string") {
      return new CredentialServiceError({
        category: record.category as never,
        code: typeof record.code === "string" ? record.code : record.category.toUpperCase(),
        message: record.message,
      })
    }
  }
  return new CredentialServiceError({
    category: "internal",
    code: "INTERNAL",
    message: error instanceof Error ? error.message : "The organization operation failed.",
  })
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
  if (value === null || value === undefined) return undefined
  return text(value, operation, max)
}

function count(value: unknown, operation: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw malformed(operation)
  return value
}

function parseFolder(value: unknown, operation: string): FolderDetails {
  const item = record(value, operation)
  return {
    id: text(item.id, operation, 128),
    parentId: optionalText(item.parentId, operation, 128),
    name: text(item.name, operation, 256),
    path: text(item.path, operation, 2048),
    description: optionalText(item.description, operation, 1024),
    icon: optionalText(item.icon, operation, 64),
    color: optionalText(item.color, operation, 64),
    sortOrder: count(item.sortOrder, operation),
    credentialCount: count(item.credentialCount, operation),
    childCount: count(item.childCount, operation),
    revision: count(item.revision, operation),
    createdAt: text(item.createdAt, operation, 64),
    updatedAt: text(item.updatedAt, operation, 64),
  }
}

function parseTreeNode(value: unknown, operation: string): FolderTreeNode {
  const item = record(value, operation)
  if (!Array.isArray(item.children) || item.children.length > 10_000) throw malformed(operation)
  return {
    folder: parseFolder(item.folder, operation),
    children: item.children.map((child) => parseTreeNode(child, operation)),
  }
}

function parseFolderReceipt(value: unknown, operation: string): FolderMutationReceipt {
  const item = record(value, operation)
  return {
    folderId: text(item.folderId, operation, 128),
    folderRevision: count(item.folderRevision, operation),
    vaultRevision: count(item.vaultRevision, operation),
    affectedFolders: count(item.affectedFolders, operation),
    affectedCredentials: count(item.affectedCredentials, operation),
    affectedNotes: count(item.affectedNotes, operation),
  }
}

function parseTag(value: unknown, operation: string): TagDetails {
  const item = record(value, operation)
  return {
    id: text(item.id, operation, 128),
    name: text(item.name, operation, 128),
    normalizedName: text(item.normalizedName, operation, 128),
    color: optionalText(item.color, operation, 64),
    usageCount: count(item.usageCount, operation),
    noteUsageCount: count(item.noteUsageCount, operation),
    revision: count(item.revision, operation),
    createdAt: text(item.createdAt, operation, 64),
    updatedAt: text(item.updatedAt, operation, 64),
  }
}

function parseTagReceipt(value: unknown, operation: string): TagMutationReceipt {
  const item = record(value, operation)
  return {
    tagId: text(item.tagId, operation, 128),
    tagRevision: count(item.tagRevision, operation),
    vaultRevision: count(item.vaultRevision, operation),
    affectedCredentials: count(item.affectedCredentials, operation),
    affectedNotes: count(item.affectedNotes, operation),
  }
}

function parseItems<T>(value: unknown, operation: string, parse: (item: unknown, operation: string) => T): T[] {
  const root = record(value, operation)
  if (!Array.isArray(root.items) || root.items.length > 10_000) throw malformed(operation)
  return root.items.map((item) => parse(item, operation))
}

export interface OrganizationServiceDependencies {
  invokeFn?: typeof tauriInvoke
  isTauriFn?: () => boolean
}

export function createTauriOrganizationService(
  dependencies: OrganizationServiceDependencies = {},
): OrganizationService {
  const invokeFn = dependencies.invokeFn ?? tauriInvoke
  const isTauriFn = dependencies.isTauriFn ?? detectTauri
  async function invoke<T>(operation: string, request: unknown, parse: (value: unknown, operation: string) => T): Promise<T> {
    if (!isTauriFn()) throw backendUnavailable()
    try {
      const response: unknown = request === undefined ? await invokeFn(operation) : await invokeFn(operation, { request })
      return parse(response, operation)
    } catch (error) {
      throw normalizeError(error)
    }
  }
  return {
    isBackendAvailable: () => isTauriFn(),
    folderTree: (vaultId) => invoke(ORGANIZATION_OPERATIONS.folderTree, vaultId ? { vaultId } : undefined, (v, op) => parseItems(v, op, parseTreeNode)),
    folderCreate: (input) => invoke(ORGANIZATION_OPERATIONS.folderCreate, input, parseFolderReceipt),
    folderUpdate: (input) => invoke(ORGANIZATION_OPERATIONS.folderUpdate, input, parseFolderReceipt),
    folderMove: (input) => invoke(ORGANIZATION_OPERATIONS.folderMove, { ...input, moveParent: true }, parseFolderReceipt),
    folderRemove: (input) => invoke(ORGANIZATION_OPERATIONS.folderRemove, input, parseFolderReceipt),
    tagList: (vaultId, query) => invoke(ORGANIZATION_OPERATIONS.tagList, { vaultId, query }, (v, op) => parseItems(v, op, parseTag)),
    tagCreate: (input) => invoke(ORGANIZATION_OPERATIONS.tagCreate, input, parseTagReceipt),
    tagUpdate: (input) => invoke(ORGANIZATION_OPERATIONS.tagUpdate, input, parseTagReceipt),
    tagAssign: (input) => invoke(ORGANIZATION_OPERATIONS.tagAssign, input, parseTagReceipt),
    tagUnassign: (input) => invoke(ORGANIZATION_OPERATIONS.tagUnassign, input, parseTagReceipt),
    tagMerge: (input) => invoke(ORGANIZATION_OPERATIONS.tagMerge, input, parseTagReceipt),
    tagRemove: (input) => invoke(ORGANIZATION_OPERATIONS.tagRemove, input, parseTagReceipt),
    credentialMove: (input) => invoke(ORGANIZATION_OPERATIONS.credentialBulkMove, input, (value, operation) => {
      const item = record(value, operation)
      if (!Array.isArray(item.credentialIds)) throw malformed(operation)
      return { credentialIds: item.credentialIds.map((id) => text(id, operation, 128)), vaultRevision: count(item.vaultRevision, operation) }
    }),
  }
}
