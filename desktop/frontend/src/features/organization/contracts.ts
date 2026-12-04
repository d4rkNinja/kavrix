/** Typed organization IPC contracts mirroring `src/infrastructure/ipc/organization.rs`. */

export const ORGANIZATION_OPERATIONS = {
  folderCreate: "folder_create",
  folderList: "folder_list",
  folderTree: "folder_tree",
  folderGet: "folder_get",
  folderUpdate: "folder_update",
  folderMove: "folder_move",
  folderRemove: "folder_remove",
  tagCreate: "tag_create",
  tagList: "tag_list",
  tagGet: "tag_get",
  tagUpdate: "tag_update",
  tagAssign: "tag_assign",
  tagUnassign: "tag_unassign",
  tagMerge: "tag_merge",
  tagRemove: "tag_remove",
  credentialMove: "credential_move",
  credentialBulkMove: "credential_bulk_move",
} as const

export interface FolderDetails {
  id: string
  parentId?: string
  name: string
  path: string
  description?: string
  icon?: string
  color?: string
  sortOrder: number
  credentialCount: number
  childCount: number
  revision: number
  createdAt: string
  updatedAt: string
}

export interface FolderTreeNode {
  folder: FolderDetails
  children: FolderTreeNode[]
}

export interface FolderMutationReceipt {
  folderId: string
  folderRevision: number
  vaultRevision: number
  affectedFolders: number
  affectedCredentials: number
  affectedNotes: number
}

export interface TagDetails {
  id: string
  name: string
  normalizedName: string
  color?: string
  usageCount: number
  noteUsageCount: number
  revision: number
  createdAt: string
  updatedAt: string
}

export interface TagMutationReceipt {
  tagId: string
  tagRevision: number
  vaultRevision: number
  affectedCredentials: number
  affectedNotes: number
}

export type FolderRemoveStrategy =
  | "empty"
  | "move-contents-to-parent"
  | "move-contents-to-root"
  | "recursive"

export interface OrganizationService {
  isBackendAvailable(): boolean
  folderTree(vaultId?: string): Promise<FolderTreeNode[]>
  folderCreate(input: {
    vaultId?: string
    parent?: string
    name: string
    description?: string
    icon?: string
    color?: string
    sortOrder?: number
  }): Promise<FolderMutationReceipt>
  folderUpdate(input: {
    vaultId?: string
    reference: string
    expectedRevision: number
    name?: string
    description?: string
    clearDescription?: boolean
    icon?: string
    clearIcon?: boolean
    color?: string
    clearColor?: boolean
    sortOrder?: number
  }): Promise<FolderMutationReceipt>
  folderMove(input: {
    vaultId?: string
    reference: string
    expectedRevision: number
    parent?: string
    root?: boolean
  }): Promise<FolderMutationReceipt>
  folderRemove(input: {
    vaultId?: string
    reference: string
    expectedRevision: number
    strategy: FolderRemoveStrategy
    confirmed: boolean
  }): Promise<FolderMutationReceipt>
  tagList(vaultId?: string, query?: string): Promise<TagDetails[]>
  tagCreate(input: { vaultId?: string; name: string; color?: string }): Promise<TagMutationReceipt>
  tagUpdate(input: {
    vaultId?: string
    reference: string
    expectedRevision: number
    name?: string
    color?: string
    clearColor?: boolean
  }): Promise<TagMutationReceipt>
  tagAssign(input: {
    vaultId?: string
    credential: { id: string } | { name: string }
    tags: string[]
    expectedRevision?: number
  }): Promise<TagMutationReceipt>
  tagMerge(input: {
    vaultId?: string
    source: string
    target: string
    expectedRevision: number
  }): Promise<TagMutationReceipt>
  tagUnassign(input: {
    vaultId?: string
    credential: { id: string } | { name: string }
    tags: string[]
    expectedRevision?: number
  }): Promise<TagMutationReceipt>
  tagRemove(input: {
    vaultId?: string
    reference: string
    expectedRevision: number
    confirmed: boolean
  }): Promise<TagMutationReceipt>
  credentialMove(input: {
    vaultId?: string
    references: ({ id: string } | { name: string })[]
    targetFolder?: string
    expectedRevisions?: (number | null)[]
  }): Promise<{ credentialIds: string[]; vaultRevision: number }>
}
