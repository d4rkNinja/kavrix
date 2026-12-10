/** Typed secure-note IPC contracts mirroring `src/infrastructure/ipc/organization.rs`. */

export const NOTE_OPERATIONS = {
  create: "note_create",
  list: "note_list",
  getMetadata: "note_get_metadata",
  update: "note_update",
  revealContent: "note_reveal_content",
  copyContent: "note_copy_content",
  pin: "note_pin",
  unpin: "note_unpin",
  remove: "note_remove",
  listForCredential: "note_list_for_credential",
  duplicate: "note_duplicate",
  historyList: "note_history_list",
  historyReveal: "note_history_reveal",
  historyRestore: "note_history_restore",
  restoreArchived: "note_restore_archived",
  listArchived: "note_list_archived",
} as const

export interface NoteMetadata {
  id: string
  credentialId?: string
  folderId?: string
  title: string
  format: "plain" | "markdown" | string
  sensitivity: "standard" | "sensitive" | string
  tags: string[]
  tagIds: string[]
  pinned: boolean
  revision: number
  createdAt: string
  updatedAt: string
}

export interface NoteMutationReceipt {
  noteId: string
  noteRevision: number
  vaultRevision: number
}

export interface NoteListRequest {
  vaultId?: string
  credential?: { id: string } | { name: string }
  folder?: string
  tags?: string[]
  pinnedOnly?: boolean
  query?: string
  includeArchived?: boolean
  limit?: number
}

export interface NoteEditorValue {
  title: string
  content: string
  format: "plain" | "markdown"
  sensitivity: "standard" | "sensitive"
  folder?: string
  tags: string[]
  pinned: boolean
  credential?: { id: string } | { name: string }
}

/** Secret-free history metadata row. Never carries note content. */
export interface NoteHistoryEntry {
  versionId: string
  sourceRevision: number
  createdAt: string
  changeCategory: string
  changeSummary: string
  changedFields: string[]
  restoredFromVersion?: string | null
  sensitivity: string
  archivedAt?: string | null
}

export interface NoteService {
  isBackendAvailable(): boolean
  list(request?: NoteListRequest): Promise<NoteMetadata[]>
  listArchived(request?: { vaultId?: string; credential?: { id: string } | { name: string }; limit?: number }): Promise<NoteMetadata[]>
  listForCredential(credential: { id: string } | { name: string }, vaultId?: string): Promise<NoteMetadata[]>
  create(input: NoteEditorValue & { vaultId?: string }): Promise<NoteMutationReceipt>
  update(input: {
    vaultId?: string
    reference: string
    credential?: { id: string } | { name: string }
    expectedRevision: number
    title?: string
    content?: string
    format?: "plain" | "markdown"
    sensitivity?: "standard" | "sensitive"
    folder?: string
    clearFolder?: boolean
    tags?: string[]
    clearTags?: boolean
    pinned?: boolean
    confirmSensitivityDowngrade?: boolean
  }): Promise<NoteMutationReceipt>
  reveal(input: { vaultId?: string; reference: string; credential?: { id: string } | { name: string }; confirmed: boolean }): Promise<string>
  copy(input: { vaultId?: string; reference: string; credential?: { id: string } | { name: string }; confirmed: boolean; autoClearSeconds?: number }): Promise<void>
  pin(input: { vaultId?: string; reference: string; credential?: { id: string } | { name: string } }): Promise<NoteMutationReceipt>
  unpin(input: { vaultId?: string; reference: string; credential?: { id: string } | { name: string } }): Promise<NoteMutationReceipt>
  remove(input: { vaultId?: string; reference: string; credential?: { id: string } | { name: string }; expectedRevision: number; confirmed: boolean }): Promise<NoteMutationReceipt>
  duplicate(input: { vaultId?: string; reference: string; credential?: { id: string } | { name: string }; title?: string; confirmed: boolean }): Promise<NoteMutationReceipt>
  historyList(input: { vaultId?: string; reference: string; credential?: { id: string } | { name: string }; includeArchived?: boolean; limit?: number }): Promise<NoteHistoryEntry[]>
  historyReveal(input: { vaultId?: string; reference: string; credential?: { id: string } | { name: string }; versionId: string; includeArchived?: boolean; confirmed: boolean }): Promise<string>
  historyRestore(input: { vaultId?: string; reference: string; credential?: { id: string } | { name: string }; versionId: string; expectedRevision: number; includeArchived?: boolean; confirmed: boolean }): Promise<NoteMutationReceipt>
  restoreArchived(input: { vaultId?: string; reference: string; credential?: { id: string } | { name: string }; expectedRevision: number; confirmed: boolean }): Promise<NoteMutationReceipt>
}
