//! Secure-note domain service. Note content exists only inside the encrypted
//! vault payload; list/metadata responses are secret-free.

use std::sync::Arc;

use crate::modules::credential::domain::{CredentialError, MaskedUpdate, validate_label};
use crate::modules::credential::history::{
    HISTORY_LIST_MAX_LIMIT, NoteHistoryVersionMetadata, find_note_snapshot,
    note_metadata_for_snapshot,
};
use crate::modules::credential::legacy::{LegacySecureNote, StructuredVaultPayload};
use crate::modules::credential::organization::{
    ensure_organization_version, ensure_tag_ids, folder_index, invalid, resolve_tag_ids,
};
use crate::modules::credential::service::{
    CredentialReference, CredentialService, SnapshotMutationContext,
};
use crate::security::secrets::SecretString;
use crate::shared::identifiers::prefixed_uuid4_from_bytes;

pub(crate) const MAX_NOTE_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoteFormat {
    Plain,
    Markdown,
}
impl NoteFormat {
    pub(crate) fn wire(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Markdown => "markdown",
        }
    }
    pub(crate) fn parse(value: &str) -> Result<Self, CredentialError> {
        match value {
            "plain" | "text" => Ok(Self::Plain),
            "markdown" | "md" => Ok(Self::Markdown),
            _ => Err(invalid("note format must be plain or markdown")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoteSensitivity {
    Standard,
    Sensitive,
}
impl NoteSensitivity {
    pub(crate) fn wire(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Sensitive => "sensitive",
        }
    }
    pub(crate) fn parse(value: &str) -> Result<Self, CredentialError> {
        match value {
            "standard" => Ok(Self::Standard),
            "sensitive" => Ok(Self::Sensitive),
            _ => Err(invalid("note sensitivity must be standard or sensitive")),
        }
    }
}

pub(crate) struct CreateNoteRequest {
    pub vault_id: Option<String>,
    pub title: String,
    pub content: SecretString,
    pub format: NoteFormat,
    pub sensitivity: NoteSensitivity,
    pub credential: Option<CredentialReference>,
    pub folder: Option<String>,
    pub tags: Vec<String>,
    pub pinned: bool,
}
impl std::fmt::Debug for CreateNoteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CreateNoteRequest(<redacted>)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NoteMetadata {
    pub id: String,
    pub credential_id: Option<String>,
    pub folder_id: Option<String>,
    pub title: String,
    pub format: String,
    pub sensitivity: String,
    pub tags: Vec<String>,
    pub tag_ids: Vec<String>,
    pub pinned: bool,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub(crate) struct NoteReference {
    pub reference: String,
    pub credential: Option<CredentialReference>,
}

#[derive(Debug, Clone)]
pub(crate) struct ListNotesRequest {
    pub vault_id: Option<String>,
    pub credential: Option<CredentialReference>,
    pub folder: Option<String>,
    pub tags: Vec<String>,
    pub pinned_only: bool,
    pub query: Option<String>,
    pub include_archived: bool,
    pub limit: usize,
}

pub(crate) struct UpdateNoteRequest {
    pub vault_id: Option<String>,
    pub reference: NoteReference,
    pub expected_revision: u64,
    pub title: MaskedUpdate<String>,
    pub content: MaskedUpdate<SecretString>,
    pub format: MaskedUpdate<NoteFormat>,
    pub sensitivity: MaskedUpdate<NoteSensitivity>,
    pub folder: MaskedUpdate<String>,
    pub tags: MaskedUpdate<Vec<String>>,
    pub pinned: MaskedUpdate<bool>,
    pub confirm_sensitivity_downgrade: bool,
}
impl std::fmt::Debug for UpdateNoteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UpdateNoteRequest(<redacted>)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NoteMutationReceipt {
    pub note_id: String,
    pub note_revision: u64,
    pub vault_revision: u64,
}

/// One secret-free secure-note history row, newest-first for interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NoteHistoryEntry {
    pub version_id: String,
    pub source_revision: u64,
    pub created_at: String,
    pub change_category: String,
    pub change_summary: String,
    pub changed_fields: Vec<String>,
    pub restored_from_version: Option<String>,
    pub sensitivity: String,
    pub archived_at: Option<String>,
}

impl From<NoteHistoryVersionMetadata> for NoteHistoryEntry {
    fn from(metadata: NoteHistoryVersionMetadata) -> Self {
        Self {
            version_id: metadata.version_id,
            source_revision: metadata.source_revision,
            created_at: metadata.created_at,
            change_category: metadata.change_category,
            change_summary: metadata.change_summary,
            changed_fields: metadata.changed_fields,
            restored_from_version: metadata.restored_from_version,
            sensitivity: metadata.sensitivity,
            archived_at: metadata.archived_at,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NoteHistoryListRequest {
    pub vault_id: Option<String>,
    pub reference: NoteReference,
    /// Include archived notes (their history stays reachable for restore).
    pub include_archived: bool,
    pub limit: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct NoteHistoryVersionRequest {
    pub vault_id: Option<String>,
    pub reference: NoteReference,
    pub version_id: String,
    pub include_archived: bool,
    pub confirmed: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct NoteHistoryRestoreRequest {
    pub vault_id: Option<String>,
    pub reference: NoteReference,
    pub version_id: String,
    pub expected_revision: u64,
    pub confirmed: bool,
    pub include_archived: bool,
}

#[derive(Clone)]
pub(crate) struct NoteService {
    credentials: Arc<CredentialService>,
}

impl NoteService {
    #[must_use]
    pub(crate) fn new(credentials: Arc<CredentialService>) -> Self {
        Self { credentials }
    }

    fn validate_content(content: &str) -> Result<(), CredentialError> {
        if content.is_empty()
            || content.len() > MAX_NOTE_BYTES
            || content
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err(invalid(
                "note content must be 1 byte-1 MiB and may contain only printable text, tab, CR, or LF",
            ));
        }
        Ok(())
    }

    fn metadata(
        payload: &crate::modules::credential::legacy::StructuredVaultPayload,
        note: &LegacySecureNote,
    ) -> NoteMetadata {
        let tags = note
            .tag_ids
            .iter()
            .filter_map(|id| {
                payload
                    .tag_definitions
                    .iter()
                    .find(|tag| &tag.id == id)
                    .map(|tag| tag.name.clone())
            })
            .collect();
        NoteMetadata {
            id: note.id.clone(),
            credential_id: note.credential_id.clone(),
            folder_id: note.folder_id.clone(),
            title: note.title.clone(),
            format: note.content_format.clone(),
            sensitivity: note.sensitivity.clone(),
            tags,
            tag_ids: note.tag_ids.clone(),
            pinned: note.pinned,
            revision: note.revision,
            created_at: note.created_at.clone(),
            updated_at: note.updated_at.clone(),
        }
    }

    /// Like `resolve`, but can also locate an archived note when explicitly
    /// requested (history and unarchive surfaces). Live-note resolution stays
    /// the default everywhere content is read or mutated directly.
    fn resolve_including_archived(
        payload: &StructuredVaultPayload,
        reference: &NoteReference,
        include_archived: bool,
    ) -> Result<usize, CredentialError> {
        if !include_archived {
            return Self::resolve(payload, reference);
        }
        let credential_id = reference
            .credential
            .as_ref()
            .map(|credential| {
                let index = CredentialService::resolve_item(payload, credential)?;
                Ok::<String, CredentialError>(payload.items[index].id.clone())
            })
            .transpose()?;
        let matches = payload
            .secure_notes
            .iter()
            .enumerate()
            .filter(|(_, note)| {
                (note.id == reference.reference || note.title == reference.reference)
                    && credential_id
                        .as_ref()
                        .is_none_or(|id| note.credential_id.as_ref() == Some(id))
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        match matches.len() {
            0 => Err(CredentialError::NotFound),
            1 => Ok(matches[0]),
            _ => Err(CredentialError::Ambiguous),
        }
    }

    fn resolve(
        payload: &StructuredVaultPayload,
        reference: &NoteReference,
    ) -> Result<usize, CredentialError> {
        let credential_id = reference
            .credential
            .as_ref()
            .map(|credential| {
                let index = CredentialService::resolve_item(payload, credential)?;
                Ok::<String, CredentialError>(payload.items[index].id.clone())
            })
            .transpose()?;
        let matches = payload
            .secure_notes
            .iter()
            .enumerate()
            .filter(|(_, note)| {
                note.archived_at.is_none()
                    && (note.id == reference.reference || note.title == reference.reference)
                    && credential_id
                        .as_ref()
                        .is_none_or(|id| note.credential_id.as_ref() == Some(id))
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        match matches.len() {
            0 => Err(CredentialError::NotFound),
            1 => Ok(matches[0]),
            _ => Err(CredentialError::Ambiguous),
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    pub(crate) fn create(
        &self,
        request: CreateNoteRequest,
    ) -> Result<NoteMutationReceipt, CredentialError> {
        validate_label(&request.title, "note title")?;
        Self::validate_content(request.content.expose_secret())?;
        if request.credential.is_some() && (request.folder.is_some() || !request.tags.is_empty()) {
            return Err(invalid(
                "credential-attached notes inherit folder and tags from their credential",
            ));
        }
        let mut created = None;
        let (_, vault_revision) = self.credentials.mutate(
            request.vault_id.as_deref(),
            |payload, timestamp, crypto| {
                let credential_id = request
                    .credential
                    .as_ref()
                    .map(|credential| {
                        let index = CredentialService::resolve_item(payload, credential)?;
                        if payload.items[index].deleted_at.is_some() {
                            return Err(CredentialError::NotFound);
                        }
                        Ok::<String, CredentialError>(payload.items[index].id.clone())
                    })
                    .transpose()?;
                let folder_id = if credential_id.is_none() {
                    request
                        .folder
                        .as_deref()
                        .map(|folder| {
                            folder_index(payload, folder)
                                .map(|index| payload.folders[index].id.clone())
                        })
                        .transpose()?
                } else {
                    None
                };
                let tag_ids = if credential_id.is_none() {
                    ensure_tag_ids(payload, &request.tags, timestamp, crypto)?
                } else {
                    Vec::new()
                };
                if request.tags.len() > 100 {
                    return Err(invalid("too many note tags"));
                }
                let bytes = crypto
                    .random_bytes(16)
                    .map_err(|_| CredentialError::Crypto)?;
                let mut raw = [0u8; 16];
                raw.copy_from_slice(bytes.expose_secret());
                let id = prefixed_uuid4_from_bytes("note_", &raw);
                ensure_organization_version(payload);
                payload.secure_notes.push(LegacySecureNote {
                    version: 1,
                    id: id.clone(),
                    vault_id: payload.vault_id.clone(),
                    credential_id,
                    folder_id,
                    title: request.title.clone(),
                    content: request.content.expose_secret().to_owned(),
                    content_format: request.format.wire().into(),
                    sensitivity: request.sensitivity.wire().into(),
                    tag_ids,
                    pinned: request.pinned,
                    revision: 0,
                    created_at: timestamp.into(),
                    updated_at: timestamp.into(),
                    archived_at: None,
                });
                created = Some(id.clone());
                Ok(id)
            },
        )?;
        Ok(NoteMutationReceipt {
            note_id: created.ok_or(CredentialError::Internal)?,
            note_revision: 0,
            vault_revision,
        })
    }

    pub(crate) fn list(
        &self,
        request: &ListNotesRequest,
    ) -> Result<Vec<NoteMetadata>, CredentialError> {
        if request.limit == 0 || request.limit > 100 {
            return Err(invalid("note list limit must be 1-100"));
        }
        self.credentials
            .read_payload(request.vault_id.as_deref(), |payload| {
                let credential_id = request
                    .credential
                    .as_ref()
                    .map(|credential| {
                        let index = CredentialService::resolve_item(payload, credential)?;
                        Ok::<String, CredentialError>(payload.items[index].id.clone())
                    })
                    .transpose()?;
                let folder_id = request
                    .folder
                    .as_deref()
                    .map(|folder| {
                        folder_index(payload, folder).map(|index| payload.folders[index].id.clone())
                    })
                    .transpose()?;
                let tag_ids = resolve_tag_ids(payload, &request.tags)?;
                let query = request.query.as_deref().map(str::to_lowercase);
                let mut rows = payload
                    .secure_notes
                    .iter()
                    .filter(|note| {
                        (request.include_archived || note.archived_at.is_none())
                            && credential_id
                                .as_ref()
                                .is_none_or(|id| note.credential_id.as_ref() == Some(id))
                            && folder_id
                                .as_ref()
                                .is_none_or(|id| note.folder_id.as_ref() == Some(id))
                            && (!request.pinned_only || note.pinned)
                            && tag_ids.iter().all(|id| note.tag_ids.contains(id))
                            && query
                                .as_ref()
                                .is_none_or(|q| note.title.to_lowercase().contains(q))
                    })
                    .map(|note| Self::metadata(payload, note))
                    .collect::<Vec<_>>();
                rows.sort_by(|a, b| {
                    b.pinned
                        .cmp(&a.pinned)
                        .then(b.updated_at.cmp(&a.updated_at))
                        .then(a.title.cmp(&b.title))
                });
                rows.truncate(request.limit);
                Ok(rows)
            })
    }

    pub(crate) fn list_for_credential(
        &self,
        vault_id: Option<&str>,
        credential: &CredentialReference,
    ) -> Result<Vec<NoteMetadata>, CredentialError> {
        self.list(&ListNotesRequest {
            vault_id: vault_id.map(str::to_owned),
            credential: Some(credential.clone()),
            folder: None,
            tags: vec![],
            pinned_only: false,
            query: None,
            include_archived: false,
            limit: 100,
        })
    }

    pub(crate) fn get_metadata(
        &self,
        vault_id: Option<&str>,
        reference: &NoteReference,
    ) -> Result<NoteMetadata, CredentialError> {
        self.credentials.read_payload(vault_id, |payload| {
            Ok(Self::metadata(
                payload,
                &payload.secure_notes[Self::resolve(payload, reference)?],
            ))
        })
    }

    pub(crate) fn reveal_content(
        &self,
        vault_id: Option<&str>,
        reference: &NoteReference,
        confirmed: bool,
    ) -> Result<SecretString, CredentialError> {
        let (content, note_id, credential_id) =
            self.credentials.read_payload(vault_id, |payload| {
                let note = &payload.secure_notes[Self::resolve(payload, reference)?];
                if note.sensitivity == "sensitive" && !confirmed {
                    return Err(CredentialError::ConfirmationRequired);
                }
                Ok((
                    SecretString::new(note.content.clone()),
                    note.id.clone(),
                    note.credential_id.clone(),
                ))
            })?;
        self.credentials.record_disclosure_best_effort(
            vault_id,
            "note-reveal",
            "secure-note",
            &note_id,
            credential_id.as_deref(),
            None,
        );
        Ok(content)
    }

    /// Copies note content after the same disclosure authorization used by
    /// reveal. Plaintext is passed directly to the composed clipboard port
    /// and is never returned to the caller.
    pub(crate) fn copy_content(
        &self,
        vault_id: Option<&str>,
        reference: &NoteReference,
        confirmed: bool,
        auto_clear_seconds: Option<u64>,
    ) -> Result<(), CredentialError> {
        let (content, note_id, credential_id) =
            self.credentials.read_payload(vault_id, |payload| {
                let note = &payload.secure_notes[Self::resolve(payload, reference)?];
                if note.sensitivity == "sensitive" && !confirmed {
                    return Err(CredentialError::ConfirmationRequired);
                }
                Ok((
                    SecretString::new(note.content.clone()),
                    note.id.clone(),
                    note.credential_id.clone(),
                ))
            })?;
        self.credentials
            .copy_secret_text_best_effort(&content, auto_clear_seconds)?;
        self.credentials.record_disclosure_best_effort(
            vault_id,
            "note-copy",
            "secure-note",
            &note_id,
            credential_id.as_deref(),
            None,
        );
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn update(
        &self,
        request: UpdateNoteRequest,
    ) -> Result<NoteMutationReceipt, CredentialError> {
        let ((id, revision), vault_revision) = self.credentials.mutate(
            request.vault_id.as_deref(),
            |payload, timestamp, crypto| {
                let index = Self::resolve(payload, &request.reference)?;
                let mut note = payload.secure_notes[index].clone();
                if note.revision != request.expected_revision {
                    return Err(CredentialError::Conflict);
                }
                let mut changed = false;
                match request.title {
                    MaskedUpdate::Keep => {}
                    MaskedUpdate::Replace(title) => {
                        validate_label(&title, "note title")?;
                        note.title = title;
                        changed = true;
                    }
                    MaskedUpdate::Clear => return Err(invalid("note title cannot be cleared")),
                }
                match request.content {
                    MaskedUpdate::Keep => {}
                    MaskedUpdate::Replace(content) => {
                        Self::validate_content(content.expose_secret())?;
                        content.expose_secret().clone_into(&mut note.content);
                        changed = true;
                    }
                    MaskedUpdate::Clear => return Err(invalid("note content cannot be cleared")),
                }
                if let MaskedUpdate::Replace(format) = request.format {
                    note.content_format = format.wire().into();
                    changed = true;
                }
                if let MaskedUpdate::Replace(sensitivity) = request.sensitivity {
                    if note.sensitivity == "sensitive"
                        && sensitivity == NoteSensitivity::Standard
                        && !request.confirm_sensitivity_downgrade
                    {
                        return Err(CredentialError::ConfirmationRequired);
                    }
                    note.sensitivity = sensitivity.wire().into();
                    changed = true;
                }
                if note.credential_id.is_none() {
                    match request.folder {
                        MaskedUpdate::Keep => {}
                        MaskedUpdate::Replace(folder) => {
                            let folder_index = folder_index(payload, &folder)?;
                            note.folder_id = Some(payload.folders[folder_index].id.clone());
                            changed = true;
                        }
                        MaskedUpdate::Clear => {
                            note.folder_id = None;
                            changed = true;
                        }
                    }
                    match request.tags {
                        MaskedUpdate::Replace(tags) => {
                            note.tag_ids = ensure_tag_ids(payload, &tags, timestamp, crypto)?;
                            changed = true;
                        }
                        MaskedUpdate::Clear => {
                            note.tag_ids.clear();
                            changed = true;
                        }
                        MaskedUpdate::Keep => {}
                    }
                } else if !matches!(request.folder, MaskedUpdate::Keep)
                    || !matches!(request.tags, MaskedUpdate::Keep)
                {
                    return Err(invalid(
                        "credential-attached notes inherit folder and tags from their credential",
                    ));
                }
                match request.pinned {
                    MaskedUpdate::Keep => {}
                    MaskedUpdate::Replace(pinned) => {
                        note.pinned = pinned;
                        changed = true;
                    }
                    MaskedUpdate::Clear => {
                        note.pinned = false;
                        changed = true;
                    }
                }
                if changed {
                    note.revision = note
                        .revision
                        .checked_add(1)
                        .ok_or(CredentialError::Conflict)?;
                    timestamp.clone_into(&mut note.updated_at);
                    payload.secure_notes[index] = note.clone();
                }
                Ok((note.id, note.revision))
            },
        )?;
        Ok(NoteMutationReceipt {
            note_id: id,
            note_revision: revision,
            vault_revision,
        })
    }

    pub(crate) fn pin(
        &self,
        vault_id: Option<&str>,
        reference: &NoteReference,
        pinned: bool,
    ) -> Result<NoteMutationReceipt, CredentialError> {
        let metadata = self.get_metadata(vault_id, reference)?;
        self.update(UpdateNoteRequest {
            vault_id: vault_id.map(str::to_owned),
            reference: reference.clone(),
            expected_revision: metadata.revision,
            title: MaskedUpdate::Keep,
            content: MaskedUpdate::Keep,
            format: MaskedUpdate::Keep,
            sensitivity: MaskedUpdate::Keep,
            folder: MaskedUpdate::Keep,
            tags: MaskedUpdate::Keep,
            pinned: MaskedUpdate::Replace(pinned),
            confirm_sensitivity_downgrade: false,
        })
    }

    /// Clones a note into a new record (new id, revision 0) inside the same
    /// mutation that reads the source, so no plaintext crosses an interface
    /// boundary. Sensitive sources require explicit confirmation, mirroring
    /// reveal. The clone keeps format, sensitivity, folder, tags, pin state,
    /// and credential attachment; only the title gains the ` (copy)` suffix
    /// unless a distinct title is supplied, truncated to the 256-byte label
    /// bound.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn duplicate(
        &self,
        vault_id: Option<&str>,
        reference: &NoteReference,
        title: Option<&str>,
        confirmed: bool,
    ) -> Result<NoteMutationReceipt, CredentialError> {
        let mut created = None;
        let (_, vault_revision) =
            self.credentials
                .mutate(vault_id, |payload, timestamp, crypto| {
                    let index = Self::resolve(payload, reference)?;
                    let source = payload.secure_notes[index].clone();
                    if source.sensitivity == "sensitive" && !confirmed {
                        return Err(CredentialError::ConfirmationRequired);
                    }
                    let target_title = if let Some(title) = title {
                        validate_label(title, "note title")?;
                        title.to_owned()
                    } else {
                        let suffix = " (copy)";
                        let budget = 256usize.saturating_sub(suffix.len());
                        let mut base = source.title.clone();
                        while base.len() > budget && !base.is_empty() {
                            base.pop();
                        }
                        format!("{base}{suffix}")
                    };
                    validate_label(&target_title, "note title")?;
                    // A copy of a credential-attached note stays attached to the
                    // same credential only when that credential still exists;
                    // resolve() already scoped by credential when one was given,
                    // and attached notes inherit organization (folder/tags stay
                    // empty) exactly like ordinary attached creation.
                    if source.credential_id.is_some() {
                        // The owning credential must still be live; owner removal
                        // archives attached notes, and resolve() excludes those.
                        let owner_alive = source.credential_id.as_ref().is_some_and(|id| {
                            payload
                                .items
                                .iter()
                                .any(|item| &item.id == id && item.deleted_at.is_none())
                        });
                        if !owner_alive {
                            return Err(CredentialError::NotFound);
                        }
                    }
                    let bytes = crypto
                        .random_bytes(16)
                        .map_err(|_| CredentialError::Crypto)?;
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(bytes.expose_secret());
                    let id = prefixed_uuid4_from_bytes("note_", &raw);
                    ensure_organization_version(payload);
                    payload.secure_notes.push(LegacySecureNote {
                        version: 1,
                        id: id.clone(),
                        vault_id: payload.vault_id.clone(),
                        credential_id: source.credential_id.clone(),
                        folder_id: source.folder_id.clone(),
                        title: target_title,
                        content: source.content.clone(),
                        content_format: source.content_format.clone(),
                        sensitivity: source.sensitivity.clone(),
                        tag_ids: source.tag_ids.clone(),
                        pinned: source.pinned,
                        revision: 0,
                        created_at: timestamp.into(),
                        updated_at: timestamp.into(),
                        archived_at: None,
                    });
                    created = Some(id.clone());
                    Ok(id)
                })?;
        Ok(NoteMutationReceipt {
            note_id: created.ok_or(CredentialError::Internal)?,
            note_revision: 0,
            vault_revision,
        })
    }

    /// Lists secret-free history metadata for one note, newest first. Works
    /// for archived notes too when `include_archived` is set, because history
    /// must remain reachable for restore/unarchive.
    pub(crate) fn history_list(
        &self,
        request: &NoteHistoryListRequest,
    ) -> Result<Vec<NoteHistoryEntry>, CredentialError> {
        if request.limit == 0 || request.limit > HISTORY_LIST_MAX_LIMIT {
            return Err(invalid("note history list limit must be 1-500"));
        }
        self.credentials
            .read_payload(request.vault_id.as_deref(), |payload| {
                let index = Self::resolve_including_archived(
                    payload,
                    &request.reference,
                    request.include_archived,
                )?;
                let note = &payload.secure_notes[index];
                let mut entries = payload
                    .snapshots
                    .iter()
                    .flatten()
                    .filter_map(|snapshot| {
                        note_metadata_for_snapshot(snapshot, &note.id, &payload.vault_id)
                    })
                    .collect::<Vec<_>>();
                entries.sort_by(|a, b| {
                    b.created_at
                        .cmp(&a.created_at)
                        .then_with(|| b.version_id.cmp(&a.version_id))
                });
                entries.truncate(request.limit);
                Ok(entries.into_iter().map(NoteHistoryEntry::from).collect())
            })
    }

    /// Reveals one historical note version. The stricter of the historical
    /// and current sensitivity governs the confirmation gate, mirroring
    /// credential history reveal.
    pub(crate) fn history_reveal(
        &self,
        request: &NoteHistoryVersionRequest,
    ) -> Result<SecretString, CredentialError> {
        let (content, note_id, credential_id) =
            self.credentials
                .read_payload(request.vault_id.as_deref(), |payload| {
                    let index = Self::resolve_including_archived(
                        payload,
                        &request.reference,
                        request.include_archived,
                    )?;
                    let current = &payload.secure_notes[index];
                    let (historical, _) =
                        find_note_snapshot(payload, current, &request.version_id)?;
                    let sensitive =
                        historical.sensitivity == "sensitive" || current.sensitivity == "sensitive";
                    if sensitive && !request.confirmed {
                        return Err(CredentialError::ConfirmationRequired);
                    }
                    Ok((
                        SecretString::new(historical.content.clone()),
                        current.id.clone(),
                        current.credential_id.clone(),
                    ))
                })?;
        self.credentials.record_disclosure_best_effort(
            request.vault_id.as_deref(),
            "note-history-reveal",
            "secure-note",
            &note_id,
            credential_id.as_deref(),
            None,
        );
        Ok(content)
    }

    /// Restores one historical version as a fresh revision through the same
    /// snapshot-context mutation path credential restore uses: the
    /// pre-restore state is itself captured as a new snapshot, forming an
    /// undo chain. Sensitivity never downgrades on restore, credential
    /// attachment never changes, and restoring a pre-archive snapshot of an
    /// archived note un-archives it.
    pub(crate) fn history_restore(
        &self,
        request: &NoteHistoryRestoreRequest,
    ) -> Result<NoteMutationReceipt, CredentialError> {
        if !request.confirmed {
            return Err(CredentialError::ConfirmationRequired);
        }
        let context = SnapshotMutationContext {
            change_category: "restoration".to_owned(),
            change_summary: format!("Restored from {}", request.version_id),
            changed_fields: Vec::new(),
            changed_fields_override: false,
            restored_from_version: Some(request.version_id.clone()),
        };
        let ((id, revision), vault_revision) = self.credentials.mutate_with_snapshot_context(
            request.vault_id.as_deref(),
            Some(&context),
            |payload, timestamp, _crypto| {
                let index = Self::resolve_including_archived(
                    payload,
                    &request.reference,
                    request.include_archived,
                )?;
                let current = payload.secure_notes[index].clone();
                if current.revision != request.expected_revision {
                    return Err(CredentialError::Conflict);
                }
                let (historical, _) = find_note_snapshot(payload, &current, &request.version_id)?;
                if historical.vault_id != payload.vault_id
                    || historical.id != current.id
                    || historical.credential_id != current.credential_id
                {
                    return Err(CredentialError::CrossVault);
                }
                let mut restored = historical;
                restored.id.clone_from(&current.id);
                restored.vault_id.clone_from(&current.vault_id);
                restored.credential_id.clone_from(&current.credential_id);
                restored.created_at.clone_from(&current.created_at);
                // Attachment invariants: attached notes never carry folder or
                // tags; standalone folder/tag references must still exist.
                if current.credential_id.is_some() {
                    restored.folder_id = None;
                    restored.tag_ids.clear();
                } else {
                    if let Some(folder_id) = &restored.folder_id
                        && !payload.folders.iter().any(|folder| &folder.id == folder_id)
                    {
                        restored.folder_id = None;
                    }
                    restored.tag_ids.retain(|tag_id| {
                        payload.tag_definitions.iter().any(|tag| &tag.id == tag_id)
                    });
                }
                // Never downgrade sensitivity on restore.
                if current.sensitivity == "sensitive" {
                    "sensitive".clone_into(&mut restored.sensitivity);
                }
                // Restoring a version recorded while the note was live
                // un-archives it; restoring the archive transition itself
                // keeps it archived (but still creates the new revision).
                restored.revision = current
                    .revision
                    .checked_add(1)
                    .ok_or(CredentialError::Conflict)?;
                timestamp.clone_into(&mut restored.updated_at);
                let receipt = (restored.id.clone(), restored.revision);
                payload.secure_notes[index] = restored;
                Ok(receipt)
            },
        )?;
        Ok(NoteMutationReceipt {
            note_id: id,
            note_revision: revision,
            vault_revision,
        })
    }

    /// Un-archives a removed note as a fresh revision. The pre-restore
    /// archived state is captured as a history snapshot by the shared
    /// snapshot engine, so the archive/restore pair stays auditable.
    pub(crate) fn restore_archived(
        &self,
        vault_id: Option<&str>,
        reference: &NoteReference,
        expected_revision: u64,
        confirmed: bool,
    ) -> Result<NoteMutationReceipt, CredentialError> {
        if !confirmed {
            return Err(CredentialError::ConfirmationRequired);
        }
        let context = SnapshotMutationContext {
            change_category: "restoration".to_owned(),
            change_summary: "Secure note restored from archive".to_owned(),
            changed_fields: vec!["archived".to_owned()],
            changed_fields_override: true,
            restored_from_version: None,
        };
        let ((id, revision), vault_revision) = self.credentials.mutate_with_snapshot_context(
            vault_id,
            Some(&context),
            |payload, timestamp, _crypto| {
                let index = Self::resolve_including_archived(payload, reference, true)?;
                let note = &mut payload.secure_notes[index];
                if note.archived_at.is_none() {
                    return Err(invalid("secure note is not archived"));
                }
                if note.revision != expected_revision {
                    return Err(CredentialError::Conflict);
                }
                note.archived_at = None;
                note.revision = note
                    .revision
                    .checked_add(1)
                    .ok_or(CredentialError::Conflict)?;
                timestamp.clone_into(&mut note.updated_at);
                Ok((note.id.clone(), note.revision))
            },
        )?;
        Ok(NoteMutationReceipt {
            note_id: id,
            note_revision: revision,
            vault_revision,
        })
    }

    /// Lists archived notes (metadata only), newest archived first. Content
    /// stays unreachable until an explicit restore.
    pub(crate) fn list_archived(
        &self,
        vault_id: Option<&str>,
        credential: Option<&CredentialReference>,
        limit: usize,
    ) -> Result<Vec<NoteMetadata>, CredentialError> {
        if limit == 0 || limit > 100 {
            return Err(invalid("note list limit must be 1-100"));
        }
        self.credentials.read_payload(vault_id, |payload| {
            let credential_id = credential
                .map(|credential| {
                    let index = CredentialService::resolve_item(payload, credential)?;
                    Ok::<String, CredentialError>(payload.items[index].id.clone())
                })
                .transpose()?;
            let mut rows = payload
                .secure_notes
                .iter()
                .filter(|note| {
                    note.archived_at.is_some()
                        && credential_id
                            .as_ref()
                            .is_none_or(|id| note.credential_id.as_ref() == Some(id))
                })
                .map(|note| Self::metadata(payload, note))
                .collect::<Vec<_>>();
            rows.sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then(a.title.cmp(&b.title)));
            rows.truncate(limit);
            Ok(rows)
        })
    }

    pub(crate) fn remove(
        &self,
        vault_id: Option<&str>,
        reference: &NoteReference,
        expected_revision: u64,
        confirmed: bool,
    ) -> Result<NoteMutationReceipt, CredentialError> {
        if !confirmed {
            return Err(CredentialError::ConfirmationRequired);
        }
        let ((id, revision), vault_revision) =
            self.credentials
                .mutate(vault_id, |payload, timestamp, _crypto| {
                    let index = Self::resolve(payload, reference)?;
                    let note = &mut payload.secure_notes[index];
                    if note.revision != expected_revision {
                        return Err(CredentialError::Conflict);
                    }
                    note.archived_at = Some(timestamp.into());
                    note.revision += 1;
                    timestamp.clone_into(&mut note.updated_at);
                    Ok((note.id.clone(), note.revision))
                })?;
        Ok(NoteMutationReceipt {
            note_id: id,
            note_revision: revision,
            vault_revision,
        })
    }
}
