//! Folder organization service over the shared credential vault transaction boundary.

use std::sync::Arc;

use crate::modules::credential::domain::{CredentialError, MaskedUpdate};
use crate::modules::credential::legacy::LegacyFolder;
use crate::modules::credential::organization::{
    MAX_BULK_CREDENTIALS, MAX_FOLDER_DEPTH, descendant_folder_ids, duplicate_sibling,
    ensure_organization_version, folder_depth, folder_index, folder_path, invalid, subtree_height,
    validate_folder_name, validate_optional_text,
};
use crate::modules::credential::service::{CredentialReference, CredentialService};
use crate::shared::identifiers::prefixed_uuid4_from_bytes;

#[derive(Debug, Clone)]
pub(crate) struct CreateFolderRequest {
    pub vault_id: Option<String>,
    pub parent: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub sort_order: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FolderDetails {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub path: String,
    pub description: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub sort_order: u32,
    pub credential_count: usize,
    pub child_count: usize,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FolderTreeNode {
    pub folder: FolderDetails,
    pub children: Vec<FolderTreeNode>,
}

#[derive(Debug, Clone)]
pub(crate) struct UpdateFolderRequest {
    pub vault_id: Option<String>,
    pub reference: String,
    pub expected_revision: u64,
    pub name: MaskedUpdate<String>,
    pub description: MaskedUpdate<String>,
    pub icon: MaskedUpdate<String>,
    pub color: MaskedUpdate<String>,
    pub sort_order: MaskedUpdate<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FolderRemoveStrategy {
    Empty,
    MoveContentsToParent,
    MoveContentsToRoot,
    Recursive,
}

#[derive(Debug, Clone)]
pub(crate) struct RemoveFolderRequest {
    pub vault_id: Option<String>,
    pub reference: String,
    pub expected_revision: u64,
    pub strategy: FolderRemoveStrategy,
    pub confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FolderMutationReceipt {
    pub folder_id: String,
    pub folder_revision: u64,
    pub vault_revision: u64,
    pub affected_folders: usize,
    pub affected_credentials: usize,
    pub affected_notes: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct MoveCredentialsRequest {
    pub vault_id: Option<String>,
    pub references: Vec<CredentialReference>,
    pub expected_revisions: Vec<Option<u64>>,
    pub target_folder: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MoveCredentialsReceipt {
    pub credential_ids: Vec<String>,
    pub vault_revision: u64,
}

/// Folder service. Storage, cryptography, locking, vault authentication, and
/// compare-and-write transactions remain owned by `CredentialService`.
#[derive(Clone)]
pub(crate) struct FolderService {
    credentials: Arc<CredentialService>,
}

impl FolderService {
    #[must_use]
    pub(crate) fn new(credentials: Arc<CredentialService>) -> Self {
        Self { credentials }
    }

    fn details(
        payload: &crate::modules::credential::legacy::StructuredVaultPayload,
        folder: &LegacyFolder,
    ) -> FolderDetails {
        FolderDetails {
            id: folder.id.clone(),
            parent_id: folder.parent_id.clone(),
            name: folder.name.clone(),
            path: folder_path(payload, folder),
            description: folder.description.clone(),
            icon: folder.icon.clone(),
            color: folder.color.clone(),
            sort_order: folder.sort_order,
            credential_count: payload
                .items
                .iter()
                .filter(|item| {
                    item.deleted_at.is_none()
                        && item.folder_id.as_deref() == Some(folder.id.as_str())
                })
                .count(),
            child_count: payload
                .folders
                .iter()
                .filter(|child| child.parent_id.as_deref() == Some(folder.id.as_str()))
                .count(),
            revision: folder.revision,
            created_at: folder.created_at.clone(),
            updated_at: folder.updated_at.clone(),
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    pub(crate) fn create(
        &self,
        request: CreateFolderRequest,
    ) -> Result<FolderMutationReceipt, CredentialError> {
        validate_folder_name(&request.name)?;
        validate_optional_text(request.description.as_deref(), 1_024, "folder description")?;
        validate_optional_text(request.icon.as_deref(), 64, "folder icon")?;
        validate_optional_text(request.color.as_deref(), 64, "folder color")?;
        let mut created = None;
        let (_, vault_revision) = self.credentials.mutate(
            request.vault_id.as_deref(),
            |payload, timestamp, crypto| {
                let parent_id = request
                    .parent
                    .as_deref()
                    .map(|parent| {
                        folder_index(payload, parent).map(|index| payload.folders[index].id.clone())
                    })
                    .transpose()?;
                if duplicate_sibling(&payload.folders, parent_id.as_deref(), &request.name, None) {
                    return Err(invalid(
                        "a sibling folder with this normalized name already exists",
                    ));
                }
                if parent_id.as_deref().is_some_and(|id| {
                    folder_depth(payload, id).unwrap_or(MAX_FOLDER_DEPTH) >= MAX_FOLDER_DEPTH
                }) {
                    return Err(invalid("maximum folder nesting depth is five levels"));
                }
                let bytes = crypto
                    .random_bytes(16)
                    .map_err(|_| CredentialError::Crypto)?;
                let mut raw = [0u8; 16];
                raw.copy_from_slice(bytes.expose_secret());
                let id = prefixed_uuid4_from_bytes("folder_", &raw);
                ensure_organization_version(payload);
                payload.folders.push(LegacyFolder {
                    id: id.clone(),
                    vault_id: payload.vault_id.clone(),
                    parent_id,
                    name: request.name.clone(),
                    description: request.description.clone(),
                    icon: request.icon.clone(),
                    color: request.color.clone(),
                    sort_order: request.sort_order,
                    revision: 0,
                    created_at: timestamp.into(),
                    updated_at: timestamp.into(),
                });
                created = Some(id.clone());
                Ok(id)
            },
        )?;
        Ok(FolderMutationReceipt {
            folder_id: created.ok_or(CredentialError::Internal)?,
            folder_revision: 0,
            vault_revision,
            affected_folders: 1,
            affected_credentials: 0,
            affected_notes: 0,
        })
    }

    pub(crate) fn get(
        &self,
        vault_id: Option<&str>,
        reference: &str,
    ) -> Result<FolderDetails, CredentialError> {
        self.credentials.read_payload(vault_id, |payload| {
            let folder = &payload.folders[folder_index(payload, reference)?];
            Ok(Self::details(payload, folder))
        })
    }

    #[allow(clippy::option_option)]
    pub(crate) fn list(
        &self,
        vault_id: Option<&str>,
        parent: Option<Option<&str>>,
    ) -> Result<Vec<FolderDetails>, CredentialError> {
        self.credentials.read_payload(vault_id, |payload| {
            let parent_id = match parent {
                Some(Some(reference)) => Some(
                    payload.folders[folder_index(payload, reference)?]
                        .id
                        .clone(),
                ),
                Some(None) => None,
                None => {
                    return Ok(payload
                        .folders
                        .iter()
                        .map(|folder| Self::details(payload, folder))
                        .collect());
                }
            };
            let mut rows = payload
                .folders
                .iter()
                .filter(|folder| folder.parent_id == parent_id)
                .map(|folder| Self::details(payload, folder))
                .collect::<Vec<_>>();
            rows.sort_by_key(|folder| (folder.sort_order, folder.name.clone()));
            Ok(rows)
        })
    }

    pub(crate) fn tree(
        &self,
        vault_id: Option<&str>,
    ) -> Result<Vec<FolderTreeNode>, CredentialError> {
        fn build(
            payload: &crate::modules::credential::legacy::StructuredVaultPayload,
            parent: Option<&str>,
        ) -> Vec<FolderTreeNode> {
            let mut rows = payload
                .folders
                .iter()
                .filter(|folder| folder.parent_id.as_deref() == parent)
                .map(|folder| FolderTreeNode {
                    folder: FolderService::details(payload, folder),
                    children: build(payload, Some(&folder.id)),
                })
                .collect::<Vec<_>>();
            rows.sort_by_key(|node| (node.folder.sort_order, node.folder.name.clone()));
            rows
        }
        self.credentials
            .read_payload(vault_id, |payload| Ok(build(payload, None)))
    }

    pub(crate) fn update(
        &self,
        request: UpdateFolderRequest,
    ) -> Result<FolderMutationReceipt, CredentialError> {
        let ((id, revision), vault_revision) = self.credentials.mutate(
            request.vault_id.as_deref(),
            |payload, timestamp, _crypto| {
                let index = folder_index(payload, &request.reference)?;
                let mut folder = payload.folders[index].clone();
                if folder.revision != request.expected_revision {
                    return Err(CredentialError::Conflict);
                }
                let mut changed = false;
                if let MaskedUpdate::Replace(name) = request.name {
                    validate_folder_name(&name)?;
                    if duplicate_sibling(
                        &payload.folders,
                        folder.parent_id.as_deref(),
                        &name,
                        Some(&folder.id),
                    ) {
                        return Err(invalid(
                            "a sibling folder with this normalized name already exists",
                        ));
                    }
                    folder.name = name;
                    changed = true;
                } else if matches!(request.name, MaskedUpdate::Clear) {
                    return Err(invalid("folder name cannot be cleared"));
                }
                macro_rules! patch_text {
                    ($patch:expr, $field:ident, $max:expr, $label:literal) => {
                        match $patch {
                            MaskedUpdate::Keep => {}
                            MaskedUpdate::Replace(value) => {
                                validate_optional_text(Some(&value), $max, $label)?;
                                folder.$field = Some(value);
                                changed = true;
                            }
                            MaskedUpdate::Clear => {
                                folder.$field = None;
                                changed = true;
                            }
                        }
                    };
                }
                patch_text!(
                    request.description,
                    description,
                    1_024,
                    "folder description"
                );
                patch_text!(request.icon, icon, 64, "folder icon");
                patch_text!(request.color, color, 64, "folder color");
                if let MaskedUpdate::Replace(order) = request.sort_order {
                    folder.sort_order = order;
                    changed = true;
                }
                if changed {
                    folder.revision = folder
                        .revision
                        .checked_add(1)
                        .ok_or(CredentialError::Conflict)?;
                    timestamp.clone_into(&mut folder.updated_at);
                    payload.folders[index] = folder.clone();
                }
                Ok((folder.id, folder.revision))
            },
        )?;
        Ok(FolderMutationReceipt {
            folder_id: id,
            folder_revision: revision,
            vault_revision,
            affected_folders: 1,
            affected_credentials: 0,
            affected_notes: 0,
        })
    }

    pub(crate) fn move_folder(
        &self,
        vault_id: Option<&str>,
        reference: &str,
        expected_revision: u64,
        new_parent: Option<&str>,
    ) -> Result<FolderMutationReceipt, CredentialError> {
        let ((id, revision), vault_revision) =
            self.credentials
                .mutate(vault_id, |payload, timestamp, _crypto| {
                    let index = folder_index(payload, reference)?;
                    if payload.folders[index].revision != expected_revision {
                        return Err(CredentialError::Conflict);
                    }
                    let folder_id = payload.folders[index].id.clone();
                    let parent_id = new_parent
                        .map(|parent| {
                            folder_index(payload, parent)
                                .map(|parent_index| payload.folders[parent_index].id.clone())
                        })
                        .transpose()?;
                    if parent_id.as_deref() == Some(folder_id.as_str()) {
                        return Err(invalid("a folder cannot be its own parent"));
                    }
                    if let Some(parent) = &parent_id {
                        let descendants = descendant_folder_ids(payload, &folder_id);
                        if descendants.contains(parent) {
                            return Err(invalid(
                                "a folder cannot be moved into one of its descendants",
                            ));
                        }
                        if folder_depth(payload, parent)? + subtree_height(payload, &folder_id)
                            > MAX_FOLDER_DEPTH
                        {
                            return Err(invalid("maximum folder nesting depth is five levels"));
                        }
                    }
                    if duplicate_sibling(
                        &payload.folders,
                        parent_id.as_deref(),
                        &payload.folders[index].name,
                        Some(&folder_id),
                    ) {
                        return Err(invalid(
                            "a sibling folder with this normalized name already exists",
                        ));
                    }
                    let folder = &mut payload.folders[index];
                    if folder.parent_id != parent_id {
                        folder.parent_id = parent_id;
                        folder.revision = folder
                            .revision
                            .checked_add(1)
                            .ok_or(CredentialError::Conflict)?;
                        timestamp.clone_into(&mut folder.updated_at);
                    }
                    Ok((folder_id, folder.revision))
                })?;
        Ok(FolderMutationReceipt {
            folder_id: id,
            folder_revision: revision,
            vault_revision,
            affected_folders: 1,
            affected_credentials: 0,
            affected_notes: 0,
        })
    }

    #[allow(clippy::too_many_lines)]
    #[allow(clippy::needless_pass_by_value)]
    pub(crate) fn remove(
        &self,
        request: RemoveFolderRequest,
    ) -> Result<FolderMutationReceipt, CredentialError> {
        if matches!(request.strategy, FolderRemoveStrategy::Recursive) && !request.confirmed {
            return Err(CredentialError::ConfirmationRequired);
        }
        let (counts, vault_revision) = self.credentials.mutate(
            request.vault_id.as_deref(),
            |payload, timestamp, _crypto| {
                let index = folder_index(payload, &request.reference)?;
                if payload.folders[index].revision != request.expected_revision {
                    return Err(CredentialError::Conflict);
                }
                let folder = payload.folders[index].clone();
                let child_count = payload
                    .folders
                    .iter()
                    .filter(|child| child.parent_id.as_deref() == Some(folder.id.as_str()))
                    .count();
                let credential_count = payload
                    .items
                    .iter()
                    .filter(|item| {
                        item.deleted_at.is_none()
                            && item.folder_id.as_deref() == Some(folder.id.as_str())
                    })
                    .count();
                let note_count = payload
                    .secure_notes
                    .iter()
                    .filter(|note| {
                        note.archived_at.is_none()
                            && note.folder_id.as_deref() == Some(folder.id.as_str())
                    })
                    .count();
                match request.strategy {
                    FolderRemoveStrategy::Empty
                        if child_count + credential_count + note_count > 0 =>
                    {
                        return Err(invalid("folder is not empty"));
                    }
                    FolderRemoveStrategy::MoveContentsToParent
                    | FolderRemoveStrategy::MoveContentsToRoot => {
                        let target = if matches!(
                            request.strategy,
                            FolderRemoveStrategy::MoveContentsToParent
                        ) {
                            folder.parent_id.clone()
                        } else {
                            None
                        };
                        for child in &mut payload.folders {
                            if child.parent_id.as_deref() == Some(folder.id.as_str()) {
                                child.parent_id.clone_from(&target);
                                child.revision += 1;
                                timestamp.clone_into(&mut child.updated_at);
                            }
                        }
                        for item in &mut payload.items {
                            if item.folder_id.as_deref() == Some(folder.id.as_str()) {
                                item.folder_id.clone_from(&target);
                                item.revision += 1;
                                timestamp.clone_into(&mut item.updated_at);
                            }
                        }
                        for note in &mut payload.secure_notes {
                            if note.folder_id.as_deref() == Some(folder.id.as_str()) {
                                note.folder_id.clone_from(&target);
                                note.revision += 1;
                                timestamp.clone_into(&mut note.updated_at);
                            }
                        }
                    }
                    FolderRemoveStrategy::Empty => {}
                    FolderRemoveStrategy::Recursive => {
                        let doomed = descendant_folder_ids(payload, &folder.id);
                        let mut credentials = 0usize;
                        for item in &mut payload.items {
                            if item
                                .folder_id
                                .as_deref()
                                .is_some_and(|id| doomed.contains(&id.to_owned()))
                            {
                                item.folder_id = None;
                                if item.deleted_at.is_none() {
                                    item.deleted_at = Some(timestamp.into());
                                    credentials += 1;
                                }
                                item.revision += 1;
                                timestamp.clone_into(&mut item.updated_at);
                            }
                        }
                        let mut notes = 0usize;
                        for note in &mut payload.secure_notes {
                            let attached_owner_doomed = note
                                .credential_id
                                .as_deref()
                                .and_then(|credential| {
                                    payload.items.iter().find(|item| item.id == credential)
                                })
                                .and_then(|item| item.folder_id.as_deref())
                                .is_some_and(|id| doomed.contains(&id.to_owned()));
                            let note_in_doomed_folder = note
                                .folder_id
                                .as_deref()
                                .is_some_and(|id| doomed.contains(&id.to_owned()));
                            if note_in_doomed_folder {
                                note.folder_id = None;
                            }
                            if note.archived_at.is_none()
                                && (note_in_doomed_folder || attached_owner_doomed)
                            {
                                note.archived_at = Some(timestamp.into());
                                note.revision += 1;
                                timestamp.clone_into(&mut note.updated_at);
                                notes += 1;
                            }
                        }
                        payload
                            .folders
                            .retain(|candidate| !doomed.contains(&candidate.id));
                        return Ok((folder.id, folder.revision, doomed.len(), credentials, notes));
                    }
                }
                payload
                    .folders
                    .retain(|candidate| candidate.id != folder.id);
                Ok((folder.id, folder.revision, 1, credential_count, note_count))
            },
        )?;
        let (folder_id, folder_revision, folders, credentials, notes) = counts;
        Ok(FolderMutationReceipt {
            folder_id,
            folder_revision,
            vault_revision,
            affected_folders: folders,
            affected_credentials: credentials,
            affected_notes: notes,
        })
    }

    #[allow(clippy::needless_pass_by_value)]
    pub(crate) fn move_credentials(
        &self,
        request: MoveCredentialsRequest,
    ) -> Result<MoveCredentialsReceipt, CredentialError> {
        if request.references.is_empty()
            || request.references.len() > MAX_BULK_CREDENTIALS
            || request.references.len() != request.expected_revisions.len()
        {
            return Err(invalid(
                "bulk credential moves require 1-100 references with matching revision entries",
            ));
        }
        let (ids, vault_revision) = self.credentials.mutate(
            request.vault_id.as_deref(),
            |payload, timestamp, _crypto| {
                let target = request
                    .target_folder
                    .as_deref()
                    .map(|folder| {
                        folder_index(payload, folder).map(|index| payload.folders[index].id.clone())
                    })
                    .transpose()?;
                let mut seen = std::collections::BTreeSet::new();
                let mut ids = Vec::new();
                for (reference, expected) in
                    request.references.iter().zip(&request.expected_revisions)
                {
                    let index = CredentialService::resolve_item(payload, reference)?;
                    if !seen.insert(index) {
                        return Err(invalid("duplicate credential in bulk move"));
                    }
                    let item = &mut payload.items[index];
                    if expected.is_some_and(|revision| revision != item.revision) {
                        return Err(CredentialError::Conflict);
                    }
                    if item.folder_id != target {
                        item.folder_id.clone_from(&target);
                        item.revision = item
                            .revision
                            .checked_add(1)
                            .ok_or(CredentialError::Conflict)?;
                        timestamp.clone_into(&mut item.updated_at);
                    }
                    ids.push(item.id.clone());
                }
                ensure_organization_version(payload);
                Ok(ids)
            },
        )?;
        Ok(MoveCredentialsReceipt {
            credential_ids: ids,
            vault_revision,
        })
    }
}
