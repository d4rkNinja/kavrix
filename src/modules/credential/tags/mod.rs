//! Vault-scoped reusable tag service over the shared credential vault transaction boundary.

use std::sync::Arc;

use crate::modules::credential::domain::{CredentialError, MaskedUpdate, validate_tag};
use crate::modules::credential::legacy::LegacyTagDefinition;
use crate::modules::credential::organization::{
    duplicate_tag, ensure_organization_version, ensure_tag_ids, invalid, normalize_name,
    resolve_tag_ids, tag_index, validate_optional_text,
};
use crate::modules::credential::service::{CredentialReference, CredentialService};
use crate::shared::identifiers::prefixed_uuid4_from_bytes;

#[derive(Debug, Clone)]
pub(crate) struct CreateTagRequest {
    pub vault_id: Option<String>,
    pub name: String,
    pub color: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TagDetails {
    pub id: String,
    pub name: String,
    pub normalized_name: String,
    pub color: Option<String>,
    pub usage_count: usize,
    pub note_usage_count: usize,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub(crate) struct UpdateTagRequest {
    pub vault_id: Option<String>,
    pub reference: String,
    pub expected_revision: u64,
    pub name: MaskedUpdate<String>,
    pub color: MaskedUpdate<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TagMutationReceipt {
    pub tag_id: String,
    pub tag_revision: u64,
    pub vault_revision: u64,
    pub affected_credentials: usize,
    pub affected_notes: usize,
}

#[derive(Clone)]
pub(crate) struct TagService {
    credentials: Arc<CredentialService>,
}

impl TagService {
    #[must_use]
    pub(crate) fn new(credentials: Arc<CredentialService>) -> Self {
        Self { credentials }
    }

    fn details(
        payload: &crate::modules::credential::legacy::StructuredVaultPayload,
        tag: &LegacyTagDefinition,
    ) -> TagDetails {
        TagDetails {
            id: tag.id.clone(),
            name: tag.name.clone(),
            normalized_name: tag.normalized_name.clone(),
            color: tag.color.clone(),
            usage_count: payload
                .items
                .iter()
                .filter(|item| {
                    item.deleted_at.is_none() && item.tag_ids.iter().any(|id| id == &tag.id)
                })
                .count(),
            note_usage_count: payload
                .secure_notes
                .iter()
                .filter(|note| {
                    note.archived_at.is_none() && note.tag_ids.iter().any(|id| id == &tag.id)
                })
                .count(),
            revision: tag.revision,
            created_at: tag.created_at.clone(),
            updated_at: tag.updated_at.clone(),
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    pub(crate) fn create(
        &self,
        request: CreateTagRequest,
    ) -> Result<TagMutationReceipt, CredentialError> {
        validate_tag(&request.name)?;
        validate_optional_text(request.color.as_deref(), 64, "tag color")?;
        if normalize_name(&request.name).is_empty() {
            return Err(invalid("tag name is empty after normalization"));
        }
        let mut created = None;
        let (_, vault_revision) = self.credentials.mutate(
            request.vault_id.as_deref(),
            |payload, timestamp, crypto| {
                if duplicate_tag(&payload.tag_definitions, &request.name, None) {
                    return Err(invalid("a tag with this normalized name already exists"));
                }
                let bytes = crypto
                    .random_bytes(16)
                    .map_err(|_| CredentialError::Crypto)?;
                let mut raw = [0u8; 16];
                raw.copy_from_slice(bytes.expose_secret());
                let id = prefixed_uuid4_from_bytes("tag_", &raw);
                ensure_organization_version(payload);
                payload.tag_definitions.push(LegacyTagDefinition {
                    id: id.clone(),
                    vault_id: payload.vault_id.clone(),
                    name: request.name.clone(),
                    normalized_name: normalize_name(&request.name),
                    color: request.color.clone(),
                    revision: 0,
                    created_at: timestamp.into(),
                    updated_at: timestamp.into(),
                });
                created = Some(id.clone());
                Ok(id)
            },
        )?;
        Ok(TagMutationReceipt {
            tag_id: created.ok_or(CredentialError::Internal)?,
            tag_revision: 0,
            vault_revision,
            affected_credentials: 0,
            affected_notes: 0,
        })
    }

    pub(crate) fn get(
        &self,
        vault_id: Option<&str>,
        reference: &str,
    ) -> Result<TagDetails, CredentialError> {
        self.credentials.read_payload(vault_id, |payload| {
            Ok(Self::details(
                payload,
                &payload.tag_definitions[tag_index(payload, reference)?],
            ))
        })
    }

    pub(crate) fn list(
        &self,
        vault_id: Option<&str>,
        query: Option<&str>,
    ) -> Result<Vec<TagDetails>, CredentialError> {
        self.credentials.read_payload(vault_id, |payload| {
            let needle = query.map(str::to_lowercase);
            let mut rows = payload
                .tag_definitions
                .iter()
                .filter(|tag| {
                    needle.as_ref().is_none_or(|q| {
                        tag.name.to_lowercase().contains(q) || tag.normalized_name.contains(q)
                    })
                })
                .map(|tag| Self::details(payload, tag))
                .collect::<Vec<_>>();
            rows.sort_by(|a, b| a.normalized_name.cmp(&b.normalized_name));
            Ok(rows)
        })
    }

    pub(crate) fn update(
        &self,
        request: UpdateTagRequest,
    ) -> Result<TagMutationReceipt, CredentialError> {
        let ((id, revision), vault_revision) = self.credentials.mutate(
            request.vault_id.as_deref(),
            |payload, timestamp, _crypto| {
                let index = tag_index(payload, &request.reference)?;
                let mut tag = payload.tag_definitions[index].clone();
                if tag.revision != request.expected_revision {
                    return Err(CredentialError::Conflict);
                }
                let mut changed = false;
                match request.name {
                    MaskedUpdate::Keep => {}
                    MaskedUpdate::Replace(name) => {
                        validate_tag(&name)?;
                        if normalize_name(&name).is_empty()
                            || duplicate_tag(&payload.tag_definitions, &name, Some(&tag.id))
                        {
                            return Err(invalid("a tag with this normalized name already exists"));
                        }
                        tag.normalized_name = normalize_name(&name);
                        tag.name = name;
                        changed = true;
                    }
                    MaskedUpdate::Clear => return Err(invalid("tag name cannot be cleared")),
                }
                match request.color {
                    MaskedUpdate::Keep => {}
                    MaskedUpdate::Replace(color) => {
                        validate_optional_text(Some(&color), 64, "tag color")?;
                        tag.color = Some(color);
                        changed = true;
                    }
                    MaskedUpdate::Clear => {
                        tag.color = None;
                        changed = true;
                    }
                }
                if changed {
                    tag.revision = tag
                        .revision
                        .checked_add(1)
                        .ok_or(CredentialError::Conflict)?;
                    timestamp.clone_into(&mut tag.updated_at);
                    payload.tag_definitions[index] = tag.clone();
                }
                Ok((tag.id, tag.revision))
            },
        )?;
        Ok(TagMutationReceipt {
            tag_id: id,
            tag_revision: revision,
            vault_revision,
            affected_credentials: 0,
            affected_notes: 0,
        })
    }

    pub(crate) fn assign(
        &self,
        vault_id: Option<&str>,
        credential: &CredentialReference,
        expected_revision: Option<u64>,
        tags: &[String],
    ) -> Result<TagMutationReceipt, CredentialError> {
        if tags.is_empty() || tags.len() > 100 {
            return Err(invalid("tag assignment requires 1-100 tags"));
        }
        let ((tag_id, credential_count, tag_revision), vault_revision) =
            self.credentials
                .mutate(vault_id, |payload, timestamp, crypto| {
                    let ids = ensure_tag_ids(payload, tags, timestamp, crypto)?;
                    let index = CredentialService::resolve_item(payload, credential)?;
                    let item = &mut payload.items[index];
                    if expected_revision.is_some_and(|revision| revision != item.revision) {
                        return Err(CredentialError::Conflict);
                    }
                    let mut changed = false;
                    for id in &ids {
                        if !item.tag_ids.contains(id) {
                            item.tag_ids.push(id.clone());
                            changed = true;
                        }
                    }
                    if item.tag_ids.len() > 100 {
                        return Err(invalid("too many credential tags"));
                    }
                    if changed {
                        item.revision += 1;
                        timestamp.clone_into(&mut item.updated_at);
                    }
                    let first_revision = ids
                        .first()
                        .and_then(|id| payload.tag_definitions.iter().find(|tag| &tag.id == id))
                        .map_or(0, |tag| tag.revision);
                    Ok((
                        ids.first().cloned().unwrap_or_default(),
                        usize::from(changed),
                        first_revision,
                    ))
                })?;
        Ok(TagMutationReceipt {
            tag_id,
            tag_revision,
            vault_revision,
            affected_credentials: credential_count,
            affected_notes: 0,
        })
    }

    pub(crate) fn unassign(
        &self,
        vault_id: Option<&str>,
        credential: &CredentialReference,
        expected_revision: Option<u64>,
        tags: &[String],
    ) -> Result<TagMutationReceipt, CredentialError> {
        let ((tag_id, removed, tag_revision), vault_revision) =
            self.credentials
                .mutate(vault_id, |payload, timestamp, _crypto| {
                    let ids = resolve_tag_ids(payload, tags)?;
                    let index = CredentialService::resolve_item(payload, credential)?;
                    let item = &mut payload.items[index];
                    if expected_revision.is_some_and(|revision| revision != item.revision) {
                        return Err(CredentialError::Conflict);
                    }
                    let before = item.tag_ids.len();
                    item.tag_ids.retain(|id| !ids.contains(id));
                    let removed = before - item.tag_ids.len();
                    if removed > 0 {
                        item.revision += 1;
                        timestamp.clone_into(&mut item.updated_at);
                    }
                    let first_revision = ids
                        .first()
                        .and_then(|id| payload.tag_definitions.iter().find(|tag| &tag.id == id))
                        .map_or(0, |tag| tag.revision);
                    Ok((
                        ids.first().cloned().unwrap_or_default(),
                        removed,
                        first_revision,
                    ))
                })?;
        Ok(TagMutationReceipt {
            tag_id,
            tag_revision,
            vault_revision,
            affected_credentials: removed,
            affected_notes: 0,
        })
    }

    pub(crate) fn merge(
        &self,
        vault_id: Option<&str>,
        source: &str,
        target: &str,
        expected_revision: u64,
    ) -> Result<TagMutationReceipt, CredentialError> {
        let ((target_id, credentials, notes, target_revision), vault_revision) =
            self.credentials
                .mutate(vault_id, |payload, timestamp, _crypto| {
                    let source_index = tag_index(payload, source)?;
                    let target_index = tag_index(payload, target)?;
                    if source_index == target_index {
                        return Err(invalid("cannot merge a tag into itself"));
                    }
                    if payload.tag_definitions[source_index].revision != expected_revision {
                        return Err(CredentialError::Conflict);
                    }
                    let source_id = payload.tag_definitions[source_index].id.clone();
                    let target_id = payload.tag_definitions[target_index].id.clone();
                    let mut credentials = 0;
                    for item in &mut payload.items {
                        if item.tag_ids.iter().any(|id| id == &source_id) {
                            item.tag_ids.retain(|id| id != &source_id);
                            if !item.tag_ids.contains(&target_id) {
                                item.tag_ids.push(target_id.clone());
                            }
                            item.revision += 1;
                            timestamp.clone_into(&mut item.updated_at);
                            credentials += 1;
                        }
                    }
                    let mut notes = 0;
                    for note in &mut payload.secure_notes {
                        if note.tag_ids.iter().any(|id| id == &source_id) {
                            note.tag_ids.retain(|id| id != &source_id);
                            if !note.tag_ids.contains(&target_id) {
                                note.tag_ids.push(target_id.clone());
                            }
                            note.revision += 1;
                            timestamp.clone_into(&mut note.updated_at);
                            notes += 1;
                        }
                    }
                    payload.tag_definitions.retain(|tag| tag.id != source_id);
                    if let Some(target) = payload
                        .tag_definitions
                        .iter_mut()
                        .find(|tag| tag.id == target_id)
                    {
                        target.revision = target
                            .revision
                            .checked_add(1)
                            .ok_or(CredentialError::Conflict)?;
                        timestamp.clone_into(&mut target.updated_at);
                    }
                    let target_revision = payload
                        .tag_definitions
                        .iter()
                        .find(|tag| tag.id == target_id)
                        .map_or(0, |tag| tag.revision);
                    Ok((target_id, credentials, notes, target_revision))
                })?;
        Ok(TagMutationReceipt {
            tag_id: target_id,
            tag_revision: target_revision,
            vault_revision,
            affected_credentials: credentials,
            affected_notes: notes,
        })
    }

    pub(crate) fn remove(
        &self,
        vault_id: Option<&str>,
        reference: &str,
        expected_revision: u64,
        confirmed: bool,
    ) -> Result<TagMutationReceipt, CredentialError> {
        let ((id, credentials, notes, final_revision), vault_revision) =
            self.credentials
                .mutate(vault_id, |payload, timestamp, _crypto| {
                    let index = tag_index(payload, reference)?;
                    if payload.tag_definitions[index].revision != expected_revision {
                        return Err(CredentialError::Conflict);
                    }
                    let tag = payload.tag_definitions[index].clone();
                    let usage = payload
                        .items
                        .iter()
                        .filter(|item| item.tag_ids.iter().any(|id| id == &tag.id))
                        .count()
                        + payload
                            .secure_notes
                            .iter()
                            .filter(|note| note.tag_ids.iter().any(|id| id == &tag.id))
                            .count();
                    if usage > 0 && !confirmed {
                        return Err(CredentialError::ConfirmationRequired);
                    }
                    let mut credentials = 0;
                    for item in &mut payload.items {
                        let before = item.tag_ids.len();
                        item.tag_ids.retain(|id| id != &tag.id);
                        if before != item.tag_ids.len() {
                            item.revision += 1;
                            timestamp.clone_into(&mut item.updated_at);
                            credentials += 1;
                        }
                    }
                    let mut notes = 0;
                    for note in &mut payload.secure_notes {
                        let before = note.tag_ids.len();
                        note.tag_ids.retain(|id| id != &tag.id);
                        if before != note.tag_ids.len() {
                            note.revision += 1;
                            timestamp.clone_into(&mut note.updated_at);
                            notes += 1;
                        }
                    }
                    payload
                        .tag_definitions
                        .retain(|candidate| candidate.id != tag.id);
                    Ok((tag.id, credentials, notes, tag.revision))
                })?;
        Ok(TagMutationReceipt {
            tag_id: id,
            tag_revision: final_revision,
            vault_revision,
            affected_credentials: credentials,
            affected_notes: notes,
        })
    }
}
