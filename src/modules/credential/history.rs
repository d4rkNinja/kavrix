//! Credential history and version-management engine.
//!
//! Snapshots are plaintext only inside the authenticated vault payload. The
//! vault AEAD, payload digest, strict schema validation, credential id, and
//! vault/group bindings together authenticate them; this module never keeps a
//! separate unprotected history database.

// The history engine exposes comparison, selective-restore, reveal,
// retention, removal, and clearing operations that no interface route
// resolves yet; keep the surface until those routes are implemented or the
// operations are removed.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::modules::credential::domain::{CredentialError, validate_field_key};
use crate::modules::credential::legacy::{LegacyItem, LegacySecureNote, StructuredVaultPayload};
use crate::modules::credential::service::{
    CredentialMutationReceipt, CredentialReference, CredentialService, RevealedFieldValue,
    SnapshotMutationContext,
};
use crate::security::crypto::CryptoPrimitives;
use crate::security::secrets::SecretString;
use crate::shared::identifiers::prefixed_uuid4_from_bytes;
use crate::shared::serialization::canonical_json;

pub(crate) const MAX_VERSIONS_PER_CREDENTIAL: usize = 100;
pub(crate) const MAX_VERSIONS_PER_NOTE: usize = 100;
pub(crate) const MAX_VERSIONS_PER_VAULT: usize = 10_000;
pub(crate) const HISTORY_LIST_MAX_LIMIT: usize = 500;

fn malformed() -> CredentialError {
    CredentialError::Malformed
}

fn invalid(message: impl Into<String>) -> CredentialError {
    CredentialError::Validation(message.into())
}

fn fresh_history_id(crypto: &dyn CryptoPrimitives) -> Result<String, CredentialError> {
    let bytes = crypto
        .random_bytes(16)
        .map_err(|_| CredentialError::Crypto)?;
    let mut raw = [0u8; 16];
    raw.copy_from_slice(bytes.expose_secret());
    Ok(prefixed_uuid4_from_bytes("history_", &raw))
}

/// Secret-free metadata for one historical secure-note version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NoteHistoryVersionMetadata {
    pub version_id: String,
    pub note_id: String,
    pub vault_id: String,
    pub source_revision: u64,
    pub created_at: String,
    pub change_category: String,
    pub change_summary: String,
    pub changed_fields: Vec<String>,
    pub restored_from_version: Option<String>,
    pub sensitivity: String,
    pub archived_at: Option<String>,
}

fn malformed_note() -> CredentialError {
    CredentialError::Malformed
}

/// Secret-free metadata for one historical version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HistoryVersionMetadata {
    pub version_id: String,
    pub credential_id: String,
    pub vault_id: String,
    pub source_revision: u64,
    pub created_at: String,
    pub change_category: String,
    pub change_summary: String,
    pub changed_fields: Vec<String>,
    pub restored_from_version: Option<String>,
    pub historical_schema_version: u32,
    pub restorable: bool,
    pub metadata_only: bool,
}

/// Retention accounting for one credential and its vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HistoryRetentionStatus {
    pub credential_versions: usize,
    pub vault_versions: usize,
    pub max_versions_per_credential: usize,
    pub max_versions_per_vault: usize,
    pub metadata_only_records: usize,
}

/// Sanitized field-change state. Values and reusable hashes are never exposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldChangeStatus {
    Unchanged,
    Modified,
    Added,
    Removed,
    PreviouslyUnavailable,
}

impl FieldChangeStatus {
    pub(crate) const fn wire_name(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Modified => "modified",
            Self::Added => "added",
            Self::Removed => "removed",
            Self::PreviouslyUnavailable => "previously-unavailable",
        }
    }
}

/// Secret-free field comparison row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FieldComparison {
    pub key: String,
    pub label: String,
    pub field_type: String,
    pub sensitive: bool,
    pub status: FieldChangeStatus,
    pub schema_changed: bool,
}

/// Comparison endpoint: current or a historical version id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HistoryEndpoint {
    Current,
    Version(String),
}

impl HistoryEndpoint {
    pub(crate) fn label(&self) -> String {
        match self {
            Self::Current => "current".to_owned(),
            Self::Version(id) => id.clone(),
        }
    }
}

/// Secret-free comparison result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HistoryComparison {
    pub credential_id: String,
    pub left: String,
    pub right: String,
    pub fields: Vec<FieldComparison>,
    pub metadata_changes: Vec<String>,
}

/// Sanitized restoration preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RestorePreview {
    pub version: HistoryVersionMetadata,
    pub current_revision: u64,
    pub comparison: HistoryComparison,
    pub selective_fields: Vec<String>,
    pub warning: String,
}

#[derive(Debug, Clone)]
pub(crate) struct HistoryListRequest {
    pub vault_id: Option<String>,
    pub reference: CredentialReference,
    pub offset: usize,
    pub limit: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct HistoryVersionRequest {
    pub vault_id: Option<String>,
    pub reference: CredentialReference,
    pub version_id: String,
}

#[derive(Debug, Clone)]
pub(crate) struct HistoryCompareRequest {
    pub vault_id: Option<String>,
    pub reference: CredentialReference,
    pub left: HistoryEndpoint,
    pub right: HistoryEndpoint,
}

#[derive(Debug, Clone)]
pub(crate) struct HistoryRestoreRequest {
    pub vault_id: Option<String>,
    pub reference: CredentialReference,
    pub version_id: String,
    pub expected_revision: u64,
    pub confirmed: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct HistoryRestoreFieldsRequest {
    pub vault_id: Option<String>,
    pub reference: CredentialReference,
    pub version_id: String,
    pub expected_revision: u64,
    pub field_keys: Vec<String>,
    pub confirmed: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct HistoryRemoveRequest {
    pub vault_id: Option<String>,
    pub reference: CredentialReference,
    pub version_id: String,
    pub confirmed: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct HistoryClearRequest {
    pub vault_id: Option<String>,
    pub reference: CredentialReference,
    pub confirmation_name: String,
}

#[derive(Debug, Clone)]
pub(crate) struct HistoryRevealRequest {
    pub vault_id: Option<String>,
    pub reference: CredentialReference,
    pub version_id: String,
    pub field_key: String,
    pub confirmed: bool,
}

fn object_get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.as_object()?.get(key)
}

fn string_at(value: &Value, key: &str) -> Option<String> {
    object_get(value, key)?.as_str().map(str::to_owned)
}

fn strings_at(value: &Value, key: &str) -> Option<Vec<String>> {
    object_get(value, key)?
        .as_array()?
        .iter()
        .map(|entry| entry.as_str().map(str::to_owned))
        .collect()
}

/// Classifies a supported snapshot entry. Legacy v1 snapshots contain only
/// `{version,id,createdAt,item}`; v2 adds binding/change metadata. Isolated
/// legacy encrypted history records are not represented here and remain
/// metadata-only because this engine does not yet implement their separate
/// record-key unwrap contract.
fn snapshot_parts(value: &Value) -> Option<(u32, String, String, LegacyItem, Option<Value>)> {
    let object = value.as_object()?;
    let version = object.get("version")?.as_u64()?;
    let id = object.get("id")?.as_str()?.to_owned();
    let created_at = object.get("createdAt")?.as_str()?.to_owned();
    let item: LegacyItem = serde_json::from_value(object.get("item")?.clone()).ok()?;
    match version {
        1 if object.len() == 4 => Some((1, id, created_at, item, None)),
        2 if object.len() == 11 || object.len() == 12 => {
            Some((2, id, created_at, item, Some(value.clone())))
        }
        _ => None,
    }
}

/// Keyed view of one secure-note snapshot entry. Note snapshots share the
/// credential snapshot array (and therefore its vault AEAD authentication and
/// vault-wide retention cap) but carry a `"note"` record instead of `"item"`.
#[derive(Debug, Clone)]
pub(crate) struct NoteSnapshotParts {
    pub version_id: String,
    pub created_at: String,
    pub note: LegacySecureNote,
    pub change_category: String,
    pub change_summary: String,
    pub changed_fields: Vec<String>,
    pub restored_from_version: Option<String>,
    pub source_revision: u64,
}

pub(crate) fn note_snapshot_parts(value: &Value) -> Option<NoteSnapshotParts> {
    let object = value.as_object()?;
    if object.get("version")?.as_u64()? != 2 || !(object.len() == 10 || object.len() == 11) {
        return None;
    }
    if object.contains_key("item") {
        return None;
    }
    let note: LegacySecureNote = serde_json::from_value(object.get("note")?.clone()).ok()?;
    Some(NoteSnapshotParts {
        version_id: object.get("id")?.as_str()?.to_owned(),
        created_at: object.get("createdAt")?.as_str()?.to_owned(),
        note,
        change_category: object.get("changeCategory")?.as_str()?.to_owned(),
        change_summary: object.get("changeSummary")?.as_str()?.to_owned(),
        changed_fields: strings_at(value, "changedFields")?,
        restored_from_version: string_at(value, "restoredFromVersion"),
        source_revision: object.get("sourceRevision")?.as_u64()?,
    })
}

fn validate_note_snapshot_metadata(value: &Value, note: &LegacySecureNote, vault_id: &str) -> bool {
    let required = [
        "version",
        "id",
        "noteId",
        "vaultId",
        "sourceRevision",
        "createdAt",
        "changeCategory",
        "changeSummary",
        "changedFields",
        "note",
    ];
    let Some(object) = value.as_object() else {
        return false;
    };
    if required.iter().any(|key| !object.contains_key(*key))
        || object
            .keys()
            .any(|key| !required.contains(&key.as_str()) && key != "restoredFromVersion")
    {
        return false;
    }
    string_at(value, "noteId") == Some(note.id.clone())
        && string_at(value, "vaultId") == Some(vault_id.to_owned())
        && object_get(value, "sourceRevision").and_then(Value::as_u64) == Some(note.revision)
        && string_at(value, "changeCategory").is_some_and(|category| {
            matches!(
                category.as_str(),
                "content" | "metadata" | "organization" | "restoration" | "removal" | "mixed"
            ) && category.len() <= 64
        })
        && string_at(value, "changeSummary").is_some_and(|summary| {
            !summary.is_empty() && summary.len() <= 512 && !summary.chars().any(char::is_control)
        })
        && strings_at(value, "changedFields").is_some_and(|fields| {
            fields.len() <= 100
                && fields.iter().all(|field| {
                    matches!(
                        field.as_str(),
                        "title"
                            | "content"
                            | "format"
                            | "sensitivity"
                            | "folder"
                            | "tags"
                            | "pinned"
                            | "archived"
                    )
                })
        })
        && object_get(value, "restoredFromVersion").is_none_or(serde_json::Value::is_string)
}

/// Validates one secure-note snapshot object against the exact recorded note.
/// Called by the payload-wide validator in `legacy.rs`.
pub(crate) fn validate_note_snapshot_object(
    value: &Value,
    note: &LegacySecureNote,
    vault_id: &str,
) -> Result<(), CredentialError> {
    let parts = note_snapshot_parts(value).ok_or_else(malformed_note)?;
    let _ = parts;
    let expected_note = serde_json::to_value(note).map_err(|_| malformed_note())?;
    if value.as_object().and_then(|object| object.get("note")) != Some(&expected_note) {
        return Err(malformed_note());
    }
    if !validate_note_snapshot_metadata(value, note, vault_id) {
        return Err(malformed_note());
    }
    Ok(())
}

pub(crate) fn note_metadata_for_snapshot(
    value: &Value,
    note_id: &str,
    vault_id: &str,
) -> Option<NoteHistoryVersionMetadata> {
    let parts = note_snapshot_parts(value)?;
    if parts.note.id != note_id || parts.note.vault_id != vault_id {
        return None;
    }
    Some(NoteHistoryVersionMetadata {
        version_id: parts.version_id,
        note_id: note_id.to_owned(),
        vault_id: vault_id.to_owned(),
        source_revision: parts.source_revision,
        created_at: parts.created_at,
        change_category: parts.change_category,
        change_summary: parts.change_summary,
        changed_fields: parts.changed_fields,
        restored_from_version: parts.restored_from_version,
        sensitivity: parts.note.sensitivity.clone(),
        archived_at: parts.note.archived_at.clone(),
    })
}

/// Finds exactly one secure-note snapshot for a live note, returning the
/// recorded note value and its secret-free metadata.
pub(crate) fn find_note_snapshot(
    payload: &StructuredVaultPayload,
    note: &LegacySecureNote,
    version_id: &str,
) -> Result<(LegacySecureNote, NoteHistoryVersionMetadata), CredentialError> {
    let matches = payload
        .snapshots
        .iter()
        .flatten()
        .filter_map(note_snapshot_parts)
        .filter(|parts| parts.version_id == version_id && parts.note.id == note.id)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(if matches.is_empty() {
            CredentialError::NotFound
        } else {
            CredentialError::Ambiguous
        });
    }
    let parts = &matches[0];
    if parts.note.vault_id != payload.vault_id || parts.note.vault_id != note.vault_id {
        return Err(CredentialError::CrossVault);
    }
    // Re-derive metadata from the matched entry itself for exactness.
    let matched_value = payload
        .snapshots
        .iter()
        .flatten()
        .find(|snapshot| {
            note_snapshot_parts(snapshot).is_some_and(|candidate| {
                candidate.version_id == version_id && candidate.note.id == note.id
            })
        })
        .ok_or_else(malformed_note)?;
    let metadata = note_metadata_for_snapshot(matched_value, &note.id, &payload.vault_id)
        .ok_or_else(malformed_note)?;
    Ok((parts.note.clone(), metadata))
}

fn validate_v2_metadata(value: &Value, item: &LegacyItem, vault_id: &str) -> bool {
    let required = [
        "version",
        "id",
        "credentialId",
        "vaultId",
        "groupId",
        "sourceRevision",
        "createdAt",
        "changeCategory",
        "changeSummary",
        "changedFields",
        "item",
    ];
    let Some(object) = value.as_object() else {
        return false;
    };
    if required.iter().any(|key| !object.contains_key(*key))
        || object
            .keys()
            .any(|key| !required.contains(&key.as_str()) && key != "restoredFromVersion")
    {
        return false;
    }

    string_at(value, "credentialId") == Some(item.id.clone())
        && string_at(value, "vaultId") == Some(vault_id.to_owned())
        && string_at(value, "groupId") == Some(item.group_id.clone())
        && object_get(value, "sourceRevision").and_then(Value::as_u64) == Some(item.revision)
        && string_at(value, "changeCategory").is_some_and(|category| {
            matches!(
                category.as_str(),
                "field-values"
                    | "metadata"
                    | "schema"
                    | "restoration"
                    | "selective-restoration"
                    | "removal"
                    | "mixed"
            ) && category.len() <= 64
        })
        && string_at(value, "changeSummary").is_some_and(|summary| {
            !summary.is_empty() && summary.len() <= 512 && !summary.chars().any(char::is_control)
        })
        && strings_at(value, "changedFields").is_some_and(|fields| {
            fields.len() <= 100 && fields.iter().all(|field| validate_field_key(field).is_ok())
        })
        && object_get(value, "restoredFromVersion").is_none_or(serde_json::Value::is_string)
}

/// Validates the v2 snapshot metadata extension while retaining v1 legacy
/// snapshots. Called by the payload-wide validator in `legacy.rs`.
pub(crate) fn validate_snapshot_object(
    value: &Value,
    item: &LegacyItem,
    vault_id: &str,
) -> Result<(), CredentialError> {
    let Some((schema, _id, _created, parsed, metadata)) = snapshot_parts(value) else {
        #[cfg(test)]
        eprintln!(
            "snapshot_parts rejection: {}",
            canonical_json(value).unwrap_or_default()
        );
        return Err(malformed());
    };
    let expected_item = serde_json::to_value(item).map_err(|_| malformed())?;
    if object_get(value, "item") != Some(&expected_item) {
        #[cfg(test)]
        eprintln!("snapshot item mismatch");
        return Err(malformed());
    }
    drop(parsed);
    if schema == 2 && !metadata.is_some_and(|m| validate_v2_metadata(&m, item, vault_id)) {
        #[cfg(test)]
        eprintln!(
            "snapshot v2 metadata invalid: {}",
            canonical_json(value).unwrap_or_default()
        );
        return Err(malformed());
    }
    Ok(())
}

fn metadata_for_snapshot(
    value: &Value,
    credential_id: &str,
    vault_id: &str,
) -> Option<HistoryVersionMetadata> {
    let (schema, id, created_at, item, metadata) = snapshot_parts(value)?;
    if item.id != credential_id || item.vault_id != vault_id {
        return None;
    }
    let (category, summary, changed, restored) = if schema == 2 {
        let meta = metadata?;
        (
            string_at(&meta, "changeCategory").unwrap_or_else(|| "mixed".into()),
            string_at(&meta, "changeSummary").unwrap_or_else(|| "Credential changed".into()),
            strings_at(&meta, "changedFields").unwrap_or_default(),
            string_at(&meta, "restoredFromVersion"),
        )
    } else {
        (
            "legacy-snapshot".to_owned(),
            "Legacy authenticated snapshot".to_owned(),
            Vec::new(),
            None,
        )
    };
    Some(HistoryVersionMetadata {
        version_id: id,
        credential_id: credential_id.to_owned(),
        vault_id: vault_id.to_owned(),
        source_revision: item.revision,
        created_at,
        change_category: category,
        change_summary: summary,
        changed_fields: changed,
        restored_from_version: restored,
        historical_schema_version: schema,
        restorable: true,
        metadata_only: false,
    })
}

fn metadata_only_history_records(
    payload: &StructuredVaultPayload,
    item: &LegacyItem,
) -> Vec<HistoryVersionMetadata> {
    payload
        .history
        .iter()
        .filter_map(|record| {
            let object = record.as_object()?;
            if object.get("itemId").and_then(Value::as_str) != Some(item.id.as_str()) {
                return None;
            }
            Some(HistoryVersionMetadata {
                version_id: object.get("id")?.as_str()?.to_owned(),
                credential_id: item.id.clone(),
                vault_id: payload.vault_id.clone(),
                source_revision: object.get("itemRecordRevision")?.as_u64()?,
                created_at: object.get("createdAt")?.as_str()?.to_owned(),
                change_category: "legacy-encrypted-record".to_owned(),
                change_summary: "Legacy encrypted history record (metadata-only in this engine)"
                    .to_owned(),
                changed_fields: Vec::new(),
                restored_from_version: None,
                historical_schema_version: u32::try_from(object.get("schemaVersion")?.as_u64()?)
                    .ok()?,
                restorable: false,
                metadata_only: true,
            })
        })
        .collect()
}

fn find_snapshot(
    payload: &StructuredVaultPayload,
    item: &LegacyItem,
    version_id: &str,
) -> Result<(Value, LegacyItem, HistoryVersionMetadata), CredentialError> {
    if payload
        .history
        .iter()
        .any(|record| record.get("id").and_then(Value::as_str) == Some(version_id))
    {
        return Err(CredentialError::Unsupported);
    }
    let matches = payload
        .snapshots
        .iter()
        .flatten()
        .filter(|snapshot| {
            snapshot_parts(snapshot).is_some_and(|(_, id, _, snapshot_item, _)| {
                id == version_id && snapshot_item.id == item.id
            })
        })
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(if matches.is_empty() {
            CredentialError::NotFound
        } else {
            CredentialError::Ambiguous
        });
    }
    let snapshot = (*matches[0]).clone();
    let (_, _, _, snapshot_item, _) = snapshot_parts(&snapshot).ok_or_else(malformed)?;
    let metadata =
        metadata_for_snapshot(&snapshot, &item.id, &payload.vault_id).ok_or_else(malformed)?;
    if snapshot_item.vault_id != payload.vault_id || snapshot_item.group_id != item.group_id {
        return Err(CredentialError::CrossVault);
    }
    Ok((snapshot, snapshot_item, metadata))
}

fn semantic_item_value(item: &LegacyItem) -> Result<Value, CredentialError> {
    let mut normalized = item.clone();
    // Organizational placement, tag assignment, revision counters, timestamps,
    // and display ordering are deliberately outside the secret-history trigger.
    normalized.revision = 0;
    normalized.updated_at.clear();
    normalized.folder_id = None;
    normalized.tag_ids.clear();
    normalized.tags.clear();
    normalized
        .template_values
        .sort_by(|a, b| a.field_id.cmp(&b.field_id));
    normalized
        .item_fields
        .sort_by(|a, b| a.stable_key.cmp(&b.stable_key));
    normalized
        .item_values
        .sort_by(|a, b| a.field_id.cmp(&b.field_id));
    for stored in normalized
        .template_values
        .iter_mut()
        .chain(normalized.item_values.iter_mut())
    {
        stored.updated_at.clear();
    }
    for definition in &mut normalized.item_fields {
        definition.created_at.clear();
        definition.updated_at.clear();
        definition.sort_order = 0;
    }
    serde_json::to_value(normalized).map_err(|_| CredentialError::Internal)
}

fn canonical_semantic_item(item: &LegacyItem) -> Result<Vec<u8>, CredentialError> {
    canonical_json(&semantic_item_value(item)?)
        .map_err(|_| CredentialError::Internal)
        .map(String::into_bytes)
}

fn stored_by_key(item: &LegacyItem) -> BTreeMap<String, Value> {
    let mut values = BTreeMap::new();
    for stored in item.template_values.iter().chain(item.item_values.iter()) {
        values.insert(stored.stable_key.clone(), stored.value.clone());
    }
    values
}

fn change_details(before: &LegacyItem, after: &LegacyItem) -> (Vec<String>, String, String) {
    let before_values = stored_by_key(before);
    let after_values = stored_by_key(after);
    let keys = before_values
        .keys()
        .chain(after_values.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut changed_fields = Vec::new();
    for key in keys {
        if before_values.get(&key) != after_values.get(&key) {
            changed_fields.push(key);
        }
    }
    let before_defs = before
        .item_fields
        .iter()
        .map(|f| (f.stable_key.clone(), f))
        .collect::<BTreeMap<_, _>>();
    let after_defs = after
        .item_fields
        .iter()
        .map(|f| (f.stable_key.clone(), f))
        .collect::<BTreeMap<_, _>>();
    let mut schema_changed = before_defs.len() != after_defs.len();
    for (key, before_def) in &before_defs {
        if let Some(after_def) = after_defs.get(key) {
            schema_changed |= before_def.label != after_def.label
                || before_def.field_type != after_def.field_type
                || before_def.sensitive != after_def.sensitive
                || before_def.required != after_def.required
                || before_def.validation_rules != after_def.validation_rules;
        }
    }
    let metadata_changed = before.title != after.title
        || before.subtitle != after.subtitle
        || before.expires_at != after.expires_at
        || before.rotation_interval_days != after.rotation_interval_days
        || before.production_sensitive != after.production_sensitive
        || before.favorite != after.favorite
        || before.notes != after.notes
        || before.archived_at != after.archived_at
        || before.deleted_at != after.deleted_at;
    let category = if after.deleted_at.is_some() && before.deleted_at.is_none() {
        "removal"
    } else if !changed_fields.is_empty() && (metadata_changed || schema_changed) {
        "mixed"
    } else if !changed_fields.is_empty() {
        "field-values"
    } else if schema_changed {
        "schema"
    } else {
        "metadata"
    };
    let summary = match category {
        "removal" => "Credential was removed".to_owned(),
        "field-values" if changed_fields.len() == 1 => {
            format!("Field {} changed", changed_fields[0])
        }
        "field-values" => format!("{} field values changed", changed_fields.len()),
        "schema" => "Credential field schema changed".to_owned(),
        "metadata" => "Credential metadata changed".to_owned(),
        _ => format!(
            "{} field values and credential metadata changed",
            changed_fields.len()
        ),
    };
    (changed_fields, category.to_owned(), summary)
}

/// Secure-note snapshots: a parallel before/after diff over the same
/// mutation. Created notes have no prior state to snapshot; removed notes
/// are only archived in place, so their pre-archive record is captured by
/// the archive transition itself. Semantic keys exclude revision and
/// timestamps; organization (folder/tags) is user-visible note state, so it
/// is included. Returns whether any entry was created.
fn record_note_snapshots(
    before: &StructuredVaultPayload,
    after: &StructuredVaultPayload,
    snapshots: &mut Vec<Value>,
    timestamp: &str,
    crypto: &dyn CryptoPrimitives,
    context: Option<&SnapshotMutationContext>,
) -> Result<bool, CredentialError> {
    let before_notes = before
        .secure_notes
        .iter()
        .map(|note| (note.id.clone(), note))
        .collect::<BTreeMap<_, _>>();
    let mut created = false;
    for after_note in &after.secure_notes {
        let Some(before_note) = before_notes.get(&after_note.id) else {
            continue;
        };
        let mut changed_fields = Vec::new();
        if before_note.title != after_note.title {
            changed_fields.push("title".to_owned());
        }
        if before_note.content != after_note.content {
            changed_fields.push("content".to_owned());
        }
        if before_note.content_format != after_note.content_format {
            changed_fields.push("format".to_owned());
        }
        if before_note.sensitivity != after_note.sensitivity {
            changed_fields.push("sensitivity".to_owned());
        }
        if before_note.folder_id != after_note.folder_id {
            changed_fields.push("folder".to_owned());
        }
        if before_note.tag_ids != after_note.tag_ids {
            changed_fields.push("tags".to_owned());
        }
        if before_note.pinned != after_note.pinned {
            changed_fields.push("pinned".to_owned());
        }
        if before_note.archived_at != after_note.archived_at {
            changed_fields.push("archived".to_owned());
        }
        if changed_fields.is_empty() {
            continue;
        }
        let (mut category, mut summary) =
            if before_note.archived_at.is_none() && after_note.archived_at.is_some() {
                ("removal".to_owned(), "Secure note was archived".to_owned())
            } else if before_note.archived_at.is_some() && after_note.archived_at.is_none() {
                (
                    "restoration".to_owned(),
                    "Secure note was restored from archive".to_owned(),
                )
            } else if changed_fields.contains(&"content".to_owned()) {
                (
                    "content".to_owned(),
                    "Secure note content changed".to_owned(),
                )
            } else if changed_fields
                .iter()
                .any(|field| matches!(field.as_str(), "folder" | "tags" | "pinned"))
            {
                (
                    "organization".to_owned(),
                    "Secure note organization changed".to_owned(),
                )
            } else {
                (
                    "metadata".to_owned(),
                    "Secure note metadata changed".to_owned(),
                )
            };
        if let Some(context) = context {
            category.clone_from(&context.change_category);
            summary = format!("{}; {}", context.change_summary, summary);
            if context.changed_fields_override {
                changed_fields.clone_from(&context.changed_fields);
            }
        }
        let id = fresh_history_id(crypto)?;
        let mut snapshot_object = serde_json::Map::new();
        snapshot_object.insert("version".into(), json!(2));
        snapshot_object.insert("id".into(), json!(id));
        snapshot_object.insert("noteId".into(), json!(before_note.id));
        snapshot_object.insert("vaultId".into(), json!(before_note.vault_id));
        snapshot_object.insert("sourceRevision".into(), json!(before_note.revision));
        snapshot_object.insert("createdAt".into(), json!(timestamp));
        snapshot_object.insert("changeCategory".into(), json!(category));
        snapshot_object.insert("changeSummary".into(), json!(summary));
        snapshot_object.insert("changedFields".into(), json!(changed_fields));
        if let Some(restored) = context.and_then(|context| context.restored_from_version.clone()) {
            snapshot_object.insert("restoredFromVersion".into(), json!(restored));
        }
        snapshot_object.insert(
            "note".into(),
            serde_json::to_value(*before_note).map_err(|_| CredentialError::Internal)?,
        );
        snapshots.push(Value::Object(snapshot_object));
        created = true;
    }
    Ok(created)
}

/// Enforces deterministic bounded retention over the combined snapshot
/// array: newest per credential and per secure note, then newest vault-wide
/// across both kinds. Array order is append/chronological.
fn apply_snapshot_retention(snapshots: &[Value]) -> Result<Vec<Value>, CredentialError> {
    let mut credential_counts = BTreeMap::<String, usize>::new();
    let mut note_counts = BTreeMap::<String, usize>::new();
    let mut retained_reversed = Vec::with_capacity(snapshots.len());
    for snapshot in snapshots.iter().rev() {
        if let Some((_, _, _, item, _)) = snapshot_parts(snapshot) {
            let count = credential_counts.entry(item.id.clone()).or_insert(0);
            *count += 1;
            if *count <= MAX_VERSIONS_PER_CREDENTIAL {
                retained_reversed.push(snapshot.clone());
            }
        } else if let Some(parts) = note_snapshot_parts(snapshot) {
            let count = note_counts.entry(parts.note.id.clone()).or_insert(0);
            *count += 1;
            if *count <= MAX_VERSIONS_PER_NOTE {
                retained_reversed.push(snapshot.clone());
            }
        } else {
            return Err(malformed());
        }
    }
    retained_reversed.reverse();
    if retained_reversed.len() > MAX_VERSIONS_PER_VAULT {
        let excess = retained_reversed.len() - MAX_VERSIONS_PER_VAULT;
        retained_reversed.drain(0..excess);
    }
    Ok(retained_reversed)
}

/// Records v2 authenticated snapshots for meaningful item transitions inside
/// the same payload mutation. This function is called only by the central
/// credential mutation transaction before validation/sealing/publication.
pub(crate) fn record_automatic_snapshots(
    before: &StructuredVaultPayload,
    after: &mut StructuredVaultPayload,
    timestamp: &str,
    crypto: &dyn CryptoPrimitives,
    context: Option<&SnapshotMutationContext>,
) -> Result<(), CredentialError> {
    let before_items = before
        .items
        .iter()
        .map(|item| (item.id.clone(), item))
        .collect::<BTreeMap<_, _>>();
    let after_ids = after
        .items
        .iter()
        .map(|item| item.id.clone())
        .collect::<BTreeSet<_>>();
    let mut snapshots = after
        .snapshots
        .take()
        .or_else(|| before.snapshots.clone())
        .unwrap_or_default();
    let after_note_ids = after
        .secure_notes
        .iter()
        .map(|note| note.id.clone())
        .collect::<BTreeSet<_>>();
    // A credential or note that no longer exists in the live aggregate cannot
    // own new live history. Existing snapshots for absent owners are pruned
    // with the owning aggregate rather than orphaned. Archived notes remain
    // in the aggregate, so their snapshots survive for restore/unarchive.
    snapshots.retain(|snapshot| {
        if let Some((_, _, _, item, _)) = snapshot_parts(snapshot) {
            after_ids.contains(&item.id)
        } else if let Some(parts) = note_snapshot_parts(snapshot) {
            after_note_ids.contains(&parts.note.id)
        } else {
            false
        }
    });
    let mut created = false;
    for after_item in &after.items {
        let Some(before_item) = before_items.get(&after_item.id) else {
            continue;
        };
        if canonical_semantic_item(before_item)? == canonical_semantic_item(after_item)? {
            continue;
        }
        let (mut changed_fields, mut category, mut summary) =
            change_details(before_item, after_item);
        if let Some(context) = context {
            category.clone_from(&context.change_category);
            summary = if changed_fields.is_empty() {
                context.change_summary.clone()
            } else {
                format!("{}; {}", context.change_summary, summary)
            };
            if context.changed_fields_override {
                changed_fields.clone_from(&context.changed_fields);
            }
        }
        let id = fresh_history_id(crypto)?;
        let mut snapshot_object = serde_json::Map::new();
        snapshot_object.insert("version".into(), json!(2));
        snapshot_object.insert("id".into(), json!(id));
        snapshot_object.insert("credentialId".into(), json!(before_item.id));
        snapshot_object.insert("vaultId".into(), json!(before_item.vault_id));
        snapshot_object.insert("groupId".into(), json!(before_item.group_id));
        snapshot_object.insert("sourceRevision".into(), json!(before_item.revision));
        snapshot_object.insert("createdAt".into(), json!(timestamp));
        snapshot_object.insert("changeCategory".into(), json!(category));
        snapshot_object.insert("changeSummary".into(), json!(summary));
        snapshot_object.insert("changedFields".into(), json!(changed_fields));
        if let Some(restored) = context.and_then(|context| context.restored_from_version.clone()) {
            snapshot_object.insert("restoredFromVersion".into(), json!(restored));
        }
        snapshot_object.insert(
            "item".into(),
            serde_json::to_value(before_item).map_err(|_| CredentialError::Internal)?,
        );
        snapshots.push(Value::Object(snapshot_object));
        created = true;
    }
    // Secure-note snapshots share this array and the vault-wide cap.
    if record_note_snapshots(before, after, &mut snapshots, timestamp, crypto, context)? {
        created = true;
    }
    let retained_reversed = apply_snapshot_retention(&snapshots)?;
    if created || !retained_reversed.is_empty() {
        if after.version < 2 {
            after.version = 2;
        }
        after.snapshots = Some(retained_reversed);
    } else {
        after.snapshots = Some(Vec::new());
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct FieldProjection {
    label: String,
    field_type: String,
    sensitive: bool,
    schema_fingerprint: String,
    value: Option<Value>,
}

fn field_projections(
    item: &LegacyItem,
    group: &crate::modules::credential::legacy::LegacyGroup,
) -> BTreeMap<String, FieldProjection> {
    let mut fields = BTreeMap::new();
    for definition in &group.template.fields {
        let stored = item
            .template_values
            .iter()
            .find(|stored| stored.field_id == definition.id);
        fields.insert(
            definition.stable_key.clone(),
            FieldProjection {
                label: definition.label.clone(),
                field_type: definition.field_type.clone(),
                sensitive: definition.sensitive,
                schema_fingerprint: format!(
                    "{}|{}|{}|{}|{}",
                    definition.label,
                    definition.field_type,
                    definition.required,
                    definition.sensitive,
                    definition
                        .validation_rules
                        .as_ref()
                        .map_or_else(String::new, std::string::ToString::to_string)
                ),
                value: stored.map(|stored| stored.value.clone()),
            },
        );
    }
    for definition in &item.item_fields {
        let stored = item
            .item_values
            .iter()
            .find(|stored| stored.field_id == definition.id);
        fields.insert(
            definition.stable_key.clone(),
            FieldProjection {
                label: definition.label.clone(),
                field_type: definition.field_type.clone(),
                sensitive: definition.sensitive,
                schema_fingerprint: format!(
                    "{}|{}|{}|{}|{}",
                    definition.label,
                    definition.field_type,
                    definition.required,
                    definition.sensitive,
                    definition
                        .validation_rules
                        .as_ref()
                        .map_or_else(String::new, std::string::ToString::to_string)
                ),
                value: stored.map(|stored| stored.value.clone()),
            },
        );
    }
    fields
}

fn value_equal(left: Option<&Value>, right: Option<&Value>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => canonical_json(left).ok() == canonical_json(right).ok(),
        _ => false,
    }
}

fn compare_items(
    credential_id: &str,
    left_label: String,
    right_label: String,
    left: &LegacyItem,
    right: &LegacyItem,
    group: &crate::modules::credential::legacy::LegacyGroup,
) -> HistoryComparison {
    let left_fields = field_projections(left, group);
    let right_fields = field_projections(right, group);
    let keys = left_fields
        .keys()
        .chain(right_fields.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut rows = Vec::new();
    for key in keys {
        let left_field = left_fields.get(&key);
        let right_field = right_fields.get(&key);
        let representative = right_field.or(left_field);
        let Some(rep) = representative else {
            continue;
        };
        let status = match (left_field, right_field) {
            (None, Some(_)) => FieldChangeStatus::Added,
            (Some(_), None) => FieldChangeStatus::Removed,
            (Some(l), Some(r)) if !value_equal(l.value.as_ref(), r.value.as_ref()) => {
                FieldChangeStatus::Modified
            }
            (Some(_), Some(_)) => FieldChangeStatus::Unchanged,
            (None, None) => FieldChangeStatus::PreviouslyUnavailable,
        };
        let schema_changed = match (left_field, right_field) {
            (Some(l), Some(r)) => l.schema_fingerprint != r.schema_fingerprint,
            _ => false,
        };
        rows.push(FieldComparison {
            key,
            label: rep.label.clone(),
            field_type: rep.field_type.clone(),
            sensitive: rep.sensitive,
            status,
            schema_changed,
        });
    }
    let mut metadata = Vec::new();
    if left.title != right.title {
        metadata.push("name".to_owned());
    }
    if left.subtitle != right.subtitle {
        metadata.push("description".to_owned());
    }
    if left.expires_at != right.expires_at {
        metadata.push("expiration".to_owned());
    }
    if left.rotation_interval_days != right.rotation_interval_days {
        metadata.push("rotation-metadata".to_owned());
    }
    if left.production_sensitive != right.production_sensitive {
        metadata.push("sensitivity".to_owned());
    }
    if left.notes != right.notes {
        metadata.push("attached-notes".to_owned());
    }
    if left.template_version != right.template_version {
        metadata.push("template-schema".to_owned());
    }
    HistoryComparison {
        credential_id: credential_id.to_owned(),
        left: left_label,
        right: right_label,
        fields: rows,
        metadata_changes: metadata,
    }
}

fn find_definition_and_value<'a>(
    item: &'a LegacyItem,
    group: &'a crate::modules::credential::legacy::LegacyGroup,
    key: &str,
) -> Option<(
    &'a crate::modules::credential::legacy::LegacyFieldDefinition,
    &'a crate::modules::credential::legacy::LegacyStoredFieldValue,
    bool,
)> {
    if let Some(definition) = group
        .template
        .fields
        .iter()
        .find(|field| field.stable_key == key)
    {
        let stored = item
            .template_values
            .iter()
            .find(|stored| stored.field_id == definition.id)?;
        return Some((definition, stored, true));
    }
    let definition = item
        .item_fields
        .iter()
        .find(|field| field.stable_key == key)?;
    let stored = item
        .item_values
        .iter()
        .find(|stored| stored.field_id == definition.id)?;
    Some((definition, stored, false))
}

fn validate_restoration_relationships(
    payload: &StructuredVaultPayload,
    snapshot_item: &LegacyItem,
    current: &LegacyItem,
) -> Result<(), CredentialError> {
    if snapshot_item.id != current.id
        || snapshot_item.vault_id != payload.vault_id
        || snapshot_item.group_id != current.group_id
        || snapshot_item.template_id != current.template_id
        || snapshot_item.template_version != current.template_version
    {
        return Err(CredentialError::CrossVault);
    }
    if snapshot_item.attachment_ids.iter().any(|id| {
        !payload
            .attachments
            .iter()
            .any(|a| a.get("id").and_then(Value::as_str) == Some(id.as_str()))
    }) || snapshot_item
        .related_item_ids
        .iter()
        .any(|id| !payload.items.iter().any(|candidate| candidate.id == *id))
    {
        return Err(CredentialError::Malformed);
    }
    Ok(())
}

impl CredentialService {
    /// Lists bounded restorable snapshot metadata plus metadata-only legacy
    /// encrypted history records. No plaintext or comparison hashes leave the engine.
    pub(crate) fn history_list(
        &self,
        request: &HistoryListRequest,
    ) -> Result<(Vec<HistoryVersionMetadata>, usize), CredentialError> {
        if request.limit == 0 || request.limit > HISTORY_LIST_MAX_LIMIT {
            return Err(invalid("history list limit must be 1-500"));
        }
        self.read_payload(request.vault_id.as_deref(), |payload| {
            let index = Self::resolve_item(payload, &request.reference)?;
            let item = &payload.items[index];
            let mut entries = payload
                .snapshots
                .iter()
                .flatten()
                .filter_map(|snapshot| metadata_for_snapshot(snapshot, &item.id, &payload.vault_id))
                .collect::<Vec<_>>();
            entries.extend(metadata_only_history_records(payload, item));
            entries.sort_by(|a, b| {
                a.created_at
                    .cmp(&b.created_at)
                    .then_with(|| a.version_id.cmp(&b.version_id))
            });
            let total = entries.len();
            let page = entries
                .into_iter()
                .skip(request.offset)
                .take(request.limit)
                .collect();
            Ok((page, total))
        })
    }

    /// Returns metadata for exactly one version bound to the resolved credential.
    pub(crate) fn history_get_metadata(
        &self,
        request: &HistoryVersionRequest,
    ) -> Result<HistoryVersionMetadata, CredentialError> {
        validate_field_key("version").ok();
        self.read_payload(request.vault_id.as_deref(), |payload| {
            let index = Self::resolve_item(payload, &request.reference)?;
            let item = &payload.items[index];
            if payload.history.iter().any(|record| {
                record.get("id").and_then(Value::as_str) == Some(request.version_id.as_str())
            }) {
                return metadata_only_history_records(payload, item)
                    .into_iter()
                    .find(|entry| entry.version_id == request.version_id)
                    .ok_or(CredentialError::NotFound);
            }
            let (_, _, metadata) = find_snapshot(payload, item, &request.version_id)?;
            Ok(metadata)
        })
    }

    /// Compares two versions or one version with the current credential.
    pub(crate) fn history_compare(
        &self,
        request: &HistoryCompareRequest,
    ) -> Result<HistoryComparison, CredentialError> {
        self.read_payload(request.vault_id.as_deref(), |payload| {
            let index = Self::resolve_item(payload, &request.reference)?;
            let current = &payload.items[index];
            let group = Self::group_for_item(payload, current)?;
            let endpoint_item =
                |endpoint: &HistoryEndpoint| -> Result<LegacyItem, CredentialError> {
                    match endpoint {
                        HistoryEndpoint::Current => Ok(current.clone()),
                        HistoryEndpoint::Version(id) => {
                            find_snapshot(payload, current, id).map(|(_, item, _)| item)
                        }
                    }
                };
            let left = endpoint_item(&request.left)?;
            let right = endpoint_item(&request.right)?;
            Ok(compare_items(
                &current.id,
                request.left.label(),
                request.right.label(),
                &left,
                &right,
                group,
            ))
        })
    }

    /// Produces a sanitized restore preview without mutating the vault.
    pub(crate) fn history_preview_restore(
        &self,
        request: &HistoryVersionRequest,
    ) -> Result<RestorePreview, CredentialError> {
        self.read_payload(request.vault_id.as_deref(), |payload| {
            let index = Self::resolve_item(payload, &request.reference)?;
            let current = &payload.items[index];
            let (_, snapshot_item, metadata) = find_snapshot(payload, current, &request.version_id)?;
            validate_restoration_relationships(payload, &snapshot_item, current)?;
            let group = Self::group_for_item(payload, current)?;
            let comparison = compare_items(
                &current.id,
                metadata.version_id.clone(),
                "current".to_owned(),
                &snapshot_item,
                current,
                group,
            );
            let selective_fields = field_projections(&snapshot_item, group)
                .keys()
                .cloned()
                .collect();
            Ok(RestorePreview {
                version: metadata,
                current_revision: current.revision,
                comparison,
                selective_fields,
                warning: "Restoration replaces eligible current credential content as a new revision; the current state is preserved as a new historical snapshot.".to_owned(),
            })
        })
    }

    /// Restores a complete eligible historical snapshot as a fresh revision.
    pub(crate) fn history_restore(
        &self,
        request: &HistoryRestoreRequest,
    ) -> Result<CredentialMutationReceipt, CredentialError> {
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
        let ((credential_id, revision), vault_revision) = self.mutate_with_snapshot_context(
            request.vault_id.as_deref(),
            Some(&context),
            |payload, timestamp, _crypto| {
                let index = Self::resolve_item(payload, &request.reference)?;
                let current = payload.items[index].clone();
                if current.revision != request.expected_revision {
                    return Err(CredentialError::Conflict);
                }
                let (_, snapshot_item, _) = find_snapshot(payload, &current, &request.version_id)?;
                validate_restoration_relationships(payload, &snapshot_item, &current)?;
                let mut restored = snapshot_item;
                // Preserve identity, organizational placement, current lifecycle,
                // authorization-adjacent lifecycle state, and storage anchors.
                restored.id.clone_from(&current.id);
                restored.vault_id.clone_from(&current.vault_id);
                restored.group_id.clone_from(&current.group_id);
                restored.folder_id.clone_from(&current.folder_id);
                restored.tag_ids.clone_from(&current.tag_ids);
                restored.tags.clone_from(&current.tags);
                restored.deleted_at = None;
                restored.archived_at = None;
                restored.created_at.clone_from(&current.created_at);
                restored.revision = current
                    .revision
                    .checked_add(1)
                    .ok_or(CredentialError::Conflict)?;
                timestamp.clone_into(&mut restored.updated_at);
                restored.attachment_ids.clone_from(&current.attachment_ids);
                restored.copy_sequences.clone_from(&current.copy_sequences);
                // Never downgrade production sensitivity.
                restored.production_sensitive =
                    restored.production_sensitive || current.production_sensitive;
                // For fields present in both versions, retain the stricter current
                // sensitivity bit while restoring values/schema content.
                for restored_definition in &mut restored.item_fields {
                    if let Some(current_definition) = current
                        .item_fields
                        .iter()
                        .find(|field| field.stable_key == restored_definition.stable_key)
                    {
                        restored_definition.sensitive =
                            restored_definition.sensitive || current_definition.sensitive;
                    }
                }
                let receipt = (restored.id.clone(), restored.revision);
                payload.items[index] = restored;
                Ok(receipt)
            },
        )?;
        Ok(CredentialMutationReceipt {
            credential_id,
            credential_revision: revision,
            vault_revision,
        })
    }

    /// Restores selected eligible historical field values without replacing the
    /// complete credential. Definitions are restored only for missing custom fields.
    #[allow(clippy::too_many_lines)] // Sequential field-restore control flow stays explicit for audit-sensitive restoration.
    pub(crate) fn history_restore_fields(
        &self,
        request: &HistoryRestoreFieldsRequest,
    ) -> Result<CredentialMutationReceipt, CredentialError> {
        if !request.confirmed {
            return Err(CredentialError::ConfirmationRequired);
        }
        if request.field_keys.is_empty() || request.field_keys.len() > 100 {
            return Err(invalid("selective restoration requires 1-100 field keys"));
        }
        let mut unique = BTreeSet::new();
        for key in &request.field_keys {
            validate_field_key(key)?;
            if !unique.insert(key.clone()) {
                return Err(CredentialError::DuplicateFieldKey);
            }
        }
        let context = SnapshotMutationContext {
            change_category: "selective-restoration".to_owned(),
            change_summary: format!("Selected fields restored from {}", request.version_id),
            changed_fields: request.field_keys.clone(),
            changed_fields_override: true,
            restored_from_version: Some(request.version_id.clone()),
        };
        let ((credential_id, revision), vault_revision) = self.mutate_with_snapshot_context(
            request.vault_id.as_deref(),
            Some(&context),
            |payload, timestamp, _crypto| {
                let index = Self::resolve_item(payload, &request.reference)?;
                let mut current = payload.items[index].clone();
                if current.revision != request.expected_revision {
                    return Err(CredentialError::Conflict);
                }
                let (_, snapshot_item, _) = find_snapshot(payload, &current, &request.version_id)?;
                validate_restoration_relationships(payload, &snapshot_item, &current)?;
                let group = Self::group_for_item(payload, &current)?.clone();
                for key in &request.field_keys {
                    let Some((snapshot_definition, snapshot_stored, snapshot_template)) =
                        find_definition_and_value(&snapshot_item, &group, key)
                    else {
                        return Err(CredentialError::NotFound);
                    };
                    if snapshot_template {
                        let definition = group
                            .template
                            .fields
                            .iter()
                            .find(|field| {
                                field.id == snapshot_definition.id || field.stable_key == *key
                            })
                            .ok_or(CredentialError::Unsupported)?;
                        if definition.field_type != snapshot_definition.field_type {
                            return Err(CredentialError::Validation(
                                "historical field type is incompatible with the current schema"
                                    .into(),
                            ));
                        }
                        let position = current
                            .template_values
                            .iter()
                            .position(|stored| stored.field_id == definition.id)
                            .ok_or(CredentialError::Malformed)?;
                        current.template_values[position].value = snapshot_stored.value.clone();
                        timestamp.clone_into(&mut current.template_values[position].updated_at);
                    } else if let Some(position) = current
                        .item_fields
                        .iter()
                        .position(|field| field.stable_key == *key)
                    {
                        let current_definition = &current.item_fields[position];
                        if current_definition.field_type != snapshot_definition.field_type {
                            return Err(CredentialError::Validation(
                                "historical field type is incompatible with the current schema"
                                    .into(),
                            ));
                        }
                        let field_id = current_definition.id.clone();
                        let value_position = current
                            .item_values
                            .iter()
                            .position(|stored| stored.field_id == field_id)
                            .ok_or(CredentialError::Malformed)?;
                        current.item_values[value_position].value = snapshot_stored.value.clone();
                        timestamp.clone_into(&mut current.item_values[value_position].updated_at);
                    } else {
                        let mut definition = snapshot_definition.clone();
                        // A removed custom field can be explicitly reintroduced by key.
                        // No grants or authorization state are restored because neither
                        // is represented in credential field definitions.
                        timestamp.clone_into(&mut definition.updated_at);
                        current.item_fields.push(definition.clone());
                        current.item_values.push(
                            crate::modules::credential::legacy::LegacyStoredFieldValue {
                                field_id: definition.id,
                                stable_key: definition.stable_key,
                                value: snapshot_stored.value.clone(),
                                updated_at: timestamp.to_owned(),
                            },
                        );
                    }
                }
                current.revision = current
                    .revision
                    .checked_add(1)
                    .ok_or(CredentialError::Conflict)?;
                timestamp.clone_into(&mut current.updated_at);
                let receipt = (current.id.clone(), current.revision);
                payload.items[index] = current;
                Ok(receipt)
            },
        )?;
        Ok(CredentialMutationReceipt {
            credential_id,
            credential_revision: revision,
            vault_revision,
        })
    }

    /// Removes one restorable historical version after explicit confirmation.
    /// Metadata-only legacy records are immutable through this surface.
    pub(crate) fn history_remove_version(
        &self,
        request: &HistoryRemoveRequest,
    ) -> Result<CredentialMutationReceipt, CredentialError> {
        if !request.confirmed {
            return Err(CredentialError::ConfirmationRequired);
        }
        let ((credential_id, revision), vault_revision) = self.mutate(
            request.vault_id.as_deref(),
            |payload, _timestamp, _crypto| {
                let index = Self::resolve_item(payload, &request.reference)?;
                let item = payload.items[index].clone();
                let (_, _, metadata) = find_snapshot(payload, &item, &request.version_id)?;
                let snapshots = payload
                    .snapshots
                    .as_mut()
                    .ok_or(CredentialError::NotFound)?;
                let before = snapshots.len();
                snapshots.retain(|snapshot| {
                    !snapshot_parts(snapshot).is_some_and(|(_, id, _, snapshot_item, _)| {
                        id == metadata.version_id && snapshot_item.id == item.id
                    })
                });
                if snapshots.len() + 1 != before {
                    return Err(CredentialError::Ambiguous);
                }
                Ok((item.id, item.revision))
            },
        )?;
        Ok(CredentialMutationReceipt {
            credential_id,
            credential_revision: revision,
            vault_revision,
        })
    }

    /// Clears all restorable snapshots for one credential after exact-name
    /// confirmation. Legacy isolated metadata-only records are preserved because
    /// their destruction lifecycle is a separate encrypted-record contract.
    pub(crate) fn history_clear(
        &self,
        request: &HistoryClearRequest,
    ) -> Result<CredentialMutationReceipt, CredentialError> {
        let ((credential_id, revision), vault_revision) = self.mutate(
            request.vault_id.as_deref(),
            |payload, _timestamp, _crypto| {
                let index = Self::resolve_item(payload, &request.reference)?;
                let item = payload.items[index].clone();
                if item.title != request.confirmation_name {
                    return Err(CredentialError::ConfirmationRequired);
                }
                if let Some(snapshots) = payload.snapshots.as_mut() {
                    snapshots.retain(|snapshot| {
                        snapshot_parts(snapshot)
                            .is_none_or(|(_, _, _, snapshot_item, _)| snapshot_item.id != item.id)
                    });
                }
                Ok((item.id, item.revision))
            },
        )?;
        Ok(CredentialMutationReceipt {
            credential_id,
            credential_revision: revision,
            vault_revision,
        })
    }

    /// Reports bounded retention counts for one credential and its vault.
    pub(crate) fn history_retention_status(
        &self,
        vault_id: Option<&str>,
        reference: &CredentialReference,
    ) -> Result<HistoryRetentionStatus, CredentialError> {
        self.read_payload(vault_id, |payload| {
            let index = Self::resolve_item(payload, reference)?;
            let item = &payload.items[index];
            let mut credential_versions = 0usize;
            let mut vault_versions = 0usize;
            for snapshot in payload.snapshots.iter().flatten() {
                if let Some((_, _, _, snapshot_item, _)) = snapshot_parts(snapshot) {
                    vault_versions += 1;
                    if snapshot_item.id == item.id {
                        credential_versions += 1;
                    }
                }
            }
            let metadata_only = metadata_only_history_records(payload, item).len();
            Ok(HistoryRetentionStatus {
                credential_versions,
                vault_versions,
                max_versions_per_credential: MAX_VERSIONS_PER_CREDENTIAL,
                max_versions_per_vault: MAX_VERSIONS_PER_VAULT,
                metadata_only_records: metadata_only,
            })
        })
    }

    /// Explicitly reveals one historical field under owner unlock plus the
    /// stricter of historical and current field policy. This is intentionally
    /// a separate narrow operation; comparisons never expose plaintext.
    pub(crate) fn history_reveal_field(
        &self,
        request: &HistoryRevealRequest,
    ) -> Result<RevealedFieldValue, CredentialError> {
        validate_field_key(&request.field_key)?;
        let (revealed, credential_id) =
            self.read_payload(request.vault_id.as_deref(), |payload| {
                let index = Self::resolve_item(payload, &request.reference)?;
                let current = &payload.items[index];
                let (_, snapshot_item, _) = find_snapshot(payload, current, &request.version_id)?;
                let group = Self::group_for_item(payload, current)?;
                let (definition, stored, _) =
                    find_definition_and_value(&snapshot_item, group, &request.field_key)
                        .ok_or(CredentialError::NotFound)?;
                let current_stricter_sensitive =
                    find_definition_and_value(current, group, &request.field_key)
                        .is_some_and(|(current_definition, _, _)| current_definition.sensitive);
                let effective_sensitive = definition.sensitive || current_stricter_sensitive;
                if effective_sensitive {
                    match crate::modules::credential::domain::RevealPolicy::from_wire(
                        &definition.reveal_policy,
                    )
                    .ok_or(CredentialError::Malformed)?
                    {
                        crate::modules::credential::domain::RevealPolicy::Never => {
                            return Err(CredentialError::AuthorizationDenied);
                        }
                        crate::modules::credential::domain::RevealPolicy::Confirm
                            if !request.confirmed =>
                        {
                            return Err(CredentialError::ConfirmationRequired);
                        }
                        crate::modules::credential::domain::RevealPolicy::Confirm
                        | crate::modules::credential::domain::RevealPolicy::Timed => {}
                    }
                }
                Ok((
                    crate::modules::credential::service::reveal_value_public(
                        definition,
                        &stored.value,
                    )?,
                    current.id.clone(),
                ))
            })?;
        self.record_disclosure_best_effort(
            request.vault_id.as_deref(),
            "credential-history-reveal",
            "credential",
            &credential_id,
            Some(&credential_id),
            Some(&request.field_key),
        );
        Ok(revealed)
    }
}

/// Test-only input helper for interfaces that must transport an explicitly
/// revealed historical secret without converting it through ordinary JSON.
pub(crate) fn redacted_secret_input(value: &str) -> SecretString {
    SecretString::new(value.to_owned())
}
