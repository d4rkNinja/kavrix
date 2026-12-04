//! Legacy Context/Service organization migration service.
//!
//! The migration is additive organization derivation only: it never rewrites
//! credential fields, values, template bindings, history, identifiers, or
//! timestamps. Planning is deterministic; application re-plans the freshly
//! authenticated payload inside exactly one credential transaction.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::Value;

use crate::modules::credential::domain::{CredentialError, MAX_CREDENTIAL_TAGS, validate_tag};
use crate::modules::credential::legacy::{
    LegacyFolder, LegacyOrganizationMigration, LegacySecureNote, StructuredVaultPayload,
    normalize_organization_name,
};
use crate::modules::credential::organization::{
    ensure_organization_version, ensure_tag_ids, folder_path, validate_folder_name,
};
use crate::modules::credential::service::{CredentialService, VaultMigrationBackupReceipt};
use crate::security::crypto::CryptoPrimitives;
use crate::shared::identifiers::prefixed_uuid4_from_bytes;
use crate::shared::time::is_canonical_timestamp;
use crate::shared::validation::is_legacy_opaque_id;

const RULE: &str = "context-service-folder-v1";
const MAX_FOLDERS: usize = 10_000;
const MAX_TAGS: usize = 10_000;
const MAX_SECURE_NOTES: usize = 10_000;
const MAX_NOTE_BYTES: usize = 1_048_576;

/// Stable migration failure classification.
#[derive(Debug, thiserror::Error)]
pub(crate) enum MigrationError {
    #[error("migration validation failed: {0}")]
    Validation(String),
    #[error("legacy organization migration has already completed")]
    AlreadyMigrated,
    #[error("explicit confirmation is required before migration")]
    ConfirmationRequired,
    #[error("verified migration backup could not be created")]
    BackupFailed,
    #[error("post-migration verification failed: {0}")]
    VerificationFailed(String),
    #[error(transparent)]
    Credential(#[from] CredentialError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MigrationStatus {
    Unmigrated,
    AlreadyMigrated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConflictSeverity {
    Informational,
    Warning,
    Blocking,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConflictKind {
    MergedDuplicateContext,
    MergedDuplicateGroup,
    ExistingFolderSuffixed,
    LegacyNameAdjusted,
    DuplicateTagMerged,
    ExistingTagReused,
    ExistingFolderAssignmentReplaced,
    MissingGroupSkippedToRoot,
    MissingContextSkippedToRoot,
    InvalidLegacyTag,
    TagLimitExceeded,
    ResourceLimitExceeded,
    MalformedLegacyNote,
    OversizedLegacyNote,
    LegacyNoteTitleFallback,
    LegacyNoteIdRemapped,
    ItemNoteTagsMergedIntoCredential,
    DeletedCredentialNoteArchived,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MigrationConflict {
    pub kind: ConflictKind,
    pub severity: ConflictSeverity,
    pub message: String,
    pub resolution: String,
    /// Stable non-secret subject for per-object conflicts, currently a legacy note id/index.
    pub subject: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FolderSource {
    Context,
    Group,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedFolder {
    pub key: String,
    pub parent_key: Option<String>,
    pub source: FolderSource,
    pub legacy_ids: Vec<String>,
    pub base_name: String,
    pub final_name: String,
    pub suffixed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedTag {
    pub normalized_name: String,
    pub display_name: String,
    pub existing_id: Option<String>,
    pub create: bool,
    pub occurrences: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedItem {
    pub item_id: String,
    pub title: String,
    pub target_folder_key: Option<String>,
    pub target_path: String,
    pub derived_tag_names: Vec<String>,
    pub inherited_group_tag_count: usize,
    pub embedded_note_tag_count: usize,
    pub existing_folder_replaced: bool,
    pub missing_reference: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoteSource {
    Item,
    Group,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoteTagDisposition {
    /// Credential-attached notes cannot own tags; valid freeform tags are unioned into the owning credential.
    CredentialUnion,
    /// Standalone folder-assigned notes own managed tag ids directly.
    StandaloneNote,
}

/// Secret-free plan for one migratable embedded legacy note. Content is never
/// copied into the plan or report; only its byte length is retained as evidence.
#[allow(clippy::struct_excessive_bools)] // These are independent secret-free migration facts mirrored in preview JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedNote {
    pub source: NoteSource,
    pub owner_id: String,
    pub legacy_index: usize,
    pub legacy_id: String,
    pub title: String,
    pub content_bytes: usize,
    pub sensitive: bool,
    pub pinned: bool,
    pub created_at: String,
    pub updated_at: String,
    pub archived_at: Option<String>,
    pub target_folder_key: Option<String>,
    pub target_folder_path: String,
    pub tag_names: Vec<String>,
    pub tag_disposition: NoteTagDisposition,
    pub preserve_legacy_id: bool,
    pub title_fallback: bool,
    pub archived_for_deleted_credential: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MigrationPlan {
    pub source_version: u32,
    pub context_count: usize,
    pub group_count: usize,
    pub item_count: usize,
    pub folders: Vec<PlannedFolder>,
    pub tags: Vec<PlannedTag>,
    pub items: Vec<PlannedItem>,
    pub notes: Vec<PlannedNote>,
    pub conflicts: Vec<MigrationConflict>,
}

impl MigrationPlan {
    pub(crate) fn blocking(&self) -> bool {
        self.conflicts
            .iter()
            .any(|conflict| conflict.severity == ConflictSeverity::Blocking)
    }

    fn blocking_summary(&self) -> String {
        self.conflicts
            .iter()
            .filter(|conflict| conflict.severity == ConflictSeverity::Blocking)
            .map(|conflict| conflict.message.clone())
            .collect::<Vec<_>>()
            .join("; ")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MigrationPreview {
    pub status: MigrationStatus,
    pub payload_version: u32,
    pub plan: Option<MigrationPlan>,
    pub resolution_rules: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreatedFolder {
    pub key: String,
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub path: String,
    pub source: FolderSource,
    pub legacy_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MaterializedTag {
    pub normalized_name: String,
    pub display_name: String,
    pub id: String,
    pub created: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ItemWiring {
    pub item_id: String,
    pub folder_id: Option<String>,
    pub tag_ids: Vec<String>,
    pub root_assigned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MaterializedNote {
    pub id: String,
    pub legacy_id: String,
    pub source: NoteSource,
    pub credential_id: Option<String>,
    pub folder_id: Option<String>,
    pub title: String,
    pub content_bytes: usize,
    pub sensitivity: String,
    pub pinned: bool,
    pub archived_at: Option<String>,
    pub tag_ids: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[allow(clippy::struct_excessive_bools)] // Verification evidence is a fixed set of independent boolean checks mirrored in JSON output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MigrationVerification {
    pub item_count_verified: usize,
    pub item_ids_preserved: bool,
    pub field_counts_preserved: bool,
    pub non_organization_metadata_preserved: bool,
    pub folder_assignments_verified: usize,
    pub tag_assignments_verified: usize,
    pub planned_folders_verified: usize,
    pub planned_tags_verified: usize,
    pub planned_notes_verified: usize,
    pub embedded_note_counts_preserved: bool,
    pub marker_present: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MigrationApplyReport {
    pub backup: VaultMigrationBackupReceipt,
    pub vault_revision: u64,
    pub migration: LegacyOrganizationMigration,
    pub folders: Vec<CreatedFolder>,
    pub tags: Vec<MaterializedTag>,
    pub items: Vec<ItemWiring>,
    pub notes: Vec<MaterializedNote>,
    pub conflicts: Vec<MigrationConflict>,
    pub verification: MigrationVerification,
}

#[derive(Debug, Clone)]
pub(crate) struct ApplyMigrationRequest {
    pub vault_id: Option<String>,
    pub backup_file: String,
    pub confirmed: bool,
}

fn conflict(
    kind: ConflictKind,
    severity: ConflictSeverity,
    message: impl Into<String>,
    resolution: impl Into<String>,
) -> MigrationConflict {
    MigrationConflict {
        kind,
        severity,
        message: message.into(),
        resolution: resolution.into(),
        subject: None,
    }
}

fn note_conflict(
    kind: ConflictKind,
    severity: ConflictSeverity,
    subject: impl Into<String>,
    message: impl Into<String>,
    resolution: impl Into<String>,
) -> MigrationConflict {
    MigrationConflict {
        kind,
        severity,
        message: message.into(),
        resolution: resolution.into(),
        subject: Some(subject.into()),
    }
}

fn normalized_key(value: &str) -> String {
    normalize_organization_name(value)
}

fn folder_display_base(value: &str) -> String {
    value.trim().to_owned()
}

fn truncate_to_bytes(value: &str, maximum: usize) -> String {
    if value.len() <= maximum {
        return value.to_owned();
    }
    let mut end = maximum;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

fn allocate_name(base: &str, used: &BTreeSet<String>) -> Result<(String, bool), MigrationError> {
    let base_normalized = normalized_key(base);
    if !used.contains(&base_normalized) {
        return Ok((base.to_owned(), false));
    }
    for number in 2..=9_999u32 {
        let suffix = format!(" ({number})");
        let maximum_base = 256usize.saturating_sub(suffix.len());
        let candidate = format!("{}{}", truncate_to_bytes(base, maximum_base), suffix);
        if validate_folder_name(&candidate).is_err() {
            continue;
        }
        let normalized = normalized_key(&candidate);
        if !used.contains(&normalized) {
            return Ok((candidate, true));
        }
    }
    Err(MigrationError::Validation(
        "could not allocate a deterministic conflict-free folder name".to_owned(),
    ))
}

fn insert_used(used: &mut BTreeSet<String>, name: &str) {
    used.insert(normalized_key(name));
}

#[derive(Debug)]
struct LegacyEmbeddedNote<'a> {
    id: &'a str,
    title: &'a str,
    content: &'a str,
    sensitive: bool,
    pinned: bool,
    tags: Vec<&'a str>,
    created_at: &'a str,
    updated_at: &'a str,
    archived_at: Option<&'a str>,
}

fn required_string<'a>(
    object: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a str, &'static str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or("missing or wrongly typed required field")
}

fn required_bool(object: &serde_json::Map<String, Value>, key: &str) -> Result<bool, &'static str> {
    object
        .get(key)
        .and_then(Value::as_bool)
        .ok_or("missing or wrongly typed required field")
}

/// Parses the authoritative legacy embedded-note shape. Unknown extra fields
/// are deliberately ignored because the legacy schema evolved; all required
/// fields must exist with the correct JSON type. Semantic values that cannot
/// be represented without loss make the individual note unmigratable, never
/// the whole migration.
fn parse_legacy_embedded_note(value: &Value) -> Result<LegacyEmbeddedNote<'_>, &'static str> {
    let object = value
        .as_object()
        .ok_or("missing or wrongly typed required field")?;
    let id = required_string(object, "id")?;
    if id.is_empty() {
        return Err("missing or wrongly typed required field");
    }
    let title = required_string(object, "title")?;
    if title.len() > 256 || title.chars().any(char::is_control) {
        return Err("title is outside secure-note bounds");
    }
    let content = required_string(object, "content")?;
    if content.len() > MAX_NOTE_BYTES {
        return Err("content exceeds the secure-note 1 MiB bound");
    }
    if content.is_empty()
        || content
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return Err("content is outside secure-note bounds");
    }
    let sensitive = required_bool(object, "isSensitive")?;
    let pinned = required_bool(object, "isPinned")?;
    let tags_value = object
        .get("tags")
        .and_then(Value::as_array)
        .ok_or("missing or wrongly typed required field")?;
    let mut tags = Vec::new();
    let mut seen = BTreeSet::new();
    for value in tags_value {
        let Some(tag) = value.as_str() else {
            return Err("missing or wrongly typed required field");
        };
        let normalized = normalized_key(tag);
        if validate_tag(tag).is_err() || normalized.is_empty() {
            return Err("freeform tag is outside managed-tag bounds");
        }
        if seen.insert(normalized) {
            tags.push(tag);
        }
    }
    if tags.len() > MAX_CREDENTIAL_TAGS {
        return Err("freeform tag count exceeds the managed-tag bound");
    }
    if !object.get("sortOrder").is_some_and(Value::is_number) {
        return Err("missing or wrongly typed required field");
    }
    let created_at = required_string(object, "createdAt")?;
    let updated_at = required_string(object, "updatedAt")?;
    if !is_canonical_timestamp(created_at) || !is_canonical_timestamp(updated_at) {
        return Err("timestamp is outside the canonical persisted shape");
    }
    let archived_at = match object.get("archivedAt") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .filter(|value| is_canonical_timestamp(value))
                .ok_or("timestamp is outside the canonical persisted shape")?,
        ),
    };
    Ok(LegacyEmbeddedNote {
        id,
        title,
        content,
        sensitive,
        pinned,
        tags,
        created_at,
        updated_at,
        archived_at,
    })
}

fn planned_folder_path_for_key(folders: &[PlannedFolder], key: &str) -> String {
    let Some(folder) = folders.iter().find(|folder| folder.key == key) else {
        return "<root>".to_owned();
    };
    match &folder.parent_key {
        Some(parent) => format!(
            "{}/{}",
            planned_folder_path_for_key(folders, parent),
            folder.final_name
        ),
        None => folder.final_name.clone(),
    }
}

#[allow(clippy::too_many_lines)] // Per-note strictness, reporting, and ownership classification form one deterministic assessment pass.
fn assess_embedded_notes(
    payload: &StructuredVaultPayload,
    folders: &[PlannedFolder],
    group_folder_key: &BTreeMap<String, String>,
) -> (Vec<PlannedNote>, Vec<MigrationConflict>) {
    let mut planned = Vec::new();
    let mut conflicts = Vec::new();
    let mut reserved_ids = payload
        .project_contexts
        .iter()
        .map(|context| context.id.clone())
        .chain(payload.groups.iter().map(|group| group.id.clone()))
        .chain(payload.items.iter().map(|item| item.id.clone()))
        .chain(payload.folders.iter().map(|folder| folder.id.clone()))
        .chain(payload.tag_definitions.iter().map(|tag| tag.id.clone()))
        .chain(payload.secure_notes.iter().map(|note| note.id.clone()))
        .collect::<BTreeSet<_>>();

    let assess_one = |source: NoteSource,
                      owner_id: &str,
                      owner_deleted_at: Option<&str>,
                      note_index: usize,
                      value: &Value,
                      planned: &mut Vec<PlannedNote>,
                      conflicts: &mut Vec<MigrationConflict>,
                      reserved_ids: &mut BTreeSet<String>| {
        let subject = format!("{owner_id}[{note_index}]");
        let parsed = match parse_legacy_embedded_note(value) {
            Ok(parsed) => parsed,
            Err(reason) => {
                let oversized = reason == "content exceeds the secure-note 1 MiB bound";
                conflicts.push(note_conflict(
                    if oversized {
                        ConflictKind::OversizedLegacyNote
                    } else {
                        ConflictKind::MalformedLegacyNote
                    },
                    ConflictSeverity::Warning,
                    subject.clone(),
                    format!("embedded legacy note '{subject}' is unmigratable: {reason}"),
                    "skip conversion of this note only; the original opaque embedded record remains preserved unchanged",
                ));
                return;
            }
        };
        let legacy_id = parsed.id.to_owned();
        let title_fallback = parsed.title.trim().is_empty();
        let title = if title_fallback {
            format!("Migrated note {owner_id} {note_index}")
        } else {
            parsed.title.to_owned()
        };
        if title_fallback {
            conflicts.push(note_conflict(
                ConflictKind::LegacyNoteTitleFallback,
                ConflictSeverity::Informational,
                legacy_id.clone(),
                format!("embedded legacy note '{legacy_id}' has an empty title"),
                format!("use deterministic fallback title '{title}'"),
            ));
        }
        let preserve_legacy_id =
            is_legacy_opaque_id(&legacy_id) && !reserved_ids.contains(&legacy_id);
        if preserve_legacy_id {
            reserved_ids.insert(legacy_id.clone());
        } else {
            conflicts.push(note_conflict(
                ConflictKind::LegacyNoteIdRemapped,
                ConflictSeverity::Informational,
                legacy_id.clone(),
                format!(
                    "embedded legacy note id '{legacy_id}' is not a collision-free secure-note id"
                ),
                "generate a fresh secure-note id and record the legacy id in the migration report",
            ));
        }
        let mut archived_at = parsed.archived_at.map(str::to_owned);
        let mut archived_for_deleted_credential = false;
        if source == NoteSource::Item && archived_at.is_none() && owner_deleted_at.is_some() {
            archived_at = owner_deleted_at.map(str::to_owned);
            archived_for_deleted_credential = true;
            conflicts.push(note_conflict(
                ConflictKind::DeletedCredentialNoteArchived,
                ConflictSeverity::Warning,
                legacy_id.clone(),
                format!("embedded note '{legacy_id}' belongs to a deleted credential but is not archived"),
                "archive the attached secure note at the owning credential deletion timestamp to satisfy engine ownership invariants",
            ));
        }
        let target_folder_key = if source == NoteSource::Group {
            group_folder_key.get(owner_id).cloned()
        } else {
            None
        };
        let target_folder_path = target_folder_key.as_ref().map_or_else(
            || {
                if source == NoteSource::Group {
                    "<root>".to_owned()
                } else {
                    "<credential>".to_owned()
                }
            },
            |key| planned_folder_path_for_key(folders, key),
        );
        let tag_names = parsed
            .tags
            .iter()
            .map(|tag| (*tag).to_owned())
            .collect::<Vec<_>>();
        if source == NoteSource::Item && !tag_names.is_empty() {
            conflicts.push(note_conflict(
                ConflictKind::ItemNoteTagsMergedIntoCredential,
                ConflictSeverity::Informational,
                legacy_id.clone(),
                format!("embedded item note '{legacy_id}' carries freeform tags"),
                "union valid note tags into the owning credential because credential-attached secure notes inherit credential tags",
            ));
        }
        planned.push(PlannedNote {
            source,
            owner_id: owner_id.to_owned(),
            legacy_index: note_index,
            legacy_id,
            title,
            content_bytes: parsed.content.len(),
            sensitive: parsed.sensitive,
            pinned: parsed.pinned,
            created_at: parsed.created_at.to_owned(),
            updated_at: parsed.updated_at.to_owned(),
            archived_at,
            target_folder_key,
            target_folder_path,
            tag_names,
            tag_disposition: if source == NoteSource::Item {
                NoteTagDisposition::CredentialUnion
            } else {
                NoteTagDisposition::StandaloneNote
            },
            preserve_legacy_id,
            title_fallback,
            archived_for_deleted_credential,
        });
    };

    for group in &payload.groups {
        for (index, value) in group.notes.iter().enumerate() {
            assess_one(
                NoteSource::Group,
                &group.id,
                None,
                index,
                value,
                &mut planned,
                &mut conflicts,
                &mut reserved_ids,
            );
        }
    }
    for item in &payload.items {
        for (index, value) in item.notes.iter().enumerate() {
            assess_one(
                NoteSource::Item,
                &item.id,
                item.deleted_at.as_deref(),
                index,
                value,
                &mut planned,
                &mut conflicts,
                &mut reserved_ids,
            );
        }
    }
    (planned, conflicts)
}

/// Builds the deterministic migration plan. This pure function is reused by
/// preview and by the authoritative mutation transaction.
#[allow(clippy::too_many_lines)] // The conflict-resolution policy is intentionally validated as one cohesive deterministic plan.
pub(crate) fn build_migration_plan(
    payload: &StructuredVaultPayload,
) -> Result<MigrationPlan, MigrationError> {
    let mut conflicts = Vec::new();
    let mut folders: Vec<PlannedFolder> = Vec::new();

    let mut context_clusters: Vec<(String, Vec<String>, String)> = Vec::new();
    let mut context_cluster_by_id: BTreeMap<String, usize> = BTreeMap::new();
    for context in &payload.project_contexts {
        let normalized = normalized_key(&context.name);
        if let Some(position) = context_clusters
            .iter()
            .position(|(_, _, key)| *key == normalized)
        {
            context_clusters[position].1.push(context.id.clone());
            context_cluster_by_id.insert(context.id.clone(), position);
            conflicts.push(conflict(
                ConflictKind::MergedDuplicateContext,
                ConflictSeverity::Warning,
                format!(
                    "legacy contexts '{}' and '{}' normalize to the same root folder name",
                    context_clusters[position].1[0], context.id
                ),
                "merge the normalization-equivalent contexts into one organizational folder; credentials remain distinct",
            ));
        } else {
            let position = context_clusters.len();
            context_clusters.push((context.name.clone(), vec![context.id.clone()], normalized));
            context_cluster_by_id.insert(context.id.clone(), position);
        }
    }

    let mut used_root: BTreeSet<String> = payload
        .folders
        .iter()
        .filter(|folder| folder.parent_id.is_none())
        .map(|folder| normalized_key(&folder.name))
        .collect();
    let mut context_folder_key: BTreeMap<String, String> = BTreeMap::new();
    for (name, ids, _) in &context_clusters {
        let display_base = folder_display_base(name);
        if display_base != *name {
            conflicts.push(conflict(
                ConflictKind::LegacyNameAdjusted,
                ConflictSeverity::Warning,
                "a legacy context name has surrounding whitespace that folder names cannot represent",
                "trim only the surrounding whitespace for the folder display name; the original legacy context record is preserved unchanged",
            ));
        }
        let had_existing_collision = used_root.contains(&normalized_key(&display_base));
        let (final_name, suffixed) = allocate_name(&display_base, &used_root)?;
        if had_existing_collision || suffixed {
            conflicts.push(conflict(
                ConflictKind::ExistingFolderSuffixed,
                ConflictSeverity::Informational,
                format!("root folder name '{name}' is already occupied or duplicated"),
                format!("use deterministic sibling name '{final_name}' without reusing the existing folder"),
            ));
        }
        insert_used(&mut used_root, &final_name);
        let key = format!("context:{}", ids[0]);
        for id in ids {
            context_folder_key.insert(id.clone(), key.clone());
        }
        folders.push(PlannedFolder {
            key,
            parent_key: None,
            source: FolderSource::Context,
            legacy_ids: ids.clone(),
            base_name: name.clone(),
            final_name,
            suffixed,
        });
    }

    let group_by_id: BTreeMap<&str, &crate::modules::credential::legacy::LegacyGroup> = payload
        .groups
        .iter()
        .map(|group| (group.id.as_str(), group))
        .collect();
    let mut group_folder_key: BTreeMap<String, String> = BTreeMap::new();
    let mut unresolved_groups = BTreeSet::new();
    for (context_index, (_, context_ids, _)) in context_clusters.iter().enumerate() {
        let parent_key = format!("context:{}", context_ids[0]);
        let mut clusters: Vec<(String, Vec<String>, String)> = Vec::new();
        for group in payload
            .groups
            .iter()
            .filter(|group| context_ids.contains(&group.project_context_id))
        {
            let normalized = normalized_key(&group.name);
            if let Some(position) = clusters.iter().position(|(_, _, key)| *key == normalized) {
                clusters[position].1.push(group.id.clone());
                conflicts.push(conflict(
                    ConflictKind::MergedDuplicateGroup,
                    ConflictSeverity::Warning,
                    format!(
                        "legacy groups '{}' and '{}' normalize to the same folder name in one context",
                        clusters[position].1[0], group.id
                    ),
                    "merge the normalization-equivalent groups into one child folder; credentials remain distinct",
                ));
            } else {
                clusters.push((group.name.clone(), vec![group.id.clone()], normalized));
            }
        }
        let mut used_child = BTreeSet::new();
        // The parent is newly created by this migration, so only names planned
        // in this deterministic pass can collide at this sibling level.
        for (name, ids, _) in clusters {
            let display_base = folder_display_base(&name);
            if display_base != name {
                conflicts.push(conflict(
                    ConflictKind::LegacyNameAdjusted,
                    ConflictSeverity::Warning,
                    "a legacy group name has surrounding whitespace that folder names cannot represent",
                    "trim only the surrounding whitespace for the folder display name; the original legacy group record is preserved unchanged",
                ));
            }
            let (final_name, suffixed) = allocate_name(&display_base, &used_child)?;
            if suffixed {
                conflicts.push(conflict(
                    ConflictKind::ExistingFolderSuffixed,
                    ConflictSeverity::Informational,
                    format!("child folder name '{name}' is duplicated"),
                    format!("use deterministic sibling name '{final_name}'"),
                ));
            }
            insert_used(&mut used_child, &final_name);
            let key = format!("group:{}", ids[0]);
            for id in &ids {
                group_folder_key.insert(id.clone(), key.clone());
            }
            folders.push(PlannedFolder {
                key,
                parent_key: Some(parent_key.clone()),
                source: FolderSource::Group,
                legacy_ids: ids,
                base_name: name,
                final_name,
                suffixed,
            });
        }
        let _ = context_index;
    }
    for group in &payload.groups {
        if !context_cluster_by_id.contains_key(&group.project_context_id) {
            unresolved_groups.insert(group.id.clone());
            conflicts.push(conflict(
                ConflictKind::MissingContextSkippedToRoot,
                ConflictSeverity::Warning,
                format!("legacy group '{}' references a missing project context", group.id),
                "do not create a group folder; assign member credentials to root with explicit report visibility",
            ));
        }
    }

    let (notes, note_conflicts) = assess_embedded_notes(payload, &folders, &group_folder_key);
    conflicts.extend(note_conflicts);

    let mut tag_order: Vec<(String, String)> = Vec::new();
    let mut tag_seen = BTreeSet::new();
    let mut occurrences: BTreeMap<String, usize> = BTreeMap::new();
    let mut invalid_tags = BTreeSet::new();
    let mut duplicate_tags_reported = BTreeSet::new();
    for tag in payload
        .groups
        .iter()
        .flat_map(|group| group.tags.iter())
        .chain(payload.items.iter().flat_map(|item| item.tags.iter()))
        .chain(notes.iter().flat_map(|note| note.tag_names.iter()))
    {
        let normalized = normalized_key(tag);
        *occurrences.entry(normalized.clone()).or_insert(0) += 1;
        if validate_tag(tag).is_err() || normalized.is_empty() {
            invalid_tags.insert(tag.clone());
            continue;
        }
        if tag_seen.insert(normalized.clone()) {
            tag_order.push((normalized, tag.clone()));
        } else if duplicate_tags_reported.insert(normalized.clone()) {
            conflicts.push(conflict(
                ConflictKind::DuplicateTagMerged,
                ConflictSeverity::Informational,
                format!("legacy tag '{tag}' duplicates another tag after normalization"),
                "merge duplicates into one managed tag definition",
            ));
        }
    }
    for tag in invalid_tags {
        conflicts.push(conflict(
            ConflictKind::InvalidLegacyTag,
            ConflictSeverity::Blocking,
            format!("legacy tag '{tag}' is invalid after normalization"),
            "block migration until the vault schema inconsistency is repaired",
        ));
    }

    let mut tags = Vec::new();
    for (normalized, display) in tag_order {
        if let Some(existing) = payload
            .tag_definitions
            .iter()
            .find(|definition| definition.normalized_name == normalized)
        {
            conflicts.push(conflict(
                ConflictKind::ExistingTagReused,
                ConflictSeverity::Informational,
                format!("managed tag '{display}' already exists"),
                "reuse the existing normalized tag identity; no duplicate definition is created",
            ));
            tags.push(PlannedTag {
                normalized_name: normalized.clone(),
                display_name: display,
                existing_id: Some(existing.id.clone()),
                create: false,
                occurrences: occurrences.get(&normalized).copied().unwrap_or(0),
            });
        } else {
            tags.push(PlannedTag {
                normalized_name: normalized.clone(),
                display_name: display,
                existing_id: None,
                create: true,
                occurrences: occurrences.get(&normalized).copied().unwrap_or(0),
            });
        }
    }

    let created_tags = tags.iter().filter(|tag| tag.create).count();
    if payload.tag_definitions.len() + created_tags > MAX_TAGS {
        conflicts.push(conflict(
            ConflictKind::ResourceLimitExceeded,
            ConflictSeverity::Blocking,
            "migration would exceed the managed tag-definition resource bound",
            "block migration rather than partially converting tags",
        ));
    }
    if payload.folders.len() + folders.len() > MAX_FOLDERS {
        conflicts.push(conflict(
            ConflictKind::ResourceLimitExceeded,
            ConflictSeverity::Blocking,
            "migration would exceed the folder resource bound",
            "block migration rather than partially creating folders",
        ));
    }

    if payload.secure_notes.len() + notes.len() > MAX_SECURE_NOTES {
        conflicts.push(conflict(
            ConflictKind::ResourceLimitExceeded,
            ConflictSeverity::Blocking,
            "migration would exceed the secure-note resource bound",
            "block migration rather than partially converting embedded notes",
        ));
    }

    let folder_path_by_key: BTreeMap<String, String> = folders
        .iter()
        .map(|folder| {
            let path = match &folder.parent_key {
                Some(parent) => folders
                    .iter()
                    .find(|candidate| &candidate.key == parent)
                    .map_or_else(
                        || folder.final_name.clone(),
                        |parent_folder| {
                            format!("{}/{}", parent_folder.final_name, folder.final_name)
                        },
                    ),
                None => folder.final_name.clone(),
            };
            (folder.key.clone(), path)
        })
        .collect();

    let tag_identity_key = |normalized: &str| -> String {
        tags.iter()
            .find(|tag| tag.normalized_name == normalized)
            .map_or_else(
                || format!("invalid:{normalized}"),
                |tag| {
                    tag.existing_id
                        .as_ref()
                        .map_or_else(|| format!("new:{normalized}"), |id| format!("id:{id}"))
                },
            )
    };

    let mut items = Vec::new();
    for item in &payload.items {
        let group = group_by_id.get(item.group_id.as_str()).copied();
        let missing = group.is_none() || unresolved_groups.contains(&item.group_id);
        let target_key = group
            .filter(|_| !missing)
            .and_then(|group| group_folder_key.get(&group.id).cloned());
        if missing {
            conflicts.push(conflict(
                ConflictKind::MissingGroupSkippedToRoot,
                ConflictSeverity::Warning,
                format!(
                    "credential '{}' cannot resolve its legacy group/context",
                    item.id
                ),
                "assign the credential to root; never drop, merge, or duplicate it",
            ));
        }
        let existing_folder_replaced = item.folder_id.is_some();
        if existing_folder_replaced {
            conflicts.push(conflict(
                ConflictKind::ExistingFolderAssignmentReplaced,
                ConflictSeverity::Warning,
                format!("credential '{}' already has a folder assignment", item.id),
                "replace it with the deterministic legacy group mapping after preview confirmation",
            ));
        }
        let mut item_seen = BTreeSet::new();
        let mut derived = Vec::new();
        let mut inherited_count = 0usize;
        if let Some(group) = group {
            for tag in &group.tags {
                let normalized = normalized_key(tag);
                if item_seen.insert(normalized) {
                    derived.push(tag.clone());
                    inherited_count += 1;
                }
            }
        }
        for tag in &item.tags {
            let normalized = normalized_key(tag);
            if item_seen.insert(normalized) {
                derived.push(tag.clone());
            }
        }
        let mut embedded_note_tag_count = 0usize;
        for tag in notes
            .iter()
            .filter(|note| note.source == NoteSource::Item && note.owner_id == item.id)
            .flat_map(|note| note.tag_names.iter())
        {
            let normalized = normalized_key(tag);
            if item_seen.insert(normalized) {
                derived.push(tag.clone());
                embedded_note_tag_count += 1;
            }
        }
        let existing_tag_keys = item
            .tag_ids
            .iter()
            .map(|id| format!("id:{id}"))
            .collect::<BTreeSet<_>>();
        let derived_tag_keys = derived
            .iter()
            .map(|tag| tag_identity_key(&normalized_key(tag)))
            .collect::<BTreeSet<_>>();
        if existing_tag_keys.union(&derived_tag_keys).count() > MAX_CREDENTIAL_TAGS {
            conflicts.push(conflict(
                ConflictKind::TagLimitExceeded,
                ConflictSeverity::Blocking,
                format!(
                    "credential '{}' would exceed the 100-tag per-item bound",
                    item.id
                ),
                "block migration rather than silently dropping legacy tags",
            ));
        }
        items.push(PlannedItem {
            item_id: item.id.clone(),
            title: item.title.clone(),
            target_folder_key: target_key.clone(),
            target_path: target_key
                .as_ref()
                .and_then(|key| folder_path_by_key.get(key).cloned())
                .unwrap_or_else(|| "<root>".to_owned()),
            derived_tag_names: derived,
            inherited_group_tag_count: inherited_count,
            embedded_note_tag_count,
            existing_folder_replaced,
            missing_reference: missing,
        });
    }

    Ok(MigrationPlan {
        source_version: payload.version,
        context_count: payload.project_contexts.len(),
        group_count: payload.groups.len(),
        item_count: payload.items.len(),
        folders,
        tags,
        items,
        notes,
        conflicts,
    })
}

fn resolution_rules() -> Vec<String> {
    vec![
        "legacy project contexts become root folders; legacy groups become their child folders; no deeper legacy nesting exists in the authenticated schema".to_owned(),
        "normalization-equivalent legacy contexts or groups at one sibling level merge into one folder; credentials are never merged or duplicated".to_owned(),
        "pre-existing folders are never reused because ownership is ambiguous; deterministic ' (n)' suffixes are allocated instead".to_owned(),
        "freeform item tags plus tags inherited from the item's legacy group become managed tag ids; normalized duplicates merge into one definition".to_owned(),
        "unresolvable legacy references are explicitly reported and affected credentials are assigned to root; hard schema validation still fails closed before mutation".to_owned(),
        "well-formed embedded item notes become credential-attached secure notes; group notes become standalone notes in the group's derived folder; malformed notes are skipped and preserved opaquely".to_owned(),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ItemIntegritySnapshot {
    id: String,
    group_id: String,
    template_id: String,
    template_version: u32,
    title: String,
    revision: u64,
    created_at: String,
    updated_at: String,
    template_value_count: usize,
    item_field_count: usize,
    item_value_count: usize,
    archived_field_value_count: usize,
    note_count: usize,
    freeform_tags: Vec<String>,
    aliases: Vec<String>,
    slug: Option<String>,
    subtitle: Option<String>,
    environment: Option<String>,
    owner: Option<String>,
    purpose: Option<String>,
    production_sensitive: bool,
    expires_at: Option<String>,
    rotation_interval_days: Option<u32>,
    last_rotated_at: Option<String>,
    last_verified_at: Option<String>,
    related_item_ids: Vec<String>,
    attachment_ids: Vec<String>,
    copy_sequence_count: usize,
    favorite: bool,
    archived_at: Option<String>,
    deleted_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GroupIntegritySnapshot {
    id: String,
    project_context_id: String,
    name: String,
    slug: Option<String>,
    aliases: Vec<String>,
    description: Option<String>,
    icon: Option<String>,
    color_token: Option<String>,
    freeform_tags: Vec<String>,
    note_count: usize,
    template_id: String,
    template_version: u32,
    template_field_count: usize,
    sort_order: u32,
    revision: u64,
    created_at: String,
    updated_at: String,
    archived_at: Option<String>,
    deleted_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IntegritySnapshots {
    items: Vec<ItemIntegritySnapshot>,
    groups: Vec<GroupIntegritySnapshot>,
}

fn integrity_snapshots(payload: &StructuredVaultPayload) -> Vec<ItemIntegritySnapshot> {
    payload
        .items
        .iter()
        .map(|item| ItemIntegritySnapshot {
            id: item.id.clone(),
            group_id: item.group_id.clone(),
            template_id: item.template_id.clone(),
            template_version: item.template_version,
            title: item.title.clone(),
            revision: item.revision,
            created_at: item.created_at.clone(),
            updated_at: item.updated_at.clone(),
            template_value_count: item.template_values.len(),
            item_field_count: item.item_fields.len(),
            item_value_count: item.item_values.len(),
            archived_field_value_count: item.archived_field_values.len(),
            note_count: item.notes.len(),
            freeform_tags: item.tags.clone(),
            aliases: item.aliases.clone(),
            slug: item.slug.clone(),
            subtitle: item.subtitle.clone(),
            environment: item.environment.clone(),
            owner: item.owner.clone(),
            purpose: item.purpose.clone(),
            production_sensitive: item.production_sensitive,
            expires_at: item.expires_at.clone(),
            rotation_interval_days: item.rotation_interval_days,
            last_rotated_at: item.last_rotated_at.clone(),
            last_verified_at: item.last_verified_at.clone(),
            related_item_ids: item.related_item_ids.clone(),
            attachment_ids: item.attachment_ids.clone(),
            copy_sequence_count: item.copy_sequences.len(),
            favorite: item.favorite,
            archived_at: item.archived_at.clone(),
            deleted_at: item.deleted_at.clone(),
        })
        .collect()
}

fn group_integrity_snapshots(payload: &StructuredVaultPayload) -> Vec<GroupIntegritySnapshot> {
    payload
        .groups
        .iter()
        .map(|group| GroupIntegritySnapshot {
            id: group.id.clone(),
            project_context_id: group.project_context_id.clone(),
            name: group.name.clone(),
            slug: group.slug.clone(),
            aliases: group.aliases.clone(),
            description: group.description.clone(),
            icon: group.icon.clone(),
            color_token: group.color_token.clone(),
            freeform_tags: group.tags.clone(),
            note_count: group.notes.len(),
            template_id: group.template.id.clone(),
            template_version: group.template.version,
            template_field_count: group.template.fields.len(),
            sort_order: group.sort_order,
            revision: group.revision,
            created_at: group.created_at.clone(),
            updated_at: group.updated_at.clone(),
            archived_at: group.archived_at.clone(),
            deleted_at: group.deleted_at.clone(),
        })
        .collect()
}

fn integrity_snapshot_set(payload: &StructuredVaultPayload) -> IntegritySnapshots {
    IntegritySnapshots {
        items: integrity_snapshots(payload),
        groups: group_integrity_snapshots(payload),
    }
}

struct Materialization {
    migration: LegacyOrganizationMigration,
    folders: Vec<CreatedFolder>,
    tags: Vec<MaterializedTag>,
    items: Vec<ItemWiring>,
    notes: Vec<MaterializedNote>,
    conflicts: Vec<MigrationConflict>,
}

fn u32_count(value: usize) -> Result<u32, CredentialError> {
    u32::try_from(value).map_err(|_| CredentialError::Internal)
}

fn random_prefixed_id(
    crypto: &dyn CryptoPrimitives,
    prefix: &str,
) -> Result<String, CredentialError> {
    let bytes = crypto
        .random_bytes(16)
        .map_err(|_| CredentialError::Crypto)?;
    let mut raw = [0u8; 16];
    raw.copy_from_slice(bytes.expose_secret());
    Ok(prefixed_uuid4_from_bytes(prefix, &raw))
}

fn embedded_note_value<'a>(
    payload: &'a StructuredVaultPayload,
    planned: &PlannedNote,
) -> Result<&'a Value, CredentialError> {
    match planned.source {
        NoteSource::Item => payload
            .items
            .iter()
            .find(|item| item.id == planned.owner_id)
            .and_then(|item| item.notes.get(planned.legacy_index)),
        NoteSource::Group => payload
            .groups
            .iter()
            .find(|group| group.id == planned.owner_id)
            .and_then(|group| group.notes.get(planned.legacy_index)),
    }
    .ok_or(CredentialError::Internal)
}

fn embedded_note_content(
    payload: &StructuredVaultPayload,
    planned: &PlannedNote,
) -> Result<String, CredentialError> {
    let parsed = parse_legacy_embedded_note(embedded_note_value(payload, planned)?)
        .map_err(|_| CredentialError::Internal)?;
    if parsed.id != planned.legacy_id {
        return Err(CredentialError::Internal);
    }
    Ok(parsed.content.to_owned())
}

fn embedded_note_content_matches(
    payload: &StructuredVaultPayload,
    planned: &PlannedNote,
    secure: &LegacySecureNote,
) -> bool {
    embedded_note_value(payload, planned)
        .and_then(|value| parse_legacy_embedded_note(value).map_err(|_| CredentialError::Internal))
        .is_ok_and(|parsed| parsed.id == planned.legacy_id && parsed.content == secure.content)
}

#[allow(clippy::too_many_lines)] // Materialization and completion assertions remain one transaction-local unit.
fn materialize_plan(
    payload: &mut StructuredVaultPayload,
    timestamp: &str,
    crypto: &dyn CryptoPrimitives,
) -> Result<(Materialization, IntegritySnapshots), CredentialError> {
    let before = integrity_snapshot_set(payload);
    let plan = build_migration_plan(payload).map_err(|error| match error {
        MigrationError::Validation(message) => CredentialError::Validation(message),
        _ => CredentialError::Internal,
    })?;
    if plan.blocking() {
        return Err(CredentialError::Validation(plan.blocking_summary()));
    }

    ensure_organization_version(payload);
    let mut folder_ids: BTreeMap<String, String> = BTreeMap::new();
    for planned in &plan.folders {
        let bytes = crypto
            .random_bytes(16)
            .map_err(|_| CredentialError::Crypto)?;
        let mut raw = [0u8; 16];
        raw.copy_from_slice(bytes.expose_secret());
        let id = prefixed_uuid4_from_bytes("folder_", &raw);
        let parent_id = planned
            .parent_key
            .as_ref()
            .and_then(|key| folder_ids.get(key).cloned());
        payload.folders.push(LegacyFolder {
            id: id.clone(),
            vault_id: payload.vault_id.clone(),
            parent_id,
            name: planned.final_name.clone(),
            description: Some(match planned.source {
                FolderSource::Context => "Migrated legacy project context".to_owned(),
                FolderSource::Group => "Migrated legacy service/group".to_owned(),
            }),
            icon: None,
            color: None,
            sort_order: u32_count(payload.folders.len())?,
            revision: 0,
            created_at: timestamp.to_owned(),
            updated_at: timestamp.to_owned(),
        });
        folder_ids.insert(planned.key.clone(), id);
    }

    let tag_names = plan
        .tags
        .iter()
        .map(|tag| tag.display_name.clone())
        .collect::<Vec<_>>();
    let materialized_ids = ensure_tag_ids(payload, &tag_names, timestamp, crypto)?;
    let mut tag_ids_by_normalized = BTreeMap::new();
    let mut materialized_tags = Vec::new();
    for (planned, id) in plan.tags.iter().zip(materialized_ids.iter()) {
        tag_ids_by_normalized.insert(planned.normalized_name.clone(), id.clone());
        materialized_tags.push(MaterializedTag {
            normalized_name: planned.normalized_name.clone(),
            display_name: planned.display_name.clone(),
            id: id.clone(),
            created: planned.create,
        });
    }

    let mut wiring = Vec::new();
    for planned_item in &plan.items {
        let Some(item) = payload
            .items
            .iter_mut()
            .find(|item| item.id == planned_item.item_id)
        else {
            return Err(CredentialError::Internal);
        };
        let folder_id = planned_item
            .target_folder_key
            .as_ref()
            .and_then(|key| folder_ids.get(key).cloned());
        item.folder_id.clone_from(&folder_id);
        let mut combined = item.tag_ids.clone();
        let mut seen = combined.iter().cloned().collect::<BTreeSet<_>>();
        for name in &planned_item.derived_tag_names {
            let normalized = normalized_key(name);
            let Some(id) = tag_ids_by_normalized.get(&normalized) else {
                return Err(CredentialError::Internal);
            };
            if seen.insert(id.clone()) {
                combined.push(id.clone());
            }
        }
        item.tag_ids.clone_from(&combined);
        wiring.push(ItemWiring {
            item_id: planned_item.item_id.clone(),
            folder_id,
            tag_ids: combined,
            root_assigned: planned_item.target_folder_key.is_none(),
        });
    }

    let mut materialized_notes = Vec::new();
    for planned_note in &plan.notes {
        let id = if planned_note.preserve_legacy_id {
            planned_note.legacy_id.clone()
        } else {
            random_prefixed_id(crypto, "note_")?
        };
        let content = embedded_note_content(payload, planned_note)?;
        let (credential_id, folder_id, tag_ids) = match planned_note.source {
            NoteSource::Item => (Some(planned_note.owner_id.clone()), None, Vec::new()),
            NoteSource::Group => {
                let folder_id = planned_note
                    .target_folder_key
                    .as_ref()
                    .and_then(|key| folder_ids.get(key).cloned());
                let mut ids = Vec::new();
                let mut seen = BTreeSet::new();
                for name in &planned_note.tag_names {
                    let normalized = normalized_key(name);
                    let Some(id) = tag_ids_by_normalized.get(&normalized) else {
                        return Err(CredentialError::Internal);
                    };
                    if seen.insert(id.clone()) {
                        ids.push(id.clone());
                    }
                }
                (None, folder_id, ids)
            }
        };
        let sensitivity = if planned_note.sensitive {
            "sensitive"
        } else {
            "standard"
        };
        payload.secure_notes.push(LegacySecureNote {
            version: 1,
            id: id.clone(),
            vault_id: payload.vault_id.clone(),
            credential_id: credential_id.clone(),
            folder_id: folder_id.clone(),
            title: planned_note.title.clone(),
            content,
            content_format: "plain".to_owned(),
            sensitivity: sensitivity.to_owned(),
            tag_ids: tag_ids.clone(),
            pinned: planned_note.pinned,
            revision: 0,
            created_at: planned_note.created_at.clone(),
            updated_at: planned_note.updated_at.clone(),
            archived_at: planned_note.archived_at.clone(),
        });
        materialized_notes.push(MaterializedNote {
            id,
            legacy_id: planned_note.legacy_id.clone(),
            source: planned_note.source,
            credential_id,
            folder_id,
            title: planned_note.title.clone(),
            content_bytes: planned_note.content_bytes,
            sensitivity: sensitivity.to_owned(),
            pinned: planned_note.pinned,
            archived_at: planned_note.archived_at.clone(),
            tag_ids,
            created_at: planned_note.created_at.clone(),
            updated_at: planned_note.updated_at.clone(),
        });
    }

    payload.version = 3;
    let migration = LegacyOrganizationMigration {
        version: 1,
        rule: RULE.to_owned(),
        status: "complete".to_owned(),
        source_version: plan.source_version,
        migrated_at: timestamp.to_owned(),
        context_count: u32_count(plan.context_count)?,
        group_count: u32_count(plan.group_count)?,
        item_count: u32_count(plan.item_count)?,
        created_folder_count: u32_count(plan.folders.len())?,
        created_tag_count: u32_count(materialized_tags.iter().filter(|tag| tag.created).count())?,
        reused_tag_count: u32_count(materialized_tags.iter().filter(|tag| !tag.created).count())?,
        root_assigned_item_count: u32_count(
            wiring.iter().filter(|item| item.root_assigned).count(),
        )?,
    };
    payload.organization_migration = Some(migration.clone());

    // Completion assertion inside the same mutation: every planned folder,
    // tag identity, and item wiring must be represented before the marker can
    // exist. Any inconsistency aborts the entire transaction without a write.
    let complete = folder_ids
        .values()
        .all(|id| payload.folders.iter().any(|folder| &folder.id == id))
        && tag_ids_by_normalized
            .values()
            .all(|id| payload.tag_definitions.iter().any(|tag| &tag.id == id))
        && wiring.iter().all(|wire| {
            payload.items.iter().any(|item| {
                item.id == wire.item_id
                    && item.folder_id == wire.folder_id
                    && item.tag_ids == wire.tag_ids
            })
        })
        && plan.notes.iter().zip(materialized_notes.iter()).all(
            |(planned_note, materialized_note)| {
                payload.secure_notes.iter().any(|note| {
                    note.id == materialized_note.id
                        && note.credential_id == materialized_note.credential_id
                        && note.folder_id == materialized_note.folder_id
                        && note.title == materialized_note.title
                        && note.content.len() == materialized_note.content_bytes
                        && note.content_format == "plain"
                        && note.sensitivity == materialized_note.sensitivity
                        && note.tag_ids == materialized_note.tag_ids
                        && note.pinned == materialized_note.pinned
                        && note.created_at == planned_note.created_at
                        && note.updated_at == planned_note.updated_at
                        && note.archived_at == materialized_note.archived_at
                        && embedded_note_content_matches(payload, planned_note, note)
                })
            },
        );
    if !complete {
        return Err(CredentialError::Internal);
    }

    let folders = plan
        .folders
        .iter()
        .map(|planned| {
            let id = folder_ids
                .get(&planned.key)
                .cloned()
                .ok_or(CredentialError::Internal)?;
            let record = payload
                .folders
                .iter()
                .find(|folder| folder.id == id)
                .ok_or(CredentialError::Internal)?;
            Ok(CreatedFolder {
                key: planned.key.clone(),
                id,
                parent_id: record.parent_id.clone(),
                name: record.name.clone(),
                path: folder_path(payload, record),
                source: planned.source,
                legacy_ids: planned.legacy_ids.clone(),
            })
        })
        .collect::<Result<Vec<_>, CredentialError>>()?;

    Ok((
        Materialization {
            migration,
            folders,
            tags: materialized_tags,
            items: wiring,
            notes: materialized_notes,
            conflicts: plan.conflicts,
        },
        before,
    ))
}

#[allow(clippy::too_many_lines)] // Post-write evidence is evaluated as one explicit verification matrix.
fn verify_after(
    after: &StructuredVaultPayload,
    before: &IntegritySnapshots,
    materialized: &Materialization,
) -> Result<MigrationVerification, String> {
    let now = integrity_snapshots(after);
    let now_groups = group_integrity_snapshots(after);
    let item_count_verified = after.items.len();
    let item_ids_preserved = before.items.len() == after.items.len()
        && before
            .items
            .iter()
            .zip(now.iter())
            .all(|(old, new)| old.id == new.id);
    let field_counts_preserved = before.items.len() == now.len()
        && before.items.iter().zip(now.iter()).all(|(old, new)| {
            old.id == new.id
                && old.template_value_count == new.template_value_count
                && old.item_field_count == new.item_field_count
                && old.item_value_count == new.item_value_count
                && old.archived_field_value_count == new.archived_field_value_count
        });
    let items_metadata_preserved = before.items.len() == now.len()
        && before
            .items
            .iter()
            .zip(now.iter())
            .all(|(old, new)| old == new);
    let groups_metadata_preserved = before.groups.len() == now_groups.len()
        && before
            .groups
            .iter()
            .zip(now_groups.iter())
            .all(|(old, new)| old == new);
    let metadata_preserved = items_metadata_preserved && groups_metadata_preserved;
    let embedded_note_counts_preserved = items_metadata_preserved && groups_metadata_preserved;
    let folder_assignments_verified = materialized
        .items
        .iter()
        .filter(|wire| {
            after
                .items
                .iter()
                .any(|item| item.id == wire.item_id && item.folder_id == wire.folder_id)
        })
        .count();
    let tag_assignments_verified = materialized
        .items
        .iter()
        .filter(|wire| {
            after
                .items
                .iter()
                .any(|item| item.id == wire.item_id && item.tag_ids == wire.tag_ids)
        })
        .count();
    let planned_folders_verified = materialized
        .folders
        .iter()
        .filter(|created| {
            after.folders.iter().any(|folder| {
                folder.id == created.id
                    && folder.name == created.name
                    && folder.parent_id == created.parent_id
            })
        })
        .count();
    let planned_tags_verified = materialized
        .tags
        .iter()
        .filter(|tag| {
            after.tag_definitions.iter().any(|definition| {
                definition.id == tag.id && definition.normalized_name == tag.normalized_name
            })
        })
        .count();
    let planned_notes_verified = materialized
        .notes
        .iter()
        .filter(|expected| {
            after.secure_notes.iter().any(|note| {
                note.id == expected.id
                    && note.credential_id == expected.credential_id
                    && note.folder_id == expected.folder_id
                    && note.title == expected.title
                    && note.content.len() == expected.content_bytes
                    && note.content_format == "plain"
                    && note.sensitivity == expected.sensitivity
                    && note.tag_ids == expected.tag_ids
                    && note.pinned == expected.pinned
                    && note.created_at == expected.created_at
                    && note.updated_at == expected.updated_at
                    && note.archived_at == expected.archived_at
            })
        })
        .count();
    let marker_present = after.organization_migration.as_ref().is_some_and(|marker| {
        marker.version == 1 && marker.rule == RULE && marker.status == "complete"
    });
    let verification = MigrationVerification {
        item_count_verified,
        item_ids_preserved,
        field_counts_preserved,
        non_organization_metadata_preserved: metadata_preserved,
        folder_assignments_verified,
        tag_assignments_verified,
        planned_folders_verified,
        planned_tags_verified,
        planned_notes_verified,
        embedded_note_counts_preserved,
        marker_present,
    };
    let ok = item_ids_preserved
        && field_counts_preserved
        && metadata_preserved
        && folder_assignments_verified == materialized.items.len()
        && tag_assignments_verified == materialized.items.len()
        && planned_folders_verified == materialized.folders.len()
        && planned_tags_verified == materialized.tags.len()
        && planned_notes_verified == materialized.notes.len()
        && embedded_note_counts_preserved
        && marker_present;
    if ok {
        Ok(verification)
    } else {
        Err(format!(
            "items={item_count_verified} ids_preserved={item_ids_preserved} fields_preserved={field_counts_preserved} metadata_preserved={metadata_preserved} folders={folder_assignments_verified}/{} tags={tag_assignments_verified}/{} folder_records={planned_folders_verified}/{} tag_records={planned_tags_verified}/{} secure_notes={planned_notes_verified}/{} embedded_notes_preserved={embedded_note_counts_preserved} marker={marker_present}",
            materialized.items.len(),
            materialized.items.len(),
            materialized.folders.len(),
            materialized.tags.len(),
            materialized.notes.len()
        ))
    }
}

/// Business service for migration preview and atomic application.
pub(crate) struct MigrationService {
    credentials: Arc<CredentialService>,
}

impl MigrationService {
    #[must_use]
    pub(crate) fn new(credentials: Arc<CredentialService>) -> Self {
        Self { credentials }
    }

    pub(crate) fn preview(
        &self,
        vault_id: Option<&str>,
    ) -> Result<MigrationPreview, MigrationError> {
        self.credentials.read_payload(vault_id, |payload| {
            if payload.organization_migration.is_some() {
                return Ok(Ok(MigrationPreview {
                    status: MigrationStatus::AlreadyMigrated,
                    payload_version: payload.version,
                    plan: None,
                    resolution_rules: resolution_rules(),
                }));
            }
            Ok(build_migration_plan(payload).map(|plan| MigrationPreview {
                status: MigrationStatus::Unmigrated,
                payload_version: payload.version,
                plan: Some(plan),
                resolution_rules: resolution_rules(),
            }))
        })?
    }

    pub(crate) fn apply(
        &self,
        request: &ApplyMigrationRequest,
    ) -> Result<MigrationApplyReport, MigrationError> {
        if !request.confirmed {
            return Err(MigrationError::ConfirmationRequired);
        }
        if request.backup_file.is_empty() {
            return Err(MigrationError::Validation(
                "a backup file destination is required".to_owned(),
            ));
        }
        let already_migrated = self
            .credentials
            .read_payload(request.vault_id.as_deref(), |payload| {
                Ok(payload.organization_migration.is_some())
            })?;
        if already_migrated {
            return Err(MigrationError::AlreadyMigrated);
        }
        let backup = self
            .credentials
            .write_verified_vault_migration_backup(
                request.vault_id.as_deref(),
                &request.backup_file,
            )
            .map_err(|_| MigrationError::BackupFailed)?;
        let (materialized, before, vault_revision) = self
            .credentials
            .mutate(request.vault_id.as_deref(), |payload, timestamp, crypto| {
                if payload.organization_migration.is_some() {
                    return Err(CredentialError::Validation(
                        "legacy organization migration has already completed".to_owned(),
                    ));
                }
                let (materialized, before) = materialize_plan(payload, timestamp, crypto)?;
                Ok((materialized, before))
            })
            .map_err(MigrationError::from)
            .map(|((materialized, before), revision)| (materialized, before, revision))?;
        let verification = self
            .credentials
            .read_payload(request.vault_id.as_deref(), |payload| {
                verify_after(payload, &before, &materialized).map_err(CredentialError::Validation)
            })
            .map_err(|error| match error {
                CredentialError::Validation(message) => MigrationError::VerificationFailed(message),
                other => MigrationError::Credential(other),
            })?;
        Ok(MigrationApplyReport {
            backup,
            vault_revision,
            migration: materialized.migration,
            folders: materialized.folders,
            tags: materialized.tags,
            items: materialized.items,
            notes: materialized.notes,
            conflicts: materialized.conflicts,
            verification,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::credential::legacy::{LegacyFolder, parse_structured_payload};
    use crate::modules::vault::payload::empty_vault_payload;

    fn payload() -> StructuredVaultPayload {
        parse_structured_payload(&empty_vault_payload(
            "vault.test",
            "2025-01-01T00:00:00.000Z",
        ))
        .expect("default payload parses")
    }

    #[test]
    fn planner_merges_normalized_duplicate_contexts_and_groups() {
        let mut synthetic = payload();
        let mut context = synthetic.project_contexts[0].clone();
        context.id = "project.case".to_owned();
        context.name = "default project".to_owned();
        synthetic.project_contexts.push(context);
        let mut group = synthetic.groups[0].clone();
        group.id = "service.case".to_owned();
        group.project_context_id = "project.case".to_owned();
        group.name = "default service".to_owned();
        synthetic.groups.push(group);

        let plan = build_migration_plan(&synthetic).expect("conflicted plan");
        assert_eq!(
            plan.folders
                .iter()
                .filter(|folder| folder.source == FolderSource::Context)
                .count(),
            1
        );
        assert!(plan.conflicts.iter().any(|conflict| {
            conflict.kind == ConflictKind::MergedDuplicateContext
                && conflict.severity == ConflictSeverity::Warning
        }));
    }

    #[test]
    fn planner_suffixes_preexisting_folder_and_adjusts_legacy_edge_whitespace() {
        let mut synthetic = payload();
        synthetic.version = 3;
        synthetic.folders.push(LegacyFolder {
            id: "folder.existing".to_owned(),
            vault_id: synthetic.vault_id.clone(),
            parent_id: None,
            name: "Default project".to_owned(),
            description: None,
            icon: None,
            color: None,
            sort_order: 0,
            revision: 0,
            created_at: "2025-01-01T00:00:00.000Z".to_owned(),
            updated_at: "2025-01-01T00:00:00.000Z".to_owned(),
        });
        synthetic.project_contexts[0].name = " Default project ".to_owned();

        let plan = build_migration_plan(&synthetic).expect("plan collision");
        let context_folder = plan
            .folders
            .iter()
            .find(|folder| folder.source == FolderSource::Context)
            .expect("context folder");
        assert!(context_folder.suffixed);
        assert_ne!(context_folder.final_name, "Default project");
        assert!(
            plan.conflicts
                .iter()
                .any(|conflict| { conflict.kind == ConflictKind::ExistingFolderSuffixed })
        );
        assert!(
            plan.conflicts
                .iter()
                .any(|conflict| { conflict.kind == ConflictKind::LegacyNameAdjusted })
        );
    }

    #[test]
    fn planner_reports_missing_context_for_group() {
        let mut synthetic = payload();
        let mut group = synthetic.groups[0].clone();
        group.id = "service.orphaned".to_owned();
        group.project_context_id = "project.missing".to_owned();
        synthetic.groups.push(group);

        let plan = build_migration_plan(&synthetic).expect("plan invalid reference");
        assert!(plan.conflicts.iter().any(|conflict| {
            conflict.kind == ConflictKind::MissingContextSkippedToRoot
                && conflict.severity == ConflictSeverity::Warning
        }));
    }
}
