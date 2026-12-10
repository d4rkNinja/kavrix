//! Legacy structured-vault payload projection and mutation helpers.
//!
//! The plaintext payload remains legacy schema v1/v2. Credential template
//! fields are represented as group-template `templateValues`; inline custom
//! fields are represented as item field definitions plus `itemValues`.
//! Complex records not owned by this feature (attachments, history, snapshots,
//! notes, policy candidates) are retained as strict JSON values and are never
//! dropped by projection or mutation.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::modules::activity::model::{ExecutionRecord, UsageEventRecord, valid_execution_status};
use crate::modules::credential::domain::{
    CopyPolicy, CredentialError, CredentialField, CredentialFieldType, CredentialId, ExportPolicy,
    FieldKey, FieldOrigin, FieldValueInput, FieldValueState, ReauthenticationPolicy, RevealPolicy,
    TemplateId, ValidationConstraints, VaultId, validate_field_key, validate_label,
    validate_opaque_id, validate_tag,
};
use crate::modules::project::model::{
    MAX_ENVIRONMENTS_PER_PROJECT, MAX_RUN_CONFIGURATIONS_PER_PROJECT, ProjectRecord,
    RunConfigurationRecord, validate_environment, validate_project, validate_run_configuration,
    validate_variable,
};
use crate::security::crypto::CryptoPrimitives;
use crate::shared::identifiers::prefixed_uuid4_from_bytes;
use crate::shared::time::is_canonical_timestamp;
use crate::shared::validation::{MAX_LEGACY_SAFE_REVISION, is_legacy_opaque_id};

fn malformed() -> CredentialError {
    CredentialError::Malformed
}

fn validation(message: &'static str) -> CredentialError {
    CredentialError::Validation(message.into())
}

/// Legacy field definition. Optional unknown data is not accepted; optional
/// schema fields are preserved exactly when present.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)] // Legacy wire schema independently persists these boolean policy bits.
pub(crate) struct LegacyFieldDefinition {
    pub id: String,
    pub stable_key: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "type")]
    pub field_type: String,
    pub required: bool,
    pub sensitive: bool,
    pub repeatable: bool,
    pub copyable: bool,
    pub searchable_locally: bool,
    pub show_in_preview: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_rules: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub select_options: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment_variable_name: Option<String>,
    pub copy_policy: String,
    pub reveal_policy: String,
    pub reauthentication_policy: String,
    pub export_policy: String,
    pub sort_order: u32,
    pub created_at: String,
    pub updated_at: String,
}

impl std::fmt::Debug for LegacyFieldDefinition {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LegacyFieldDefinition")
            .field("id", &self.id)
            .field("stable_key", &self.stable_key)
            .field("field_type", &self.field_type)
            .finish_non_exhaustive()
    }
}

/// Stored active template or item field value. `value` is plaintext inside the
/// decrypted payload and is therefore never exposed through `Debug`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct LegacyStoredFieldValue {
    pub field_id: String,
    pub stable_key: String,
    pub value: Value,
    pub updated_at: String,
}

impl std::fmt::Debug for LegacyStoredFieldValue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LegacyStoredFieldValue")
            .field("field_id", &self.field_id)
            .field("stable_key", &self.stable_key)
            .field("value", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Archived item-only field value.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct LegacyArchivedFieldValue {
    pub definition: LegacyFieldDefinition,
    pub value: Value,
    pub source_template_id: String,
    pub source_template_version: u32,
    pub archived_at: String,
    pub reason: String,
}

impl std::fmt::Debug for LegacyArchivedFieldValue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LegacyArchivedFieldValue")
            .field("definition", &self.definition)
            .field("value", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Legacy group template embedded in a service/group.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct LegacyTemplate {
    pub id: String,
    pub name: String,
    pub version: u32,
    pub fields: Vec<LegacyFieldDefinition>,
    pub created_at: String,
    pub updated_at: String,
}

impl std::fmt::Debug for LegacyTemplate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LegacyTemplate")
            .field("id", &self.id)
            .field("version", &self.version)
            .field("field_count", &self.fields.len())
            .finish_non_exhaustive()
    }
}

/// Legacy project context.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct LegacyProjectContext {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
}

/// Legacy structured service/group.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct LegacyGroup {
    pub id: String,
    pub vault_id: String,
    pub project_context_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_token: Option<String>,
    pub tags: Vec<String>,
    pub notes: Vec<Value>,
    pub template: LegacyTemplate,
    pub sort_order: u32,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
}

/// Legacy item. This is the persistence representation of one credential.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct LegacyItem {
    pub version: u32,
    pub id: String,
    pub vault_id: String,
    pub group_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tag_ids: Vec<String>,
    pub template_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    pub template_version: u32,
    pub template_values: Vec<LegacyStoredFieldValue>,
    pub item_fields: Vec<LegacyFieldDefinition>,
    pub item_values: Vec<LegacyStoredFieldValue>,
    pub archived_field_values: Vec<LegacyArchivedFieldValue>,
    pub notes: Vec<Value>,
    pub tags: Vec<String>,
    pub favorite: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    pub production_sensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_interval_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rotated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verified_at: Option<String>,
    pub related_item_ids: Vec<String>,
    pub attachment_ids: Vec<String>,
    pub copy_sequences: Vec<Value>,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
}

impl std::fmt::Debug for LegacyItem {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LegacyItem")
            .field("id", &self.id)
            .field("group_id", &self.group_id)
            .field("template_id", &self.template_id)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

/// Durable marker recording completion of the legacy Context/Service-to-folder
/// organization migration. The marker is evidence of completion only; it is not
/// a rollback record and never stores decrypted credential values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct LegacyOrganizationMigration {
    pub version: u32,
    pub rule: String,
    pub status: String,
    pub source_version: u32,
    pub migrated_at: String,
    pub context_count: u32,
    pub group_count: u32,
    pub item_count: u32,
    pub created_folder_count: u32,
    pub created_tag_count: u32,
    pub reused_tag_count: u32,
    pub root_assigned_item_count: u32,
}

/// Organizational folder record persisted inside the encrypted vault payload.
/// This is a wire type; folder services own the business invariants that use it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct LegacyFolder {
    pub id: String,
    pub vault_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    pub sort_order: u32,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
}

impl std::fmt::Debug for LegacyFolder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LegacyFolder")
            .field("id", &self.id)
            .field("parent_id", &self.parent_id)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

/// Reusable vault-scoped tag definition. Associations use the stable id;
/// `normalizedName` is the duplicate-prevention key, not identity.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct LegacyTagDefinition {
    pub id: String,
    pub vault_id: String,
    pub name: String,
    pub normalized_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
}

impl std::fmt::Debug for LegacyTagDefinition {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LegacyTagDefinition")
            .field("id", &self.id)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

/// Unified secure-note wire record. `content` is plaintext only inside the
/// decrypted vault payload and is redacted from Debug output.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct LegacySecureNote {
    pub version: u32,
    pub id: String,
    pub vault_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    pub title: String,
    pub content: String,
    pub content_format: String,
    pub sensitivity: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tag_ids: Vec<String>,
    pub pinned: bool,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<String>,
}

impl std::fmt::Debug for LegacySecureNote {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LegacySecureNote")
            .field("id", &self.id)
            .field("credential_id", &self.credential_id)
            .field("folder_id", &self.folder_id)
            .field("content", &"<redacted>")
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

/// Normalizes organization display names for sibling/tag equivalence checks.
/// The display value is preserved; this value is only a comparison key.
pub(crate) fn normalize_organization_name(value: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    value.nfkc().collect::<String>().trim().to_lowercase()
}

/// Strict legacy structured payload. Attachments/history/snapshots are opaque
/// validated JSON objects so they survive every mutation byte-for-byte in
/// canonical JSON semantics rather than being re-interpreted by this feature.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct StructuredVaultPayload {
    pub version: u32,
    pub vault_id: String,
    pub project_contexts: Vec<LegacyProjectContext>,
    pub groups: Vec<LegacyGroup>,
    pub items: Vec<LegacyItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<LegacyFolder>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tag_definitions: Vec<LegacyTagDefinition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secure_notes: Vec<LegacySecureNote>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<ProjectRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub run_configurations: Vec<RunConfigurationRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usage_events: Vec<UsageEventRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executions: Vec<ExecutionRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_migration: Option<LegacyOrganizationMigration>,
    pub attachments: Vec<Value>,
    pub history: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshots: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_candidates: Option<Value>,
}

impl std::fmt::Debug for StructuredVaultPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StructuredVaultPayload")
            .field("version", &self.version)
            .field("vault_id", &self.vault_id)
            .field("group_count", &self.groups.len())
            .field("item_count", &self.items.len())
            .finish_non_exhaustive()
    }
}

/// Parses either canonical `groups` or the legacy transitional `services`
/// spelling and validates semantic coherence fail-closed.
pub(crate) fn parse_structured_payload(
    value: &Value,
) -> Result<StructuredVaultPayload, CredentialError> {
    let mut value = value.clone();
    if let Some(object) = value.as_object_mut() {
        let groups_present = object.contains_key("groups");
        let services = object.remove("services");
        match (groups_present, services) {
            (false, Some(services)) => {
                object.insert("groups".into(), services);
            }
            (true, Some(services)) if object.get("groups") != Some(&services) => {
                return Err(malformed());
            }
            _ => {}
        }
    }
    let payload: StructuredVaultPayload = serde_json::from_value(value).map_err(|_| malformed())?;
    validate_structured_payload(&payload)?;
    Ok(payload)
}

pub(crate) fn structured_payload_to_value(
    payload: &StructuredVaultPayload,
) -> Result<Value, CredentialError> {
    serde_json::to_value(payload).map_err(|_| CredentialError::Internal)
}

fn valid_revision(value: u64) -> bool {
    value <= MAX_LEGACY_SAFE_REVISION
}

fn valid_timestamp(value: &str) -> bool {
    is_canonical_timestamp(value)
}

fn validate_common_definition(definition: &LegacyFieldDefinition) -> Result<(), CredentialError> {
    validate_opaque_id(&definition.id, "field id").map_err(|_| malformed())?;
    validate_field_key(&definition.stable_key).map_err(|_| malformed())?;
    validate_label(&definition.label, "field label").map_err(|_| malformed())?;
    let Some(field_type) = CredentialFieldType::from_legacy_wire_name(&definition.field_type)
    else {
        return Err(malformed());
    };
    let (Some(copy_policy), Some(reveal_policy), Some(reauth_policy), Some(export_policy)) = (
        CopyPolicy::from_wire(&definition.copy_policy),
        RevealPolicy::from_wire(&definition.reveal_policy),
        ReauthenticationPolicy::from_wire(&definition.reauthentication_policy),
        ExportPolicy::from_wire(&definition.export_policy),
    ) else {
        return Err(malformed());
    };
    if definition.copyable != (copy_policy != CopyPolicy::Never)
        || (field_type.inherently_sensitive() && !definition.sensitive)
        || (definition.sensitive && definition.show_in_preview)
        || (definition.sensitive && reauth_policy == ReauthenticationPolicy::Never)
        || (!definition.sensitive && reveal_policy != RevealPolicy::Never)
        || (definition.sensitive && definition.default_value.is_some())
        || !valid_timestamp(&definition.created_at)
        || !valid_timestamp(&definition.updated_at)
    {
        return Err(malformed());
    }
    if export_policy == ExportPolicy::Never
        && copy_policy == CopyPolicy::Allowed
        && definition.sensitive
    {
        // Not a schema violation; retained only as metadata. No action.
    }
    if let Some(rules) = &definition.validation_rules {
        validate_rules_shape(rules)?;
    }
    Ok(())
}

fn validate_rules_shape(rules: &Value) -> Result<(), CredentialError> {
    const KEYS: [&str; 6] = [
        "minLength",
        "maxLength",
        "namedValidation",
        "min",
        "max",
        "allowedSchemes",
    ];
    let Some(object) = rules.as_object() else {
        return Err(malformed());
    };
    if object.keys().any(|key| !KEYS.contains(&key.as_str())) {
        return Err(malformed());
    }
    if let Some(value) = object.get("minLength")
        && (!value.is_u64() || value.as_u64() > Some(1_048_576))
    {
        return Err(malformed());
    }
    if let Some(value) = object.get("maxLength")
        && (!value.is_u64() || value.as_u64() == Some(0) || value.as_u64() > Some(1_048_576))
    {
        return Err(malformed());
    }
    if let Some(value) = object.get("namedValidation") {
        let valid = matches!(
            value.as_str(),
            Some(
                "ascii"
                    | "lowercase-ascii"
                    | "alphanumeric-ascii"
                    | "hostname"
                    | "ipv4"
                    | "base64url"
            )
        );
        if !valid {
            return Err(malformed());
        }
    }
    if let Some(value) = object.get("allowedSchemes") {
        let Some(values) = value.as_array() else {
            return Err(malformed());
        };
        if values.len() > 16
            || values
                .iter()
                .any(|scheme| scheme.as_str().is_none_or(|s| s.is_empty() || s.len() > 32))
        {
            return Err(malformed());
        }
    }
    Ok(())
}

fn validate_opaque_array(
    values: &[Value],
    maximum: usize,
    _kind: &str,
) -> Result<(), CredentialError> {
    if values.len() > maximum {
        return Err(malformed());
    }
    let mut ids = std::collections::BTreeSet::new();
    for value in values {
        let Some(object) = value.as_object() else {
            return Err(malformed());
        };
        let Some(id) = object.get("id").and_then(Value::as_str) else {
            return Err(malformed());
        };
        if !is_legacy_opaque_id(id) || !ids.insert(id.to_owned()) {
            return Err(malformed());
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // Payload-wide relational invariants are validated as one authenticated schema unit.
pub(crate) fn validate_structured_payload(
    payload: &StructuredVaultPayload,
) -> Result<(), CredentialError> {
    if !(1..=5).contains(&payload.version) || !is_legacy_opaque_id(&payload.vault_id) {
        return Err(malformed());
    }
    if payload.version == 1
        && (payload.snapshots.is_some()
            || payload.execution_policy.is_some()
            || payload.policy_candidates.is_some())
    {
        return Err(malformed());
    }
    if payload.project_contexts.len() > 10_000
        || payload.groups.len() > 10_000
        || payload.items.len() > 100_000
        || payload.folders.len() > 10_000
        || payload.tag_definitions.len() > 10_000
        || payload.secure_notes.len() > 10_000
    {
        return Err(malformed());
    }
    validate_opaque_array(&payload.attachments, 100_000, "attachment")?;
    validate_opaque_array(&payload.history, 1_000_000, "history")?;
    if let Some(snapshots) = &payload.snapshots {
        validate_opaque_array(snapshots, 10_000, "snapshot")?;
    }
    if let Some(policy) = &payload.execution_policy
        && !matches!(policy.as_str(), "optional" | "required")
    {
        return Err(malformed());
    }

    let mut global_ids = std::collections::BTreeSet::new();
    let mut context_ids = std::collections::BTreeSet::new();
    let mut context_names = std::collections::BTreeSet::new();
    for context in &payload.project_contexts {
        validate_opaque_id(&context.id, "project context id").map_err(|_| malformed())?;
        validate_label(&context.name, "project context name").map_err(|_| malformed())?;
        if !valid_revision(context.revision)
            || !valid_timestamp(&context.created_at)
            || !valid_timestamp(&context.updated_at)
            || !global_ids.insert(context.id.clone())
            || !context_ids.insert(context.id.clone())
            || !context_names.insert(context.name.clone())
        {
            return Err(malformed());
        }
    }

    let mut group_ids = std::collections::BTreeSet::new();
    let mut group_names = std::collections::BTreeSet::new();
    for group in &payload.groups {
        validate_group(group, payload).map_err(|_| malformed())?;
        if group.vault_id != payload.vault_id
            || !context_ids.contains(&group.project_context_id)
            || !global_ids.insert(group.id.clone())
            || !group_ids.insert(group.id.clone())
            || !group_names.insert(format!("{}\0{}", group.project_context_id, group.name))
        {
            return Err(malformed());
        }
    }

    let mut item_ids = std::collections::BTreeSet::new();
    for item in &payload.items {
        let Some(group) = payload
            .groups
            .iter()
            .find(|group| group.id == item.group_id)
        else {
            return Err(malformed());
        };
        validate_item(item, group, payload).map_err(|_| malformed())?;
        if item.vault_id != payload.vault_id
            || item.template_id != group.template.id
            || item.template_version != group.template.version
            || !global_ids.insert(item.id.clone())
            || !item_ids.insert(item.id.clone())
        {
            return Err(malformed());
        }
    }

    let organization_in_use = !payload.folders.is_empty()
        || !payload.tag_definitions.is_empty()
        || !payload.secure_notes.is_empty()
        || payload.organization_migration.is_some()
        || payload
            .items
            .iter()
            .any(|item| item.folder_id.is_some() || !item.tag_ids.is_empty());
    if organization_in_use && payload.version < 3 {
        return Err(malformed());
    }

    validate_organization_migration(payload)?;
    validate_folders(payload)?;
    validate_tag_definitions(payload)?;
    for folder in &payload.folders {
        if !global_ids.insert(folder.id.clone()) {
            return Err(malformed());
        }
    }
    for tag in &payload.tag_definitions {
        if !global_ids.insert(tag.id.clone()) {
            return Err(malformed());
        }
    }
    for note in &payload.secure_notes {
        if !global_ids.insert(note.id.clone()) {
            return Err(malformed());
        }
    }
    for item in &payload.items {
        if let Some(folder_id) = &item.folder_id
            && (!is_legacy_opaque_id(folder_id)
                || !payload.folders.iter().any(|folder| folder.id == *folder_id))
        {
            return Err(malformed());
        }
        let mut tag_ids = std::collections::BTreeSet::new();
        for tag_id in &item.tag_ids {
            if !is_legacy_opaque_id(tag_id)
                || !payload.tag_definitions.iter().any(|tag| tag.id == *tag_id)
                || !tag_ids.insert(tag_id)
            {
                return Err(malformed());
            }
        }
    }
    validate_secure_notes(payload)?;

    // Attachment and history records are preserved opaquely, but their
    // routing invariants are still authenticated schema facts. Validate those
    // bindings without interpreting encrypted record ciphertext.
    for attachment in &payload.attachments {
        let Some(object) = attachment.as_object() else {
            return Err(malformed());
        };
        let (Some(id), Some(vault_id), Some(group_id), Some(item_id)) = (
            object.get("id").and_then(Value::as_str),
            object.get("vaultId").and_then(Value::as_str),
            object.get("groupId").and_then(Value::as_str),
            object.get("itemId").and_then(Value::as_str),
        ) else {
            return Err(malformed());
        };
        let Some(item) = payload.items.iter().find(|item| item.id == item_id) else {
            return Err(malformed());
        };
        if vault_id != payload.vault_id
            || group_id != item.group_id
            || item.vault_id != payload.vault_id
            || !item.attachment_ids.iter().any(|candidate| candidate == id)
        {
            return Err(malformed());
        }
    }
    for record in &payload.history {
        let Some(object) = record.as_object() else {
            return Err(malformed());
        };
        let (Some(vault_id), Some(group_id), Some(item_id)) = (
            object.get("vaultId").and_then(Value::as_str),
            object.get("groupId").and_then(Value::as_str),
            object.get("itemId").and_then(Value::as_str),
        ) else {
            return Err(malformed());
        };
        let Some(item) = payload.items.iter().find(|item| item.id == item_id) else {
            return Err(malformed());
        };
        if vault_id != payload.vault_id || group_id != item.group_id {
            return Err(malformed());
        }
    }
    if let Some(snapshots) = &payload.snapshots {
        let history_ids = payload
            .history
            .iter()
            .filter_map(|record| record.get("id").and_then(Value::as_str))
            .collect::<std::collections::BTreeSet<_>>();
        let mut per_item = std::collections::BTreeMap::<String, usize>::new();
        let mut per_note = std::collections::BTreeMap::<String, usize>::new();
        for snapshot in snapshots {
            let Some(object) = snapshot.as_object() else {
                return Err(malformed());
            };
            let snapshot_schema_version = object
                .get("version")
                .and_then(Value::as_u64)
                .ok_or(CredentialError::Malformed)?;
            if !matches!(snapshot_schema_version, 1 | 2)
                || (snapshot_schema_version == 1 && object.len() != 4)
                || !object
                    .get("createdAt")
                    .and_then(Value::as_str)
                    .is_some_and(valid_timestamp)
            {
                return Err(malformed());
            }
            let Some(id) = object.get("id").and_then(Value::as_str) else {
                return Err(malformed());
            };
            if history_ids.contains(id) {
                return Err(malformed());
            }
            // Secure-note snapshots share this array and cap, keyed by
            // `"note"` instead of `"item"`. They are validated against the
            // live note record with their own per-note retention bound.
            if let Some(note_value) = object.get("note") {
                if object.contains_key("item") || snapshot_schema_version != 2 {
                    return Err(malformed());
                }
                let snapshot_note: LegacySecureNote =
                    serde_json::from_value(note_value.clone()).map_err(|_| malformed())?;
                let Some(owner_note) = payload
                    .secure_notes
                    .iter()
                    .find(|note| note.id == snapshot_note.id)
                else {
                    return Err(malformed());
                };
                if snapshot_note.vault_id != payload.vault_id || snapshot_note.id != owner_note.id {
                    return Err(malformed());
                }
                crate::modules::credential::history::validate_note_snapshot_object(
                    snapshot,
                    &snapshot_note,
                    &payload.vault_id,
                )?;
                let count = per_note.entry(snapshot_note.id.clone()).or_insert(0);
                *count += 1;
                if *count > crate::modules::credential::history::MAX_VERSIONS_PER_NOTE {
                    return Err(malformed());
                }
                continue;
            }
            let Some(item_value) = object.get("item") else {
                return Err(malformed());
            };
            let snapshot_item: LegacyItem =
                serde_json::from_value(item_value.clone()).map_err(|_| malformed())?;
            let Some(owner) = payload
                .items
                .iter()
                .find(|item| item.id == snapshot_item.id)
            else {
                return Err(malformed());
            };
            let Some(group) = payload
                .groups
                .iter()
                .find(|group| group.id == snapshot_item.group_id)
            else {
                return Err(malformed());
            };
            validate_item(&snapshot_item, group, payload)?;
            if owner.group_id != snapshot_item.group_id
                || snapshot_item.vault_id != payload.vault_id
            {
                return Err(malformed());
            }
            crate::modules::credential::history::validate_snapshot_object(
                snapshot,
                &snapshot_item,
                &payload.vault_id,
            )?;
            let count = per_item.entry(snapshot_item.id.clone()).or_insert(0);
            *count += 1;
            if *count > 100 {
                return Err(malformed());
            }
        }
    }

    validate_projects_usage_and_executions(payload, &mut global_ids)?;

    // Vault-wide active-name uniqueness is deliberate for the simplified
    // credential projection. It is stricter than legacy group-local uniqueness
    // and prevents ambiguous name routing across internally managed template
    // groups.
    let mut active_names = std::collections::BTreeSet::new();
    for item in payload
        .items
        .iter()
        .filter(|item| item.deleted_at.is_none())
    {
        if !active_names.insert(item.title.clone()) {
            return Err(malformed());
        }
    }
    Ok(())
}

/// Run configurations are vault-owned children keyed by project. Every
/// mutation re-checks the whole collection: parent existence, per-project
/// count/name/default uniqueness, and that every selected environment name
/// still exists in the parent project.
fn validate_run_configurations(
    payload: &StructuredVaultPayload,
    global_ids: &mut std::collections::BTreeSet<String>,
) -> Result<(), CredentialError> {
    let mut run_configuration_ids = std::collections::BTreeSet::new();
    let mut run_configuration_names =
        std::collections::BTreeMap::<String, std::collections::BTreeSet<String>>::new();
    let mut run_configuration_counts = std::collections::BTreeMap::<String, usize>::new();
    let mut run_configuration_defaults = std::collections::BTreeSet::new();
    for configuration in &payload.run_configurations {
        let Some(project) = payload
            .projects
            .iter()
            .find(|project| project.id == configuration.project_id)
        else {
            return Err(malformed());
        };
        if !validate_run_configuration(configuration, &project.id, &payload.vault_id)
            || !run_configuration_ids.insert(configuration.id.clone())
            || !global_ids.insert(configuration.id.clone())
        {
            return Err(malformed());
        }
        let count = run_configuration_counts
            .entry(configuration.project_id.clone())
            .or_insert(0);
        *count += 1;
        if *count > MAX_RUN_CONFIGURATIONS_PER_PROJECT {
            return Err(malformed());
        }
        if !run_configuration_names
            .entry(configuration.project_id.clone())
            .or_default()
            .insert(configuration.normalized_name.clone())
        {
            return Err(malformed());
        }
        if configuration.is_default
            && !run_configuration_defaults.insert(configuration.project_id.clone())
        {
            return Err(malformed());
        }
        let mut environment_names = std::collections::BTreeSet::new();
        for environment_name in &configuration.environments {
            let normalized = crate::modules::project::model::normalize_name(environment_name);
            if !environment_names.insert(normalized.clone())
                || !project
                    .environments
                    .iter()
                    .any(|environment| environment.normalized_name == normalized)
            {
                return Err(malformed());
            }
        }
    }
    Ok(())
}

fn validate_projects_usage_and_executions(
    payload: &StructuredVaultPayload,
    global_ids: &mut std::collections::BTreeSet<String>,
) -> Result<(), CredentialError> {
    let mut project_ids = std::collections::BTreeSet::new();
    let mut project_names = std::collections::BTreeSet::new();
    let mut environment_ids = std::collections::BTreeSet::new();
    for project in &payload.projects {
        if !validate_project(project, &payload.vault_id)
            || !project_ids.insert(project.id.clone())
            || !global_ids.insert(project.id.clone())
            || !project_names.insert(project.normalized_name.clone())
        {
            return Err(malformed());
        }
        let mut environment_names = std::collections::BTreeSet::new();
        for environment in &project.environments {
            if !validate_environment(environment, project, &payload.vault_id)
                || !environment_ids.insert(environment.id.clone())
                || !global_ids.insert(environment.id.clone())
                || !environment_names.insert(environment.normalized_name.clone())
            {
                return Err(malformed());
            }
            let mut variable_ids = std::collections::BTreeSet::new();
            let mut variable_names = std::collections::BTreeSet::new();
            for variable in &environment.variables {
                if !validate_variable(variable)
                    || !variable_ids.insert(variable.id.clone())
                    || !global_ids.insert(variable.id.clone())
                    || !variable_names.insert(variable.name.to_ascii_lowercase())
                {
                    return Err(malformed());
                }
            }
        }
        if let Some(default) = &project.default_environment_id
            && !project
                .environments
                .iter()
                .any(|environment| environment.id == *default)
        {
            return Err(malformed());
        }
        if project.environments.len() > MAX_ENVIRONMENTS_PER_PROJECT {
            return Err(malformed());
        }
    }

    validate_run_configurations(payload, global_ids)?;

    let mut usage_ids = std::collections::BTreeSet::new();
    for event in &payload.usage_events {
        if !event.valid(&payload.vault_id)
            || !usage_ids.insert(event.id.clone())
            || !global_ids.insert(event.id.clone())
        {
            return Err(malformed());
        }
    }
    let mut execution_ids = std::collections::BTreeSet::new();
    for execution in &payload.executions {
        if !execution.valid(&payload.vault_id)
            || !valid_execution_status(&execution.status)
            || !execution_ids.insert(execution.id.clone())
            || !global_ids.insert(execution.id.clone())
            || !project_ids.contains(&execution.project_id)
            || execution
                .environment_ids
                .iter()
                .any(|id| !environment_ids.contains(id))
        {
            return Err(malformed());
        }
    }
    for event in &payload.usage_events {
        if let Some(execution_id) = &event.execution_id
            && !execution_ids.contains(execution_id)
        {
            return Err(malformed());
        }
        if let Some(project_id) = &event.project_id
            && !project_ids.contains(project_id)
        {
            return Err(malformed());
        }
        if let Some(environment_id) = &event.environment_id
            && !environment_ids.contains(environment_id)
        {
            return Err(malformed());
        }
        if let Some(credential_id) = &event.credential_id
            && !payload.items.iter().any(|item| item.id == *credential_id)
        {
            return Err(malformed());
        }
    }
    Ok(())
}

fn valid_optional_text(value: Option<&String>, max: usize) -> bool {
    value.is_none_or(|text| text.len() <= max && !text.chars().any(char::is_control))
}

fn validate_organization_migration(
    payload: &StructuredVaultPayload,
) -> Result<(), CredentialError> {
    let Some(marker) = &payload.organization_migration else {
        return Ok(());
    };
    if marker.version != 1
        || marker.rule != "context-service-folder-v1"
        || marker.status != "complete"
        || !(1..=3).contains(&marker.source_version)
        || !valid_timestamp(&marker.migrated_at)
        || marker.context_count > 10_000
        || marker.group_count > 10_000
        || marker.item_count > 100_000
        || marker.created_folder_count > 10_000
        || marker.created_tag_count > 10_000
        || marker.reused_tag_count > 10_000
        || marker.root_assigned_item_count > 100_000
    {
        return Err(malformed());
    }
    Ok(())
}

fn validate_folders(payload: &StructuredVaultPayload) -> Result<(), CredentialError> {
    const MAX_FOLDER_DEPTH: usize = 5;
    let mut ids = std::collections::BTreeSet::new();
    let mut siblings = std::collections::BTreeSet::new();
    for folder in &payload.folders {
        validate_opaque_id(&folder.id, "folder id").map_err(|_| malformed())?;
        if folder.vault_id != payload.vault_id
            || folder.name.is_empty()
            || folder.name.len() > 256
            || folder.name.trim() != folder.name
            || folder.name.chars().any(char::is_control)
            || normalize_organization_name(&folder.name).is_empty()
            || !valid_optional_text(folder.description.as_ref(), 1_024)
            || !valid_optional_text(folder.icon.as_ref(), 64)
            || !valid_optional_text(folder.color.as_ref(), 64)
            || !valid_revision(folder.revision)
            || !valid_timestamp(&folder.created_at)
            || !valid_timestamp(&folder.updated_at)
            || !ids.insert(folder.id.clone())
        {
            return Err(malformed());
        }
        if let Some(parent_id) = &folder.parent_id
            && (parent_id == &folder.id
                || !is_legacy_opaque_id(parent_id)
                || !payload.folders.iter().any(|parent| parent.id == *parent_id))
        {
            return Err(malformed());
        }
        let sibling_key = format!(
            "{}\u{0}{}",
            folder.parent_id.as_deref().unwrap_or(""),
            normalize_organization_name(&folder.name)
        );
        if !siblings.insert(sibling_key) {
            return Err(malformed());
        }
    }
    for folder in &payload.folders {
        let mut depth = 1usize;
        let mut seen = std::collections::BTreeSet::new();
        seen.insert(folder.id.as_str());
        let mut current = folder.parent_id.as_deref();
        while let Some(parent_id) = current {
            if !seen.insert(parent_id) {
                return Err(malformed());
            }
            depth += 1;
            if depth > MAX_FOLDER_DEPTH {
                return Err(malformed());
            }
            current = payload
                .folders
                .iter()
                .find(|parent| parent.id == parent_id)
                .and_then(|parent| parent.parent_id.as_deref());
        }
    }
    Ok(())
}

fn validate_tag_definitions(payload: &StructuredVaultPayload) -> Result<(), CredentialError> {
    let mut ids = std::collections::BTreeSet::new();
    let mut normalized = std::collections::BTreeSet::new();
    for tag in &payload.tag_definitions {
        validate_opaque_id(&tag.id, "tag id").map_err(|_| malformed())?;
        validate_tag(&tag.name).map_err(|_| malformed())?;
        if tag.vault_id != payload.vault_id
            || tag.normalized_name != normalize_organization_name(&tag.name)
            || tag.normalized_name.is_empty()
            || !valid_optional_text(tag.color.as_ref(), 64)
            || !valid_revision(tag.revision)
            || !valid_timestamp(&tag.created_at)
            || !valid_timestamp(&tag.updated_at)
            || !ids.insert(tag.id.clone())
            || !normalized.insert(tag.normalized_name.clone())
        {
            return Err(malformed());
        }
    }
    Ok(())
}

fn valid_note_content(content: &str) -> bool {
    !content.is_empty()
        && content.len() <= 1_048_576
        && content
            .chars()
            .all(|character| !character.is_control() || matches!(character, '\n' | '\r' | '\t'))
}

fn validate_secure_notes(payload: &StructuredVaultPayload) -> Result<(), CredentialError> {
    let mut ids = std::collections::BTreeSet::new();
    for note in &payload.secure_notes {
        validate_opaque_id(&note.id, "note id").map_err(|_| malformed())?;
        validate_label(&note.title, "note title").map_err(|_| malformed())?;
        if note.version != 1
            || note.vault_id != payload.vault_id
            || !valid_note_content(&note.content)
            || !matches!(note.content_format.as_str(), "plain" | "markdown")
            || !matches!(note.sensitivity.as_str(), "standard" | "sensitive")
            || !valid_revision(note.revision)
            || !valid_timestamp(&note.created_at)
            || !valid_timestamp(&note.updated_at)
            || note
                .archived_at
                .as_deref()
                .is_some_and(|value| !valid_timestamp(value))
            || !ids.insert(note.id.clone())
        {
            return Err(malformed());
        }
        if let Some(credential_id) = &note.credential_id {
            let Some(credential) = payload.items.iter().find(|item| item.id == *credential_id)
            else {
                return Err(malformed());
            };
            if credential.vault_id != payload.vault_id
                || (credential.deleted_at.is_some() && note.archived_at.is_none())
                || note.folder_id.is_some()
                || !note.tag_ids.is_empty()
            {
                return Err(malformed());
            }
        }
        if let Some(folder_id) = &note.folder_id
            && (!is_legacy_opaque_id(folder_id)
                || !payload.folders.iter().any(|folder| folder.id == *folder_id))
        {
            return Err(malformed());
        }
        let mut tag_ids = std::collections::BTreeSet::new();
        for tag_id in &note.tag_ids {
            if !is_legacy_opaque_id(tag_id)
                || !payload.tag_definitions.iter().any(|tag| tag.id == *tag_id)
                || !tag_ids.insert(tag_id)
            {
                return Err(malformed());
            }
        }
    }
    Ok(())
}

fn validate_group(
    group: &LegacyGroup,
    payload: &StructuredVaultPayload,
) -> Result<(), CredentialError> {
    validate_opaque_id(&group.id, "group id").map_err(|_| malformed())?;
    validate_opaque_id(&group.vault_id, "vault id").map_err(|_| malformed())?;
    validate_opaque_id(&group.project_context_id, "project context id").map_err(|_| malformed())?;
    validate_label(&group.name, "group name").map_err(|_| malformed())?;
    if group.aliases.len() > 256
        || group.tags.len() > 256
        || group.notes.len() > 1_000
        || !valid_revision(group.revision)
        || !valid_timestamp(&group.created_at)
        || !valid_timestamp(&group.updated_at)
        || group.vault_id != payload.vault_id
    {
        return Err(malformed());
    }
    for tag in &group.tags {
        validate_tag(tag).map_err(|_| malformed())?;
    }
    validate_template(&group.template)
}

fn validate_template(template: &LegacyTemplate) -> Result<(), CredentialError> {
    validate_opaque_id(&template.id, "template id").map_err(|_| malformed())?;
    validate_label(&template.name, "template name").map_err(|_| malformed())?;
    if template.version == 0
        || template.fields.len() > 1_000
        || !valid_timestamp(&template.created_at)
        || !valid_timestamp(&template.updated_at)
    {
        return Err(malformed());
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut keys = std::collections::BTreeSet::new();
    let mut orders = std::collections::BTreeSet::new();
    for definition in &template.fields {
        validate_common_definition(definition)?;
        if !ids.insert(definition.id.clone())
            || !keys.insert(definition.stable_key.clone())
            || !orders.insert(definition.sort_order)
        {
            return Err(malformed());
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // Cohesive fail-closed invariant validation is kept together to avoid splitting coupled schema checks.
fn validate_item(
    item: &LegacyItem,
    group: &LegacyGroup,
    payload: &StructuredVaultPayload,
) -> Result<(), CredentialError> {
    if item.version != 1
        || !is_legacy_opaque_id(&item.id)
        || !is_legacy_opaque_id(&item.vault_id)
        || !is_legacy_opaque_id(&item.group_id)
        || !is_legacy_opaque_id(&item.template_id)
        || item.template_values.len() > 1_000
        || item.item_fields.len() > 1_000
        || item.item_values.len() > 1_000
        || item.archived_field_values.len() > 10_000
        || item.tags.len() > 256
        || item.notes.len() > 1_000
        || item.related_item_ids.len() > 1_000
        || item.attachment_ids.len() > 1_000
        || item.copy_sequences.len() > 100
        || !valid_revision(item.revision)
        || !valid_timestamp(&item.created_at)
        || !valid_timestamp(&item.updated_at)
    {
        return Err(malformed());
    }
    crate::modules::credential::domain::validate_name(&item.title).map_err(|_| malformed())?;
    for tag in &item.tags {
        validate_tag(tag).map_err(|_| malformed())?;
    }

    let mut template_ids = std::collections::BTreeSet::new();
    let mut template_keys = std::collections::BTreeSet::new();
    for stored in &item.template_values {
        validate_opaque_id(&stored.field_id, "field id").map_err(|_| malformed())?;
        validate_field_key(&stored.stable_key).map_err(|_| malformed())?;
        if !valid_timestamp(&stored.updated_at)
            || !template_ids.insert(stored.field_id.clone())
            || !template_keys.insert(stored.stable_key.clone())
        {
            return Err(malformed());
        }
        let Some(definition) = group
            .template
            .fields
            .iter()
            .find(|definition| definition.id == stored.field_id)
        else {
            return Err(malformed());
        };
        if definition.stable_key != stored.stable_key
            || !field_value_matches_definition(definition, &stored.value)
        {
            return Err(malformed());
        }
    }
    for definition in &group.template.fields {
        let stored = item
            .template_values
            .iter()
            .find(|stored| stored.field_id == definition.id);
        if definition.required && !stored.is_some_and(|stored| is_present(&stored.value)) {
            return Err(malformed());
        }
    }

    let mut custom_ids = std::collections::BTreeSet::new();
    let mut custom_keys = std::collections::BTreeSet::new();
    for definition in &item.item_fields {
        validate_common_definition(definition)?;
        if template_ids.contains(&definition.id)
            || template_keys.contains(&definition.stable_key)
            || !custom_ids.insert(definition.id.clone())
            || !custom_keys.insert(definition.stable_key.clone())
        {
            return Err(malformed());
        }
    }
    let mut value_ids = std::collections::BTreeSet::new();
    for stored in &item.item_values {
        let Some(definition) = item
            .item_fields
            .iter()
            .find(|definition| definition.id == stored.field_id)
        else {
            return Err(malformed());
        };
        if definition.stable_key != stored.stable_key
            || !field_value_matches_definition(definition, &stored.value)
            || !valid_timestamp(&stored.updated_at)
            || !value_ids.insert(stored.field_id.clone())
        {
            return Err(malformed());
        }
    }
    for definition in &item.item_fields {
        let stored = item
            .item_values
            .iter()
            .find(|stored| stored.field_id == definition.id);
        if definition.required && !stored.is_some_and(|stored| is_present(&stored.value)) {
            return Err(malformed());
        }
    }

    let mut archived_ids = std::collections::BTreeSet::new();
    let mut archived_keys = std::collections::BTreeSet::new();
    for archived in &item.archived_field_values {
        validate_common_definition(&archived.definition)?;
        if !valid_orphaned_value(&archived.definition, &archived.value) {
            return Err(malformed());
        }
        if !valid_timestamp(&archived.archived_at)
            || !matches!(
                archived.reason.as_str(),
                "template-field-removed" | "type-conversion" | "user-archived"
            )
            || archived_ids.contains(&archived.definition.id)
            || archived_keys.contains(&archived.definition.stable_key)
            || template_ids.contains(&archived.definition.id)
            || template_keys.contains(&archived.definition.stable_key)
            || custom_ids.contains(&archived.definition.id)
            || custom_keys.contains(&archived.definition.stable_key)
        {
            return Err(malformed());
        }
        archived_ids.insert(archived.definition.id.clone());
        archived_keys.insert(archived.definition.stable_key.clone());
    }

    for related in &item.related_item_ids {
        if related == &item.id
            || !is_legacy_opaque_id(related)
            || !payload
                .items
                .iter()
                .any(|candidate| candidate.id == *related)
        {
            return Err(malformed());
        }
    }
    for attachment in &item.attachment_ids {
        if !is_legacy_opaque_id(attachment)
            || !payload.attachments.iter().any(|candidate| {
                candidate.get("id").and_then(Value::as_str) == Some(attachment.as_str())
            })
        {
            return Err(malformed());
        }
    }
    Ok(())
}

fn exact_object<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a Map<String, Value>> {
    let object = value.as_object()?;
    (object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key)))
        .then_some(object)
}

fn is_present(value: &Value) -> bool {
    value.get("state").and_then(Value::as_str) == Some("present")
}

fn scalar_kind_matches(definition: &LegacyFieldDefinition, scalar: &Value) -> bool {
    let Some(kind) = scalar.get("kind").and_then(Value::as_str) else {
        return false;
    };
    let Some(field_type) = CredentialFieldType::from_legacy_wire_name(&definition.field_type)
    else {
        return false;
    };
    match field_type {
        CredentialFieldType::Number => {
            kind == "number"
                && scalar
                    .get("value")
                    .and_then(Value::as_f64)
                    .is_some_and(|number| number_matches_rules(definition, number))
        }
        CredentialFieldType::Boolean => {
            kind == "boolean" && scalar.get("value").is_some_and(Value::is_boolean)
        }
        CredentialFieldType::EnvironmentMap => {
            if kind != "environment-entry" {
                return false;
            }
            let Some(value) = scalar.get("value").and_then(Value::as_object) else {
                return false;
            };
            let classification = value.get("classification").and_then(Value::as_str);
            let text = value.get("value").and_then(Value::as_str);
            classification
                == Some(if definition.sensitive {
                    "secret"
                } else {
                    "text"
                })
                && text.is_some_and(|text| !text.is_empty() && text.len() <= 1_048_576)
        }
        _ => {
            let expected = if definition.sensitive {
                "secret"
            } else {
                "text"
            };
            if kind != expected {
                return false;
            }
            let Some(text) = scalar.get("value").and_then(Value::as_str) else {
                return false;
            };
            if text.is_empty() || text.len() > 1_048_576 {
                return false;
            }
            if !text_matches_rules(definition, text) {
                return false;
            }
            match field_type {
                CredentialFieldType::Json => serde_json::from_str::<Value>(text).is_ok(),
                CredentialFieldType::Email => valid_email(text),
                CredentialFieldType::Url => valid_url(text, definition.validation_rules.as_ref()),
                CredentialFieldType::Date => valid_date(text),
                _ => true,
            }
        }
    }
}

fn validate_scalar_shape(scalar: &Value) -> bool {
    let Some(kind) = scalar.get("kind").and_then(Value::as_str) else {
        return false;
    };
    match kind {
        "text" | "secret" => exact_object(scalar, &["kind", "value"])
            .is_some_and(|object| object["value"].is_string()),
        "number" => exact_object(scalar, &["kind", "value"])
            .is_some_and(|object| object["value"].is_number()),
        "boolean" => exact_object(scalar, &["kind", "value"])
            .is_some_and(|object| object["value"].is_boolean()),
        "environment-entry" => {
            exact_object(scalar, &["kind", "key", "value"]).is_some_and(|object| {
                let key_valid = object["key"]
                    .as_str()
                    .is_some_and(|key| !key.is_empty() && key.len() <= 256);
                let Some(value) = object["value"].as_object() else {
                    return false;
                };
                key_valid
                    && exact_object(&Value::Object(value.clone()), &["classification", "value"])
                        .is_some_and(|inner| {
                            matches!(inner["classification"].as_str(), Some("text" | "secret"))
                                && inner["value"].as_str().is_some_and(|text| !text.is_empty())
                        })
            })
        }
        _ => false,
    }
}

fn valid_orphaned_value(definition: &LegacyFieldDefinition, value: &Value) -> bool {
    exact_object(value, &["version", "state", "originalValue"]).is_some()
        && value.get("version").and_then(Value::as_u64) == Some(1)
        && value.get("state").and_then(Value::as_str) == Some("orphaned")
        && value
            .get("originalValue")
            .is_some_and(|original| field_value_matches_definition(definition, original))
}

/// Implements the legacy `fieldValueMatchesDefinition` invariant for the
/// twenty field types supported by this engine.
pub(crate) fn field_value_matches_definition(
    definition: &LegacyFieldDefinition,
    value: &Value,
) -> bool {
    if serde_json::to_string(value).map_or(true, |encoded| encoded.len() > 4_194_304) {
        return false;
    }
    let Some(state) = value.get("state").and_then(Value::as_str) else {
        return false;
    };
    if value.get("version").and_then(Value::as_u64) != Some(1) {
        return false;
    }
    match state {
        "missing" | "empty" => {
            !definition.required && exact_object(value, &["version", "state"]).is_some()
        }
        "inapplicable" | "unreadable" => !definition.required,
        "present" => {
            if exact_object(value, &["version", "state", "content"]).is_none() {
                return false;
            }
            let Some(content) = value.get("content").and_then(Value::as_object) else {
                return false;
            };
            let expects_multiple = definition.repeatable
                || definition.field_type == "recovery-code-list"
                || definition.field_type == "environment-map";
            match (
                content.get("cardinality").and_then(Value::as_str),
                expects_multiple,
            ) {
                (Some("single"), false) => {
                    exact_object(&Value::Object(content.clone()), &["cardinality", "value"])
                        .is_some()
                        && validate_scalar_shape(&content["value"])
                        && scalar_kind_matches(definition, &content["value"])
                }
                (Some("multiple"), true) => {
                    if exact_object(
                        &Value::Object(content.clone()),
                        &["cardinality", "elements"],
                    )
                    .is_none()
                    {
                        return false;
                    }
                    let Some(elements) = content["elements"].as_array() else {
                        return false;
                    };
                    if elements.is_empty() || elements.len() > 10_000 {
                        return false;
                    }
                    let mut ids = std::collections::BTreeSet::new();
                    let mut environment_keys = std::collections::BTreeSet::new();
                    elements.iter().all(|element| {
                        let Some(object) = exact_object(element, &["id", "value", "lifecycle"])
                        else {
                            return false;
                        };
                        let id_valid = object["id"].as_str().is_some_and(is_legacy_opaque_id);
                        let lifecycle_valid =
                            object["lifecycle"].get("version").and_then(Value::as_u64) == Some(1)
                                && matches!(
                                    object["lifecycle"].get("status").and_then(Value::as_str),
                                    Some("available" | "used")
                                );
                        let scalar_valid = validate_scalar_shape(&object["value"])
                            && scalar_kind_matches(definition, &object["value"]);
                        let unique = object["id"]
                            .as_str()
                            .is_some_and(|id| ids.insert(id.to_owned()));
                        let env_unique = if object["value"].get("kind").and_then(Value::as_str)
                            == Some("environment-entry")
                        {
                            object["value"]
                                .get("key")
                                .and_then(Value::as_str)
                                .is_some_and(|key| environment_keys.insert(key.to_owned()))
                        } else {
                            true
                        };
                        let lifecycle_allowed = definition.field_type == "recovery-code-list"
                            || object["lifecycle"].get("status").and_then(Value::as_str)
                                == Some("available");
                        id_valid
                            && lifecycle_valid
                            && scalar_valid
                            && unique
                            && env_unique
                            && lifecycle_allowed
                    })
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn valid_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && value.matches('@').count() == 1
        && !value.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
}

fn valid_url(value: &str, rules: Option<&Value>) -> bool {
    if value.len() > 2_048 || value.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        return false;
    }
    let Some((scheme, remainder)) = value.split_once(':') else {
        return false;
    };
    let valid_scheme = !scheme.is_empty()
        && scheme.len() <= 32
        && scheme
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
    if !valid_scheme || remainder.is_empty() {
        return false;
    }
    if let Some(schemes) = rules
        .and_then(|rules| rules.get("allowedSchemes"))
        .and_then(Value::as_array)
        && !schemes
            .iter()
            .any(|allowed| allowed.as_str() == Some(scheme))
    {
        return false;
    }
    true
}

fn valid_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit())
    {
        return false;
    }
    let Ok(year) = value[0..4].parse::<i32>() else {
        return false;
    };
    let Ok(month) = value[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = value[8..10].parse::<u32>() else {
        return false;
    };
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    day <= days[usize::try_from(month - 1).unwrap_or(0)]
}

fn scalar_text(kind: &str, value: &str) -> Value {
    json!({"kind": kind, "value": value})
}

fn named_validation_matches(name: &str, value: &str) -> bool {
    match name {
        "ascii" => !value.is_empty() && value.is_ascii(),
        "lowercase-ascii" => {
            !value.is_empty()
                && value.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'_')
                })
        }
        "alphanumeric-ascii" => {
            !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
        }
        "hostname" => {
            !value.is_empty()
                && value.len() <= 253
                && value.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                })
        }
        "ipv4" => value.parse::<std::net::Ipv4Addr>().is_ok(),
        "base64url" => {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        }
        _ => false,
    }
}

fn text_matches_rules(definition: &LegacyFieldDefinition, text: &str) -> bool {
    let Some(rules) = definition
        .validation_rules
        .as_ref()
        .and_then(Value::as_object)
    else {
        return true;
    };
    if rules
        .get("minLength")
        .and_then(Value::as_u64)
        .is_some_and(|minimum| (text.len() as u64) < minimum)
        || rules
            .get("maxLength")
            .and_then(Value::as_u64)
            .is_some_and(|maximum| (text.len() as u64) > maximum)
    {
        return false;
    }
    if let Some(name) = rules.get("namedValidation").and_then(Value::as_str)
        && !named_validation_matches(name, text)
    {
        return false;
    }
    true
}

fn number_matches_rules(definition: &LegacyFieldDefinition, number: f64) -> bool {
    let Some(rules) = definition
        .validation_rules
        .as_ref()
        .and_then(Value::as_object)
    else {
        return true;
    };
    !(rules
        .get("min")
        .and_then(Value::as_f64)
        .is_some_and(|minimum| number < minimum)
        || rules
            .get("max")
            .and_then(Value::as_f64)
            .is_some_and(|maximum| number > maximum))
}

fn validate_text_input(
    definition: &LegacyFieldDefinition,
    text: &str,
) -> Result<(), CredentialError> {
    if text.is_empty() || text.len() > 1_048_576 || text.contains('\0') {
        return Err(validation(
            "field text must be non-empty and within size bounds",
        ));
    }
    let Some(field_type) = CredentialFieldType::from_legacy_wire_name(&definition.field_type)
    else {
        return Err(malformed());
    };
    if !text_matches_rules(definition, text) {
        return Err(validation("field value violates its validation rules"));
    }
    match field_type {
        CredentialFieldType::Json if serde_json::from_str::<Value>(text).is_err() => {
            Err(validation("JSON field must contain valid JSON"))
        }
        CredentialFieldType::Email if !valid_email(text) => {
            Err(validation("email field is invalid"))
        }
        CredentialFieldType::Url if !valid_url(text, definition.validation_rules.as_ref()) => {
            Err(validation("URL field is invalid"))
        }
        CredentialFieldType::Date if !valid_date(text) => {
            Err(validation("date field must use YYYY-MM-DD"))
        }
        _ => Ok(()),
    }
}

fn single_scalar_from_input(
    definition: &LegacyFieldDefinition,
    input: FieldValueInput,
) -> Result<Value, CredentialError> {
    let sensitive = definition.sensitive;
    let Some(field_type) = CredentialFieldType::from_legacy_wire_name(&definition.field_type)
    else {
        return Err(malformed());
    };
    match (field_type, input) {
        (CredentialFieldType::Number, FieldValueInput::Number(number))
            if number.is_finite() && number_matches_rules(definition, number) =>
        {
            Ok(json!({"kind":"number","value":number}))
        }
        (CredentialFieldType::Boolean, FieldValueInput::Boolean(boolean)) => {
            Ok(json!({"kind":"boolean","value":boolean}))
        }
        (_, FieldValueInput::Text(text)) if !sensitive => {
            validate_text_input(definition, &text)?;
            Ok(scalar_text("text", &text))
        }
        (_, FieldValueInput::Secret(secret)) if sensitive => {
            validate_text_input(definition, secret.expose_secret())?;
            Ok(scalar_text("secret", secret.expose_secret()))
        }
        _ => Err(validation(
            "field value input does not match the field type or sensitivity",
        )),
    }
}

fn fresh_element_id(crypto: &dyn CryptoPrimitives) -> Result<String, CredentialError> {
    let bytes = crypto
        .random_bytes(16)
        .map_err(|_| CredentialError::Crypto)?;
    let mut raw = [0u8; 16];
    raw.copy_from_slice(bytes.expose_secret());
    Ok(prefixed_uuid4_from_bytes("element_", &raw))
}

fn collection_scalars_from_input(
    definition: &LegacyFieldDefinition,
    field_type: CredentialFieldType,
    input: FieldValueInput,
) -> Result<Vec<Value>, CredentialError> {
    let mut scalars = Vec::new();
    match (field_type, input) {
        (
            CredentialFieldType::RecoveryCodes,
            FieldValueInput::RecoveryCodes(codes) | FieldValueInput::MultipleSecret(codes),
        ) => {
            if codes.is_empty() || codes.len() > 1_000 {
                return Err(validation("recovery-code fields require 1-1000 codes"));
            }
            for code in codes {
                validate_text_input(definition, code.expose_secret())?;
                scalars.push(scalar_text("secret", code.expose_secret()));
            }
        }
        (CredentialFieldType::EnvironmentMap, FieldValueInput::EnvironmentMap(entries)) => {
            if entries.is_empty() || entries.len() > 1_000 {
                return Err(validation("environment-map fields require 1-1000 entries"));
            }
            let mut keys = std::collections::BTreeSet::new();
            for entry in entries {
                if entry.key.is_empty()
                    || entry.key.len() > 256
                    || entry.key.contains('\0')
                    || !keys.insert(entry.key.clone())
                {
                    return Err(validation(
                        "environment entry keys must be unique and bounded",
                    ));
                }
                let (classification, text) = match entry.value {
                    crate::modules::credential::domain::EnvironmentMapValueInput::Text(text) => {
                        ("text", text)
                    }
                    crate::modules::credential::domain::EnvironmentMapValueInput::Secret(
                        secret,
                    ) => ("secret", secret.expose_secret().to_owned()),
                };
                validate_text_input(definition, &text)?;
                if (classification == "secret") != definition.sensitive {
                    return Err(validation(
                        "environment entry sensitivity does not match the field definition",
                    ));
                }
                scalars.push(json!({"kind":"environment-entry","key":entry.key,"value":{"classification":classification,"value":text}}));
            }
        }
        (_, FieldValueInput::MultipleText(values)) if !definition.sensitive => {
            if values.is_empty() || values.len() > 1_000 {
                return Err(validation("repeatable fields require 1-1000 values"));
            }
            for text in values {
                validate_text_input(definition, &text)?;
                scalars.push(scalar_text("text", &text));
            }
        }
        (_, FieldValueInput::MultipleSecret(values)) if definition.sensitive => {
            if values.is_empty() || values.len() > 1_000 {
                return Err(validation("repeatable fields require 1-1000 values"));
            }
            for text in values {
                validate_text_input(definition, text.expose_secret())?;
                scalars.push(scalar_text("secret", text.expose_secret()));
            }
        }
        (field_type, input) if !field_type.uses_multiple_cardinality() && definition.repeatable => {
            scalars.push(single_scalar_from_input(definition, input)?);
        }
        _ => {
            return Err(validation(
                "field value input does not match the collection cardinality",
            ));
        }
    }
    Ok(scalars)
}

/// Builds a legacy present field value from typed input.
pub(crate) fn present_value_from_input(
    definition: &LegacyFieldDefinition,
    input: FieldValueInput,
    crypto: &dyn CryptoPrimitives,
) -> Result<Value, CredentialError> {
    let Some(field_type) = CredentialFieldType::from_legacy_wire_name(&definition.field_type)
    else {
        return Err(malformed());
    };
    let expects_multiple = definition.repeatable || field_type.uses_multiple_cardinality();
    if !expects_multiple {
        let scalar = single_scalar_from_input(definition, input)?;
        let value = json!({"version":1,"state":"present","content":{"cardinality":"single","value":scalar}});
        if !field_value_matches_definition(definition, &value) {
            return Err(validation(
                "field value exceeds the legacy serialized-value bounds",
            ));
        }
        return Ok(value);
    }

    let scalars = collection_scalars_from_input(definition, field_type, input)?;

    let mut elements = Vec::with_capacity(scalars.len());
    for scalar in scalars {
        elements.push(json!({
            "id": fresh_element_id(crypto)?,
            "value": scalar,
            "lifecycle": {"version":1,"status":"available"},
        }));
    }
    let value = json!({"version":1,"state":"present","content":{"cardinality":"multiple","elements":elements}});
    if !field_value_matches_definition(definition, &value) {
        return Err(validation(
            "field value exceeds the legacy serialized-value bounds",
        ));
    }
    Ok(value)
}

/// Builds an empty legacy value. This is explicit user clearing, distinct
/// from schema-missing optional values.
#[must_use]
pub(crate) fn empty_field_value() -> Value {
    json!({"version":1,"state":"empty"})
}

/// Builds a missing legacy value for optional fields so the per-item value
/// array can also encode ordering.
#[must_use]
pub(crate) fn missing_field_value() -> Value {
    json!({"version":1,"state":"missing"})
}

fn validation_constraints(rules: Option<&Value>) -> ValidationConstraints {
    let mut output = ValidationConstraints::default();
    if let Some(object) = rules.and_then(Value::as_object) {
        output.min_length = object.get("minLength").and_then(Value::as_u64);
        output.max_length = object.get("maxLength").and_then(Value::as_u64);
        output.pattern = object
            .get("namedValidation")
            .and_then(Value::as_str)
            .map(str::to_owned);
        output.minimum = object.get("min").and_then(Value::as_f64);
        output.maximum = object.get("max").and_then(Value::as_f64);
        if let Some(schemes) = object.get("allowedSchemes").and_then(Value::as_array) {
            output.allowed_schemes = schemes
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
        }
    }
    output
}

fn value_state(value: Option<&Value>, sensitive: bool) -> FieldValueState {
    let Some(value) = value else {
        return FieldValueState::Missing;
    };
    match value.get("state").and_then(Value::as_str) {
        Some("missing") => FieldValueState::Missing,
        Some("empty") => FieldValueState::Empty,
        Some("inapplicable") => FieldValueState::Inapplicable,
        Some("present") => {
            let count = value
                .get("content")
                .and_then(|content| content.get("elements"))
                .and_then(Value::as_array)
                .map_or(1, Vec::len);
            FieldValueState::Present {
                redacted: sensitive,
                element_count: count,
            }
        }
        _ => FieldValueState::Unreadable,
    }
}

fn project_definition(
    definition: &LegacyFieldDefinition,
    stored: Option<&LegacyStoredFieldValue>,
    origin: FieldOrigin,
) -> Result<CredentialField, CredentialError> {
    let field_type =
        CredentialFieldType::from_legacy_wire_name(&definition.field_type).ok_or_else(malformed)?;
    Ok(CredentialField {
        id: definition.id.clone(),
        key: FieldKey::new(definition.stable_key.clone()).map_err(|_| malformed())?,
        label: definition.label.clone(),
        description: definition.description.clone(),
        field_type,
        origin,
        required: definition.required,
        sensitive: definition.sensitive,
        repeatable: definition.repeatable,
        copyable: definition.copyable,
        searchable_locally: definition.searchable_locally,
        show_in_preview: definition.show_in_preview,
        copy_policy: CopyPolicy::from_wire(&definition.copy_policy).ok_or_else(malformed)?,
        reveal_policy: RevealPolicy::from_wire(&definition.reveal_policy).ok_or_else(malformed)?,
        reauthentication_policy: ReauthenticationPolicy::from_wire(
            &definition.reauthentication_policy,
        )
        .ok_or_else(malformed)?,
        export_policy: ExportPolicy::from_wire(&definition.export_policy).ok_or_else(malformed)?,
        sort_order: definition.sort_order,
        validation: validation_constraints(definition.validation_rules.as_ref()),
        value_state: value_state(stored.map(|stored| &stored.value), definition.sensitive),
    })
}

/// Projects one validated item into the redacted credential detail shape.
pub(crate) fn project_credential(
    item: &LegacyItem,
    group: &LegacyGroup,
) -> Result<crate::modules::credential::domain::CredentialDetails, CredentialError> {
    let mut fields = Vec::new();
    // Preserve the order of the per-item templateValues array first; optional
    // definitions without entries retain their template ordering afterwards.
    let mut emitted = std::collections::BTreeSet::new();
    for stored in &item.template_values {
        let Some(definition) = group
            .template
            .fields
            .iter()
            .find(|definition| definition.id == stored.field_id)
        else {
            return Err(malformed());
        };
        fields.push(project_definition(
            definition,
            Some(stored),
            FieldOrigin::Template,
        )?);
        emitted.insert(definition.id.clone());
    }
    for definition in &group.template.fields {
        if !emitted.contains(&definition.id) {
            let stored = item
                .template_values
                .iter()
                .find(|stored| stored.field_id == definition.id);
            fields.push(project_definition(
                definition,
                stored,
                FieldOrigin::Template,
            )?);
        }
    }
    for definition in &item.item_fields {
        let stored = item
            .item_values
            .iter()
            .find(|stored| stored.field_id == definition.id);
        fields.push(project_definition(definition, stored, FieldOrigin::Custom)?);
    }
    Ok(crate::modules::credential::domain::CredentialDetails {
        id: CredentialId::new(item.id.clone()).map_err(|_| malformed())?,
        vault_id: VaultId::new(item.vault_id.clone()).map_err(|_| malformed())?,
        name: item.title.clone(),
        description: item.subtitle.clone(),
        template_id: TemplateId::new(
            item.template_id
                .strip_prefix("template.")
                .unwrap_or(&item.template_id)
                .to_owned(),
        )
        .map_err(|_| malformed())?,
        template_version: item.template_version,
        fields,
        tags: item.tags.clone(),
        folder_id: item.folder_id.clone(),
        tag_ids: item.tag_ids.clone(),
        created_at: item.created_at.clone(),
        updated_at: item.updated_at.clone(),
        expires_at: item.expires_at.clone(),
        rotation_interval_days: item.rotation_interval_days,
        last_rotated_at: item.last_rotated_at.clone(),
        last_verified_at: item.last_verified_at.clone(),
        revision: item.revision,
        deleted_at: item.deleted_at.clone(),
        favorite: item.favorite,
        production_sensitive: item.production_sensitive,
    })
}

#[cfg(test)]
mod tests {
    use super::{empty_field_value, missing_field_value, parse_structured_payload};
    use crate::modules::vault::payload::empty_vault_payload;

    #[test]
    fn empty_onboarding_payload_parses() {
        let payload = empty_vault_payload(
            "vault_00000000-0000-4000-8000-000000000000",
            "2025-01-01T00:00:00.000Z",
        );
        let parsed = parse_structured_payload(&payload).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.groups.len(), 1);
    }

    #[test]
    fn explicit_missing_and_empty_are_distinct() {
        assert_ne!(empty_field_value(), missing_field_value());
    }

    #[test]
    fn version4_payload_without_v5_fields_parses_with_defaults() {
        // Backward compatibility: a payload written by a v4 binary has no
        // `runConfigurations` collection and no `workingDirectory` fields.
        // It must parse with empty/None defaults and validate.
        let mut payload = empty_vault_payload(
            "vault_00000000-0000-4000-8000-000000000000",
            "2025-01-01T00:00:00.000Z",
        );
        payload["version"] = serde_json::json!(4);
        let parsed = parse_structured_payload(&payload).unwrap();
        assert_eq!(parsed.version, 4);
        assert!(parsed.run_configurations.is_empty());
        assert!(parsed.projects.is_empty());
    }

    #[test]
    fn version5_run_configuration_referencing_missing_environment_fails_closed() {
        // A run configuration whose environment name does not exist in its
        // project must make the whole payload invalid (fail closed), never
        // silently drop the selection.
        let mut payload = empty_vault_payload(
            "vault_00000000-0000-4000-8000-000000000000",
            "2025-01-01T00:00:00.000Z",
        );
        payload["version"] = serde_json::json!(5);
        payload["projects"] = serde_json::json!([{
            "id": "project_00000000-0000-4000-8000-000000000001",
            "vaultId": "vault_00000000-0000-4000-8000-000000000000",
            "name": "App",
            "normalizedName": "app",
            "environments": [{
                "id": "env_00000000-0000-4000-8000-000000000002",
                "projectId": "project_00000000-0000-4000-8000-000000000001",
                "vaultId": "vault_00000000-0000-4000-8000-000000000000",
                "name": "production",
                "normalizedName": "production",
                "variables": [],
                "history": [],
                "revision": 0,
                "createdAt": "2025-01-01T00:00:00.000Z",
                "updatedAt": "2025-01-01T00:00:00.000Z"
            }],
            "revision": 0,
            "createdAt": "2025-01-01T00:00:00.000Z",
            "updatedAt": "2025-01-01T00:00:00.000Z"
        }]);
        payload["runConfigurations"] = serde_json::json!([{
            "id": "runconfig_00000000-0000-4000-8000-000000000003",
            "projectId": "project_00000000-0000-4000-8000-000000000001",
            "vaultId": "vault_00000000-0000-4000-8000-000000000000",
            "name": "worker",
            "normalizedName": "worker",
            "executable": "node",
            "environments": ["staging"],
            "revision": 0,
            "createdAt": "2025-01-01T00:00:00.000Z",
            "updatedAt": "2025-01-01T00:00:00.000Z"
        }]);
        assert!(
            parse_structured_payload(&payload).is_err(),
            "orphaned run-configuration environment reference must fail closed"
        );
    }
}
