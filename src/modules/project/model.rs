//! Encrypted vault-payload wire models for product projects and dynamic environments.

use serde::{Deserialize, Serialize};

use crate::shared::time::is_canonical_timestamp;
use crate::shared::validation::{MAX_LEGACY_SAFE_REVISION, is_legacy_opaque_id};

pub(crate) const MAX_PROJECTS: usize = 1_000;
pub(crate) const MAX_ENVIRONMENTS_PER_PROJECT: usize = 256;
pub(crate) const MAX_VARIABLES_PER_ENVIRONMENT: usize = 1_000;
pub(crate) const MAX_ENVIRONMENT_HISTORY: usize = 200;
pub(crate) const MAX_ENV_VALUE_BYTES: usize = 1_048_576;

pub(crate) fn normalize_name(value: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    value.nfkc().collect::<String>().trim().to_lowercase()
}

pub(crate) fn valid_display_name(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.trim() == value
        && !value.trim().is_empty()
        && !value.chars().any(char::is_control)
}

pub(crate) fn valid_optional_text(value: Option<&str>, maximum: usize) -> bool {
    value.is_none_or(|text| text.len() <= maximum && !text.chars().any(char::is_control))
}

pub(crate) fn valid_revision(revision: u64) -> bool {
    revision <= MAX_LEGACY_SAFE_REVISION
}

pub(crate) fn valid_timestamp(value: &str) -> bool {
    is_canonical_timestamp(value)
}

/// Product project record. It is intentionally unrelated to legacy credential
/// project contexts and credential folders.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ProjectRecord {
    pub id: String,
    pub vault_id: String,
    pub name: String,
    pub normalized_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_environment_id: Option<String>,
    #[serde(default)]
    pub environments: Vec<EnvironmentRecord>,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
}

/// Non-secret environment revision history entry. Variable values are never
/// present in history; entries record lifecycle metadata only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct EnvironmentRevisionRecord {
    pub revision: u64,
    pub timestamp: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variable_name: Option<String>,
}

/// Dynamic environment record owned by exactly one project and vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct EnvironmentRecord {
    pub id: String,
    pub project_id: String,
    pub vault_id: String,
    pub name: String,
    pub normalized_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub variables: Vec<EnvironmentVariableRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<EnvironmentRevisionRecord>,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
}

/// One environment variable definition. Direct values are plaintext only inside
/// the decrypted vault payload; at rest they are protected by the same
/// authenticated vault envelope as credential field values.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct EnvironmentVariableRecord {
    pub id: String,
    pub name: String,
    pub source: EnvironmentValueSourceRecord,
    pub sensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub required: bool,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
}

impl std::fmt::Debug for EnvironmentVariableRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EnvironmentVariableRecord")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("source", &self.source.kind_name())
            .field("sensitive", &self.sensitive)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

/// Value source for one variable. Credential references bind stable identities;
/// they never copy the underlying credential value.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub(crate) enum EnvironmentValueSourceRecord {
    Direct {
        value: String,
    },
    CredentialReference {
        credential_id: String,
        field_key: String,
    },
}

impl EnvironmentValueSourceRecord {
    pub(crate) fn kind_name(&self) -> &'static str {
        match self {
            Self::Direct { .. } => "direct",
            Self::CredentialReference { .. } => "credentialReference",
        }
    }
}

impl std::fmt::Debug for EnvironmentValueSourceRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct { .. } => formatter.write_str("Direct(<redacted>)"),
            Self::CredentialReference {
                credential_id,
                field_key,
            } => formatter
                .debug_struct("CredentialReference")
                .field("credential_id", credential_id)
                .field("field_key", field_key)
                .finish(),
        }
    }
}

pub(crate) fn valid_environment_variable_name(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
        && value.len() <= 256
}

pub(crate) fn validate_project(record: &ProjectRecord, vault_id: &str) -> bool {
    is_legacy_opaque_id(&record.id)
        && record.vault_id == vault_id
        && valid_display_name(&record.name, 256)
        && record.normalized_name == normalize_name(&record.name)
        && !record.normalized_name.is_empty()
        && valid_optional_text(record.description.as_deref(), 1_024)
        && valid_optional_text(record.icon.as_deref(), 64)
        && valid_optional_text(record.color.as_deref(), 64)
        && record.environments.len() <= MAX_ENVIRONMENTS_PER_PROJECT
        && valid_revision(record.revision)
        && valid_timestamp(&record.created_at)
        && valid_timestamp(&record.updated_at)
}

pub(crate) fn validate_environment(
    record: &EnvironmentRecord,
    project: &ProjectRecord,
    vault_id: &str,
) -> bool {
    is_legacy_opaque_id(&record.id)
        && record.project_id == project.id
        && record.vault_id == vault_id
        && valid_display_name(&record.name, 128)
        && record.normalized_name == normalize_name(&record.name)
        && !record.normalized_name.is_empty()
        && valid_optional_text(record.description.as_deref(), 1_024)
        && record.variables.len() <= MAX_VARIABLES_PER_ENVIRONMENT
        && record.history.len() <= MAX_ENVIRONMENT_HISTORY
        && record.history.iter().all(|entry| {
            valid_revision(entry.revision)
                && valid_timestamp(&entry.timestamp)
                && !entry.action.is_empty()
                && entry.action.len() <= 64
                && entry
                    .action
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
                && entry
                    .variable_name
                    .as_deref()
                    .is_none_or(valid_environment_variable_name)
        })
        && valid_revision(record.revision)
        && valid_timestamp(&record.created_at)
        && valid_timestamp(&record.updated_at)
}

pub(crate) fn validate_variable(record: &EnvironmentVariableRecord) -> bool {
    if !is_legacy_opaque_id(&record.id)
        || !valid_environment_variable_name(&record.name)
        || !valid_optional_text(record.description.as_deref(), 512)
        || !valid_revision(record.revision)
        || !valid_timestamp(&record.created_at)
        || !valid_timestamp(&record.updated_at)
    {
        return false;
    }
    match &record.source {
        EnvironmentValueSourceRecord::Direct { value } => {
            value.len() <= MAX_ENV_VALUE_BYTES && !value.contains('\0')
        }
        EnvironmentValueSourceRecord::CredentialReference {
            credential_id,
            field_key,
        } => {
            is_legacy_opaque_id(credential_id)
                && crate::modules::credential::domain::validate_field_key(field_key).is_ok()
        }
    }
}
