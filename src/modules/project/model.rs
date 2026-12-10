//! Encrypted vault-payload wire models for product projects and dynamic environments.

use serde::{Deserialize, Serialize};

use crate::shared::time::is_canonical_timestamp;
use crate::shared::validation::{MAX_LEGACY_SAFE_REVISION, is_legacy_opaque_id};

pub(crate) const MAX_PROJECTS: usize = 1_000;
pub(crate) const MAX_ENVIRONMENTS_PER_PROJECT: usize = 256;
pub(crate) const MAX_VARIABLES_PER_ENVIRONMENT: usize = 1_000;
pub(crate) const MAX_ENVIRONMENT_HISTORY: usize = 200;
pub(crate) const MAX_ENV_VALUE_BYTES: usize = 1_048_576;
pub(crate) const MAX_RUN_CONFIGURATIONS_PER_PROJECT: usize = 256;
pub(crate) const MAX_RUN_CONFIG_ARGUMENTS: usize = 128;
pub(crate) const MAX_RUN_CONFIG_ARGUMENT_BYTES: usize = 4_096;
pub(crate) const MAX_WORKING_DIRECTORY_SEGMENT_BYTES: usize = 1_024;
pub(crate) const MAX_TIMEOUT_MS: u64 = 86_400_000;

/// A vault-persisted working directory is a portable relative segment, never
/// an absolute machine path. It is normalized to `/`-joined components with
/// no `.`/`..`/root/prefix components, no controls, and no trailing slash
/// (except the empty segment, meaning the project root itself).
#[must_use]
pub(crate) fn normalize_working_directory_segment(value: &str) -> Option<String> {
    use std::path::Component;
    if value.len() > MAX_WORKING_DIRECTORY_SEGMENT_BYTES || value.chars().any(char::is_control) {
        return None;
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Some(String::new());
    }
    // Reject absolute spellings on every platform: leading separators and
    // Windows drive/UNC prefixes are machine-specific and never portable.
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let path = std::path::Path::new(trimmed);
    if path.is_absolute() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let part = part.to_string_lossy();
                if part.is_empty() || part == "." || part == ".." {
                    return None;
                }
                parts.push(part.into_owned());
            }
            Component::CurDir => {}
            // ParentDir, RootDir, and Prefix can never appear in a portable
            // segment: traversal above the project root is not representable.
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(parts.join("/"))
}

pub(crate) fn valid_working_directory_segment(value: Option<&str>) -> bool {
    value.is_none_or(|segment| {
        normalize_working_directory_segment(segment).is_some_and(|normalized| normalized == segment)
    })
}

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
    /// Portable relative working-directory segment below the machine-local
    /// project root. `None` means no project default is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<String>,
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
    /// Optional environment-level working-directory override segment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<String>,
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

/// Reusable managed-execution definition owned by exactly one project.
/// Arguments are an exact argv vector; plaintext secrets are never valid
/// content here and are additionally rejected at plan time when they match
/// resolved values.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct RunConfigurationRecord {
    pub id: String,
    pub project_id: String,
    pub vault_id: String,
    pub name: String,
    pub normalized_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub executable: String,
    #[serde(default)]
    pub arguments: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<String>,
    pub environments: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Environment conflict strategy saved with the configuration
    /// (`reject` or `lastWins`); absent means the historical `reject`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_strategy: Option<String>,
    #[serde(default)]
    pub is_default: bool,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
}

pub(crate) fn validate_run_configuration(
    record: &RunConfigurationRecord,
    project_id: &str,
    vault_id: &str,
) -> bool {
    is_legacy_opaque_id(&record.id)
        && record.project_id == project_id
        && record.vault_id == vault_id
        && valid_display_name(&record.name, 128)
        && record.normalized_name == normalize_name(&record.name)
        && !record.normalized_name.is_empty()
        && valid_optional_text(record.description.as_deref(), 1_024)
        && !record.executable.is_empty()
        && record.executable.len() <= MAX_RUN_CONFIG_ARGUMENT_BYTES
        && !record.executable.chars().any(char::is_control)
        && record.arguments.len() <= MAX_RUN_CONFIG_ARGUMENTS
        && record.arguments.iter().all(|arg| {
            arg.len() <= MAX_RUN_CONFIG_ARGUMENT_BYTES && !arg.chars().any(char::is_control)
        })
        && valid_working_directory_segment(record.working_directory.as_deref())
        && !record.environments.is_empty()
        && record.environments.len() <= 8
        && record
            .environments
            .iter()
            .all(|name| valid_display_name(name, 128))
        && record
            .timeout_ms
            .is_none_or(|timeout| timeout <= MAX_TIMEOUT_MS)
        && record
            .conflict_strategy
            .as_deref()
            .is_none_or(|strategy| matches!(strategy, "reject" | "lastWins"))
        && valid_revision(record.revision)
        && valid_timestamp(&record.created_at)
        && valid_timestamp(&record.updated_at)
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
        && valid_working_directory_segment(record.working_directory.as_deref())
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
        && valid_working_directory_segment(record.working_directory.as_deref())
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

#[cfg(test)]
mod tests {
    use super::{
        RunConfigurationRecord, normalize_working_directory_segment,
        valid_working_directory_segment, validate_run_configuration,
    };

    #[test]
    fn segment_normalization_accepts_relative_spellings() {
        assert_eq!(
            normalize_working_directory_segment("apps/web").as_deref(),
            Some("apps/web")
        );
        assert_eq!(
            normalize_working_directory_segment("./apps/web").as_deref(),
            Some("apps/web")
        );
        assert_eq!(normalize_working_directory_segment("").as_deref(), Some(""));
        assert_eq!(
            normalize_working_directory_segment("  services/api  ").as_deref(),
            Some("services/api")
        );
        assert!(valid_working_directory_segment(Some("apps/web")));
        assert!(valid_working_directory_segment(Some("")));
        assert!(valid_working_directory_segment(None));
        // Non-normalized spellings are not valid stored segments.
        assert!(!valid_working_directory_segment(Some("./apps")));
        assert!(!valid_working_directory_segment(Some("apps/")));
    }

    #[test]
    fn segment_normalization_rejects_absolute_and_traversal() {
        for rejected in [
            "/etc/kavrix",
            "\\server\\share",
            "C:\\work\\app",
            "C:/work/app",
            "../outside",
            "apps/../secret",
            "apps/../../etc",
            "apps/\u{0}nul",
            "apps/\u{7f}del",
        ] {
            assert_eq!(
                normalize_working_directory_segment(rejected),
                None,
                "segment must be rejected: {rejected:?}"
            );
            assert!(!valid_working_directory_segment(Some(rejected)));
        }
        let oversized = "a".repeat(1_025);
        assert_eq!(normalize_working_directory_segment(&oversized), None);
    }

    fn config() -> RunConfigurationRecord {
        RunConfigurationRecord {
            id: "runconfig_00000000-0000-4000-8000-000000000003".into(),
            project_id: "project_1".into(),
            vault_id: "vault_1".into(),
            name: "Frontend".into(),
            normalized_name: "frontend".into(),
            description: None,
            executable: "node".into(),
            arguments: vec!["server.js".into()],
            working_directory: Some("apps/web".into()),
            environments: vec!["production".into()],
            timeout_ms: Some(30_000),
            conflict_strategy: Some("lastWins".into()),
            is_default: true,
            revision: 2,
            created_at: "2025-01-01T00:00:00.000Z".into(),
            updated_at: "2025-01-01T00:00:00.000Z".into(),
        }
    }

    #[test]
    fn run_configuration_validation_bounds() {
        assert!(validate_run_configuration(
            &config(),
            "project_1",
            "vault_1"
        ));
        let mut record = config();
        record.timeout_ms = Some(86_400_001);
        assert!(!validate_run_configuration(&record, "project_1", "vault_1"));
        let mut record = config();
        record.conflict_strategy = Some("merge".into());
        assert!(!validate_run_configuration(&record, "project_1", "vault_1"));
        let mut record = config();
        record.environments = Vec::new();
        assert!(!validate_run_configuration(&record, "project_1", "vault_1"));
        let mut record = config();
        record.working_directory = Some("/absolute".into());
        assert!(!validate_run_configuration(&record, "project_1", "vault_1"));
        let mut record = config();
        record.arguments = vec!["x".into(); 129];
        assert!(!validate_run_configuration(&record, "project_1", "vault_1"));
        let mut record = config();
        record.normalized_name = "Frontend".into();
        assert!(!validate_run_configuration(&record, "project_1", "vault_1"));
    }
}
