//! Bounded encrypted usage-event and managed-execution wire models.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::modules::project::model::{valid_display_name, valid_revision, valid_timestamp};
use crate::shared::validation::is_legacy_opaque_id;

pub(crate) const MAX_USAGE_EVENTS: usize = 2_000;
pub(crate) const MAX_EXECUTION_RECORDS: usize = 500;
pub(crate) const MAX_TRACE_EVENTS_PER_EXECUTION: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct UsageEventRecord {
    pub id: String,
    pub execution_id: Option<String>,
    pub sequence: u32,
    pub event_type: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub project_id: Option<String>,
    pub environment_id: Option<String>,
    pub credential_id: Option<String>,
    pub vault_id: String,
    pub profile_id: Option<String>,
    pub agent_id: Option<String>,
    pub status: String,
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

impl UsageEventRecord {
    pub(crate) fn valid(&self, vault_id: &str) -> bool {
        is_legacy_opaque_id(&self.id)
            && self.execution_id.as_deref().is_none_or(is_legacy_opaque_id)
            && self.resource_id.as_deref().is_none_or(is_legacy_opaque_id)
            && self.project_id.as_deref().is_none_or(is_legacy_opaque_id)
            && self
                .environment_id
                .as_deref()
                .is_none_or(is_legacy_opaque_id)
            && self
                .credential_id
                .as_deref()
                .is_none_or(is_legacy_opaque_id)
            && self
                .agent_id
                .as_deref()
                .is_none_or(|value| valid_display_name(value, 128))
            && self
                .profile_id
                .as_deref()
                .is_none_or(|value| valid_display_name(value, 128))
            && self.vault_id == vault_id
            && self.event_type.len() <= 64
            && self
                .event_type
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            && self.resource_type.len() <= 64
            && self
                .resource_type
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            && self.status.len() <= 32
            && self
                .status
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            && valid_timestamp(&self.timestamp)
            && usize::try_from(self.sequence)
                .is_ok_and(|sequence| sequence <= MAX_TRACE_EVENTS_PER_EXECUTION)
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip_serializing_if passes &T.
fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ExecutionRecord {
    pub id: String,
    pub correlation_id: String,
    pub vault_id: String,
    pub profile_id: Option<String>,
    pub database_id: Option<String>,
    pub project_id: String,
    pub project_name: String,
    pub environment_ids: Vec<String>,
    pub environment_names: Vec<String>,
    pub environment_revisions: Vec<u64>,
    pub credential_references: Vec<ExecutionCredentialReference>,
    pub requester: String,
    pub request_source: String,
    pub agent_id: Option<String>,
    pub working_directory: String,
    pub executable: String,
    pub arguments: Vec<String>,
    pub process_id: Option<u32>,
    pub runner_process_id: u32,
    pub status: String,
    pub requested_at: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub duration_ms: Option<u64>,
    pub authorized_variable_count: usize,
    pub delivered_variable_count: usize,
    /// Run configuration that produced this execution, when one was used.
    /// Additive in schema v5; older payloads default to `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_configuration_id: Option<String>,
    /// Display-name snapshot of that run configuration at execution time.
    /// Additive execution-record metadata; older records retain only the stable id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_configuration_name: Option<String>,
    /// Secret definitions overridden by later environments under the
    /// `lastWins` conflict strategy. Additive in schema v5.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub overridden_variable_count: usize,
    /// Conflict strategy applied while resolving this execution
    /// (`reject` or `lastWins`). Additive in schema v5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_strategy: Option<String>,
    pub exit_code: Option<i32>,
    pub failure_classification: Option<String>,
    pub termination_reason: Option<String>,
    pub cleanup_outcome: Option<String>,
    pub revision: u64,
}

impl ExecutionRecord {
    pub(crate) fn valid(&self, vault_id: &str) -> bool {
        is_legacy_opaque_id(&self.id)
            && is_legacy_opaque_id(&self.correlation_id)
            && self.vault_id == vault_id
            && is_legacy_opaque_id(&self.project_id)
            && self
                .environment_ids
                .iter()
                .all(|id| is_legacy_opaque_id(id))
            && self.environment_ids.len() == self.environment_names.len()
            && self.environment_ids.len() == self.environment_revisions.len()
            && self.credential_references.len() <= 1_000
            && self
                .credential_references
                .iter()
                .all(ExecutionCredentialReference::valid)
            && valid_display_name(&self.project_name, 256)
            && self.requester.len() <= 128
            && self.request_source.len() <= 64
            && self.working_directory.len() <= 4_096
            && !self.working_directory.chars().any(char::is_control)
            && self.executable.len() <= 4_096
            && !self.executable.chars().any(char::is_control)
            && self.arguments.len() <= 128
            && self
                .arguments
                .iter()
                .all(|arg| arg.len() <= 4_096 && !arg.chars().any(char::is_control))
            && self.status.len() <= 32
            && self
                .run_configuration_id
                .as_deref()
                .is_none_or(is_legacy_opaque_id)
            && self
                .run_configuration_name
                .as_deref()
                .is_none_or(|value| valid_display_name(value, 128))
            && self.overridden_variable_count <= 8_000
            && self
                .conflict_strategy
                .as_deref()
                .is_none_or(|strategy| matches!(strategy, "reject" | "lastWins"))
            && valid_timestamp(&self.requested_at)
            && self.started_at.as_deref().is_none_or(valid_timestamp)
            && self.completed_at.as_deref().is_none_or(valid_timestamp)
            && valid_revision(self.revision)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ExecutionCredentialReference {
    pub credential_id: String,
    pub credential_revision: u64,
    pub field_key: String,
}

impl ExecutionCredentialReference {
    fn valid(&self) -> bool {
        is_legacy_opaque_id(&self.credential_id)
            && valid_revision(self.credential_revision)
            && crate::modules::credential::domain::validate_field_key(&self.field_key).is_ok()
    }
}

pub(crate) fn valid_execution_status(status: &str) -> bool {
    matches!(
        status,
        "requested"
            | "resolving"
            | "awaiting-authorization"
            | "awaiting-approval"
            | "authorized"
            | "starting"
            | "running"
            | "completed"
            | "failed"
            | "denied"
            | "timed-out"
            | "cancelled"
            | "terminated"
            | "interrupted"
            | "unknown"
    )
}

pub(crate) fn terminal_execution_status(status: &str) -> bool {
    matches!(
        status,
        "completed"
            | "failed"
            | "denied"
            | "timed-out"
            | "cancelled"
            | "terminated"
            | "interrupted"
    )
}
