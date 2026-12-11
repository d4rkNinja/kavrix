//! Usage/execution observability queries and append-only encrypted event recording.

use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;

use crate::modules::activity::model::{
    ExecutionRecord, MAX_EXECUTION_RECORDS, MAX_USAGE_EVENTS, UsageEventRecord,
};
use crate::modules::credential::domain::CredentialError;
use crate::modules::credential::legacy::StructuredVaultPayload;
use crate::modules::credential::service::CredentialService;
use crate::security::crypto::CryptoPrimitives;
use crate::shared::identifiers::prefixed_uuid4_from_bytes;

pub(crate) type UsageError = CredentialError;

/// Cross-process vault locks are intentionally non-blocking and the lock port
/// has no wait primitive. Observability writes therefore retry only
/// revision/lock contention with capped exponential backoff inside one bounded
/// time budget. The budget must cover several serialized encrypted-vault
/// commits on slow Windows filesystems/ACL paths; a shorter budget made
/// otherwise correct concurrent managed executions fail as revision conflicts.
/// Validation, corruption, lockout, and ambiguous-storage errors still fail
/// immediately and are never retried into a duplicate write.
const OBSERVABILITY_CONFLICT_RETRY_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(30);
const OBSERVABILITY_CONFLICT_INITIAL_CAP: std::time::Duration =
    std::time::Duration::from_millis(50);
const OBSERVABILITY_CONFLICT_MAX_CAP: std::time::Duration = std::time::Duration::from_millis(250);

/// Full-jitter backoff state. This is only a non-security retry decorrelation
/// sequence; it is never used for keys, identifiers, or authorization.
fn next_conflict_delay(state: &mut u64, cap: std::time::Duration) -> std::time::Duration {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    let bound = u64::try_from(cap.as_millis()).unwrap_or(u64::MAX).max(1);
    std::time::Duration::from_millis(1 + (*state % bound))
}

fn conflict_delay_seed() -> u64 {
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0x9e37_79b9_7f4a_7c15, |duration| {
            duration.as_secs().rotate_left(32) ^ u64::from(duration.subsec_nanos())
        });
    time ^ u64::from(std::process::id()).rotate_left(32) | 1
}

fn mutate_observability<T>(
    credential: &CredentialService,
    vault_id: Option<&str>,
    mut operation: impl FnMut(
        &mut StructuredVaultPayload,
        &str,
        &dyn CryptoPrimitives,
    ) -> Result<T, UsageError>,
) -> Result<T, UsageError> {
    let started = std::time::Instant::now();
    let mut cap = OBSERVABILITY_CONFLICT_INITIAL_CAP;
    let mut jitter = conflict_delay_seed();
    loop {
        match credential.mutate(vault_id, |payload, timestamp, crypto| {
            operation(payload, timestamp, crypto)
        }) {
            Ok((output, _)) => return Ok(output),
            Err(CredentialError::Conflict) => {
                let elapsed = started.elapsed();
                if elapsed >= OBSERVABILITY_CONFLICT_RETRY_TIMEOUT {
                    return Err(CredentialError::Conflict);
                }
                let Some(remaining) = OBSERVABILITY_CONFLICT_RETRY_TIMEOUT.checked_sub(elapsed)
                else {
                    return Err(CredentialError::Conflict);
                };
                std::thread::sleep(next_conflict_delay(&mut jitter, cap).min(remaining));
                cap = cap.saturating_mul(2).min(OBSERVABILITY_CONFLICT_MAX_CAP);
            }
            Err(error) => return Err(error),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct UsageListRequest {
    pub vault_id: Option<String>,
    pub project_id: Option<String>,
    pub environment_id: Option<String>,
    pub credential_id: Option<String>,
    pub execution_id: Option<String>,
    pub agent_id: Option<String>,
    pub event_type: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub cursor: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UsageEventOutput {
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
    pub metadata: Option<Value>,
}

impl From<&UsageEventRecord> for UsageEventOutput {
    fn from(value: &UsageEventRecord) -> Self {
        Self {
            id: value.id.clone(),
            execution_id: value.execution_id.clone(),
            sequence: value.sequence,
            event_type: value.event_type.clone(),
            resource_type: value.resource_type.clone(),
            resource_id: value.resource_id.clone(),
            project_id: value.project_id.clone(),
            environment_id: value.environment_id.clone(),
            credential_id: value.credential_id.clone(),
            vault_id: value.vault_id.clone(),
            profile_id: value.profile_id.clone(),
            agent_id: value.agent_id.clone(),
            status: value.status.clone(),
            timestamp: value.timestamp.clone(),
            metadata: value.metadata.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct UsageListPage {
    pub events: Vec<UsageEventOutput>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UsageExecutionSummary {
    pub id: String,
    pub correlation_id: String,
    pub project_id: String,
    pub project_name: String,
    pub environment_names: Vec<String>,
    pub executable: String,
    pub status: String,
    pub requested_at: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub duration_ms: Option<u64>,
    pub exit_code: Option<i32>,
    pub failure_classification: Option<String>,
    pub profile_id: Option<String>,
    pub agent_id: Option<String>,
    pub request_source: String,
    pub run_configuration_id: Option<String>,
    pub run_configuration_name: Option<String>,
    pub conflict_strategy: Option<String>,
    pub overridden_variable_count: usize,
    pub authorized_variable_count: usize,
    pub delivered_variable_count: usize,
    pub credential_reference_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UsageExecutionDetails {
    pub summary: UsageExecutionSummary,
    pub arguments: Vec<String>,
    pub working_directory: String,
    pub environment_ids: Vec<String>,
    pub environment_revisions: Vec<u64>,
    pub credential_references: Vec<(String, u64, String)>,
    pub authorized_variable_count: usize,
    pub delivered_variable_count: usize,
    pub termination_reason: Option<String>,
    pub cleanup_outcome: Option<String>,
    pub process_id: Option<u32>,
    pub runner_process_id: u32,
    pub timeline: Vec<UsageEventOutput>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UsageStatistics {
    pub total_events: usize,
    pub total_executions: usize,
    /// Dimension associations for execution records plus independent
    /// non-execution events. Execution lifecycle events are represented by
    /// their execution record rather than counted repeatedly.
    pub by_project: Vec<(String, usize)>,
    pub by_environment: Vec<(String, usize)>,
    pub by_credential: Vec<(String, usize)>,
    /// Status counts for execution records plus independent non-execution events.
    pub by_status: Vec<(String, usize)>,
    pub first_event_at: Option<String>,
    pub last_event_at: Option<String>,
}

pub(crate) struct UsageService {
    credential: Arc<CredentialService>,
}

fn execution_summary(record: &ExecutionRecord) -> UsageExecutionSummary {
    UsageExecutionSummary {
        id: record.id.clone(),
        correlation_id: record.correlation_id.clone(),
        project_id: record.project_id.clone(),
        project_name: record.project_name.clone(),
        environment_names: record.environment_names.clone(),
        executable: record.executable.clone(),
        status: record.status.clone(),
        requested_at: record.requested_at.clone(),
        started_at: record.started_at.clone(),
        completed_at: record.completed_at.clone(),
        duration_ms: record.duration_ms,
        exit_code: record.exit_code,
        failure_classification: record.failure_classification.clone(),
        profile_id: record.profile_id.clone(),
        agent_id: record.agent_id.clone(),
        request_source: record.request_source.clone(),
        run_configuration_id: record.run_configuration_id.clone(),
        run_configuration_name: record.run_configuration_name.clone(),
        conflict_strategy: record.conflict_strategy.clone(),
        overridden_variable_count: record.overridden_variable_count,
        authorized_variable_count: record.authorized_variable_count,
        delivered_variable_count: record.delivered_variable_count,
        credential_reference_count: record.credential_references.len(),
    }
}

impl UsageService {
    pub(crate) fn new(credential: Arc<CredentialService>) -> Self {
        Self { credential }
    }

    /// Builds the Credentials dashboard from the authorized vault payload.
    /// Read-only: no event or execution is appended by analytics.
    pub(crate) fn credentials_dashboard(
        &self,
        vault_id: Option<&str>,
        request: &super::analytics::AnalyticsRequest,
    ) -> Result<super::analytics::CredentialsDashboard, CredentialError> {
        let now_ms = super::analytics::now_millis();
        self.credential.read_payload(vault_id, |payload| {
            super::analytics::credentials_dashboard(payload, request, now_ms)
        })
    }

    /// Builds the Projects dashboard from the authorized vault payload.
    pub(crate) fn projects_dashboard(
        &self,
        vault_id: Option<&str>,
        request: &super::analytics::AnalyticsRequest,
    ) -> Result<super::analytics::ProjectsDashboard, CredentialError> {
        let now_ms = super::analytics::now_millis();
        self.credential.read_payload(vault_id, |payload| {
            super::analytics::projects_dashboard(payload, request, now_ms)
        })
    }

    pub(crate) fn list_events(
        &self,
        request: &UsageListRequest,
    ) -> Result<UsageListPage, UsageError> {
        if request.limit == 0 || request.limit > 200 {
            return Err(CredentialError::Validation(
                "usage limit must be 1-200".into(),
            ));
        }
        self.credential
            .read_payload(request.vault_id.as_deref(), |payload| {
                let mut rows =
                    payload
                        .usage_events
                        .iter()
                        .filter(|event| {
                            request
                                .project_id
                                .as_deref()
                                .is_none_or(|value| event.project_id.as_deref() == Some(value))
                                && request.environment_id.as_deref().is_none_or(|value| {
                                    event.environment_id.as_deref() == Some(value)
                                })
                                && request.credential_id.as_deref().is_none_or(|value| {
                                    event.credential_id.as_deref() == Some(value)
                                })
                                && request.execution_id.as_deref().is_none_or(|value| {
                                    event.execution_id.as_deref() == Some(value)
                                })
                                && request
                                    .agent_id
                                    .as_deref()
                                    .is_none_or(|value| event.agent_id.as_deref() == Some(value))
                                && request
                                    .event_type
                                    .as_deref()
                                    .is_none_or(|value| event.event_type == value)
                                && request
                                    .since
                                    .as_deref()
                                    .is_none_or(|since| event.timestamp.as_str() >= since)
                                && request
                                    .until
                                    .as_deref()
                                    .is_none_or(|until| event.timestamp.as_str() <= until)
                        })
                        .collect::<Vec<_>>();
                rows.sort_by(|left, right| {
                    right
                        .timestamp
                        .cmp(&left.timestamp)
                        .then(right.id.cmp(&left.id))
                });
                if let Some(cursor) = request.cursor.as_deref() {
                    let Some(position) = rows.iter().position(|event| event.id == cursor) else {
                        return Err(CredentialError::Validation(
                            "usage cursor is invalid or expired".into(),
                        ));
                    };
                    rows.drain(..=position);
                }
                let next_cursor = rows.get(request.limit).map(|event| event.id.clone());
                let events = rows
                    .into_iter()
                    .take(request.limit)
                    .map(UsageEventOutput::from)
                    .collect();
                Ok(UsageListPage {
                    events,
                    next_cursor,
                })
            })
    }

    pub(crate) fn list_executions(
        &self,
        request: &UsageListRequest,
    ) -> Result<Vec<UsageExecutionSummary>, UsageError> {
        if request.limit == 0 || request.limit > 200 {
            return Err(CredentialError::Validation(
                "usage limit must be 1-200".into(),
            ));
        }
        self.credential
            .read_payload(request.vault_id.as_deref(), |payload| {
                let mut rows = payload
                    .executions
                    .iter()
                    .filter(|execution| {
                        request
                            .project_id
                            .as_deref()
                            .is_none_or(|value| execution.project_id == value)
                            && request.environment_id.as_deref().is_none_or(|value| {
                                execution.environment_ids.iter().any(|id| id == value)
                            })
                            && request.credential_id.as_deref().is_none_or(|value| {
                                execution
                                    .credential_references
                                    .iter()
                                    .any(|r| r.credential_id == value)
                            })
                            && request
                                .agent_id
                                .as_deref()
                                .is_none_or(|value| execution.agent_id.as_deref() == Some(value))
                            && request
                                .since
                                .as_deref()
                                .is_none_or(|since| execution.requested_at.as_str() >= since)
                            && request
                                .until
                                .as_deref()
                                .is_none_or(|until| execution.requested_at.as_str() <= until)
                    })
                    .collect::<Vec<_>>();
                rows.sort_by(|left, right| {
                    right
                        .requested_at
                        .cmp(&left.requested_at)
                        .then(right.id.cmp(&left.id))
                });
                Ok(rows
                    .into_iter()
                    .take(request.limit)
                    .map(execution_summary)
                    .collect())
            })
    }

    pub(crate) fn get_execution(
        &self,
        vault_id: Option<&str>,
        execution_id: &str,
    ) -> Result<UsageExecutionDetails, UsageError> {
        self.credential.read_payload(vault_id, |payload| {
            let execution = payload
                .executions
                .iter()
                .find(|execution| execution.id == execution_id)
                .ok_or(CredentialError::NotFound)?;
            let mut timeline = payload
                .usage_events
                .iter()
                .filter(|event| event.execution_id.as_deref() == Some(execution_id))
                .map(UsageEventOutput::from)
                .collect::<Vec<_>>();
            timeline.sort_by_key(|event| event.sequence);
            Ok(UsageExecutionDetails {
                summary: execution_summary(execution),
                arguments: execution.arguments.clone(),
                working_directory: execution.working_directory.clone(),
                environment_ids: execution.environment_ids.clone(),
                environment_revisions: execution.environment_revisions.clone(),
                credential_references: execution
                    .credential_references
                    .iter()
                    .map(|r| {
                        (
                            r.credential_id.clone(),
                            r.credential_revision,
                            r.field_key.clone(),
                        )
                    })
                    .collect(),
                authorized_variable_count: execution.authorized_variable_count,
                delivered_variable_count: execution.delivered_variable_count,
                termination_reason: execution.termination_reason.clone(),
                cleanup_outcome: execution.cleanup_outcome.clone(),
                process_id: execution.process_id,
                runner_process_id: execution.runner_process_id,
                timeline,
            })
        })
    }

    pub(crate) fn statistics(&self, vault_id: Option<&str>) -> Result<UsageStatistics, UsageError> {
        self.credential.read_payload(vault_id, |payload| {
            let mut by_project = std::collections::BTreeMap::new();
            let mut by_environment = std::collections::BTreeMap::new();
            let mut by_credential = std::collections::BTreeMap::new();
            let mut by_status = std::collections::BTreeMap::new();
            for execution in &payload.executions {
                *by_project
                    .entry(execution.project_id.clone())
                    .or_insert(0usize) += 1;
                for id in &execution.environment_ids {
                    *by_environment.entry(id.clone()).or_insert(0usize) += 1;
                }
                for reference in &execution.credential_references {
                    *by_credential
                        .entry(reference.credential_id.clone())
                        .or_insert(0usize) += 1;
                }
                *by_status.entry(execution.status.clone()).or_insert(0usize) += 1;
            }
            for event in payload
                .usage_events
                .iter()
                .filter(|event| event.execution_id.is_none())
            {
                if let Some(id) = &event.project_id {
                    *by_project.entry(id.clone()).or_insert(0usize) += 1;
                }
                if let Some(id) = &event.environment_id {
                    *by_environment.entry(id.clone()).or_insert(0usize) += 1;
                }
                if let Some(id) = &event.credential_id {
                    *by_credential.entry(id.clone()).or_insert(0usize) += 1;
                }
                *by_status.entry(event.status.clone()).or_insert(0usize) += 1;
            }
            Ok(UsageStatistics {
                total_events: payload.usage_events.len(),
                total_executions: payload.executions.len(),
                by_project: by_project.into_iter().collect(),
                by_environment: by_environment.into_iter().collect(),
                by_credential: by_credential.into_iter().collect(),
                by_status: by_status.into_iter().collect(),
                first_event_at: payload
                    .usage_events
                    .iter()
                    .map(|e| e.timestamp.as_str())
                    .min()
                    .map(str::to_owned),
                last_event_at: payload
                    .usage_events
                    .iter()
                    .map(|e| e.timestamp.as_str())
                    .max()
                    .map(str::to_owned),
            })
        })
    }

    /// Appends one already-redacted disclosure event for a successful
    /// authorized reveal or clipboard copy. Recording happens inside the
    /// shared credential/note services (not adapters), so Tauri, CLI, and TUI
    /// all record identically, and only after authorization succeeded. The
    /// event carries stable identifiers and schema field keys only, never a
    /// value. Callers treat this as best-effort observability, mirroring the
    /// execution lifecycle events: an authorized disclosure that already
    /// happened cannot be rolled back because observability storage lost a
    /// revision race.
    #[allow(dead_code)] // Public seam for future fail-closed disclosure audit decisions.
    #[allow(clippy::too_many_arguments)] // One explicit argument per recorded event dimension.
    pub(crate) fn record_disclosure_event(
        &self,
        vault_id: Option<&str>,
        event_type: &str,
        resource_type: &str,
        resource_id: String,
        credential_id: Option<String>,
        metadata: Option<Value>,
    ) -> Result<String, UsageError> {
        self.append_event(
            vault_id,
            event_type,
            resource_type,
            Some(resource_id),
            None,
            None,
            None,
            credential_id,
            "completed",
            metadata,
        )
    }

    /// Appends one already-redacted observability event and compacts oldest events
    /// deterministically. This is vault-mutation-based and returns revision conflicts
    /// rather than silently dropping observability records.
    #[allow(clippy::too_many_arguments)] // One explicit argument per recorded event dimension.
    pub(crate) fn append_event(
        &self,
        vault_id: Option<&str>,
        event_type: &str,
        resource_type: &str,
        resource_id: Option<String>,
        execution_id: Option<String>,
        project_id: Option<String>,
        environment_id: Option<String>,
        credential_id: Option<String>,
        status: &str,
        metadata: Option<Value>,
    ) -> Result<String, UsageError> {
        push_usage_event(
            &self.credential,
            vault_id,
            event_type,
            resource_type,
            resource_id,
            execution_id,
            project_id,
            environment_id,
            credential_id,
            status,
            metadata,
        )
    }
}

#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)] // Owned evidence must survive bounded conflict retries.
fn push_usage_event(
    credential: &CredentialService,
    vault_id: Option<&str>,
    event_type: &str,
    resource_type: &str,
    resource_id: Option<String>,
    execution_id: Option<String>,
    project_id: Option<String>,
    environment_id: Option<String>,
    credential_id: Option<String>,
    status: &str,
    metadata: Option<Value>,
) -> Result<String, UsageError> {
    mutate_observability(credential, vault_id, |payload, timestamp, crypto| {
        insert_usage_event_in_payload(
            payload,
            timestamp,
            crypto,
            event_type,
            resource_type,
            resource_id.clone(),
            execution_id.clone(),
            project_id.clone(),
            environment_id.clone(),
            credential_id.clone(),
            status,
            metadata.clone(),
        )
    })
}

#[allow(clippy::too_many_arguments)] // One explicit argument per recorded event dimension.
fn insert_usage_event_in_payload(
    payload: &mut StructuredVaultPayload,
    timestamp: &str,
    crypto: &dyn CryptoPrimitives,
    event_type: &str,
    resource_type: &str,
    resource_id: Option<String>,
    execution_id: Option<String>,
    project_id: Option<String>,
    environment_id: Option<String>,
    credential_id: Option<String>,
    status: &str,
    metadata: Option<Value>,
) -> Result<String, UsageError> {
    let bytes = crypto
        .random_bytes(16)
        .map_err(|_| CredentialError::Crypto)?;
    let mut raw = [0u8; 16];
    raw.copy_from_slice(bytes.expose_secret());
    let id = prefixed_uuid4_from_bytes("usage_", &raw);
    let sequence = execution_id.as_deref().map_or(1, |target| {
        let existing = payload
            .usage_events
            .iter()
            .filter(|event| event.execution_id.as_deref() == Some(target))
            .count();
        // Event validation rejects sequences beyond the per-execution cap.
        u32::try_from(existing).map_or(u32::MAX, |existing| existing.saturating_add(1))
    });
    payload.version = payload.version.max(5);
    let event = UsageEventRecord {
        id: id.clone(),
        execution_id,
        sequence,
        event_type: event_type.into(),
        resource_type: resource_type.into(),
        resource_id,
        project_id,
        environment_id,
        credential_id,
        vault_id: payload.vault_id.clone(),
        profile_id: None,
        agent_id: None,
        status: status.into(),
        timestamp: timestamp.into(),
        metadata,
    };
    // The retained events are kept in (timestamp, id) order and ids
    // are unique, so inserting at the exact position produces the
    // same total order as sorting the whole bounded vector after
    // every append.
    let position = payload.usage_events.partition_point(|existing| {
        (existing.timestamp.as_str(), existing.id.as_str())
            <= (event.timestamp.as_str(), event.id.as_str())
    });
    payload.usage_events.insert(position, event);
    // A payload written by an older build may not be ordered, so
    // repair it instead of assuming the insertion kept the
    // invariant.
    if !payload.usage_events.is_sorted_by(|left, right| {
        (left.timestamp.as_str(), left.id.as_str()) <= (right.timestamp.as_str(), right.id.as_str())
    }) {
        payload.usage_events.sort_by(|left, right| {
            left.timestamp
                .cmp(&right.timestamp)
                .then(left.id.cmp(&right.id))
        });
    }
    if payload.usage_events.len() > MAX_USAGE_EVENTS {
        let overflow = payload.usage_events.len() - MAX_USAGE_EVENTS;
        payload.usage_events.drain(..overflow);
    }
    Ok(id)
}

fn update_execution_in_payload(
    payload: &mut StructuredVaultPayload,
    execution_id: &str,
    mutate: &mut dyn FnMut(&mut ExecutionRecord),
) -> Result<(), UsageError> {
    payload.version = payload.version.max(5);
    let Some(existing) = payload
        .executions
        .iter_mut()
        .find(|execution| execution.id == execution_id)
    else {
        return Err(CredentialError::NotFound);
    };
    mutate(existing);
    existing.revision = existing
        .revision
        .checked_add(1)
        .ok_or(CredentialError::Conflict)?;
    Ok(())
}

fn upsert_execution_in_payload(
    payload: &mut StructuredVaultPayload,
    record: ExecutionRecord,
) -> Result<(), UsageError> {
    payload.version = payload.version.max(5);
    if let Some(existing) = payload
        .executions
        .iter_mut()
        .find(|execution| execution.id == record.id)
    {
        if existing.revision.checked_add(1) != Some(record.revision) {
            return Err(CredentialError::Conflict);
        }
        *existing = record;
    } else {
        if payload.executions.len() >= MAX_EXECUTION_RECORDS {
            payload
                .executions
                .sort_by(|left, right| left.requested_at.cmp(&right.requested_at));
            payload.executions.remove(0);
        }
        payload.executions.push(record);
    }
    Ok(())
}

impl UsageService {
    /// Mutates one execution inside the same vault revision transaction that
    /// commits it. Unlike a read-modify-write through two service calls, an
    /// unrelated concurrent vault mutation cannot make the supplied revision
    /// stale between read and write.
    pub(crate) fn update_execution(
        &self,
        vault_id: Option<&str>,
        execution_id: &str,
        mutate_record: impl FnMut(&mut ExecutionRecord),
    ) -> Result<(), UsageError> {
        let execution_id = execution_id.to_owned();
        let mut mutate_record = mutate_record;
        mutate_observability(
            &self.credential,
            vault_id,
            |payload, _timestamp, _crypto| {
                update_execution_in_payload(payload, &execution_id, &mut mutate_record)
            },
        )
    }

    /// Atomically mutates one execution and appends its lifecycle event in the
    /// same encrypted vault mutation. Either both records commit or neither does.
    #[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)] // Owned evidence must survive bounded conflict retries.
    pub(crate) fn update_execution_lifecycle_with_event(
        &self,
        vault_id: Option<&str>,
        execution_id: &str,
        project_id: &str,
        event_type: &str,
        status: &str,
        metadata: Option<Value>,
        mutate_record: impl FnMut(&mut ExecutionRecord),
    ) -> Result<String, UsageError> {
        let execution_id = execution_id.to_owned();
        let project_id = project_id.to_owned();
        let mut mutate_record = mutate_record;
        mutate_observability(&self.credential, vault_id, |payload, timestamp, crypto| {
            update_execution_in_payload(payload, &execution_id, &mut mutate_record)?;
            insert_usage_event_in_payload(
                payload,
                timestamp,
                crypto,
                event_type,
                "execution",
                Some(execution_id.clone()),
                Some(execution_id.clone()),
                Some(project_id.clone()),
                None,
                None,
                status,
                metadata.clone(),
            )
        })
    }

    /// Atomically inserts or updates one execution record and its first timeline
    /// event in the same encrypted vault mutation. Either both records commit
    /// or neither does.
    #[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)] // Owned evidence must survive bounded conflict retries.
    pub(crate) fn upsert_execution_with_event(
        &self,
        vault_id: Option<&str>,
        record: ExecutionRecord,
        event_type: &str,
        resource_type: &str,
        resource_id: Option<String>,
        execution_id: Option<String>,
        project_id: Option<String>,
        environment_id: Option<String>,
        credential_id: Option<String>,
        status: &str,
        metadata: Option<Value>,
    ) -> Result<String, UsageError> {
        mutate_observability(&self.credential, vault_id, |payload, timestamp, crypto| {
            upsert_execution_in_payload(payload, record.clone())?;
            insert_usage_event_in_payload(
                payload,
                timestamp,
                crypto,
                event_type,
                resource_type,
                resource_id.clone(),
                execution_id.clone(),
                project_id.clone(),
                environment_id.clone(),
                credential_id.clone(),
                status,
                metadata.clone(),
            )
        })
    }
}

impl CredentialService {
    /// Best-effort recording of one successful authorized disclosure. Uses
    /// the same append path as execution observability events; failures are
    /// ignored by design (see `UsageService::record_disclosure_event`).
    pub(crate) fn record_disclosure_best_effort(
        &self,
        vault_id: Option<&str>,
        event_type: &str,
        resource_type: &str,
        resource_id: &str,
        credential_id: Option<&str>,
        field_key: Option<&str>,
    ) {
        let metadata = field_key.map(|key| serde_json::json!({ "fieldKey": key }));
        let _ = push_usage_event(
            self,
            vault_id,
            event_type,
            resource_type,
            Some(resource_id.to_owned()),
            None,
            None,
            None,
            credential_id.map(str::to_owned),
            "completed",
            metadata,
        );
    }
}
