//! Dynamic environment service over one atomic encrypted vault mutation boundary.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::modules::activity::model::{
    ExecutionCredentialReference, ExecutionRecord, UsageEventRecord,
};
use crate::modules::credential::domain::{CredentialError, ReauthenticationPolicy, RevealPolicy};
use crate::modules::credential::legacy::{
    LegacyFieldDefinition, LegacyGroup, LegacyItem, LegacyStoredFieldValue, StructuredVaultPayload,
};
use crate::modules::credential::service::{
    CredentialService, reveal_value_public, revealed_to_clipboard_text,
};
use crate::modules::project::model::{
    EnvironmentRecord, EnvironmentRevisionRecord, EnvironmentValueSourceRecord,
    EnvironmentVariableRecord, MAX_ENVIRONMENTS_PER_PROJECT, MAX_VARIABLES_PER_ENVIRONMENT,
    normalize_name, valid_display_name, valid_environment_variable_name, valid_optional_text,
};
use crate::modules::project::{ProjectError, ProjectService, project_index};
use crate::shared::identifiers::prefixed_uuid4_from_bytes;

pub(crate) type EnvironmentError = ProjectError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvironmentSummary {
    pub id: String,
    pub project_id: String,
    pub vault_id: String,
    pub name: String,
    pub description: Option<String>,
    pub working_directory: Option<String>,
    pub variable_count: usize,
    pub sensitive_count: usize,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
    pub is_default: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvironmentVariableDetails {
    pub id: String,
    pub name: String,
    pub source_kind: String,
    pub credential_id: Option<String>,
    pub field_key: Option<String>,
    pub sensitive: bool,
    pub description: Option<String>,
    pub required: bool,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
    pub empty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvironmentDetails {
    pub summary: EnvironmentSummary,
    pub variables: Vec<EnvironmentVariableDetails>,
    pub revision_history: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvironmentMutationReceipt {
    pub project_id: String,
    pub environment_id: String,
    pub environment_revision: u64,
    pub vault_revision: u64,
}

/// Immutable vault records an environment mutation may inspect without
/// cloning the complete decrypted payload.
struct EnvironmentMutationContext<'a> {
    vault_id: &'a str,
    items: &'a [LegacyItem],
    groups: &'a [LegacyGroup],
    executions: &'a [ExecutionRecord],
    usage_events: &'a [UsageEventRecord],
}

#[derive(Debug, Clone)]
pub(crate) enum EnvironmentVariableSourceInput {
    Direct {
        value: Zeroizing<String>,
    },
    CredentialReference {
        credential_id: String,
        field_key: String,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct EnvironmentVariableInput {
    pub name: String,
    pub source: EnvironmentVariableSourceInput,
    pub sensitive: bool,
    pub description: Option<String>,
    pub required: bool,
}

/// Hard bound on one atomic batch add. The per-environment cap (1000) still
/// applies on top of this request-size bound.
pub(crate) const MAX_BATCH_VARIABLES: usize = 200;

#[derive(Debug, Clone, Default)]
pub(crate) struct EnvironmentVariableUpdate {
    pub rename: Option<String>,
    pub source: Option<EnvironmentVariableSourceInput>,
    pub sensitive: Option<bool>,
    #[allow(clippy::option_option)] // Some(None) clears the description; None leaves it unchanged.
    pub description: Option<Option<String>>,
    pub required: Option<bool>,
}

pub(crate) struct ResolvedEnvironmentVariable {
    pub name: String,
    pub value: Zeroizing<String>,
    pub sensitive: bool,
    pub credential_id: Option<String>,
    pub credential_revision: Option<u64>,
    pub field_key: Option<String>,
}

impl std::fmt::Debug for ResolvedEnvironmentVariable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedEnvironmentVariable")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .field("sensitive", &self.sensitive)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvironmentComparison {
    pub left_environment_id: String,
    pub right_environment_id: String,
    pub entries: Vec<EnvironmentComparisonEntry>,
    pub differences: usize,
    pub generated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvironmentComparisonEntry {
    pub variable_name: String,
    pub state: String,
    pub value_changed: bool,
    pub sensitivity_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvironmentValidationIssue {
    pub variable_name: Option<String>,
    pub code: String,
    pub message: String,
    pub severity: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvironmentValidationReport {
    pub environment_id: String,
    pub valid: bool,
    pub issues: Vec<EnvironmentValidationIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DotenvImportVariablePreview {
    pub name: String,
    pub action: String,
    pub conflict: bool,
    pub sensitive: bool,
    /// Metadata only: whether the parsed value is empty. The value itself is never previewed.
    pub empty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DotenvImportPreview {
    pub valid: bool,
    pub errors: Vec<String>,
    pub variables: Vec<DotenvImportVariablePreview>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DotenvConflictStrategy {
    Reject,
    Skip,
    Replace,
}

/// How managed execution merges several environments when two of them define
/// the same variable name. `Reject` is the historical fail-closed behavior;
/// `LastWins` lets later environments in the requested order override earlier
/// ones and reports how many definitions were overridden.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ExecutionConflictStrategy {
    #[default]
    Reject,
    LastWins,
}

impl ExecutionConflictStrategy {
    #[must_use]
    pub(crate) fn from_wire(value: &str) -> Option<Self> {
        match value {
            "reject" => Some(Self::Reject),
            "lastWins" => Some(Self::LastWins),
            _ => None,
        }
    }

    #[must_use]
    pub(crate) fn as_wire(self) -> &'static str {
        match self {
            Self::Reject => "reject",
            Self::LastWins => "lastWins",
        }
    }
}

/// Secret-free resolution outcome beside the variables themselves.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AuthorizedResolution {
    pub overridden_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DotenvImportReceipt {
    pub mutation: EnvironmentMutationReceipt,
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
}

pub(crate) struct EnvironmentService {
    projects: Arc<ProjectService>,
}

fn invalid(message: &'static str) -> CredentialError {
    CredentialError::Validation(message.into())
}

fn variable_details(variable: &EnvironmentVariableRecord) -> EnvironmentVariableDetails {
    let (source_kind, credential_id, field_key, empty) = match &variable.source {
        EnvironmentValueSourceRecord::Direct { value } => {
            ("direct".into(), None, None, value.is_empty())
        }
        EnvironmentValueSourceRecord::CredentialReference {
            credential_id,
            field_key,
        } => (
            "credentialReference".into(),
            Some(credential_id.clone()),
            Some(field_key.clone()),
            false,
        ),
    };
    EnvironmentVariableDetails {
        id: variable.id.clone(),
        name: variable.name.clone(),
        source_kind,
        credential_id,
        field_key,
        sensitive: variable.sensitive,
        description: variable.description.clone(),
        required: variable.required,
        revision: variable.revision,
        created_at: variable.created_at.clone(),
        updated_at: variable.updated_at.clone(),
        empty,
    }
}

fn validate_variable_input(
    existing: &EnvironmentRecord,
    input_name: &str,
    replacing_id: Option<&str>,
) -> Result<(), CredentialError> {
    if !valid_environment_variable_name(input_name) {
        return Err(invalid(
            "environment variable name must be a portable environment identifier",
        ));
    }
    let lower = input_name.to_ascii_lowercase();
    if existing.variables.iter().any(|variable| {
        Some(variable.id.as_str()) != replacing_id && variable.name.to_ascii_lowercase() == lower
    }) {
        return Err(invalid(
            "environment variable already exists (names are case-insensitively unique)",
        ));
    }
    Ok(())
}

fn source_to_record(
    source: EnvironmentVariableSourceInput,
) -> Result<EnvironmentValueSourceRecord, CredentialError> {
    match source {
        EnvironmentVariableSourceInput::Direct { value } => {
            if value.len() > crate::modules::project::model::MAX_ENV_VALUE_BYTES
                || value.contains('\0')
            {
                return Err(invalid("environment value exceeds bounds or contains NUL"));
            }
            Ok(EnvironmentValueSourceRecord::Direct {
                value: value.to_string(),
            })
        }
        EnvironmentVariableSourceInput::CredentialReference {
            credential_id,
            field_key,
        } => {
            crate::modules::credential::domain::validate_field_key(&field_key)
                .map_err(|_| invalid("credential reference field key is invalid"))?;
            Ok(EnvironmentValueSourceRecord::CredentialReference {
                credential_id,
                field_key,
            })
        }
    }
}

fn credential_reference_exists(
    payload: &StructuredVaultPayload,
    credential_id: &str,
    field_key: &str,
) -> bool {
    find_credential_field(payload, credential_id, field_key).is_some()
}

fn credential_reference_exists_in(
    items: &[LegacyItem],
    groups: &[LegacyGroup],
    credential_id: &str,
    field_key: &str,
) -> bool {
    find_credential_field_in(items, groups, credential_id, field_key).is_some()
}

fn find_credential_field<'a>(
    payload: &'a StructuredVaultPayload,
    credential_id: &str,
    field_key: &str,
) -> Option<(
    &'a LegacyItem,
    &'a LegacyFieldDefinition,
    &'a LegacyStoredFieldValue,
)> {
    find_credential_field_in(&payload.items, &payload.groups, credential_id, field_key)
}

fn credential_reveal_error(
    definition: &LegacyFieldDefinition,
    confirmed: bool,
) -> Result<Option<CredentialError>, CredentialError> {
    let reveal =
        RevealPolicy::from_wire(&definition.reveal_policy).ok_or(CredentialError::Malformed)?;
    let reauth = ReauthenticationPolicy::from_wire(&definition.reauthentication_policy)
        .ok_or(CredentialError::Malformed)?;
    if reveal == RevealPolicy::Never || reauth == ReauthenticationPolicy::Always {
        return Ok(Some(CredentialError::AuthorizationDenied));
    }
    if reveal == RevealPolicy::Confirm && !confirmed {
        return Ok(Some(CredentialError::ConfirmationRequired));
    }
    Ok(None)
}

fn find_credential_field_in<'a>(
    items: &'a [LegacyItem],
    groups: &'a [LegacyGroup],
    credential_id: &str,
    field_key: &str,
) -> Option<(
    &'a LegacyItem,
    &'a LegacyFieldDefinition,
    &'a LegacyStoredFieldValue,
)> {
    let item = items
        .iter()
        .find(|item| item.id == credential_id && item.deleted_at.is_none())?;
    let group = groups.iter().find(|group| group.id == item.group_id)?;
    if let Some(definition) = group
        .template
        .fields
        .iter()
        .find(|definition| definition.stable_key == field_key)
    {
        let value = item
            .template_values
            .iter()
            .find(|value| value.stable_key == field_key)?;
        return Some((item, definition, value));
    }
    let position = item
        .item_fields
        .iter()
        .position(|definition| definition.stable_key == field_key)?;
    let definition = &item.item_fields[position];
    let value = item
        .item_values
        .iter()
        .find(|value| value.stable_key == field_key)?;
    Some((item, definition, value))
}

fn secret_value_as_string(
    definition: &LegacyFieldDefinition,
    value: &LegacyStoredFieldValue,
) -> Result<Zeroizing<String>, CredentialError> {
    let revealed = reveal_value_public(definition, &value.value)?;
    let text = revealed_to_clipboard_text(&revealed);
    Ok(Zeroizing::new(text.expose_secret().to_owned()))
}

fn initial_history(revision: u64, timestamp: &str, action: &str) -> Vec<EnvironmentRevisionRecord> {
    vec![EnvironmentRevisionRecord {
        revision,
        timestamp: timestamp.into(),
        action: action.into(),
        variable_name: None,
    }]
}

fn touch_environment(
    environment: &mut EnvironmentRecord,
    timestamp: &str,
    action: &str,
    variable_name: Option<String>,
) -> Result<u64, CredentialError> {
    environment.revision = environment
        .revision
        .checked_add(1)
        .ok_or(CredentialError::Conflict)?;
    environment.updated_at = timestamp.into();
    environment.history.push(EnvironmentRevisionRecord {
        revision: environment.revision,
        timestamp: timestamp.into(),
        action: action.into(),
        variable_name,
    });
    if environment.history.len() > crate::modules::project::model::MAX_ENVIRONMENT_HISTORY {
        let overflow =
            environment.history.len() - crate::modules::project::model::MAX_ENVIRONMENT_HISTORY;
        environment.history.drain(..overflow);
    }
    Ok(environment.revision)
}

impl EnvironmentService {
    pub(crate) fn new(projects: Arc<ProjectService>) -> Self {
        Self { projects }
    }

    fn credential(&self) -> Arc<CredentialService> {
        self.projects.credential_service()
    }

    pub(crate) fn index_in_project(
        project: &crate::modules::project::model::ProjectRecord,
        reference: &str,
    ) -> Result<usize, CredentialError> {
        if reference.is_empty() || reference.len() > 128 || reference.chars().any(char::is_control)
        {
            return Err(invalid("environment reference is outside bounds"));
        }
        if let Some(index) = project
            .environments
            .iter()
            .position(|environment| environment.id == reference)
        {
            return Ok(index);
        }
        let normalized = normalize_name(reference);
        let matches = project
            .environments
            .iter()
            .enumerate()
            .filter(|(_, environment)| environment.normalized_name == normalized)
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        match matches.len() {
            0 => Err(CredentialError::NotFound),
            1 => Ok(matches[0]),
            _ => Err(CredentialError::Ambiguous),
        }
    }

    pub(crate) fn summary_from_record(environment: &EnvironmentRecord) -> EnvironmentSummary {
        EnvironmentSummary {
            id: environment.id.clone(),
            project_id: environment.project_id.clone(),
            vault_id: environment.vault_id.clone(),
            name: environment.name.clone(),
            description: environment.description.clone(),
            working_directory: environment.working_directory.clone(),
            variable_count: environment.variables.len(),
            sensitive_count: environment
                .variables
                .iter()
                .filter(|variable| variable.sensitive)
                .count(),
            revision: environment.revision,
            created_at: environment.created_at.clone(),
            updated_at: environment.updated_at.clone(),
            is_default: false,
        }
    }

    fn mutate_environment<T>(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        environment_reference: Option<&str>,
        operation: impl FnOnce(
            &mut crate::modules::project::model::ProjectRecord,
            Option<usize>,
            &str,
            &dyn crate::security::crypto::CryptoPrimitives,
            &EnvironmentMutationContext<'_>,
            &mut Vec<crate::modules::project::model::RunConfigurationRecord>,
        ) -> Result<T, CredentialError>,
    ) -> Result<(T, u64), CredentialError> {
        self.credential()
            .mutate(vault_id, |payload, timestamp, crypto| {
                let project_index = project_index(payload, project_reference)?;
                let context = EnvironmentMutationContext {
                    vault_id: &payload.vault_id,
                    items: &payload.items,
                    groups: &payload.groups,
                    executions: &payload.executions,
                    usage_events: &payload.usage_events,
                };
                let project = &mut payload.projects[project_index];
                let environment_index = match environment_reference {
                    Some(reference) => Some(Self::index_in_project(project, reference)?),
                    None => None,
                };
                operation(
                    project,
                    environment_index,
                    timestamp,
                    crypto,
                    &context,
                    &mut payload.run_configurations,
                )
            })
    }

    pub(crate) fn create(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        name: &str,
        description: Option<String>,
        working_directory: Option<String>,
    ) -> Result<EnvironmentMutationReceipt, EnvironmentError> {
        if !valid_display_name(name, 128) || !valid_optional_text(description.as_deref(), 1_024) {
            return Err(invalid("environment name or description is invalid"));
        }
        let working_directory = match working_directory {
            None => None,
            Some(segment) => Some(
                crate::modules::project::model::normalize_working_directory_segment(&segment)
                    .ok_or_else(|| invalid("environment working directory segment is invalid"))?,
            ),
        };
        let normalized = normalize_name(name);
        let ((project_id, environment_id, revision), vault_revision) = self.mutate_environment(
            vault_id,
            project_reference,
            None,
            |project, _index, timestamp, crypto, context, _run_configurations| {
                if project.environments.len() >= MAX_ENVIRONMENTS_PER_PROJECT {
                    return Err(invalid("environment count exceeds the per-project bound"));
                }
                if project
                    .environments
                    .iter()
                    .any(|environment| environment.normalized_name == normalized)
                {
                    return Err(CredentialError::DuplicateName);
                }
                let bytes = crypto
                    .random_bytes(16)
                    .map_err(|_| CredentialError::Crypto)?;
                let mut raw = [0u8; 16];
                raw.copy_from_slice(bytes.expose_secret());
                let id = prefixed_uuid4_from_bytes("env_", &raw);
                project.environments.push(EnvironmentRecord {
                    id: id.clone(),
                    project_id: project.id.clone(),
                    vault_id: context.vault_id.to_owned(),
                    name: name.into(),
                    normalized_name: normalized.clone(),
                    description,
                    working_directory,
                    variables: Vec::new(),
                    history: initial_history(0, timestamp, "created"),
                    revision: 0,
                    created_at: timestamp.into(),
                    updated_at: timestamp.into(),
                });
                if project.environments.len() == 1 {
                    project.default_environment_id = Some(id.clone());
                }
                project.revision = project
                    .revision
                    .checked_add(1)
                    .ok_or(CredentialError::Conflict)?;
                project.updated_at = timestamp.into();
                Ok((project.id.clone(), id, 0))
            },
        )?;
        Ok(EnvironmentMutationReceipt {
            project_id,
            environment_id,
            environment_revision: revision,
            vault_revision,
        })
    }

    pub(crate) fn list(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
    ) -> Result<Vec<EnvironmentSummary>, EnvironmentError> {
        self.credential().read_payload(vault_id, |payload| {
            let project = &payload.projects[project_index(payload, project_reference)?];
            let mut rows = project
                .environments
                .iter()
                .map(|environment| {
                    let mut summary = Self::summary_from_record(environment);
                    summary.is_default =
                        project.default_environment_id.as_deref() == Some(environment.id.as_str());
                    summary
                })
                .collect::<Vec<_>>();
            rows.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(rows)
        })
    }

    pub(crate) fn get(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        reference: &str,
    ) -> Result<EnvironmentDetails, EnvironmentError> {
        self.credential().read_payload(vault_id, |payload| {
            let project = &payload.projects[project_index(payload, project_reference)?];
            let environment = &project.environments[Self::index_in_project(project, reference)?];
            let mut summary = Self::summary_from_record(environment);
            summary.is_default =
                project.default_environment_id.as_deref() == Some(environment.id.as_str());
            Ok(EnvironmentDetails {
                summary,
                variables: environment.variables.iter().map(variable_details).collect(),
                revision_history: environment
                    .history
                    .iter()
                    .map(|entry| {
                        format!(
                            "revision {} {} at {}{}",
                            entry.revision,
                            entry.action,
                            entry.timestamp,
                            entry
                                .variable_name
                                .as_deref()
                                .map_or(String::new(), |name| format!(" for {name}"))
                        )
                    })
                    .collect(),
            })
        })
    }

    pub(crate) fn remove(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        reference: &str,
        confirmation_name: &str,
    ) -> Result<EnvironmentMutationReceipt, EnvironmentError> {
        let ((project_id, environment_id, revision), vault_revision) =
            self.mutate_environment(
                vault_id,
                project_reference,
                Some(reference),
                |project, index, timestamp, _crypto, context, run_configurations| {
                    let index = index.ok_or(CredentialError::Internal)?;
                    let environment = &project.environments[index];
                    if environment.name != confirmation_name {
                        return Err(CredentialError::ConfirmationRequired);
                    }
                    // Run configurations reference environments by name;
                    // refuse removal while any configuration still selects
                    // this environment instead of orphaning the reference.
                    if run_configurations.iter().any(|configuration| {
                        configuration.project_id == project.id
                            && configuration
                                .environments
                                .iter()
                                .any(|name| normalize_name(name) == environment.normalized_name)
                    }) {
                        return Err(CredentialError::Validation(
                            "environment is referenced by one or more run configurations; remove or update those configurations first"
                                .into(),
                        ));
                    }
                    let environment_id = environment.id.clone();
                    if context.executions.iter().any(|execution| {
                        execution
                            .environment_ids
                            .iter()
                            .any(|id| id == &environment_id)
                    }) || context.usage_events.iter().any(|event| {
                        event.environment_id.as_deref() == Some(environment_id.as_str())
                    }) {
                        return Err(CredentialError::Conflict);
                    }
                    let revision = environment.revision;
                    let was_default =
                        project.default_environment_id.as_deref() == Some(environment_id.as_str());
                    project.environments.remove(index);
                    if was_default {
                        project.default_environment_id = project
                            .environments
                            .first()
                            .map(|candidate| candidate.id.clone());
                    }
                    project.revision = project
                        .revision
                        .checked_add(1)
                        .ok_or(CredentialError::Conflict)?;
                    project.updated_at = timestamp.into();
                    Ok((project.id.clone(), environment_id, revision))
                },
            )?;
        Ok(EnvironmentMutationReceipt {
            project_id,
            environment_id,
            environment_revision: revision,
            vault_revision,
        })
    }

    #[allow(clippy::option_option)] // Some(None) clears the description; None leaves it unchanged.
    #[allow(clippy::too_many_arguments)] // Metadata patch keeps one explicit parameter per field.
    pub(crate) fn update_metadata(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        reference: &str,
        expected_revision: u64,
        name: Option<&str>,
        description: Option<Option<String>>,
        working_directory: Option<Option<String>>,
    ) -> Result<EnvironmentMutationReceipt, EnvironmentError> {
        let ((project_id, environment_id, revision), vault_revision) = self.mutate_environment(
            vault_id,
            project_reference,
            Some(reference),
            |project, index, timestamp, _crypto, _context, run_configurations| {
                let index = index.ok_or(CredentialError::Internal)?;
                if project.environments[index].revision != expected_revision {
                    return Err(CredentialError::Conflict);
                }
                let mut changed = false;
                if let Some(name) = name {
                    if !valid_display_name(name, 128) {
                        return Err(invalid("environment name is invalid"));
                    }
                    let normalized = normalize_name(name);
                    if project
                        .environments
                        .iter()
                        .enumerate()
                        .any(|(other, environment)| {
                            other != index && environment.normalized_name == normalized
                        })
                    {
                        return Err(CredentialError::DuplicateName);
                    }
                    // Run configurations reference this environment by name;
                    // cascade the rename inside the same transaction so no
                    // configuration is orphaned by the new name.
                    let previous_normalized = project.environments[index].normalized_name.clone();
                    if previous_normalized != normalized {
                        for configuration in run_configurations
                            .iter_mut()
                            .filter(|configuration| configuration.project_id == project.id)
                        {
                            let mut touched = false;
                            for selected in &mut configuration.environments {
                                if normalize_name(selected) == previous_normalized {
                                    name.clone_into(selected);
                                    touched = true;
                                }
                            }
                            if touched {
                                configuration.revision = configuration
                                    .revision
                                    .checked_add(1)
                                    .ok_or(CredentialError::Conflict)?;
                                timestamp.clone_into(&mut configuration.updated_at);
                            }
                        }
                    }
                    project.environments[index].name = name.into();
                    project.environments[index].normalized_name = normalized;
                    changed = true;
                }
                if let Some(description) = description {
                    if !valid_optional_text(description.as_deref(), 1_024) {
                        return Err(invalid("environment description is invalid"));
                    }
                    project.environments[index].description = description;
                    changed = true;
                }
                if let Some(working_directory) = working_directory {
                    let normalized = match working_directory.as_deref() {
                        None => None,
                        Some(segment) => Some(
                            crate::modules::project::model::normalize_working_directory_segment(
                                segment,
                            )
                            .ok_or_else(|| {
                                invalid("environment working directory segment is invalid")
                            })?,
                        ),
                    };
                    if project.environments[index].working_directory != normalized {
                        project.environments[index].working_directory = normalized;
                        changed = true;
                    }
                }
                if changed {
                    let _ = touch_environment(
                        &mut project.environments[index],
                        timestamp,
                        "metadata-updated",
                        None,
                    )?;
                    project.revision = project
                        .revision
                        .checked_add(1)
                        .ok_or(CredentialError::Conflict)?;
                    project.updated_at = timestamp.into();
                }
                let id = project.environments[index].id.clone();
                let revision = project.environments[index].revision;
                Ok((project.id.clone(), id, revision))
            },
        )?;
        Ok(EnvironmentMutationReceipt {
            project_id,
            environment_id,
            environment_revision: revision,
            vault_revision,
        })
    }

    pub(crate) fn clone_environment(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        reference: &str,
        new_name: &str,
    ) -> Result<EnvironmentMutationReceipt, EnvironmentError> {
        if !valid_display_name(new_name, 128) {
            return Err(invalid("environment name is invalid"));
        }
        let normalized = normalize_name(new_name);
        let ((project_id, environment_id, revision), vault_revision) = self.mutate_environment(
            vault_id,
            project_reference,
            Some(reference),
            |project, index, timestamp, crypto, _context, _run_configurations| {
                if project.environments.len() >= MAX_ENVIRONMENTS_PER_PROJECT {
                    return Err(invalid("environment count exceeds the per-project bound"));
                }
                if project
                    .environments
                    .iter()
                    .any(|environment| environment.normalized_name == normalized)
                {
                    return Err(CredentialError::DuplicateName);
                }
                let source = project.environments[index.ok_or(CredentialError::Internal)?].clone();
                let fresh = |prefix: &str| -> Result<String, CredentialError> {
                    let bytes = crypto
                        .random_bytes(16)
                        .map_err(|_| CredentialError::Crypto)?;
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(bytes.expose_secret());
                    Ok(prefixed_uuid4_from_bytes(prefix, &raw))
                };
                let mut clone = source;
                clone.id = fresh("env_")?;
                clone.name = new_name.into();
                normalized.clone_into(&mut clone.normalized_name);
                clone.revision = 0;
                clone.created_at = timestamp.into();
                clone.updated_at = timestamp.into();
                clone.history = initial_history(0, timestamp, "cloned");
                for variable in &mut clone.variables {
                    variable.id = fresh("envvar_")?;
                    variable.revision = 0;
                    variable.created_at = timestamp.into();
                    variable.updated_at = timestamp.into();
                }
                let id = clone.id.clone();
                project.environments.push(clone);
                project.revision = project
                    .revision
                    .checked_add(1)
                    .ok_or(CredentialError::Conflict)?;
                project.updated_at = timestamp.into();
                Ok((project.id.clone(), id, 0))
            },
        )?;
        Ok(EnvironmentMutationReceipt {
            project_id,
            environment_id,
            environment_revision: revision,
            vault_revision,
        })
    }

    pub(crate) fn add_variable(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        environment_reference: &str,
        input: EnvironmentVariableInput,
    ) -> Result<EnvironmentMutationReceipt, EnvironmentError> {
        let source = source_to_record(input.source)?;
        let ((project_id, environment_id, revision), vault_revision) = self.mutate_environment(
            vault_id,
            project_reference,
            Some(environment_reference),
            |project, index, timestamp, crypto, context, _run_configurations| {
                let index = index.ok_or(CredentialError::Internal)?;
                let environment = &mut project.environments[index];
                if environment.variables.len() >= MAX_VARIABLES_PER_ENVIRONMENT {
                    return Err(invalid("environment variable count exceeds the bound"));
                }
                validate_variable_input(environment, &input.name, None)?;
                if let EnvironmentValueSourceRecord::CredentialReference {
                    credential_id,
                    field_key,
                } = &source
                    && !credential_reference_exists_in(
                        context.items,
                        context.groups,
                        credential_id.as_str(),
                        field_key.as_str(),
                    )
                {
                    return Err(CredentialError::NotFound);
                }
                if !valid_optional_text(input.description.as_deref(), 512) {
                    return Err(invalid("variable description is invalid"));
                }
                let bytes = crypto
                    .random_bytes(16)
                    .map_err(|_| CredentialError::Crypto)?;
                let mut raw = [0u8; 16];
                raw.copy_from_slice(bytes.expose_secret());
                environment.variables.push(EnvironmentVariableRecord {
                    id: prefixed_uuid4_from_bytes("envvar_", &raw),
                    name: input.name.clone(),
                    source,
                    sensitive: input.sensitive,
                    description: input.description.clone(),
                    required: input.required,
                    revision: 0,
                    created_at: timestamp.into(),
                    updated_at: timestamp.into(),
                });
                let _ = touch_environment(environment, timestamp, "updated", None)?;
                project.revision = project
                    .revision
                    .checked_add(1)
                    .ok_or(CredentialError::Conflict)?;
                project.updated_at = timestamp.into();
                Ok((
                    project.id.clone(),
                    environment.id.clone(),
                    environment.revision,
                ))
            },
        )?;
        Ok(EnvironmentMutationReceipt {
            project_id,
            environment_id,
            environment_revision: revision,
            vault_revision,
        })
    }

    /// Atomically adds every input inside one encrypted vault transaction:
    /// either the whole batch lands or none of it does. All name, bounds,
    /// description, and credential-reference validation runs against live
    /// vault state inside the transaction (including duplicates within the
    /// batch itself), so a failure changes nothing.
    pub(crate) fn add_variables(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        environment_reference: &str,
        inputs: Vec<EnvironmentVariableInput>,
    ) -> Result<EnvironmentMutationReceipt, EnvironmentError> {
        if inputs.is_empty() || inputs.len() > MAX_BATCH_VARIABLES {
            return Err(invalid("batch must contain between 1 and 200 variables"));
        }
        // Validate every source up front (bounds, field-key shape); the
        // transaction then re-checks names/references against live state.
        let records = inputs
            .into_iter()
            .map(|input| {
                let record = source_to_record(input.source.clone())?;
                Ok::<(EnvironmentVariableInput, EnvironmentValueSourceRecord), CredentialError>((
                    input, record,
                ))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let ((project_id, environment_id, revision), vault_revision) = self.mutate_environment(
            vault_id,
            project_reference,
            Some(environment_reference),
            |project, index, timestamp, crypto, context, _run_configurations| {
                let index = index.ok_or(CredentialError::Internal)?;
                let environment = &mut project.environments[index];
                if environment.variables.len() + records.len() > MAX_VARIABLES_PER_ENVIRONMENT {
                    return Err(invalid("environment variable count exceeds the bound"));
                }
                for (input, source) in &records {
                    validate_variable_input(environment, &input.name, None)?;
                    if let EnvironmentValueSourceRecord::CredentialReference {
                        credential_id,
                        field_key,
                    } = source
                        && !credential_reference_exists_in(
                            context.items,
                            context.groups,
                            credential_id.as_str(),
                            field_key.as_str(),
                        )
                    {
                        return Err(CredentialError::NotFound);
                    }
                    if !valid_optional_text(input.description.as_deref(), 512) {
                        return Err(invalid("variable description is invalid"));
                    }
                    let bytes = crypto
                        .random_bytes(16)
                        .map_err(|_| CredentialError::Crypto)?;
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(bytes.expose_secret());
                    environment.variables.push(EnvironmentVariableRecord {
                        id: prefixed_uuid4_from_bytes("envvar_", &raw),
                        name: input.name.clone(),
                        source: source.clone(),
                        sensitive: input.sensitive,
                        description: input.description.clone(),
                        required: input.required,
                        revision: 0,
                        created_at: timestamp.into(),
                        updated_at: timestamp.into(),
                    });
                }
                let _ = touch_environment(environment, timestamp, "updated", None)?;
                project.revision = project
                    .revision
                    .checked_add(1)
                    .ok_or(CredentialError::Conflict)?;
                project.updated_at = timestamp.into();
                Ok((
                    project.id.clone(),
                    environment.id.clone(),
                    environment.revision,
                ))
            },
        )?;
        Ok(EnvironmentMutationReceipt {
            project_id,
            environment_id,
            environment_revision: revision,
            vault_revision,
        })
    }

    #[allow(clippy::needless_pass_by_value)] // Patch struct is consumed field by field; callers build it inline.
    pub(crate) fn update_variable(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        environment_reference: &str,
        variable_name: &str,
        update: EnvironmentVariableUpdate,
    ) -> Result<EnvironmentMutationReceipt, EnvironmentError> {
        // Same bounds/ref-shape validation as add: direct values capped at
        // 1 MiB with no NUL, reference field keys validated — never trusted
        // to payload re-validation alone.
        let new_source = update
            .source
            .as_ref()
            .map(|source| source_to_record(source.clone()))
            .transpose()?;
        let ((project_id, environment_id, revision), vault_revision) = self.mutate_environment(
            vault_id,
            project_reference,
            Some(environment_reference),
            |project, index, timestamp, _crypto, context, _run_configurations| {
                let environment_index = index.ok_or(CredentialError::Internal)?;
                let environment = &mut project.environments[environment_index];
                let lower = variable_name.to_ascii_lowercase();
                let variable_index = environment
                    .variables
                    .iter()
                    .position(|variable| variable.name.to_ascii_lowercase() == lower)
                    .ok_or(CredentialError::NotFound)?;
                let variable_id = environment.variables[variable_index].id.clone();
                if let Some(rename) = &update.rename {
                    validate_variable_input(environment, rename, Some(&variable_id))?;
                    rename.clone_into(&mut environment.variables[variable_index].name);
                }
                if let Some(source) = new_source.clone() {
                    if let EnvironmentValueSourceRecord::CredentialReference {
                        credential_id,
                        field_key,
                    } = &source
                        && !credential_reference_exists_in(
                            context.items,
                            context.groups,
                            credential_id.as_str(),
                            field_key.as_str(),
                        )
                    {
                        return Err(CredentialError::NotFound);
                    }
                    environment.variables[variable_index].source = source;
                }
                if let Some(sensitive) = update.sensitive {
                    environment.variables[variable_index].sensitive = sensitive;
                }
                if let Some(description) = update.description.clone() {
                    if !valid_optional_text(description.as_deref(), 512) {
                        return Err(invalid("variable description is invalid"));
                    }
                    environment.variables[variable_index].description = description;
                }
                if let Some(required) = update.required {
                    environment.variables[variable_index].required = required;
                }
                environment.variables[variable_index].revision = environment.variables
                    [variable_index]
                    .revision
                    .checked_add(1)
                    .ok_or(CredentialError::Conflict)?;
                environment.variables[variable_index].updated_at = timestamp.into();
                let _ = touch_environment(environment, timestamp, "updated", None)?;
                project.revision = project
                    .revision
                    .checked_add(1)
                    .ok_or(CredentialError::Conflict)?;
                project.updated_at = timestamp.into();
                Ok((
                    project.id.clone(),
                    environment.id.clone(),
                    environment.revision,
                ))
            },
        )?;
        Ok(EnvironmentMutationReceipt {
            project_id,
            environment_id,
            environment_revision: revision,
            vault_revision,
        })
    }

    pub(crate) fn remove_variable(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        environment_reference: &str,
        variable_name: &str,
        confirmation_name: Option<&str>,
    ) -> Result<EnvironmentMutationReceipt, EnvironmentError> {
        if confirmation_name.is_some_and(|confirmation| confirmation != variable_name) {
            return Err(CredentialError::ConfirmationRequired);
        }
        let ((project_id, environment_id, revision), vault_revision) = self.mutate_environment(
            vault_id,
            project_reference,
            Some(environment_reference),
            |project, index, timestamp, _crypto, _context, _run_configurations| {
                let environment =
                    &mut project.environments[index.ok_or(CredentialError::Internal)?];
                let lower = variable_name.to_ascii_lowercase();
                let variable_index = environment
                    .variables
                    .iter()
                    .position(|variable| variable.name.to_ascii_lowercase() == lower)
                    .ok_or(CredentialError::NotFound)?;
                environment.variables.remove(variable_index);
                let _ = touch_environment(environment, timestamp, "updated", None)?;
                project.revision = project
                    .revision
                    .checked_add(1)
                    .ok_or(CredentialError::Conflict)?;
                project.updated_at = timestamp.into();
                Ok((
                    project.id.clone(),
                    environment.id.clone(),
                    environment.revision,
                ))
            },
        )?;
        Ok(EnvironmentMutationReceipt {
            project_id,
            environment_id,
            environment_revision: revision,
            vault_revision,
        })
    }

    pub(crate) fn validate(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        reference: &str,
        strict: bool,
    ) -> Result<EnvironmentValidationReport, EnvironmentError> {
        self.credential().read_payload(vault_id, |payload| {
            let project = &payload.projects[project_index(payload, project_reference)?];
            let environment = &project.environments[Self::index_in_project(project, reference)?];
            let mut issues = Vec::new();
            let mut names = BTreeSet::new();
            for variable in &environment.variables {
                if !valid_environment_variable_name(&variable.name) || !names.insert(variable.name.to_ascii_lowercase()) {
                    issues.push(EnvironmentValidationIssue { variable_name: Some(variable.name.clone()), code: "invalid-or-duplicate-name".into(), message: "variable name is invalid or duplicates another variable".into(), severity: "error".into() });
                }
                match &variable.source {
                    EnvironmentValueSourceRecord::Direct { value } if strict && value.is_empty() && variable.required => {
                        issues.push(EnvironmentValidationIssue { variable_name: Some(variable.name.clone()), code: "required-empty".into(), message: "required direct value is empty".into(), severity: "error".into() });
                    }
                    EnvironmentValueSourceRecord::CredentialReference { credential_id, field_key } => {
                        if !credential_reference_exists(payload, credential_id.as_str(), field_key.as_str()) {
                            issues.push(EnvironmentValidationIssue { variable_name: Some(variable.name.clone()), code: "missing-credential-reference".into(), message: "referenced credential or field is missing, deleted, or malformed".into(), severity: "error".into() });
                        }
                    }
                    EnvironmentValueSourceRecord::Direct { .. } => {}
                }
            }
            Ok(EnvironmentValidationReport { environment_id: environment.id.clone(), valid: !issues.iter().any(|issue| issue.severity == "error"), issues })
        })
    }

    pub(crate) fn compare(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        left_reference: &str,
        right_reference: &str,
    ) -> Result<EnvironmentComparison, EnvironmentError> {
        self.credential().read_payload(vault_id, |payload| {
            let project = &payload.projects[project_index(payload, project_reference)?];
            let left = &project.environments[Self::index_in_project(project, left_reference)?];
            let right = &project.environments[Self::index_in_project(project, right_reference)?];
            let names = left
                .variables
                .iter()
                .chain(&right.variables)
                .map(|v| v.name.to_ascii_lowercase())
                .collect::<BTreeSet<_>>();
            let mut entries = Vec::new();
            for lower in names {
                let left_variable = left
                    .variables
                    .iter()
                    .find(|v| v.name.to_ascii_lowercase() == lower);
                let right_variable = right
                    .variables
                    .iter()
                    .find(|v| v.name.to_ascii_lowercase() == lower);
                let display = left_variable
                    .or(right_variable)
                    .map(|v| v.name.clone())
                    .unwrap_or(lower.clone());
                let (state, value_changed, sensitivity_changed) =
                    match (left_variable, right_variable) {
                        (Some(l), Some(r)) => {
                            let direct_equal = match (&l.source, &r.source) {
                                (
                                    EnvironmentValueSourceRecord::Direct { value: a },
                                    EnvironmentValueSourceRecord::Direct { value: b },
                                ) => a == b,
                                (
                                    EnvironmentValueSourceRecord::CredentialReference {
                                        credential_id: a,
                                        field_key: af,
                                    },
                                    EnvironmentValueSourceRecord::CredentialReference {
                                        credential_id: b,
                                        field_key: bf,
                                    },
                                ) => a == b && af == bf,
                                _ => false,
                            };
                            (
                                if direct_equal && l.sensitive == r.sensitive {
                                    "same"
                                } else {
                                    "changed"
                                },
                                !direct_equal,
                                l.sensitive != r.sensitive,
                            )
                        }
                        (Some(_), None) => ("left-only", true, false),
                        (None, Some(_)) => ("right-only", true, false),
                        (None, None) => unreachable!(),
                    };
                entries.push(EnvironmentComparisonEntry {
                    variable_name: display,
                    state: state.into(),
                    value_changed,
                    sensitivity_changed,
                });
            }
            let differences = entries.iter().filter(|entry| entry.state != "same").count();
            let generated_at =
                crate::shared::time::format_canonical_timestamp(std::time::SystemTime::now())
                    .ok_or(CredentialError::Internal)?;
            Ok(EnvironmentComparison {
                left_environment_id: left.id.clone(),
                right_environment_id: right.id.clone(),
                entries,
                differences,
                generated_at,
            })
        })
    }

    pub(crate) fn preview_dotenv_import(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        environment_reference: &str,
        input: &[u8],
    ) -> Result<DotenvImportPreview, EnvironmentError> {
        let parsed = match super::dotenv::parse_dotenv(input) {
            Ok(parsed) => parsed,
            Err(error) => {
                return Ok(DotenvImportPreview {
                    valid: false,
                    errors: vec![error.to_string()],
                    variables: Vec::new(),
                });
            }
        };
        self.credential().read_payload(vault_id, |payload| {
            let project = &payload.projects[project_index(payload, project_reference)?];
            let environment =
                &project.environments[Self::index_in_project(project, environment_reference)?];
            let variables = parsed
                .keys()
                .map(|name| {
                    let conflict = environment
                        .variables
                        .iter()
                        .any(|v| v.name.eq_ignore_ascii_case(name));
                    DotenvImportVariablePreview {
                        name: name.clone(),
                        action: if conflict {
                            "conflict".into()
                        } else {
                            "add".into()
                        },
                        conflict,
                        sensitive: true,
                        empty: parsed.get(name).is_some_and(String::is_empty),
                    }
                })
                .collect();
            Ok(DotenvImportPreview {
                valid: true,
                errors: Vec::new(),
                variables,
            })
        })
    }

    pub(crate) fn import_dotenv(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        environment_reference: &str,
        input: &[u8],
        strategy: DotenvConflictStrategy,
    ) -> Result<DotenvImportReceipt, EnvironmentError> {
        let parsed = super::dotenv::parse_dotenv(input)
            .map_err(|_error| invalid("dotenv file is malformed or unsafe"))?;
        self.import_parsed_dotenv(
            vault_id,
            project_reference,
            environment_reference,
            &parsed,
            strategy,
            None,
        )
    }

    /// Selective import: `selected` names (case-insensitive) exactly what the
    /// user chose in the preview. Names that no longer exist in the file are
    /// ignored — a selection cannot invent values. Conflicts among selected
    /// names still follow `strategy`; unselected conflicts never abort.
    pub(crate) fn import_dotenv_selected(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        environment_reference: &str,
        input: &[u8],
        strategy: DotenvConflictStrategy,
        selected: Vec<String>,
    ) -> Result<DotenvImportReceipt, EnvironmentError> {
        if selected.is_empty() || selected.len() > MAX_VARIABLES_PER_ENVIRONMENT {
            return Err(invalid(
                "select at least one variable to import (up to 1000)",
            ));
        }
        let parsed = super::dotenv::parse_dotenv(input)
            .map_err(|_error| invalid("dotenv file is malformed or unsafe"))?;
        let selected_count = selected.len();
        let selected_lower: BTreeSet<String> = selected
            .into_iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        if selected_lower.len() != selected_count {
            return Err(invalid("duplicate names in import selection"));
        }
        self.import_parsed_dotenv(
            vault_id,
            project_reference,
            environment_reference,
            &parsed,
            strategy,
            Some(selected_lower),
        )
    }

    #[allow(clippy::needless_pass_by_value)] // Copy conflict strategy; callers pass it by value.
    fn import_parsed_dotenv(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        environment_reference: &str,
        parsed: &BTreeMap<String, String>,
        strategy: DotenvConflictStrategy,
        selected: Option<BTreeSet<String>>,
    ) -> Result<DotenvImportReceipt, EnvironmentError> {
        let mut added = 0usize;
        let mut updated = 0usize;
        let mut skipped = 0usize;
        let ((project_id, environment_id, revision), vault_revision) = self.mutate_environment(
            vault_id,
            project_reference,
            Some(environment_reference),
            |project, index, timestamp, crypto, _context, _run_configurations| {
                let environment =
                    &mut project.environments[index.ok_or(CredentialError::Internal)?];
                for (name, value) in parsed {
                    if let Some(selection) = &selected
                        && !selection.contains(&name.to_ascii_lowercase())
                    {
                        continue;
                    }
                    let existing = environment
                        .variables
                        .iter()
                        .position(|variable| variable.name.eq_ignore_ascii_case(name));
                    match (existing, strategy) {
                        (Some(_), DotenvConflictStrategy::Reject) => {
                            return Err(CredentialError::Conflict);
                        }
                        (Some(_position), DotenvConflictStrategy::Skip) => {
                            skipped += 1;
                        }
                        (Some(position), DotenvConflictStrategy::Replace) => {
                            environment.variables[position].source =
                                EnvironmentValueSourceRecord::Direct {
                                    value: value.clone(),
                                };
                            environment.variables[position].sensitive = true;
                            environment.variables[position].revision = environment.variables
                                [position]
                                .revision
                                .checked_add(1)
                                .ok_or(CredentialError::Conflict)?;
                            environment.variables[position].updated_at = timestamp.into();
                            updated += 1;
                        }
                        (None, _) => {
                            if environment.variables.len() >= MAX_VARIABLES_PER_ENVIRONMENT {
                                return Err(invalid(
                                    "environment variable count exceeds the bound",
                                ));
                            }
                            let bytes = crypto
                                .random_bytes(16)
                                .map_err(|_| CredentialError::Crypto)?;
                            let mut raw = [0u8; 16];
                            raw.copy_from_slice(bytes.expose_secret());
                            environment.variables.push(EnvironmentVariableRecord {
                                id: prefixed_uuid4_from_bytes("envvar_", &raw),
                                name: name.clone(),
                                source: EnvironmentValueSourceRecord::Direct {
                                    value: value.clone(),
                                },
                                sensitive: true,
                                description: None,
                                required: false,
                                revision: 0,
                                created_at: timestamp.into(),
                                updated_at: timestamp.into(),
                            });
                            added += 1;
                        }
                    }
                }
                let _ = touch_environment(environment, timestamp, "updated", None)?;
                project.revision = project
                    .revision
                    .checked_add(1)
                    .ok_or(CredentialError::Conflict)?;
                project.updated_at = timestamp.into();
                Ok((
                    project.id.clone(),
                    environment.id.clone(),
                    environment.revision,
                ))
            },
        )?;
        Ok(DotenvImportReceipt {
            mutation: EnvironmentMutationReceipt {
                project_id,
                environment_id,
                environment_revision: revision,
                vault_revision,
            },
            added,
            updated,
            skipped,
        })
    }

    /// Secret-free credential-reference evidence for a resolution that stopped
    /// at an authorization boundary. This mirrors the merge and reveal-policy
    /// order of `resolve_authorized` without decrypting any value. References
    /// after the first blocking credential are intentionally absent because the
    /// real resolver never reached them.
    pub(crate) fn credential_references_until_authorization_boundary(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        environment_references: &[String],
        confirmed: bool,
        conflict_strategy: ExecutionConflictStrategy,
    ) -> Result<Vec<ExecutionCredentialReference>, EnvironmentError> {
        if environment_references.is_empty() || environment_references.len() > 8 {
            return Err(invalid("one to eight environments may be merged"));
        }
        self.credential().read_payload(vault_id, |payload| {
            let project = &payload.projects[project_index(payload, project_reference)?];
            let mut output = BTreeMap::<String, Option<ExecutionCredentialReference>>::new();
            'environments: for environment_reference in environment_references {
                let environment =
                    &project.environments[Self::index_in_project(project, environment_reference)?];
                for variable in &environment.variables {
                    let lower = variable.name.to_ascii_lowercase();
                    if output.contains_key(&lower)
                        && conflict_strategy == ExecutionConflictStrategy::Reject
                    {
                        return Err(CredentialError::Conflict);
                    }
                    let reference = match &variable.source {
                        EnvironmentValueSourceRecord::Direct { .. } => None,
                        EnvironmentValueSourceRecord::CredentialReference {
                            credential_id,
                            field_key,
                        } => {
                            let (item, definition, _) = find_credential_field(
                                payload,
                                credential_id.as_str(),
                                field_key.as_str(),
                            )
                            .ok_or(CredentialError::NotFound)?;
                            let reference = ExecutionCredentialReference {
                                credential_id: credential_id.clone(),
                                credential_revision: item.revision,
                                field_key: field_key.clone(),
                            };
                            if credential_reveal_error(definition, confirmed)?.is_some() {
                                output.insert(lower, Some(reference));
                                break 'environments;
                            }
                            Some(reference)
                        }
                    };
                    output.insert(lower, reference);
                }
            }
            let mut references = output.into_values().flatten().collect::<Vec<_>>();
            references.sort_by(|a, b| {
                a.credential_id
                    .cmp(&b.credential_id)
                    .then(a.field_key.cmp(&b.field_key))
            });
            references
                .dedup_by(|a, b| a.credential_id == b.credential_id && a.field_key == b.field_key);
            Ok(references)
        })
    }

    #[allow(clippy::too_many_arguments)] // Explicit resolution inputs stay one-per-field for auditability.
    pub(crate) fn resolve_authorized(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        environment_references: &[String],
        confirmed: bool,
        conflict_strategy: ExecutionConflictStrategy,
    ) -> Result<(Vec<ResolvedEnvironmentVariable>, AuthorizedResolution), EnvironmentError> {
        if environment_references.is_empty() || environment_references.len() > 8 {
            return Err(invalid("one to eight environments may be merged"));
        }
        self.credential().read_payload(vault_id, |payload| {
            let project = &payload.projects[project_index(payload, project_reference)?];
            let mut output = BTreeMap::<String, ResolvedEnvironmentVariable>::new();
            let mut overridden_count = 0usize;
            for environment_reference in environment_references {
                let environment =
                    &project.environments[Self::index_in_project(project, environment_reference)?];
                for variable in &environment.variables {
                    let lower = variable.name.to_ascii_lowercase();
                    if output.contains_key(&lower) {
                        match conflict_strategy {
                            ExecutionConflictStrategy::Reject => {
                                return Err(CredentialError::Conflict);
                            }
                            ExecutionConflictStrategy::LastWins => {
                                overridden_count = overridden_count.saturating_add(1);
                            }
                        }
                    }
                    let (value, credential_id, credential_revision, field_key) = match &variable
                        .source
                    {
                        EnvironmentValueSourceRecord::Direct { value } => {
                            (Zeroizing::new(value.clone()), None, None, None)
                        }
                        EnvironmentValueSourceRecord::CredentialReference {
                            credential_id,
                            field_key,
                        } => {
                            let (item, definition, stored) = find_credential_field(
                                payload,
                                credential_id.as_str(),
                                field_key.as_str(),
                            )
                            .ok_or(CredentialError::NotFound)?;
                            if let Some(error) = credential_reveal_error(definition, confirmed)? {
                                return Err(error);
                            }
                            (
                                secret_value_as_string(definition, stored)?,
                                Some(credential_id.clone()),
                                Some(item.revision),
                                Some(field_key.clone()),
                            )
                        }
                    };
                    // LastWins: the later definition replaces the earlier one
                    // wholesale (value, source, and owning environment).
                    output.insert(
                        lower,
                        ResolvedEnvironmentVariable {
                            name: variable.name.clone(),
                            value,
                            sensitive: variable.sensitive,
                            credential_id,
                            credential_revision,
                            field_key,
                        },
                    );
                }
            }
            Ok((
                output.into_values().collect(),
                AuthorizedResolution { overridden_count },
            ))
        })
    }
}
