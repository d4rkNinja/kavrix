//! Reusable run-configuration lifecycle over the authenticated vault
//! mutation boundary. Configurations are children of one project; every
//! mutation is one encrypted transaction with expected-revision checks.

use std::sync::Arc;

use crate::modules::credential::domain::CredentialError;
use crate::modules::credential::legacy::StructuredVaultPayload;
use crate::modules::credential::service::CredentialService;
use crate::modules::project::model::{
    MAX_RUN_CONFIG_ARGUMENT_BYTES, MAX_RUN_CONFIG_ARGUMENTS, MAX_RUN_CONFIGURATIONS_PER_PROJECT,
    MAX_TIMEOUT_MS, RunConfigurationRecord, normalize_name, normalize_working_directory_segment,
    valid_display_name, valid_optional_text,
};
use crate::modules::project::service::{ProjectError, project_index};
use crate::shared::identifiers::prefixed_uuid4_from_bytes;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunConfigurationSummary {
    pub id: String,
    pub project_id: String,
    pub vault_id: String,
    pub name: String,
    pub description: Option<String>,
    pub executable: String,
    pub arguments: Vec<String>,
    pub working_directory: Option<String>,
    pub environments: Vec<String>,
    pub timeout_ms: Option<u64>,
    pub conflict_strategy: Option<String>,
    pub is_default: bool,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunConfigurationMutationReceipt {
    pub project_id: String,
    pub run_configuration_id: String,
    pub run_configuration_revision: u64,
    pub vault_revision: u64,
}

/// Patch for one run configuration. `None` leaves a field unchanged;
/// `Some(None)` clears an optional field.
#[derive(Debug, Clone, Default)]
pub(crate) struct RunConfigurationPatch {
    pub name: Option<String>,
    #[allow(clippy::option_option)] // Some(None) clears; None leaves unchanged.
    pub description: Option<Option<String>>,
    pub executable: Option<String>,
    pub arguments: Option<Vec<String>>,
    #[allow(clippy::option_option)]
    pub working_directory: Option<Option<String>>,
    pub environments: Option<Vec<String>>,
    #[allow(clippy::option_option)]
    pub timeout_ms: Option<Option<u64>>,
    #[allow(clippy::option_option)]
    pub conflict_strategy: Option<Option<String>>,
    pub is_default: Option<bool>,
}

pub(crate) struct RunConfigurationService {
    credential: Arc<CredentialService>,
}

fn invalid(message: &'static str) -> CredentialError {
    CredentialError::Validation(message.into())
}

fn summary(record: &RunConfigurationRecord) -> RunConfigurationSummary {
    RunConfigurationSummary {
        id: record.id.clone(),
        project_id: record.project_id.clone(),
        vault_id: record.vault_id.clone(),
        name: record.name.clone(),
        description: record.description.clone(),
        executable: record.executable.clone(),
        arguments: record.arguments.clone(),
        working_directory: record.working_directory.clone(),
        environments: record.environments.clone(),
        timeout_ms: record.timeout_ms,
        conflict_strategy: record.conflict_strategy.clone(),
        is_default: record.is_default,
        revision: record.revision,
        created_at: record.created_at.clone(),
        updated_at: record.updated_at.clone(),
    }
}

fn validate_environments(
    payload: &StructuredVaultPayload,
    project_index: usize,
    environments: &[String],
) -> Result<Vec<String>, CredentialError> {
    if environments.is_empty() || environments.len() > 8 {
        return Err(invalid("one to eight environments may be selected"));
    }
    let project = &payload.projects[project_index];
    let mut seen = std::collections::BTreeSet::new();
    let mut names = Vec::with_capacity(environments.len());
    for name in environments {
        if !valid_display_name(name, 128) {
            return Err(invalid("run configuration environment name is invalid"));
        }
        let normalized = normalize_name(name);
        if !seen.insert(normalized.clone()) {
            return Err(invalid("run configuration environments must be unique"));
        }
        let Some(environment) = project
            .environments
            .iter()
            .find(|environment| environment.normalized_name == normalized)
        else {
            return Err(CredentialError::NotFound);
        };
        names.push(environment.name.clone());
    }
    Ok(names)
}

fn validate_arguments(arguments: &[String]) -> Result<(), CredentialError> {
    if arguments.len() > MAX_RUN_CONFIG_ARGUMENTS
        || arguments.iter().any(|arg| {
            arg.len() > MAX_RUN_CONFIG_ARGUMENT_BYTES || arg.chars().any(char::is_control)
        })
    {
        return Err(invalid("run configuration arguments are outside bounds"));
    }
    Ok(())
}

fn validate_executable(executable: &str) -> Result<(), CredentialError> {
    if executable.is_empty()
        || executable.len() > MAX_RUN_CONFIG_ARGUMENT_BYTES
        || executable.chars().any(char::is_control)
    {
        return Err(invalid("run configuration executable is outside bounds"));
    }
    if cfg!(windows)
        && std::path::Path::new(executable)
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| {
                extension.eq_ignore_ascii_case("cmd") || extension.eq_ignore_ascii_case("bat")
            })
    {
        return Err(invalid(
            "Windows command scripts cannot be spawned shell-free",
        ));
    }
    Ok(())
}

fn validate_strategy(strategy: Option<&str>) -> Result<(), CredentialError> {
    if strategy.is_some_and(|value| !matches!(value, "reject" | "lastWins")) {
        return Err(invalid("run configuration conflict strategy is invalid"));
    }
    Ok(())
}

fn normalize_segment(segment: Option<&str>) -> Result<Option<String>, CredentialError> {
    match segment {
        None => Ok(None),
        Some(raw) => normalize_working_directory_segment(raw)
            .map(Some)
            .ok_or_else(|| invalid("working directory segment is invalid")),
    }
}

fn mutation_receipt(result: ((String, String, u64), u64)) -> RunConfigurationMutationReceipt {
    let ((project_id, run_configuration_id, run_configuration_revision), vault_revision) = result;
    RunConfigurationMutationReceipt {
        project_id,
        run_configuration_id,
        run_configuration_revision,
        vault_revision,
    }
}

fn finalize_configuration_update(
    payload: &mut StructuredVaultPayload,
    record: &mut RunConfigurationRecord,
    project_id: &str,
    timestamp: &str,
    changed: bool,
) -> Result<(), CredentialError> {
    if !changed {
        return Ok(());
    }
    record.revision = record
        .revision
        .checked_add(1)
        .ok_or(CredentialError::Conflict)?;
    timestamp.clone_into(&mut record.updated_at);
    if record.is_default {
        for configuration in &mut payload.run_configurations {
            if configuration.project_id == project_id
                && configuration.id != record.id
                && configuration.is_default
            {
                configuration.is_default = false;
                configuration.revision = configuration
                    .revision
                    .checked_add(1)
                    .ok_or(CredentialError::Conflict)?;
                timestamp.clone_into(&mut configuration.updated_at);
            }
        }
    }
    payload.version = payload.version.max(5);
    Ok(())
}

impl RunConfigurationService {
    pub(crate) fn new(credential: Arc<CredentialService>) -> Self {
        Self { credential }
    }

    pub(crate) fn list(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
    ) -> Result<Vec<RunConfigurationSummary>, ProjectError> {
        self.credential.read_payload(vault_id, |payload| {
            let project = &payload.projects[project_index(payload, project_reference)?];
            let mut rows = payload
                .run_configurations
                .iter()
                .filter(|configuration| configuration.project_id == project.id)
                .map(summary)
                .collect::<Vec<_>>();
            rows.sort_by(|left, right| left.name.cmp(&right.name));
            Ok(rows)
        })
    }

    /// Reads one configuration by stable ID or exact name.
    pub(crate) fn get(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        configuration_reference: &str,
    ) -> Result<RunConfigurationSummary, ProjectError> {
        self.credential.read_payload(vault_id, |payload| {
            let project = &payload.projects[project_index(payload, project_reference)?];
            let index = Self::configuration_index(payload, &project.id, configuration_reference)?;
            Ok(summary(&payload.run_configurations[index]))
        })
    }

    #[allow(clippy::too_many_arguments)] // Creation fields stay one-per-parameter for auditability.
    pub(crate) fn create(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        name: &str,
        description: Option<String>,
        executable: &str,
        arguments: &[String],
        working_directory: Option<&str>,
        environments: &[String],
        timeout_ms: Option<u64>,
        conflict_strategy: Option<String>,
        is_default: bool,
    ) -> Result<RunConfigurationMutationReceipt, ProjectError> {
        if !valid_display_name(name, 128) || !valid_optional_text(description.as_deref(), 1_024) {
            return Err(invalid("run configuration name or description is invalid"));
        }
        validate_executable(executable)?;
        validate_arguments(arguments)?;
        validate_strategy(conflict_strategy.as_deref())?;
        if timeout_ms.is_some_and(|timeout| timeout > MAX_TIMEOUT_MS) {
            return Err(invalid("run configuration timeout exceeds the bound"));
        }
        let working_directory = normalize_segment(working_directory)?;
        let normalized = normalize_name(name);
        let ((project_id, config_id, revision), vault_revision) =
            self.credential
                .mutate(vault_id, |payload, timestamp, crypto| {
                    let index = project_index(payload, project_reference)?;
                    let project_id = payload.projects[index].id.clone();
                    let count = payload
                        .run_configurations
                        .iter()
                        .filter(|configuration| configuration.project_id == project_id)
                        .count();
                    if count >= MAX_RUN_CONFIGURATIONS_PER_PROJECT {
                        return Err(invalid(
                            "run configuration count exceeds the per-project bound",
                        ));
                    }
                    if payload.run_configurations.iter().any(|configuration| {
                        configuration.project_id == project_id
                            && configuration.normalized_name == normalized
                    }) {
                        return Err(CredentialError::DuplicateName);
                    }
                    let environments = validate_environments(payload, index, environments)?;
                    let bytes = crypto
                        .random_bytes(16)
                        .map_err(|_| CredentialError::Crypto)?;
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(bytes.expose_secret());
                    let id = prefixed_uuid4_from_bytes("runconfig_", &raw);
                    if is_default {
                        for configuration in &mut payload.run_configurations {
                            if configuration.project_id == project_id && configuration.is_default {
                                configuration.is_default = false;
                                configuration.revision = configuration
                                    .revision
                                    .checked_add(1)
                                    .ok_or(CredentialError::Conflict)?;
                                timestamp.clone_into(&mut configuration.updated_at);
                            }
                        }
                    }
                    payload.version = payload.version.max(5);
                    payload.run_configurations.push(RunConfigurationRecord {
                        id: id.clone(),
                        project_id: project_id.clone(),
                        vault_id: payload.vault_id.clone(),
                        name: name.to_owned(),
                        normalized_name: normalized.clone(),
                        description,
                        executable: executable.to_owned(),
                        arguments: arguments.to_vec(),
                        working_directory,
                        environments,
                        timeout_ms,
                        conflict_strategy,
                        is_default,
                        revision: 0,
                        created_at: timestamp.to_owned(),
                        updated_at: timestamp.to_owned(),
                    });
                    Ok((project_id, id, 0))
                })?;
        Ok(RunConfigurationMutationReceipt {
            project_id,
            run_configuration_id: config_id,
            run_configuration_revision: revision,
            vault_revision,
        })
    }

    fn configuration_index(
        payload: &StructuredVaultPayload,
        project_id: &str,
        reference: &str,
    ) -> Result<usize, CredentialError> {
        if reference.is_empty() || reference.len() > 256 || reference.chars().any(char::is_control)
        {
            return Err(invalid("run configuration reference is outside bounds"));
        }
        if let Some(index) = payload.run_configurations.iter().position(|configuration| {
            configuration.project_id == project_id && configuration.id == reference
        }) {
            return Ok(index);
        }
        let normalized = normalize_name(reference);
        let matches = payload
            .run_configurations
            .iter()
            .enumerate()
            .filter(|(_, configuration)| {
                configuration.project_id == project_id
                    && configuration.normalized_name == normalized
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        match matches.len() {
            0 => Err(CredentialError::NotFound),
            1 => Ok(matches[0]),
            _ => Err(CredentialError::Ambiguous),
        }
    }

    #[allow(clippy::too_many_arguments)] // Explicit patch inputs stay one-per-field for auditability.
    pub(crate) fn update(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        configuration_reference: &str,
        expected_revision: u64,
        patch: RunConfigurationPatch,
    ) -> Result<RunConfigurationMutationReceipt, ProjectError> {
        let RunConfigurationPatch {
            name,
            description,
            executable,
            arguments,
            working_directory,
            environments,
            timeout_ms,
            conflict_strategy,
            is_default,
        } = patch;
        let result = self
            .credential
            .mutate(vault_id, |payload, timestamp, _crypto| {
                let project_idx = project_index(payload, project_reference)?;
                let project_id = payload.projects[project_idx].id.clone();
                let index =
                    Self::configuration_index(payload, &project_id, configuration_reference)?;
                let mut record = payload.run_configurations[index].clone();
                if record.revision != expected_revision {
                    return Err(CredentialError::Conflict);
                }
                let mut changed = false;
                if let Some(name) = name {
                    if !valid_display_name(&name, 128) {
                        return Err(invalid("run configuration name is invalid"));
                    }
                    let normalized = normalize_name(&name);
                    if payload.run_configurations.iter().any(|candidate| {
                        candidate.project_id == project_id
                            && candidate.id != record.id
                            && candidate.normalized_name == normalized
                    }) {
                        return Err(CredentialError::DuplicateName);
                    }
                    record.name.clone_from(&name);
                    record.normalized_name = normalized;
                    changed = true;
                }
                if let Some(description) = description {
                    if !valid_optional_text(description.as_deref(), 1_024) {
                        return Err(invalid("run configuration description is invalid"));
                    }
                    record.description = description;
                    changed = true;
                }
                if let Some(executable) = executable {
                    validate_executable(&executable)?;
                    record.executable = executable;
                    changed = true;
                }
                if let Some(arguments) = arguments {
                    validate_arguments(&arguments)?;
                    record.arguments = arguments;
                    changed = true;
                }
                if let Some(working_directory) = working_directory {
                    record.working_directory = normalize_segment(working_directory.as_deref())?;
                    changed = true;
                }
                if let Some(environments) = environments {
                    record.environments =
                        validate_environments(payload, project_idx, &environments)?;
                    changed = true;
                }
                if let Some(timeout_ms) = timeout_ms {
                    if timeout_ms.is_some_and(|timeout| timeout > MAX_TIMEOUT_MS) {
                        return Err(invalid("run configuration timeout exceeds the bound"));
                    }
                    record.timeout_ms = timeout_ms;
                    changed = true;
                }
                if let Some(strategy_value) = conflict_strategy {
                    validate_strategy(strategy_value.as_deref())?;
                    record.conflict_strategy = strategy_value;
                    changed = true;
                }
                if let Some(flag) = is_default
                    && flag != record.is_default
                {
                    record.is_default = flag;
                    changed = true;
                }
                finalize_configuration_update(
                    payload,
                    &mut record,
                    &project_id,
                    timestamp,
                    changed,
                )?;
                let revision = record.revision;
                let id = record.id.clone();
                payload.run_configurations[index] = record;
                Ok((project_id, id, revision))
            })?;
        Ok(mutation_receipt(result))
    }

    pub(crate) fn duplicate(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        configuration_reference: &str,
        new_name: &str,
    ) -> Result<RunConfigurationMutationReceipt, ProjectError> {
        if !valid_display_name(new_name, 128) {
            return Err(invalid("run configuration name is invalid"));
        }
        let normalized = normalize_name(new_name);
        let ((project_id, config_id, revision), vault_revision) =
            self.credential
                .mutate(vault_id, |payload, timestamp, crypto| {
                    let project_idx = project_index(payload, project_reference)?;
                    let project_id = payload.projects[project_idx].id.clone();
                    let source_index =
                        Self::configuration_index(payload, &project_id, configuration_reference)?;
                    let count = payload
                        .run_configurations
                        .iter()
                        .filter(|configuration| configuration.project_id == project_id)
                        .count();
                    if count >= MAX_RUN_CONFIGURATIONS_PER_PROJECT {
                        return Err(invalid(
                            "run configuration count exceeds the per-project bound",
                        ));
                    }
                    if payload.run_configurations.iter().any(|configuration| {
                        configuration.project_id == project_id
                            && configuration.normalized_name == normalized
                    }) {
                        return Err(CredentialError::DuplicateName);
                    }
                    let bytes = crypto
                        .random_bytes(16)
                        .map_err(|_| CredentialError::Crypto)?;
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(bytes.expose_secret());
                    let id = prefixed_uuid4_from_bytes("runconfig_", &raw);
                    let mut copy = payload.run_configurations[source_index].clone();
                    copy.id.clone_from(&id);
                    new_name.clone_into(&mut copy.name);
                    copy.normalized_name.clone_from(&normalized);
                    copy.is_default = false;
                    copy.revision = 0;
                    timestamp.clone_into(&mut copy.created_at);
                    timestamp.clone_into(&mut copy.updated_at);
                    payload.version = payload.version.max(5);
                    payload.run_configurations.push(copy);
                    Ok((project_id, id, 0))
                })?;
        Ok(RunConfigurationMutationReceipt {
            project_id,
            run_configuration_id: config_id,
            run_configuration_revision: revision,
            vault_revision,
        })
    }

    pub(crate) fn remove(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        configuration_reference: &str,
    ) -> Result<RunConfigurationMutationReceipt, ProjectError> {
        let ((project_id, config_id, revision), vault_revision) =
            self.credential
                .mutate(vault_id, |payload, timestamp, _crypto| {
                    let project_idx = project_index(payload, project_reference)?;
                    let project_id = payload.projects[project_idx].id.clone();
                    let index =
                        Self::configuration_index(payload, &project_id, configuration_reference)?;
                    let record = payload.run_configurations.remove(index);
                    if record.is_default
                        && let Some(next) = payload
                            .run_configurations
                            .iter_mut()
                            .find(|configuration| configuration.project_id == project_id)
                    {
                        next.is_default = true;
                        next.revision = next
                            .revision
                            .checked_add(1)
                            .ok_or(CredentialError::Conflict)?;
                        timestamp.clone_into(&mut next.updated_at);
                    }
                    Ok((project_id, record.id.clone(), record.revision))
                })?;
        Ok(RunConfigurationMutationReceipt {
            project_id,
            run_configuration_id: config_id,
            run_configuration_revision: revision,
            vault_revision,
        })
    }

    /// Resolves one configuration by stable ID or exact name for execution.
    /// Environment lists are revalidated against current project environments
    /// so a rename/removal since save fails closed at plan time instead of
    /// silently changing the selection.
    pub(crate) fn resolve_for_execution(
        &self,
        vault_id: Option<&str>,
        project_reference: &str,
        configuration_reference: &str,
    ) -> Result<RunConfigurationSummary, ProjectError> {
        self.credential.read_payload(vault_id, |payload| {
            let index_of_project = project_index(payload, project_reference)?;
            let project_id = payload.projects[index_of_project].id.clone();
            let index = Self::configuration_index(payload, &project_id, configuration_reference)?;
            let record = &payload.run_configurations[index];
            let mut resolved = summary(record);
            resolved.environments =
                validate_environments(payload, index_of_project, &record.environments)?;
            Ok(resolved)
        })
    }
}
