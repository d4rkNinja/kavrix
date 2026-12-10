//! Project lifecycle service over the authenticated vault mutation boundary.

use std::sync::Arc;

use crate::modules::activity::model::terminal_execution_status;
use crate::modules::credential::domain::CredentialError;
use crate::modules::credential::legacy::StructuredVaultPayload;
use crate::modules::credential::service::CredentialService;
use crate::modules::project::model::{
    ProjectRecord, normalize_name, valid_display_name, valid_optional_text,
};
use crate::shared::identifiers::prefixed_uuid4_from_bytes;

pub(crate) type ProjectError = CredentialError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProjectSummary {
    pub id: String,
    pub vault_id: String,
    pub name: String,
    pub description: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub working_directory: Option<String>,
    pub default_environment_id: Option<String>,
    pub environment_count: usize,
    pub variable_count: usize,
    pub revision: u64,
    pub created_at: String,
    pub updated_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProjectDetails {
    pub summary: ProjectSummary,
    pub environments: Vec<crate::modules::environment::EnvironmentSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProjectMutationReceipt {
    pub project_id: String,
    pub project_revision: u64,
    pub vault_revision: u64,
}

pub(crate) struct ProjectService {
    credential: Arc<CredentialService>,
}

fn invalid(message: &'static str) -> CredentialError {
    CredentialError::Validation(message.into())
}

fn validate_project_metadata(
    name: &str,
    description: Option<&str>,
    icon: Option<&str>,
    color: Option<&str>,
) -> Result<(), CredentialError> {
    if !valid_display_name(name, 256) {
        return Err(invalid(
            "project name must be 1-256 non-control bytes without surrounding whitespace",
        ));
    }
    if !valid_optional_text(description, 1_024)
        || !valid_optional_text(icon, 64)
        || !valid_optional_text(color, 64)
    {
        return Err(invalid(
            "project optional metadata exceeds bounds or contains controls",
        ));
    }
    Ok(())
}

pub(crate) fn project_index(
    payload: &StructuredVaultPayload,
    reference: &str,
) -> Result<usize, CredentialError> {
    if reference.is_empty() || reference.len() > 256 || reference.chars().any(char::is_control) {
        return Err(invalid("project reference is outside bounds"));
    }
    if let Some(index) = payload
        .projects
        .iter()
        .position(|project| project.id == reference)
    {
        return Ok(index);
    }
    let normalized = normalize_name(reference);
    let matches = payload
        .projects
        .iter()
        .enumerate()
        .filter(|(_, project)| project.normalized_name == normalized)
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    match matches.len() {
        0 => Err(CredentialError::NotFound),
        1 => Ok(matches[0]),
        _ => Err(CredentialError::Ambiguous),
    }
}

pub(crate) fn project_summary(
    payload: &StructuredVaultPayload,
    project: &ProjectRecord,
) -> ProjectSummary {
    let last_used_at = payload
        .executions
        .iter()
        .filter(|execution| execution.project_id == project.id)
        .map(|execution| execution.requested_at.as_str())
        .max()
        .map(str::to_owned);
    ProjectSummary {
        id: project.id.clone(),
        vault_id: project.vault_id.clone(),
        name: project.name.clone(),
        description: project.description.clone(),
        icon: project.icon.clone(),
        color: project.color.clone(),
        working_directory: project.working_directory.clone(),
        default_environment_id: project.default_environment_id.clone(),
        environment_count: project.environments.len(),
        variable_count: project
            .environments
            .iter()
            .map(|environment| environment.variables.len())
            .sum(),
        revision: project.revision,
        created_at: project.created_at.clone(),
        updated_at: project.updated_at.clone(),
        last_used_at,
    }
}

impl ProjectService {
    pub(crate) fn new(credential: Arc<CredentialService>) -> Self {
        Self { credential }
    }

    pub(crate) fn credential_service(&self) -> Arc<CredentialService> {
        self.credential.clone()
    }

    pub(crate) fn create(
        &self,
        vault_id: Option<&str>,
        name: &str,
        description: Option<String>,
        icon: Option<String>,
        color: Option<String>,
    ) -> Result<ProjectMutationReceipt, ProjectError> {
        validate_project_metadata(
            name,
            description.as_deref(),
            icon.as_deref(),
            color.as_deref(),
        )?;
        let normalized = normalize_name(name);
        let ((id, revision), vault_revision) =
            self.credential
                .mutate(vault_id, |payload, timestamp, crypto| {
                    if payload.projects.len() >= crate::modules::project::model::MAX_PROJECTS {
                        return Err(invalid("project count exceeds the vault bound"));
                    }
                    if payload
                        .projects
                        .iter()
                        .any(|project| project.normalized_name == normalized)
                    {
                        return Err(CredentialError::DuplicateName);
                    }
                    let bytes = crypto
                        .random_bytes(16)
                        .map_err(|_| CredentialError::Crypto)?;
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(bytes.expose_secret());
                    let id = prefixed_uuid4_from_bytes("project_", &raw);
                    payload.version = payload.version.max(5);
                    payload.projects.push(ProjectRecord {
                        id: id.clone(),
                        vault_id: payload.vault_id.clone(),
                        name: name.to_owned(),
                        normalized_name: normalized.clone(),
                        description,
                        icon,
                        color,
                        working_directory: None,
                        default_environment_id: None,
                        environments: Vec::new(),
                        revision: 0,
                        created_at: timestamp.to_owned(),
                        updated_at: timestamp.to_owned(),
                    });
                    Ok((id, 0))
                })?;
        Ok(ProjectMutationReceipt {
            project_id: id,
            project_revision: revision,
            vault_revision,
        })
    }

    pub(crate) fn list(
        &self,
        vault_id: Option<&str>,
        query: Option<&str>,
    ) -> Result<Vec<ProjectSummary>, ProjectError> {
        self.credential.read_payload(vault_id, |payload| {
            let query = query.map(normalize_name);
            let mut rows = payload
                .projects
                .iter()
                .filter(|project| {
                    query.as_ref().is_none_or(|q| {
                        project.normalized_name.contains(q)
                            || project
                                .description
                                .as_deref()
                                .is_some_and(|d| normalize_name(d).contains(q))
                    })
                })
                .map(|project| project_summary(payload, project))
                .collect::<Vec<_>>();
            rows.sort_by(|left, right| left.name.cmp(&right.name));
            Ok(rows)
        })
    }

    pub(crate) fn get(
        &self,
        vault_id: Option<&str>,
        reference: &str,
    ) -> Result<ProjectDetails, ProjectError> {
        self.credential.read_payload(vault_id, |payload| {
            let project = &payload.projects[project_index(payload, reference)?];
            Ok(ProjectDetails {
                summary: project_summary(payload, project),
                environments: project
                    .environments
                    .iter()
                    .map(|environment| {
                        crate::modules::environment::EnvironmentService::summary_from_record(
                            environment,
                        )
                    })
                    .collect(),
            })
        })
    }

    #[allow(clippy::too_many_arguments)] // Metadata patch keeps one explicit parameter per field.
    #[allow(clippy::option_option)] // Some(None) clears a field; None leaves it unchanged.
    pub(crate) fn update(
        &self,
        vault_id: Option<&str>,
        reference: &str,
        expected_revision: u64,
        name: Option<&str>,
        description: Option<Option<String>>,
        icon: Option<Option<String>>,
        color: Option<Option<String>>,
        working_directory: Option<Option<String>>,
    ) -> Result<ProjectMutationReceipt, ProjectError> {
        let ((id, revision), vault_revision) =
            self.credential
                .mutate(vault_id, |payload, timestamp, _crypto| {
                    let index = project_index(payload, reference)?;
                    let mut project = payload.projects[index].clone();
                    if project.revision != expected_revision {
                        return Err(CredentialError::Conflict);
                    }
                    let mut changed = false;
                    if let Some(name) = name {
                        validate_project_metadata(name, None, None, None)?;
                        let normalized = normalize_name(name);
                        if payload.projects.iter().any(|candidate| {
                            candidate.id != project.id && candidate.normalized_name == normalized
                        }) {
                            return Err(CredentialError::DuplicateName);
                        }
                        name.clone_into(&mut project.name);
                        project.normalized_name = normalized;
                        changed = true;
                    }
                    if let Some(description) = description {
                        if !valid_optional_text(description.as_deref(), 1_024) {
                            return Err(invalid("project description is invalid"));
                        }
                        project.description = description;
                        changed = true;
                    }
                    if let Some(icon) = icon {
                        if !valid_optional_text(icon.as_deref(), 64) {
                            return Err(invalid("project icon is invalid"));
                        }
                        project.icon = icon;
                        changed = true;
                    }
                    if let Some(color) = color {
                        if !valid_optional_text(color.as_deref(), 64) {
                            return Err(invalid("project color is invalid"));
                        }
                        project.color = color;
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
                                    invalid("project working directory segment is invalid")
                                })?,
                            ),
                        };
                        if project.working_directory != normalized {
                            project.working_directory = normalized;
                            payload.version = payload.version.max(5);
                            changed = true;
                        }
                    }
                    if changed {
                        project.revision = project
                            .revision
                            .checked_add(1)
                            .ok_or(CredentialError::Conflict)?;
                        timestamp.clone_into(&mut project.updated_at);
                    }
                    let revision = project.revision;
                    let id = project.id.clone();
                    payload.projects[index] = project;
                    Ok((id, revision))
                })?;
        Ok(ProjectMutationReceipt {
            project_id: id,
            project_revision: revision,
            vault_revision,
        })
    }

    pub(crate) fn rename(
        &self,
        vault_id: Option<&str>,
        reference: &str,
        new_name: &str,
    ) -> Result<ProjectMutationReceipt, ProjectError> {
        let current = self.get(vault_id, reference)?.summary;
        self.update(
            vault_id,
            reference,
            current.revision,
            Some(new_name),
            None,
            None,
            None,
            None,
        )
    }

    pub(crate) fn remove(
        &self,
        vault_id: Option<&str>,
        reference: &str,
        confirmation_name: &str,
    ) -> Result<ProjectMutationReceipt, ProjectError> {
        let ((id, revision), vault_revision) =
            self.credential
                .mutate(vault_id, |payload, _timestamp, _crypto| {
                    let index = project_index(payload, reference)?;
                    let project = &payload.projects[index];
                    if project.name != confirmation_name {
                        return Err(CredentialError::ConfirmationRequired);
                    }
                    let referenced = payload
                        .executions
                        .iter()
                        .any(|execution| execution.project_id == project.id)
                        || payload
                            .usage_events
                            .iter()
                            .any(|event| event.project_id.as_deref() == Some(project.id.as_str()));
                    if referenced {
                        return Err(CredentialError::Conflict);
                    }
                    let active = payload.executions.iter().any(|execution| {
                        execution.project_id == project.id
                            && !terminal_execution_status(&execution.status)
                    });
                    if active {
                        return Err(CredentialError::Conflict);
                    }
                    let id = project.id.clone();
                    let revision = project.revision;
                    payload.projects.remove(index);
                    // Run configurations are vault children of the project;
                    // removing the project must not orphan them.
                    payload
                        .run_configurations
                        .retain(|configuration| configuration.project_id != id);
                    Ok((id, revision))
                })?;
        Ok(ProjectMutationReceipt {
            project_id: id,
            project_revision: revision,
            vault_revision,
        })
    }

    pub(crate) fn duplicate(
        &self,
        vault_id: Option<&str>,
        reference: &str,
        new_name: &str,
        copy_direct_values: bool,
        explicitly_authorized: bool,
    ) -> Result<ProjectMutationReceipt, ProjectError> {
        if copy_direct_values && !explicitly_authorized {
            return Err(CredentialError::AuthorizationDenied);
        }
        validate_project_metadata(new_name, None, None, None)?;
        let normalized = normalize_name(new_name);
        let ((id, revision), vault_revision) = self.credential.mutate(vault_id, |payload, timestamp, crypto| {
            let source_index = project_index(payload, reference)?;
            if payload.projects.iter().any(|project| project.normalized_name == normalized) { return Err(CredentialError::DuplicateName); }
            let mut copy = payload.projects[source_index].clone();
            let raw_bytes = |prefix: &str| -> Result<String, CredentialError> {
                let bytes = crypto.random_bytes(16).map_err(|_| CredentialError::Crypto)?;
                let mut raw = [0u8; 16];
                raw.copy_from_slice(bytes.expose_secret());
                Ok(prefixed_uuid4_from_bytes(prefix, &raw))
            };
            copy.id = raw_bytes("project_")?;
            new_name.clone_into(&mut copy.name);
            normalized.clone_into(&mut copy.normalized_name);
            copy.revision = 0;
            timestamp.clone_into(&mut copy.created_at);
            timestamp.clone_into(&mut copy.updated_at);
            let mut id_map = std::collections::BTreeMap::new();
            for environment in &mut copy.environments {
                let old_id = environment.id.clone();
                environment.id = raw_bytes("env_")?;
                copy.id.clone_into(&mut environment.project_id);
                environment.revision = 0;
                timestamp.clone_into(&mut environment.created_at);
                timestamp.clone_into(&mut environment.updated_at);
                id_map.insert(old_id, environment.id.clone());
                for variable in &mut environment.variables {
                    variable.id = raw_bytes("envvar_")?;
                    variable.revision = 0;
                    timestamp.clone_into(&mut variable.created_at);
                    timestamp.clone_into(&mut variable.updated_at);
                    if !copy_direct_values
                        && matches!(variable.source, crate::modules::project::model::EnvironmentValueSourceRecord::Direct { .. })
                    {
                        variable.source = crate::modules::project::model::EnvironmentValueSourceRecord::Direct { value: String::new() };
                    }
                }
            }
            copy.default_environment_id = copy.default_environment_id.and_then(|old| id_map.get(&old).cloned());
            let id = copy.id.clone();
            // Clone the source project's run configurations with fresh
            // identities. Environment names are unchanged by duplication, so
            // the copied selections still resolve inside the new project.
            let source_project_id = payload.projects[source_index].id.clone();
            let mut configuration_copies = Vec::new();
            for configuration in &payload.run_configurations {
                if configuration.project_id == source_project_id {
                    let mut cloned = configuration.clone();
                    cloned.id = raw_bytes("runconfig_")?;
                    id.clone_into(&mut cloned.project_id);
                    cloned.revision = 0;
                    timestamp.clone_into(&mut cloned.created_at);
                    timestamp.clone_into(&mut cloned.updated_at);
                    configuration_copies.push(cloned);
                }
            }
            payload.version = payload.version.max(5);
            payload.projects.push(copy);
            payload.run_configurations.extend(configuration_copies);
            Ok((id, 0))
        })?;
        Ok(ProjectMutationReceipt {
            project_id: id,
            project_revision: revision,
            vault_revision,
        })
    }

    pub(crate) fn set_default_environment(
        &self,
        vault_id: Option<&str>,
        reference: &str,
        environment_reference: Option<&str>,
    ) -> Result<ProjectMutationReceipt, ProjectError> {
        let ((id, revision), vault_revision) =
            self.credential
                .mutate(vault_id, |payload, timestamp, _crypto| {
                    let project_index = project_index(payload, reference)?;
                    let project = &mut payload.projects[project_index];
                    let selected = match environment_reference {
                        None => None,
                        Some(reference) => Some(
                            crate::modules::environment::EnvironmentService::index_in_project(
                                project, reference,
                            )?
                            .to_owned(),
                        ),
                    };
                    let selected = selected.map(|index| project.environments[index].id.clone());
                    if project.default_environment_id != selected {
                        project.default_environment_id = selected;
                        project.revision = project
                            .revision
                            .checked_add(1)
                            .ok_or(CredentialError::Conflict)?;
                        timestamp.clone_into(&mut project.updated_at);
                    }
                    Ok((project.id.clone(), project.revision))
                })?;
        Ok(ProjectMutationReceipt {
            project_id: id,
            project_revision: revision,
            vault_revision,
        })
    }
}
