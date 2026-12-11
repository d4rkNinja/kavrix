//! Thin Tauri adapters for shared project, environment, execution, and usage services.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};
use tauri::State;
use zeroize::Zeroizing;

use crate::infrastructure::project_roots::ProjectRootsError;
use crate::modules::activity::{UsageListRequest, UsageService};
use crate::modules::credential::service::CredentialService;
use crate::modules::environment::{
    DotenvConflictStrategy, EnvironmentService, EnvironmentVariableInput,
    EnvironmentVariableSourceInput, EnvironmentVariableUpdate, MAX_BATCH_VARIABLES,
};
use crate::modules::execution::{ExecutionService, ManagedRunRequest, ProjectRootResolver};
use crate::modules::project::{
    ProjectService, RunConfigurationPatch, RunConfigurationService, RunConfigurationSummary,
};
use crate::security::secrets::SecretString;

use super::credential::{bounded, bounded_optional, credential_error};
use super::tauri::{IpcError, deserialize_optional_secret_string, internal};
use super::updater::DesktopExecutionActivity;

pub struct DesktopProjectState {
    credential: Arc<CredentialService>,
    projects: Arc<ProjectService>,
    environments: Arc<EnvironmentService>,
    run_configurations: Arc<RunConfigurationService>,
    roots: Arc<crate::infrastructure::project_roots::FsProjectRootResolver>,
    usage: Arc<UsageService>,
    execution: Arc<ExecutionService>,
    activity: DesktopExecutionActivity,
}

impl DesktopProjectState {
    #[must_use]
    #[allow(clippy::too_many_arguments)] // Composition wiring passes each service explicitly once.
    pub(crate) fn new(
        credential: Arc<CredentialService>,
        projects: Arc<ProjectService>,
        environments: Arc<EnvironmentService>,
        run_configurations: Arc<RunConfigurationService>,
        roots: Arc<crate::infrastructure::project_roots::FsProjectRootResolver>,
        usage: Arc<UsageService>,
        execution: Arc<ExecutionService>,
        activity: DesktopExecutionActivity,
    ) -> Self {
        Self {
            credential,
            projects,
            environments,
            run_configurations,
            roots,
            usage,
            execution,
            activity,
        }
    }
}

fn project_json(row: &crate::modules::project::ProjectSummary) -> Value {
    json!({"id":row.id,"vaultId":row.vault_id,"name":row.name,"description":row.description,"icon":row.icon,"color":row.color,"workingDirectory":row.working_directory,"defaultEnvironmentId":row.default_environment_id,"environmentCount":row.environment_count,"variableCount":row.variable_count,"revision":row.revision,"createdAt":row.created_at,"updatedAt":row.updated_at,"lastUsedAt":row.last_used_at})
}
fn env_json(row: &crate::modules::environment::EnvironmentSummary) -> Value {
    json!({"id":row.id,"projectId":row.project_id,"vaultId":row.vault_id,"name":row.name,"description":row.description,"workingDirectory":row.working_directory,"variableCount":row.variable_count,"sensitiveCount":row.sensitive_count,"revision":row.revision,"createdAt":row.created_at,"updatedAt":row.updated_at,"isDefault":row.is_default})
}
fn bounded_ref(value: &str, field: &str) -> Result<(), IpcError> {
    if value.is_empty() {
        return Err(super::tauri::ipc_error_named(
            "validation",
            format!("{field} is required"),
        ));
    }
    bounded(value, 256, field)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProjectListRequest {
    vault_id: Option<String>,
    query: Option<String>,
}
#[tauri::command]
pub(crate) async fn project_list(
    state: State<'_, DesktopProjectState>,
    request: Option<ProjectListRequest>,
) -> Result<Value, IpcError> {
    let service = state.projects.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let request = request.unwrap_or(ProjectListRequest {
            vault_id: None,
            query: None,
        });
        bounded_optional(request.query.as_ref(), 256, "query")?;
        let rows = service
            .list(request.vault_id.as_deref(), request.query.as_deref())
            .map_err(credential_error)?;
        Ok(json!({"items":rows.iter().map(project_json).collect::<Vec<_>>(),"total":rows.len()}))
    })
    .await
    .map_err(|_| internal("project list task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProjectRefRequest {
    vault_id: Option<String>,
    project: String,
}
#[tauri::command]
pub(crate) async fn project_get(
    state: State<'_, DesktopProjectState>,
    request: ProjectRefRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    let service = state.projects.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let details=service.get(request.vault_id.as_deref(),&request.project).map_err(credential_error)?;
        Ok(json!({"project":project_json(&details.summary),"environments":details.environments.iter().map(env_json).collect::<Vec<_>>() }))
    }).await.map_err(|_|internal("project get task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProjectCreateRequest {
    vault_id: Option<String>,
    name: String,
    description: Option<String>,
    icon: Option<String>,
    color: Option<String>,
}
#[tauri::command]
pub(crate) async fn project_create(
    state: State<'_, DesktopProjectState>,
    request: ProjectCreateRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.name, "project name")?;
    let service = state.projects.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt=service.create(request.vault_id.as_deref(),&request.name,request.description,request.icon,request.color).map_err(credential_error)?;
        Ok(json!({"projectId":receipt.project_id,"projectRevision":receipt.project_revision,"vaultRevision":receipt.vault_revision}))
    }).await.map_err(|_|internal("project create task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EnvironmentListRequest {
    vault_id: Option<String>,
    project: String,
}
#[tauri::command]
pub(crate) async fn environment_list(
    state: State<'_, DesktopProjectState>,
    request: EnvironmentListRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let rows = service
            .list(request.vault_id.as_deref(), &request.project)
            .map_err(credential_error)?;
        Ok(json!({"items":rows.iter().map(env_json).collect::<Vec<_>>(),"total":rows.len()}))
    })
    .await
    .map_err(|_| internal("environment list task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EnvironmentRefRequest {
    vault_id: Option<String>,
    project: String,
    environment: String,
}
#[tauri::command]
pub(crate) async fn environment_get(
    state: State<'_, DesktopProjectState>,
    request: EnvironmentRefRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.environment, "environment")?;
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let details=service.get(request.vault_id.as_deref(),&request.project,&request.environment).map_err(credential_error)?;
        Ok(json!({"environment":env_json(&details.summary),"variables":details.variables.iter().map(|v|json!({"id":v.id,"name":v.name,"sourceKind":v.source_kind,"credentialId":v.credential_id,"fieldKey":v.field_key,"sensitive":v.sensitive,"description":v.description,"required":v.required,"revision":v.revision,"createdAt":v.created_at,"updatedAt":v.updated_at,"empty":v.empty})).collect::<Vec<_>>(),"revisionHistory":details.revision_history }))
    }).await.map_err(|_|internal("environment get task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EnvironmentCreateRequest {
    vault_id: Option<String>,
    project: String,
    name: String,
    description: Option<String>,
    working_directory: Option<String>,
}
#[tauri::command]
pub(crate) async fn environment_create(
    state: State<'_, DesktopProjectState>,
    request: EnvironmentCreateRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.name, "environment name")?;
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt=service.create(request.vault_id.as_deref(),&request.project,&request.name,request.description,request.working_directory).map_err(credential_error)?;
        Ok(json!({"projectId":receipt.project_id,"environmentId":receipt.environment_id,"environmentRevision":receipt.environment_revision,"vaultRevision":receipt.vault_revision}))
    }).await.map_err(|_|internal("environment create task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VariableAddRequest {
    vault_id: Option<String>,
    project: String,
    environment: String,
    variable: String,
    #[serde(default, deserialize_with = "deserialize_optional_secret_string")]
    value: Option<SecretString>,
    credential_id: Option<String>,
    field_key: Option<String>,
    sensitive: Option<bool>,
    required: Option<bool>,
    description: Option<String>,
}
#[tauri::command]
pub(crate) async fn environment_variable_add(
    state: State<'_, DesktopProjectState>,
    request: VariableAddRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.environment, "environment")?;
    bounded_ref(&request.variable, "variable")?;
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let source=if let Some(credential_id)=request.credential_id {
            EnvironmentVariableSourceInput::CredentialReference{credential_id,field_key:request.field_key.ok_or_else(||super::tauri::ipc_error_named("validation","field key is required"))?}
        } else {
            EnvironmentVariableSourceInput::Direct{value:Zeroizing::new(request.value.ok_or_else(||super::tauri::ipc_error_named("validation","value is required"))?.expose_secret().to_owned())}
        };
        let receipt=service.add_variable(request.vault_id.as_deref(),&request.project,&request.environment,EnvironmentVariableInput{name:request.variable,source,sensitive:request.sensitive.unwrap_or(true),description:request.description,required:request.required.unwrap_or(false)}).map_err(credential_error)?;
        Ok(json!({"projectId":receipt.project_id,"environmentId":receipt.environment_id,"environmentRevision":receipt.environment_revision,"vaultRevision":receipt.vault_revision}))
    }).await.map_err(|_|internal("environment variable task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VariableBatchEntry {
    variable: String,
    #[serde(default, deserialize_with = "deserialize_optional_secret_string")]
    value: Option<SecretString>,
    credential_id: Option<String>,
    field_key: Option<String>,
    sensitive: Option<bool>,
    required: Option<bool>,
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VariableBatchAddRequest {
    vault_id: Option<String>,
    project: String,
    environment: String,
    variables: Vec<VariableBatchEntry>,
}

/// Atomic batch add: the whole batch lands in one encrypted vault
/// transaction or none of it does. Each row mirrors the single-add source
/// rule (credential reference wins over a direct value; field key required
/// for references, value required otherwise).
#[tauri::command]
pub(crate) async fn environment_variable_add_batch(
    state: State<'_, DesktopProjectState>,
    request: VariableBatchAddRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.environment, "environment")?;
    if request.variables.is_empty() || request.variables.len() > MAX_BATCH_VARIABLES {
        return Err(super::tauri::ipc_error_named(
            "validation",
            "batch must contain between 1 and 200 variables",
        ));
    }
    for entry in &request.variables {
        bounded_ref(&entry.variable, "variable")?;
        bounded_optional(entry.description.as_ref(), 512, "description")?;
    }
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut inputs = Vec::with_capacity(request.variables.len());
        for entry in request.variables {
            let source = if let Some(credential_id) = entry.credential_id {
                EnvironmentVariableSourceInput::CredentialReference {
                    credential_id,
                    field_key: entry.field_key.ok_or_else(|| {
                        super::tauri::ipc_error_named("validation", "field key is required")
                    })?,
                }
            } else {
                EnvironmentVariableSourceInput::Direct {
                    value: Zeroizing::new(
                        entry
                            .value
                            .ok_or_else(|| {
                                super::tauri::ipc_error_named("validation", "value is required")
                            })?
                            .expose_secret()
                            .to_owned(),
                    ),
                }
            };
            inputs.push(EnvironmentVariableInput {
                name: entry.variable,
                source,
                sensitive: entry.sensitive.unwrap_or(true),
                description: entry.description,
                required: entry.required.unwrap_or(false),
            });
        }
        let added = inputs.len();
        let receipt = service
            .add_variables(
                request.vault_id.as_deref(),
                &request.project,
                &request.environment,
                inputs,
            )
            .map_err(credential_error)?;
        Ok(json!({"projectId":receipt.project_id,"environmentId":receipt.environment_id,"environmentRevision":receipt.environment_revision,"vaultRevision":receipt.vault_revision,"added":added}))
    })
    .await
    .map_err(|_| internal("environment variable batch task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EnvironmentImportSelectedRequest {
    vault_id: Option<String>,
    project: String,
    environment: String,
    content: String,
    conflict_strategy: Option<String>,
    selected: Vec<String>,
}

/// Selective import: applies only the user-chosen preview rows (by name).
/// Unselected conflicts never abort the import; the engine re-parses the
/// content, so the selection can only name values actually in the file.
#[tauri::command]
pub(crate) async fn environment_import_selected(
    state: State<'_, DesktopProjectState>,
    request: EnvironmentImportSelectedRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.environment, "environment")?;
    bounded(&request.content, 1_048_576, "content")?;
    if request.selected.is_empty() || request.selected.len() > 1000 {
        return Err(super::tauri::ipc_error_named(
            "validation",
            "select at least one variable to import (up to 1000)",
        ));
    }
    for name in &request.selected {
        bounded_ref(name, "variable")?;
    }
    let strategy = conflict_strategy(request.conflict_strategy.as_deref())?;
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .import_dotenv_selected(
                request.vault_id.as_deref(),
                &request.project,
                &request.environment,
                request.content.as_bytes(),
                strategy,
                request.selected,
            )
            .map_err(credential_error)?;
        Ok(json!({"projectId":receipt.mutation.project_id,"environmentId":receipt.mutation.environment_id,"environmentRevision":receipt.mutation.environment_revision,"vaultRevision":receipt.mutation.vault_revision,"added":receipt.added,"updated":receipt.updated,"skipped":receipt.skipped}))
    })
    .await
    .map_err(|_| internal("environment selective import task failed"))?
}

fn mutation_json(receipt: &crate::modules::environment::EnvironmentMutationReceipt) -> Value {
    json!({"projectId":receipt.project_id,"environmentId":receipt.environment_id,"environmentRevision":receipt.environment_revision,"vaultRevision":receipt.vault_revision})
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProjectUpdateRequest {
    vault_id: Option<String>,
    project: String,
    revision: Option<u64>,
    name: Option<String>,
    description: Option<String>,
    icon: Option<String>,
    #[serde(default)]
    clear_icon: bool,
    color: Option<String>,
    #[serde(default)]
    clear_color: bool,
    // Portable relative segment within the machine-local project root.
    // Absent = unchanged; present = replace; clear flag = clear to None.
    working_directory: Option<String>,
    #[serde(default)]
    clear_working_directory: bool,
}
#[tauri::command]
pub(crate) async fn project_update(
    state: State<'_, DesktopProjectState>,
    request: ProjectUpdateRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    if let Some(name) = request.name.as_deref() {
        bounded_ref(name, "project name")?;
    }
    let service = state.projects.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let revision = match request.revision {
            Some(revision) => revision,
            None => service
                .get(request.vault_id.as_deref(), &request.project)
                .map_err(credential_error)?
                .summary
                .revision,
        };
        let receipt = service
            .update(
                request.vault_id.as_deref(),
                &request.project,
                revision,
                request.name.as_deref(),
                request.description.map(Some),
                // Clear wins over a simultaneous value, mirroring the
                // organization `patch_string` transport pattern: absent =
                // keep, present = replace, `clear_*` = clear to `None`.
                // An empty-string value stays a stored `Some("")`, never a
                // silent clear, so legacy values survive round-trips.
                if request.clear_icon {
                    Some(None)
                } else {
                    request.icon.map(Some)
                },
                if request.clear_color {
                    Some(None)
                } else {
                    request.color.map(Some)
                },
                if request.clear_working_directory {
                    Some(None)
                } else {
                    request.working_directory.map(Some)
                },
            )
            .map_err(credential_error)?;
        Ok(json!({"projectId":receipt.project_id,"projectRevision":receipt.project_revision,"vaultRevision":receipt.vault_revision}))
    })
    .await
    .map_err(|_| internal("project update task failed"))?
}

#[tauri::command]
pub(crate) async fn project_remove(
    state: State<'_, DesktopProjectState>,
    request: ProjectRefRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    let service = state.projects.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let name = service
            .get(request.vault_id.as_deref(), &request.project)
            .map_err(credential_error)?
            .summary
            .name;
        let receipt = service
            .remove(request.vault_id.as_deref(), &request.project, &name)
            .map_err(credential_error)?;
        Ok(json!({"removed":true,"projectId":receipt.project_id,"projectRevision":receipt.project_revision,"vaultRevision":receipt.vault_revision}))
    })
    .await
    .map_err(|_| internal("project remove task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProjectDuplicateRequest {
    vault_id: Option<String>,
    project: String,
    name: String,
}
#[tauri::command]
pub(crate) async fn project_duplicate(
    state: State<'_, DesktopProjectState>,
    request: ProjectDuplicateRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.name, "project name")?;
    let service = state.projects.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .duplicate(
                request.vault_id.as_deref(),
                &request.project,
                &request.name,
                false,
                false,
            )
            .map_err(credential_error)?;
        Ok(json!({"projectId":receipt.project_id,"projectRevision":receipt.project_revision,"vaultRevision":receipt.vault_revision}))
    })
    .await
    .map_err(|_| internal("project duplicate task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProjectDefaultEnvironmentRequest {
    vault_id: Option<String>,
    project: String,
    environment: Option<String>,
}
#[tauri::command]
pub(crate) async fn project_set_default_environment(
    state: State<'_, DesktopProjectState>,
    request: ProjectDefaultEnvironmentRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    if let Some(environment) = request.environment.as_deref() {
        bounded_ref(environment, "environment")?;
    }
    let service = state.projects.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .set_default_environment(
                request.vault_id.as_deref(),
                &request.project,
                request.environment.as_deref(),
            )
            .map_err(credential_error)?;
        let default_environment_id = service
            .get(request.vault_id.as_deref(), &request.project)
            .map_err(credential_error)?
            .summary
            .default_environment_id;
        Ok(json!({"projectId":receipt.project_id,"defaultEnvironmentId":default_environment_id,"projectRevision":receipt.project_revision,"vaultRevision":receipt.vault_revision}))
    })
    .await
    .map_err(|_| internal("project default environment task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EnvironmentUpdateRequest {
    vault_id: Option<String>,
    project: String,
    environment: String,
    revision: Option<u64>,
    name: Option<String>,
    description: Option<String>,
    // Portable relative segment; absent = unchanged, clear flag = clear.
    working_directory: Option<String>,
    #[serde(default)]
    clear_working_directory: bool,
}
#[tauri::command]
pub(crate) async fn environment_update(
    state: State<'_, DesktopProjectState>,
    request: EnvironmentUpdateRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.environment, "environment")?;
    if let Some(name) = request.name.as_deref() {
        bounded_ref(name, "environment name")?;
    }
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let details = service
            .get(
                request.vault_id.as_deref(),
                &request.project,
                &request.environment,
            )
            .map_err(credential_error)?;
        let revision = request.revision.unwrap_or(details.summary.revision);
        let receipt = service
            .update_metadata(
                request.vault_id.as_deref(),
                &request.project,
                &request.environment,
                revision,
                request.name.as_deref(),
                request.description.map(Some),
                if request.clear_working_directory {
                    Some(None)
                } else {
                    request.working_directory.map(Some)
                },
            )
            .map_err(credential_error)?;
        Ok(mutation_json(&receipt))
    })
    .await
    .map_err(|_| internal("environment update task failed"))?
}

#[tauri::command]
pub(crate) async fn environment_remove(
    state: State<'_, DesktopProjectState>,
    request: EnvironmentRefRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.environment, "environment")?;
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let name = service
            .get(
                request.vault_id.as_deref(),
                &request.project,
                &request.environment,
            )
            .map_err(credential_error)?
            .summary
            .name;
        let receipt = service
            .remove(
                request.vault_id.as_deref(),
                &request.project,
                &request.environment,
                &name,
            )
            .map_err(credential_error)?;
        Ok(json!({"removed":true,"environmentId":receipt.environment_id,"environmentRevision":receipt.environment_revision,"vaultRevision":receipt.vault_revision}))
    })
    .await
    .map_err(|_| internal("environment remove task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EnvironmentCloneRequest {
    vault_id: Option<String>,
    project: String,
    environment: String,
    name: String,
}
#[tauri::command]
pub(crate) async fn environment_clone(
    state: State<'_, DesktopProjectState>,
    request: EnvironmentCloneRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.environment, "environment")?;
    bounded_ref(&request.name, "environment name")?;
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .clone_environment(
                request.vault_id.as_deref(),
                &request.project,
                &request.environment,
                &request.name,
            )
            .map_err(credential_error)?;
        Ok(mutation_json(&receipt))
    })
    .await
    .map_err(|_| internal("environment clone task failed"))?
}

fn conflict_strategy(value: Option<&str>) -> Result<DotenvConflictStrategy, IpcError> {
    match value.unwrap_or("reject") {
        "reject" => Ok(DotenvConflictStrategy::Reject),
        "skip" => Ok(DotenvConflictStrategy::Skip),
        "replace" => Ok(DotenvConflictStrategy::Replace),
        _ => Err(super::tauri::ipc_error_named(
            "validation",
            "conflict strategy is invalid",
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EnvironmentImportRequest {
    vault_id: Option<String>,
    project: String,
    environment: String,
    content: String,
    conflict_strategy: Option<String>,
}
#[tauri::command]
pub(crate) async fn environment_import_preview(
    state: State<'_, DesktopProjectState>,
    request: EnvironmentImportRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.environment, "environment")?;
    bounded(&request.content, 1_048_576, "content")?;
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let preview = service
            .preview_dotenv_import(
                request.vault_id.as_deref(),
                &request.project,
                &request.environment,
                request.content.as_bytes(),
            )
            .map_err(credential_error)?;
        let total = preview.variables.len();
        let conflict_count = preview.variables.iter().filter(|v| v.conflict).count();
        Ok(json!({"valid":preview.valid,"errors":preview.errors,"variables":preview.variables.iter().map(|v|json!({"name":v.name,"action":v.action,"conflict":v.conflict,"sensitive":v.sensitive,"empty":v.empty})).collect::<Vec<_>>(),"total":total,"newCount":total-conflict_count,"existingCount":conflict_count,"conflictCount":conflict_count}))
    })
    .await
    .map_err(|_| internal("environment import preview task failed"))?
}

#[tauri::command]
pub(crate) async fn environment_import(
    state: State<'_, DesktopProjectState>,
    request: EnvironmentImportRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.environment, "environment")?;
    bounded(&request.content, 1_048_576, "content")?;
    let strategy = conflict_strategy(request.conflict_strategy.as_deref())?;
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .import_dotenv(
                request.vault_id.as_deref(),
                &request.project,
                &request.environment,
                request.content.as_bytes(),
                strategy,
            )
            .map_err(credential_error)?;
        Ok(json!({"projectId":receipt.mutation.project_id,"environmentId":receipt.mutation.environment_id,"environmentRevision":receipt.mutation.environment_revision,"vaultRevision":receipt.mutation.vault_revision,"added":receipt.added,"updated":receipt.updated,"skipped":receipt.skipped}))
    })
    .await
    .map_err(|_| internal("environment import task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EnvironmentCompareRequest {
    vault_id: Option<String>,
    project: String,
    environment: String,
    other_environment: String,
}
#[tauri::command]
pub(crate) async fn environment_compare(
    state: State<'_, DesktopProjectState>,
    request: EnvironmentCompareRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.environment, "environment")?;
    bounded_ref(&request.other_environment, "environment")?;
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let comparison = service
            .compare(
                request.vault_id.as_deref(),
                &request.project,
                &request.environment,
                &request.other_environment,
            )
            .map_err(credential_error)?;
        Ok(json!({"leftEnvironmentId":comparison.left_environment_id,"rightEnvironmentId":comparison.right_environment_id,"differences":comparison.differences,"generatedAt":comparison.generated_at,"entries":comparison.entries.iter().map(|e|json!({"variableName":e.variable_name,"state":e.state,"valueChanged":e.value_changed,"sensitivityChanged":e.sensitivity_changed})).collect::<Vec<_>>()}))
    })
    .await
    .map_err(|_| internal("environment compare task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EnvironmentValidateRequest {
    vault_id: Option<String>,
    project: String,
    environment: String,
    strict: Option<bool>,
}
#[tauri::command]
pub(crate) async fn environment_validate(
    state: State<'_, DesktopProjectState>,
    request: EnvironmentValidateRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.environment, "environment")?;
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let report = service
            .validate(
                request.vault_id.as_deref(),
                &request.project,
                &request.environment,
                request.strict.unwrap_or(false),
            )
            .map_err(credential_error)?;
        Ok(json!({"environmentId":report.environment_id,"valid":report.valid,"issues":report.issues.iter().map(|i|json!({"variableName":i.variable_name,"code":i.code,"message":i.message,"severity":i.severity})).collect::<Vec<_>>()}))
    })
    .await
    .map_err(|_| internal("environment validate task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VariableUpdateRequest {
    vault_id: Option<String>,
    project: String,
    environment: String,
    variable: String,
    rename: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_secret_string")]
    value: Option<SecretString>,
    credential_id: Option<String>,
    field_key: Option<String>,
    sensitive: Option<bool>,
    required: Option<bool>,
    description: Option<String>,
    clear_value: Option<bool>,
}
#[tauri::command]
pub(crate) async fn environment_variable_update(
    state: State<'_, DesktopProjectState>,
    request: VariableUpdateRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.environment, "environment")?;
    bounded_ref(&request.variable, "variable")?;
    if let Some(rename) = request.rename.as_deref() {
        bounded_ref(rename, "variable name")?;
    }
    if request.value.is_some() && request.credential_id.is_some() {
        return Err(super::tauri::ipc_error_named(
            "validation",
            "provide either a direct value or a credential reference",
        ));
    }
    let source = if let Some(value) = request.value {
        Some(EnvironmentVariableSourceInput::Direct {
            value: Zeroizing::new(value.expose_secret().to_owned()),
        })
    } else if let Some(credential_id) = request.credential_id {
        Some(EnvironmentVariableSourceInput::CredentialReference {
            credential_id,
            field_key: request.field_key.ok_or_else(|| {
                super::tauri::ipc_error_named("validation", "field key is required")
            })?,
        })
    } else if request.clear_value == Some(true) {
        Some(EnvironmentVariableSourceInput::Direct {
            value: Zeroizing::new(String::new()),
        })
    } else {
        None
    };
    let update = EnvironmentVariableUpdate {
        rename: request.rename,
        source,
        sensitive: request.sensitive,
        description: request.description.map(Some),
        required: request.required,
    };
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .update_variable(
                request.vault_id.as_deref(),
                &request.project,
                &request.environment,
                &request.variable,
                update,
            )
            .map_err(credential_error)?;
        Ok(mutation_json(&receipt))
    })
    .await
    .map_err(|_| internal("environment variable update task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VariableRefRequest {
    vault_id: Option<String>,
    project: String,
    environment: String,
    variable: String,
}
#[tauri::command]
pub(crate) async fn environment_variable_remove(
    state: State<'_, DesktopProjectState>,
    request: VariableRefRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.environment, "environment")?;
    bounded_ref(&request.variable, "variable")?;
    let service = state.environments.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .remove_variable(
                request.vault_id.as_deref(),
                &request.project,
                &request.environment,
                &request.variable,
                Some(&request.variable),
            )
            .map_err(credential_error)?;
        Ok(mutation_json(&receipt))
    })
    .await
    .map_err(|_| internal("environment variable remove task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct UsageListTransport {
    vault_id: Option<String>,
    project_id: Option<String>,
    environment_id: Option<String>,
    credential_id: Option<String>,
    execution_id: Option<String>,
    agent_id: Option<String>,
    event_type: Option<String>,
    since: Option<String>,
    until: Option<String>,
    cursor: Option<String>,
    limit: Option<usize>,
    executions: Option<bool>,
}
#[tauri::command]
pub(crate) async fn usage_list(
    state: State<'_, DesktopProjectState>,
    request: Option<UsageListTransport>,
) -> Result<Value, IpcError> {
    let service = state.usage.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let request=request.unwrap_or(UsageListTransport{vault_id:None,project_id:None,environment_id:None,credential_id:None,execution_id:None,agent_id:None,event_type:None,since:None,until:None,cursor:None,limit:None,executions:None});
        let list=UsageListRequest{vault_id:request.vault_id,project_id:request.project_id,environment_id:request.environment_id,credential_id:request.credential_id,execution_id:request.execution_id,agent_id:request.agent_id,event_type:request.event_type,since:request.since,until:request.until,cursor:request.cursor,limit:request.limit.unwrap_or(50)};
        if request.executions.unwrap_or(false) {
            let rows=service.list_executions(&list).map_err(credential_error)?;
            Ok(json!({"items":rows.iter().map(|r|json!({"id":r.id,"correlationId":r.correlation_id,"projectId":r.project_id,"projectName":r.project_name,"environmentNames":r.environment_names,"executable":r.executable,"status":r.status,"requestedAt":r.requested_at,"startedAt":r.started_at,"completedAt":r.completed_at,"durationMs":r.duration_ms,"exitCode":r.exit_code,"failureClassification":r.failure_classification,"profileId":r.profile_id,"agentId":r.agent_id,"requestSource":r.request_source,"runConfigurationId":r.run_configuration_id,"runConfigurationName":r.run_configuration_name,"conflictStrategy":r.conflict_strategy,"overriddenVariableCount":r.overridden_variable_count,"authorizedVariableCount":r.authorized_variable_count,"deliveredVariableCount":r.delivered_variable_count,"credentialReferenceCount":r.credential_reference_count})).collect::<Vec<_>>() }))
        } else {
            let page=service.list_events(&list).map_err(credential_error)?;
            Ok(json!({"items":page.events,"nextCursor":page.next_cursor}))
        }
    }).await.map_err(|_|internal("usage list task failed"))?
}

#[tauri::command]
pub(crate) async fn usage_stats(
    state: State<'_, DesktopProjectState>,
    vault_id: Option<String>,
) -> Result<Value, IpcError> {
    let service = state.usage.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let summary=service.statistics(vault_id.as_deref()).map_err(credential_error)?;
        Ok(json!({"totalEvents":summary.total_events,"totalExecutions":summary.total_executions,"byProject":summary.by_project,"byEnvironment":summary.by_environment,"byCredential":summary.by_credential,"byStatus":summary.by_status,"firstEventAt":summary.first_event_at,"lastEventAt":summary.last_event_at}))
    }).await.map_err(|_|internal("usage stats task failed"))?
}

fn execution_details(
    service: &UsageService,
    vault_id: Option<&str>,
    execution_id: &str,
) -> Result<Value, IpcError> {
    let details = service
        .get_execution(vault_id, execution_id)
        .map_err(credential_error)?;
    let credential_references = details
        .credential_references
        .iter()
        .map(|(credential_id, credential_revision, field_key)| {
            json!({"credentialId":credential_id,"credentialRevision":credential_revision,"fieldKey":field_key})
        })
        .collect::<Vec<_>>();
    let timeline = details
        .timeline
        .iter()
        .map(|event| {
            json!({
                "id": event.id,
                "executionId": event.execution_id,
                "sequence": event.sequence,
                "eventType": event.event_type,
                "resourceType": event.resource_type,
                "resourceId": event.resource_id,
                "projectId": event.project_id,
                "environmentId": event.environment_id,
                "credentialId": event.credential_id,
                "vaultId": event.vault_id,
                "profileId": event.profile_id,
                "agentId": event.agent_id,
                "status": event.status,
                "timestamp": event.timestamp,
                "metadata": event.metadata
            })
        })
        .collect::<Vec<_>>();
    let summary = &details.summary;
    Ok(json!({
        "execution": {
            "id": summary.id,
            "projectId": summary.project_id,
            "projectName": summary.project_name,
            "environmentNames": summary.environment_names,
            "executable": summary.executable,
            "status": summary.status,
            "requestedAt": summary.requested_at,
            "completedAt": summary.completed_at,
            "durationMs": summary.duration_ms,
            "exitCode": summary.exit_code,
            "failureClassification": summary.failure_classification,
            "correlationId": summary.correlation_id,
            "startedAt": summary.started_at,
            "profileId": summary.profile_id,
            "agentId": summary.agent_id,
            "requestSource": summary.request_source,
            "runConfigurationId": summary.run_configuration_id,
            "runConfigurationName": summary.run_configuration_name,
            "conflictStrategy": summary.conflict_strategy,
            "overriddenVariableCount": summary.overridden_variable_count,
            "authorizedVariableCount": details.authorized_variable_count,
            "deliveredVariableCount": details.delivered_variable_count,
            "credentialReferenceCount": summary.credential_reference_count,
            "arguments": &details.arguments,
            "workingDirectory": &details.working_directory,
            "environmentIds": &details.environment_ids,
            "environmentRevisions": &details.environment_revisions,
            "credentialReferences": credential_references,
            "terminationReason": &details.termination_reason,
            "cleanupOutcome": &details.cleanup_outcome,
            "processId": details.process_id,
            "runnerProcessId": details.runner_process_id,
            "timeline": timeline
        }
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ExecutionRefRequest {
    vault_id: Option<String>,
    execution_id: String,
}
#[tauri::command]
pub(crate) async fn usage_get_execution(
    state: State<'_, DesktopProjectState>,
    request: ExecutionRefRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.execution_id, "execution id")?;
    let service = state.usage.clone();
    tauri::async_runtime::spawn_blocking(move || {
        execution_details(&service, request.vault_id.as_deref(), &request.execution_id)
    })
    .await
    .map_err(|_| internal("usage execution detail task failed"))?
}

#[tauri::command]
pub(crate) async fn usage_trace(
    state: State<'_, DesktopProjectState>,
    request: ExecutionRefRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.execution_id, "execution id")?;
    let service = state.usage.clone();
    tauri::async_runtime::spawn_blocking(move || {
        execution_details(&service, request.vault_id.as_deref(), &request.execution_id)
    })
    .await
    .map_err(|_| internal("usage trace task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AnalyticsTransport {
    vault_id: Option<String>,
    since: Option<String>,
    until: Option<String>,
    bucket: Option<String>,
    project_id: Option<String>,
    environment_id: Option<String>,
    agent_id: Option<String>,
    outcome: Option<String>,
    forecast_metric: Option<String>,
    forecast_threshold: Option<u64>,
}

impl AnalyticsTransport {
    fn validate(&self) -> Result<(), IpcError> {
        bounded_optional(self.vault_id.as_ref(), 256, "vault id")?;
        bounded_optional(self.since.as_ref(), 64, "since")?;
        bounded_optional(self.until.as_ref(), 64, "until")?;
        bounded_optional(self.bucket.as_ref(), 16, "bucket")?;
        bounded_optional(self.project_id.as_ref(), 256, "project id")?;
        bounded_optional(self.environment_id.as_ref(), 256, "environment id")?;
        bounded_optional(self.agent_id.as_ref(), 256, "agent id")?;
        bounded_optional(self.outcome.as_ref(), 32, "outcome")?;
        bounded_optional(self.forecast_metric.as_ref(), 32, "forecast metric")?;
        Ok(())
    }

    fn into_request(self) -> crate::modules::activity::AnalyticsRequest {
        crate::modules::activity::AnalyticsRequest {
            since: self.since,
            until: self.until,
            bucket: self.bucket,
            project_id: self.project_id,
            environment_id: self.environment_id,
            agent_id: self.agent_id,
            outcome: self.outcome,
            forecast_metric: self.forecast_metric,
            forecast_threshold: self.forecast_threshold,
        }
    }
}

#[tauri::command]
pub(crate) async fn analytics_credentials_dashboard(
    state: State<'_, DesktopProjectState>,
    request: AnalyticsTransport,
) -> Result<Value, IpcError> {
    request.validate()?;
    let service = state.usage.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let vault_id = request.vault_id.clone();
        let analytics = request.into_request();
        let dashboard = service
            .credentials_dashboard(vault_id.as_deref(), &analytics)
            .map_err(credential_error)?;
        serde_json::to_value(dashboard).map_err(|_| internal("analytics serialization failed"))
    })
    .await
    .map_err(|_| internal("analytics task failed"))?
}

#[tauri::command]
pub(crate) async fn analytics_projects_dashboard(
    state: State<'_, DesktopProjectState>,
    request: AnalyticsTransport,
) -> Result<Value, IpcError> {
    request.validate()?;
    let service = state.usage.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let vault_id = request.vault_id.clone();
        let analytics = request.into_request();
        let dashboard = service
            .projects_dashboard(vault_id.as_deref(), &analytics)
            .map_err(credential_error)?;
        serde_json::to_value(dashboard).map_err(|_| internal("analytics serialization failed"))
    })
    .await
    .map_err(|_| internal("analytics task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ExecutionTransport {
    vault_id: Option<String>,
    project: String,
    environments: Vec<String>,
    executable: String,
    arguments: Vec<String>,
    // One-time working-directory override (absolute). Never persisted.
    working_directory: Option<String>,
    #[serde(default)]
    run_configuration_id: Option<String>,
    #[serde(default)]
    conflict_strategy: Option<String>,
    confirmed: bool,
    timeout_ms: Option<u64>,
}

fn execution_conflict_strategy(
    raw: Option<&str>,
) -> Result<Option<crate::modules::environment::ExecutionConflictStrategy>, IpcError> {
    match raw {
        None => Ok(None),
        Some(value) => crate::modules::environment::ExecutionConflictStrategy::from_wire(value)
            .map(Some)
            .ok_or_else(|| {
                super::tauri::ipc_error_named("validation", "conflict strategy is invalid")
            }),
    }
}

fn execution_request(
    state: &DesktopProjectState,
    request: ExecutionTransport,
    capture_output: bool,
) -> Result<ManagedRunRequest, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.executable, "executable")?;
    if request.environments.is_empty()
        || request.environments.len() > 8
        || request.arguments.len() > 128
    {
        return Err(super::tauri::ipc_error_named(
            "validation",
            "execution request exceeds bounds",
        ));
    }
    if let Some(working) = request.working_directory.as_deref() {
        bounded(working, 4_096, "working directory")?;
    }
    let profile_id = state
        .credential
        .status()
        .ok()
        .and_then(|status| status.profile_id);
    Ok(ManagedRunRequest {
        vault_id: request.vault_id,
        profile_id,
        project: request.project,
        environments: request.environments,
        executable: request.executable,
        arguments: request.arguments,
        working_directory: request.working_directory.map(std::path::PathBuf::from),
        run_configuration_id: request.run_configuration_id,
        conflict_strategy: execution_conflict_strategy(request.conflict_strategy.as_deref())?,
        confirmed: request.confirmed,
        timeout_ms: request.timeout_ms,
        capture_output,
        request_source: "desktop".into(),
        agent_id: None,
    })
}

#[tauri::command]
pub(crate) async fn execution_run(
    state: State<'_, DesktopProjectState>,
    request: ExecutionTransport,
) -> Result<Value, IpcError> {
    let managed = execution_request(&state, request, true)?;
    let service = state.execution.clone();
    let active_execution = state.activity.track().map_err(|_| {
        super::tauri::ipc_error_named(
            "conflict",
            "an update installation is in progress; the execution was not started",
        )
    })?;
    tauri::async_runtime::spawn_blocking(move || {
        let _active_execution = active_execution;
        let result=service.run_managed(managed).map_err(credential_error)?;
        Ok(json!({"executionId":result.execution_id,"status":result.status,"exitCode":result.exit_code,"stdout":result.stdout.as_ref().map(|v|crate::shared::text::sanitize_control_text(&String::from_utf8_lossy(v.as_slice()))),"stderr":result.stderr.as_ref().map(|v|crate::shared::text::sanitize_control_text(&String::from_utf8_lossy(v.as_slice()))),"timedOut":result.timed_out,"outputLimit":result.output_limit,"durationMs":result.duration_ms}))
    }).await.map_err(|_|internal("execution task failed"))?
}

#[tauri::command]
pub(crate) async fn execution_preview(
    state: State<'_, DesktopProjectState>,
    request: ExecutionTransport,
) -> Result<Value, IpcError> {
    let managed = execution_request(&state, request, false)?;
    let service = state.execution.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let preview=service.preview(&managed).map_err(credential_error)?;
        Ok(json!({"vaultId":preview.vault_id,"projectId":preview.project_id,"projectName":preview.project_name,"environmentIds":preview.environment_ids,"environmentNames":preview.environment_names,"environmentRevisions":preview.environment_revisions,"executable":preview.executable,"resolvedExecutable":preview.resolved_executable,"arguments":preview.arguments,"workingDirectory":preview.working_directory,"workingDirectorySource":preview.working_directory_source,"authorizedVariableCount":preview.authorized_variable_count,"deliveredVariableCount":preview.delivered_variable_count,"overriddenVariableCount":preview.overridden_variable_count,"conflictStrategy":preview.conflict_strategy,"runConfigurationId":preview.run_configuration_id,"runConfigurationName":preview.run_configuration_name,"sourceKinds":preview.source_kinds,"sensitiveVariableCount":preview.sensitive_variable_count,"credentialReferenceCount":preview.credential_reference_count}))
    }).await.map_err(|_|internal("execution preview task failed"))?
}

fn run_configuration_json(row: &RunConfigurationSummary) -> Value {
    json!({"id":row.id,"projectId":row.project_id,"vaultId":row.vault_id,"name":row.name,"description":row.description,"executable":row.executable,"arguments":row.arguments,"workingDirectory":row.working_directory,"environments":row.environments,"timeoutMs":row.timeout_ms,"conflictStrategy":row.conflict_strategy,"isDefault":row.is_default,"revision":row.revision,"createdAt":row.created_at,"updatedAt":row.updated_at})
}

fn run_configuration_receipt_json(
    receipt: &crate::modules::project::RunConfigurationMutationReceipt,
) -> Value {
    json!({"projectId":receipt.project_id,"runConfigurationId":receipt.run_configuration_id,"runConfigurationRevision":receipt.run_configuration_revision,"vaultRevision":receipt.vault_revision})
}

fn validate_run_configuration_transport(
    executable: &str,
    arguments: &[String],
    environments: &[String],
) -> Result<(), IpcError> {
    bounded_ref(executable, "executable")?;
    bounded(executable, 4_096, "executable")?;
    if arguments.len() > 128 {
        return Err(super::tauri::ipc_error_named(
            "validation",
            "too many child arguments",
        ));
    }
    for argument in arguments {
        bounded(argument, 4_096, "child argument")?;
    }
    if environments.is_empty() || environments.len() > 8 {
        return Err(super::tauri::ipc_error_named(
            "validation",
            "one to eight environments may be selected",
        ));
    }
    for environment in environments {
        bounded_ref(environment, "environment")?;
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RunConfigurationListRequest {
    vault_id: Option<String>,
    project: String,
}
#[tauri::command]
pub(crate) async fn run_configuration_list(
    state: State<'_, DesktopProjectState>,
    request: RunConfigurationListRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    let service = state.run_configurations.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let rows = service
            .list(request.vault_id.as_deref(), &request.project)
            .map_err(credential_error)?;
        Ok(json!({"items":rows.iter().map(run_configuration_json).collect::<Vec<_>>(),"total":rows.len()}))
    })
    .await
    .map_err(|_| internal("run configuration list task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RunConfigurationCreateRequest {
    vault_id: Option<String>,
    project: String,
    name: String,
    description: Option<String>,
    executable: String,
    #[serde(default)]
    arguments: Vec<String>,
    working_directory: Option<String>,
    environments: Vec<String>,
    timeout_ms: Option<u64>,
    conflict_strategy: Option<String>,
    #[serde(default)]
    is_default: bool,
}
#[tauri::command]
pub(crate) async fn run_configuration_create(
    state: State<'_, DesktopProjectState>,
    request: RunConfigurationCreateRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.name, "run configuration name")?;
    validate_run_configuration_transport(
        &request.executable,
        &request.arguments,
        &request.environments,
    )?;
    if let Some(strategy) = request.conflict_strategy.as_deref() {
        execution_conflict_strategy(Some(strategy))?;
    }
    let service = state.run_configurations.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .create(
                request.vault_id.as_deref(),
                &request.project,
                &request.name,
                request.description,
                &request.executable,
                &request.arguments,
                request.working_directory.as_deref(),
                &request.environments,
                request.timeout_ms,
                request.conflict_strategy,
                request.is_default,
            )
            .map_err(credential_error)?;
        Ok(run_configuration_receipt_json(&receipt))
    })
    .await
    .map_err(|_| internal("run configuration create task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RunConfigurationUpdateRequest {
    vault_id: Option<String>,
    project: String,
    run_configuration: String,
    revision: Option<u64>,
    name: Option<String>,
    description: Option<String>,
    executable: Option<String>,
    arguments: Option<Vec<String>>,
    working_directory: Option<String>,
    #[serde(default)]
    clear_working_directory: bool,
    environments: Option<Vec<String>>,
    timeout_ms: Option<u64>,
    #[serde(default)]
    clear_timeout_ms: bool,
    conflict_strategy: Option<String>,
    #[serde(default)]
    clear_conflict_strategy: bool,
    is_default: Option<bool>,
}
#[tauri::command]
pub(crate) async fn run_configuration_update(
    state: State<'_, DesktopProjectState>,
    request: RunConfigurationUpdateRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.run_configuration, "run configuration")?;
    if let Some(name) = request.name.as_deref() {
        bounded_ref(name, "run configuration name")?;
    }
    if let Some(executable) = request.executable.as_deref() {
        bounded_ref(executable, "executable")?;
    }
    if let Some(arguments) = &request.arguments {
        if arguments.len() > 128 {
            return Err(super::tauri::ipc_error_named(
                "validation",
                "too many child arguments",
            ));
        }
        for argument in arguments {
            bounded(argument, 4_096, "child argument")?;
        }
    }
    if let Some(environments) = &request.environments {
        if environments.is_empty() || environments.len() > 8 {
            return Err(super::tauri::ipc_error_named(
                "validation",
                "one to eight environments may be selected",
            ));
        }
        for environment in environments {
            bounded_ref(environment, "environment")?;
        }
    }
    if let Some(strategy) = request.conflict_strategy.as_deref() {
        execution_conflict_strategy(Some(strategy))?;
    }
    let service = state.run_configurations.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let revision = match request.revision {
            Some(revision) => revision,
            None => {
                service
                    .get(
                        request.vault_id.as_deref(),
                        &request.project,
                        &request.run_configuration,
                    )
                    .map_err(credential_error)?
                    .revision
            }
        };
        // Clear flags win over simultaneous values, mirroring project update.
        let patch = RunConfigurationPatch {
            name: request.name,
            description: request.description.map(Some),
            executable: request.executable,
            arguments: request.arguments,
            working_directory: if request.clear_working_directory {
                Some(None)
            } else {
                request.working_directory.map(Some)
            },
            environments: request.environments,
            timeout_ms: if request.clear_timeout_ms {
                Some(None)
            } else {
                request.timeout_ms.map(Some)
            },
            conflict_strategy: if request.clear_conflict_strategy {
                Some(None)
            } else {
                request.conflict_strategy.map(Some)
            },
            is_default: request.is_default,
        };
        let receipt = service
            .update(
                request.vault_id.as_deref(),
                &request.project,
                &request.run_configuration,
                revision,
                patch,
            )
            .map_err(credential_error)?;
        Ok(run_configuration_receipt_json(&receipt))
    })
    .await
    .map_err(|_| internal("run configuration update task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RunConfigurationRefRequest {
    vault_id: Option<String>,
    project: String,
    run_configuration: String,
}
#[tauri::command]
pub(crate) async fn run_configuration_remove(
    state: State<'_, DesktopProjectState>,
    request: RunConfigurationRefRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.run_configuration, "run configuration")?;
    let service = state.run_configurations.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .remove(
                request.vault_id.as_deref(),
                &request.project,
                &request.run_configuration,
            )
            .map_err(credential_error)?;
        Ok(run_configuration_receipt_json(&receipt))
    })
    .await
    .map_err(|_| internal("run configuration remove task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RunConfigurationDuplicateRequest {
    vault_id: Option<String>,
    project: String,
    run_configuration: String,
    name: String,
}
#[tauri::command]
pub(crate) async fn run_configuration_duplicate(
    state: State<'_, DesktopProjectState>,
    request: RunConfigurationDuplicateRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded_ref(&request.run_configuration, "run configuration")?;
    bounded_ref(&request.name, "run configuration name")?;
    let service = state.run_configurations.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .duplicate(
                request.vault_id.as_deref(),
                &request.project,
                &request.run_configuration,
                &request.name,
            )
            .map_err(credential_error)?;
        Ok(run_configuration_receipt_json(&receipt))
    })
    .await
    .map_err(|_| internal("run configuration duplicate task failed"))?
}

/// Resolves profile/vault/project stable ids for machine-local root storage.
/// The root mapping is keyed by ids, never by user-typed references.
fn resolve_root_ids(
    credential: &CredentialService,
    projects: &ProjectService,
    vault_id: Option<&str>,
    project_reference: &str,
) -> Result<(String, String, String), IpcError> {
    let profile_id = credential
        .status()
        .map_err(credential_error)?
        .profile_id
        .ok_or_else(|| {
            super::tauri::ipc_error_named(
                "validation",
                "no active profile is resolved for this session",
            )
        })?;
    let details = projects
        .get(vault_id, project_reference)
        .map_err(credential_error)?;
    Ok((profile_id, details.summary.vault_id, details.summary.id))
}

fn roots_error(error: ProjectRootsError) -> IpcError {
    super::tauri::ipc_error_named(error.category(), error.to_string())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProjectRootGetRequest {
    vault_id: Option<String>,
    project: String,
}
#[tauri::command]
pub(crate) async fn project_root_get(
    state: State<'_, DesktopProjectState>,
    request: ProjectRootGetRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    let roots = state.roots.clone();
    let credential = state.credential.clone();
    let projects = state.projects.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (profile_id, vault_id, project_id) = resolve_root_ids(
            &credential,
            &projects,
            request.vault_id.as_deref(),
            &request.project,
        )?;
        let path = roots
            .project_root(&profile_id, &vault_id, &project_id)
            .map(|path| path.to_string_lossy().into_owned());
        Ok(json!({"projectId":project_id,"path":path}))
    })
    .await
    .map_err(|_| internal("project root lookup task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProjectRootSetRequest {
    vault_id: Option<String>,
    project: String,
    path: String,
}
#[tauri::command]
pub(crate) async fn project_root_set(
    state: State<'_, DesktopProjectState>,
    request: ProjectRootSetRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    bounded(&request.path, 4_096, "project root path")?;
    if !std::path::Path::new(&request.path).is_absolute() {
        return Err(super::tauri::ipc_error_named(
            "validation",
            "project root must be an absolute directory path",
        ));
    }
    let roots = state.roots.clone();
    let credential = state.credential.clone();
    let projects = state.projects.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (profile_id, vault_id, project_id) = resolve_root_ids(
            &credential,
            &projects,
            request.vault_id.as_deref(),
            &request.project,
        )?;
        roots
            .set_project_root(
                &profile_id,
                &vault_id,
                &project_id,
                std::path::Path::new(&request.path),
            )
            .map_err(roots_error)?;
        Ok(json!({"projectId":project_id,"path":request.path}))
    })
    .await
    .map_err(|_| internal("project root save task failed"))?
}

#[tauri::command]
pub(crate) async fn project_root_clear(
    state: State<'_, DesktopProjectState>,
    request: ProjectRootGetRequest,
) -> Result<Value, IpcError> {
    bounded_ref(&request.project, "project")?;
    let roots = state.roots.clone();
    let credential = state.credential.clone();
    let projects = state.projects.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (profile_id, vault_id, project_id) = resolve_root_ids(
            &credential,
            &projects,
            request.vault_id.as_deref(),
            &request.project,
        )?;
        roots
            .clear_project_root(&profile_id, &vault_id, &project_id)
            .map_err(roots_error)?;
        Ok(json!({"projectId":project_id,"path":null}))
    })
    .await
    .map_err(|_| internal("project root clear task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProjectPickDirectoryRequest {
    purpose: String,
    default_path: Option<String>,
}
#[tauri::command]
pub(crate) async fn project_pick_directory(
    request: ProjectPickDirectoryRequest,
) -> Result<Value, IpcError> {
    if request.purpose != "project-root-directory" {
        return Err(super::tauri::ipc_error_named(
            "validation",
            "directory picker purpose is invalid",
        ));
    }
    if let Some(path) = request.default_path.as_deref() {
        bounded(path, 4_096, "default path")?;
    }
    tauri::async_runtime::spawn_blocking(move || {
        let mut dialog = rfd::FileDialog::new();
        if let Some(path) = request.default_path {
            dialog = dialog.set_directory(path);
        }
        Ok(json!({"path": dialog
            .pick_folder()
            .map(|p| p.to_string_lossy().into_owned())}))
    })
    .await
    .map_err(|_| internal("directory picker task failed"))?
}

#[cfg(test)]
mod tests {
    use super::{EnvironmentImportRequest, conflict_strategy};
    use crate::modules::environment::DotenvConflictStrategy;

    #[test]
    fn conflict_strategies_are_explicit_and_fail_closed() {
        assert!(matches!(
            conflict_strategy(None),
            Ok(DotenvConflictStrategy::Reject)
        ));
        assert!(matches!(
            conflict_strategy(Some("skip")),
            Ok(DotenvConflictStrategy::Skip)
        ));
        assert!(matches!(
            conflict_strategy(Some("replace")),
            Ok(DotenvConflictStrategy::Replace)
        ));
        assert!(conflict_strategy(Some("merge")).is_err());
    }

    #[test]
    fn import_transport_rejects_unknown_fields() {
        assert!(
            serde_json::from_str::<EnvironmentImportRequest>(
                r#"{"project":"p","environment":"e","content":"A=1","conflictStrategy":"skip"}"#
            )
            .is_ok()
        );
        assert!(
            serde_json::from_str::<EnvironmentImportRequest>(
                r#"{"project":"p","environment":"e","content":"A=1","unknown":true}"#
            )
            .is_err()
        );
    }
}
