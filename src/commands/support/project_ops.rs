//! Shared thin adapters for project, environment, execution, and usage routes.

use clap::ArgMatches;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::commands::support::credential::{
    credential_error, explicit, flag, json_outcome, json_requested, text_outcome, unlock,
};
use crate::core::context::AppContext;
use crate::core::contracts::{
    CommandInvocation, CommandOutcome, ProjectRootStore, ProjectRootStoreError,
};
use crate::core::errors::AppError;
use crate::modules::activity::{UsageListRequest, UsageService};
use crate::modules::environment::{
    DotenvConflictStrategy, EnvironmentService, EnvironmentVariableInput,
    EnvironmentVariableSourceInput, EnvironmentVariableUpdate,
};
use crate::modules::execution::{
    ExecutionService, ManagedRunPreview, ManagedRunRequest, ManagedRunResult,
};
use crate::modules::project::{
    ProjectError, ProjectService, RunConfigurationPatch, RunConfigurationService,
    RunConfigurationSummary,
};

fn project_error(error: ProjectError) -> AppError {
    credential_error(error)
}
fn positional<'a>(matches: &'a ArgMatches, id: &str) -> Result<&'a str, AppError> {
    matches
        .get_one::<String>(id)
        .map(String::as_str)
        .ok_or_else(|| AppError::usage(format!("missing required positional `{id}`")))
}
fn vault(matches: &ArgMatches) -> Option<String> {
    explicit(matches, "vault")
}
fn project_service(context: &AppContext) -> Result<std::sync::Arc<ProjectService>, AppError> {
    context.services().project_service::<ProjectService>()
}
fn environment_service(
    context: &AppContext,
) -> Result<std::sync::Arc<EnvironmentService>, AppError> {
    context
        .services()
        .environment_service::<EnvironmentService>()
}
fn usage_service(context: &AppContext) -> Result<std::sync::Arc<UsageService>, AppError> {
    context.services().usage_service::<UsageService>()
}
fn execution_service(context: &AppContext) -> Result<std::sync::Arc<ExecutionService>, AppError> {
    context.services().execution_service::<ExecutionService>()
}
fn run_configuration_service(
    context: &AppContext,
) -> Result<std::sync::Arc<RunConfigurationService>, AppError> {
    context
        .services()
        .run_configuration_service::<RunConfigurationService>()
}
fn project_roots(context: &AppContext) -> Result<std::sync::Arc<dyn ProjectRootStore>, AppError> {
    context.services().project_root_store()
}
fn roots_error(error: ProjectRootStoreError) -> AppError {
    match error.category() {
        "validation" => AppError::usage(error.to_string()),
        _ => AppError::internal(error.to_string()),
    }
}
fn repeated_values(matches: &ArgMatches, id: &str) -> Vec<String> {
    matches
        .get_many::<String>(id)
        .map(|values| values.cloned().collect())
        .unwrap_or_default()
}
fn optional_timeout_ms(matches: &ArgMatches) -> Result<Option<u64>, AppError> {
    match explicit(matches, "timeout-ms") {
        Some(raw) => raw
            .parse::<u64>()
            .map(Some)
            .map_err(|_| AppError::usage("--timeout-ms expects a whole number of milliseconds")),
        None => Ok(None),
    }
}
fn optional_conflict_strategy(matches: &ArgMatches) -> Result<Option<String>, AppError> {
    match explicit(matches, "on-conflict") {
        Some(raw) if matches!(raw.as_str(), "reject" | "lastWins") => Ok(Some(raw)),
        Some(_) => Err(AppError::usage("--on-conflict expects reject or lastWins")),
        None => Ok(None),
    }
}
pub(crate) fn run_configuration_summary_json(row: &RunConfigurationSummary) -> Value {
    json!({"id":row.id,"projectId":row.project_id,"vaultId":row.vault_id,"name":row.name,"description":row.description,"executable":row.executable,"arguments":row.arguments,"workingDirectory":row.working_directory,"environments":row.environments,"timeoutMs":row.timeout_ms,"conflictStrategy":row.conflict_strategy,"isDefault":row.is_default,"revision":row.revision,"createdAt":row.created_at,"updatedAt":row.updated_at})
}
fn run_config_receipt_json(
    receipt: &crate::modules::project::RunConfigurationMutationReceipt,
) -> Value {
    json!({"projectId":receipt.project_id,"runConfigurationId":receipt.run_configuration_id,"runConfigurationRevision":receipt.run_configuration_revision,"vaultRevision":receipt.vault_revision})
}

pub(crate) fn project_summary_json(row: &crate::modules::project::ProjectSummary) -> Value {
    json!({"id":row.id,"vaultId":row.vault_id,"name":row.name,"description":row.description,"icon":row.icon,"color":row.color,"workingDirectory":row.working_directory,"defaultEnvironmentId":row.default_environment_id,"environmentCount":row.environment_count,"variableCount":row.variable_count,"revision":row.revision,"createdAt":row.created_at,"updatedAt":row.updated_at,"lastUsedAt":row.last_used_at})
}
pub(crate) fn environment_summary_json(
    row: &crate::modules::environment::EnvironmentSummary,
) -> Value {
    json!({"id":row.id,"projectId":row.project_id,"vaultId":row.vault_id,"name":row.name,"description":row.description,"workingDirectory":row.working_directory,"variableCount":row.variable_count,"sensitiveCount":row.sensitive_count,"revision":row.revision,"createdAt":row.created_at,"updatedAt":row.updated_at,"isDefault":row.is_default})
}
fn mutation_json(receipt: &crate::modules::project::ProjectMutationReceipt) -> Value {
    json!({"projectId":receipt.project_id,"projectRevision":receipt.project_revision,"vaultRevision":receipt.vault_revision})
}
fn env_mutation_json(receipt: &crate::modules::environment::EnvironmentMutationReceipt) -> Value {
    json!({"projectId":receipt.project_id,"environmentId":receipt.environment_id,"environmentRevision":receipt.environment_revision,"vaultRevision":receipt.vault_revision})
}

pub(crate) fn run_project_create(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let receipt = project_service(context)?
        .create(
            vault(matches).as_deref(),
            positional(matches, "name")?,
            explicit(matches, "description"),
            explicit(matches, "icon"),
            explicit(matches, "color"),
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&mutation_json(&receipt))
    } else {
        Ok(text_outcome(format!(
            "Project created (id {}).",
            receipt.project_id
        )))
    }
}
pub(crate) fn run_project_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let rows = project_service(context)?
        .list(
            vault(matches).as_deref(),
            explicit(matches, "query").as_deref(),
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(
            &json!({"items":rows.iter().map(project_summary_json).collect::<Vec<_>>(),"total":rows.len()}),
        )
    } else {
        Ok(text_outcome(
            rows.iter()
                .map(|row| {
                    format!(
                        "{}\t{} environments\t{} variables",
                        row.name, row.environment_count, row.variable_count
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ))
    }
}
pub(crate) fn run_project_show(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let details = project_service(context)?
        .get(vault(matches).as_deref(), positional(matches, "project")?)
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(
            &json!({"project":project_summary_json(&details.summary),"environments":details.environments.iter().map(environment_summary_json).collect::<Vec<_>>() }),
        )
    } else {
        Ok(text_outcome(format!(
            "{}\nrevision: {}\nenvironments: {}",
            details.summary.name,
            details.summary.revision,
            details
                .environments
                .iter()
                .map(|e| e.name.clone())
                .collect::<Vec<_>>()
                .join(", ")
        )))
    }
}
pub(crate) fn run_project_edit(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let service = project_service(context)?;
    let reference = positional(matches, "project")?;
    let current = service
        .get(vault(matches).as_deref(), reference)
        .map_err(project_error)?
        .summary;
    let receipt = service
        .update(
            vault(matches).as_deref(),
            reference,
            current.revision,
            explicit(matches, "name").as_deref(),
            explicit(matches, "description").map(Some),
            // Clear flags win over simultaneous values, mirroring
            // `run_folder_edit`: absent = keep, present = replace.
            if flag(matches, "clear-icon") {
                Some(None)
            } else {
                explicit(matches, "icon").map(Some)
            },
            if flag(matches, "clear-color") {
                Some(None)
            } else {
                explicit(matches, "color").map(Some)
            },
            if flag(matches, "clear-working-directory") {
                Some(None)
            } else {
                explicit(matches, "working-directory").map(Some)
            },
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&mutation_json(&receipt))
    } else {
        Ok(text_outcome("Project updated."))
    }
}
pub(crate) fn run_project_rename(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let receipt = project_service(context)?
        .rename(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            positional(matches, "new-name")?,
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&mutation_json(&receipt))
    } else {
        Ok(text_outcome("Project renamed."))
    }
}
pub(crate) fn run_project_remove(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let confirmation = explicit(matches, "confirm-name")
        .or_else(|| positional(matches, "project").ok().map(str::to_owned));
    let confirmation =
        confirmation.ok_or_else(|| AppError::usage("project removal requires --confirm-name"))?;
    let receipt = project_service(context)?
        .remove(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            &confirmation,
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&mutation_json(&receipt))
    } else {
        Ok(text_outcome("Project removed."))
    }
}
pub(crate) fn run_project_duplicate(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let receipt = project_service(context)?
        .duplicate(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            positional(matches, "new-name")?,
            flag(matches, "copy-direct-values"),
            flag(matches, "authorize-copy"),
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&mutation_json(&receipt))
    } else {
        Ok(text_outcome("Project duplicated."))
    }
}
pub(crate) fn run_project_default_env(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let receipt = project_service(context)?
        .set_default_environment(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            explicit(matches, "environment").as_deref(),
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&mutation_json(&receipt))
    } else {
        Ok(text_outcome("Default environment updated."))
    }
}

pub(crate) fn run_env_create(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let receipt = environment_service(context)?
        .create(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            positional(matches, "name")?,
            explicit(matches, "description"),
            explicit(matches, "working-directory"),
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&env_mutation_json(&receipt))
    } else {
        Ok(text_outcome(format!(
            "Environment created (id {}).",
            receipt.environment_id
        )))
    }
}
pub(crate) fn run_env_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let rows = environment_service(context)?
        .list(vault(matches).as_deref(), positional(matches, "project")?)
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(
            &json!({"items":rows.iter().map(environment_summary_json).collect::<Vec<_>>(),"total":rows.len()}),
        )
    } else {
        Ok(text_outcome(
            rows.iter()
                .map(|row| {
                    format!(
                        "{}\t{} variables{}",
                        row.name,
                        row.variable_count,
                        if row.is_default { "\tdefault" } else { "" }
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ))
    }
}
pub(crate) fn run_env_show(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let details = environment_service(context)?
        .get(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            positional(matches, "environment")?,
        )
        .map_err(project_error)?;
    let variables = details
        .variables
        .iter()
        .map(|v|json!({"id":v.id,"name":v.name,"sourceKind":v.source_kind,"credentialId":v.credential_id,"fieldKey":v.field_key,"sensitive":v.sensitive,"description":v.description,"required":v.required,"revision":v.revision,"createdAt":v.created_at,"updatedAt":v.updated_at,"empty":v.empty}))
        .collect::<Vec<_>>();
    let history_only = flag(matches, "history") && !flag(matches, "variables");
    let variables_only = flag(matches, "variables") && !flag(matches, "history");
    if json_requested(matches, invocation.json_requested()) {
        if variables_only {
            json_outcome(&json!({"items":variables,"total":details.variables.len()}))
        } else if history_only {
            json_outcome(
                &json!({"environment":environment_summary_json(&details.summary),"revisionHistory":details.revision_history}),
            )
        } else {
            json_outcome(
                &json!({"environment":environment_summary_json(&details.summary),"variables":variables,"revisionHistory":details.revision_history}),
            )
        }
    } else if variables_only {
        Ok(text_outcome(
            details
                .variables
                .iter()
                .map(|v| {
                    format!(
                        "{}\t{}\t{}",
                        v.name,
                        v.source_kind,
                        if v.empty { "empty" } else { "set" }
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ))
    } else if history_only {
        Ok(text_outcome(details.revision_history.join("\n")))
    } else {
        Ok(text_outcome(format!(
            "{}\nvariables: {}\nhistory entries: {}",
            details.summary.name,
            details
                .variables
                .iter()
                .map(|v| format!("{} ({})", v.name, v.source_kind))
                .collect::<Vec<_>>()
                .join(", "),
            details.revision_history.len()
        )))
    }
}
pub(crate) fn run_env_edit(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let service = environment_service(context)?;
    let project = positional(matches, "project")?;
    let environment = positional(matches, "environment")?;
    let current = service
        .get(vault(matches).as_deref(), project, environment)
        .map_err(project_error)?
        .summary;
    let receipt = service
        .update_metadata(
            vault(matches).as_deref(),
            project,
            environment,
            current.revision,
            explicit(matches, "name").as_deref(),
            explicit(matches, "description").map(Some),
            if flag(matches, "clear-working-directory") {
                Some(None)
            } else {
                explicit(matches, "working-directory").map(Some)
            },
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&env_mutation_json(&receipt))
    } else {
        Ok(text_outcome("Environment updated."))
    }
}
pub(crate) fn run_env_remove(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let env = positional(matches, "environment")?;
    let confirmation = explicit(matches, "confirm-name").unwrap_or_else(|| env.to_owned());
    let receipt = environment_service(context)?
        .remove(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            env,
            &confirmation,
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&env_mutation_json(&receipt))
    } else {
        Ok(text_outcome("Environment removed."))
    }
}
pub(crate) fn run_env_clone(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let receipt = environment_service(context)?
        .clone_environment(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            positional(matches, "environment")?,
            positional(matches, "new-name")?,
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&env_mutation_json(&receipt))
    } else {
        Ok(text_outcome("Environment cloned."))
    }
}
pub(crate) fn run_env_validate(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let report = environment_service(context)?
        .validate(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            positional(matches, "environment")?,
            flag(matches, "strict"),
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(
            &json!({"valid":report.valid,"environmentId":report.environment_id,"issues":report.issues.iter().map(|i|json!({"variableName":i.variable_name,"code":i.code,"message":i.message,"severity":i.severity})).collect::<Vec<_>>() }),
        )
    } else {
        Ok(text_outcome(if report.valid {
            "Environment is valid.".into()
        } else {
            report
                .issues
                .iter()
                .map(|i| format!("{}: {}", i.code, i.message))
                .collect::<Vec<_>>()
                .join("\n")
        }))
    }
}
pub(crate) fn run_env_compare(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let report = environment_service(context)?
        .compare(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            positional(matches, "left")?,
            positional(matches, "right")?,
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(
            &json!({"leftEnvironmentId":report.left_environment_id,"rightEnvironmentId":report.right_environment_id,"differences":report.differences,"generatedAt":report.generated_at,"entries":report.entries.iter().map(|e|json!({"variableName":e.variable_name,"state":e.state,"valueChanged":e.value_changed,"sensitivityChanged":e.sensitivity_changed})).collect::<Vec<_>>() }),
        )
    } else {
        Ok(text_outcome(
            report
                .entries
                .iter()
                .filter(|e| e.state != "same")
                .map(|e| format!("{}\t{}", e.variable_name, e.state))
                .collect::<Vec<_>>()
                .join("\n"),
        ))
    }
}
pub(crate) fn run_env_import(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let path = positional(matches, "file")?;
    let bytes =
        std::fs::read(path).map_err(|_| AppError::usage("dotenv file could not be read"))?;
    let service = environment_service(context)?;
    let project = positional(matches, "project")?;
    let environment = positional(matches, "environment")?;
    if flag(matches, "dry-run") {
        let preview = service
            .preview_dotenv_import(vault(matches).as_deref(), project, environment, &bytes)
            .map_err(project_error)?;
        return json_outcome(
            &json!({"valid":preview.valid,"errors":preview.errors,"variables":preview.variables.iter().map(|v|json!({"name":v.name,"action":v.action,"conflict":v.conflict,"sensitive":v.sensitive})).collect::<Vec<_>>() }),
        );
    }
    let strategy = match explicit(matches, "on-conflict").as_deref() {
        Some("skip") => DotenvConflictStrategy::Skip,
        Some("replace") => DotenvConflictStrategy::Replace,
        _ => DotenvConflictStrategy::Reject,
    };
    let receipt = if let Some(only) = explicit(matches, "only") {
        let selected: Vec<String> = only
            .split(',')
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
            .collect();
        if selected.is_empty() {
            return Err(AppError::usage("--only requires at least one name"));
        }
        service
            .import_dotenv_selected(
                vault(matches).as_deref(),
                project,
                environment,
                &bytes,
                strategy,
                selected,
            )
            .map_err(project_error)?
    } else {
        service
            .import_dotenv(
                vault(matches).as_deref(),
                project,
                environment,
                &bytes,
                strategy,
            )
            .map_err(project_error)?
    };
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(
            &json!({"mutation":env_mutation_json(&receipt.mutation),"added":receipt.added,"updated":receipt.updated,"skipped":receipt.skipped}),
        )
    } else {
        Ok(text_outcome(format!(
            "Imported {} variables ({} updated, {} skipped).",
            receipt.added, receipt.updated, receipt.skipped
        )))
    }
}

fn variable_input(
    matches: &ArgMatches,
    frames: &mut std::collections::VecDeque<crate::security::secrets::SecretString>,
) -> Result<EnvironmentVariableInput, AppError> {
    let name = positional(matches, "variable")?.to_owned();
    let source = if let Some(credential) = explicit(matches, "credential-id") {
        EnvironmentVariableSourceInput::CredentialReference {
            credential_id: credential,
            field_key: explicit(matches, "field-key")
                .ok_or_else(|| AppError::usage("--field-key is required with --credential-id"))?,
        }
    } else {
        let value = if flag(matches, "value-stdin") {
            frames
                .pop_front()
                .ok_or_else(|| AppError::usage("missing protected variable value frame"))?
                .expose_secret()
                .to_owned()
        } else {
            explicit(matches, "value").ok_or_else(|| {
                AppError::usage("a direct value requires --value or --value-stdin")
            })?
        };
        EnvironmentVariableSourceInput::Direct {
            value: Zeroizing::new(value),
        }
    };
    Ok(EnvironmentVariableInput {
        name,
        source,
        sensitive: !flag(matches, "non-sensitive"),
        description: explicit(matches, "description"),
        required: flag(matches, "required"),
    })
}
pub(crate) fn run_env_variable_add(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let frame_count = usize::from(flag(matches, "value-stdin"));
    let (_credential, mut frames) = unlock(matches, context, frame_count)?;
    let input = variable_input(matches, &mut frames)?;
    let receipt = environment_service(context)?
        .add_variable(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            positional(matches, "environment")?,
            input,
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&env_mutation_json(&receipt))
    } else {
        Ok(text_outcome("Variable added."))
    }
}
pub(crate) fn run_env_variable_update(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let frame_count = usize::from(flag(matches, "value-stdin"));
    let (_credential, mut frames) = unlock(matches, context, frame_count)?;
    let source = if flag(matches, "value-stdin")
        || explicit(matches, "value").is_some()
        || explicit(matches, "credential-id").is_some()
    {
        let input = variable_input(matches, &mut frames)?;
        Some(input.source)
    } else {
        None
    };
    let update = EnvironmentVariableUpdate {
        rename: explicit(matches, "rename"),
        source,
        sensitive: if flag(matches, "sensitive") {
            Some(true)
        } else if flag(matches, "non-sensitive") {
            Some(false)
        } else {
            None
        },
        description: explicit(matches, "description").map(Some),
        required: if flag(matches, "required") {
            Some(true)
        } else if flag(matches, "optional") {
            Some(false)
        } else {
            None
        },
    };
    let receipt = environment_service(context)?
        .update_variable(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            positional(matches, "environment")?,
            positional(matches, "variable")?,
            update,
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&env_mutation_json(&receipt))
    } else {
        Ok(text_outcome("Variable updated."))
    }
}
pub(crate) fn run_env_variable_remove(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let variable = positional(matches, "variable")?;
    let confirmation = explicit(matches, "confirm-name");
    let receipt = environment_service(context)?
        .remove_variable(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            positional(matches, "environment")?,
            variable,
            confirmation.as_deref(),
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&env_mutation_json(&receipt))
    } else {
        Ok(text_outcome("Variable removed."))
    }
}

fn usage_request(matches: &ArgMatches) -> Result<UsageListRequest, AppError> {
    let limit = match explicit(matches, "limit") {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| AppError::usage("--limit expects a whole number"))?,
        None => 50,
    };
    Ok(UsageListRequest {
        vault_id: vault(matches),
        project_id: explicit(matches, "project-id"),
        environment_id: explicit(matches, "environment-id"),
        credential_id: explicit(matches, "credential-id"),
        execution_id: explicit(matches, "execution-id"),
        agent_id: explicit(matches, "agent-id"),
        event_type: explicit(matches, "event-type"),
        since: explicit(matches, "since"),
        until: explicit(matches, "until"),
        cursor: explicit(matches, "cursor"),
        limit,
    })
}

fn export_usage_value(path: &str, mode: &str, value: &Value) -> Result<CommandOutcome, AppError> {
    if path.is_empty() {
        return Err(AppError::usage("--export requires a non-empty path"));
    }
    let envelope = json!({
        "schemaVersion": 1,
        "generatedAt": crate::shared::time::format_canonical_timestamp(std::time::SystemTime::now()).unwrap_or_default(),
        "mode": mode,
        "result": value,
    });
    let serialized = serde_json::to_vec_pretty(&envelope)
        .map_err(|_| AppError::internal("usage export serialization failed"))?;
    if path == "-" {
        return Ok(text_outcome(
            String::from_utf8_lossy(&serialized).into_owned(),
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|_| {
        AppError::usage("the export file could not be created; it must be a new writable path")
    })?;
    {
        use std::io::Write as _;
        file.write_all(&serialized)
            .map_err(|_| AppError::internal("the export file could not be written"))?;
    }
    json_outcome(&json!({"exported":true,"path":path,"bytes":serialized.len()}))
}

pub(crate) fn run_usage_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let status = explicit(matches, "status");
    let active_only = flag(matches, "active");
    let executions_mode = flag(matches, "executions") || active_only;
    let request = usage_request(matches)?;
    let (mode, value) = if executions_mode {
        if request.cursor.is_some() {
            return Err(AppError::usage(
                "--cursor paginates events only; execution listings return the most recent rows",
            ));
        }
        if let Some(status) = status.as_deref()
            && !crate::modules::activity::model::valid_execution_status(status)
        {
            return Err(AppError::usage(
                "--status is not a known execution lifecycle status",
            ));
        }
        let rows = usage_service(context)?
            .list_executions(&request)
            .map_err(project_error)?;
        let rows = rows
            .into_iter()
            .filter(|row| {
                !active_only
                    || !crate::modules::activity::model::terminal_execution_status(&row.status)
            })
            .filter(|row| status.as_deref().is_none_or(|status| row.status == status))
            .collect::<Vec<_>>();
        (
            "executions",
            json!({"items":rows.iter().map(|r|json!({"id":r.id,"correlationId":r.correlation_id,"projectId":r.project_id,"projectName":r.project_name,"environmentNames":r.environment_names,"executable":r.executable,"status":r.status,"requestedAt":r.requested_at,"startedAt":r.started_at,"completedAt":r.completed_at,"durationMs":r.duration_ms,"exitCode":r.exit_code,"failureClassification":r.failure_classification,"profileId":r.profile_id,"agentId":r.agent_id,"requestSource":r.request_source,"runConfigurationId":r.run_configuration_id,"runConfigurationName":r.run_configuration_name,"conflictStrategy":r.conflict_strategy,"overriddenVariableCount":r.overridden_variable_count,"authorizedVariableCount":r.authorized_variable_count,"deliveredVariableCount":r.delivered_variable_count,"credentialReferenceCount":r.credential_reference_count})).collect::<Vec<_>>(),"total":rows.len()}),
        )
    } else {
        let page = usage_service(context)?
            .list_events(&request)
            .map_err(project_error)?;
        let mut events = page.events;
        if let Some(status) = status.as_deref() {
            events.retain(|event| event.status == status);
        }
        (
            "events",
            json!({"items":events,"nextCursor":page.next_cursor}),
        )
    };
    if let Some(path) = explicit(matches, "export") {
        return export_usage_value(&path, mode, &value);
    }
    if executions_mode || json_requested(matches, invocation.json_requested()) {
        json_outcome(&value)
    } else {
        let items = value["items"].as_array().cloned().unwrap_or_default();
        Ok(text_outcome(
            items
                .iter()
                .map(|item| {
                    format!(
                        "{}\t{}\t{}",
                        item["timestamp"].as_str().unwrap_or("-"),
                        item["eventType"].as_str().unwrap_or("-"),
                        item["status"].as_str().unwrap_or("-")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ))
    }
}
pub(crate) fn run_usage_stats(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let stats = usage_service(context)?
        .statistics(vault(matches).as_deref())
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(
            &json!({"totalEvents":stats.total_events,"totalExecutions":stats.total_executions,"byProject":stats.by_project,"byEnvironment":stats.by_environment,"byCredential":stats.by_credential,"byStatus":stats.by_status,"firstEventAt":stats.first_event_at,"lastEventAt":stats.last_event_at}),
        )
    } else {
        Ok(text_outcome(format!(
            "events: {}\nexecutions: {}",
            stats.total_events, stats.total_executions
        )))
    }
}
pub(crate) fn run_usage_show(
    matches: &ArgMatches,
    _invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let details = usage_service(context)?
        .get_execution(vault(matches).as_deref(), positional(matches, "execution")?)
        .map_err(project_error)?;
    let credential_references = details
        .credential_references
        .iter()
        .map(|(credential_id, credential_revision, field_key)| {
            json!({"credentialId":credential_id,"credentialRevision":credential_revision,"fieldKey":field_key})
        })
        .collect::<Vec<_>>();
    json_outcome(
        &json!({"execution":{"id":details.summary.id,"correlationId":details.summary.correlation_id,"projectId":details.summary.project_id,"projectName":details.summary.project_name,"environmentNames":details.summary.environment_names,"environmentIds":details.environment_ids,"environmentRevisions":details.environment_revisions,"credentialReferences":credential_references,"executable":details.summary.executable,"arguments":details.arguments,"workingDirectory":details.working_directory,"status":details.summary.status,"requestedAt":details.summary.requested_at,"startedAt":details.summary.started_at,"completedAt":details.summary.completed_at,"durationMs":details.summary.duration_ms,"exitCode":details.summary.exit_code,"failureClassification":details.summary.failure_classification,"profileId":details.summary.profile_id,"agentId":details.summary.agent_id,"requestSource":details.summary.request_source,"runConfigurationId":details.summary.run_configuration_id,"runConfigurationName":details.summary.run_configuration_name,"conflictStrategy":details.summary.conflict_strategy,"overriddenVariableCount":details.summary.overridden_variable_count,"authorizedVariableCount":details.summary.authorized_variable_count,"deliveredVariableCount":details.delivered_variable_count,"credentialReferenceCount":details.summary.credential_reference_count,"terminationReason":details.termination_reason,"cleanupOutcome":details.cleanup_outcome,"processId":details.process_id,"runnerProcessId":details.runner_process_id},"timeline":details.timeline}),
    )
}

fn managed_run_request(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<ManagedRunRequest, AppError> {
    if matches
        .get_many::<String>("secret")
        .is_some_and(|mut v| v.next().is_some())
    {
        return Err(AppError::usage(
            "--secret credential mappings are not implemented by the managed runner; bind credentials through project environments instead",
        ));
    }
    if matches
        .get_many::<String>("policy")
        .is_some_and(|mut v| v.next().is_some())
        || matches
            .get_many::<String>("grant")
            .is_some_and(|mut v| v.next().is_some())
    {
        return Err(AppError::usage(
            "stored policies and grants are not implemented; these execution flags fail closed rather than being ignored",
        ));
    }
    if explicit(matches, "agent").is_some() {
        return Err(AppError::usage(
            "authenticated agent execution is not implemented; --agent fails closed and no child process is started",
        ));
    }
    let timeout_ms =
        match explicit(matches, "timeout-ms") {
            Some(raw) => Some(raw.parse::<u64>().map_err(|_| {
                AppError::usage("--timeout-ms expects a whole number of milliseconds")
            })?),
            None => None,
        };
    let (credential, _frames) = unlock(matches, context, 0)?;
    let profile_id = credential
        .status()
        .ok()
        .and_then(|status| status.profile_id);
    let cwd = std::env::current_dir()
        .map_err(|_| AppError::usage("the working directory is unavailable"))?;
    let config = context
        .project_config()
        .discover(
            &cwd,
            explicit(matches, "config").as_deref(),
            flag(matches, "no-config"),
        )
        .map_err(|error| {
            AppError::usage(format!("project configuration failed closed: {error}"))
        })?;
    let project = explicit(matches, "project")
        .or_else(|| config.as_ref().map(|(_, config)| config.project.clone()))
        .ok_or_else(|| {
            AppError::usage("--project or exactly one non-secret project configuration is required")
        })?;
    let mut environments = matches
        .get_many::<String>("environment")
        .map(|values| values.cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    if environments.is_empty()
        && let Some((_, config)) = &config
    {
        if let Some(default) = &config.default_environment {
            environments.push(default.clone());
        } else if config.environments.len() == 1 {
            environments.push(config.environments[0].clone());
        }
    }
    let child = matches
        .get_many::<String>("child")
        .map(|values| values.cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    let Some((executable, arguments)) = child.split_first() else {
        return Err(AppError::usage("a child executable is required"));
    };
    Ok(ManagedRunRequest {
        vault_id: vault(matches),
        profile_id,
        project,
        environments,
        executable: executable.clone(),
        arguments: arguments.to_vec(),
        working_directory: explicit(matches, "working-directory").map(std::path::PathBuf::from),
        run_configuration_id: explicit(matches, "run-config"),
        conflict_strategy: explicit(matches, "on-conflict")
            .map(|raw| {
                crate::modules::environment::ExecutionConflictStrategy::from_wire(&raw)
                    .ok_or_else(|| AppError::usage("--on-conflict expects reject or lastWins"))
            })
            .transpose()?,
        confirmed: flag(matches, "confirm"),
        timeout_ms,
        capture_output: json_requested(matches, invocation.json_requested()),
        request_source: "cli".into(),
        agent_id: None,
    })
}

fn preview_outcome(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    preview: &ManagedRunPreview,
) -> Result<CommandOutcome, AppError> {
    if json_requested(matches, invocation.json_requested()) {
        return json_outcome(&json!({
            "dryRun": true,
            "vaultId": preview.vault_id,
            "projectId": preview.project_id,
            "projectName": preview.project_name,
            "environments": preview.environment_ids.iter().zip(preview.environment_names.iter()).zip(preview.environment_revisions.iter()).map(|((id, name), revision)| json!({"id":id,"name":name,"revision":revision})).collect::<Vec<_>>(),
            "executable": preview.executable,
            "resolvedExecutable": preview.resolved_executable,
            "arguments": preview.arguments,
            "workingDirectory": preview.working_directory,
            "workingDirectorySource": preview.working_directory_source,
            "conflictStrategy": preview.conflict_strategy,
            "overriddenVariableCount": preview.overridden_variable_count,
            "runConfigurationId": preview.run_configuration_id,
            "runConfigurationName": preview.run_configuration_name,
            "authorizedVariableCount": preview.authorized_variable_count,
            "deliveredVariableCount": preview.delivered_variable_count,
            "sourceKinds": preview.source_kinds.iter().cloned().collect::<std::collections::BTreeMap<_,_>>(),
            "sensitiveVariableCount": preview.sensitive_variable_count,
            "credentialReferenceCount": preview.credential_reference_count,
        }));
    }
    Ok(text_outcome(format!(
        "Dry run: no child process will be started and no usage record will be written.\nproject: {}\nenvironments: {}\nexecutable: {} -> {}\nworking directory: {} ({})\nconflict strategy: {} (overridden: {})\nvariables authorized: {} (delivered: {})\nsource kinds: {}\nsensitive variables: {}\ncredential references: {}",
        preview.project_name,
        preview.environment_names.join(", "),
        preview.executable,
        preview
            .resolved_executable
            .as_deref()
            .unwrap_or("unresolved"),
        preview.working_directory,
        preview.working_directory_source,
        preview.conflict_strategy,
        preview.overridden_variable_count,
        preview.authorized_variable_count,
        preview.delivered_variable_count,
        preview
            .source_kinds
            .iter()
            .map(|(kind, count)| format!("{kind}={count}"))
            .collect::<Vec<_>>()
            .join(", "),
        preview.sensitive_variable_count,
        preview.credential_reference_count,
    )))
}

fn managed_run_outcome(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    result: &ManagedRunResult,
) -> Result<CommandOutcome, AppError> {
    let exit_code = if result.timed_out {
        124
    } else if result.output_limit {
        143
    } else if let Some(code) = result.exit_code {
        u8::try_from(code).unwrap_or(1)
    } else if let Some(signal) = result.signal {
        u8::try_from(128 + signal).unwrap_or(1)
    } else {
        1
    };
    if json_requested(matches, invocation.json_requested()) {
        let outcome = json_outcome(
            &json!({"executionId":result.execution_id,"status":result.status,"exitCode":result.exit_code,"signal":result.signal,"stdout":result.stdout.as_ref().map(|v|String::from_utf8_lossy(v.as_slice()).into_owned()),"stderr":result.stderr.as_ref().map(|v|String::from_utf8_lossy(v.as_slice()).into_owned()),"timedOut":result.timed_out,"outputLimit":result.output_limit,"durationMs":result.duration_ms}),
        )?;
        Ok(CommandOutcome::with_exit_code(
            exit_code,
            outcome.stdout().map(str::to_owned),
        ))
    } else {
        Ok(CommandOutcome::with_exit_code(exit_code, None))
    }
}

pub(crate) fn run_managed(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let request = managed_run_request(matches, invocation, context)?;
    if flag(matches, "dry-run") {
        let preview = execution_service(context)?
            .preview(&request)
            .map_err(project_error)?;
        return preview_outcome(matches, invocation, &preview);
    }
    let result = execution_service(context)?
        .run_managed(request)
        .map_err(project_error)?;
    managed_run_outcome(matches, invocation, &result)
}

pub(crate) fn run_run_config_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let rows = run_configuration_service(context)?
        .list(vault(matches).as_deref(), positional(matches, "project")?)
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(
            &json!({"items":rows.iter().map(run_configuration_summary_json).collect::<Vec<_>>(),"total":rows.len()}),
        )
    } else {
        Ok(text_outcome(
            rows.iter()
                .map(|row| {
                    let marker = if row.is_default { " (default)" } else { "" };
                    format!(
                        "{}{}\t{}\t{}",
                        row.name,
                        marker,
                        row.executable,
                        row.environments.join(", ")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
        ))
    }
}

pub(crate) fn run_run_config_create(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let executable = explicit(matches, "executable")
        .ok_or_else(|| AppError::usage("--executable is required"))?;
    let receipt = run_configuration_service(context)?
        .create(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            positional(matches, "name")?,
            explicit(matches, "description"),
            &executable,
            &repeated_values(matches, "arg"),
            explicit(matches, "working-directory").as_deref(),
            &repeated_values(matches, "environment"),
            optional_timeout_ms(matches)?,
            optional_conflict_strategy(matches)?,
            flag(matches, "default"),
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&run_config_receipt_json(&receipt))
    } else {
        Ok(text_outcome(format!(
            "Run configuration created (id {}).",
            receipt.run_configuration_id
        )))
    }
}

pub(crate) fn run_run_config_edit(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let service = run_configuration_service(context)?;
    let project = positional(matches, "project")?;
    let reference = positional(matches, "run-config")?;
    let current = service
        .get(vault(matches).as_deref(), project, reference)
        .map_err(project_error)?;
    let arguments = if flag(matches, "clear-args") {
        Some(Vec::new())
    } else {
        let values = repeated_values(matches, "arg");
        // clap cannot distinguish "flag absent" from "flag present with no
        // values" for repeated options; `explicit` on the first occurrence
        // is the established presence check used by this adapter layer.
        if matches!(
            matches.value_source("arg"),
            Some(clap::parser::ValueSource::CommandLine)
        ) || !values.is_empty()
        {
            Some(values)
        } else {
            None
        }
    };
    let environments = {
        let values = repeated_values(matches, "environment");
        if matches!(
            matches.value_source("environment"),
            Some(clap::parser::ValueSource::CommandLine)
        ) || !values.is_empty()
        {
            Some(values)
        } else {
            None
        }
    };
    let patch = RunConfigurationPatch {
        name: explicit(matches, "name"),
        description: explicit(matches, "description").map(Some),
        executable: explicit(matches, "executable"),
        arguments,
        working_directory: if flag(matches, "clear-working-directory") {
            Some(None)
        } else {
            explicit(matches, "working-directory").map(Some)
        },
        environments,
        timeout_ms: if flag(matches, "clear-timeout") {
            Some(None)
        } else {
            optional_timeout_ms(matches)?.map(Some)
        },
        conflict_strategy: if flag(matches, "clear-on-conflict") {
            Some(None)
        } else {
            optional_conflict_strategy(matches)?.map(Some)
        },
        is_default: if flag(matches, "default") {
            Some(true)
        } else if flag(matches, "no-default") {
            Some(false)
        } else {
            None
        },
    };
    let receipt = service
        .update(
            vault(matches).as_deref(),
            project,
            reference,
            current.revision,
            patch,
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&run_config_receipt_json(&receipt))
    } else {
        Ok(text_outcome("Run configuration updated."))
    }
}

pub(crate) fn run_run_config_duplicate(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let receipt = run_configuration_service(context)?
        .duplicate(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            positional(matches, "run-config")?,
            positional(matches, "new-name")?,
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&run_config_receipt_json(&receipt))
    } else {
        Ok(text_outcome(format!(
            "Run configuration duplicated (id {}).",
            receipt.run_configuration_id
        )))
    }
}

pub(crate) fn run_run_config_remove(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let _ = crate::commands::support::credential::unlocked_service(matches, context)?;
    let receipt = run_configuration_service(context)?
        .remove(
            vault(matches).as_deref(),
            positional(matches, "project")?,
            positional(matches, "run-config")?,
        )
        .map_err(project_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&run_config_receipt_json(&receipt))
    } else {
        Ok(text_outcome("Run configuration removed."))
    }
}

fn resolve_root_ids_cli(
    matches: &ArgMatches,
    context: &AppContext,
    project_reference: &str,
) -> Result<(String, String, String), AppError> {
    let credential = crate::commands::support::credential::unlocked_service(matches, context)?;
    let profile_id = credential
        .status()
        .map_err(project_error)?
        .profile_id
        .ok_or_else(|| AppError::usage("no active profile is resolved for this session"))?;
    let details = project_service(context)?
        .get(vault(matches).as_deref(), project_reference)
        .map_err(project_error)?;
    Ok((profile_id, details.summary.vault_id, details.summary.id))
}

pub(crate) fn run_project_root_show(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let project_reference = positional(matches, "project")?;
    let (profile_id, vault_id, project_id) =
        resolve_root_ids_cli(matches, context, project_reference)?;
    let path = project_roots(context)?.project_root(&profile_id, &vault_id, &project_id);
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "projectId": project_id,
            "path": path.as_ref().map(|p| p.to_string_lossy().into_owned()),
        }))
    } else {
        Ok(text_outcome(match &path {
            Some(path) => path.to_string_lossy().into_owned(),
            None => "No machine-local root is mapped for this project.".to_owned(),
        }))
    }
}

pub(crate) fn run_project_root_set(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let project_reference = positional(matches, "project")?;
    let raw_path = positional(matches, "path")?;
    let path = std::path::Path::new(raw_path);
    if !path.is_absolute() {
        return Err(AppError::usage(
            "project root must be an absolute directory path",
        ));
    }
    let (profile_id, vault_id, project_id) =
        resolve_root_ids_cli(matches, context, project_reference)?;
    project_roots(context)?
        .set_project_root(&profile_id, &vault_id, &project_id, path)
        .map_err(roots_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({"projectId":project_id,"path":raw_path}))
    } else {
        Ok(text_outcome("Project root saved locally."))
    }
}

pub(crate) fn run_project_root_clear(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let project_reference = positional(matches, "project")?;
    let (profile_id, vault_id, project_id) =
        resolve_root_ids_cli(matches, context, project_reference)?;
    project_roots(context)?
        .clear_project_root(&profile_id, &vault_id, &project_id)
        .map_err(roots_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({"projectId":project_id,"path":null}))
    } else {
        Ok(text_outcome("Project root cleared."))
    }
}
