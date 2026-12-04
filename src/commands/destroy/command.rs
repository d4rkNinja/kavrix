//! Execution adapter for `kavrix destroy`.

use std::io::IsTerminal;

use clap::ArgMatches;
use serde_json::json;

use crate::commands::support::credential::{
    credential_error, explicit, flag, json_requested, unlock, usage,
};
use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::{AppError, ErrorCode};
use crate::modules::vault::{DestroyConfirmationRequest, DestroyDatabasePlan, VaultService};
use crate::presentation::terminal::sanitize_control_text;

fn print_destroy_preview(plan: &DestroyDatabasePlan) {
    eprintln!("WARNING: irreversible Kavrix database destruction");
    eprintln!("profile: {}", sanitize_control_text(&plan.profile_id));
    eprintln!("database: {}", sanitize_control_text(&plan.database_id));
    eprintln!("revision: {}", plan.database_revision);
    eprintln!("vaults: {}", plan.vault_count);
    eprintln!("storage: {}", sanitize_control_text(&plan.storage_target));
    eprintln!("artifacts selected for deletion:");
    for artifact in &plan.artifacts {
        eprintln!("  - {}", sanitize_control_text(artifact));
    }
    for warning in &plan.warnings {
        eprintln!("warning: {}", sanitize_control_text(warning));
    }
    eprintln!("Type exactly: {}", plan.required_database_confirmation);
}

fn prompt_exact(prompt: &str) -> Result<String, AppError> {
    dialoguer::Input::new()
        .with_prompt(prompt.to_owned())
        .allow_empty(false)
        .interact_text()
        .map_err(|_| AppError::new(ErrorCode::ConfirmationRequired, "confirmation failed"))
}

fn destroy_json(receipt: &crate::modules::vault::DestroyDatabaseReceipt) -> serde_json::Value {
    json!({
        "complete": receipt.complete,
        "profileId": sanitize_control_text(&receipt.profile_id),
        "databaseId": sanitize_control_text(&receipt.database_id),
        "databaseRevision": receipt.database_revision,
        "vaultCount": receipt.vault_count,
        "storageTarget": sanitize_control_text(&receipt.storage_target),
        "deletedArtifacts": receipt.deleted_artifacts.iter().map(|path| sanitize_control_text(path)).collect::<Vec<_>>(),
        "remainingArtifacts": receipt.remaining_artifacts.iter().map(|path| sanitize_control_text(path)).collect::<Vec<_>>(),
        "profileRemoved": receipt.profile_removed,
        "registryRemoved": receipt.registry_removed,
        "configDirRemoved": receipt.config_dir_removed,
        "warnings": receipt.warnings.iter().map(|warning| sanitize_control_text(warning)).collect::<Vec<_>>(),
    })
}

pub(crate) fn execute(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let confirmation_stdin = flag(matches, "confirmation-stdin");
    let command_frames = usize::from(confirmation_stdin) * 2;
    // The shared unlock helper owns protected-frame ordering. For destruction
    // the two command frames are exactly the database and revision confirmations.
    let (_credentials, mut frames) = unlock(matches, context, command_frames)?;
    let service = context.services().vault_service::<VaultService>()?;
    let artifacts = matches
        .get_many::<String>("artifact")
        .map(|values| values.cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    let plan = service
        .preview_destroy_database(&artifacts)
        .map_err(credential_error)?;

    let (database_confirmation, revision_confirmation) = if confirmation_stdin {
        let first = frames
            .pop_front()
            .ok_or_else(|| usage("the database destruction confirmation stdin frame is missing"))?;
        let second = frames.pop_front().ok_or_else(|| {
            usage("the database revision destruction confirmation stdin frame is missing")
        })?;
        (
            first.expose_secret().to_owned(),
            second.expose_secret().to_owned(),
        )
    } else {
        if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
            return Err(AppError::new(
                ErrorCode::ConfirmationRequired,
                "non-interactive destruction requires --confirmation-stdin with exactly two confirmation frames",
            ));
        }
        print_destroy_preview(&plan);
        let first = prompt_exact("Database destruction confirmation")?;
        eprintln!("Type exactly: {}", plan.required_revision_confirmation);
        let second = prompt_exact("Revision destruction confirmation")?;
        (first, second)
    };

    let receipt = service
        .destroy_database(&DestroyConfirmationRequest {
            config_dir: explicit(matches, "config-dir")
                .or_else(|| explicit(matches, "profile-config-dir")),
            artifacts,
            database_confirmation,
            revision_confirmation,
        })
        .map_err(credential_error)?;
    if !receipt.complete {
        let mut problems = Vec::new();
        if !receipt.remaining_artifacts.is_empty() {
            problems.push(format!(
                "remaining artifacts: {}",
                receipt
                    .remaining_artifacts
                    .iter()
                    .map(|path| sanitize_control_text(path))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !receipt.profile_removed {
            problems.push("the profile registration could not be removed".to_owned());
        }
        return Err(AppError::new(
            ErrorCode::UnclassifiedFailure,
            format!(
                "database destruction was incomplete; inspect the installation manually ({})",
                problems.join("; ")
            ),
        ));
    }

    if json_requested(matches, invocation.json_requested()) {
        Ok(CommandOutcome::with_stdout(format!(
            "{}\n",
            serde_json::to_string_pretty(&destroy_json(&receipt)).unwrap_or_else(|_| "{}".into())
        )))
    } else {
        Ok(CommandOutcome::with_stdout(format!(
            "Destroyed Kavrix database {} ({} vaults). Removed the encrypted database, owner key, validated recovery/key artifacts, revision anchors, lock artifacts, and profile registration.\n",
            sanitize_control_text(&receipt.database_id),
            receipt.vault_count
        )))
    }
}
