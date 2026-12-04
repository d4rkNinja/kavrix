//! Execution adapter for `kavrix migrate apply`.

use clap::ArgMatches;

use crate::commands::support::credential::{confirm_interactive, explicit, flag, unlock, usage};
use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;
use crate::modules::migration::{ApplyMigrationRequest, MigrationService};

pub(crate) fn execute(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let (credentials, _frames) = unlock(matches, context, 0)?;
    let backup_file = explicit(matches, "backup-file")
        .ok_or_else(|| usage("a --backup-file destination is required"))?;
    let vault_id = explicit(matches, "vault");
    let service = MigrationService::new(credentials);
    let confirmed = if flag(matches, "confirm") {
        true
    } else {
        let preview = service
            .preview(vault_id.as_deref())
            .map_err(crate::commands::migrate::migration_error)?;
        let (scope, conflicts, blocking) = preview.plan.as_ref().map_or_else(
            || ("already-migrated vault".to_owned(), 0usize, 0usize),
            |plan| {
                (
                    format!(
                        "{} contexts, {} groups, {} items",
                        plan.context_count, plan.group_count, plan.item_count
                    ),
                    plan.conflicts.len(),
                    plan.conflicts
                        .iter()
                        .filter(|conflict| {
                            conflict.severity
                                == crate::modules::migration::ConflictSeverity::Blocking
                        })
                        .count(),
                )
            },
        );
        confirm_interactive(&format!(
            "Apply the additive legacy organization migration for {scope} after creating a verified encrypted backup? Reported conflicts: {conflicts} ({blocking} blocking)."
        ))?
    };
    let report = service
        .apply(&ApplyMigrationRequest {
            vault_id,
            backup_file,
            confirmed,
        })
        .map_err(crate::commands::migrate::migration_error)?;
    crate::commands::migrate::render_apply(matches, invocation, &report)
}
