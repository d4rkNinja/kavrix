//! Execution adapter for `kavrix tui`: unlocks the shared credential service
//! through a masked prompt and launches the Ratatui credential manager.

use clap::ArgMatches;
use dialoguer::Password;

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;
use crate::modules::credential::service::{CredentialService, UnlockRequest};
use crate::presentation::tui::theme::ThemeId;
use crate::presentation::tui::{TuiOptions, app::ExitReason};
use crate::security::secrets::SecretString;

pub(crate) fn execute(
    matches: &ArgMatches,
    _invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let environment = context.environment();
    if !(environment.stdin_is_terminal() && environment.stdout_is_terminal()) {
        return Err(AppError::usage(
            "`kavrix tui` requires an interactive terminal on stdin and stdout",
        ));
    }

    let service = context
        .services()
        .credential_service::<CredentialService>()?;

    // Masked passphrase entry happens before raw mode so the terminal is in a
    // normal state for dialoguer's line input.
    let passphrase = Password::new()
        .with_prompt("Vault passphrase")
        .report(false)
        .allow_empty_password(false)
        .interact()
        .map_err(|error| AppError::unclassified(format!("passphrase prompt failed: {error}")))?;

    let config_dir = matches
        .get_one::<String>("config-dir")
        .or_else(|| matches.get_one::<String>("profile-config-dir"))
        .cloned();
    service
        .unlock(&UnlockRequest {
            passphrase: SecretString::new(passphrase),
            profile_id: None,
            config_dir,
            vault_id: None,
            mongo_uri: None,
            allow_insecure_transport: matches.get_flag("allow-insecure-transport"),
        })
        .map_err(|error| crate::presentation::tui::app::app_error(&error))?;

    let theme = if let Some(id) = matches.get_one::<String>("theme") {
        if let Some(theme) = ThemeId::parse(id) {
            theme
        } else {
            let _ = service.lock();
            return Err(AppError::usage(
                "unknown TUI theme; expected gold, ocean, magma, forest, or violet",
            ));
        }
    } else {
        ThemeId::default_platform()
    };

    let options = TuiOptions {
        theme,
        ascii: matches.get_flag("ascii"),
        color: environment.color_permitted() && !matches.get_flag("no-color")
            || matches.get_flag("color"),
    };

    let org = crate::presentation::tui::app::OrgServices {
        folders: crate::modules::credential::folders::FolderService::new(service.clone()),
        tags: crate::modules::credential::tags::TagService::new(service.clone()),
        notes: crate::modules::note::NoteService::new(service.clone()),
    };
    let result = crate::presentation::tui::run(&service, &org, options);
    // Locking is best-effort on every exit path; a lock failure must not mask
    // the application's own result.
    let _ = service.lock();
    match result? {
        ExitReason::Quit | ExitReason::Locked => Ok(CommandOutcome::silent()),
    }
}
