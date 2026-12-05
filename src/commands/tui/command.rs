//! Execution adapter for `kavrix tui`: unlocks the shared credential service
//! through a masked prompt and launches the Ratatui credential manager.

use clap::ArgMatches;
use dialoguer::{Confirm, Input, Password};

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;
use crate::modules::credential::service::{CredentialService, UnlockRequest};
use crate::modules::key::{KeyContextRequest, KeyService};
use crate::modules::security::SecurityService;
use crate::presentation::tui::theme::ThemeId;
use crate::presentation::tui::{TuiOptions, app::ExitReason};
use crate::security::secrets::SecretString;

#[allow(clippy::too_many_lines)] // Interactive unlock and recovery prompts must remain ordered before raw-mode startup.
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
    let keys = context.services().key_service::<KeyService>()?;
    let security = context.services().security_service::<SecurityService>()?;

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
    let unlock_with = |passphrase: SecretString| {
        service.unlock(&UnlockRequest {
            passphrase,
            profile_id: None,
            config_dir: config_dir.clone(),
            vault_id: None,
            mongo_uri: None,
            allow_insecure_transport: matches.get_flag("allow-insecure-transport"),
        })
    };
    if let Err(unlock_error) = unlock_with(SecretString::new(passphrase)) {
        let authentication_failed = matches!(
            unlock_error,
            crate::modules::credential::domain::CredentialError::Authentication
        );
        let recover = authentication_failed
            && Confirm::new()
                .with_prompt("Forgot the master passphrase? Reset it with a recovery kit")
                .default(false)
                .interact()
                .map_err(|error| {
                    AppError::unclassified(format!("recovery confirmation prompt failed: {error}"))
                })?;
        if !recover {
            return Err(crate::presentation::tui::app::app_error(&unlock_error));
        }
        let recovery_file: String = Input::new()
            .with_prompt("Recovery kit file")
            .interact_text()
            .map_err(|error| {
                AppError::unclassified(format!("recovery kit path prompt failed: {error}"))
            })?;
        let recovery_passphrase = Password::new()
            .with_prompt("Recovery kit passphrase")
            .report(false)
            .allow_empty_password(false)
            .interact()
            .map_err(|error| {
                AppError::unclassified(format!("recovery passphrase prompt failed: {error}"))
            })?;
        let new_passphrase = Password::new()
            .with_prompt("New master passphrase")
            .with_confirmation("Confirm new master passphrase", "Passphrases do not match")
            .report(false)
            .allow_empty_password(false)
            .interact()
            .map_err(|error| {
                AppError::unclassified(format!("new passphrase prompt failed: {error}"))
            })?;
        let new_secret = SecretString::new(new_passphrase);
        let key_context = KeyContextRequest {
            profile_id: None,
            config_dir: config_dir.clone(),
            key_file_override: None,
            mongo_uri: None,
            allow_insecure_transport: matches.get_flag("allow-insecure-transport"),
        };
        keys.reset_passphrase_with_recovery(
            &key_context,
            recovery_file.trim(),
            &SecretString::new(recovery_passphrase),
            &new_secret,
            &new_secret.clone_secret(),
        )
        .map_err(crate::commands::support::key_ops::key_error)?;
        eprintln!(
            "Recovery reset verified. Owner access was replaced; database and vault root keys were not rotated."
        );
        unlock_with(new_secret)
            .map_err(|error| crate::presentation::tui::app::app_error(&error))?;
    }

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

    // Organization services come from the composition root so the TUI shares
    // the same instances (and vault state) as every other interface.
    let org = crate::presentation::tui::app::OrgServices {
        folders: context
            .services()
            .folder_service::<crate::modules::credential::folders::FolderService>()?
            .as_ref()
            .clone(),
        tags: context
            .services()
            .tag_service::<crate::modules::credential::tags::TagService>()?
            .as_ref()
            .clone(),
        notes: context
            .services()
            .note_service::<crate::modules::note::NoteService>()?
            .as_ref()
            .clone(),
        keys,
        security,
        projects: context
            .services()
            .project_service::<crate::modules::project::ProjectService>()?,
        environments: context
            .services()
            .environment_service::<crate::modules::environment::EnvironmentService>()?,
        usage: context
            .services()
            .usage_service::<crate::modules::activity::UsageService>()?,
        execution: context
            .services()
            .execution_service::<crate::modules::execution::ExecutionService>()?,
        key_context: crate::presentation::tui::app::KeyContext {
            profile_id: None,
            config_dir,
            key_file_override: None,
            allow_insecure_transport: matches.get_flag("allow-insecure-transport"),
        },
    };
    let result = crate::presentation::tui::run(&service, &org, options);
    // Locking is best-effort on every exit path; a lock failure must not mask
    // the application's own result.
    let _ = service.lock();
    match result? {
        ExitReason::Quit | ExitReason::Locked => Ok(CommandOutcome::silent()),
    }
}
