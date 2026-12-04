//! Guided interactive onboarding flow.
//!
//! This module coordinates prompts and navigation only. Validation authority
//! remains in the onboarding backend; local checks are limited to visible-field
//! shape needed for safe terminal interaction.

use std::collections::BTreeMap;

use crate::commands::init::backend::{
    BackendError, BackendErrorCategory, InitBackend, InitializationRequest, InstallationQuery,
    InstallationState, OnboardingDefaults, OnboardingStatus, PassphrasePurpose, SecretInput,
    StorageValidationInput, VaultValidationInput, build_initialization_request,
    storage_configuration_for,
};
use crate::commands::init::model::{InitCliOptions, StorageKind};
use crate::commands::init::output::{heading, installation_status_lines, sanitize_inline};
use crate::commands::init::terminal::{TerminalError, TerminalInteraction, safe_prompt_default};
use crate::core::errors::{AppError, ErrorCode};
use crate::shared::paths::ProtectedPathBuf;
use crate::shared::validation::is_terminal_safe_text;

const MAX_VISIBLE_FIELD_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Welcome,
    Storage,
    Destinations,
    Vault,
    Protection,
}

enum Navigation {
    Next,
    Back,
}

enum ReviewNavigation {
    Confirm,
    BackTo(Step, Option<String>),
}

enum ProtectionNavigation {
    Secrets(SecretInput),
    BackTo(Step, Option<String>),
}

/// Guided-flow failure. Terminal errors contain no entered input.
#[derive(Debug)]
pub(crate) enum FlowError {
    Terminal(TerminalError),
    Backend(BackendError),
}

impl FlowError {
    pub(crate) fn to_app_error(&self) -> AppError {
        match self {
            Self::Terminal(TerminalError::Cancelled) => AppError::new(
                ErrorCode::ConfirmationRequired,
                TerminalError::Cancelled.message(),
            ),
            Self::Terminal(TerminalError::Unavailable) => {
                AppError::usage(TerminalError::Unavailable.message())
            }
            Self::Terminal(TerminalError::Io) => {
                AppError::unclassified(TerminalError::Io.message())
            }
            Self::Backend(error) => error.to_app_error(),
        }
    }
}

impl From<TerminalError> for FlowError {
    fn from(error: TerminalError) -> Self {
        Self::Terminal(error)
    }
}

impl From<BackendError> for FlowError {
    fn from(error: BackendError) -> Self {
        Self::Backend(error)
    }
}

/// Runs the seven-step guided flow and returns a fully typed request. Progress
/// and initialization itself remain outside this collection state machine.
pub(crate) fn collect_guided_request(
    options: &InitCliOptions,
    defaults: &OnboardingDefaults,
    backend: &dyn InitBackend,
    terminal: &mut dyn TerminalInteraction,
    color_enabled: bool,
) -> Result<InitializationRequest, FlowError> {
    let mut draft = options.clone();
    let mut step = Step::Welcome;
    let mut destination_focus: Option<String> = None;

    loop {
        match step {
            Step::Welcome => match welcome_step(terminal, color_enabled)? {
                Navigation::Next => step = Step::Storage,
                Navigation::Back => {
                    write_line(terminal, "You are already at the first step.")?;
                }
            },
            Step::Storage => match storage_step(&mut draft, terminal, color_enabled)? {
                Navigation::Next => step = Step::Destinations,
                Navigation::Back => step = Step::Welcome,
            },
            Step::Destinations => {
                let focus = destination_focus.take();
                match destinations_step(
                    &mut draft,
                    defaults,
                    backend,
                    terminal,
                    color_enabled,
                    focus.as_deref(),
                )? {
                    Navigation::Next => step = Step::Vault,
                    Navigation::Back => step = Step::Storage,
                }
            }
            Step::Vault => {
                match vault_step(&mut draft, defaults, backend, terminal, color_enabled)? {
                    Navigation::Next => step = Step::Protection,
                    Navigation::Back => step = Step::Destinations,
                }
            }
            Step::Protection => {
                match protection_step(&draft, defaults, backend, terminal, color_enabled)? {
                    ProtectionNavigation::BackTo(target, field) => {
                        if target == Step::Destinations {
                            destination_focus = field;
                        }
                        step = target;
                    }
                    ProtectionNavigation::Secrets(secrets) => {
                        let request = build_initialization_request(&draft, defaults, secrets);
                        match review_step(&request, backend, terminal, color_enabled)? {
                            ReviewNavigation::Confirm => return Ok(request),
                            ReviewNavigation::BackTo(target, field) => {
                                if target == Step::Destinations {
                                    destination_focus = field;
                                }
                                drop(request);
                                step = target;
                            }
                        }
                    }
                }
            }
        }
    }
}

fn welcome_step(
    terminal: &mut dyn TerminalInteraction,
    color_enabled: bool,
) -> Result<Navigation, FlowError> {
    write_lines(
        terminal,
        &[
            "",
            &heading("STEP 1/7  WELCOME AND SECURITY", color_enabled),
            "",
            "Kavrix encrypts vault data on this device before storing it.",
            "The datastore never receives your passphrases, portable keys, or recovery keys.",
            "Keep the owner key and recovery kit separate; losing both can make data unrecoverable.",
            "",
        ],
    )?;
    loop {
        let answer = terminal.visible_line("Press Enter to continue (q=cancel)", None, true)?;
        match parse_control(&answer)? {
            Control::Value(value) if value.trim().is_empty() => return Ok(Navigation::Next),
            Control::Value(_) => {
                write_line(terminal, "Press Enter to continue, or q to cancel.")?;
            }
            Control::Back => {
                write_line(terminal, "You are already at the first step.")?;
            }
        }
    }
}

fn storage_step(
    draft: &mut InitCliOptions,
    terminal: &mut dyn TerminalInteraction,
    color_enabled: bool,
) -> Result<Navigation, FlowError> {
    write_lines(
        terminal,
        &[
            "",
            &heading("STEP 2/7  STORAGE", color_enabled),
            "",
            "1. Local encrypted file (recommended for one device)",
            "2. MongoDB advanced (your own zero-knowledge deployment)",
            "",
            "MongoDB settings stay hidden unless you choose the advanced option.",
        ],
    )?;
    loop {
        let current = match draft.storage_or_default() {
            StorageKind::Local => "1",
            StorageKind::MongoDb => "2",
        };
        let answer = terminal.visible_line(
            "Choose storage [1/2, Enter=default, b=back, q=cancel]",
            Some(current),
            false,
        )?;
        match parse_control(&answer)? {
            Control::Back => return Ok(Navigation::Back),
            Control::Value(value) => match value.trim().to_ascii_lowercase().as_str() {
                "" | "1" | "local" | "file" => {
                    draft.storage = Some(StorageKind::Local);
                    return Ok(Navigation::Next);
                }
                "2" | "mongo" | "mongodb" => {
                    draft.storage = Some(StorageKind::MongoDb);
                    return Ok(Navigation::Next);
                }
                _ => write_line(
                    terminal,
                    "Choose 1 for local encrypted file or 2 for MongoDB.",
                )?,
            },
        }
    }
}

struct DestinationField {
    key: &'static str,
    prompt: &'static str,
    default: String,
}

fn destinations_step(
    draft: &mut InitCliOptions,
    defaults: &OnboardingDefaults,
    backend: &dyn InitBackend,
    terminal: &mut dyn TerminalInteraction,
    color_enabled: bool,
    initial_focus: Option<&str>,
) -> Result<Navigation, FlowError> {
    let storage = draft.storage_or_default();
    let storage_name = match storage {
        StorageKind::Local => "LOCAL DESTINATIONS",
        StorageKind::MongoDb => "MONGODB ADVANCED DESTINATIONS",
    };
    write_lines(
        terminal,
        &[
            "",
            &heading(&format!("STEP 3/7  {storage_name}"), color_enabled),
            "",
            "Choose protected destinations. Blank input accepts the shown default.",
            "Secrets are not entered in this step.",
        ],
    )?;

    let mut validation_focus = initial_focus.map(str::to_owned);
    loop {
        let fields = destination_fields(draft, defaults, storage);
        let mut values = BTreeMap::<String, String>::new();
        for field in &fields {
            values.insert(field.key.to_owned(), field.default.clone());
        }

        let mut index = validation_focus
            .as_deref()
            .and_then(|field| destination_field_index(&fields, field))
            .unwrap_or(0);
        validation_focus = None;
        while index < fields.len() {
            let field = &fields[index];
            let current = values
                .get(field.key)
                .map_or(field.default.as_str(), String::as_str);
            let prompt_default = safe_default_or_warn(terminal, field.prompt, Some(current))?;
            let answer = terminal.visible_line(
                &format!("{} (b=back, q=cancel)", field.prompt),
                prompt_default,
                false,
            )?;
            match parse_control(&answer)? {
                Control::Back => {
                    if index == 0 {
                        return Ok(Navigation::Back);
                    }
                    index -= 1;
                }
                Control::Value(value) => {
                    if let Err(message) = validate_visible_shape(field.key, &value) {
                        write_line(terminal, &format!("{}: {message}", field.prompt))?;
                        continue;
                    }
                    values.insert(field.key.to_owned(), value);
                    index += 1;
                }
            }
        }

        apply_destination_values(draft, storage, &values);
        let validation = storage_validation_input(draft, defaults);
        if let Err(error) = backend.validate_storage(&validation, None) {
            if error.is_user_correctable_input() {
                write_validation_error(terminal, &error)?;
                validation_focus.clone_from(&error.field);
                continue;
            }
            return Err(error.into());
        }

        let query = installation_query_for_draft(draft, defaults);
        let status = match backend.status(&query) {
            Ok(status) => status,
            Err(error) if error.is_user_correctable_input() => {
                write_validation_error(terminal, &error)?;
                validation_focus.clone_from(&error.field);
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        match status.state {
            InstallationState::NotConfigured => return Ok(Navigation::Next),
            InstallationState::Incomplete if status.retry_safe => return Ok(Navigation::Next),
            InstallationState::Incomplete => {
                write_installation_status(terminal, &status)?;
                write_line(
                    terminal,
                    "Edit the conflicting protected destination, or enter q to cancel. Nothing will be overwritten.",
                )?;
            }
            InstallationState::Configured => {
                return Err(configured_installation_error(&status).into());
            }
        }
    }
}

fn destination_fields(
    draft: &InitCliOptions,
    defaults: &OnboardingDefaults,
    storage: StorageKind,
) -> Vec<DestinationField> {
    let choose = |explicit: &Option<String>, default: &str| {
        explicit.clone().unwrap_or_else(|| default.to_owned())
    };
    let mut fields = vec![DestinationField {
        key: "profile-id",
        prompt: "Profile ID",
        default: choose(&draft.profile_id, &defaults.profile_id),
    }];
    match storage {
        StorageKind::Local => fields.push(DestinationField {
            key: "data-file",
            prompt: "Encrypted database path",
            default: choose(&draft.data_file, &defaults.data_file),
        }),
        StorageKind::MongoDb => {
            fields.push(DestinationField {
                key: "database",
                prompt: "MongoDB database name",
                default: choose(&draft.database, &defaults.database),
            });
            fields.push(DestinationField {
                key: "database-collection",
                prompt: "MongoDB database collection",
                default: choose(&draft.database_collection, &defaults.database_collection),
            });
            fields.push(DestinationField {
                key: "vault-collection",
                prompt: "MongoDB vault collection",
                default: choose(&draft.vault_collection, &defaults.vault_collection),
            });
        }
    }
    fields.push(DestinationField {
        key: "key-file",
        prompt: "Owner key path",
        default: choose(&draft.key_file, &defaults.key_file),
    });
    fields.push(DestinationField {
        key: "recovery-file",
        prompt: "Recovery kit path",
        default: choose(&draft.recovery_file, &defaults.recovery_file),
    });
    fields
}

fn apply_destination_values(
    draft: &mut InitCliOptions,
    storage: StorageKind,
    values: &BTreeMap<String, String>,
) {
    draft.profile_id = values.get("profile-id").cloned();
    draft.key_file = values.get("key-file").cloned();
    draft.recovery_file = values.get("recovery-file").cloned();
    match storage {
        StorageKind::Local => {
            draft.data_file = values.get("data-file").cloned();
            draft.database = None;
            draft.database_collection = None;
            draft.vault_collection = None;
        }
        StorageKind::MongoDb => {
            draft.data_file = None;
            draft.database = values.get("database").cloned();
            draft.database_collection = values.get("database-collection").cloned();
            draft.vault_collection = values.get("vault-collection").cloned();
        }
    }
}

fn storage_validation_input(
    draft: &InitCliOptions,
    defaults: &OnboardingDefaults,
) -> StorageValidationInput {
    let choose = |explicit: &Option<String>, default: &str| {
        explicit.clone().unwrap_or_else(|| default.to_owned())
    };
    let kind = draft.storage_or_default();
    StorageValidationInput {
        kind,
        data_file: (kind == StorageKind::Local)
            .then(|| choose(&draft.data_file, &defaults.data_file)),
        key_file: choose(&draft.key_file, &defaults.key_file),
        recovery_file: choose(&draft.recovery_file, &defaults.recovery_file),
        database: (kind == StorageKind::MongoDb)
            .then(|| choose(&draft.database, &defaults.database)),
        database_collection: (kind == StorageKind::MongoDb)
            .then(|| choose(&draft.database_collection, &defaults.database_collection)),
        vault_collection: (kind == StorageKind::MongoDb)
            .then(|| choose(&draft.vault_collection, &defaults.vault_collection)),
        allow_insecure_transport: draft.flags.allow_insecure_transport,
        config_dir: draft.config_dir.clone(),
    }
}

fn choose_value(explicit: Option<&str>, default: &str) -> String {
    explicit.unwrap_or(default).to_owned()
}

/// Builds a secret-free inspection query for the exact destination input being
/// validated. This is a preflight use of the shared status operation; it does
/// not make overwrite or retry-safety decisions in the CLI.
fn installation_query_for_draft(
    draft: &InitCliOptions,
    defaults: &OnboardingDefaults,
) -> InstallationQuery {
    InstallationQuery {
        profile_id: Some(choose_value(
            draft.profile_id.as_deref(),
            &defaults.profile_id,
        )),
        storage: Some(storage_configuration_for(draft, defaults)),
        key_file: Some(choose_value(draft.key_file.as_deref(), &defaults.key_file)),
        recovery_file: Some(choose_value(
            draft.recovery_file.as_deref(),
            &defaults.recovery_file,
        )),
        config_dir: draft.config_dir.clone(),
    }
}

fn configured_installation_error(status: &OnboardingStatus) -> BackendError {
    let mut message =
        "Kavrix is already configured; guided onboarding cannot overwrite it.".to_owned();
    if !status.message.is_empty() {
        message.push(' ');
        message.push_str(&status.message);
    }
    if let Some(guidance) = status.guidance.first() {
        message.push(' ');
        message.push_str(guidance);
    }
    BackendError {
        category: BackendErrorCategory::ExistingInstallation,
        field: Some("profileId".to_owned()),
        message,
    }
}

fn write_installation_status(
    terminal: &mut dyn TerminalInteraction,
    status: &OnboardingStatus,
) -> Result<(), FlowError> {
    for line in installation_status_lines(status) {
        write_line(terminal, &line)?;
    }
    Ok(())
}

/// Keeps control-bearing values out of prompt rendering while preserving a
/// recoverable path: the user can type a safe replacement rather than accepting
/// a hidden or transformed default.
fn safe_default_or_warn<'a>(
    terminal: &mut dyn TerminalInteraction,
    label: &str,
    default: Option<&'a str>,
) -> Result<Option<&'a str>, FlowError> {
    let safe = safe_prompt_default(default);
    if default.is_some() && safe.is_none() {
        write_line(
            terminal,
            &format!(
                "{} default contains terminal control characters and was not displayed; enter a replacement value.",
                sanitize_inline(label)
            ),
        )?;
    }
    Ok(safe)
}

fn normalized_field(field: &str) -> String {
    field
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

/// Maps contract-style camelCase, dotted, or CLI-style field spellings onto the
/// editable destination prompt key. Unknown or non-editable fields return None.
fn destination_key_for_field(field: &str) -> Option<&'static str> {
    match normalized_field(field).as_str() {
        "profile" | "profileid" => Some("profile-id"),
        "datafile" | "datafilepath" | "storagedatafile" | "datalock" => Some("data-file"),
        "keyfile" | "keyfilepath" | "keyanchor" | "anchorfile" => Some("key-file"),
        "recoveryfile" | "recoveryfilepath" | "recoveryanchor" | "recoveryanchorfile" => {
            Some("recovery-file")
        }
        "database" | "databasename" | "storagedatabase" => Some("database"),
        "databasecollection" | "databasedocumentcollection" | "storagedatabasecollection" => {
            Some("database-collection")
        }
        "vaultcollection" | "storagevaultcollection" => Some("vault-collection"),
        _ => None,
    }
}

fn destination_field_index(fields: &[DestinationField], field: &str) -> Option<usize> {
    let key = destination_key_for_field(field)?;
    fields.iter().position(|candidate| candidate.key == key)
}

fn vault_step(
    draft: &mut InitCliOptions,
    defaults: &OnboardingDefaults,
    backend: &dyn InitBackend,
    terminal: &mut dyn TerminalInteraction,
    color_enabled: bool,
) -> Result<Navigation, FlowError> {
    write_lines(
        terminal,
        &[
            "",
            &heading("STEP 4/7  FIRST VAULT", color_enabled),
            "",
            "Name the first independent encrypted vault.",
        ],
    )?;

    loop {
        let mut name = draft
            .vault_name
            .clone()
            .unwrap_or_else(|| defaults.vault_name.clone());
        let prompt_default = safe_default_or_warn(terminal, "Vault name", Some(&name))?;
        let answer =
            terminal.visible_line("Vault name (b=back, q=cancel)", prompt_default, false)?;
        match parse_control(&answer)? {
            Control::Back => return Ok(Navigation::Back),
            Control::Value(value) => {
                if let Err(message) = validate_visible_shape("vault-name", &value) {
                    write_line(terminal, &format!("Vault name: {message}"))?;
                    continue;
                }
                name = value;
            }
        }

        let input = VaultValidationInput { name: name.clone() };
        match backend.validate_vault(&input) {
            Ok(()) => {
                draft.vault_name = Some(name);
                return Ok(Navigation::Next);
            }
            Err(error) if error.is_validation() => {
                write_validation_error(terminal, &error)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn write_strength_feedback(
    terminal: &mut dyn TerminalInteraction,
    label: &str,
    strength: &serde_json::Value,
) -> Result<(), FlowError> {
    let Some(level) = strength.get("label").and_then(serde_json::Value::as_str) else {
        return Ok(());
    };
    let feedback = strength
        .get("feedback")
        .and_then(serde_json::Value::as_array)
        .and_then(|items| items.first())
        .and_then(serde_json::Value::as_str)
        .unwrap_or("Strength feedback is advisory and never a guarantee.");
    write_line(
        terminal,
        &format!(
            "{label} strength: {}. {}",
            sanitize_inline(level),
            sanitize_inline(feedback)
        ),
    )
}

#[allow(clippy::too_many_lines)] // one secret-collection state machine keeps control-sensitive recovery navigation explicit
fn protection_step(
    draft: &InitCliOptions,
    defaults: &OnboardingDefaults,
    backend: &dyn InitBackend,
    terminal: &mut dyn TerminalInteraction,
    color_enabled: bool,
) -> Result<ProtectionNavigation, FlowError> {
    write_lines(
        terminal,
        &[
            "",
            &heading("STEP 5/7  PROTECT", color_enabled),
            "",
            "Masked prompts now collect secret material. Nothing you type will be echoed.",
            "Use independent master and recovery passphrases. Ctrl+C cancels before initialization.",
        ],
    )?;

    let mongo_uri = if draft.storage_or_default() == StorageKind::MongoDb {
        loop {
            let candidate = terminal.secret_line("MongoDB URL")?;
            let validation = storage_validation_input(draft, defaults);
            match backend.validate_storage(&validation, Some(&candidate)) {
                Ok(()) => break Some(candidate),
                Err(error) if error.is_user_correctable_input() => {
                    write_validation_error(terminal, &error)?;
                    if is_mongo_uri_field(error.field.as_deref())
                        || (error.field.is_none()
                            && matches!(
                                error.category,
                                BackendErrorCategory::Connection
                                    | BackendErrorCategory::UnsupportedStorage
                            ))
                    {
                        continue;
                    }
                    if error
                        .field
                        .as_deref()
                        .and_then(destination_key_for_field)
                        .is_some()
                    {
                        return Ok(ProtectionNavigation::BackTo(
                            Step::Destinations,
                            error.field.clone(),
                        ));
                    }
                    return Err(error.into());
                }
                Err(error) => return Err(error.into()),
            }
        }
    } else {
        None
    };

    let (master_passphrase, master_passphrase_confirmation) = loop {
        let passphrase = terminal.secret_line("Master passphrase")?;
        let confirmation = terminal.secret_line("Confirm master passphrase")?;
        match backend.validate_passphrase(PassphrasePurpose::Master, &passphrase, &confirmation) {
            Ok(()) => {
                let strength = backend
                    .passphrase_strength(PassphrasePurpose::Master, &passphrase)
                    .map_err(FlowError::Backend)?;
                write_strength_feedback(terminal, "Master passphrase", &strength)?;
                break (passphrase, confirmation);
            }
            Err(error) if error.is_validation() => write_validation_error(terminal, &error)?,
            Err(error) => return Err(error.into()),
        }
    };

    let recovery_file = draft
        .recovery_file
        .clone()
        .unwrap_or_else(|| defaults.recovery_file.clone());
    let (recovery_passphrase, recovery_passphrase_confirmation) = loop {
        let passphrase = terminal.secret_line("Recovery passphrase")?;
        let confirmation = terminal.secret_line("Confirm recovery passphrase")?;
        match backend.validate_recovery(
            &recovery_file,
            &master_passphrase,
            &passphrase,
            &confirmation,
        ) {
            Ok(()) => {
                let strength = backend
                    .passphrase_strength(PassphrasePurpose::Recovery, &passphrase)
                    .map_err(FlowError::Backend)?;
                write_strength_feedback(terminal, "Recovery passphrase", &strength)?;
                break (passphrase, confirmation);
            }
            Err(error) if error.is_user_correctable_input() => {
                write_validation_error(terminal, &error)?;
                let recovery_destination =
                    error.field.as_deref().and_then(destination_key_for_field)
                        == Some("recovery-file")
                        || (error.field.is_none()
                            && matches!(
                                error.category,
                                BackendErrorCategory::UnsafeDestination
                                    | BackendErrorCategory::ExistingInstallation
                            ));
                if recovery_destination {
                    return Ok(ProtectionNavigation::BackTo(
                        Step::Destinations,
                        Some(
                            error
                                .field
                                .clone()
                                .unwrap_or_else(|| "recoveryFile".to_owned()),
                        ),
                    ));
                }
                if error.is_validation() {
                    continue;
                }
                return Err(error.into());
            }
            Err(error) => return Err(error.into()),
        }
    };

    Ok(ProtectionNavigation::Secrets(SecretInput {
        master_passphrase,
        master_passphrase_confirmation,
        recovery_passphrase,
        recovery_passphrase_confirmation,
        mongo_uri,
    }))
}

fn review_step(
    request: &InitializationRequest,
    backend: &dyn InitBackend,
    terminal: &mut dyn TerminalInteraction,
    color_enabled: bool,
) -> Result<ReviewNavigation, FlowError> {
    write_lines(
        terminal,
        &[
            "",
            &heading("STEP 6/7  REVIEW", color_enabled),
            "",
            "Review the non-secret setup summary. Secret values are never displayed.",
        ],
    )?;
    for line in request_summary_lines(request) {
        write_line(terminal, &line)?;
    }

    let preview = match backend.preview(request) {
        Ok(preview) => preview,
        Err(error) if error.is_user_correctable_input() => {
            write_validation_error(terminal, &error)?;
            let step = error
                .field
                .as_deref()
                .map_or(Step::Destinations, step_for_field);
            return Ok(ReviewNavigation::BackTo(step, error.field.clone()));
        }
        Err(error) => return Err(error.into()),
    };
    if !preview.summary_lines.is_empty() {
        write_line(terminal, "")?;
        for line in &preview.summary_lines {
            write_line(terminal, &sanitize_inline(line))?;
        }
    }

    loop {
        let answer =
            terminal.visible_line("Press Enter to initialize (b=back, q=cancel)", None, true)?;
        match parse_control(&answer)? {
            Control::Value(value)
                if value.trim().is_empty()
                    || matches!(
                        value.trim().to_ascii_lowercase().as_str(),
                        "y" | "yes" | "start"
                    ) =>
            {
                return Ok(ReviewNavigation::Confirm);
            }
            Control::Value(value)
                if matches!(value.trim().to_ascii_lowercase().as_str(), "n" | "no") =>
            {
                return Ok(ReviewNavigation::BackTo(Step::Protection, None));
            }
            Control::Value(_) => {
                write_line(
                    terminal,
                    "Press Enter to initialize, b to go back, or q to cancel.",
                )?;
            }
            Control::Back => return Ok(ReviewNavigation::BackTo(Step::Protection, None)),
        }
    }
}

fn request_summary_lines(request: &InitializationRequest) -> Vec<String> {
    let mut lines = vec![
        format!("Profile: {}", sanitize_inline(&request.profile_id)),
        format!("Vault: {}", sanitize_inline(&request.vault.name)),
    ];
    match &request.storage {
        crate::commands::init::backend::StorageConfiguration::Local { data_file } => {
            lines.push("Storage: local encrypted file".to_owned());
            lines.push(format!("Database file: {}", sanitize_inline(data_file)));
        }
        crate::commands::init::backend::StorageConfiguration::MongoDb {
            database,
            database_collection,
            vault_collection,
            allow_insecure_transport,
        } => {
            lines.push("Storage: MongoDB (URI hidden)".to_owned());
            lines.push(format!("Database: {}", sanitize_inline(database)));
            lines.push(format!(
                "Collections: {} / {}",
                sanitize_inline(database_collection),
                sanitize_inline(vault_collection)
            ));
            lines.push(format!(
                "Insecure transport opt-in: {}",
                if *allow_insecure_transport {
                    "yes"
                } else {
                    "no"
                }
            ));
        }
    }
    lines.push(format!("Owner key: {}", sanitize_inline(&request.key_file)));
    lines.push(format!(
        "Recovery kit: {}",
        sanitize_inline(&request.recovery_file)
    ));
    lines
}

enum Control {
    Value(String),
    Back,
}

fn parse_control(value: &str) -> Result<Control, FlowError> {
    let normalized = value.trim().to_ascii_lowercase();
    if matches!(normalized.as_str(), "q" | "quit" | "cancel") {
        return Err(TerminalError::Cancelled.into());
    }
    if matches!(normalized.as_str(), "b" | "back") {
        return Ok(Control::Back);
    }
    Ok(Control::Value(value.to_owned()))
}

fn validate_visible_shape(field: &str, value: &str) -> Result<(), String> {
    if value.len() > MAX_VISIBLE_FIELD_BYTES {
        return Err("enter at most 4096 bytes".to_owned());
    }
    if !is_terminal_safe_text(value) {
        return Err("control characters are not allowed".to_owned());
    }
    if matches!(field, "data-file" | "key-file" | "recovery-file") {
        ProtectedPathBuf::new(value)
            .map(|_| ())
            .map_err(|error| format!("invalid protected path ({error})"))?;
    }
    Ok(())
}

fn write_validation_error(
    terminal: &mut dyn TerminalInteraction,
    error: &BackendError,
) -> Result<(), FlowError> {
    let field = error.field.as_deref().map_or_else(
        || "Validation".to_owned(),
        |field| format!("Validation for {field}"),
    );
    write_line(
        terminal,
        &format!(
            "{}: {}",
            sanitize_inline(&field),
            sanitize_inline(&error.message)
        ),
    )
}

fn is_mongo_uri_field(field: Option<&str>) -> bool {
    field.is_some_and(|field| {
        matches!(
            normalized_field(field).as_str(),
            "mongouri" | "mongourl" | "mongodburl" | "databaseurl"
        )
    })
}

fn step_for_field(field: &str) -> Step {
    let normalized = normalized_field(field);
    if normalized.contains("passphrase") || is_mongo_uri_field(Some(field)) {
        Step::Protection
    } else if matches!(
        normalized.as_str(),
        "vault" | "vaultname" | "vaultdescription" | "vaultmetadata"
    ) {
        Step::Vault
    } else if matches!(normalized.as_str(), "storage" | "storagetype" | "datastore") {
        Step::Storage
    } else {
        Step::Destinations
    }
}

fn write_line(terminal: &mut dyn TerminalInteraction, text: &str) -> Result<(), FlowError> {
    terminal.write_line(text).map_err(FlowError::from)
}

fn write_lines(terminal: &mut dyn TerminalInteraction, lines: &[&str]) -> Result<(), FlowError> {
    for line in lines {
        write_line(terminal, line)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use super::{
        Step, collect_guided_request, destination_key_for_field, safe_default_or_warn,
        step_for_field, validate_visible_shape,
    };
    use crate::commands::init::backend::{
        BackendError, BackendErrorCategory, InitBackend, InitializationPreview,
        InitializationRequest, InitializationResult, InstallationQuery, InstallationState,
        OnboardingDefaults, OnboardingStatus, PassphrasePurpose, ProgressEvent,
        StorageValidationInput, VaultValidationInput,
    };
    use crate::commands::init::model::{InitCliOptions, StorageKind};
    use crate::commands::init::terminal::test_support::ScriptedTerminal;
    use crate::modules::onboarding::service::CancellationToken;
    use crate::security::secrets::SecretString;

    fn defaults() -> OnboardingDefaults {
        OnboardingDefaults {
            profile_id: "default".to_owned(),
            data_file: "target/kavrix-test-tmp/default.vault".to_owned(),
            key_file: "target/kavrix-test-tmp/default.key".to_owned(),
            recovery_file: "target/kavrix-test-tmp/default.recovery".to_owned(),
            vault_name: "Personal".to_owned(),
            database: "kavrix".to_owned(),
            database_collection: "kavrix_databases".to_owned(),
            vault_collection: "kavrix_vaults".to_owned(),
        }
    }

    #[derive(Default)]
    struct FakeBackend {
        statuses: RefCell<VecDeque<OnboardingStatus>>,
        storage: RefCell<VecDeque<BackendError>>,
        mongo: RefCell<VecDeque<BackendError>>,
        vault: RefCell<VecDeque<BackendError>>,
        master: RefCell<VecDeque<BackendError>>,
        recovery: RefCell<VecDeque<BackendError>>,
        preview: RefCell<VecDeque<BackendError>>,
    }

    impl FakeBackend {
        fn pop(queue: &RefCell<VecDeque<BackendError>>) -> Result<(), BackendError> {
            queue.borrow_mut().pop_front().map_or(Ok(()), Err)
        }

        fn not_configured() -> OnboardingStatus {
            OnboardingStatus {
                state: InstallationState::NotConfigured,
                message: String::new(),
                guidance: Vec::new(),
                retry_safe: true,
            }
        }
    }

    impl InitBackend for FakeBackend {
        fn status(&self, _query: &InstallationQuery) -> Result<OnboardingStatus, BackendError> {
            Ok(self
                .statuses
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(Self::not_configured))
        }

        fn defaults(&self) -> Result<OnboardingDefaults, BackendError> {
            Ok(defaults())
        }

        fn validate_storage(
            &self,
            _input: &StorageValidationInput,
            mongo_uri: Option<&SecretString>,
        ) -> Result<(), BackendError> {
            if mongo_uri.is_some() {
                Self::pop(&self.mongo)
            } else {
                Self::pop(&self.storage)
            }
        }

        fn validate_vault(&self, _input: &VaultValidationInput) -> Result<(), BackendError> {
            Self::pop(&self.vault)
        }

        fn validate_passphrase(
            &self,
            purpose: PassphrasePurpose,
            passphrase: &SecretString,
            confirmation: &SecretString,
        ) -> Result<(), BackendError> {
            if passphrase.expose_secret() != confirmation.expose_secret() {
                return Err(BackendError::validation(
                    match purpose {
                        PassphrasePurpose::Master => "masterPassphraseConfirmation",
                        PassphrasePurpose::Recovery => "recoveryPassphraseConfirmation",
                    },
                    "Passphrases do not match.",
                ));
            }
            match purpose {
                PassphrasePurpose::Master => Self::pop(&self.master),
                PassphrasePurpose::Recovery => Self::pop(&self.recovery),
            }
        }

        fn validate_recovery(
            &self,
            _recovery_file: &str,
            master_passphrase: &SecretString,
            recovery_passphrase: &SecretString,
            recovery_passphrase_confirmation: &SecretString,
        ) -> Result<(), BackendError> {
            if recovery_passphrase.expose_secret()
                != recovery_passphrase_confirmation.expose_secret()
            {
                return Err(BackendError::validation(
                    "recoveryPassphraseConfirmation",
                    "Passphrases do not match.",
                ));
            }
            if recovery_passphrase.expose_secret() == master_passphrase.expose_secret() {
                return Err(BackendError::validation(
                    "recoveryPassphrase",
                    "Master and recovery passphrases must differ.",
                ));
            }
            Self::pop(&self.recovery)
        }

        fn passphrase_strength(
            &self,
            _purpose: PassphrasePurpose,
            _passphrase: &SecretString,
        ) -> Result<serde_json::Value, BackendError> {
            Ok(serde_json::json!({"score":3,"label":"strong","feedback":["test strength"]}))
        }

        fn preview(
            &self,
            _request: &InitializationRequest,
        ) -> Result<InitializationPreview, BackendError> {
            Self::pop(&self.preview).map(|()| InitializationPreview::default())
        }

        fn initialize(
            &self,
            _request: InitializationRequest,
            _cancellation: &dyn CancellationToken,
            _progress: &mut dyn FnMut(ProgressEvent),
        ) -> Result<InitializationResult, BackendError> {
            Err(BackendError::new(
                crate::commands::init::backend::BackendErrorCategory::Internal,
                "flow tests do not initialize",
            ))
        }
    }

    fn guided(
        visible: &[&str],
        secrets: &[&str],
        backend: &FakeBackend,
    ) -> Result<InitializationRequest, super::FlowError> {
        let mut terminal = ScriptedTerminal::new(
            visible.iter().map(ToString::to_string),
            secrets.iter().map(ToString::to_string),
        );
        collect_guided_request(
            &InitCliOptions::default(),
            &defaults(),
            backend,
            &mut terminal,
            false,
        )
    }

    #[test]
    fn guided_happy_path_uses_local_defaults_and_collects_four_secrets() {
        let visible = ["", "", "", "", "", "", "", "", ""];
        let secrets = [
            "synthetic master pass",
            "synthetic master pass",
            "synthetic recovery pass",
            "synthetic recovery pass",
        ];
        let request = guided(&visible, &secrets, &FakeBackend::default()).expect("guided flow");
        assert_eq!(request.profile_id, "default");
        assert_eq!(request.vault.name, "Personal");
        assert!(matches!(
            request.storage,
            crate::commands::init::backend::StorageConfiguration::Local { .. }
        ));
    }

    #[test]
    fn cancellation_is_typed() {
        let Err(error) = guided(&["q"], &[], &FakeBackend::default()) else {
            panic!("cancellation must not produce a request");
        };
        assert!(matches!(
            error,
            super::FlowError::Terminal(crate::commands::init::terminal::TerminalError::Cancelled)
        ));
    }

    #[test]
    fn passphrase_mismatch_is_field_feedback_and_can_be_corrected() {
        let visible = ["", "", "", "", "", "", "", "", ""];
        let secrets = [
            "first synthetic master",
            "different confirmation",
            "synthetic master pass",
            "synthetic master pass",
            "synthetic recovery pass",
            "synthetic recovery pass",
        ];
        let request = guided(&visible, &secrets, &FakeBackend::default()).expect("corrected input");
        assert_eq!(request.profile_id, "default");
    }

    #[test]
    fn back_from_storage_returns_to_welcome_then_can_continue() {
        let visible = ["", "b", "", "", "", "", "", "", "", "", ""];
        let secrets = [
            "synthetic master pass",
            "synthetic master pass",
            "synthetic recovery pass",
            "synthetic recovery pass",
        ];
        let request = guided(&visible, &secrets, &FakeBackend::default()).expect("navigation");
        assert_eq!(request.vault.name, "Personal");
    }

    #[test]
    fn mongo_selection_reveals_only_then_required_advanced_fields() {
        let visible = ["", "2", "", "", "", "", "", "", "", "", ""];
        let secrets = [
            "mongodb://example.invalid/kavrix",
            "synthetic master pass",
            "synthetic master pass",
            "synthetic recovery pass",
            "synthetic recovery pass",
        ];
        let request = guided(&visible, &secrets, &FakeBackend::default()).expect("mongo flow");
        assert!(matches!(
            request.storage,
            crate::commands::init::backend::StorageConfiguration::MongoDb { .. }
        ));
        assert!(request.secrets.mongo_uri.is_some());
    }

    #[test]
    fn unsafe_destination_validation_can_be_corrected_at_the_named_field() {
        let backend = FakeBackend::default();
        backend.storage.borrow_mut().push_back(BackendError {
            category: BackendErrorCategory::UnsafeDestination,
            field: Some("dataFile".to_owned()),
            message: "parent directory is not safe".to_owned(),
        });
        let visible = [
            "",
            "",
            "",
            "",
            "",
            "",
            "target/kavrix-test-tmp/corrected.vault",
            "",
            "",
            "",
            "",
            "",
        ];
        let secrets = [
            "synthetic master pass",
            "synthetic master pass",
            "synthetic recovery pass",
            "synthetic recovery pass",
        ];
        let request = guided(&visible, &secrets, &backend).expect("corrected destination");
        assert!(matches!(
            request.storage,
            crate::commands::init::backend::StorageConfiguration::Local { ref data_file }
                if data_file == "target/kavrix-test-tmp/corrected.vault"
        ));
    }

    #[test]
    fn existing_artifact_status_can_be_corrected_with_clean_destinations() {
        let backend = FakeBackend::default();
        backend.statuses.borrow_mut().push_back(OnboardingStatus {
            state: InstallationState::Incomplete,
            message: "An unregistered artifact occupies the requested destination.".to_owned(),
            guidance: vec!["Choose a different destination; nothing is overwritten.".to_owned()],
            retry_safe: false,
        });
        let visible = [
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "target/kavrix-test-tmp/clean.vault",
            "",
            "",
            "",
            "",
            "",
        ];
        let secrets = [
            "synthetic master pass",
            "synthetic master pass",
            "synthetic recovery pass",
            "synthetic recovery pass",
        ];
        let request = guided(&visible, &secrets, &backend).expect("corrected artifact input");
        assert!(matches!(
            request.storage,
            crate::commands::init::backend::StorageConfiguration::Local { ref data_file }
                if data_file == "target/kavrix-test-tmp/clean.vault"
        ));
    }

    #[test]
    fn mongodb_connection_failure_can_be_corrected_by_reentering_uri() {
        let backend = FakeBackend::default();
        backend.mongo.borrow_mut().push_back(
            BackendError::new(BackendErrorCategory::Connection, "server unreachable")
                .with_field("mongoUri"),
        );
        let visible = ["", "2", "", "", "", "", "", "", "", "", ""];
        let secrets = [
            "mongodb://bad.invalid/kavrix",
            "mongodb://good.invalid/kavrix",
            "synthetic master pass",
            "synthetic master pass",
            "synthetic recovery pass",
            "synthetic recovery pass",
        ];
        let request = guided(&visible, &secrets, &backend).expect("corrected mongo uri");
        assert_eq!(
            request
                .secrets
                .mongo_uri
                .as_ref()
                .expect("mongo uri")
                .expose_secret(),
            "mongodb://good.invalid/kavrix"
        );
    }

    #[test]
    fn recovery_independence_is_validated_immediately_and_can_be_corrected() {
        let visible = ["", "", "", "", "", "", "", "", ""];
        let secrets = [
            "synthetic master pass",
            "synthetic master pass",
            "synthetic master pass",
            "synthetic master pass",
            "synthetic recovery pass",
            "synthetic recovery pass",
        ];
        let request = guided(&visible, &secrets, &FakeBackend::default())
            .expect("corrected independent recovery passphrase");
        assert_eq!(
            request.secrets.recovery_passphrase.expose_secret(),
            "synthetic recovery pass"
        );
    }

    #[test]
    fn unsafe_recovery_destination_returns_to_focused_destination_field() {
        let backend = FakeBackend::default();
        backend.recovery.borrow_mut().push_back(BackendError {
            category: BackendErrorCategory::UnsafeDestination,
            field: Some("recoveryFile".to_owned()),
            message: "recovery file destination is unsafe".to_owned(),
        });
        let visible = [
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "target/kavrix-test-tmp/corrected.recovery",
            "",
            "",
            "",
        ];
        let secrets = [
            "synthetic master pass",
            "synthetic master pass",
            "synthetic recovery pass",
            "synthetic recovery pass",
            "synthetic master pass",
            "synthetic master pass",
            "synthetic recovery pass",
            "synthetic recovery pass",
        ];
        let request = guided(&visible, &secrets, &backend).expect("corrected recovery destination");
        assert_eq!(
            request.recovery_file,
            "target/kavrix-test-tmp/corrected.recovery"
        );
    }

    #[test]
    fn control_bearing_prompt_default_is_rejected_with_recoverable_warning() {
        let mut terminal = ScriptedTerminal::new(Vec::<String>::new(), Vec::<String>::new());
        let default = safe_default_or_warn(&mut terminal, "Vault name", Some("bad\u{1b}[2K"))
            .expect("warning write");
        assert_eq!(default, None);
        let written = terminal.written_text();
        assert!(written.contains("was not displayed"));
        assert!(!written.contains('\u{1b}'));
    }

    #[test]
    fn typed_fields_map_to_specific_steps_and_destination_prompts() {
        assert_eq!(
            step_for_field("masterPassphraseConfirmation"),
            Step::Protection
        );
        assert_eq!(step_for_field("mongoUri"), Step::Protection);
        assert_eq!(step_for_field("vaultCollection"), Step::Destinations);
        assert_eq!(step_for_field("storage.type"), Step::Storage);
        assert_eq!(
            destination_key_for_field("storage.dataFile"),
            Some("data-file")
        );
        assert_eq!(
            destination_key_for_field("recovery-anchor"),
            Some("recovery-file")
        );
    }

    #[test]
    fn visible_shape_is_bounded_and_control_safe() {
        assert!(validate_visible_shape("profile-id", "default").is_ok());
        assert!(validate_visible_shape("profile-id", "bad\u{7f}").is_err());
        assert!(validate_visible_shape("key-file", "bad\npath").is_err());
        assert!(validate_visible_shape("profile-id", &"x".repeat(4097)).is_err());
    }

    #[test]
    fn explicit_storage_is_prefilled() {
        let options = InitCliOptions {
            storage: Some(StorageKind::MongoDb),
            ..InitCliOptions::default()
        };
        assert_eq!(options.storage_or_default(), StorageKind::MongoDb);
    }
}
