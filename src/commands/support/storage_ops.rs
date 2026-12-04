//! Shared thin adapters for database, vault, and profile administration.
//!
//! Handlers in this module only collect CLI input, invoke typed application
//! services, and render secret-free results. Routing validation, registry
//! mutation, authentication, storage transactions, and cryptography stay in
//! the shared business services.

use clap::ArgMatches;
use serde_json::{Value, json};

use super::credential::{credential_error, explicit, flag, json_requested, unlock};
use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::{AppError, ErrorCode};
use crate::modules::database::{
    DatabaseError, DatabaseErrorCategory, DatabaseService, DatabaseStatus,
};
use crate::modules::profile::{
    ProfileError, ProfileErrorCategory, ProfileService, ProfileStorageInput, ProfileSummary,
    RegisterProfileRequest,
};
use crate::modules::vault::VaultService;
use crate::presentation::terminal::sanitize_control_text;
use crate::security::secrets::SecretString;

fn usage(message: impl Into<String>) -> AppError {
    AppError::usage(message)
}

fn config_dir(matches: &ArgMatches) -> Option<String> {
    explicit(matches, "config-dir").or_else(|| explicit(matches, "profile-config-dir"))
}

fn profile_service(context: &AppContext) -> Result<std::sync::Arc<ProfileService>, AppError> {
    context.services().profile_service::<ProfileService>()
}

fn database_service(context: &AppContext) -> Result<std::sync::Arc<DatabaseService>, AppError> {
    context.services().database_service::<DatabaseService>()
}

fn vault_service(context: &AppContext) -> Result<std::sync::Arc<VaultService>, AppError> {
    context.services().vault_service::<VaultService>()
}

#[allow(clippy::unnecessary_wraps)] // Keeps fallible CLI adapter composition uniform.
fn text_outcome(text: impl Into<String>) -> Result<CommandOutcome, AppError> {
    Ok(CommandOutcome::with_stdout(format!("{}\n", text.into())))
}

#[allow(clippy::unnecessary_wraps)] // Keeps fallible CLI adapter composition uniform.
fn json_outcome(value: &Value) -> Result<CommandOutcome, AppError> {
    Ok(CommandOutcome::with_stdout(format!(
        "{}\n",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".into())
    )))
}

fn profile_error(error: ProfileError) -> AppError {
    let (code, message) = match error.category {
        ProfileErrorCategory::Missing => (
            ErrorCode::CredentialMissing,
            "profile does not exist".into(),
        ),
        ProfileErrorCategory::Conflict => (ErrorCode::RevisionConflict, error.message),
        ProfileErrorCategory::Validation | ProfileErrorCategory::Ambiguous => {
            (ErrorCode::UsageError, error.message)
        }
        ProfileErrorCategory::Unsafe => (ErrorCode::SecurityIntegrityFailure, error.message),
        ProfileErrorCategory::Authentication => (ErrorCode::AuthenticationFailed, error.message),
        ProfileErrorCategory::Connection | ProfileErrorCategory::Unsupported => {
            (ErrorCode::DatastoreFailure, error.message)
        }
        ProfileErrorCategory::Internal => (ErrorCode::UnclassifiedFailure, error.message),
    };
    AppError::new(code, sanitize_control_text(&message))
}

fn database_error(error: DatabaseError) -> AppError {
    let (code, message) = match error.category {
        DatabaseErrorCategory::Missing => (ErrorCode::CredentialMissing, error.message),
        DatabaseErrorCategory::Validation | DatabaseErrorCategory::Ambiguous => {
            (ErrorCode::UsageError, error.message)
        }
        DatabaseErrorCategory::Unsafe => (ErrorCode::SecurityIntegrityFailure, error.message),
        DatabaseErrorCategory::Connection | DatabaseErrorCategory::Unsupported => {
            (ErrorCode::DatastoreFailure, error.message)
        }
        DatabaseErrorCategory::Internal => (ErrorCode::UnclassifiedFailure, error.message),
    };
    AppError::new(code, sanitize_control_text(&message))
}

fn storage_json(storage: &crate::modules::profile::registry::ProfileStorage) -> Value {
    match storage {
        crate::modules::profile::registry::ProfileStorage::File { data_file } => json!({
            "type":"file",
            "dataFile": sanitize_control_text(data_file),
        }),
        crate::modules::profile::registry::ProfileStorage::MongoDb {
            database,
            database_collection,
            vault_collection,
        } => json!({
            "type":"mongodb",
            "database": sanitize_control_text(database),
            "databaseCollection": sanitize_control_text(database_collection),
            "vaultCollection": sanitize_control_text(vault_collection),
        }),
    }
}

fn profile_json(profile: &ProfileSummary) -> Value {
    json!({
        "id": sanitize_control_text(&profile.id),
        "current": profile.current,
        "keyFile": sanitize_control_text(&profile.key_file),
        "storage": storage_json(&profile.storage),
        "databaseId": profile.database_id,
        "defaultVaultId": profile.default_vault_id,
        "keyFilePresent": profile.key_file_present,
        "storagePresent": profile.storage_present,
    })
}

fn profile_text(profile: &ProfileSummary) -> String {
    let backend = match &profile.storage {
        crate::modules::profile::registry::ProfileStorage::File { .. } => "file",
        crate::modules::profile::registry::ProfileStorage::MongoDb { .. } => "mongodb",
    };
    format!(
        "{}{}\n  backend: {}\n  key file: {}\n  database id: {}\n  default vault: {}",
        sanitize_control_text(&profile.id),
        if profile.current { " (current)" } else { "" },
        backend,
        sanitize_control_text(&profile.key_file),
        profile.database_id.as_deref().unwrap_or("unbound"),
        profile.default_vault_id.as_deref().unwrap_or("none"),
    )
}

/// `kavrix db profile list`.
pub(crate) fn run_profile_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let profiles = profile_service(context)?
        .list(config_dir(matches).as_deref())
        .map_err(profile_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "profiles": profiles.iter().map(profile_json).collect::<Vec<_>>(),
            "count": profiles.len(),
        }))
    } else if profiles.is_empty() {
        text_outcome("No datastore profiles are registered.")
    } else {
        text_outcome(
            profiles
                .iter()
                .map(profile_text)
                .collect::<Vec<_>>()
                .join("\n\n"),
        )
    }
}

/// `kavrix db profile status`.
pub(crate) fn run_profile_status(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let profile = profile_service(context)?
        .status(
            config_dir(matches).as_deref(),
            explicit(matches, "profile").as_deref(),
        )
        .map_err(profile_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&profile_json(&profile))
    } else {
        text_outcome(profile_text(&profile))
    }
}

/// `kavrix db profile use`.
pub(crate) fn run_profile_use(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let id = matches
        .get_one::<String>("id")
        .ok_or_else(|| usage("a profile id is required"))?;
    let selection = profile_service(context)?
        .select(config_dir(matches).as_deref(), id)
        .map_err(profile_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "selected": selection.profile_id,
            "previous": selection.previous,
        }))
    } else {
        text_outcome(format!(
            "Selected datastore profile {}.",
            sanitize_control_text(&selection.profile_id)
        ))
    }
}

/// `kavrix db profile remove`. This removes routing only and never deletes the
/// encrypted database, key file, recovery kit, revision anchors, or vaults.
pub(crate) fn run_profile_remove(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let id = matches
        .get_one::<String>("id")
        .ok_or_else(|| usage("a profile id is required"))?;
    profile_service(context)?
        .remove(config_dir(matches).as_deref(), id)
        .map_err(profile_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({"removed": id, "databaseDeleted": false}))
    } else {
        text_outcome(format!(
            "Removed datastore profile {}. The underlying database was not deleted.",
            sanitize_control_text(id)
        ))
    }
}

fn profile_storage_input(matches: &ArgMatches) -> Result<ProfileStorageInput, AppError> {
    match explicit(matches, "datastore").as_deref() {
        Some("file" | "local") => Ok(ProfileStorageInput::File {
            data_file: explicit(matches, "data-file")
                .ok_or_else(|| usage("--data-file is required for file datastore profiles"))?,
        }),
        Some("mongodb" | "mongo") => Ok(ProfileStorageInput::MongoDb {
            database: explicit(matches, "database").unwrap_or_else(|| "kavrix".into()),
            database_collection: explicit(matches, "database-collection")
                .unwrap_or_else(|| "kavrix_databases".into()),
            vault_collection: explicit(matches, "vault-collection")
                .unwrap_or_else(|| "kavrix_vaults".into()),
            allow_insecure_transport: flag(matches, "allow-insecure-transport"),
        }),
        Some(_) => Err(usage("datastore must be file or mongodb")),
        None => Err(usage("--datastore is required")),
    }
}

/// `kavrix db profile add`. By default this registers an already initialized
/// database after proving the key-file/database binding. With `--initialize`
/// it invokes the complete shared onboarding initialization as an additional
/// profile; no initialization logic is duplicated in the CLI.
#[allow(clippy::too_many_lines)] // One compatibility adapter keeps frame ordering and initialization routing explicit.
pub(crate) fn run_profile_add(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let id = matches
        .get_one::<String>("id")
        .ok_or_else(|| usage("a profile id is required"))?
        .clone();
    let storage = profile_storage_input(matches)?;
    let initialize = flag(matches, "initialize");
    let needs_mongo = matches!(storage, ProfileStorageInput::MongoDb { .. });
    let frame_count = if initialize {
        if needs_mongo { 5 } else { 4 }
    } else if needs_mongo {
        2
    } else {
        1
    };
    let interactive = std::io::IsTerminal::is_terminal(&std::io::stdin())
        && std::io::IsTerminal::is_terminal(&std::io::stdout());
    let frames = if interactive {
        let prompt = |label: &str| -> Result<SecretString, AppError> {
            dialoguer::Password::new()
                .with_prompt(label)
                .interact()
                .map(SecretString::new)
                .map_err(|_| usage(format!("{label} could not be read from the terminal")))
        };
        if initialize {
            let master = prompt("Master passphrase")?;
            let master_confirm = prompt("Confirm master passphrase")?;
            let recovery = prompt("Recovery passphrase")?;
            let recovery_confirm = prompt("Confirm recovery passphrase")?;
            let mongo = if needs_mongo {
                Some(prompt("MongoDB connection URI")?)
            } else {
                None
            };
            vec![master, master_confirm, recovery, recovery_confirm]
                .into_iter()
                .chain(mongo)
                .collect::<Vec<_>>()
        } else {
            let passphrase = prompt("Key-file passphrase")?;
            let mongo = if needs_mongo {
                Some(prompt("MongoDB connection URI")?)
            } else {
                None
            };
            vec![passphrase]
                .into_iter()
                .chain(mongo)
                .collect::<Vec<_>>()
        }
    } else {
        let mut stdin = std::io::stdin().lock();
        crate::commands::init::frames::read_secret_frames(&mut stdin, frame_count)
            .map_err(|error| usage(error.message()))?
    };
    let service = profile_service(context)?;
    if initialize {
        let mut frames = frames;
        let master = frames.remove(0);
        let master_confirm = frames.remove(0);
        let recovery = frames.remove(0);
        let recovery_confirm = frames.remove(0);
        let mongo_uri = if needs_mongo { frames.pop() } else { None };
        let selection = match &storage {
            ProfileStorageInput::File { data_file } => {
                crate::modules::onboarding::service::StorageSelection::File {
                    data_file: data_file.clone(),
                }
            }
            ProfileStorageInput::MongoDb {
                database,
                database_collection,
                vault_collection,
                allow_insecure_transport,
            } => crate::modules::onboarding::service::StorageSelection::MongoDb {
                database: database.clone(),
                database_collection: database_collection.clone(),
                vault_collection: vault_collection.clone(),
                allow_insecure_transport: *allow_insecure_transport,
            },
        };
        let receipt = service
            .create_initialized(crate::modules::onboarding::service::InitializationRequest {
                profile_id: Some(id.clone()),
                storage: selection,
                key_file: explicit(matches, "key-file")
                    .ok_or_else(|| usage("--key-file is required"))?,
                recovery_file: explicit(matches, "recovery-file")
                    .ok_or_else(|| usage("--recovery-file is required with --initialize"))?,
                vault_name: explicit(matches, "vault-name").unwrap_or_else(|| "Personal".into()),
                master_passphrase: master,
                master_passphrase_confirmation: master_confirm,
                recovery_passphrase: recovery,
                recovery_passphrase_confirmation: recovery_confirm,
                mongo_uri,
                config_dir: config_dir(matches),
            })
            .map_err(profile_error)?;
        if json_requested(matches, invocation.json_requested()) {
            return json_outcome(&json!({
                "profileId": receipt.profile_id,
                "databaseId": receipt.database_id,
                "vaultId": receipt.vault_id,
                "initialized": true,
                "verification": {
                    "datastoreReadback": receipt.verification.datastore_readback,
                    "ownerKeyOpened": receipt.verification.owner_key_opened,
                    "recoveryKitOpened": receipt.verification.recovery_kit_opened,
                    "revisionAnchorsVerified": receipt.verification.revision_anchors_verified,
                }
            }));
        }
        return text_outcome(format!(
            "Initialized and registered datastore profile {}.",
            sanitize_control_text(&receipt.profile_id)
        ));
    }

    let mut frames = frames;
    let passphrase = frames.remove(0);
    let mongo_uri = if needs_mongo { frames.pop() } else { None };
    let request = RegisterProfileRequest {
        profile_id: id.clone(),
        storage,
        key_file: explicit(matches, "key-file").ok_or_else(|| usage("--key-file is required"))?,
        passphrase,
        mongo_uri,
        config_dir: config_dir(matches),
        select: true,
    };
    let profile = service.register_existing(request).map_err(profile_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&profile_json(&profile))
    } else {
        text_outcome(format!(
            "Registered datastore profile {}.",
            sanitize_control_text(&profile.id)
        ))
    }
}

fn database_status_json(status: &DatabaseStatus) -> Value {
    json!({
        "profileId": sanitize_control_text(&status.profile_id),
        "backend": status.backend,
        "databaseId": status.database_id,
        "defaultVaultId": status.default_vault_id,
        "storageLocation": sanitize_control_text(&status.storage_location),
        "storagePresent": status.storage_present,
        "databasePresent": status.database_present,
        "databaseRevision": status.database_revision,
        "vaultCount": status.vault_count,
        "malformed": status.malformed,
        "detail": sanitize_control_text(&status.detail),
    })
}

/// `kavrix db status`.
pub(crate) fn run_database_status(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let status = database_service(context)?
        .status(
            config_dir(matches).as_deref(),
            explicit(matches, "profile").as_deref(),
        )
        .map_err(database_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&database_status_json(&status))
    } else {
        text_outcome(format!(
            "profile: {}\nbackend: {}\nlocation: {}\ndatabase id: {}\nrevision: {}\nvaults: {}\nstate: {}",
            sanitize_control_text(&status.profile_id),
            status.backend,
            sanitize_control_text(&status.storage_location),
            status.database_id.as_deref().unwrap_or("unbound"),
            status
                .database_revision
                .map_or_else(|| "unknown".into(), |value| value.to_string()),
            status
                .vault_count
                .map_or_else(|| "unknown".into(), |value| value.to_string()),
            sanitize_control_text(&status.detail),
        ))
    }
}

/// `kavrix db ping`.
pub(crate) fn run_database_ping(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let mongo_uri = if flag(matches, "database-url-stdin") {
        let mut stdin = std::io::stdin().lock();
        crate::commands::init::frames::read_secret_frames(&mut stdin, 1)
            .map_err(|error| usage(error.message()))?
            .pop()
    } else {
        None
    };
    let probe = database_service(context)?
        .test_connection(
            config_dir(matches).as_deref(),
            explicit(matches, "profile").as_deref(),
            mongo_uri.as_ref(),
            flag(matches, "allow-insecure-transport"),
        )
        .map_err(database_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "ok": probe.ok,
            "transactionCapable": probe.transaction_capable,
            "detail": sanitize_control_text(&probe.detail),
        }))
    } else {
        text_outcome(format!(
            "{} ({})",
            if probe.ok { "ok" } else { "failed" },
            sanitize_control_text(&probe.detail)
        ))
    }
}

fn metadata_json(metadata: &crate::modules::vault::VaultMetadata, show_label: bool) -> Value {
    json!({
        "id": metadata.id,
        "databaseId": metadata.database_id,
        "name": if show_label { Some(sanitize_control_text(&metadata.name)) } else { None },
        "active": metadata.active,
        "default": metadata.default,
        "createdAt": metadata.created_at,
        "updatedAt": metadata.updated_at,
        "vaultRevision": metadata.vault_revision,
        "databaseRevision": metadata.database_revision,
        "counts": {
            "credentials": metadata.credential_count,
            "folders": metadata.folder_count,
            "tags": metadata.tag_count,
            "notes": metadata.note_count,
            "history": metadata.history_count,
        }
    })
}

fn metadata_text(metadata: &crate::modules::vault::VaultMetadata, show_label: bool) -> String {
    format!(
        "{}{}{}\n  id: {}\n  revision: {}\n  credentials: {}\n  folders/tags/notes: {}/{}/{}",
        if show_label {
            sanitize_control_text(&metadata.name)
        } else {
            metadata.id.clone()
        },
        if metadata.active { " (active)" } else { "" },
        if metadata.default { " (default)" } else { "" },
        metadata.id,
        metadata.vault_revision,
        metadata.credential_count,
        metadata.folder_count,
        metadata.tag_count,
        metadata.note_count,
    )
}

fn unlock_and_vault(
    matches: &ArgMatches,
    context: &AppContext,
) -> Result<std::sync::Arc<VaultService>, AppError> {
    // Unlock through the one shared credential helper so CLI frame ordering and
    // prompting remain identical across credential/vault/database workflows.
    let _service = unlock(matches, context, 0)?;
    vault_service(context)
}

/// `kavrix db vault list` and `kavrix vault list`.
pub(crate) fn run_vault_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let vaults = unlock_and_vault(matches, context)?
        .list()
        .map_err(credential_error)?;
    let show =
        flag(matches, "show-labels") || !json_requested(matches, invocation.json_requested());
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(
            &json!({"vaults": vaults.iter().map(|vault| metadata_json(vault, show)).collect::<Vec<_>>()}),
        )
    } else {
        text_outcome(
            vaults
                .iter()
                .map(|vault| metadata_text(vault, show))
                .collect::<Vec<_>>()
                .join("\n\n"),
        )
    }
}

/// `kavrix db vault status` / `kavrix vault status`.
pub(crate) fn run_vault_status(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let reference = matches
        .get_one::<String>("vaultId")
        .or_else(|| matches.get_one::<String>("vault"))
        .map(String::as_str);
    let metadata = unlock_and_vault(matches, context)?
        .verify_integrity(reference)
        .map_err(credential_error)?;
    let show =
        flag(matches, "show-labels") || !json_requested(matches, invocation.json_requested());
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&metadata_json(&metadata, show))
    } else {
        text_outcome(metadata_text(&metadata, show))
    }
}

/// `kavrix db vault create`.
pub(crate) fn run_vault_create(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let name = matches
        .get_one::<String>("name")
        .ok_or_else(|| usage("a vault name is required"))?;
    let receipt = unlock_and_vault(matches, context)?
        .create(name, true, true)
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "vaultId": receipt.vault_id,
            "databaseRevision": receipt.database_revision,
            "vaultRevision": receipt.vault_revision,
            "active": true,
            "default": true,
        }))
    } else {
        text_outcome(format!("Created vault {}.", sanitize_control_text(name)))
    }
}

/// `kavrix db vault rename`.
pub(crate) fn run_vault_rename(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let reference = matches
        .get_one::<String>("vaultId")
        .ok_or_else(|| usage("a vault id or name is required"))?;
    let new_name = matches
        .get_one::<String>("newName")
        .ok_or_else(|| usage("a new vault name is required"))?;
    let receipt = unlock_and_vault(matches, context)?
        .rename(reference, new_name)
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(
            &json!({"vaultId": receipt.vault_id, "databaseRevision": receipt.database_revision}),
        )
    } else {
        text_outcome(format!(
            "Renamed vault to {}.",
            sanitize_control_text(new_name)
        ))
    }
}

/// `kavrix db vault use`.
pub(crate) fn run_vault_use(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let reference = matches
        .get_one::<String>("vaultId")
        .ok_or_else(|| usage("a vault id or name is required"))?;
    let service = unlock_and_vault(matches, context)?;
    let metadata = service.select(reference).map_err(credential_error)?;
    service
        .set_default(&metadata.id)
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&metadata_json(&metadata, true))
    } else {
        text_outcome(format!(
            "Selected vault {}.",
            sanitize_control_text(&metadata.name)
        ))
    }
}

/// `kavrix db vault remove`.
pub(crate) fn run_vault_remove(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let reference = matches
        .get_one::<String>("vaultId")
        .ok_or_else(|| usage("a vault id or name is required"))?;
    let service = unlock_and_vault(matches, context)?;
    let preview = service
        .preview_remove(reference)
        .map_err(credential_error)?;
    let confirmation =
        explicit(matches, "confirm-name").unwrap_or_else(|| preview.vault.name.clone());
    let receipt = service
        .remove(reference, &confirmation, preview.expected_vault_revision)
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(
            &json!({"vaultId": receipt.vault_id, "databaseRevision": receipt.database_revision}),
        )
    } else {
        text_outcome(format!(
            "Removed vault {}.",
            sanitize_control_text(&preview.vault.name)
        ))
    }
}
