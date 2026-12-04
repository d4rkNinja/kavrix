//! Thin CLI adapters for encryption-key lifecycle operations.
//!
//! Handlers only collect protected input, invoke the shared `KeyService`, and
//! render secret-free receipts. Cryptography, binding validation, protected
//! publication, and storage verification remain inside the service.

use std::io::IsTerminal;
use std::sync::Arc;

use clap::ArgMatches;
use serde_json::{Value, json};

use super::credential::{explicit, flag, json_requested};
use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::{AppError, ErrorCode};
use crate::modules::key::{KeyContextRequest, KeyError, KeyErrorCategory, KeyService};
use crate::presentation::terminal::sanitize_control_text;
use crate::security::secrets::SecretString;

fn key_service(context: &AppContext) -> Result<Arc<KeyService>, AppError> {
    context.services().key_service::<KeyService>()
}

fn usage(message: impl Into<String>) -> AppError {
    AppError::usage(message)
}

#[allow(clippy::needless_pass_by_value)] // Error conversion consumes the typed boundary error exactly once.
pub(crate) fn key_error(error: KeyError) -> AppError {
    let code = match error.category {
        KeyErrorCategory::Missing => ErrorCode::CredentialMissing,
        KeyErrorCategory::Conflict => ErrorCode::RevisionConflict,
        KeyErrorCategory::Authentication => ErrorCode::AuthenticationFailed,
        KeyErrorCategory::Binding | KeyErrorCategory::Integrity | KeyErrorCategory::Unsafe => {
            ErrorCode::SecurityIntegrityFailure
        }
        KeyErrorCategory::Storage | KeyErrorCategory::Ambiguous => ErrorCode::DatastoreFailure,
        KeyErrorCategory::Validation | KeyErrorCategory::Unsupported => ErrorCode::UsageError,
        KeyErrorCategory::Internal => ErrorCode::UnclassifiedFailure,
    };
    AppError::new(code, sanitize_control_text(error.message()))
}

pub(crate) fn request(matches: &ArgMatches, mongo_uri: Option<SecretString>) -> KeyContextRequest {
    KeyContextRequest {
        profile_id: explicit(matches, "profile"),
        config_dir: explicit(matches, "config-dir")
            .or_else(|| explicit(matches, "profile-config-dir")),
        key_file_override: explicit(matches, "key-file"),
        mongo_uri,
        allow_insecure_transport: flag(matches, "allow-insecure-transport"),
    }
}

fn prompt_secret(label: &str) -> Result<SecretString, AppError> {
    dialoguer::Password::new()
        .with_prompt(label)
        .interact()
        .map(SecretString::new)
        .map_err(|_| usage(format!("{label} could not be read from the terminal")))
}

pub(crate) fn read_inputs_for_service(
    matches: &ArgMatches,
    service: &KeyService,
    labels: &[&str],
) -> Result<(Vec<SecretString>, Option<SecretString>), AppError> {
    let probe = request(matches, None);
    let needs_mongo = service.requires_mongo_uri(&probe).map_err(key_error)?;
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let stdin_flag = flag(matches, "secrets-stdin")
        || flag(matches, "passphrase-stdin")
        || flag(matches, "database-url-stdin")
        || flag(matches, "recovery-passphrase-stdin")
        || flag(matches, "new-passphrase-stdin");
    if interactive && !stdin_flag {
        let secrets = labels
            .iter()
            .map(|label| prompt_secret(label))
            .collect::<Result<Vec<_>, _>>()?;
        let mongo = if needs_mongo {
            Some(prompt_secret("MongoDB connection URI")?)
        } else {
            None
        };
        return Ok((secrets, mongo));
    }
    if !stdin_flag {
        return Err(usage(
            "non-interactive key operations require --passphrase-stdin or --secrets-stdin",
        ));
    }
    let wants_mongo = needs_mongo || flag(matches, "database-url-stdin");
    let count = labels.len() + usize::from(wants_mongo);
    let mut stdin = std::io::stdin().lock();
    let mut frames = crate::commands::init::frames::read_secret_frames(&mut stdin, count)
        .map_err(|error| usage(error.message()))?;
    let mongo = if wants_mongo {
        Some(frames.remove(0))
    } else {
        None
    };
    Ok((frames, mongo))
}

fn json_or_text(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    value: &Value,
    text: String,
) -> CommandOutcome {
    let output = if json_requested(matches, invocation.json_requested()) {
        serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into())
    } else {
        text
    };
    CommandOutcome::with_stdout(format!("{output}\n"))
}

fn status_json(status: &crate::modules::key::KeyStatus) -> Value {
    json!({
        "profileId": sanitize_control_text(&status.profile_id),
        "keyFile": sanitize_control_text(&status.key_file),
        "fileExists": status.file_exists,
        "fileProtected": status.file_protected,
        "formatVersion": status.format_version,
        "databaseId": status.database_id,
        "keySlotId": status.key_slot_id,
        "databaseBindingMatchesProfile": status.database_binding_matches_profile,
        "kdf": {
            "memoryKiB": status.kdf_memory_kib,
            "passes": status.kdf_passes,
            "parallelism": status.kdf_parallelism,
            "parametersSupported": status.kdf_parameters_supported,
        },
        "armorValid": status.armor_valid,
        "anchorFile": sanitize_control_text(&status.anchor_file),
        "anchorExists": status.anchor_exists,
        "anchorProtected": status.anchor_protected,
        "authentication": status.authentication,
        "warnings": status.warnings.iter().map(|warning| sanitize_control_text(warning)).collect::<Vec<_>>(),
    })
}

fn verification_json(result: &crate::modules::key::KeyVerification) -> Value {
    json!({
        "profileId": sanitize_control_text(&result.profile_id),
        "databaseId": sanitize_control_text(&result.database_id),
        "keySlotId": sanitize_control_text(&result.key_slot_id),
        "formatVersion": result.format_version,
        "fileValidated": result.file_validated,
        "passphraseAuthenticated": result.passphrase_authenticated,
        "bindingVerified": result.binding_verified,
        "databaseAccessVerified": result.database_access_verified,
        "catalogVerified": result.catalog_verified,
        "vaultCount": result.vault_count,
        "vaultsVerified": result.vaults_verified,
        "anchorVerified": result.anchor_verified,
        "databaseRevision": result.database_revision,
    })
}

fn receipt_json(receipt: &crate::modules::key::KeyOperationReceipt) -> Value {
    json!({
        "profileId": sanitize_control_text(&receipt.profile_id),
        "databaseId": sanitize_control_text(&receipt.database_id),
        "keySlotId": sanitize_control_text(&receipt.key_slot_id),
        "keyFile": sanitize_control_text(&receipt.key_file),
        "formatVersion": receipt.format_version,
        "verified": receipt.verified,
        "semantics": receipt.semantics,
    })
}

pub(crate) fn status(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let status = key_service(context)?
        .status(&request(matches, None))
        .map_err(key_error)?;
    let text = format!(
        "key file: {}\nformat version: {}\nfile protection: {}\nanchor: {}\nauthentication: not-run",
        sanitize_control_text(&status.key_file),
        status
            .format_version
            .map_or("unavailable".into(), |version| version.to_string()),
        if status.file_protected {
            "protected"
        } else {
            "not-protected-or-missing"
        },
        if status.anchor_exists {
            "present"
        } else {
            "missing"
        },
    );
    Ok(json_or_text(
        matches,
        invocation,
        &status_json(&status),
        text,
    ))
}

pub(crate) fn verify(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let service = key_service(context)?;
    let (frames, mongo_uri) =
        read_inputs_for_service(matches, service.as_ref(), &["Key-file passphrase"])?;
    let result = service
        .verify(&request(matches, mongo_uri), &frames[0])
        .map_err(key_error)?;
    let text = format!(
        "key verified\n  database: {}\n  slot: {}\n  vaults verified: {}\n  anchor verified: yes",
        sanitize_control_text(&result.database_id),
        sanitize_control_text(&result.key_slot_id),
        result.vault_count,
    );
    Ok(json_or_text(
        matches,
        invocation,
        &verification_json(&result),
        text,
    ))
}

pub(crate) fn change_passphrase(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let service = key_service(context)?;
    let (frames, mongo_uri) = read_inputs_for_service(
        matches,
        service.as_ref(),
        &[
            "Current passphrase",
            "New passphrase",
            "Confirm new passphrase",
        ],
    )?;
    let receipt = service
        .change_passphrase(
            &request(matches, mongo_uri),
            &frames[0],
            &frames[1],
            &frames[2],
        )
        .map_err(key_error)?;
    let text = "passphrase protection changed\n  note: this rewrapped the protected key file; it did not rotate database or vault root keys".to_owned();
    Ok(json_or_text(
        matches,
        invocation,
        &receipt_json(&receipt),
        text,
    ))
}

pub(crate) fn copy(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let destination = explicit(matches, "output-key-file")
        .or_else(|| explicit(matches, "destination"))
        .ok_or_else(|| usage("a destination protected key-file path is required"))?;
    let service = key_service(context)?;
    let (frames, mongo_uri) = read_inputs_for_service(
        matches,
        service.as_ref(),
        &[
            "Current passphrase",
            "Destination passphrase",
            "Confirm destination passphrase",
        ],
    )?;
    let receipt = service
        .copy_protected_key(
            &request(matches, mongo_uri),
            &frames[0],
            &destination,
            &frames[1],
            &frames[2],
            flag(matches, "overwrite"),
        )
        .map_err(key_error)?;
    let text = format!(
        "protected key copy created and verified\n  destination: {}\n  note: the copy has the same whole-database authority; it is not a separately revocable identity",
        sanitize_control_text(&receipt.key_file),
    );
    Ok(json_or_text(
        matches,
        invocation,
        &receipt_json(&receipt),
        text,
    ))
}

pub(crate) fn recovery_reset(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let recovery_file = explicit(matches, "recovery-file")
        .ok_or_else(|| usage("a protected recovery-kit file path is required"))?;
    if explicit(matches, "output-key-file").is_some() || explicit(matches, "destination").is_some()
    {
        return Err(usage(
            "recovery use now replaces the selected/profile owner key file in place; separate output-key-file destinations are unsupported",
        ));
    }
    for (id, label) in [
        (
            "output-recovery-file",
            "replacement recovery-kit destinations",
        ),
        ("overwrite", "independent overwrite intent"),
        ("vault", "legacy vault routing"),
        ("datastore", "legacy datastore routing overrides"),
        ("data-file", "legacy data-file routing overrides"),
        ("database", "legacy MongoDB database routing overrides"),
        ("collection", "legacy MongoDB collection routing overrides"),
    ] {
        let supplied = if id == "overwrite" {
            flag(matches, id)
        } else {
            explicit(matches, id).is_some()
        };
        if supplied {
            return Err(usage(format!(
                "recovery use does not support {label}; use --profile/--config-dir/--key-file and protected stdin routing instead"
            )));
        }
    }
    let service = key_service(context)?;
    let (frames, mongo_uri) = read_inputs_for_service(
        matches,
        service.as_ref(),
        &[
            "Recovery-kit passphrase",
            "New master passphrase",
            "Confirm new master passphrase",
        ],
    )?;
    let receipt = service
        .reset_passphrase_with_recovery(
            &request(matches, mongo_uri),
            &recovery_file,
            &frames[0],
            &frames[1],
            &frames[2],
        )
        .map_err(key_error)?;
    let text = format!(
        "master passphrase reset and owner access replaced\n  key file: {}\n  note: recovery authentication rotated the owner key slot; database and vault root keys were not rotated",
        sanitize_control_text(&receipt.key_file),
    );
    Ok(json_or_text(
        matches,
        invocation,
        &receipt_json(&receipt),
        text,
    ))
}

pub(crate) fn create_share(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let destination = explicit(matches, "output-key-file")
        .or_else(|| explicit(matches, "destination"))
        .ok_or_else(|| usage("a destination share-key path is required"))?;
    let service = key_service(context)?;
    let (frames, mongo_uri) = read_inputs_for_service(
        matches,
        service.as_ref(),
        &[
            "Owner key passphrase",
            "Share-key passphrase",
            "Confirm share-key passphrase",
        ],
    )?;
    let receipt = service
        .create_share_key(
            &request(matches, mongo_uri),
            &frames[0],
            &destination,
            &frames[1],
            &frames[2],
        )
        .map_err(key_error)?;
    let text = format!(
        "whole-database share key created and verified\n  destination: {}\n  warning: this grants access to the entire encrypted database snapshot; it is not per-vault sharing",
        sanitize_control_text(&receipt.key_file),
    );
    Ok(json_or_text(
        matches,
        invocation,
        &receipt_json(&receipt),
        text,
    ))
}
