//! Thin CLI adapters for security inspection and integrity verification.

use clap::ArgMatches;
use serde_json::{Value, json};

use super::credential::json_requested;
use super::key_ops::{key_error, read_inputs_for_service, request};
use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;
use crate::modules::security::{CryptoInformation, SecurityService};
use crate::presentation::terminal::sanitize_control_text;

fn security_service(context: &AppContext) -> Result<std::sync::Arc<SecurityService>, AppError> {
    context.services().security_service::<SecurityService>()
}

fn crypto_json(crypto: &CryptoInformation) -> Value {
    json!({
        "authenticatedEncryption": crypto.authenticated_encryption,
        "keyDerivation": crypto.key_derivation,
        "purposeDerivation": crypto.purpose_derivation,
        "revisionAuthentication": crypto.revision_authentication,
        "integrityDigest": crypto.integrity_digest,
        "randomness": crypto.randomness,
        "keyBytes": crypto.key_bytes,
        "nonceBytes": crypto.nonce_bytes,
        "authenticationTagBytes": crypto.authentication_tag_bytes,
        "argon2idSaltBytes": crypto.argon2id_salt_bytes,
        "hkdfSaltBytes": crypto.hkdf_salt_bytes,
        "argon2idMemoryKiBRange": [crypto.argon2id_memory_kib_range.0, crypto.argon2id_memory_kib_range.1],
        "argon2idPassesRange": [crypto.argon2id_passes_range.0, crypto.argon2id_passes_range.1],
        "argon2idParallelismRange": [crypto.argon2id_parallelism_range.0, crypto.argon2id_parallelism_range.1],
        "maximumEnvelopeCiphertextBytes": crypto.maximum_envelope_ciphertext_bytes,
        "databaseEnvelopeFormat": crypto.database_envelope_format,
        "ownerKeyFileVersions": crypto.owner_key_file_versions,
        "revisionAnchorFormatVersion": crypto.revision_anchor_format_version,
    })
}

fn output(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    value: &Value,
    text: String,
) -> CommandOutcome {
    let rendered = if json_requested(matches, invocation.json_requested()) {
        serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into())
    } else {
        text
    };
    CommandOutcome::with_stdout(format!("{rendered}\n"))
}

pub(crate) fn crypto(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let crypto = security_service(context)?.crypto_information();
    let text = format!(
        "authenticated encryption: {}\nkey derivation: {}\npurpose derivation: {}\nrevision authentication: {}\nkey bytes: {}\nnonce bytes: {}",
        crypto.authenticated_encryption,
        crypto.key_derivation,
        crypto.purpose_derivation,
        crypto.revision_authentication,
        crypto.key_bytes,
        crypto.nonce_bytes,
    );
    Ok(output(matches, invocation, &crypto_json(&crypto), text))
}

fn status_value(status: &crate::modules::security::SecurityStatus) -> Value {
    json!({
        "crypto": crypto_json(&status.crypto),
        "key": {
            "profileId": sanitize_control_text(&status.key.profile_id),
            "keyFile": sanitize_control_text(&status.key.key_file),
            "fileExists": status.key.file_exists,
            "fileProtected": status.key.file_protected,
            "armorValid": status.key.armor_valid,
            "formatVersion": status.key.format_version,
            "databaseId": status.key.database_id,
            "keySlotId": status.key.key_slot_id,
            "anchorExists": status.key.anchor_exists,
            "anchorProtected": status.key.anchor_protected,
            "authentication": status.key.authentication,
        },
        "integrityVerification": status.integrity_verification,
        "warnings": status.warnings.iter().map(|warning| sanitize_control_text(warning)).collect::<Vec<_>>(),
    })
}

pub(crate) fn status(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let status = security_service(context)?
        .status(&request(matches, None))
        .map_err(key_error)?;
    let text = format!(
        "security status\n  key file: {}\n  file protection: {}\n  anchor: {}\n  integrity verification: not-run",
        sanitize_control_text(&status.key.key_file),
        if status.key.file_protected {
            "protected"
        } else {
            "not-protected-or-missing"
        },
        if status.key.anchor_exists {
            "present"
        } else {
            "missing"
        },
    );
    Ok(output(matches, invocation, &status_value(&status), text))
}

pub(crate) fn inspect(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let inspection = security_service(context)?
        .inspect(&request(matches, None))
        .map_err(key_error)?;
    let value = json!({
        "status": status_value(&inspection.status),
        "vaultIsolation": inspection.vault_isolation,
        "keyHierarchy": inspection.key_hierarchy,
        "inspectionAuthenticated": inspection.inspection_authenticated,
    });
    let text = "security inspection (read-only)\n  cryptographic suite: reviewed fixed defaults\n  vault isolation: independent wrapped vault root keys\n  authenticated verification: not-run".to_owned();
    Ok(output(matches, invocation, &value, text))
}

pub(crate) fn verify(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let service = security_service(context)?;
    let keys = context
        .services()
        .key_service::<crate::modules::key::KeyService>()?;
    let (frames, mongo_uri) =
        read_inputs_for_service(matches, keys.as_ref(), &["Key-file passphrase"])?;
    let verification = service
        .verify_integrity(&request(matches, mongo_uri), &frames[0])
        .map_err(key_error)?;
    let value = json!({
        "result": verification.result,
        "databaseId": sanitize_control_text(&verification.key.database_id),
        "databaseRevision": verification.key.database_revision,
        "keySlotId": sanitize_control_text(&verification.key.key_slot_id),
        "catalogVerified": verification.catalog_verified,
        "vaultCount": verification.key.vault_count,
        "vaultsVerified": verification.vaults_verified,
        "revisionAnchorVerified": verification.revision_anchor_verified,
    });
    let text = format!(
        "security verification passed\n  database revision: {}\n  vaults verified: {}\n  revision anchor: verified",
        verification.key.database_revision, verification.key.vault_count,
    );
    Ok(output(matches, invocation, &value, text))
}
