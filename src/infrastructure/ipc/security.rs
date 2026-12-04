//! Thin Tauri adapters for shared security inspection operations.
//!
//! These commands are transport adapters only. They validate bounded IPC
//! shapes, move synchronous cryptographic/verification work onto blocking
//! workers, invoke the shared `SecurityService`, and return secret-free typed
//! DTOs. No security operation is broadcast through events.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::modules::key::{
    KeyContextRequest, KeyError, KeyErrorCategory, KeyOperationReceipt, KeyService, KeyStatus,
    KeyVerification,
};
use crate::modules::security::{
    CryptoInformation, SecurityInspection, SecurityService, SecurityStatus, SecurityVerification,
};
use crate::security::secrets::SecretString;

use super::credential::{bounded, bounded_optional};
use super::tauri::{
    IpcError, deserialize_optional_secret_string, deserialize_secret_string, internal,
    ipc_error_named,
};

const MAX_PROFILE_ID_BYTES: usize = 128;
const MAX_PATH_BYTES: usize = 4096;
const MAX_SECRET_TRANSPORT_BYTES: usize = 1_048_576;

/// Composed key/security state. The services remain invocation-scoped shared
/// business services; this state only carries immutable composition references
/// for Tauri dependency injection.
pub struct DesktopKeySecurityState {
    pub(crate) key: Arc<KeyService>,
    pub(crate) security: Arc<SecurityService>,
}

impl DesktopKeySecurityState {
    #[must_use]
    pub(crate) fn new(key: Arc<KeyService>, security: Arc<SecurityService>) -> Self {
        Self { key, security }
    }
}

#[allow(clippy::needless_pass_by_value)] // Error conversion consumes the typed boundary error exactly once.
pub(crate) fn key_error(error: KeyError) -> IpcError {
    match error.category {
        KeyErrorCategory::Validation => ipc_error_named("validation", error.message()),
        KeyErrorCategory::Missing => ipc_error_named("not-found", error.message()),
        KeyErrorCategory::Conflict => ipc_error_named("conflict", error.message()),
        KeyErrorCategory::Authentication => ipc_error_named("authentication", error.message()),
        KeyErrorCategory::Binding => ipc_error_named("binding", error.message()),
        KeyErrorCategory::Integrity => ipc_error_named("integrity", error.message()),
        KeyErrorCategory::Unsafe => ipc_error_named("unsafe", error.message()),
        KeyErrorCategory::Storage => ipc_error_named("storage", error.message()),
        KeyErrorCategory::Ambiguous => ipc_error_named("ambiguous", error.message()),
        KeyErrorCategory::Unsupported => ipc_error_named("unsupported", error.message()),
        KeyErrorCategory::Internal => internal("internal key service error"),
    }
}

pub(crate) fn confirmation_required(message: &'static str) -> IpcError {
    ipc_error_named("confirmation-required", message)
}

/// Secret-aware routing context shared by key/security commands. The webview
/// may select a profile or an alternate protected key file, but every path and
/// binding decision remains enforced by the Rust service and protected
/// filesystem adapter.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct KeyContextTransport {
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    config_dir: Option<String>,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_secret_string")]
    mongo_uri: Option<SecretString>,
    #[serde(default)]
    allow_insecure_transport: bool,
}

impl KeyContextTransport {
    pub(crate) fn into_service(self) -> Result<KeyContextRequest, IpcError> {
        bounded_optional(self.profile_id.as_ref(), MAX_PROFILE_ID_BYTES, "profile id")?;
        bounded_optional(
            self.config_dir.as_ref(),
            MAX_PATH_BYTES,
            "configuration directory",
        )?;
        bounded_optional(self.key_file.as_ref(), MAX_PATH_BYTES, "key file")?;
        if let Some(uri) = &self.mongo_uri {
            bounded(
                uri.expose_secret(),
                MAX_SECRET_TRANSPORT_BYTES,
                "MongoDB URI",
            )?;
        }
        Ok(KeyContextRequest {
            profile_id: self.profile_id,
            config_dir: self.config_dir,
            key_file_override: self.key_file,
            mongo_uri: self.mongo_uri,
            allow_insecure_transport: self.allow_insecure_transport,
        })
    }
}

pub(crate) fn validate_secret_transport(
    secret: &SecretString,
    field: &str,
) -> Result<(), IpcError> {
    bounded(secret.expose_secret(), MAX_SECRET_TRANSPORT_BYTES, field)
}

#[allow(clippy::struct_excessive_bools)] // Wire DTO mirrors independent verification facts.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KeyStatusOut {
    profile_id: String,
    key_file: String,
    file_exists: bool,
    file_protected: bool,
    format_version: Option<u32>,
    database_id: Option<String>,
    key_slot_id: Option<String>,
    database_binding_matches_profile: Option<bool>,
    kdf_memory_kib: Option<u32>,
    kdf_passes: Option<u32>,
    kdf_parallelism: Option<u32>,
    kdf_parameters_supported: bool,
    armor_valid: bool,
    anchor_file: String,
    anchor_exists: bool,
    anchor_protected: bool,
    authentication: &'static str,
    warnings: Vec<String>,
}

impl From<&KeyStatus> for KeyStatusOut {
    fn from(status: &KeyStatus) -> Self {
        Self {
            profile_id: status.profile_id.clone(),
            key_file: status.key_file.clone(),
            file_exists: status.file_exists,
            file_protected: status.file_protected,
            format_version: status.format_version,
            database_id: status.database_id.clone(),
            key_slot_id: status.key_slot_id.clone(),
            database_binding_matches_profile: status.database_binding_matches_profile,
            kdf_memory_kib: status.kdf_memory_kib,
            kdf_passes: status.kdf_passes,
            kdf_parallelism: status.kdf_parallelism,
            kdf_parameters_supported: status.kdf_parameters_supported,
            armor_valid: status.armor_valid,
            anchor_file: status.anchor_file.clone(),
            anchor_exists: status.anchor_exists,
            anchor_protected: status.anchor_protected,
            authentication: status.authentication,
            warnings: status.warnings.clone(),
        }
    }
}

#[allow(clippy::struct_excessive_bools)] // Wire DTO mirrors independent verification stages.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KeyVerificationOut {
    profile_id: String,
    database_id: String,
    key_slot_id: String,
    format_version: u32,
    file_validated: bool,
    passphrase_authenticated: bool,
    binding_verified: bool,
    database_access_verified: bool,
    catalog_verified: bool,
    vault_count: usize,
    vaults_verified: bool,
    anchor_verified: bool,
    database_revision: u64,
}

impl From<&KeyVerification> for KeyVerificationOut {
    fn from(verification: &KeyVerification) -> Self {
        Self {
            profile_id: verification.profile_id.clone(),
            database_id: verification.database_id.clone(),
            key_slot_id: verification.key_slot_id.clone(),
            format_version: verification.format_version,
            file_validated: verification.file_validated,
            passphrase_authenticated: verification.passphrase_authenticated,
            binding_verified: verification.binding_verified,
            database_access_verified: verification.database_access_verified,
            catalog_verified: verification.catalog_verified,
            vault_count: verification.vault_count,
            vaults_verified: verification.vaults_verified,
            anchor_verified: verification.anchor_verified,
            database_revision: verification.database_revision,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KeyOperationReceiptOut {
    profile_id: String,
    database_id: String,
    key_slot_id: String,
    key_file: String,
    format_version: u32,
    verified: bool,
    semantics: &'static str,
}

impl From<&KeyOperationReceipt> for KeyOperationReceiptOut {
    fn from(receipt: &KeyOperationReceipt) -> Self {
        Self {
            profile_id: receipt.profile_id.clone(),
            database_id: receipt.database_id.clone(),
            key_slot_id: receipt.key_slot_id.clone(),
            key_file: receipt.key_file.clone(),
            format_version: receipt.format_version,
            verified: receipt.verified,
            semantics: receipt.semantics,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CryptoRangeOut {
    minimum: u32,
    maximum: u32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CryptoInformationOut {
    authenticated_encryption: &'static str,
    key_derivation: &'static str,
    purpose_derivation: &'static str,
    revision_authentication: &'static str,
    integrity_digest: &'static str,
    randomness: &'static str,
    key_bytes: usize,
    nonce_bytes: usize,
    authentication_tag_bytes: usize,
    argon2id_salt_bytes: usize,
    hkdf_salt_bytes: usize,
    argon2id_memory_kib_range: CryptoRangeOut,
    argon2id_passes_range: CryptoRangeOut,
    argon2id_parallelism_range: CryptoRangeOut,
    maximum_envelope_ciphertext_bytes: usize,
    database_envelope_format: &'static str,
    owner_key_file_versions: [u32; 2],
    revision_anchor_format_version: u32,
}

impl From<&CryptoInformation> for CryptoInformationOut {
    fn from(crypto: &CryptoInformation) -> Self {
        Self {
            authenticated_encryption: crypto.authenticated_encryption,
            key_derivation: crypto.key_derivation,
            purpose_derivation: crypto.purpose_derivation,
            revision_authentication: crypto.revision_authentication,
            integrity_digest: crypto.integrity_digest,
            randomness: crypto.randomness,
            key_bytes: crypto.key_bytes,
            nonce_bytes: crypto.nonce_bytes,
            authentication_tag_bytes: crypto.authentication_tag_bytes,
            argon2id_salt_bytes: crypto.argon2id_salt_bytes,
            hkdf_salt_bytes: crypto.hkdf_salt_bytes,
            argon2id_memory_kib_range: CryptoRangeOut {
                minimum: crypto.argon2id_memory_kib_range.0,
                maximum: crypto.argon2id_memory_kib_range.1,
            },
            argon2id_passes_range: CryptoRangeOut {
                minimum: crypto.argon2id_passes_range.0,
                maximum: crypto.argon2id_passes_range.1,
            },
            argon2id_parallelism_range: CryptoRangeOut {
                minimum: crypto.argon2id_parallelism_range.0,
                maximum: crypto.argon2id_parallelism_range.1,
            },
            maximum_envelope_ciphertext_bytes: crypto.maximum_envelope_ciphertext_bytes,
            database_envelope_format: crypto.database_envelope_format,
            owner_key_file_versions: crypto.owner_key_file_versions,
            revision_anchor_format_version: crypto.revision_anchor_format_version,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SecurityStatusOut {
    crypto: CryptoInformationOut,
    key: KeyStatusOut,
    integrity_verification: &'static str,
    warnings: Vec<String>,
}

impl From<&SecurityStatus> for SecurityStatusOut {
    fn from(status: &SecurityStatus) -> Self {
        Self {
            crypto: CryptoInformationOut::from(&status.crypto),
            key: KeyStatusOut::from(&status.key),
            integrity_verification: status.integrity_verification,
            warnings: status.warnings.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SecurityInspectionOut {
    status: SecurityStatusOut,
    vault_isolation: &'static str,
    key_hierarchy: &'static str,
    inspection_authenticated: bool,
}

impl From<&SecurityInspection> for SecurityInspectionOut {
    fn from(inspection: &SecurityInspection) -> Self {
        Self {
            status: SecurityStatusOut::from(&inspection.status),
            vault_isolation: inspection.vault_isolation,
            key_hierarchy: inspection.key_hierarchy,
            inspection_authenticated: inspection.inspection_authenticated,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SecurityVerificationOut {
    key: KeyVerificationOut,
    revision_anchor_verified: bool,
    catalog_verified: bool,
    vaults_verified: bool,
    result: &'static str,
}

impl From<&SecurityVerification> for SecurityVerificationOut {
    fn from(verification: &SecurityVerification) -> Self {
        Self {
            key: KeyVerificationOut::from(&verification.key),
            revision_anchor_verified: verification.revision_anchor_verified,
            catalog_verified: verification.catalog_verified,
            vaults_verified: verification.vaults_verified,
            result: verification.result,
        }
    }
}

/// Read-only integrity projection. It deliberately says `not-run` for active
/// verification; only `security_verify` performs authenticated verification.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SecurityIntegrityStatusOut {
    integrity_verification: &'static str,
    key_file: String,
    armor_valid: bool,
    database_binding_matches_profile: Option<bool>,
    anchor_file: String,
    anchor_exists: bool,
    anchor_protected: bool,
    warnings: Vec<String>,
}

impl From<&SecurityStatus> for SecurityIntegrityStatusOut {
    fn from(status: &SecurityStatus) -> Self {
        Self {
            integrity_verification: status.integrity_verification,
            key_file: status.key.key_file.clone(),
            armor_valid: status.key.armor_valid,
            database_binding_matches_profile: status.key.database_binding_matches_profile,
            anchor_file: status.key.anchor_file.clone(),
            anchor_exists: status.key.anchor_exists,
            anchor_protected: status.key.anchor_protected,
            warnings: status.warnings.clone(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SecurityContextRequest {
    #[serde(default)]
    context: KeyContextTransport,
}

#[tauri::command]
pub(crate) async fn security_status(
    state: State<'_, DesktopKeySecurityState>,
    request: Option<SecurityContextRequest>,
) -> Result<SecurityStatusOut, IpcError> {
    let context = request.unwrap_or_default().context.into_service()?;
    let service = state.security.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .status(&context)
            .map_err(key_error)
            .map(|status| SecurityStatusOut::from(&status))
    })
    .await
    .map_err(|_| internal("security status task failed"))?
}

#[tauri::command]
pub(crate) async fn security_inspect(
    state: State<'_, DesktopKeySecurityState>,
    request: Option<SecurityContextRequest>,
) -> Result<SecurityInspectionOut, IpcError> {
    let context = request.unwrap_or_default().context.into_service()?;
    let service = state.security.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .inspect(&context)
            .map_err(key_error)
            .map(|inspection| SecurityInspectionOut::from(&inspection))
    })
    .await
    .map_err(|_| internal("security inspection task failed"))?
}

#[tauri::command]
pub(crate) async fn security_integrity_status(
    state: State<'_, DesktopKeySecurityState>,
    request: Option<SecurityContextRequest>,
) -> Result<SecurityIntegrityStatusOut, IpcError> {
    let context = request.unwrap_or_default().context.into_service()?;
    let service = state.security.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .status(&context)
            .map_err(key_error)
            .map(|status| SecurityIntegrityStatusOut::from(&status))
    })
    .await
    .map_err(|_| internal("security integrity status task failed"))?
}

#[tauri::command]
pub(crate) async fn security_crypto_information(
    state: State<'_, DesktopKeySecurityState>,
) -> Result<CryptoInformationOut, IpcError> {
    let service = state.security.clone();
    tauri::async_runtime::spawn_blocking(move || {
        Ok(CryptoInformationOut::from(&service.crypto_information()))
    })
    .await
    .map_err(|_| internal("cryptographic information task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SecurityVerifyRequest {
    #[serde(default)]
    context: KeyContextTransport,
    #[serde(deserialize_with = "deserialize_secret_string")]
    passphrase: SecretString,
}

#[tauri::command]
pub(crate) async fn security_verify(
    state: State<'_, DesktopKeySecurityState>,
    request: SecurityVerifyRequest,
) -> Result<SecurityVerificationOut, IpcError> {
    validate_secret_transport(&request.passphrase, "key-file passphrase")?;
    let context = request.context.into_service()?;
    let passphrase = request.passphrase;
    let service = state.security.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .verify_integrity(&context, &passphrase)
            .map_err(key_error)
            .map(|verification| SecurityVerificationOut::from(&verification))
    })
    .await
    .map_err(|_| internal("security verification task failed"))?
}
