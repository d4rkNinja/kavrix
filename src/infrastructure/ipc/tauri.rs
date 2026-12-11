//! Thin Tauri adapters for the shared onboarding service.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};

use crate::modules::activity::UsageService;
use crate::modules::credential::folders::FolderService;
use crate::modules::credential::service::CredentialService;
use crate::modules::credential::tags::TagService;
use crate::modules::database::DatabaseService;
use crate::modules::environment::EnvironmentService;
use crate::modules::execution::ExecutionService;
use crate::modules::key::KeyService;
use crate::modules::note::NoteService;
use crate::modules::onboarding::application::OnboardingService;
use crate::modules::onboarding::service::OnboardingEngine;
use crate::modules::onboarding::service::{
    ArtifactConsistency, CancellationToken, FailureCategory, IncompleteInspectionRequest,
    InitializationReceipt, InitializationRequest, StorageSelection, storage_summary,
};
use crate::modules::profile::ProfileService;
use crate::modules::project::ProjectService;
use crate::modules::security::SecurityService;
use crate::modules::vault::VaultService;
use crate::security::secrets::SecretString;

use super::credential::{DesktopCredentialState, bounded};

pub struct DesktopOnboardingState {
    service: Arc<OnboardingService>,
    cancellation: Arc<Mutex<Option<Arc<AtomicBool>>>>,
}

impl DesktopOnboardingState {
    #[must_use]
    pub fn new(service: Arc<OnboardingService>) -> Self {
        Self {
            service,
            cancellation: Arc::new(Mutex::new(None)),
        }
    }
}

/// Explicit-close gate for the desktop lifecycle.
///
/// The window is undecorated and Tauri exits by default when the last
/// window closes, which made any implicit close request (webview
/// lifecycle, dialog teardown, stray titlebar interaction) terminate the
/// whole process silently. Only the titlebar X button may set this flag,
/// through the `desktop_request_close` command; every other close/exit
/// request is prevented and logged so the app stays open until the user
/// explicitly closes it.
pub struct DesktopCloseState {
    explicit_close: Arc<AtomicBool>,
}

impl DesktopCloseState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            explicit_close: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Marks the next close request as an explicit user close.
    pub fn request_close(&self) {
        self.explicit_close.store(true, Ordering::SeqCst);
    }

    /// Whether an explicit user close is in progress.
    #[must_use]
    pub fn allow_close(&self) -> bool {
        self.explicit_close.load(Ordering::SeqCst)
    }

    /// Clears the one-shot close gate when an approved update installation
    /// fails before process exit or when the installer returns without
    /// terminating the application. This is internal lifecycle coordination,
    /// not a user-facing close cancellation primitive.
    pub fn clear_close(&self) {
        self.explicit_close.store(false, Ordering::SeqCst);
    }
}

impl Default for DesktopCloseState {
    fn default() -> Self {
        Self::new()
    }
}

/// Explicit user close from the titlebar X button. Sets the gate, then
/// asks Tauri to exit; the run-loop handler sees the flag and allows it.
#[tauri::command]
async fn desktop_request_close(
    app_handle: tauri::AppHandle,
    state: State<'_, DesktopCloseState>,
) -> Result<(), IpcError> {
    state.request_close();
    app_handle.exit(0);
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct IpcError {
    pub(crate) category: String,
    pub(crate) code: String,
    pub(crate) message: String,
}

fn failure_category_name(category: FailureCategory) -> &'static str {
    match category {
        FailureCategory::Validation => "validation",
        FailureCategory::ExistingInstallation => "existing-installation",
        FailureCategory::UnsafeDestination => "unsafe-destination",
        FailureCategory::Connection => "connection",
        FailureCategory::UnsupportedStorage => "unsupported-storage",
        FailureCategory::Authentication => "authentication",
        FailureCategory::Cancelled => "cancelled",
        FailureCategory::Conflict => "conflict",
        FailureCategory::Incomplete => "incomplete",
        FailureCategory::Ambiguous => "ambiguous",
        FailureCategory::Storage => "storage",
        FailureCategory::Internal => "internal",
    }
}

fn ipc_error(category: FailureCategory, message: impl Into<String>) -> IpcError {
    ipc_error_named(failure_category_name(category), message)
}

/// Builds a typed IPC error for categories beyond the onboarding failure
/// vocabulary. Category names are kebab-case and byte-stable: the frontend
/// matches on them.
pub(crate) fn ipc_error_named(category: &str, message: impl Into<String>) -> IpcError {
    IpcError {
        code: category.to_uppercase().replace('-', "_"),
        category: category.to_owned(),
        message: message.into(),
    }
}

pub(crate) fn internal(message: &str) -> IpcError {
    ipc_error(FailureCategory::Internal, message)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
struct StatusRequest {
    profile_id: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusResult {
    state: &'static str,
    can_initialize: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    can_add_profile: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profiles: Option<Vec<String>>,
    /// Verified presence of the current profile's local vault file.
    /// Absent (null) means not applicable (MongoDB, no profile).
    #[serde(skip_serializing_if = "Option::is_none")]
    storage_file_present: Option<bool>,
    /// Verified presence of the current profile's owner key file.
    #[serde(skip_serializing_if = "Option::is_none")]
    key_file_present: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

fn onboarding_status_for_installed(
    value: &serde_json::Value,
    current: Option<String>,
    profiles: Vec<String>,
) -> StatusResult {
    // An existing installation is not a dead end: the onboarding engine can
    // initialize an additional profile without touching the registered one.
    // The form still refuses to overwrite any existing artifact; this only
    // lifts the blanket status block.
    let storage_file_present = value
        .get("storageFilePresent")
        .and_then(serde_json::Value::as_bool);
    let key_file_present = value
        .get("keyFilePresent")
        .and_then(serde_json::Value::as_bool);
    // A registry entry pointing at absent files is not a usable
    // installation: unlocking cannot succeed. Say so plainly and keep setup
    // (create new, or register the vault again after its files are restored)
    // available instead of pretending the vault is stored here.
    let missing_message = if storage_file_present == Some(false) {
        Some(
            "This device has a Kavrix profile, but its vault file is not on this computer. Restore the vault and owner key files, or set up a new vault / register an existing one."
                .into(),
        )
    } else if key_file_present == Some(false) {
        Some(
            "This device has a Kavrix profile, but its owner key file is not on this computer. Restore the owner key file, or set up a new vault / register an existing one."
                .into(),
        )
    } else {
        None
    };
    StatusResult {
        state: "configured",
        can_initialize: true,
        can_add_profile: Some(true),
        profile_id: current,
        profiles: Some(profiles),
        storage_file_present,
        key_file_present,
        message: Some(missing_message.unwrap_or_else(|| {
            "Kavrix is already configured. You can add another profile without overwriting it."
                .into()
        })),
    }
}

#[tauri::command]
async fn onboarding_status(
    state: State<'_, DesktopOnboardingState>,
    request: Option<StatusRequest>,
) -> Result<StatusResult, IpcError> {
    let service = state.service.clone();
    let profile = request.and_then(|r| r.profile_id);
    tauri::async_runtime::spawn_blocking(move || {
        let value = service.engine().onboarding_status(None);
        let installed = value
            .get("installed")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let current = value
            .get("currentProfile")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let profiles = value
            .get("profiles")
            .and_then(serde_json::Value::as_array)
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|entry| entry.as_str().map(str::to_owned))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if installed {
            return Ok(onboarding_status_for_installed(&value, current, profiles));
        }

        // The registry can be absent after interrupted initialization. Probe
        // the platform default artifact locations structurally before claiming
        // a clean first run. Custom incomplete locations cannot be discovered
        // without operator-supplied hints; those remain available through the
        // explicit incomplete-inspection action rather than being guessed.
        let defaults = service.engine().onboarding_defaults();
        let text = |key: &str| {
            defaults
                .get(key)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned()
        };
        let inspection = service
            .engine()
            .onboarding_inspect_incomplete(&IncompleteInspectionRequest {
                profile_id: profile.or(current),
                storage: Some(StorageSelection::File {
                    data_file: text("dataFile"),
                }),
                key_file: Some(text("keyFile")),
                recovery_file: Some(text("recoveryFile")),
                config_dir: None,
                mongo_uri: None,
            })
            .map_err(|error| ipc_error(error.category, error.message))?;
        Ok(match inspection.assessment {
            "clean" => StatusResult {
                state: "not-configured",
                can_initialize: true,
                can_add_profile: None,
                profile_id: None,
                profiles: None,
                storage_file_present: None,
                key_file_present: None,
                message: Some("No existing Kavrix installation was detected.".into()),
            },
            "complete-no-incomplete-evidence" => StatusResult {
                state: "configured",
                can_initialize: true,
                can_add_profile: Some(true),
                profile_id: None,
                profiles: None,
                storage_file_present: None,
                key_file_present: None,
                message: Some(
                    "Kavrix appears to be configured. You can add another profile without overwriting it."
                        .into(),
                ),
            },
            _ => StatusResult {
                state: "incomplete",
                can_initialize: false,
                can_add_profile: None,
                profile_id: None,
                profiles: None,
                storage_file_present: None,
                key_file_present: None,
                message: Some(
                    "Kavrix artifacts remain at the default locations, but no readable profile registry was found for them. Inspect the incomplete setup before retrying; setup will not overwrite retained artifacts."
                        .into(),
                ),
            },
        })
    })
    .await
    .map_err(|_| internal("onboarding status task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
struct StorageConfig {
    #[serde(rename = "type")]
    kind: String,
    data_file: Option<String>,
    database: Option<String>,
    database_collection: Option<String>,
    vault_collection: Option<String>,
    allow_insecure_transport: Option<bool>,
}

impl StorageConfig {
    fn selection(&self) -> StorageSelection {
        if self.kind == "mongodb" {
            StorageSelection::MongoDb {
                database: self.database.clone().unwrap_or_default(),
                database_collection: self.database_collection.clone().unwrap_or_default(),
                vault_collection: self.vault_collection.clone().unwrap_or_default(),
                allow_insecure_transport: self.allow_insecure_transport.unwrap_or(false),
            }
        } else if self.kind == "local" {
            StorageSelection::File {
                data_file: self.data_file.clone().unwrap_or_default(),
            }
        } else {
            // Unknown storage types must fail validation closed. They must
            // never be reinterpreted as an operator-selected local path.
            StorageSelection::File {
                data_file: String::new(),
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
struct VaultMetadata {
    name: String,
}

pub(crate) fn deserialize_secret_string<'de, D>(deserializer: D) -> Result<SecretString, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(SecretString::new)
}

pub(crate) fn deserialize_optional_secret_string<'de, D>(
    deserializer: D,
) -> Result<Option<SecretString>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(|value| value.map(SecretString::new))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
struct InitTransport {
    operation_id: Option<String>,
    additional_profile: Option<bool>,
    profile_id: String,
    storage: StorageConfig,
    key_file: String,
    recovery_file: String,
    vault: VaultMetadata,
    #[serde(deserialize_with = "deserialize_secret_string")]
    master_passphrase: SecretString,
    #[serde(deserialize_with = "deserialize_secret_string")]
    master_passphrase_confirmation: SecretString,
    #[serde(deserialize_with = "deserialize_secret_string")]
    recovery_passphrase: SecretString,
    #[serde(deserialize_with = "deserialize_secret_string")]
    recovery_passphrase_confirmation: SecretString,
    #[serde(default, deserialize_with = "deserialize_optional_secret_string")]
    mongo_uri: Option<SecretString>,
    config_dir: Option<String>,
}

impl InitTransport {
    fn into_engine(self) -> InitializationRequest {
        InitializationRequest {
            profile_id: Some(self.profile_id),
            storage: self.storage.selection(),
            key_file: self.key_file,
            recovery_file: self.recovery_file,
            vault_name: self.vault.name,
            master_passphrase: self.master_passphrase,
            master_passphrase_confirmation: self.master_passphrase_confirmation,
            recovery_passphrase: self.recovery_passphrase,
            recovery_passphrase_confirmation: self.recovery_passphrase_confirmation,
            mongo_uri: self.mongo_uri,
            config_dir: self.config_dir,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ValidationIssue {
    field: String,
    code: String,
    message: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ValidationResult {
    valid: bool,
    issues: Vec<ValidationIssue>,
}

fn validation_ok() -> ValidationResult {
    ValidationResult {
        valid: true,
        issues: vec![],
    }
}

fn validation_failure(
    field: &str,
    error: crate::modules::onboarding::service::OnboardingError,
) -> ValidationResult {
    ValidationResult {
        valid: false,
        issues: vec![ValidationIssue {
            field: field.into(),
            code: format!("{:?}", error.category).to_lowercase(),
            message: error.message,
        }],
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PassphraseValidationResult {
    valid: bool,
    issues: Vec<ValidationIssue>,
    strength: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DefaultsResult {
    profile_id: String,
    storage: serde_json::Value,
    mongodb: serde_json::Value,
    key_file: String,
    recovery_file: String,
    vault: VaultMetadataOut,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultMetadataOut {
    name: String,
}

#[tauri::command]
async fn onboarding_defaults(
    state: State<'_, DesktopOnboardingState>,
    request: Option<StatusRequest>,
) -> Result<DefaultsResult, IpcError> {
    let _ = request;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let value = service.engine().onboarding_defaults();
        let get = |key: &str, fallback: &str| value.get(key).and_then(serde_json::Value::as_str).unwrap_or(fallback).to_owned();
        Ok(DefaultsResult {
            profile_id: get("profileId", "default"),
            storage: serde_json::json!({"type":"local","dataFile":get("dataFile","./kavrix.vault")}),
            mongodb: serde_json::json!({
                "database": get("database", "kavrix"),
                "databaseCollection": get("databaseCollection", "kavrix_databases"),
                "vaultCollection": get("vaultCollection", "kavrix_vaults"),
                "allowInsecureTransport": false,
            }),
            key_file: get("keyFile", "./kavrix.key"),
            recovery_file: get("recoveryFile", "./kavrix.recovery"),
            vault: VaultMetadataOut { name: get("vaultName", "Personal") },
        })
    })
    .await
    .map_err(|_| internal("onboarding defaults task failed"))?
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
struct ValidateStorageRequest {
    storage: StorageConfig,
    #[serde(default, deserialize_with = "deserialize_optional_secret_string")]
    mongo_uri: Option<SecretString>,
}

#[tauri::command]
async fn onboarding_validate_storage(
    state: State<'_, DesktopOnboardingState>,
    request: ValidateStorageRequest,
) -> Result<ValidationResult, IpcError> {
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let selection = request.storage.selection();
        let mongo_uri = request.mongo_uri;
        let result = service
            .engine()
            .onboarding_validate_storage(&selection, mongo_uri.as_ref());
        Ok(match result {
            Ok(()) => validation_ok(),
            Err(error) => validation_failure("storage", error),
        })
    })
    .await
    .map_err(|_| internal("storage validation task failed"))?
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
struct TestConnectionRequest {
    storage: StorageConfig,
    #[serde(deserialize_with = "deserialize_secret_string")]
    mongo_uri: SecretString,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionTestResult {
    connected: bool,
    transaction_capable: bool,
}

#[tauri::command]
async fn onboarding_test_connection(
    state: State<'_, DesktopOnboardingState>,
    request: TestConnectionRequest,
) -> Result<ConnectionTestResult, IpcError> {
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let uri = request.mongo_uri;
        let allow_insecure = match request.storage.selection() {
            crate::modules::onboarding::service::StorageSelection::MongoDb {
                allow_insecure_transport,
                ..
            } => allow_insecure_transport,
            crate::modules::onboarding::service::StorageSelection::File { .. } => false,
        };
        let value = service
            .engine()
            .onboarding_test_connection(&uri, allow_insecure);
        Ok(ConnectionTestResult {
            connected: value
                .get("ok")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            transaction_capable: value
                .get("transactionCapable")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
        })
    })
    .await
    .map_err(|_| internal("connection test task failed"))?
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
struct PassphraseRequest {
    #[serde(deserialize_with = "deserialize_secret_string")]
    passphrase: SecretString,
    #[serde(deserialize_with = "deserialize_secret_string")]
    passphrase_confirmation: SecretString,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
struct GeneratePassphraseRequest {
    /// Memorable 8-character base word. It is never echoed in errors or logs.
    reference: String,
    length: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GeneratedPassphraseResult {
    passphrase: String,
}

#[tauri::command]
async fn onboarding_generate_passphrase(
    request: GeneratePassphraseRequest,
) -> Result<GeneratedPassphraseResult, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let passphrase = OnboardingEngine::generate_passphrase(&request.reference, request.length)
            .map_err(|error| ipc_error(error.category, error.message))?;
        Ok(GeneratedPassphraseResult {
            passphrase: passphrase.expose_secret().to_owned(),
        })
    })
    .await
    .map_err(|_| internal("passphrase generation task failed"))?
}

#[tauri::command]
async fn onboarding_validate_passphrase(
    state: State<'_, DesktopOnboardingState>,
    request: PassphraseRequest,
) -> Result<PassphraseValidationResult, IpcError> {
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let passphrase = request.passphrase;
        let confirmation = request.passphrase_confirmation;
        let result =
            service
                .engine()
                .onboarding_validate_passphrase_pair(&passphrase, &confirmation, false);
        let validation = match result {
            Ok(()) => validation_ok(),
            Err(error) => validation_failure("masterPassphrase", error),
        };
        Ok(PassphraseValidationResult {
            valid: validation.valid,
            issues: validation.issues,
            strength: Some(OnboardingEngine::passphrase_strength(&passphrase)),
        })
    })
    .await
    .map_err(|_| internal("passphrase validation task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
struct VaultRequest {
    vault: VaultMetadata,
}

#[tauri::command]
async fn onboarding_validate_vault(
    state: State<'_, DesktopOnboardingState>,
    request: VaultRequest,
) -> Result<ValidationResult, IpcError> {
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let result = service
            .engine()
            .onboarding_validate_vault(&request.vault.name);
        Ok(match result {
            Ok(()) => validation_ok(),
            Err(error) => validation_failure("vault.name", error),
        })
    })
    .await
    .map_err(|_| internal("vault validation task failed"))?
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_field_names)]
struct RecoveryValidationRequest {
    recovery_file: String,
    #[serde(deserialize_with = "deserialize_secret_string")]
    master_passphrase: SecretString,
    #[serde(deserialize_with = "deserialize_secret_string")]
    recovery_passphrase: SecretString,
    #[serde(deserialize_with = "deserialize_secret_string")]
    recovery_passphrase_confirmation: SecretString,
}

#[tauri::command]
async fn onboarding_validate_recovery(
    state: State<'_, DesktopOnboardingState>,
    request: RecoveryValidationRequest,
) -> Result<PassphraseValidationResult, IpcError> {
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let master = request.master_passphrase;
        let passphrase = request.recovery_passphrase;
        let confirmation = request.recovery_passphrase_confirmation;
        let result = service
            .engine()
            .onboarding_validate_recovery_configuration(
                &request.recovery_file,
                &passphrase,
                &confirmation,
            )
            .and_then(|()| {
                service
                    .engine()
                    .onboarding_validate_recovery(&passphrase, &master)
            });
        let validation = match result {
            Ok(()) => validation_ok(),
            Err(error) => validation_failure("recoveryPassphrase", error),
        };
        Ok(PassphraseValidationResult {
            valid: validation.valid,
            issues: validation.issues,
            strength: Some(OnboardingEngine::passphrase_strength(&passphrase)),
        })
    })
    .await
    .map_err(|_| internal("recovery validation task failed"))?
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreviewPlan {
    profile_id: String,
    storage_type: String,
    storage_location: String,
    key_file: String,
    recovery_file: String,
    vault_name: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreviewResult {
    valid: bool,
    issues: Vec<ValidationIssue>,
    plan: Option<PreviewPlan>,
}

#[tauri::command]
async fn onboarding_preview(
    state: State<'_, DesktopOnboardingState>,
    request: InitTransport,
) -> Result<PreviewResult, IpcError> {
    if request.config_dir.is_some() {
        return Err(ipc_error(
            FailureCategory::Validation,
            "desktop onboarding does not accept configuration-directory overrides",
        ));
    }
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let engine_request = request.into_engine();
        let result = service.engine().onboarding_preview(&engine_request);
        Ok(match result {
            Ok(preview) => PreviewResult {
                valid: true,
                issues: vec![],
                plan: Some(PreviewPlan {
                    profile_id: preview.profile_id,
                    storage_type: preview.storage_type,
                    storage_location: preview.storage_location,
                    key_file: preview.key_file,
                    recovery_file: preview.recovery_file,
                    vault_name: preview.vault_name,
                }),
            },
            Err(error) => PreviewResult {
                valid: false,
                issues: validation_failure("configuration", error).issues,
                plan: None,
            },
        })
    })
    .await
    .map_err(|_| internal("preview task failed"))?
}

fn valid_operation_id(value: &str) -> bool {
    (8..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ProgressPayload {
    operation_id: String,
    stage: String,
    index: u32,
    total: u32,
    message: String,
}

fn progress_message(stage: &str) -> &'static str {
    match stage {
        "validating-configuration" => "Validating configuration",
        "preparing-protected-storage" => "Preparing protected storage",
        "generating-encryption-keys" => "Generating encryption keys",
        "creating-owner-key" => "Creating owner key",
        "creating-encrypted-database" => "Creating encrypted database",
        "creating-vault" => "Creating vault",
        "preparing-recovery-kit" => "Preparing recovery kit",
        "verifying-initialization" => "Verifying initialization",
        "publishing-configuration" => "Publishing configuration",
        "completing-setup" => "Completing setup",
        _ => "Initializing",
    }
}

struct AtomicCancellation(Arc<AtomicBool>);
impl CancellationToken for AtomicCancellation {
    fn cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InitializationResultOut {
    status: &'static str,
    profile_id: String,
    database_id: String,
    vault_id: String,
    storage_type: String,
    storage_location: String,
    key_file: String,
    recovery_file: String,
    recovery_ready: bool,
    verification: serde_json::Value,
}

struct CancellationSlotGuard {
    state: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    token: Arc<AtomicBool>,
}

impl Drop for CancellationSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut current) = self.state.lock()
            && current
                .as_ref()
                .is_some_and(|active| Arc::ptr_eq(active, &self.token))
        {
            *current = None;
        }
    }
}

#[tauri::command]
async fn onboarding_initialize(
    app: AppHandle,
    state: State<'_, DesktopOnboardingState>,
    request: InitTransport,
) -> Result<InitializationResultOut, IpcError> {
    if request.config_dir.is_some() {
        return Err(ipc_error(
            FailureCategory::Validation,
            "desktop onboarding does not accept configuration-directory overrides",
        ));
    }
    let service = state.service.clone();
    let cancellation_state = state.cancellation.clone();
    // Validate transport shape before occupying the single initialization
    // cancellation slot; an invalid request must not poison later attempts.
    let operation_id = request.operation_id.clone().unwrap_or_default();
    if !valid_operation_id(&operation_id) {
        return Err(ipc_error(
            FailureCategory::Validation,
            "initialization operation identifier is invalid",
        ));
    }
    let token = Arc::new(AtomicBool::new(false));
    {
        let mut current = cancellation_state
            .lock()
            .map_err(|_| internal("initialization cancellation state is unavailable"))?;
        if current.is_some() {
            return Err(ipc_error(
                FailureCategory::Conflict,
                "an initialization is already in progress",
            ));
        }
        *current = Some(token.clone());
    }
    let slot_guard = CancellationSlotGuard {
        state: cancellation_state,
        token: token.clone(),
    };
    let (storage_type, storage_location) = {
        let summary = storage_summary(&request.storage.selection());
        (summary.0.to_owned(), summary.1)
    };
    let key_file = request.key_file.clone();
    let recovery_file = request.recovery_file.clone();
    let additional_profile = request.additional_profile.unwrap_or(false);
    let engine_request = request.into_engine();
    tauri::async_runtime::spawn_blocking(move || {
        let _slot_guard = slot_guard;
        let cancellation = AtomicCancellation(token.clone());
        let app_for_events = app.clone();
        let mut sink = move |event: crate::modules::onboarding::service::ProgressEvent| {
            let _ = app_for_events.emit(
                "onboarding://progress",
                ProgressPayload {
                    operation_id: operation_id.clone(),
                    stage: event.stage.to_owned(),
                    index: event.sequence,
                    total: event.total,
                    message: progress_message(event.stage).to_owned(),
                },
            );
        };
        // First installation stays strictly guarded. An explicit
        // additional-profile request routes to the engine entry point that
        // preserves existing registry entries while still refusing any
        // occupied artifact destination.
        let outcome = if additional_profile {
            service.engine().onboarding_initialize_additional_profile(
                &engine_request,
                &cancellation,
                Some(&mut sink),
            )
        } else {
            service
                .engine()
                .onboarding_initialize(&engine_request, &cancellation, Some(&mut sink))
        }
        .map_err(|error| ipc_error(error.category, error.message));
        let receipt: InitializationReceipt = outcome?;
        Ok(InitializationResultOut {
            status: "completed",
            profile_id: receipt.profile_id,
            database_id: receipt.database_id,
            vault_id: receipt.vault_id,
            storage_type,
            storage_location,
            key_file,
            recovery_file,
            recovery_ready: receipt.recovery_ready,
            verification: serde_json::json!({
                "keyFileAuthenticated": receipt.verification.owner_key_opened,
                "datastoreReadbackAuthenticated": receipt.verification.datastore_readback,
                "recoveryKitAuthenticated": receipt.verification.recovery_kit_opened,
                "profileSelected": true,
            }),
        })
    })
    .await
    .map_err(|_| internal("initialization task failed"))?
}

#[tauri::command]
async fn onboarding_cancel_initialization(
    state: State<'_, DesktopOnboardingState>,
) -> Result<(), IpcError> {
    let current = state
        .cancellation
        .lock()
        .map_err(|_| internal("initialization cancellation state is unavailable"))?;
    let Some(token) = current.as_ref() else {
        return Err(ipc_error(
            FailureCategory::Conflict,
            "no initialization is in progress",
        ));
    };
    token.store(true, Ordering::SeqCst);
    Ok(())
}

fn inspection_artifact(
    path: &str,
    artifact_kind: &'static str,
    occupant: crate::security::protection::PathOccupant,
    consistency: ArtifactConsistency,
) -> Option<serde_json::Value> {
    use crate::security::protection::PathOccupant as Occupant;
    let kind = match occupant {
        Occupant::Vacant => return None,
        Occupant::ProtectedFile { .. } => "protected-file",
        Occupant::ExposedFile { .. } => "exposed-file",
        Occupant::Link => "link",
        Occupant::Directory => "directory",
        Occupant::Other => "other",
    };
    Some(serde_json::json!({
        "path": path,
        "artifactKind": artifact_kind,
        "kind": kind,
        "consistency": consistency.as_str(),
    }))
}

fn inspection_artifacts(
    inspection: &crate::modules::onboarding::service::IncompleteInspection,
) -> Vec<serde_json::Value> {
    let mut entries = vec![
        (
            inspection.key_file_path.clone(),
            "owner-key-file",
            inspection.key_file,
            inspection.key_consistency,
        ),
        (
            inspection.recovery_file_path.clone(),
            "recovery-kit",
            inspection.recovery_file,
            inspection.recovery_consistency,
        ),
        (
            inspection.anchor_file_path.clone(),
            "owner-revision-anchor",
            inspection.anchor_file,
            inspection.anchor_consistency,
        ),
        (
            inspection.recovery_anchor_file_path.clone(),
            "recovery-revision-anchor",
            inspection.recovery_anchor_file,
            inspection.recovery_anchor_consistency,
        ),
    ];
    if let Some(path) = inspection.data_file_path.clone() {
        entries.insert(
            0,
            (
                path,
                if inspection.datastore_kind == "mongodb" {
                    "mongodb-database"
                } else {
                    "data-file"
                },
                inspection.data_file,
                inspection.data_consistency,
            ),
        );
    }
    if let Some(path) = inspection.lock_file_path.clone() {
        entries.push((
            path,
            "initialization-lock",
            inspection.lock_file,
            ArtifactConsistency::Unknown,
        ));
    }
    entries
        .into_iter()
        .filter_map(|(path, artifact_kind, occupant, consistency)| {
            inspection_artifact(&path, artifact_kind, occupant, consistency)
        })
        .collect()
}

fn inspection_guidance(assessment: &str) -> (&'static str, bool, Vec<String>) {
    match assessment {
        "clean" => (
            "none",
            true,
            vec!["No incomplete artifacts were found at the supplied locations.".to_owned()],
        ),
        "complete-no-incomplete-evidence" => (
            "none",
            false,
            vec![
                "The supplied locations contain structurally consistent protected artifacts and the profile is registered; no incomplete-setup evidence was found.".to_owned(),
                "Consistency is secret-free structural evidence only; inspection does not decrypt artifacts or prove passphrase/key correctness.".to_owned(),
            ],
        ),
        "partial-artifacts-coherent-retained" => (
            "incomplete",
            false,
            vec![
                "Retained initialization artifacts are structurally consistent, but no profile was registered. Retrying the same destinations will fail closed because they are occupied.".to_owned(),
                "Inspect, move, or remove those artifacts only after independent verification, or choose new protected destinations. Nothing is deleted automatically.".to_owned(),
            ],
        ),
        "partial-artifacts-retained-unverified" => (
            "incomplete",
            false,
            vec![
                "Retained initialization artifacts could not be structurally verified. Inspect them manually before retrying or choosing new destinations.".to_owned(),
                "Do not delete key, recovery, datastore, or anchor files unless you have independently verified they are redundant.".to_owned(),
            ],
        ),
        "stale-lock-manual-inspection" => (
            "incomplete",
            false,
            vec![
                "A lock or staging artifact remains even though no initialization artifacts were found. Verify that no initialization is still running before retrying.".to_owned(),
            ],
        ),
        "ambiguous-mongodb-server-unverified" => (
            "ambiguous",
            false,
            vec![
                "MongoDB server-side initialization state could not be verified. Supply the deployment URI for a one-time in-memory inspection or verify the server manually before retrying.".to_owned(),
                "The URI is never persisted or included in diagnostics. Do not assume the MongoDB collections are empty or complete while this state is unknown.".to_owned(),
            ],
        ),
        "partial-artifacts-inconsistent" => (
            "ambiguous",
            false,
            vec![
                "Retained artifacts have conflicting or malformed structural bindings. Treat the installation as ambiguous and inspect it manually before retrying.".to_owned(),
                "Do not delete key, recovery, datastore, or anchor files unless you have independently verified they are redundant.".to_owned(),
            ],
        ),
        "partial-artifacts-profile-registered" => (
            "ambiguous",
            false,
            vec![
                "A profile is registered while incomplete or unverified initialization artifacts are also present; inspect the installation manually before retrying.".to_owned(),
                "Do not delete key, recovery, datastore, or anchor files unless you have independently verified they are redundant.".to_owned(),
            ],
        ),
        _ => (
            "ambiguous",
            false,
            vec![
                "A profile is registered but expected artifacts were not found or could not be verified at the supplied locations; inspect the configured paths before retrying.".to_owned(),
            ],
        ),
    }
}

fn mongodb_server_result(
    inspection: &crate::modules::onboarding::service::IncompleteInspection,
) -> Option<MongoServerInspectionResult> {
    (inspection.datastore_kind == "mongodb").then(|| MongoServerInspectionResult {
        state: inspection.mongo_server_inspection.state.as_str(),
        database_revision: inspection.mongo_server_inspection.database_revision,
        database_records_observed: inspection.mongo_server_inspection.database_records_observed,
        malformed_database_records_observed: inspection
            .mongo_server_inspection
            .malformed_database_records_observed,
        vault_records_observed: inspection.mongo_server_inspection.vault_records_observed,
        malformed_vault_records_observed: inspection
            .mongo_server_inspection
            .malformed_vault_records_observed,
        consistency: inspection.data_consistency.as_str(),
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
struct InspectIncompleteTransport {
    profile_id: Option<String>,
    storage: Option<StorageConfig>,
    key_file: Option<String>,
    recovery_file: Option<String>,
    config_dir: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_secret_string")]
    mongo_uri: Option<SecretString>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct MongoServerInspectionResult {
    state: &'static str,
    database_revision: Option<u64>,
    database_records_observed: Option<usize>,
    malformed_database_records_observed: Option<usize>,
    vault_records_observed: Option<usize>,
    malformed_vault_records_observed: Option<usize>,
    consistency: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IncompleteResult {
    state: &'static str,
    retry_safe: bool,
    artifacts: Vec<serde_json::Value>,
    guidance: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mongodb_server: Option<MongoServerInspectionResult>,
}

#[tauri::command]
async fn onboarding_inspect_incomplete(
    state: State<'_, DesktopOnboardingState>,
    request: Option<InspectIncompleteTransport>,
) -> Result<IncompleteResult, IpcError> {
    if request
        .as_ref()
        .is_some_and(|value| value.config_dir.is_some())
    {
        return Err(ipc_error(
            FailureCategory::Validation,
            "desktop onboarding does not accept configuration-directory overrides",
        ));
    }
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let request = request.unwrap_or(InspectIncompleteTransport {
            profile_id: None,
            storage: None,
            key_file: None,
            recovery_file: None,
            config_dir: None,
            mongo_uri: None,
        });
        let inspection = service
            .engine()
            .onboarding_inspect_incomplete(&IncompleteInspectionRequest {
                profile_id: request.profile_id,
                storage: request.storage.as_ref().map(StorageConfig::selection),
                key_file: request.key_file,
                recovery_file: request.recovery_file,
                config_dir: request.config_dir,
                mongo_uri: request.mongo_uri,
            })
            .map_err(|error| ipc_error(error.category, error.message))?;

        let artifacts = inspection_artifacts(&inspection);
        let (state_name, retry_safe, guidance) = inspection_guidance(inspection.assessment);
        let mongodb_server = mongodb_server_result(&inspection);
        Ok(IncompleteResult {
            state: state_name,
            retry_safe,
            artifacts,
            guidance,
            mongodb_server,
        })
    })
    .await
    .map_err(|_| internal("incomplete-inspection task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
struct PickRequest {
    purpose: String,
    default_path: Option<String>,
    /// `save` preserves the original artifact-creation behavior; `open` is
    /// for choosing an existing protected artifact.
    mode: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PickResult {
    path: Option<String>,
}

fn valid_picker_purpose(purpose: &str, allowed: &[&str]) -> bool {
    allowed.contains(&purpose)
}

#[tauri::command]
async fn onboarding_pick_directory(request: PickRequest) -> Result<PickResult, IpcError> {
    if !valid_picker_purpose(
        &request.purpose,
        &["local-storage-directory", "configuration-directory"],
    ) {
        return Err(ipc_error(
            FailureCategory::Validation,
            "directory picker purpose is invalid",
        ));
    }
    tauri::async_runtime::spawn_blocking(move || {
        let mut dialog = rfd::FileDialog::new();
        if let Some(path) = request.default_path {
            dialog = dialog.set_directory(path);
        }
        Ok(PickResult {
            path: dialog
                .pick_folder()
                .map(|p| p.to_string_lossy().into_owned()),
        })
    })
    .await
    .map_err(|_| internal("directory picker task failed"))?
}

#[tauri::command]
async fn onboarding_pick_file(request: PickRequest) -> Result<PickResult, IpcError> {
    if !valid_picker_purpose(
        &request.purpose,
        &["local-data-file", "owner-key-file", "recovery-kit-file"],
    ) {
        return Err(ipc_error(
            FailureCategory::Validation,
            "file picker purpose is invalid",
        ));
    }
    let mode = request.mode.as_deref().unwrap_or("save");
    if !matches!(mode, "open" | "save") {
        return Err(ipc_error(
            FailureCategory::Validation,
            "file picker mode is invalid",
        ));
    }
    if let Some(path) = request.default_path.as_deref() {
        bounded(path, 4_096, "default path")?;
    }
    let purpose = request.purpose.clone();
    let open_existing = mode == "open";
    tauri::async_runtime::spawn_blocking(move || {
        let mut dialog = rfd::FileDialog::new();
        if let Some(path) = request.default_path {
            dialog = dialog.set_directory(path);
        }
        if purpose == "local-data-file" {
            dialog = dialog.add_filter("Kavrix vault", &["vault"]);
        }
        let picked = if open_existing {
            dialog.pick_file()
        } else {
            dialog.save_file()
        };
        Ok(PickResult {
            path: picked.map(|p| p.to_string_lossy().into_owned()),
        })
    })
    .await
    .map_err(|_| internal("file picker task failed"))?
}

/// Builds the production credential/organization command routing table.
///
/// This generic constructor is shared by the production desktop runtime and
/// by raw mock-runtime IPC probes, so Feature 04/05 command registration
/// cannot drift between the two paths.
#[allow(clippy::too_many_lines)] // Registration table is intentionally explicit and auditable.
pub(crate) fn credential_organization_invoke_handler<R: tauri::Runtime>()
-> impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        super::credential::credential_unlock,
        super::credential::credential_lock,
        super::credential::credential_status,
        super::credential::credential_list,
        super::credential::credential_vaults,
        super::credential::credential_get,
        super::credential::credential_metadata,
        super::credential::credential_duplicate_check,
        super::credential::credential_create,
        super::credential::credential_update,
        super::credential::credential_rename,
        super::credential::credential_remove,
        super::credential::credential_duplicate,
        super::credential::credential_reveal_field,
        super::credential::credential_copy_field,
        super::credential::credential_field_add,
        super::credential::credential_field_update,
        super::credential::credential_field_update_label,
        super::credential::credential_field_remove,
        super::credential::credential_field_reorder,
        super::credential::credential_validate_draft,
        super::organization::folder_create,
        super::organization::folder_list,
        super::organization::folder_tree,
        super::organization::folder_get,
        super::organization::folder_update,
        super::organization::folder_move,
        super::organization::folder_remove,
        super::organization::tag_create,
        super::organization::tag_list,
        super::organization::tag_get,
        super::organization::tag_update,
        super::organization::tag_assign,
        super::organization::tag_unassign,
        super::organization::tag_merge,
        super::organization::tag_remove,
        super::organization::credential_move,
        super::organization::credential_bulk_move,
        super::organization::note_create,
        super::organization::note_list,
        super::organization::note_get_metadata,
        super::organization::note_update,
        super::organization::note_reveal_content,
        super::organization::note_copy_content,
        super::organization::note_pin,
        super::organization::note_unpin,
        super::organization::note_remove,
        super::organization::note_list_for_credential,
        super::organization::note_duplicate,
        super::organization::note_history_list,
        super::organization::note_history_reveal,
        super::organization::note_history_restore,
        super::organization::note_restore_archived,
        super::organization::note_list_archived,
        super::storage::profile_list,
        super::storage::profile_status,
        super::storage::profile_use,
        super::storage::profile_remove,
        super::storage::profile_register,
        super::storage::database_status,
        super::storage::database_ping,
        super::storage::vault_admin_list,
        super::storage::vault_admin_create,
        super::storage::vault_admin_use,
        super::storage::vault_admin_rename,
        super::storage::vault_admin_remove,
        super::security::security_status,
        super::security::security_inspect,
        super::security::security_verify,
        super::security::security_crypto_information,
        super::security::security_integrity_status,
        super::key::key_status,
        super::key::key_verify,
        super::key::key_change_passphrase,
        super::key::key_recovery_reset,
        super::key::key_copy_protected,
        super::key::key_create_share,
        super::project::project_list,
        super::project::project_get,
        super::project::project_create,
        super::project::project_update,
        super::project::project_remove,
        super::project::project_duplicate,
        super::project::project_set_default_environment,
        super::project::environment_list,
        super::project::environment_get,
        super::project::environment_create,
        super::project::environment_update,
        super::project::environment_remove,
        super::project::environment_clone,
        super::project::environment_import_preview,
        super::project::environment_import,
        super::project::environment_compare,
        super::project::environment_validate,
        super::project::environment_variable_add,
        super::project::environment_variable_add_batch,
        super::project::environment_import_selected,
        super::project::environment_variable_update,
        super::project::environment_variable_remove,
        super::project::usage_list,
        super::project::usage_stats,
        super::project::usage_get_execution,
        super::project::usage_trace,
        super::project::analytics_credentials_dashboard,
        super::project::analytics_projects_dashboard,
        super::project::execution_run,
        super::project::execution_preview,
        super::project::run_configuration_list,
        super::project::run_configuration_create,
        super::project::run_configuration_update,
        super::project::run_configuration_duplicate,
        super::project::run_configuration_remove,
        super::project::project_root_get,
        super::project::project_root_set,
        super::project::project_root_clear,
        super::project::project_pick_directory,
    ]
}

fn onboarding_invoke_handler()
-> impl Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        desktop_request_close,
        onboarding_status,
        onboarding_defaults,
        onboarding_validate_storage,
        onboarding_test_connection,
        onboarding_generate_passphrase,
        onboarding_validate_passphrase,
        onboarding_validate_vault,
        onboarding_validate_recovery,
        onboarding_preview,
        onboarding_initialize,
        onboarding_cancel_initialization,
        onboarding_inspect_incomplete,
        onboarding_pick_directory,
        onboarding_pick_file,
        super::updater::updater_status,
        super::updater::updater_check,
        super::updater::updater_download,
        super::updater::updater_install,
        super::updater::updater_restart,
    ]
}

/// Builds the exact production desktop invoke-handler registration.
fn desktop_invoke_handler()
-> impl Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync + 'static {
    let credential_organization = credential_organization_invoke_handler();
    let onboarding = onboarding_invoke_handler();
    move |invoke| {
        // `Invoke` is not cloneable as a whole, but every field is cloneable.
        // The fallback clone is only used when the first router reports that
        // the command is not registered and therefore has not responded.
        let fallback = tauri::ipc::Invoke {
            message: invoke.message.clone(),
            resolver: invoke.resolver.clone(),
            acl: invoke.acl.clone(),
        };
        credential_organization(invoke) || onboarding(fallback)
    }
}

#[allow(
    clippy::default_trait_access,
    clippy::manual_string_new,
    clippy::needless_pass_by_value, // Wired services are shared with the project state below.
    clippy::single_match_else,
    clippy::too_many_arguments // Invoke routing receives every wired service explicitly.
)]
fn run(
    onboarding: Arc<OnboardingService>,
    credential: Arc<CredentialService>,
    profile: Arc<ProfileService>,
    database: Arc<DatabaseService>,
    vault: Arc<VaultService>,
    key: Arc<KeyService>,
    security: Arc<SecurityService>,
    projects: Arc<ProjectService>,
    environments: Arc<EnvironmentService>,
    run_configurations: Arc<crate::modules::project::RunConfigurationService>,
    roots: Arc<crate::infrastructure::project_roots::FsProjectRootResolver>,
    usage: Arc<UsageService>,
    execution: Arc<ExecutionService>,
    folders: FolderService,
    tags: TagService,
    notes: NoteService,
) -> Result<(), IpcError> {
    let onboarding_state = DesktopOnboardingState::new(onboarding);
    let organization_state =
        super::organization::DesktopOrganizationState::new(folders, tags, notes);
    let storage_state =
        super::storage::DesktopStorageState::new(profile, database, vault, credential.clone());
    let credential_state = DesktopCredentialState::new(credential.clone());
    let key_security_state = super::security::DesktopKeySecurityState::new(key, security);
    let execution_activity = super::updater::DesktopExecutionActivity::default();
    let project_state = super::project::DesktopProjectState::new(
        credential.clone(),
        projects,
        environments,
        run_configurations,
        roots,
        usage,
        execution,
        execution_activity.clone(),
    );
    let context = tauri::tauri_build_context!();
    let app = tauri::Builder::default()
        .manage(DesktopCloseState::new())
        .manage(onboarding_state)
        .manage(credential_state)
        .manage(organization_state)
        .manage(storage_state)
        .manage(key_security_state)
        .manage(project_state)
        .manage(super::updater::DesktopUpdaterState::default())
        .manage(execution_activity)
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(desktop_invoke_handler())
        .on_window_event(|_window, event| {
            if matches!(event, tauri::WindowEvent::Destroyed) {
                eprintln!("[kavrix-desktop] window destroyed");
            }
        })
        .build(context)
        .map_err(|_| internal("desktop runtime initialization failed"))?;
    app.run(|app_handle, event| match event {
        tauri::RunEvent::WindowEvent {
            label,
            event: tauri::WindowEvent::CloseRequested { api, .. },
            ..
        } => {
            use tauri::Manager as _;
            let state = app_handle.state::<DesktopCloseState>();
            if state.allow_close() {
                eprintln!("[kavrix-desktop] close confirmed for window {label}; exiting");
            } else {
                eprintln!(
                    "[kavrix-desktop] implicit close of window {label} prevented; app stays open"
                );
                api.prevent_close();
            }
        }
        tauri::RunEvent::ExitRequested { code, api, .. } => {
            use tauri::Manager as _;
            let state = app_handle.state::<DesktopCloseState>();
            if state.allow_close() {
                eprintln!("[kavrix-desktop] exit requested (code={code:?}); allowed");
            } else {
                eprintln!(
                    "[kavrix-desktop] implicit exit requested (code={code:?}); prevented, app stays open"
                );
                api.prevent_exit();
            }
        }
        tauri::RunEvent::Exit => {
            eprintln!("[kavrix-desktop] event loop exited");
        }
        _ => {}
    });
    Ok(())
}

/// Composition-root desktop launcher hiding Tauri from command adapters.
pub struct TauriDesktopLauncher {
    onboarding: Arc<OnboardingService>,
    credential: Arc<CredentialService>,
    profile: Arc<ProfileService>,
    database: Arc<DatabaseService>,
    vault: Arc<VaultService>,
    key: Arc<KeyService>,
    security: Arc<SecurityService>,
    projects: Arc<ProjectService>,
    environments: Arc<EnvironmentService>,
    run_configurations: Arc<crate::modules::project::RunConfigurationService>,
    roots: Arc<crate::infrastructure::project_roots::FsProjectRootResolver>,
    usage: Arc<UsageService>,
    execution: Arc<ExecutionService>,
    folders: Arc<FolderService>,
    tags: Arc<TagService>,
    notes: Arc<NoteService>,
}

impl TauriDesktopLauncher {
    #[must_use]
    #[allow(clippy::too_many_arguments)] // Composition root passes each wired service once.
    pub(crate) fn new(
        onboarding: Arc<OnboardingService>,
        credential: Arc<CredentialService>,
        profile: Arc<ProfileService>,
        database: Arc<DatabaseService>,
        vault: Arc<VaultService>,
        key: Arc<KeyService>,
        security: Arc<SecurityService>,
        projects: Arc<ProjectService>,
        environments: Arc<EnvironmentService>,
        run_configurations: Arc<crate::modules::project::RunConfigurationService>,
        roots: Arc<crate::infrastructure::project_roots::FsProjectRootResolver>,
        usage: Arc<UsageService>,
        execution: Arc<ExecutionService>,
        folders: Arc<FolderService>,
        tags: Arc<TagService>,
        notes: Arc<NoteService>,
    ) -> Self {
        Self {
            onboarding,
            credential,
            profile,
            database,
            vault,
            key,
            security,
            projects,
            environments,
            run_configurations,
            roots,
            usage,
            execution,
            folders,
            tags,
            notes,
        }
    }
}

impl crate::core::contracts::DesktopLauncher for TauriDesktopLauncher {
    fn launch(&self) -> Result<(), crate::core::errors::AppError> {
        run(
            self.onboarding.clone(),
            self.credential.clone(),
            self.profile.clone(),
            self.database.clone(),
            self.vault.clone(),
            self.key.clone(),
            self.security.clone(),
            self.projects.clone(),
            self.environments.clone(),
            self.run_configurations.clone(),
            self.roots.clone(),
            self.usage.clone(),
            self.execution.clone(),
            self.folders.as_ref().clone(),
            self.tags.as_ref().clone(),
            self.notes.as_ref().clone(),
        )
        .map_err(|error| crate::core::errors::AppError::unclassified(error.message))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CancellationSlotGuard, DefaultsResult, IncompleteResult, InitTransport,
        InspectIncompleteTransport, IpcError, MongoServerInspectionResult, StorageConfig,
        VaultMetadataOut, failure_category_name, internal, valid_operation_id,
    };
    use crate::modules::onboarding::service::{FailureCategory, StorageSelection};
    use crate::security::secrets::SecretString;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    #[test]
    fn unknown_storage_type_fails_closed_instead_of_becoming_local_storage() {
        let storage = StorageConfig {
            kind: "network-drive".into(),
            data_file: Some("/safe/operator-selected.vault".into()),
            database: None,
            database_collection: None,
            vault_collection: None,
            allow_insecure_transport: None,
        };
        match storage.selection() {
            StorageSelection::File { data_file } => assert_eq!(data_file, ""),
            StorageSelection::MongoDb { .. } => panic!("unexpected mongo selection"),
        }
    }

    #[test]
    fn initialization_transport_uses_camel_case_and_preserves_secret_values_only_in_memory() {
        let transport: InitTransport = serde_json::from_str(
            r#"{
                "operationId":"01234567-89ab-cdef-0123-456789abcdef",
                "profileId":"default",
                "storage":{"type":"mongodb","database":"kavrix","databaseCollection":"databases","vaultCollection":"vaults","allowInsecureTransport":true},
                "keyFile":"/safe/key","recoveryFile":"/safe/recovery",
                "vault":{"name":"Personal"},
                "masterPassphrase":"master-passphrase-16+",
                "masterPassphraseConfirmation":"master-passphrase-16+",
                "recoveryPassphrase":"recovery-passphrase-16+",
                "recoveryPassphraseConfirmation":"recovery-passphrase-16+",
                "mongoUri":"mongodb://user:pass@127.0.0.1/kavrix",
                "configDir":"/safe/config"
            }"#,
        )
        .expect("camelCase transport must parse");
        let request = transport.into_engine();
        assert_eq!(request.profile_id.as_deref(), Some("default"));
        assert_eq!(
            request.master_passphrase.expose_secret(),
            "master-passphrase-16+"
        );
        assert_eq!(
            request.recovery_passphrase.expose_secret(),
            "recovery-passphrase-16+"
        );
        assert_eq!(
            request.mongo_uri.as_ref().map(SecretString::expose_secret),
            Some("mongodb://user:pass@127.0.0.1/kavrix")
        );
        match request.storage {
            StorageSelection::MongoDb {
                database,
                database_collection,
                vault_collection,
                allow_insecure_transport,
            } => {
                assert_eq!(database, "kavrix");
                assert_eq!(database_collection, "databases");
                assert_eq!(vault_collection, "vaults");
                assert!(allow_insecure_transport);
            }
            StorageSelection::File { .. } => panic!("unexpected local selection"),
        }
    }

    #[test]
    fn inspection_transport_adopts_mongodb_uri_as_zeroizing_secret() {
        let transport: InspectIncompleteTransport = serde_json::from_str(
            r#"{
                "profileId":"default",
                "mongoUri":"mongodb://user:pass@127.0.0.1/kavrix"
            }"#,
        )
        .expect("inspection transport must parse");
        assert_eq!(
            transport
                .mongo_uri
                .as_ref()
                .map(SecretString::expose_secret),
            Some("mongodb://user:pass@127.0.0.1/kavrix")
        );
        let debug = format!("{transport:?}");
        assert!(!debug.contains("mongodb://user:pass"));
        assert!(debug.contains("SecretString"));
    }

    #[test]
    fn incomplete_result_exposes_bounded_mongodb_state_without_secret_or_bound_field() {
        let result = IncompleteResult {
            state: "ambiguous",
            retry_safe: false,
            artifacts: Vec::new(),
            guidance: Vec::new(),
            mongodb_server: Some(MongoServerInspectionResult {
                state: "revision-1",
                database_revision: Some(1),
                database_records_observed: Some(1),
                malformed_database_records_observed: Some(0),
                vault_records_observed: Some(1),
                malformed_vault_records_observed: Some(0),
                consistency: "unknown",
            }),
        };
        let value = serde_json::to_value(result).expect("serialize incomplete result");
        let server = value
            .get("mongodbServer")
            .and_then(serde_json::Value::as_object)
            .expect("MongoDB server object");
        assert_eq!(
            server.get("state").and_then(serde_json::Value::as_str),
            Some("revision-1")
        );
        assert_eq!(
            server
                .get("databaseRevision")
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );
        assert_eq!(
            server
                .get("consistency")
                .and_then(serde_json::Value::as_str),
            Some("unknown")
        );
        let serialized = value.to_string();
        assert!(!serialized.contains("\"bound\""));
        assert!(!serialized.contains("mongodb://"));
    }

    #[test]
    fn initialization_transport_preserves_explicit_additional_profile_flag() {
        let transport: InitTransport = serde_json::from_str(
            r#"{
                "additionalProfile":true,
                "profileId":"second",
                "storage":{"type":"local","dataFile":"/safe/data.vault"},
                "keyFile":"/safe/key","recoveryFile":"/safe/recovery",
                "vault":{"name":"Personal"},
                "masterPassphrase":"master-passphrase-16+",
                "masterPassphraseConfirmation":"master-passphrase-16+",
                "recoveryPassphrase":"recovery-passphrase-16+",
                "recoveryPassphraseConfirmation":"recovery-passphrase-16+"
            }"#,
        )
        .expect("additional-profile transport must parse");
        assert_eq!(transport.additional_profile, Some(true));
    }

    #[test]
    fn initialization_transport_allows_preview_shape_without_operation_id() {
        let transport: InitTransport = serde_json::from_str(
            r#"{
                "profileId":"default",
                "storage":{"type":"local","dataFile":"/safe/data.vault"},
                "keyFile":"/safe/key","recoveryFile":"/safe/recovery",
                "vault":{"name":"Personal"},
                "masterPassphrase":"master-passphrase-16+",
                "masterPassphraseConfirmation":"master-passphrase-16+",
                "recoveryPassphrase":"recovery-passphrase-16+",
                "recoveryPassphraseConfirmation":"recovery-passphrase-16+"
            }"#,
        )
        .expect("preview-shaped transport must parse without operationId");
        assert!(transport.operation_id.is_none());
    }

    #[test]
    fn failure_categories_use_stable_kebab_case_contract() {
        let cases = [
            (FailureCategory::Validation, "validation"),
            (
                FailureCategory::ExistingInstallation,
                "existing-installation",
            ),
            (FailureCategory::UnsafeDestination, "unsafe-destination"),
            (FailureCategory::Connection, "connection"),
            (FailureCategory::UnsupportedStorage, "unsupported-storage"),
            (FailureCategory::Authentication, "authentication"),
            (FailureCategory::Cancelled, "cancelled"),
            (FailureCategory::Conflict, "conflict"),
            (FailureCategory::Incomplete, "incomplete"),
            (FailureCategory::Ambiguous, "ambiguous"),
            (FailureCategory::Storage, "storage"),
            (FailureCategory::Internal, "internal"),
        ];
        for (category, expected) in cases {
            assert_eq!(failure_category_name(category), expected);
        }
    }

    #[test]
    fn defaults_shape_contains_local_and_mongodb_non_secret_defaults() {
        let result = DefaultsResult {
            profile_id: "default".into(),
            storage: serde_json::json!({"type":"local","dataFile":"/safe/data.vault"}),
            mongodb: serde_json::json!({
                "database":"kavrix",
                "databaseCollection":"kavrix_databases",
                "vaultCollection":"kavrix_vaults",
                "allowInsecureTransport":false,
            }),
            key_file: "/safe/key".into(),
            recovery_file: "/safe/recovery".into(),
            vault: VaultMetadataOut {
                name: "Personal".into(),
            },
        };
        let value = serde_json::to_value(result).expect("serialize defaults");
        assert_eq!(
            value
                .pointer("/storage/type")
                .and_then(serde_json::Value::as_str),
            Some("local")
        );
        assert_eq!(
            value
                .pointer("/mongodb/database")
                .and_then(serde_json::Value::as_str),
            Some("kavrix")
        );
        assert_eq!(
            value
                .pointer("/mongodb/allowInsecureTransport")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
    }

    #[test]
    fn operation_identifier_contract_is_ascii_bounded() {
        assert!(valid_operation_id("01234567-89ab-cdef-0123-456789abcdef"));
        assert!(valid_operation_id("operation_01"));
        for invalid in ["", "short", "has spaces", "unicode-✓", "slash/operation"] {
            assert!(
                !valid_operation_id(invalid),
                "accepted invalid id {invalid}"
            );
        }
        assert!(!valid_operation_id(&"a".repeat(129)));
    }

    #[test]
    fn cancellation_slot_guard_releases_only_its_own_token() {
        let state = Arc::new(Mutex::new(None));
        let first = Arc::new(AtomicBool::new(false));
        *state.lock().expect("state lock") = Some(first.clone());
        {
            let _guard = CancellationSlotGuard {
                state: Arc::clone(&state),
                token: first.clone(),
            };
        }
        assert!(state.lock().expect("state lock").is_none());

        let second = Arc::new(AtomicBool::new(false));
        *state.lock().expect("state lock") = Some(second.clone());
        {
            let stale_guard = CancellationSlotGuard {
                state: Arc::clone(&state),
                token: first,
            };
            drop(stale_guard);
        }
        assert!(
            state
                .lock()
                .expect("state lock")
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &second)),
            "stale guard must not clear a later operation slot"
        );
    }

    #[test]
    fn ipc_error_shape_is_stable_and_contains_no_secret_fields() {
        let error: IpcError = internal("desktop runtime initialization failed");
        let value = serde_json::to_value(error).expect("serialize");
        let object = value.as_object().expect("object");
        assert_eq!(
            object.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["category", "code", "message"]
        );
        let text = value.to_string();
        for forbidden in [
            "passphrase",
            "mongoUri",
            "masterPassphrase",
            "recoveryPassphrase",
            "portableKey",
            "recoveryKey",
        ] {
            assert!(!text.contains(forbidden), "unexpected key {forbidden}");
        }
    }
}
