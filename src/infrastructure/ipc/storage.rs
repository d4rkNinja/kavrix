//! Thin Tauri adapters for shared database/profile/vault administration.
//!
//! These commands expose only non-secret metadata. MongoDB URIs and key-file
//! passphrases are per-operation `SecretString` inputs and are never persisted
//! in profile configuration or echoed in responses.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::modules::credential::service::CredentialService;
use crate::modules::database::{DatabaseErrorCategory, DatabaseService};
use crate::modules::profile::registry::ProfileStorage;
use crate::modules::profile::{
    ProfileErrorCategory, ProfileService, ProfileStorageInput, ProfileSummary,
    RegisterProfileRequest,
};
use crate::modules::vault::{VaultMetadata, VaultService};
use crate::security::secrets::SecretString;

use super::credential::credential_error;
use super::tauri::{
    IpcError, deserialize_optional_secret_string, deserialize_secret_string, internal,
    ipc_error_named,
};

/// Composed desktop storage administration state.
pub struct DesktopStorageState {
    pub(crate) profile: Arc<ProfileService>,
    pub(crate) database: Arc<DatabaseService>,
    pub(crate) vault: Arc<VaultService>,
    pub(crate) credential: Arc<CredentialService>,
}

impl DesktopStorageState {
    #[must_use]
    pub(crate) fn new(
        profile: Arc<ProfileService>,
        database: Arc<DatabaseService>,
        vault: Arc<VaultService>,
        credential: Arc<CredentialService>,
    ) -> Self {
        Self {
            profile,
            database,
            vault,
            credential,
        }
    }
}

fn profile_error(error: crate::modules::profile::ProfileError) -> IpcError {
    match error.category {
        ProfileErrorCategory::Validation => ipc_error_named("validation", error.message),
        ProfileErrorCategory::Missing => ipc_error_named("not-found", error.message),
        ProfileErrorCategory::Conflict => ipc_error_named("conflict", error.message),
        ProfileErrorCategory::Ambiguous => ipc_error_named("ambiguous", error.message),
        ProfileErrorCategory::Unsafe => ipc_error_named("storage", error.message),
        ProfileErrorCategory::Authentication => ipc_error_named("authentication", error.message),
        ProfileErrorCategory::Connection => ipc_error_named("connection", error.message),
        ProfileErrorCategory::Unsupported => ipc_error_named("unsupported", error.message),
        ProfileErrorCategory::Internal => internal("internal profile service error"),
    }
}

fn database_error(error: crate::modules::database::DatabaseError) -> IpcError {
    match error.category {
        DatabaseErrorCategory::Validation => ipc_error_named("validation", error.message),
        DatabaseErrorCategory::Missing => ipc_error_named("not-found", error.message),
        DatabaseErrorCategory::Ambiguous => ipc_error_named("ambiguous", error.message),
        DatabaseErrorCategory::Unsafe => ipc_error_named("storage", error.message),
        DatabaseErrorCategory::Connection => ipc_error_named("connection", error.message),
        DatabaseErrorCategory::Unsupported => ipc_error_named("unsupported", error.message),
        DatabaseErrorCategory::Internal => internal("internal database service error"),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileSelectorRequest {
    profile_id: Option<String>,
    config_dir: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StorageRoutingOut {
    kind: String,
    data_file: Option<String>,
    database: Option<String>,
    database_collection: Option<String>,
    vault_collection: Option<String>,
}

fn storage_out(storage: &ProfileStorage) -> StorageRoutingOut {
    match storage {
        ProfileStorage::File { data_file } => StorageRoutingOut {
            kind: "file".into(),
            data_file: Some(data_file.clone()),
            database: None,
            database_collection: None,
            vault_collection: None,
        },
        ProfileStorage::MongoDb {
            database,
            database_collection,
            vault_collection,
        } => StorageRoutingOut {
            kind: "mongodb".into(),
            data_file: None,
            database: Some(database.clone()),
            database_collection: Some(database_collection.clone()),
            vault_collection: Some(vault_collection.clone()),
        },
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProfileOut {
    id: String,
    current: bool,
    key_file: String,
    storage: StorageRoutingOut,
    database_id: Option<String>,
    default_vault_id: Option<String>,
    key_file_present: bool,
    storage_present: bool,
}

fn profile_out(profile: &ProfileSummary) -> ProfileOut {
    ProfileOut {
        id: profile.id.clone(),
        current: profile.current,
        key_file: profile.key_file.clone(),
        storage: storage_out(&profile.storage),
        database_id: profile.database_id.clone(),
        default_vault_id: profile.default_vault_id.clone(),
        key_file_present: profile.key_file_present,
        storage_present: profile.storage_present,
    }
}

#[tauri::command]
pub(crate) async fn profile_list(
    state: State<'_, DesktopStorageState>,
    request: Option<ProfileSelectorRequest>,
) -> Result<Vec<ProfileOut>, IpcError> {
    let service = state.profile.clone();
    let config_dir = request.and_then(|value| value.config_dir);
    tauri::async_runtime::spawn_blocking(move || {
        service
            .list(config_dir.as_deref())
            .map_err(profile_error)
            .map(|profiles| profiles.iter().map(profile_out).collect::<Vec<_>>())
    })
    .await
    .map_err(|_| internal("profile list task failed"))?
}

#[tauri::command]
pub(crate) async fn profile_status(
    state: State<'_, DesktopStorageState>,
    request: ProfileSelectorRequest,
) -> Result<ProfileOut, IpcError> {
    let service = state.profile.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .status(request.config_dir.as_deref(), request.profile_id.as_deref())
            .map_err(profile_error)
            .map(|profile| profile_out(&profile))
    })
    .await
    .map_err(|_| internal("profile status task failed"))?
}

#[tauri::command]
pub(crate) async fn profile_use(
    state: State<'_, DesktopStorageState>,
    request: ProfileSelectorRequest,
) -> Result<ProfileOut, IpcError> {
    let service = state.profile.clone();
    let credential = state.credential.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let profile_id = request
            .profile_id
            .ok_or_else(|| ipc_error_named("validation", "profile id is required"))?;
        service
            .select(request.config_dir.as_deref(), &profile_id)
            .map_err(profile_error)?;
        // Selecting a new profile invalidates every routing assumption in the
        // current invocation-scoped credential context. Locking is explicit
        // and zeroizes vault key material before the user re-authenticates.
        credential.lock().map_err(credential_error)?;
        service
            .status(request.config_dir.as_deref(), Some(&profile_id))
            .map_err(profile_error)
            .map(|profile| profile_out(&profile))
    })
    .await
    .map_err(|_| internal("profile selection task failed"))?
}

#[tauri::command]
pub(crate) async fn profile_remove(
    state: State<'_, DesktopStorageState>,
    request: ProfileSelectorRequest,
) -> Result<serde_json::Value, IpcError> {
    let service = state.profile.clone();
    let credential = state.credential.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let profile_id = request
            .profile_id
            .ok_or_else(|| ipc_error_named("validation", "profile id is required"))?;
        service
            .remove(request.config_dir.as_deref(), &profile_id)
            .map_err(profile_error)?;
        credential.lock().map_err(credential_error)?;
        Ok(serde_json::json!({"removed": profile_id, "databaseDeleted": false}))
    })
    .await
    .map_err(|_| internal("profile removal task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub(crate) struct RegisterProfileIpcRequest {
    profile_id: String,
    kind: String,
    data_file: Option<String>,
    database: Option<String>,
    database_collection: Option<String>,
    vault_collection: Option<String>,
    allow_insecure_transport: Option<bool>,
    key_file: String,
    #[serde(deserialize_with = "deserialize_secret_string")]
    passphrase: SecretString,
    #[serde(default, deserialize_with = "deserialize_optional_secret_string")]
    mongo_uri: Option<SecretString>,
    config_dir: Option<String>,
}

#[tauri::command]
pub(crate) async fn profile_register(
    state: State<'_, DesktopStorageState>,
    request: RegisterProfileIpcRequest,
) -> Result<ProfileOut, IpcError> {
    let service = state.profile.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let storage = match request.kind.as_str() {
            "file" | "local" => ProfileStorageInput::File {
                data_file: request
                    .data_file
                    .clone()
                    .ok_or_else(|| ipc_error_named("validation", "data file is required"))?,
            },
            "mongodb" => ProfileStorageInput::MongoDb {
                database: request.database.clone().unwrap_or_else(|| "kavrix".into()),
                database_collection: request
                    .database_collection
                    .clone()
                    .unwrap_or_else(|| "kavrix_databases".into()),
                vault_collection: request
                    .vault_collection
                    .clone()
                    .unwrap_or_else(|| "kavrix_vaults".into()),
                allow_insecure_transport: request.allow_insecure_transport.unwrap_or(false),
            },
            _ => {
                return Err(ipc_error_named(
                    "validation",
                    "storage type must be file or mongodb",
                ));
            }
        };
        service
            .register_existing(RegisterProfileRequest {
                profile_id: request.profile_id,
                storage,
                key_file: request.key_file,
                passphrase: request.passphrase,
                mongo_uri: request.mongo_uri,
                config_dir: request.config_dir,
                select: true,
            })
            .map_err(profile_error)
            .map(|profile| profile_out(&profile))
    })
    .await
    .map_err(|_| internal("profile registration task failed"))?
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DatabaseStatusOut {
    profile_id: String,
    backend: String,
    database_id: Option<String>,
    default_vault_id: Option<String>,
    storage_location: String,
    storage_present: bool,
    database_present: bool,
    database_revision: Option<u64>,
    vault_count: Option<usize>,
    malformed: bool,
    detail: String,
}

#[tauri::command]
pub(crate) async fn database_status(
    state: State<'_, DesktopStorageState>,
    request: Option<ProfileSelectorRequest>,
) -> Result<DatabaseStatusOut, IpcError> {
    let service = state.database.clone();
    let request = request.unwrap_or(ProfileSelectorRequest {
        profile_id: None,
        config_dir: None,
    });
    tauri::async_runtime::spawn_blocking(move || {
        service
            .status(request.config_dir.as_deref(), request.profile_id.as_deref())
            .map_err(database_error)
            .map(|status| DatabaseStatusOut {
                profile_id: status.profile_id,
                backend: status.backend,
                database_id: status.database_id,
                default_vault_id: status.default_vault_id,
                storage_location: status.storage_location,
                storage_present: status.storage_present,
                database_present: status.database_present,
                database_revision: status.database_revision,
                vault_count: status.vault_count,
                malformed: status.malformed,
                detail: status.detail,
            })
    })
    .await
    .map_err(|_| internal("database status task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub(crate) struct DatabasePingRequest {
    profile_id: Option<String>,
    config_dir: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_secret_string")]
    mongo_uri: Option<SecretString>,
    allow_insecure_transport: Option<bool>,
}

#[tauri::command]
pub(crate) async fn database_ping(
    state: State<'_, DesktopStorageState>,
    request: DatabasePingRequest,
) -> Result<serde_json::Value, IpcError> {
    let service = state.database.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let probe = service
            .test_connection(
                request.config_dir.as_deref(),
                request.profile_id.as_deref(),
                request.mongo_uri.as_ref(),
                request.allow_insecure_transport.unwrap_or(false),
            )
            .map_err(database_error)?;
        Ok(serde_json::json!({
            "ok": probe.ok,
            "transactionCapable": probe.transaction_capable,
            "detail": probe.detail,
        }))
    })
    .await
    .map_err(|_| internal("database ping task failed"))?
}

fn vault_out(metadata: &VaultMetadata) -> serde_json::Value {
    serde_json::json!({
        "id": metadata.id,
        "databaseId": metadata.database_id,
        "name": metadata.name,
        "active": metadata.active,
        "default": metadata.default,
        "createdAt": metadata.created_at,
        "updatedAt": metadata.updated_at,
        "vaultRevision": metadata.vault_revision,
        "databaseRevision": metadata.database_revision,
        "credentialCount": metadata.credential_count,
        "folderCount": metadata.folder_count,
        "tagCount": metadata.tag_count,
        "noteCount": metadata.note_count,
        "historyCount": metadata.history_count,
    })
}

#[tauri::command]
pub(crate) async fn vault_admin_list(
    state: State<'_, DesktopStorageState>,
) -> Result<Vec<serde_json::Value>, IpcError> {
    let service = state.vault.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .list()
            .map_err(credential_error)
            .map(|vaults| vaults.iter().map(vault_out).collect())
    })
    .await
    .map_err(|_| internal("vault list task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub(crate) struct VaultNameRequest {
    name: String,
}

#[tauri::command]
pub(crate) async fn vault_admin_create(
    state: State<'_, DesktopStorageState>,
    request: VaultNameRequest,
) -> Result<serde_json::Value, IpcError> {
    let service = state.vault.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .create(&request.name, true, true)
            .map_err(credential_error)?;
        Ok(serde_json::json!({
            "vaultId": receipt.vault_id,
            "databaseRevision": receipt.database_revision,
            "vaultRevision": receipt.vault_revision,
        }))
    })
    .await
    .map_err(|_| internal("vault creation task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub(crate) struct VaultReferenceRequest {
    vault_id: String,
    new_name: Option<String>,
    confirmation_name: Option<String>,
    expected_vault_revision: Option<u64>,
}

#[tauri::command]
pub(crate) async fn vault_admin_use(
    state: State<'_, DesktopStorageState>,
    request: VaultReferenceRequest,
) -> Result<serde_json::Value, IpcError> {
    let service = state.vault.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let metadata = service
            .select(&request.vault_id)
            .map_err(credential_error)?;
        service
            .set_default(&metadata.id)
            .map_err(credential_error)?;
        Ok(vault_out(&metadata))
    })
    .await
    .map_err(|_| internal("vault selection task failed"))?
}

#[tauri::command]
pub(crate) async fn vault_admin_rename(
    state: State<'_, DesktopStorageState>,
    request: VaultReferenceRequest,
) -> Result<serde_json::Value, IpcError> {
    let service = state.vault.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let new_name = request.new_name.ok_or_else(|| ipc_error_named("validation", "new vault name is required"))?;
        let receipt = service.rename(&request.vault_id, &new_name).map_err(credential_error)?;
        Ok(serde_json::json!({"vaultId": receipt.vault_id, "databaseRevision": receipt.database_revision}))
    })
    .await
    .map_err(|_| internal("vault rename task failed"))?
}

#[tauri::command]
pub(crate) async fn vault_admin_remove(
    state: State<'_, DesktopStorageState>,
    request: VaultReferenceRequest,
) -> Result<serde_json::Value, IpcError> {
    let service = state.vault.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let confirmation = request.confirmation_name.ok_or_else(|| ipc_error_named("confirmation-required", "exact vault-name confirmation is required"))?;
        let expected = request.expected_vault_revision.ok_or_else(|| ipc_error_named("validation", "expected vault revision is required"))?;
        let receipt = service.remove(&request.vault_id, &confirmation, expected).map_err(credential_error)?;
        Ok(serde_json::json!({"vaultId": receipt.vault_id, "databaseRevision": receipt.database_revision}))
    })
    .await
    .map_err(|_| internal("vault removal task failed"))?
}
