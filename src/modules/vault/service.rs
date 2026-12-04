//! Shared vault-management application service.
//!
//! Vault operations use the authenticated owner context and storage/key
//! machinery already owned by `CredentialService`; this service adds catalog,
//! selection, lifecycle, inspection, and deletion orchestration without a
//! second unlock or encryption engine.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::core::context::AppContext;
use crate::core::contracts::{
    CommandInvocation, CommandOutcome, DeferredFeatureService, FeatureArea, FeatureService,
};
use crate::core::errors::AppError;
use crate::modules::credential::domain::CredentialError;
use crate::modules::credential::legacy::parse_structured_payload;
use crate::modules::credential::service::{CredentialService, StorageRouting, UnlockRequest};
use crate::modules::database::crypto::{
    CATALOG_DIGEST_DOMAIN, DatabaseAad, VAULT_PAYLOAD_DIGEST_DOMAIN, metadata_digest,
    open_envelope, seal_envelope,
};
use crate::modules::database::documents::{DatabaseDocument, VaultDocument};
use crate::modules::database::factory::{verify_and_open_vault, verify_catalog};
use crate::modules::database::keyfile::{KEYFILE_MAX_BYTES, parse_key_file};
use crate::modules::profile::access::{read_registry, registry_path};
use crate::modules::profile::registry::registry_to_bytes;
use crate::modules::recovery::kit::{RECOVERY_KIT_MAX_BYTES, parse_recovery_kit_metadata};
use crate::modules::vault::payload::{VaultAad, empty_vault_payload, vault_seal};
use crate::security::crypto::KEY_BYTES;
use crate::security::protection::PathOccupant;
use crate::shared::identifiers::prefixed_uuid4_from_bytes;
use crate::shared::paths::ProtectedPathBuf;
use crate::shared::serialization::canonical_json;
use crate::shared::time::format_canonical_timestamp;

const MAX_VAULTS: usize = 10_000;

fn invalid(message: impl Into<String>) -> CredentialError {
    CredentialError::Validation(message.into())
}

fn validate_vault_name(name: &str) -> Result<(), CredentialError> {
    if name.is_empty()
        || name.len() > 128
        || name.trim() != name
        || name.chars().any(char::is_control)
    {
        return Err(invalid(
            "vault name must be 1-128 visible characters without control content",
        ));
    }
    Ok(())
}

/// One decrypted catalog entry. Labels are vault display names; ids remain immutable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VaultCatalogEntry {
    pub id: String,
    pub label: String,
    pub created_at: String,
}

/// Authenticated encrypted database catalog projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VaultCatalog {
    pub label: String,
    pub entries: Vec<VaultCatalogEntry>,
}

/// Secret-free vault metadata/count summary visible only after owner authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VaultMetadata {
    pub id: String,
    pub database_id: String,
    pub name: String,
    pub created_at: String,
    pub updated_at: String,
    pub vault_revision: u64,
    pub database_revision: u64,
    pub active: bool,
    pub default: bool,
    pub credential_count: usize,
    pub folder_count: usize,
    pub tag_count: usize,
    pub note_count: usize,
    pub history_count: usize,
}

/// Sanitized destructive-impact preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VaultRemovalPreview {
    pub vault: VaultMetadata,
    pub expected_vault_revision: u64,
    pub final_vault: bool,
    pub active_vault: bool,
    pub default_vault: bool,
}

/// Secret-free mutation receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VaultMutationReceipt {
    pub vault_id: String,
    pub database_revision: u64,
    pub vault_revision: Option<u64>,
}

/// Secret-free preview of the exact destruction scope. The CLI/TUI must show
/// this preview before asking for the exact confirmations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DestroyDatabasePlan {
    pub profile_id: String,
    pub database_id: String,
    pub vault_id: String,
    pub database_revision: u64,
    pub vault_count: usize,
    pub storage_target: String,
    pub key_file: String,
    pub artifacts: Vec<String>,
    pub recovery_artifacts: Vec<String>,
    pub required_database_confirmation: String,
    pub required_revision_confirmation: String,
    pub warnings: Vec<String>,
}

/// Exact confirmation input for destruction. No secret is needed here because
/// the invoking service instance is already authenticated by the preview step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DestroyConfirmationRequest {
    pub config_dir: Option<String>,
    pub artifacts: Vec<String>,
    pub database_confirmation: String,
    pub revision_confirmation: String,
}

/// Secret-free destruction receipt. `complete` is false when any artifact or
/// profile-registration cleanup step could not be verified as removed.
#[allow(clippy::struct_excessive_bools)] // Destruction reports independent cleanup facts rather than a linear state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DestroyDatabaseReceipt {
    pub complete: bool,
    pub profile_id: String,
    pub database_id: String,
    pub database_revision: u64,
    pub vault_count: usize,
    pub storage_target: String,
    pub deleted_artifacts: Vec<String>,
    pub remaining_artifacts: Vec<String>,
    pub profile_removed: bool,
    pub registry_removed: bool,
    pub config_dir_removed: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundArtifactKind {
    Key,
    RecoveryKit,
}

fn now_string(clock: &dyn crate::core::types::time::Clock) -> String {
    format_canonical_timestamp(clock.now()).unwrap_or_else(|| "1970-01-01T00:00:00.000Z".into())
}

fn catalog_plaintext(catalog: &VaultCatalog) -> Result<Vec<u8>, CredentialError> {
    let values = catalog
        .entries
        .iter()
        .map(|entry| {
            json!({
                "id": entry.id,
                "label": entry.label,
                "createdAt": entry.created_at,
            })
        })
        .collect::<Vec<_>>();
    canonical_json(&json!({"label":catalog.label,"vaults":values}))
        .map_err(|_| CredentialError::Internal)
        .map(String::into_bytes)
}

fn parse_catalog(bytes: &[u8]) -> Result<VaultCatalog, CredentialError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| CredentialError::Malformed)?;
    if canonical_json(&value).map_err(|_| CredentialError::Malformed)?
        != String::from_utf8_lossy(bytes)
    {
        return Err(CredentialError::Malformed);
    }
    let object = value.as_object().ok_or(CredentialError::Malformed)?;
    if object.len() != 2 {
        return Err(CredentialError::Malformed);
    }
    let database_label = object
        .get("label")
        .and_then(Value::as_str)
        .ok_or(CredentialError::Malformed)?;
    validate_vault_name(database_label)?;
    let values = object
        .get("vaults")
        .and_then(Value::as_array)
        .ok_or(CredentialError::Malformed)?;
    if values.len() > MAX_VAULTS {
        return Err(CredentialError::Malformed);
    }
    let mut entries = Vec::with_capacity(values.len());
    let mut ids = std::collections::BTreeSet::new();
    let mut labels = std::collections::BTreeSet::new();
    for value in values {
        let object = value.as_object().ok_or(CredentialError::Malformed)?;
        if object.len() != 3 {
            return Err(CredentialError::Malformed);
        }
        let entry = VaultCatalogEntry {
            id: object
                .get("id")
                .and_then(Value::as_str)
                .ok_or(CredentialError::Malformed)?
                .to_owned(),
            label: object
                .get("label")
                .and_then(Value::as_str)
                .ok_or(CredentialError::Malformed)?
                .to_owned(),
            created_at: object
                .get("createdAt")
                .and_then(Value::as_str)
                .ok_or(CredentialError::Malformed)?
                .to_owned(),
        };
        validate_vault_name(&entry.label)?;
        if !crate::shared::validation::is_legacy_opaque_id(&entry.id)
            || !ids.insert(entry.id.clone())
            || !labels.insert(entry.label.clone())
        {
            #[cfg(test)]
            eprintln!("catalog entry invalid: {entry:?}");
            return Err(CredentialError::Malformed);
        }
        entries.push(entry);
    }
    Ok(VaultCatalog {
        label: database_label.to_owned(),
        entries,
    })
}

fn open_catalog(
    service: &CredentialService,
    database: &DatabaseDocument,
    database_root: &[u8; KEY_BYTES],
) -> Result<VaultCatalog, CredentialError> {
    let expected_aad = DatabaseAad {
        version: 1,
        database_id: database.id.clone(),
        vault_id: None,
        entity_type: "database-catalog".into(),
        entity_id: database.id.clone(),
        purpose: "catalog".into(),
        schema_version: database.schema_version,
        key_version: database.current_key_version,
        revision: database.revision,
        metadata_digest: database.catalog_metadata_digest.clone(),
    };
    if database.encrypted_catalog.aad != expected_aad
        || database.encrypted_catalog.key_version != expected_aad.key_version
    {
        return Err(CredentialError::Malformed);
    }
    let plaintext = open_envelope(
        service.crypto.as_ref(),
        database_root,
        &database.encrypted_catalog,
    )
    .map_err(|_| CredentialError::Authentication)?;
    let recovery_slot_ids = database
        .recovery_slots
        .iter()
        .map(|slot| format!("{}:{}", slot.id, slot.state))
        .collect::<Vec<_>>();
    let digest = metadata_digest(
        service.crypto.as_ref(),
        database_root,
        CATALOG_DIGEST_DOMAIN,
        &json!({
            "databaseId": database.id,
            "revision": database.revision,
            "currentKeyVersion": database.current_key_version,
            "recoverySlotIds": recovery_slot_ids,
        }),
        plaintext.expose_secret(),
    )
    .map_err(|_| CredentialError::Crypto)?;
    if digest != database.catalog_metadata_digest {
        return Err(CredentialError::Malformed);
    }
    parse_catalog(plaintext.expose_secret())
}

fn reencrypt_catalog(
    service: &CredentialService,
    database: &DatabaseDocument,
    database_root: &[u8; KEY_BYTES],
    catalog: &VaultCatalog,
    timestamp: &str,
) -> Result<DatabaseDocument, CredentialError> {
    let next_revision = database
        .revision
        .checked_add(1)
        .ok_or(CredentialError::Conflict)?;
    let plaintext = catalog_plaintext(catalog)?;
    let recovery_slot_ids = database
        .recovery_slots
        .iter()
        .map(|slot| format!("{}:{}", slot.id, slot.state))
        .collect::<Vec<_>>();
    let digest = metadata_digest(
        service.crypto.as_ref(),
        database_root,
        CATALOG_DIGEST_DOMAIN,
        &json!({
            "databaseId": database.id,
            "revision": next_revision,
            "currentKeyVersion": database.current_key_version,
            "recoverySlotIds": recovery_slot_ids,
        }),
        &plaintext,
    )
    .map_err(|_| CredentialError::Crypto)?;
    let aad = DatabaseAad {
        version: 1,
        database_id: database.id.clone(),
        vault_id: None,
        entity_type: "database-catalog".into(),
        entity_id: database.id.clone(),
        purpose: "catalog".into(),
        schema_version: database.schema_version,
        key_version: database.current_key_version,
        revision: next_revision,
        metadata_digest: digest.clone(),
    };
    let encrypted = seal_envelope(service.crypto.as_ref(), database_root, aad, &plaintext)
        .map_err(|_| CredentialError::Crypto)?;
    Ok(DatabaseDocument {
        revision: next_revision,
        encrypted_catalog: encrypted,
        catalog_metadata_digest: digest,
        updated_at: timestamp.to_owned(),
        ..database.clone()
    })
}

fn build_empty_vault_document(
    service: &CredentialService,
    database: &DatabaseDocument,
    vault_id: &str,
    database_root: &[u8; KEY_BYTES],
    timestamp: &str,
) -> Result<VaultDocument, CredentialError> {
    let random = service
        .crypto
        .random_bytes(KEY_BYTES)
        .map_err(|_| CredentialError::Crypto)?;
    if random.expose_secret().len() != KEY_BYTES {
        return Err(CredentialError::Crypto);
    }
    let mut root = [0u8; KEY_BYTES];
    root.copy_from_slice(random.expose_secret());
    let vault_root = Zeroizing::new(root);
    let payload = empty_vault_payload(vault_id, timestamp);
    let payload_bytes = canonical_json(&payload)
        .map_err(|_| CredentialError::Internal)?
        .into_bytes();
    let metadata = json!({
        "databaseId": database.id,
        "id": vault_id,
        "schemaVersion": 1,
        "cryptographicVersion": 1,
        "currentKeyVersion": 1,
        "databaseRevision": database.revision,
        "revision": 0,
        "createdAt": timestamp,
        "updatedAt": timestamp,
    });
    let digest = metadata_digest(
        service.crypto.as_ref(),
        vault_root.as_slice(),
        VAULT_PAYLOAD_DIGEST_DOMAIN,
        &metadata,
        &payload_bytes,
    )
    .map_err(|_| CredentialError::Crypto)?;
    let wrap_aad = DatabaseAad {
        version: 1,
        database_id: database.id.clone(),
        vault_id: Some(vault_id.to_owned()),
        entity_type: "wrapped-vault-root".into(),
        entity_id: vault_id.to_owned(),
        purpose: "vault-root".into(),
        schema_version: 1,
        key_version: 1,
        revision: database.revision,
        metadata_digest: digest.clone(),
    };
    let wrapped = seal_envelope(
        service.crypto.as_ref(),
        database_root,
        wrap_aad,
        vault_root.as_slice(),
    )
    .map_err(|_| CredentialError::Crypto)?;
    let payload_aad = VaultAad {
        version: 1,
        vault_id: vault_id.to_owned(),
        entity_type: "vault-preferences".into(),
        entity_id: vault_id.to_owned(),
        group_id: None,
        parent_id: None,
        purpose: "vault-preferences".into(),
        schema_version: 1,
        key_version: 1,
    };
    let encrypted_payload = vault_seal(
        service.crypto.as_ref(),
        vault_root.as_slice(),
        payload_aad,
        0,
        &digest,
        &payload_bytes,
    )
    .map_err(|_| CredentialError::Crypto)?;
    Ok(VaultDocument {
        database_id: database.id.clone(),
        id: vault_id.to_owned(),
        schema_version: 1,
        cryptographic_version: 1,
        current_key_version: 1,
        database_revision: database.revision,
        revision: 0,
        wrapped_vault_root: wrapped,
        encrypted_payload,
        payload_metadata_digest: digest,
        created_at: timestamp.to_owned(),
        updated_at: timestamp.to_owned(),
    })
}

/// Shared vault feature service. The credential service remains the sole owner
/// of invocation-scoped unlock state and vault mutation mechanics; this service
/// orchestrates database-catalog and lifecycle operations over that one context.
pub(crate) struct VaultService {
    credentials: Arc<CredentialService>,
    deferred: DeferredFeatureService,
}

#[derive(Debug, Clone)]
struct DestroyStateSnapshot {
    profile_id: String,
    database_id: String,
    vault_id: String,
    key_file: String,
    data_file: String,
    config_dir: Option<String>,
}

impl VaultService {
    /// Constructs the vault service over the shared authenticated credential engine.
    pub(crate) fn new(credentials: Arc<CredentialService>) -> Self {
        Self {
            credentials,
            deferred: DeferredFeatureService::new(FeatureArea::Vault),
        }
    }

    /// Passphrase unlock is exactly the shared owner unlock operation. CLI
    /// processes are invocation-scoped; no persistent session is implied.
    #[allow(dead_code)]
    pub(crate) fn unlock(
        &self,
        request: &UnlockRequest,
    ) -> Result<crate::modules::credential::service::AccessStatus, CredentialError> {
        self.credentials.unlock(request)
    }

    /// Locks this application context by dropping/zeroizing runtime keys.
    #[allow(dead_code)]
    pub(crate) fn lock(&self) -> Result<(), CredentialError> {
        self.credentials.lock()
    }

    /// There is one active unlock context per composed service instance, so
    /// lock-all currently has the same precise scope as `lock`.
    #[allow(dead_code)]
    pub(crate) fn lock_all(&self) -> Result<(), CredentialError> {
        self.credentials.lock()
    }

    /// Secret-free access status.
    #[allow(dead_code)]
    pub(crate) fn status(
        &self,
    ) -> Result<crate::modules::credential::service::AccessStatus, CredentialError> {
        self.credentials.status()
    }

    fn default_vault_id(&self, config_dir: Option<&str>, profile_id: &str) -> Option<String> {
        let path = registry_path(config_dir).ok()?;
        let registry = read_registry(self.credentials.fs.as_ref(), &path).ok()?;
        registry
            .profiles
            .iter()
            .find(|profile| profile.id == profile_id)
            .and_then(|profile| profile.default_vault_id.clone())
    }

    #[allow(clippy::type_complexity)] // The authenticated catalog tuple is an internal service boundary projection.
    fn catalog_context(
        &self,
    ) -> Result<
        (
            Box<dyn crate::modules::database::store::DatabaseStorePort + '_>,
            DatabaseDocument,
            VaultCatalog,
            String,
            String,
            Option<String>,
        ),
        CredentialError,
    > {
        let guard = self
            .credentials
            .state
            .lock()
            .map_err(|_| CredentialError::Internal)?;
        let state = guard.as_ref().ok_or(CredentialError::Locked)?;
        let mut store = self.credentials.open_store_independent(&state.routing)?;
        let database = store
            .read_database(&state.database_id)
            .map_err(CredentialError::from_store)?
            .ok_or(CredentialError::Authentication)?;
        let catalog = open_catalog(&self.credentials, &database, &state.database_root)?;
        Ok((
            store,
            database,
            catalog,
            state.vault_id.clone(),
            state.profile_id.clone(),
            state.config_dir.clone(),
        ))
    }

    fn metadata_for_document(
        &self,
        database: &DatabaseDocument,
        vault: &VaultDocument,
        entry: Option<&VaultCatalogEntry>,
        active_id: &str,
        default_id: Option<&str>,
    ) -> Result<VaultMetadata, CredentialError> {
        let guard = self
            .credentials
            .state
            .lock()
            .map_err(|_| CredentialError::Internal)?;
        let state = guard.as_ref().ok_or(CredentialError::Locked)?;
        let (root, plaintext) = verify_and_open_vault(
            self.credentials.crypto.as_ref(),
            database,
            vault,
            &state.database_root,
        )
        .map_err(|_| CredentialError::Authentication)?;
        drop(root);
        let value: Value = serde_json::from_slice(plaintext.expose_secret())
            .map_err(|_| CredentialError::Malformed)?;
        let payload = parse_structured_payload(&value)?;
        Ok(VaultMetadata {
            id: vault.id.clone(),
            database_id: vault.database_id.clone(),
            name: entry.map_or_else(|| vault.id.clone(), |entry| entry.label.clone()),
            created_at: vault.created_at.clone(),
            updated_at: vault.updated_at.clone(),
            vault_revision: vault.revision,
            database_revision: vault.database_revision,
            active: vault.id == active_id,
            default: Some(vault.id.as_str()) == default_id,
            credential_count: payload
                .items
                .iter()
                .filter(|item| item.deleted_at.is_none())
                .count(),
            folder_count: payload.folders.len(),
            tag_count: payload.tag_definitions.len(),
            note_count: payload.secure_notes.len(),
            history_count: payload.snapshots.as_ref().map_or(0, Vec::len),
        })
    }

    /// Lists authenticated vault metadata and safe counts. Vault labels come
    /// only from the authenticated encrypted database catalog.
    pub(crate) fn list(&self) -> Result<Vec<VaultMetadata>, CredentialError> {
        let (mut store, database, catalog, active, profile, config_dir) = self.catalog_context()?;
        let default = self.default_vault_id(config_dir.as_deref(), &profile);
        let vaults = store
            .list_vaults(&database.id)
            .map_err(CredentialError::from_store)?;
        let mut output = Vec::new();
        for vault in &vaults {
            let entry = catalog.entries.iter().find(|entry| entry.id == vault.id);
            output.push(self.metadata_for_document(
                &database,
                vault,
                entry,
                &active,
                default.as_deref(),
            )?);
        }
        output.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(output)
    }

    /// Creates a new independently encrypted vault and publishes the catalog
    /// plus vault document atomically through the storage port.
    #[allow(unused_assignments)]
    pub(crate) fn create(
        &self,
        name: &str,
        select: bool,
        set_default: bool,
    ) -> Result<VaultMutationReceipt, CredentialError> {
        validate_vault_name(name)?;
        let timestamp = now_string(self.credentials.clock.as_ref());
        let mut receipt = None;
        {
            let mut guard = self
                .credentials
                .state
                .lock()
                .map_err(|_| CredentialError::Internal)?;
            let state = guard.as_mut().ok_or(CredentialError::Locked)?;
            let _transition_lock = self
                .credentials
                .acquire_revision_transition_lock(&state.routing, &state.key_file)?;
            let mut store = self.credentials.open_store(&state.routing)?;
            let database = store
                .read_database(&state.database_id)
                .map_err(CredentialError::from_store)?
                .ok_or(CredentialError::Authentication)?;
            let mut catalog = open_catalog(&self.credentials, &database, &state.database_root)?;
            if catalog.entries.iter().any(|entry| entry.label == name) {
                return Err(CredentialError::DuplicateName);
            }
            let random = self
                .credentials
                .crypto
                .random_bytes(16)
                .map_err(|_| CredentialError::Crypto)?;
            let mut raw = [0u8; 16];
            raw.copy_from_slice(random.expose_secret());
            let vault_id = prefixed_uuid4_from_bytes("vault_", &raw);
            catalog.entries.push(VaultCatalogEntry {
                id: vault_id.clone(),
                label: name.to_owned(),
                created_at: timestamp.clone(),
            });
            let next_database = reencrypt_catalog(
                &self.credentials,
                &database,
                &state.database_root,
                &catalog,
                &timestamp,
            )?;
            let vault = build_empty_vault_document(
                &self.credentials,
                &next_database,
                &vault_id,
                &state.database_root,
                &timestamp,
            )?;
            let commit = store
                .create_vault_transactional(&next_database, database.revision, &vault)
                .map_err(CredentialError::from_store);
            if let Err(commit_error) = commit {
                drop(store);
                if matches!(commit_error, CredentialError::StorageAmbiguous) {
                    *guard = None;
                }
                return Err(commit_error);
            }
            let anchor_result = self
                .credentials
                .publish_anchor_after_commit(state, &mut store);
            if anchor_result.is_err() {
                drop(store);
                *guard = None;
                return Err(CredentialError::StorageAmbiguous);
            }
            if select {
                let (vault_root, plaintext) = verify_and_open_vault(
                    self.credentials.crypto.as_ref(),
                    &next_database,
                    &vault,
                    &state.database_root,
                )
                .map_err(|_| CredentialError::Authentication)?;
                let value: Value = serde_json::from_slice(plaintext.expose_secret())
                    .map_err(|_| CredentialError::Malformed)?;
                parse_structured_payload(&value)?;
                state.vault_id.clone_from(&vault.id);
                state.vault_root = vault_root;
            }
            receipt = Some(VaultMutationReceipt {
                vault_id: vault.id.clone(),
                database_revision: next_database.revision,
                vault_revision: Some(vault.revision),
            });
        }
        if set_default {
            self.set_default(&receipt.as_ref().ok_or(CredentialError::Internal)?.vault_id)?;
        }
        receipt.ok_or(CredentialError::Internal)
    }

    /// Changes the active invocation-scoped vault after full catalog/key/payload authentication.
    pub(crate) fn select(&self, vault_id_or_name: &str) -> Result<VaultMetadata, CredentialError> {
        let (mut store, database, catalog, _active, profile, config_dir) =
            self.catalog_context()?;
        let entry = Self::resolve_catalog_entry(&catalog.entries, vault_id_or_name)?;
        let vault = store
            .read_vault(&database.id, &entry.id)
            .map_err(CredentialError::from_store)?
            .ok_or(CredentialError::NotFound)?;
        let mut guard = self
            .credentials
            .state
            .lock()
            .map_err(|_| CredentialError::Internal)?;
        let state = guard.as_mut().ok_or(CredentialError::Locked)?;
        verify_catalog(
            self.credentials.crypto.as_ref(),
            &database,
            &vault,
            &state.database_root,
        )
        .map_err(|_| CredentialError::Authentication)?;
        let (vault_root, plaintext) = verify_and_open_vault(
            self.credentials.crypto.as_ref(),
            &database,
            &vault,
            &state.database_root,
        )
        .map_err(|_| CredentialError::Authentication)?;
        let value: Value = serde_json::from_slice(plaintext.expose_secret())
            .map_err(|_| CredentialError::Malformed)?;
        parse_structured_payload(&value)?;
        state.vault_id.clone_from(&vault.id);
        state.vault_root = vault_root;
        let default = self.default_vault_id(config_dir.as_deref(), &profile);
        drop(guard);
        self.metadata_for_document(
            &database,
            &vault,
            Some(&entry),
            &vault.id,
            default.as_deref(),
        )
    }

    fn resolve_catalog_entry(
        entries: &[VaultCatalogEntry],
        id_or_name: &str,
    ) -> Result<VaultCatalogEntry, CredentialError> {
        validate_vault_name(id_or_name).or_else(|_| {
            crate::modules::credential::domain::validate_opaque_id(id_or_name, "vault id")
        })?;
        let matches = entries
            .iter()
            .filter(|entry| entry.id == id_or_name || entry.label == id_or_name)
            .collect::<Vec<_>>();
        match matches.len() {
            0 => Err(CredentialError::NotFound),
            1 => Ok((*matches[0]).clone()),
            _ => Err(CredentialError::Ambiguous),
        }
    }

    /// Renames a vault in the authenticated encrypted catalog. The vault id,
    /// root key, payload key binding, and encrypted content remain unchanged.
    pub(crate) fn rename(
        &self,
        vault_id_or_name: &str,
        new_name: &str,
    ) -> Result<VaultMutationReceipt, CredentialError> {
        validate_vault_name(new_name)?;
        let mut guard = self
            .credentials
            .state
            .lock()
            .map_err(|_| CredentialError::Internal)?;
        let state = guard.as_mut().ok_or(CredentialError::Locked)?;
        let _transition_lock = self
            .credentials
            .acquire_revision_transition_lock(&state.routing, &state.key_file)?;
        let mut store = self.credentials.open_store(&state.routing)?;
        let database = store
            .read_database(&state.database_id)
            .map_err(CredentialError::from_store)?
            .ok_or(CredentialError::Authentication)?;
        let mut catalog = open_catalog(&self.credentials, &database, &state.database_root)?;
        let entry = Self::resolve_catalog_entry(&catalog.entries, vault_id_or_name)?;
        if catalog
            .entries
            .iter()
            .any(|candidate| candidate.id != entry.id && candidate.label == new_name)
        {
            return Err(CredentialError::DuplicateName);
        }
        for candidate in &mut catalog.entries {
            if candidate.id == entry.id {
                new_name.clone_into(&mut candidate.label);
            }
        }
        let timestamp = now_string(self.credentials.clock.as_ref());
        let next = reencrypt_catalog(
            &self.credentials,
            &database,
            &state.database_root,
            &catalog,
            &timestamp,
        )?;
        let commit = store
            .update_database(&next, database.revision)
            .map_err(CredentialError::from_store);
        if let Err(commit_error) = commit {
            drop(store);
            if matches!(commit_error, CredentialError::StorageAmbiguous) {
                *guard = None;
            }
            return Err(commit_error);
        }
        let anchor_result = self
            .credentials
            .publish_anchor_after_commit(state, &mut store);
        if anchor_result.is_err() {
            drop(store);
            *guard = None;
            return Err(CredentialError::StorageAmbiguous);
        }
        Ok(VaultMutationReceipt {
            vault_id: entry.id,
            database_revision: next.revision,
            vault_revision: None,
        })
    }

    /// Persists the profile default-vault selection. This is non-secret profile
    /// configuration, not an active-session bypass.
    pub(crate) fn set_default(
        &self,
        vault_id_or_name: &str,
    ) -> Result<VaultMutationReceipt, CredentialError> {
        let (_store, database, catalog, _active, profile_id, config_dir) =
            self.catalog_context()?;
        let entry = Self::resolve_catalog_entry(&catalog.entries, vault_id_or_name)?;
        let registry_file =
            registry_path(config_dir.as_deref()).map_err(|_| CredentialError::Storage)?;
        let registry_lock_file =
            ProtectedPathBuf::new(format!("{}.lock", registry_file.as_path().display()))
                .map_err(|_| CredentialError::Storage)?;
        let registry_lock_metadata = format!(
            "{{\"ownerPid\":{},\"purpose\":\"profile-registry-default-vault\"}}\n",
            std::process::id()
        );
        let _registry_lock = self
            .credentials
            .locking
            .try_acquire(&registry_lock_file, registry_lock_metadata.as_bytes())
            .map_err(|_| CredentialError::Conflict)?;
        let mut registry = read_registry(self.credentials.fs.as_ref(), &registry_file)
            .map_err(|_| CredentialError::Storage)?;
        let Some(profile) = registry
            .profiles
            .iter_mut()
            .find(|profile| profile.id == profile_id)
        else {
            return Err(CredentialError::NotFound);
        };
        profile.default_vault_id = Some(entry.id.clone());
        self.credentials
            .fs
            .replace_owner_only_file(&registry_file, &registry_to_bytes(&registry))
            .map_err(|_| CredentialError::Storage)?;
        Ok(VaultMutationReceipt {
            vault_id: entry.id,
            database_revision: database.revision,
            vault_revision: None,
        })
    }

    /// Verifies catalog binding, wrapped-key binding, payload AEAD, canonical
    /// payload bytes, schema invariants, and payload digest for one vault.
    pub(crate) fn verify_integrity(
        &self,
        vault_id_or_name: Option<&str>,
    ) -> Result<VaultMetadata, CredentialError> {
        let (mut store, database, catalog, active, profile, config_dir) = self.catalog_context()?;
        let entry = match vault_id_or_name {
            Some(value) => Self::resolve_catalog_entry(&catalog.entries, value)?,
            None => catalog
                .entries
                .iter()
                .find(|entry| entry.id == active)
                .cloned()
                .ok_or(CredentialError::NotFound)?,
        };
        let vault = store
            .read_vault(&database.id, &entry.id)
            .map_err(CredentialError::from_store)?
            .ok_or(CredentialError::NotFound)?;
        let metadata = self.metadata_for_document(
            &database,
            &vault,
            Some(&entry),
            &active,
            self.default_vault_id(config_dir.as_deref(), &profile)
                .as_deref(),
        )?;
        Ok(metadata)
    }

    /// Previews removal impact without deleting anything.
    pub(crate) fn preview_remove(
        &self,
        vault_id_or_name: &str,
    ) -> Result<VaultRemovalPreview, CredentialError> {
        let metadata = self.verify_integrity(Some(vault_id_or_name))?;
        let all = self.list()?;
        Ok(VaultRemovalPreview {
            final_vault: all.len() == 1,
            active_vault: metadata.active,
            default_vault: metadata.default,
            expected_vault_revision: metadata.vault_revision,
            vault: metadata,
        })
    }

    /// Removes one non-active, non-default vault after exact-name confirmation
    /// and a fresh revision precondition. The product invariant chosen for this
    /// engine is fail-closed rejection of final-vault removal rather than an
    /// implicit empty-database state.
    #[allow(clippy::too_many_lines)] // Removal safety predicates are intentionally revalidated in one serialized section.
    pub(crate) fn remove(
        &self,
        vault_id_or_name: &str,
        confirmation_name: &str,
        expected_vault_revision: u64,
    ) -> Result<VaultMutationReceipt, CredentialError> {
        let preview = self.preview_remove(vault_id_or_name)?;
        if preview.final_vault {
            return Err(invalid(
                "removing the final vault is rejected; destroy the database through the explicit database lifecycle instead",
            ));
        }
        if preview.active_vault || preview.default_vault {
            return Err(invalid(
                "select and configure another active/default vault before removing this vault",
            ));
        }
        if preview.vault.name != confirmation_name {
            return Err(CredentialError::ConfirmationRequired);
        }
        if preview.expected_vault_revision != expected_vault_revision {
            return Err(CredentialError::Conflict);
        }
        let mut guard = self
            .credentials
            .state
            .lock()
            .map_err(|_| CredentialError::Internal)?;
        let state = guard.as_mut().ok_or(CredentialError::Locked)?;
        let _transition_lock = self
            .credentials
            .acquire_revision_transition_lock(&state.routing, &state.key_file)?;
        let mut store = self.credentials.open_store_independent(&state.routing)?;
        let database = store
            .read_database(&state.database_id)
            .map_err(CredentialError::from_store)?
            .ok_or(CredentialError::Authentication)?;
        let mut catalog = open_catalog(&self.credentials, &database, &state.database_root)?;
        let entry = Self::resolve_catalog_entry(&catalog.entries, vault_id_or_name)?;
        // The preview is only UX preflight. Revalidate every safety predicate
        // inside the serialized mutation section because another process may
        // have changed vault count, active/default selection, label, or revision
        // after that preview was computed.
        if catalog.entries.len() == 1 {
            return Err(invalid(
                "removing the final vault is rejected; destroy the database through the explicit database lifecycle instead",
            ));
        }
        if state.vault_id == entry.id {
            return Err(invalid(
                "select and configure another active/default vault before removing this vault",
            ));
        }
        let registry_file =
            registry_path(state.config_dir.as_deref()).map_err(|_| CredentialError::Storage)?;
        let registry_lock_file =
            ProtectedPathBuf::new(format!("{}.lock", registry_file.as_path().display()))
                .map_err(|_| CredentialError::Storage)?;
        let registry_lock_metadata = format!(
            "{{\"ownerPid\":{},\"purpose\":\"profile-registry-vault-removal\"}}\n",
            std::process::id()
        );
        let _registry_lock = self
            .credentials
            .locking
            .try_acquire(&registry_lock_file, registry_lock_metadata.as_bytes())
            .map_err(|_| CredentialError::Conflict)?;
        if self
            .default_vault_id(state.config_dir.as_deref(), &state.profile_id)
            .as_deref()
            == Some(entry.id.as_str())
        {
            return Err(invalid(
                "select and configure another active/default vault before removing this vault",
            ));
        }
        if entry.label != confirmation_name {
            return Err(CredentialError::ConfirmationRequired);
        }
        let current_vault = store
            .read_vault(&database.id, &entry.id)
            .map_err(CredentialError::from_store)?
            .ok_or(CredentialError::NotFound)?;
        if current_vault.revision != expected_vault_revision {
            return Err(CredentialError::Conflict);
        }
        catalog.entries.retain(|candidate| candidate.id != entry.id);
        let timestamp = now_string(self.credentials.clock.as_ref());
        let next = reencrypt_catalog(
            &self.credentials,
            &database,
            &state.database_root,
            &catalog,
            &timestamp,
        )?;
        let commit = store
            .delete_vault_transactional(
                &next,
                database.revision,
                &entry.id,
                expected_vault_revision,
            )
            .map_err(CredentialError::from_store);
        if let Err(commit_error) = commit {
            drop(store);
            if matches!(commit_error, CredentialError::StorageAmbiguous) {
                *guard = None;
            }
            return Err(commit_error);
        }
        let anchor_result = self
            .credentials
            .publish_anchor_after_commit(state, &mut store);
        if anchor_result.is_err() {
            drop(store);
            *guard = None;
            return Err(CredentialError::StorageAmbiguous);
        }
        Ok(VaultMutationReceipt {
            vault_id: entry.id,
            database_revision: next.revision,
            vault_revision: None,
        })
    }

    fn destroy_state_snapshot(&self) -> Result<DestroyStateSnapshot, CredentialError> {
        let guard = self
            .credentials
            .state
            .lock()
            .map_err(|_| CredentialError::Internal)?;
        let state = guard.as_ref().ok_or(CredentialError::Locked)?;
        let data_file = match &state.routing {
            StorageRouting::File { data_file } => data_file.clone(),
            StorageRouting::MongoDb { .. } => {
                return Err(invalid(
                    "database destruction currently supports file-backed storage only; MongoDB collection destruction is intentionally unsupported",
                ));
            }
        };
        Ok(DestroyStateSnapshot {
            profile_id: state.profile_id.clone(),
            database_id: state.database_id.clone(),
            vault_id: state.vault_id.clone(),
            key_file: state.key_file.clone(),
            data_file,
            config_dir: state.config_dir.clone(),
        })
    }

    fn protected_plan_path(text: &str) -> Result<ProtectedPathBuf, CredentialError> {
        ProtectedPathBuf::new(text).map_err(|_| CredentialError::Storage)
    }

    fn plan_file_key(&self, text: &str) -> String {
        self.credentials
            .fs
            .canonicalize_for_comparison(Path::new(text))
            .map_or_else(
                |_| text.to_owned(),
                |path| path.to_string_lossy().into_owned(),
            )
    }

    fn push_destroy_file(
        &self,
        planned: &mut Vec<String>,
        seen: &mut HashSet<String>,
        text: &str,
        required: bool,
        description: &str,
    ) -> Result<bool, CredentialError> {
        let path = Self::protected_plan_path(text)?;
        match self
            .credentials
            .fs
            .inspect_path(&path)
            .map_err(|_| CredentialError::Storage)?
        {
            PathOccupant::ProtectedFile { .. } | PathOccupant::ExposedFile { .. } => {}
            PathOccupant::Vacant if !required => return Ok(false),
            PathOccupant::Vacant => {
                return Err(invalid(format!("{description} is missing")));
            }
            _ => {
                return Err(invalid(format!(
                    "{description} is not a regular protected file"
                )));
            }
        }
        let key = self.plan_file_key(text);
        if seen.insert(key) {
            planned.push(text.to_owned());
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn bound_artifact_kind(
        &self,
        text: &str,
        database_id: &str,
    ) -> Result<BoundArtifactKind, CredentialError> {
        let path = Self::protected_plan_path(text)?;
        if !matches!(
            self.credentials
                .fs
                .inspect_path(&path)
                .map_err(|_| CredentialError::Storage)?,
            PathOccupant::ProtectedFile { .. } | PathOccupant::ExposedFile { .. }
        ) {
            return Err(invalid(
                "destroy artifact is missing or is not a regular file",
            ));
        }
        let bytes = self
            .credentials
            .fs
            .read_owner_only_file(&path, KEYFILE_MAX_BYTES)
            .map_err(|_| CredentialError::Storage)?;
        let key_database = parse_key_file(&bytes).ok().map(|parsed| parsed.database_id);
        let recovery_database = parse_recovery_kit_metadata(&bytes)
            .ok()
            .map(|parsed| parsed.database_id);
        if key_database.as_deref() == Some(database_id) {
            return Ok(BoundArtifactKind::Key);
        }
        if recovery_database.as_deref() == Some(database_id) {
            return Ok(BoundArtifactKind::RecoveryKit);
        }
        if key_database.is_some() || recovery_database.is_some() {
            return Err(invalid(
                "destroy artifact is bound to a different Kavrix database",
            ));
        }
        Err(invalid(
            "destroy artifact is not a valid Kavrix key file or recovery kit",
        ))
    }

    fn automatic_recovery_candidates(key_file: &str) -> Vec<String> {
        let path = Path::new(key_file);
        let Some(parent) = path.parent() else {
            return Vec::new();
        };
        let mut candidates = vec![
            parent.join("kavrix.recovery"),
            parent.join("recovery.kvx"),
            parent.join("kavrix-recovery.key"),
        ];
        if let Some(stem) = path.file_stem().and_then(|stem| stem.to_str())
            && !stem.is_empty()
        {
            candidates.push(parent.join(format!("{stem}.recovery")));
        }
        let mut unique = Vec::new();
        let mut seen = HashSet::new();
        for candidate in candidates {
            let text = candidate.to_string_lossy().into_owned();
            if seen.insert(text.clone()) {
                unique.push(text);
            }
        }
        unique
    }

    fn matching_recovery_candidate(&self, text: &str, database_id: &str) -> bool {
        let Ok(path) = Self::protected_plan_path(text) else {
            return false;
        };
        if !matches!(
            self.credentials.fs.inspect_path(&path),
            Ok(PathOccupant::ProtectedFile { .. } | PathOccupant::ExposedFile { .. })
        ) {
            return false;
        }
        let Ok(bytes) = self
            .credentials
            .fs
            .read_owner_only_file(&path, RECOVERY_KIT_MAX_BYTES)
        else {
            return false;
        };
        parse_recovery_kit_metadata(&bytes)
            .is_ok_and(|metadata| metadata.database_id == database_id)
    }

    #[allow(clippy::too_many_lines)] // Artifact discovery, validation, and exact destruction-scope construction must remain one preflight boundary.
    pub(crate) fn preview_destroy_database(
        &self,
        artifact_inputs: &[String],
    ) -> Result<DestroyDatabasePlan, CredentialError> {
        if artifact_inputs.len() > 64 {
            return Err(invalid(
                "at most 64 explicit destroy artifacts are supported",
            ));
        }
        for artifact in artifact_inputs {
            if artifact.is_empty()
                || artifact.len() > 4096
                || artifact.chars().any(char::is_control)
            {
                return Err(invalid("destroy artifact path is invalid"));
            }
        }
        let snapshot = self.destroy_state_snapshot()?;
        let routing = StorageRouting::File {
            data_file: snapshot.data_file.clone(),
        };
        let mut store = self.credentials.open_store_independent(&routing)?;
        let database = store
            .read_database(&snapshot.database_id)
            .map_err(CredentialError::from_store)?
            .ok_or(CredentialError::Authentication)?;
        if database.id != snapshot.database_id {
            return Err(CredentialError::Internal);
        }
        let vault_count = store
            .list_vaults(&database.id)
            .map_err(CredentialError::from_store)?
            .len();
        drop(store);

        let mut planned = Vec::new();
        let mut seen = HashSet::new();
        self.push_destroy_file(
            &mut planned,
            &mut seen,
            &snapshot.data_file,
            true,
            "encrypted database file",
        )?;
        self.push_destroy_file(
            &mut planned,
            &mut seen,
            &snapshot.key_file,
            true,
            "owner key file",
        )?;
        self.push_destroy_file(
            &mut planned,
            &mut seen,
            &format!("{}.database-anchor", snapshot.key_file),
            false,
            "owner key revision anchor",
        )?;

        let mut recovery_artifacts = Vec::new();
        for artifact in artifact_inputs {
            let kind = self.bound_artifact_kind(artifact, &database.id)?;
            self.push_destroy_file(&mut planned, &mut seen, artifact, true, "destroy artifact")?;
            self.push_destroy_file(
                &mut planned,
                &mut seen,
                &format!("{artifact}.database-anchor"),
                false,
                "destroy artifact revision anchor",
            )?;
            if kind == BoundArtifactKind::RecoveryKit
                && !recovery_artifacts
                    .iter()
                    .any(|existing| existing == artifact)
            {
                recovery_artifacts.push(artifact.clone());
            }
        }
        for candidate in Self::automatic_recovery_candidates(&snapshot.key_file) {
            if self.matching_recovery_candidate(&candidate, &database.id) {
                self.push_destroy_file(
                    &mut planned,
                    &mut seen,
                    &candidate,
                    false,
                    "automatically discovered recovery kit",
                )?;
                self.push_destroy_file(
                    &mut planned,
                    &mut seen,
                    &format!("{candidate}.database-anchor"),
                    false,
                    "automatically discovered recovery-kit anchor",
                )?;
                if !recovery_artifacts
                    .iter()
                    .any(|existing| existing == &candidate)
                {
                    recovery_artifacts.push(candidate);
                }
            }
        }
        if recovery_artifacts.is_empty() {
            return Err(invalid(
                "no recovery kit bound to this database was discovered automatically; pass each recovery kit explicitly with --artifact before destruction",
            ));
        }
        let mut warnings = Vec::new();
        warnings.push(
            "destruction removes the entire encrypted database, including every vault in it"
                .to_owned(),
        );
        warnings.push(
            "custom recovery copies not passed with --artifact and not discoverable next to the owner key are not deleted".to_owned(),
        );
        Ok(DestroyDatabasePlan {
            profile_id: snapshot.profile_id,
            database_id: database.id.clone(),
            vault_id: snapshot.vault_id,
            database_revision: database.revision,
            vault_count,
            storage_target: snapshot.data_file,
            key_file: snapshot.key_file,
            artifacts: planned,
            recovery_artifacts,
            required_database_confirmation: format!("DESTROY {}", database.id),
            required_revision_confirmation: format!("DELETE REVISION {}", database.revision),
            warnings,
        })
    }

    fn planned_file_is_removed(&self, text: &str) -> bool {
        let Ok(path) = Self::protected_plan_path(text) else {
            return false;
        };
        match self.credentials.fs.inspect_path(&path) {
            Ok(PathOccupant::Vacant) => true,
            Ok(PathOccupant::ProtectedFile { .. } | PathOccupant::ExposedFile { .. }) => {
                self.credentials.fs.delete_regular_file(&path).is_ok()
                    && matches!(
                        self.credentials.fs.inspect_path(&path),
                        Ok(PathOccupant::Vacant)
                    )
            }
            _ => false,
        }
    }

    fn clear_destroyed_unlock_state(&self) {
        if let Ok(mut guard) = self.credentials.state.lock() {
            *guard = None;
        }
    }

    fn remove_destroyed_profile(
        &self,
        snapshot: &DestroyStateSnapshot,
    ) -> Result<(bool, bool, bool), CredentialError> {
        let registry_file =
            registry_path(snapshot.config_dir.as_deref()).map_err(|_| CredentialError::Storage)?;
        let registry_lock_file =
            Self::protected_plan_path(&format!("{}.lock", registry_file.as_path().display()))?;
        let metadata = format!(
            "{{\"ownerPid\":{},\"purpose\":\"profile-registry-database-destruction\"}}\n",
            std::process::id()
        );
        let registry_lock = self
            .credentials
            .locking
            .try_acquire(&registry_lock_file, metadata.as_bytes())
            .map_err(|_| CredentialError::Conflict)?;
        let mut registry = read_registry(self.credentials.fs.as_ref(), &registry_file)
            .map_err(|_| CredentialError::Storage)?;
        let before = registry.profiles.len();
        registry
            .profiles
            .retain(|profile| profile.id != snapshot.profile_id);
        let profile_removed = registry.profiles.len() != before;
        if registry.current.as_deref() == Some(snapshot.profile_id.as_str()) {
            registry.current = None;
        }
        let mut registry_removed = false;
        if profile_removed {
            if registry.profiles.is_empty() {
                self.credentials
                    .fs
                    .delete_regular_file(&registry_file)
                    .map_err(|_| CredentialError::Storage)?;
                registry_removed = true;
            } else {
                self.credentials
                    .fs
                    .replace_owner_only_file(&registry_file, &registry_to_bytes(&registry))
                    .map_err(|_| CredentialError::Storage)?;
            }
        }
        drop(registry_lock);
        let mut config_dir_removed = false;
        if registry_removed {
            let _ = self.credentials.fs.delete_regular_file(&registry_lock_file);
            if let Some(parent) = registry_file.as_path().parent()
                && let Ok(directory) = ProtectedPathBuf::new(parent)
            {
                config_dir_removed = self
                    .credentials
                    .fs
                    .remove_empty_directory(&directory)
                    .is_ok();
            }
        }
        Ok((profile_removed, registry_removed, config_dir_removed))
    }

    /// Destroys the authenticated file-backed database and explicitly selected
    /// key/recovery artifacts. All deletion scope is validated before the
    /// first destructive filesystem operation. MongoDB collection destruction
    /// remains intentionally unsupported rather than pretending local file
    /// deletion is equivalent.
    pub(crate) fn destroy_database(
        &self,
        request: &DestroyConfirmationRequest,
    ) -> Result<DestroyDatabaseReceipt, CredentialError> {
        if request.database_confirmation.len() > 256
            || request.revision_confirmation.len() > 256
            || request.database_confirmation.chars().any(char::is_control)
            || request.revision_confirmation.chars().any(char::is_control)
        {
            return Err(CredentialError::ConfirmationRequired);
        }
        let snapshot = self.destroy_state_snapshot()?;
        if request.config_dir != snapshot.config_dir {
            return Err(invalid(
                "destroy confirmation routing does not match the authenticated profile configuration",
            ));
        }
        let transition_lock = self.credentials.acquire_revision_transition_lock(
            &StorageRouting::File {
                data_file: snapshot.data_file.clone(),
            },
            &snapshot.key_file,
        )?;
        let mutation_lock_path =
            Self::protected_plan_path(&format!("{}.lock", snapshot.data_file))?;
        let mutation_metadata = format!(
            "{{\"ownerPid\":{},\"purpose\":\"database-destruction\"}}\n",
            std::process::id()
        );
        let mutation_lock = self
            .credentials
            .locking
            .try_acquire(&mutation_lock_path, mutation_metadata.as_bytes())
            .map_err(|_| CredentialError::Conflict)?;

        let plan = self.preview_destroy_database(&request.artifacts)?;
        if request.database_confirmation != plan.required_database_confirmation
            || request.revision_confirmation != plan.required_revision_confirmation
        {
            return Err(CredentialError::ConfirmationRequired);
        }
        if plan.database_id != snapshot.database_id || plan.profile_id != snapshot.profile_id {
            return Err(CredentialError::Internal);
        }

        let mut deleted_artifacts = Vec::new();
        let mut remaining_artifacts = Vec::new();
        for artifact in &plan.artifacts {
            if self.planned_file_is_removed(artifact) {
                deleted_artifacts.push(artifact.clone());
            } else {
                remaining_artifacts.push(artifact.clone());
            }
        }
        drop(mutation_lock);
        drop(transition_lock);
        for lock_file in [
            format!("{}.lock", snapshot.data_file),
            format!("{}.transition.lock", snapshot.data_file),
        ] {
            if self.planned_file_is_removed(&lock_file) {
                deleted_artifacts.push(lock_file);
            }
        }

        let profile_result = self.remove_destroyed_profile(&snapshot);
        // Destruction invalidates every in-memory authority derived from the
        // deleted database even when a later cleanup step reports partial
        // failure. Never leave a live unlocked state for ciphertext/key files
        // that may no longer exist.
        self.clear_destroyed_unlock_state();
        let (profile_removed, registry_removed, config_dir_removed) = profile_result?;
        let mut warnings = plan.warnings.clone();
        if !remaining_artifacts.is_empty() {
            warnings.push(
                "one or more artifacts could not be deleted; inspect the remaining paths manually"
                    .to_owned(),
            );
        }
        let complete = remaining_artifacts.is_empty() && profile_removed;
        Ok(DestroyDatabaseReceipt {
            complete,
            profile_id: plan.profile_id,
            database_id: plan.database_id,
            database_revision: plan.database_revision,
            vault_count: plan.vault_count,
            storage_target: plan.storage_target,
            deleted_artifacts,
            remaining_artifacts,
            profile_removed,
            registry_removed,
            config_dir_removed,
            warnings,
        })
    }

    /// Executes one authorized feature operation. Legacy generic routes that
    /// are not yet explicit typed operations remain fail-closed here.
    pub(crate) fn execute_operation(
        &self,
        invocation: &CommandInvocation,
        context: &AppContext,
    ) -> Result<CommandOutcome, AppError> {
        self.deferred.execute(invocation, context)
    }
}

impl FeatureService for VaultService {
    fn execute(
        &self,
        invocation: &CommandInvocation,
        context: &AppContext,
    ) -> Result<CommandOutcome, AppError> {
        self.execute_operation(invocation, context)
    }
}
