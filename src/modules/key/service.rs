//! Central owner/share key lifecycle service.
//!
//! This service is the single business owner for protected database key-file
//! inspection, authentication, rewrapping, copying, and whole-database share
//! key creation. It orchestrates the shared cryptographic and protected-file
//! ports; it does not implement primitives or bypass storage validation.

use std::sync::Arc;

use serde_json::json;
use zeroize::Zeroizing;

use crate::core::types::time::Clock;
use crate::modules::database::anchor::{
    bootstrap_anchor_metadata, logical_anchor_from_bootstrap, observed_anchor_metadata,
    same_anchor_metadata, verify_anchor_file_against_observed,
};
use crate::modules::database::crypto::{
    CATALOG_DIGEST_DOMAIN, DatabaseAad, ROOT_WRAP_CONTEXT, metadata_digest, open_envelope,
    seal_envelope, unwrap_root_key, wrap_root_key,
};
use crate::modules::database::documents::{KeySlot, SlotDerivation};
use crate::modules::database::factory::{
    OWNER_SLOT_METADATA_DIGEST_DOMAIN, verify_and_open_vault, verify_catalog, verify_owner_slot,
    verify_recovery_slot,
};
use crate::modules::database::keyfile::{
    KEYFILE_MAX_BYTES, KeyFilePayloadKind, LOCAL_SHARE_FORMAT_VERSION, OWNER_FORMAT_VERSION,
    open_key_file_rich, parse_key_file, serialize_key_file, serialize_local_share_key_file,
};
use crate::modules::database::store::{DatabaseStoreFactoryPort, StoreError};
use crate::modules::profile::access::{read_registry, registry_path, resolve_profile};
use crate::modules::profile::registry::{ProfileEntry, ProfileStorage};
use crate::modules::recovery::kit::{RECOVERY_KIT_MAX_BYTES, open_recovery_kit};
use crate::security::crypto::{CryptoPrimitives, KEY_BYTES};
use crate::security::protection::{
    LockGuard, LockPort, PathOccupant, ProtectedFileSystemPort, ProtectionErrorKind,
};
use crate::security::secrets::{SecretString, constant_time_eq};
use crate::shared::identifiers::prefixed_uuid4_from_bytes;
use crate::shared::paths::ProtectedPathBuf;
use crate::shared::validation::MAX_LEGACY_SAFE_REVISION;

/// Secret-free routing/profile selection shared by key operations.
#[derive(Debug)]
pub(crate) struct KeyContextRequest {
    pub profile_id: Option<String>,
    pub config_dir: Option<String>,
    pub key_file_override: Option<String>,
    pub mongo_uri: Option<SecretString>,
    pub allow_insecure_transport: bool,
}

/// Stable key failure categories safe for interface mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyErrorCategory {
    Validation,
    Missing,
    Conflict,
    Authentication,
    Binding,
    Integrity,
    Unsafe,
    Storage,
    Ambiguous,
    Unsupported,
    Internal,
}

/// Typed key lifecycle failure. Messages are static/operator-safe and never
/// carry passphrases, portable keys, root keys, or decrypted content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub(crate) struct KeyError {
    pub category: KeyErrorCategory,
    message: String,
}

impl KeyError {
    fn new(category: KeyErrorCategory, message: impl Into<String>) -> Self {
        Self {
            category,
            message: message.into(),
        }
    }

    pub(crate) fn message(&self) -> &str {
        &self.message
    }
}

fn error(category: KeyErrorCategory, message: impl Into<String>) -> KeyError {
    KeyError::new(category, message)
}

/// Secret-free protected key-file status. Authentication fields are explicit
/// tri-state metadata rather than implying success from file existence.
#[allow(clippy::struct_excessive_bools)] // Report DTO mirrors independent verification facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyStatus {
    pub profile_id: String,
    pub key_file: String,
    pub file_exists: bool,
    pub file_protected: bool,
    pub format_version: Option<u32>,
    pub database_id: Option<String>,
    pub key_slot_id: Option<String>,
    pub database_binding_matches_profile: Option<bool>,
    pub kdf_memory_kib: Option<u32>,
    pub kdf_passes: Option<u32>,
    pub kdf_parallelism: Option<u32>,
    pub kdf_parameters_supported: bool,
    pub armor_valid: bool,
    pub anchor_file: String,
    pub anchor_exists: bool,
    pub anchor_protected: bool,
    pub authentication: &'static str,
    pub warnings: Vec<String>,
}

/// Secret-free authenticated key verification result.
#[allow(clippy::struct_excessive_bools)] // Report DTO mirrors independent verification stages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyVerification {
    pub profile_id: String,
    pub database_id: String,
    pub key_slot_id: String,
    pub format_version: u32,
    pub file_validated: bool,
    pub passphrase_authenticated: bool,
    pub binding_verified: bool,
    pub database_access_verified: bool,
    pub catalog_verified: bool,
    pub vault_count: usize,
    pub vaults_verified: bool,
    pub anchor_verified: bool,
    pub database_revision: u64,
}

/// Secret-free mutation/copy receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyOperationReceipt {
    pub profile_id: String,
    pub database_id: String,
    pub key_slot_id: String,
    pub key_file: String,
    pub format_version: u32,
    pub verified: bool,
    pub semantics: &'static str,
}

struct OpenedDatabaseContext {
    profile: ProfileEntry,
    opened: crate::modules::database::keyfile::OpenedKeyFile,
    database: crate::modules::database::documents::DatabaseDocument,
    vaults: Vec<crate::modules::database::documents::VaultDocument>,
    database_root: Zeroizing<[u8; KEY_BYTES]>,
    observed_anchor: serde_json::Value,
}

impl std::fmt::Debug for OpenedDatabaseContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenedDatabaseContext")
            .field("profile_id", &self.profile.id)
            .field("database_id", &self.database.id)
            .field("key_slot_id", &self.opened.key_slot_id)
            .finish_non_exhaustive()
    }
}

/// Central key lifecycle service. Instances are cheap composition objects;
/// they do not cache plaintext key material between operations.
pub(crate) struct KeyService {
    crypto: Arc<dyn CryptoPrimitives>,
    fs: Arc<dyn ProtectedFileSystemPort>,
    stores: Arc<dyn DatabaseStoreFactoryPort>,
    clock: Arc<dyn Clock>,
    locking: Arc<dyn LockPort>,
}

impl std::fmt::Debug for KeyService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("KeyService(<composed>)")
    }
}

impl KeyService {
    pub(crate) fn new(
        crypto: Arc<dyn CryptoPrimitives>,
        fs: Arc<dyn ProtectedFileSystemPort>,
        stores: Arc<dyn DatabaseStoreFactoryPort>,
        clock: Arc<dyn Clock>,
        locking: Arc<dyn LockPort>,
    ) -> Self {
        Self {
            crypto,
            fs,
            stores,
            clock,
            locking,
        }
    }

    fn resolve_profile(&self, request: &KeyContextRequest) -> Result<ProfileEntry, KeyError> {
        let registry_file = registry_path(request.config_dir.as_deref()).map_err(|_| {
            error(
                KeyErrorCategory::Storage,
                "profile registry path is invalid",
            )
        })?;
        let registry = read_registry(self.fs.as_ref(), &registry_file).map_err(|_| {
            error(
                KeyErrorCategory::Storage,
                "profile registry is unavailable or malformed",
            )
        })?;
        Ok(resolve_profile(&registry, request.profile_id.as_deref())
            .map_err(|_| {
                error(
                    KeyErrorCategory::Missing,
                    "the requested datastore profile does not exist or is ambiguous",
                )
            })?
            .clone())
    }

    fn acquire_lock_path(
        &self,
        path_text: String,
        purpose: &str,
    ) -> Result<Box<dyn LockGuard>, KeyError> {
        let path = ProtectedPathBuf::new(path_text)
            .map_err(|_| error(KeyErrorCategory::Unsafe, "transition lock path is invalid"))?;
        let metadata = format!(
            "{{\"ownerPid\":{},\"purpose\":\"{purpose}\"}}\n",
            std::process::id()
        );
        self.locking
            .try_acquire(&path, metadata.as_bytes())
            .map_err(|lock_error| match lock_error.kind() {
                ProtectionErrorKind::Busy | ProtectionErrorKind::Exists => error(
                    KeyErrorCategory::Conflict,
                    "another protected key/database transition is in progress",
                ),
                _ => error(
                    KeyErrorCategory::Unsafe,
                    "transition lock could not be acquired safely",
                ),
            })
    }

    fn acquire_database_transition_lock(
        &self,
        profile: &ProfileEntry,
        effective_key_file: &str,
    ) -> Result<Box<dyn LockGuard>, KeyError> {
        let path_text = match &profile.storage {
            ProfileStorage::File { data_file } => format!("{data_file}.transition.lock"),
            ProfileStorage::MongoDb { .. } => {
                format!("{effective_key_file}.database-anchor.transition.lock")
            }
        };
        self.acquire_lock_path(path_text, "database-revision-transition")
    }

    /// Whether the resolved profile routes to MongoDB and therefore needs an
    /// invocation-scoped MongoDB URI before secret frames are collected.
    pub(crate) fn requires_mongo_uri(&self, request: &KeyContextRequest) -> Result<bool, KeyError> {
        let profile = self.resolve_profile(request)?;
        Ok(matches!(profile.storage, ProfileStorage::MongoDb { .. }))
    }

    fn open_store<'a>(
        &'a self,
        profile: &ProfileEntry,
        request: &KeyContextRequest,
    ) -> Result<Box<dyn crate::modules::database::store::DatabaseStorePort + 'a>, KeyError> {
        match &profile.storage {
            ProfileStorage::File { data_file } => {
                let path = ProtectedPathBuf::new(data_file).map_err(|_| {
                    error(KeyErrorCategory::Unsafe, "database storage path is invalid")
                })?;
                Ok(self.stores.file_store(self.fs.as_ref(), path))
            }
            ProfileStorage::MongoDb {
                database,
                database_collection,
                vault_collection,
            } => {
                let Some(uri) = request.mongo_uri.as_ref() else {
                    return Err(error(
                        KeyErrorCategory::Validation,
                        "MongoDB key operations require a MongoDB URI for this invocation",
                    ));
                };
                self.stores
                    .mongo_store(
                        uri.expose_secret(),
                        database,
                        database_collection,
                        vault_collection,
                        request.allow_insecure_transport,
                    )
                    .map_err(|_| {
                        error(
                            KeyErrorCategory::Storage,
                            "MongoDB storage connection failed",
                        )
                    })
            }
        }
    }

    #[allow(clippy::too_many_lines)] // Sequential open/verify stages keep fail-closed key handling explicit.
    fn open_context(
        &self,
        request: &KeyContextRequest,
        passphrase: &SecretString,
    ) -> Result<OpenedDatabaseContext, KeyError> {
        let profile = self.resolve_profile(request)?;
        let effective_key_file = request
            .key_file_override
            .as_deref()
            .unwrap_or(&profile.key_file);
        let key_path = ProtectedPathBuf::new(effective_key_file).map_err(|_| {
            error(
                KeyErrorCategory::Unsafe,
                "protected key-file path is invalid",
            )
        })?;
        let key_bytes = self
            .fs
            .read_owner_only_file(&key_path, KEYFILE_MAX_BYTES)
            .map_err(|read_error| match read_error.kind() {
                ProtectionErrorKind::NotFound => error(
                    KeyErrorCategory::Missing,
                    "protected key file does not exist",
                ),
                _ => error(
                    KeyErrorCategory::Unsafe,
                    "protected key file failed filesystem validation",
                ),
            })?;
        let opened = open_key_file_rich(
            self.crypto.as_ref(),
            &key_bytes,
            passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Authentication,
                "key-file authentication failed",
            )
        })?;
        if let Some(expected_database) = &profile.database_id
            && opened.database_id != *expected_database
        {
            return Err(error(
                KeyErrorCategory::Binding,
                "key file is bound to a different database than the selected profile",
            ));
        }
        let mut store = self.open_store(&profile, request)?;
        let database = store
            .read_database(&opened.database_id)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Storage,
                    "database record could not be read",
                )
            })?
            .ok_or_else(|| {
                error(
                    KeyErrorCategory::Binding,
                    "key file has no matching database record",
                )
            })?;
        if database.key_slot.id != opened.key_slot_id {
            return Err(error(
                KeyErrorCategory::Binding,
                "key file slot does not match the active database owner slot",
            ));
        }
        let root_secret = verify_owner_slot(
            self.crypto.as_ref(),
            &database,
            opened.portable_key.expose_secret(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Authentication,
                "owner key failed database root authentication",
            )
        })?;
        if root_secret.len() != KEY_BYTES {
            return Err(error(
                KeyErrorCategory::Internal,
                "database root key has an invalid length",
            ));
        }
        let mut root = [0u8; KEY_BYTES];
        root.copy_from_slice(root_secret.expose_secret());
        let database_root = Zeroizing::new(root);
        let vaults = store
            .list_vaults(&database.id)
            .map_err(|_| error(KeyErrorCategory::Storage, "vault records could not be read"))?;
        let Some(first_vault) = vaults.first() else {
            return Err(error(
                KeyErrorCategory::Integrity,
                "database has no vault catalog entries",
            ));
        };
        verify_catalog(self.crypto.as_ref(), &database, first_vault, &database_root).map_err(
            |_| {
                error(
                    KeyErrorCategory::Integrity,
                    "database catalog authentication failed",
                )
            },
        )?;
        for vault in &vaults {
            verify_and_open_vault(self.crypto.as_ref(), &database, vault, &database_root).map_err(
                |_| {
                    error(
                        KeyErrorCategory::Integrity,
                        "vault cryptographic verification failed",
                    )
                },
            )?;
        }
        let observed_anchor = observed_anchor_metadata(&database, &vaults).map_err(|_| {
            error(
                KeyErrorCategory::Integrity,
                "database revision state is malformed",
            )
        })?;
        let anchor_path = ProtectedPathBuf::new(anchor_path_for(effective_key_file))
            .map_err(|_| error(KeyErrorCategory::Unsafe, "revision anchor path is invalid"))?;
        let anchor_bytes = self
            .fs
            .read_owner_only_file(
                &anchor_path,
                crate::modules::database::documents::REVISION_ANCHOR_MAX_BYTES,
            )
            .map_err(|read_error| match read_error.kind() {
                ProtectionErrorKind::NotFound => error(
                    KeyErrorCategory::Integrity,
                    "database revision anchor is missing",
                ),
                _ => error(
                    KeyErrorCategory::Unsafe,
                    "database revision anchor failed filesystem validation",
                ),
            })?;
        verify_anchor_file_against_observed(
            self.crypto.as_ref(),
            &database_root,
            &anchor_bytes,
            &observed_anchor,
            true,
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Integrity,
                "database revision anchor rejected the observed state",
            )
        })?;
        let (trusted, _) = crate::modules::database::documents::revision_anchor_parse(
            &anchor_bytes,
        )
        .ok_or_else(|| {
            error(
                KeyErrorCategory::Integrity,
                "database revision anchor is malformed",
            )
        })?;
        if !same_anchor_metadata(&trusted, &observed_anchor) {
            return Err(error(
                KeyErrorCategory::Integrity,
                "database revision anchor is stale; authenticated repair/advancement is required",
            ));
        }
        drop(store);
        Ok(OpenedDatabaseContext {
            profile,
            opened,
            database,
            vaults,
            database_root,
            observed_anchor,
        })
    }

    #[allow(clippy::unused_self)] // Service-method shape keeps request construction inside the key boundary.
    fn request_with_key_file(
        &self,
        request: &KeyContextRequest,
        key_file: &str,
    ) -> KeyContextRequest {
        KeyContextRequest {
            profile_id: request.profile_id.clone(),
            config_dir: request.config_dir.clone(),
            key_file_override: Some(key_file.to_owned()),
            mongo_uri: request.mongo_uri.as_ref().map(SecretString::clone_secret),
            allow_insecure_transport: request.allow_insecure_transport,
        }
    }

    /// Inspect key-file status without requiring a passphrase. This operation
    /// never reports authentication success; verification is explicit.
    pub(crate) fn status(&self, request: &KeyContextRequest) -> Result<KeyStatus, KeyError> {
        let profile = self.resolve_profile(request)?;
        let effective_key_file = request
            .key_file_override
            .as_deref()
            .unwrap_or(&profile.key_file);
        let key_path = ProtectedPathBuf::new(effective_key_file).map_err(|_| {
            error(
                KeyErrorCategory::Unsafe,
                "protected key-file path is invalid",
            )
        })?;
        let occupant = self.fs.inspect_path(&key_path).map_err(|_| {
            error(
                KeyErrorCategory::Unsafe,
                "protected key-file path could not be inspected",
            )
        })?;
        let file_exists = !occupant.is_vacant();
        let mut file_protected = matches!(occupant, PathOccupant::ProtectedFile { .. });
        let mut format_version = None;
        let mut database_id = None;
        let mut key_slot_id = None;
        let mut database_binding_matches_profile = None;
        let mut kdf_memory_kib = None;
        let mut kdf_passes = None;
        let mut kdf_parallelism = None;
        let mut kdf_parameters_supported = false;
        let mut armor_valid = false;
        let mut warnings = Vec::new();
        if file_exists {
            if let Ok(bytes) = self.fs.read_owner_only_file(&key_path, KEYFILE_MAX_BYTES) {
                match parse_key_file(&bytes) {
                    Ok(parsed) => {
                        armor_valid = true;
                        format_version = Some(parsed.format_version);
                        database_id = Some(parsed.database_id.clone());
                        key_slot_id = Some(parsed.key_slot_id.clone());
                        database_binding_matches_profile = profile
                            .database_id
                            .as_ref()
                            .map(|expected| *expected == parsed.database_id);
                        kdf_memory_kib = Some(parsed.derivation.memory_kib);
                        kdf_passes = Some(parsed.derivation.passes);
                        kdf_parallelism = Some(parsed.derivation.parallelism);
                        kdf_parameters_supported = parsed.derivation.parameters_supported();
                        if !kdf_parameters_supported {
                            warnings.push(
                                "key-file KDF parameters are outside the supported bounds".into(),
                            );
                        }
                    }
                    Err(_) => warnings.push("key-file armor is malformed or unsupported".into()),
                }
            } else {
                file_protected = false;
                warnings.push("key file failed owner-only filesystem validation".into());
            }
        } else {
            warnings.push("key file is missing".into());
        }
        let anchor_file = anchor_path_for(effective_key_file);
        let anchor_path = ProtectedPathBuf::new(&anchor_file)
            .map_err(|_| error(KeyErrorCategory::Unsafe, "revision anchor path is invalid"))?;
        let anchor_occupant = self.fs.inspect_path(&anchor_path).map_err(|_| {
            error(
                KeyErrorCategory::Unsafe,
                "revision anchor path could not be inspected",
            )
        })?;
        let anchor_exists = !anchor_occupant.is_vacant();
        let anchor_protected = matches!(anchor_occupant, PathOccupant::ProtectedFile { .. });
        if !anchor_exists {
            warnings.push("database revision anchor is missing".into());
        } else if !anchor_protected {
            warnings
                .push("database revision anchor failed owner-only filesystem validation".into());
        }
        Ok(KeyStatus {
            profile_id: profile.id,
            key_file: effective_key_file.to_owned(),
            file_exists,
            file_protected,
            format_version,
            database_id,
            key_slot_id,
            database_binding_matches_profile,
            kdf_memory_kib,
            kdf_passes,
            kdf_parallelism,
            kdf_parameters_supported,
            armor_valid,
            anchor_file,
            anchor_exists,
            anchor_protected,
            authentication: "not-run",
            warnings,
        })
    }

    /// Performs full authenticated key-file, binding, database, vault, and
    /// revision-anchor verification.
    pub(crate) fn verify(
        &self,
        request: &KeyContextRequest,
        passphrase: &SecretString,
    ) -> Result<KeyVerification, KeyError> {
        let context = self.open_context(request, passphrase)?;
        Ok(KeyVerification {
            profile_id: context.profile.id,
            database_id: context.database.id,
            key_slot_id: context.opened.key_slot_id,
            format_version: context.opened.format_version,
            file_validated: true,
            passphrase_authenticated: true,
            binding_verified: true,
            database_access_verified: true,
            catalog_verified: true,
            vault_count: context.vaults.len(),
            vaults_verified: true,
            anchor_verified: true,
            database_revision: context.database.revision,
        })
    }

    /// Changes the passphrase protecting the existing owner key material.
    /// This is authenticated rewrapping only: it does not rotate the portable
    /// key, database root key, vault root keys, or previously copied key files.
    #[allow(clippy::too_many_lines)] // Authenticated rewrap, catalog rebinding, commit, and readback stay one fail-closed transaction boundary.
    pub(crate) fn change_passphrase(
        &self,
        request: &KeyContextRequest,
        current_passphrase: &SecretString,
        new_passphrase: &SecretString,
        new_passphrase_confirmation: &SecretString,
    ) -> Result<KeyOperationReceipt, KeyError> {
        validate_new_passphrase(new_passphrase, new_passphrase_confirmation)?;
        let profile = self.resolve_profile(request)?;
        let effective_key_file = request
            .key_file_override
            .as_deref()
            .unwrap_or(&profile.key_file);
        if matches!(profile.storage, ProfileStorage::MongoDb { .. })
            && request
                .key_file_override
                .as_deref()
                .is_some_and(|override_path| override_path != profile.key_file)
        {
            return Err(error(
                KeyErrorCategory::Validation,
                "MongoDB recovery reset must use the profile owner key file because transition locking is profile-key scoped",
            ));
        }
        let _transition_lock =
            self.acquire_database_transition_lock(&profile, effective_key_file)?;
        let context = self.open_context(request, current_passphrase)?;
        if context.opened.format_version != OWNER_FORMAT_VERSION {
            return Err(error(
                KeyErrorCategory::Unsupported,
                "passphrase rewrapping is supported only for version-1 owner key files",
            ));
        }
        let serialized = serialize_key_file(
            self.crypto.as_ref(),
            context.opened.portable_key.expose_secret(),
            &context.opened.database_id,
            &context.opened.key_slot_id,
            new_passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Internal,
                "replacement key-file serialization failed",
            )
        })?;
        open_key_file_rich(
            self.crypto.as_ref(),
            &serialized,
            new_passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Internal,
                "replacement key-file candidate validation failed",
            )
        })?;
        let effective_key_file = request
            .key_file_override
            .as_deref()
            .unwrap_or(&context.profile.key_file);
        let key_path = ProtectedPathBuf::new(effective_key_file).map_err(|_| {
            error(
                KeyErrorCategory::Unsafe,
                "protected key-file path is invalid",
            )
        })?;
        self.fs
            .replace_owner_only_file(&key_path, &serialized)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Unsafe,
                    "protected key-file replacement failed",
                )
            })?;
        let readback = self
            .fs
            .read_owner_only_file(&key_path, KEYFILE_MAX_BYTES)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Unsafe,
                    "replacement key file could not be read back",
                )
            })?;
        open_key_file_rich(
            self.crypto.as_ref(),
            &readback,
            new_passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Internal,
                "replacement key-file verification failed",
            )
        })?;
        let final_request = self.request_with_key_file(request, effective_key_file);
        self.open_context(&final_request, new_passphrase)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Internal,
                    "replacement key file failed final database verification",
                )
            })?;
        Ok(KeyOperationReceipt {
            profile_id: context.profile.id,
            database_id: context.database.id,
            key_slot_id: context.opened.key_slot_id,
            key_file: effective_key_file.to_owned(),
            format_version: OWNER_FORMAT_VERSION,
            verified: true,
            semantics: "passphrase-rewrap-not-key-rotation",
        })
    }

    /// Replaces owner access after master-passphrase loss using an authenticated
    /// database recovery kit. This operation is intentionally **not** described
    /// as a mere rewrap: recovery material cannot reveal the previous portable
    /// owner key, so the service generates a fresh portable owner key and
    /// rotates the database owner slot. The database root key, vault root keys,
    /// encrypted payloads, and recovery slot are unchanged. Prior owner-key
    /// files lose access only because the active owner slot changes; copied
    /// ciphertext snapshots outside the database can never be erased.
    ///
    /// The target key file is the profile key file (or the explicit key-file
    /// override) and is replaced in place after the database mutation commits.
    /// A crash between the database mutation and key/anchor publication is an
    /// explicit ambiguous outcome, never silent success; because the recovery
    /// kit and root key remain unchanged, a later invocation can authenticate
    /// the newer state, advance its recovery anchor monotonically, and rotate
    /// again safely.
    #[allow(clippy::too_many_lines)] // Ordered recovery authentication, mutation, publication, and readback are security-critical.
    pub(crate) fn reset_passphrase_with_recovery(
        &self,
        request: &KeyContextRequest,
        recovery_file: &str,
        recovery_passphrase: &SecretString,
        new_passphrase: &SecretString,
        new_passphrase_confirmation: &SecretString,
    ) -> Result<KeyOperationReceipt, KeyError> {
        validate_new_passphrase(new_passphrase, new_passphrase_confirmation)?;
        if recovery_file.is_empty() || recovery_file.len() > 4096 {
            return Err(error(
                KeyErrorCategory::Validation,
                "recovery kit path is outside bounds",
            ));
        }
        let profile = self.resolve_profile(request)?;
        let effective_key_file = request
            .key_file_override
            .as_deref()
            .unwrap_or(&profile.key_file);
        if self
            .fs
            .canonicalize_for_comparison(std::path::Path::new(recovery_file))
            .ok()
            == self
                .fs
                .canonicalize_for_comparison(std::path::Path::new(effective_key_file))
                .ok()
        {
            return Err(error(
                KeyErrorCategory::Validation,
                "recovery kit and owner key file must be distinct paths",
            ));
        }
        let _transition_lock =
            self.acquire_database_transition_lock(&profile, effective_key_file)?;
        let _reset_lock = self.acquire_lock_path(
            format!("{effective_key_file}.recovery-reset.lock"),
            "recovery-owner-key-reset",
        )?;

        // Validate the target before any database mutation. An existing target
        // must already be a protected version-1 owner key bound to the same
        // database; a missing target may be created because recovery is the
        // disaster-recovery path. Other artifact types are never overwritten.
        let key_path = ProtectedPathBuf::new(effective_key_file).map_err(|_| {
            error(
                KeyErrorCategory::Unsafe,
                "protected key-file path is invalid",
            )
        })?;
        self.fs
            .validate_new_file_destination(&key_path)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Unsafe,
                    "owner key-file destination is not safe",
                )
            })?;
        let initial_occupant = self.fs.inspect_path(&key_path).map_err(|_| {
            error(
                KeyErrorCategory::Unsafe,
                "owner key-file destination could not be inspected",
            )
        })?;
        if !initial_occupant.is_vacant() {
            let existing = self
                .fs
                .read_owner_only_file(&key_path, KEYFILE_MAX_BYTES)
                .map_err(|_| {
                    error(
                        KeyErrorCategory::Unsafe,
                        "existing owner key file failed protected-file validation",
                    )
                })?;
            let parsed = parse_key_file(&existing).map_err(|_| {
                error(
                    KeyErrorCategory::Validation,
                    "existing target is not a valid owner key file",
                )
            })?;
            if parsed.format_version != OWNER_FORMAT_VERSION {
                return Err(error(
                    KeyErrorCategory::Validation,
                    "only a version-1 owner key file may be replaced by recovery reset",
                ));
            }
            if let Some(expected_database) = &profile.database_id
                && parsed.database_id != *expected_database
            {
                return Err(error(
                    KeyErrorCategory::Binding,
                    "existing owner key file is bound to a different database",
                ));
            }
        }

        let recovery_path = ProtectedPathBuf::new(recovery_file)
            .map_err(|_| error(KeyErrorCategory::Unsafe, "recovery kit path is invalid"))?;
        let recovery_bytes = self
            .fs
            .read_owner_only_file(&recovery_path, RECOVERY_KIT_MAX_BYTES)
            .map_err(|read_error| match read_error.kind() {
                ProtectionErrorKind::NotFound => error(
                    KeyErrorCategory::Missing,
                    "recovery kit file does not exist",
                ),
                _ => error(
                    KeyErrorCategory::Unsafe,
                    "recovery kit failed owner-only filesystem validation",
                ),
            })?;
        let (recovery_key, recovery_database_id, recovery_slot_id) = open_recovery_kit(
            self.crypto.as_ref(),
            &recovery_bytes,
            recovery_passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Authentication,
                "recovery kit authentication failed",
            )
        })?;
        if let Some(expected_database) = &profile.database_id
            && recovery_database_id != *expected_database
        {
            return Err(error(
                KeyErrorCategory::Binding,
                "recovery kit is bound to a different database than the selected profile",
            ));
        }

        let mut store = self.open_store(&profile, request)?;
        let database = store
            .read_database(&recovery_database_id)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Storage,
                    "database record could not be read",
                )
            })?
            .ok_or_else(|| {
                error(
                    KeyErrorCategory::Binding,
                    "recovery kit has no matching database record",
                )
            })?;
        let recovery_slot = database
            .recovery_slots
            .iter()
            .find(|slot| slot.id == recovery_slot_id && slot.state == "active")
            .ok_or_else(|| {
                error(
                    KeyErrorCategory::Authentication,
                    "recovery kit does not match an active database recovery slot",
                )
            })?;
        let root_secret = unwrap_root_key(
            self.crypto.as_ref(),
            recovery_key.expose_secret(),
            &recovery_slot.derivation.salt,
            &recovery_slot.derivation.context,
            &recovery_slot.wrapped_database_root,
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Authentication,
                "recovery key failed database root authentication",
            )
        })?;
        if root_secret.len() != KEY_BYTES {
            return Err(error(
                KeyErrorCategory::Internal,
                "database root key has an invalid length",
            ));
        }
        let mut root = [0u8; KEY_BYTES];
        root.copy_from_slice(root_secret.expose_secret());
        let database_root = Zeroizing::new(root);
        verify_recovery_slot(
            self.crypto.as_ref(),
            &database,
            recovery_key.expose_secret(),
            &root_secret,
            &database_root,
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Authentication,
                "recovery slot cryptographic verification failed",
            )
        })?;

        let vaults = store
            .list_vaults(&database.id)
            .map_err(|_| error(KeyErrorCategory::Storage, "vault records could not be read"))?;
        let Some(first_vault) = vaults.first() else {
            return Err(error(
                KeyErrorCategory::Integrity,
                "database has no vault catalog entries",
            ));
        };
        verify_catalog(self.crypto.as_ref(), &database, first_vault, &database_root).map_err(
            |_| {
                error(
                    KeyErrorCategory::Integrity,
                    "database catalog authentication failed",
                )
            },
        )?;
        for vault in &vaults {
            verify_and_open_vault(self.crypto.as_ref(), &database, vault, &database_root).map_err(
                |_| {
                    error(
                        KeyErrorCategory::Integrity,
                        "vault cryptographic verification failed",
                    )
                },
            )?;
        }
        let observed_anchor = observed_anchor_metadata(&database, &vaults).map_err(|_| {
            error(
                KeyErrorCategory::Integrity,
                "database revision state is malformed",
            )
        })?;

        // The recovery-kit anchor is the trusted local monotonicity guard for
        // this recovery authority. Exact equality is normal; a strictly newer
        // authenticated state is accepted and adopted so a crash after a prior
        // committed owner-slot rotation remains recoverable. Rollback, fork,
        // vault regression, malformed authentication tags, and unsafe files fail.
        let recovery_anchor_path =
            ProtectedPathBuf::new(format!("{recovery_file}.database-anchor")).map_err(|_| {
                error(
                    KeyErrorCategory::Unsafe,
                    "recovery revision anchor path is invalid",
                )
            })?;
        let recovery_anchor_bytes = self
            .fs
            .read_owner_only_file(
                &recovery_anchor_path,
                crate::modules::database::documents::REVISION_ANCHOR_MAX_BYTES,
            )
            .map_err(|read_error| match read_error.kind() {
                ProtectionErrorKind::NotFound => error(
                    KeyErrorCategory::Integrity,
                    "recovery revision anchor is missing",
                ),
                _ => error(
                    KeyErrorCategory::Unsafe,
                    "recovery revision anchor failed filesystem validation",
                ),
            })?;
        let trusted_recovery_anchor = verify_anchor_file_against_observed(
            self.crypto.as_ref(),
            &database_root,
            &recovery_anchor_bytes,
            &observed_anchor,
            false,
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Integrity,
                "recovery revision anchor rejected the observed state",
            )
        })?;
        if !same_anchor_metadata(&trusted_recovery_anchor, &observed_anchor) {
            crate::modules::database::anchor::publish_current_anchor(
                self.crypto.as_ref(),
                self.fs.as_ref(),
                recovery_file,
                &database_root,
                &observed_anchor,
            )
            .map_err(|_| {
                error(
                    KeyErrorCategory::Unsafe,
                    "recovery revision anchor advancement failed",
                )
            })?;
        }

        // Build the replacement owner slot and next catalog revision in memory.
        // No filesystem or storage mutation has occurred up to this point.
        let portable_key = self
            .crypto
            .random_bytes(KEY_BYTES)
            .map_err(|_| error(KeyErrorCategory::Internal, "owner key generation failed"))?;
        let id_bytes = self
            .crypto
            .random_bytes(16)
            .map_err(|_| error(KeyErrorCategory::Internal, "owner slot generation failed"))?;
        let mut id_raw = [0u8; 16];
        id_raw.copy_from_slice(id_bytes.expose_secret());
        let new_slot_id = prefixed_uuid4_from_bytes("slot_", &id_raw);
        let next_revision = database
            .revision
            .checked_add(1)
            .filter(|revision| *revision <= MAX_LEGACY_SAFE_REVISION)
            .ok_or_else(|| {
                error(
                    KeyErrorCategory::Integrity,
                    "database revision cannot advance safely",
                )
            })?;
        let owner_slot_digest = metadata_digest(
            self.crypto.as_ref(),
            database_root.as_slice(),
            OWNER_SLOT_METADATA_DIGEST_DOMAIN,
            &json!({
                "databaseId": database.id,
                "slotId": new_slot_id,
                "keyVersion": database.current_key_version,
            }),
            &[],
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Internal,
                "owner-slot metadata construction failed",
            )
        })?;
        let owner_aad = DatabaseAad {
            version: 1,
            database_id: database.id.clone(),
            vault_id: None,
            entity_type: "wrapped-database-root".into(),
            entity_id: new_slot_id.clone(),
            purpose: "database-root".into(),
            schema_version: database.schema_version,
            key_version: database.current_key_version,
            revision: next_revision,
            metadata_digest: owner_slot_digest,
        };
        let mut owner_salt = [0u8; 32];
        self.crypto
            .fill_random(&mut owner_salt)
            .map_err(|_| error(KeyErrorCategory::Internal, "owner slot generation failed"))?;
        let (wrapped_database_root, owner_salt_vec) = wrap_root_key(
            self.crypto.as_ref(),
            portable_key.expose_secret(),
            &owner_salt,
            ROOT_WRAP_CONTEXT,
            database_root.as_slice(),
            owner_aad,
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Internal,
                "replacement owner-slot wrapping failed",
            )
        })?;
        let timestamp = crate::shared::time::format_canonical_timestamp(self.clock.now())
            .ok_or_else(|| error(KeyErrorCategory::Internal, "system time is invalid"))?;
        let new_key_slot = KeySlot {
            slot_version: 1,
            id: new_slot_id.clone(),
            slot_type: "portable-key".into(),
            state: "active".into(),
            key_version: database.current_key_version,
            derivation: SlotDerivation {
                salt: owner_salt_vec,
                context: ROOT_WRAP_CONTEXT.into(),
            },
            wrapped_database_root,
            created_at: timestamp.clone(),
            revoked_at: None,
        };
        let catalog_plaintext = open_envelope(
            self.crypto.as_ref(),
            database_root.as_slice(),
            &database.encrypted_catalog,
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Integrity,
                "database catalog authentication failed",
            )
        })?;
        let recovery_slot_ids = database
            .recovery_slots
            .iter()
            .map(|slot| format!("{}:{}", slot.id, slot.state))
            .collect::<Vec<_>>();
        let next_catalog_digest = metadata_digest(
            self.crypto.as_ref(),
            database_root.as_slice(),
            CATALOG_DIGEST_DOMAIN,
            &json!({
                "databaseId": database.id,
                "revision": next_revision,
                "currentKeyVersion": database.current_key_version,
                "recoverySlotIds": recovery_slot_ids,
            }),
            catalog_plaintext.expose_secret(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Internal,
                "replacement catalog digest construction failed",
            )
        })?;
        let next_catalog_aad = DatabaseAad {
            version: 1,
            database_id: database.id.clone(),
            vault_id: None,
            entity_type: "database-catalog".into(),
            entity_id: database.id.clone(),
            purpose: "catalog".into(),
            schema_version: database.schema_version,
            key_version: database.current_key_version,
            revision: next_revision,
            metadata_digest: next_catalog_digest.clone(),
        };
        let next_encrypted_catalog = seal_envelope(
            self.crypto.as_ref(),
            database_root.as_slice(),
            next_catalog_aad,
            catalog_plaintext.expose_secret(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Internal,
                "replacement catalog encryption failed",
            )
        })?;
        let mut next_database = database.clone();
        next_database.key_slot = new_key_slot;
        next_database.revision = next_revision;
        next_database.encrypted_catalog = next_encrypted_catalog;
        next_database.catalog_metadata_digest = next_catalog_digest;
        next_database.updated_at = timestamp;

        store
            .update_database(&next_database, database.revision)
            .map_err(|store_error| match store_error {
                StoreError::Conflict => error(
                    KeyErrorCategory::Conflict,
                    "database changed while recovery reset was in progress",
                ),
                _ => error(
                    KeyErrorCategory::Ambiguous,
                    "database owner-slot mutation outcome is uncertain; inspect before retrying",
                ),
            })?;

        // After this point the database mutation is committed. Every failure is
        // ambiguous/incomplete rather than a pretend rollback. Read back and
        // authenticate the exact rotated state before publishing local artifacts.
        let committed_database = store
            .read_database(&database.id)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Ambiguous,
                    "rotated database state could not be read back",
                )
            })?
            .ok_or_else(|| {
                error(
                    KeyErrorCategory::Ambiguous,
                    "rotated database state is missing after commit",
                )
            })?;
        if committed_database.revision != next_revision
            || committed_database.key_slot.id != new_slot_id
        {
            return Err(error(
                KeyErrorCategory::Ambiguous,
                "rotated database readback does not match the committed owner slot",
            ));
        }
        let committed_vaults = store.list_vaults(&database.id).map_err(|_| {
            error(
                KeyErrorCategory::Ambiguous,
                "rotated database vaults could not be read back",
            )
        })?;
        let rotated_root = verify_owner_slot(
            self.crypto.as_ref(),
            &committed_database,
            portable_key.expose_secret(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Ambiguous,
                "replacement owner key failed readback authentication",
            )
        })?;
        if !constant_time_eq(rotated_root.expose_secret(), database_root.as_slice()) {
            return Err(error(
                KeyErrorCategory::Ambiguous,
                "replacement owner key unwrapped a different database root",
            ));
        }
        let Some(committed_first_vault) = committed_vaults.first() else {
            return Err(error(
                KeyErrorCategory::Ambiguous,
                "rotated database has no vault catalog entries",
            ));
        };
        verify_catalog(
            self.crypto.as_ref(),
            &committed_database,
            committed_first_vault,
            &database_root,
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Ambiguous,
                "rotated database catalog verification failed",
            )
        })?;
        for vault in &committed_vaults {
            verify_and_open_vault(
                self.crypto.as_ref(),
                &committed_database,
                vault,
                &database_root,
            )
            .map_err(|_| {
                error(
                    KeyErrorCategory::Ambiguous,
                    "rotated database vault verification failed",
                )
            })?;
        }
        let next_observed_anchor = observed_anchor_metadata(&committed_database, &committed_vaults)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Ambiguous,
                    "rotated database revision state is malformed",
                )
            })?;

        // Advance the recovery authority anchor first so a later recovery attempt
        // can authenticate the committed state even if target-key publication fails.
        crate::modules::database::anchor::publish_current_anchor(
            self.crypto.as_ref(),
            self.fs.as_ref(),
            recovery_file,
            &database_root,
            &next_observed_anchor,
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Ambiguous,
                "database rotated but recovery revision-anchor publication failed",
            )
        })?;
        crate::modules::database::anchor::publish_current_anchor(
            self.crypto.as_ref(),
            self.fs.as_ref(),
            effective_key_file,
            &database_root,
            &next_observed_anchor,
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Ambiguous,
                "database rotated but owner revision-anchor publication failed",
            )
        })?;

        let serialized = serialize_key_file(
            self.crypto.as_ref(),
            portable_key.expose_secret(),
            &database.id,
            &new_slot_id,
            new_passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Ambiguous,
                "database rotated but replacement key-file serialization failed",
            )
        })?;
        open_key_file_rich(
            self.crypto.as_ref(),
            &serialized,
            new_passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Ambiguous,
                "database rotated but replacement key-file candidate validation failed",
            )
        })?;
        let current_occupant = self.fs.inspect_path(&key_path).map_err(|_| {
            error(
                KeyErrorCategory::Ambiguous,
                "database rotated but owner key-file destination could not be re-inspected",
            )
        })?;
        let write_result = if current_occupant.is_vacant() {
            self.fs.create_owner_only_file(&key_path, &serialized)
        } else {
            self.fs.replace_owner_only_file(&key_path, &serialized)
        };
        write_result.map_err(|_| {
            error(
                KeyErrorCategory::Ambiguous,
                "database rotated but replacement owner-key publication failed",
            )
        })?;
        let readback = self
            .fs
            .read_owner_only_file(&key_path, KEYFILE_MAX_BYTES)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Ambiguous,
                    "replacement owner key could not be read back",
                )
            })?;
        open_key_file_rich(
            self.crypto.as_ref(),
            &readback,
            new_passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Ambiguous,
                "replacement owner-key readback authentication failed",
            )
        })?;
        let final_request = self.request_with_key_file(request, effective_key_file);
        self.open_context(&final_request, new_passphrase)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Ambiguous,
                    "replacement owner key failed final database verification",
                )
            })?;

        Ok(KeyOperationReceipt {
            profile_id: profile.id,
            database_id: database.id,
            key_slot_id: new_slot_id,
            key_file: effective_key_file.to_owned(),
            format_version: OWNER_FORMAT_VERSION,
            verified: true,
            semantics: "recovery-owner-key-rotation-not-database-root-rotation",
        })
    }

    /// Creates another passphrase-protected copy of the owner key. The copy is
    /// the same authority, not an independently revocable user identity.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)] // Ordered validate/write/verify flow stays explicit for key-copy safety.
    pub(crate) fn copy_protected_key(
        &self,
        request: &KeyContextRequest,
        current_passphrase: &SecretString,
        destination: &str,
        destination_passphrase: &SecretString,
        destination_passphrase_confirmation: &SecretString,
        overwrite: bool,
    ) -> Result<KeyOperationReceipt, KeyError> {
        validate_new_passphrase(destination_passphrase, destination_passphrase_confirmation)?;
        if destination.is_empty() || destination.len() > 4096 {
            return Err(error(
                KeyErrorCategory::Validation,
                "destination key-file path is outside bounds",
            ));
        }
        let profile = self.resolve_profile(request)?;
        let source_key_file = request
            .key_file_override
            .as_deref()
            .unwrap_or(&profile.key_file);
        let _transition_lock = self.acquire_database_transition_lock(&profile, source_key_file)?;
        let _destination_lock = self.acquire_lock_path(
            format!("{destination}.key-copy.lock"),
            "protected-key-copy-destination",
        )?;
        let context = self.open_context(request, current_passphrase)?;
        if context.opened.format_version != OWNER_FORMAT_VERSION {
            return Err(error(
                KeyErrorCategory::Unsupported,
                "only version-1 owner keys may be copied through this operation",
            ));
        }
        let destination_path = ProtectedPathBuf::new(destination).map_err(|_| {
            error(
                KeyErrorCategory::Unsafe,
                "destination key-file path is invalid",
            )
        })?;
        self.fs
            .validate_new_file_destination(&destination_path)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Unsafe,
                    "destination key-file path is not a safe protected destination",
                )
            })?;
        let occupant = self.fs.inspect_path(&destination_path).map_err(|_| {
            error(
                KeyErrorCategory::Unsafe,
                "destination key-file path could not be inspected",
            )
        })?;
        if !occupant.is_vacant() && !overwrite {
            return Err(error(
                KeyErrorCategory::Conflict,
                "destination key file already exists; explicit overwrite is required",
            ));
        }
        if overwrite && !occupant.is_vacant() {
            let existing = self
                .fs
                .read_owner_only_file(&destination_path, KEYFILE_MAX_BYTES)
                .map_err(|_| {
                    error(
                        KeyErrorCategory::Unsafe,
                        "overwrite target failed owner-only filesystem validation",
                    )
                })?;
            let valid_owner_target = parse_key_file(&existing).is_ok_and(|parsed| {
                parsed.format_version == OWNER_FORMAT_VERSION
                    && parsed.database_id == context.database.id
            });
            if !valid_owner_target {
                return Err(error(
                    KeyErrorCategory::Validation,
                    "overwrite target must be a protected owner key file bound to the same database",
                ));
            }
        }
        let serialized = serialize_key_file(
            self.crypto.as_ref(),
            context.opened.portable_key.expose_secret(),
            &context.opened.database_id,
            &context.opened.key_slot_id,
            destination_passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Internal,
                "copied key-file serialization failed",
            )
        })?;
        open_key_file_rich(
            self.crypto.as_ref(),
            &serialized,
            destination_passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Internal,
                "copied key-file candidate validation failed",
            )
        })?;
        if overwrite {
            self.fs
                .replace_owner_only_file(&destination_path, &serialized)
                .map_err(|_| {
                    error(
                        KeyErrorCategory::Unsafe,
                        "destination key-file replacement failed",
                    )
                })?;
        } else {
            self.fs
                .create_owner_only_file(&destination_path, &serialized)
                .map_err(|_| {
                    error(
                        KeyErrorCategory::Unsafe,
                        "destination key-file publication failed",
                    )
                })?;
        }
        let anchor_result = crate::modules::database::anchor::publish_current_anchor(
            self.crypto.as_ref(),
            self.fs.as_ref(),
            destination,
            &context.database_root,
            &context.observed_anchor,
        );
        if anchor_result.is_err() {
            if !overwrite {
                let _ = self.fs.delete_regular_file(&destination_path);
            }
            return Err(error(
                KeyErrorCategory::Unsafe,
                "copy revision-anchor publication failed",
            ));
        }
        let readback = self
            .fs
            .read_owner_only_file(&destination_path, KEYFILE_MAX_BYTES)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Unsafe,
                    "copied key file could not be read back",
                )
            })?;
        open_key_file_rich(
            self.crypto.as_ref(),
            &readback,
            destination_passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Internal,
                "copied key-file verification failed",
            )
        })?;
        let final_request = self.request_with_key_file(request, destination);
        self.open_context(&final_request, destination_passphrase)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Internal,
                    "copied key file failed final database verification",
                )
            })?;
        Ok(KeyOperationReceipt {
            profile_id: context.profile.id,
            database_id: context.database.id,
            key_slot_id: context.opened.key_slot_id,
            key_file: destination.to_owned(),
            format_version: OWNER_FORMAT_VERSION,
            verified: true,
            semantics: "protected-copy-same-database-authority",
        })
    }

    /// Creates a version-2 whole-database local-share key carrying a one-time
    /// authenticated bootstrap snapshot. This is broad database authority, not
    /// fine-grained sharing and not independently revocable once copied.
    #[allow(clippy::too_many_lines)] // Ordered validate/write/verify flow stays explicit for share-key safety.
    pub(crate) fn create_share_key(
        &self,
        request: &KeyContextRequest,
        current_passphrase: &SecretString,
        destination: &str,
        share_passphrase: &SecretString,
        share_passphrase_confirmation: &SecretString,
    ) -> Result<KeyOperationReceipt, KeyError> {
        validate_new_passphrase(share_passphrase, share_passphrase_confirmation)?;
        if destination.is_empty() || destination.len() > 4096 {
            return Err(error(
                KeyErrorCategory::Validation,
                "share-key destination path is outside bounds",
            ));
        }
        let profile = self.resolve_profile(request)?;
        let source_key_file = request
            .key_file_override
            .as_deref()
            .unwrap_or(&profile.key_file);
        let _transition_lock = self.acquire_database_transition_lock(&profile, source_key_file)?;
        let _destination_lock = self.acquire_lock_path(
            format!("{destination}.share-key.lock"),
            "share-key-destination",
        )?;
        let context = self.open_context(request, current_passphrase)?;
        if context.opened.format_version != OWNER_FORMAT_VERSION {
            return Err(error(
                KeyErrorCategory::Unsupported,
                "share keys must be created from a version-1 owner key",
            ));
        }
        let bootstrap =
            bootstrap_anchor_metadata(&context.database, &context.vaults).map_err(|_| {
                error(
                    KeyErrorCategory::Integrity,
                    "database bootstrap anchor construction failed",
                )
            })?;
        let logical = logical_anchor_from_bootstrap(&bootstrap).map_err(|_| {
            error(
                KeyErrorCategory::Integrity,
                "database bootstrap anchor construction failed",
            )
        })?;
        if !same_anchor_metadata(&logical, &context.observed_anchor) {
            return Err(error(
                KeyErrorCategory::Integrity,
                "database bootstrap anchor does not match observed state",
            ));
        }
        let destination_path = ProtectedPathBuf::new(destination).map_err(|_| {
            error(
                KeyErrorCategory::Unsafe,
                "share-key destination path is invalid",
            )
        })?;
        self.fs
            .validate_new_file_destination(&destination_path)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Unsafe,
                    "share-key destination is not a safe protected destination",
                )
            })?;
        if !self
            .fs
            .inspect_path(&destination_path)
            .map_err(|_| {
                error(
                    KeyErrorCategory::Unsafe,
                    "share-key destination could not be inspected",
                )
            })?
            .is_vacant()
        {
            return Err(error(
                KeyErrorCategory::Conflict,
                "share-key destination already exists",
            ));
        }
        let serialized = serialize_local_share_key_file(
            self.crypto.as_ref(),
            context.opened.portable_key.expose_secret(),
            &context.opened.database_id,
            &context.opened.key_slot_id,
            share_passphrase.expose_secret().as_bytes(),
            Some(&bootstrap),
        )
        .map_err(|_| error(KeyErrorCategory::Internal, "share-key serialization failed"))?;
        open_key_file_rich(
            self.crypto.as_ref(),
            &serialized,
            share_passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| {
            error(
                KeyErrorCategory::Internal,
                "share-key candidate validation failed",
            )
        })?;
        self.fs
            .create_owner_only_file(&destination_path, &serialized)
            .map_err(|_| error(KeyErrorCategory::Unsafe, "share-key publication failed"))?;
        let readback = self
            .fs
            .read_owner_only_file(&destination_path, KEYFILE_MAX_BYTES)
            .map_err(|_| error(KeyErrorCategory::Unsafe, "share key could not be read back"))?;
        let opened = open_key_file_rich(
            self.crypto.as_ref(),
            &readback,
            share_passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| error(KeyErrorCategory::Internal, "share-key verification failed"))?;
        let valid_payload = matches!(
            &opened.payload_kind,
            KeyFilePayloadKind::LocalShare { bootstrap: Some(anchor) }
                if same_anchor_metadata(
                    &logical_anchor_from_bootstrap(anchor)
                        .map_err(|_| error(KeyErrorCategory::Internal, "share-key bootstrap validation failed"))?,
                    &context.observed_anchor,
                )
        );
        if !valid_payload || opened.format_version != LOCAL_SHARE_FORMAT_VERSION {
            return Err(error(
                KeyErrorCategory::Internal,
                "share-key bootstrap validation failed",
            ));
        }
        Ok(KeyOperationReceipt {
            profile_id: context.profile.id,
            database_id: context.database.id,
            key_slot_id: context.opened.key_slot_id,
            key_file: destination.to_owned(),
            format_version: LOCAL_SHARE_FORMAT_VERSION,
            verified: true,
            semantics: "whole-database-share-key-one-time-bootstrap",
        })
    }

    /// Serializes a current authenticated anchor. This narrow helper exists
    /// for service tests and future anchored mutation integration; it does not
    /// publish anything by itself.
    #[allow(dead_code)]
    pub(crate) fn debug_clock_timestamp(&self) -> Option<String> {
        crate::shared::time::format_canonical_timestamp(self.clock.now())
    }
}

fn validate_new_passphrase(
    passphrase: &SecretString,
    confirmation: &SecretString,
) -> Result<(), KeyError> {
    let bytes = passphrase.expose_secret().as_bytes();
    if !(8..=1_048_576).contains(&bytes.len()) {
        return Err(error(
            KeyErrorCategory::Validation,
            "new authentication passphrases must contain at least 8 bytes and at most 1 MiB",
        ));
    }
    if passphrase.expose_secret().contains(['\r', '\n', '\0']) {
        return Err(error(
            KeyErrorCategory::Validation,
            "new authentication passphrases must be a single line without NUL or line-break characters",
        ));
    }
    if !constant_time_eq(bytes, confirmation.expose_secret().as_bytes()) {
        return Err(error(
            KeyErrorCategory::Validation,
            "new passphrase confirmation does not match",
        ));
    }
    Ok(())
}

fn anchor_path_for(key_file: &str) -> String {
    format!("{key_file}.database-anchor")
}

impl crate::core::contracts::FeatureService for KeyService {
    /// The generic secret-free command boundary is intentionally not a key
    /// operation surface. CLI/TUI/desktop adapters must use the typed methods
    /// so passphrases never appear in argv-like invocation metadata.
    fn execute(
        &self,
        invocation: &crate::core::contracts::CommandInvocation,
        _context: &crate::core::context::AppContext,
    ) -> Result<crate::core::contracts::CommandOutcome, crate::core::errors::AppError> {
        Err(crate::core::errors::AppError::unimplemented_command(
            invocation.path(),
        ))
    }
}
