//! Owned datastore-profile application service.
//!
//! The service owns profile-registry lifecycle and non-secret routing rules.
//! It never persists MongoDB URIs, passphrases, key material, or decrypted
//! database content. Secret-bearing validation is performed only in memory
//! through the composed cryptography/storage ports.

use std::sync::Arc;

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome, FeatureService};
use crate::core::errors::AppError;
use crate::core::types::time::Clock;
use crate::modules::database::keyfile::{KEYFILE_MAX_BYTES, open_key_file};
use crate::modules::database::store::DatabaseStoreFactoryPort;
use crate::modules::onboarding::application::OnboardingService;
use crate::modules::onboarding::service::{
    InitializationRequest, NeverCancelled, validate_identifier, validate_mongo_name,
};
use crate::modules::profile::access::{read_registry, registry_path, resolve_profile};
use crate::modules::profile::registry::{
    ProfileEntry, ProfileRegistry, ProfileStorage, registry_to_bytes,
};
use crate::security::crypto::CryptoPrimitives;
use crate::security::protection::{
    LockPort, PathOccupant, ProtectedFileSystemPort, ProtectionErrorKind,
};
use crate::security::secrets::SecretString;
use crate::shared::paths::ProtectedPathBuf;

/// Stable profile failure category for interface mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProfileErrorCategory {
    Validation,
    Missing,
    Conflict,
    Ambiguous,
    Unsafe,
    Authentication,
    Connection,
    Unsupported,
    Internal,
}

/// Typed profile service failure. Messages are operator-safe and contain no
/// secret values.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub(crate) struct ProfileError {
    pub(crate) category: ProfileErrorCategory,
    pub(crate) message: String,
}

impl ProfileError {
    fn new(category: ProfileErrorCategory, message: impl Into<String>) -> Self {
        Self {
            category,
            message: message.into(),
        }
    }
}

fn validation(message: impl Into<String>) -> ProfileError {
    ProfileError::new(ProfileErrorCategory::Validation, message)
}

fn map_protection(error: &crate::security::protection::ProtectionError) -> ProfileError {
    let category = match error.kind() {
        ProtectionErrorKind::NotFound | ProtectionErrorKind::InvalidPath => {
            ProfileErrorCategory::Validation
        }
        ProtectionErrorKind::Exists | ProtectionErrorKind::Busy => ProfileErrorCategory::Conflict,
        ProtectionErrorKind::Unsafe => ProfileErrorCategory::Unsafe,
        ProtectionErrorKind::OperationFailed => ProfileErrorCategory::Internal,
    };
    ProfileError::new(category, error.message())
}

/// Non-secret storage routing supplied for a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProfileStorageInput {
    File {
        data_file: String,
    },
    MongoDb {
        database: String,
        database_collection: String,
        vault_collection: String,
        allow_insecure_transport: bool,
    },
}

impl ProfileStorageInput {
    fn registry_storage(&self) -> ProfileStorage {
        match self {
            Self::File { data_file } => ProfileStorage::File {
                data_file: data_file.clone(),
            },
            Self::MongoDb {
                database,
                database_collection,
                vault_collection,
                ..
            } => ProfileStorage::MongoDb {
                database: database.clone(),
                database_collection: database_collection.clone(),
                vault_collection: vault_collection.clone(),
            },
        }
    }
}

/// Registration of an already initialized database.
#[derive(Debug)]
pub(crate) struct RegisterProfileRequest {
    pub(crate) profile_id: String,
    pub(crate) storage: ProfileStorageInput,
    pub(crate) key_file: String,
    pub(crate) passphrase: SecretString,
    pub(crate) mongo_uri: Option<SecretString>,
    pub(crate) config_dir: Option<String>,
    pub(crate) select: bool,
}

/// Secret-free profile summary exposed to interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProfileSummary {
    pub(crate) id: String,
    pub(crate) key_file: String,
    pub(crate) storage: ProfileStorage,
    pub(crate) database_id: Option<String>,
    pub(crate) default_vault_id: Option<String>,
    pub(crate) current: bool,
    pub(crate) key_file_present: bool,
    pub(crate) storage_present: bool,
}

impl ProfileSummary {
    fn from_entry(
        fs: &dyn ProtectedFileSystemPort,
        entry: &ProfileEntry,
        current: Option<&str>,
    ) -> Self {
        let key_file_present = ProtectedPathBuf::new(&entry.key_file)
            .ok()
            .and_then(|path| fs.inspect_path(&path).ok())
            .is_some_and(|occupant| matches!(occupant, PathOccupant::ProtectedFile { .. }));
        let storage_present = match &entry.storage {
            ProfileStorage::File { data_file } => ProtectedPathBuf::new(data_file)
                .ok()
                .and_then(|path| fs.inspect_path(&path).ok())
                .is_some_and(|occupant| {
                    matches!(
                        occupant,
                        PathOccupant::ProtectedFile { .. } | PathOccupant::ExposedFile { .. }
                    )
                }),
            ProfileStorage::MongoDb { .. } => true,
        };
        Self {
            id: entry.id.clone(),
            key_file: entry.key_file.clone(),
            storage: entry.storage.clone(),
            database_id: entry.database_id.clone(),
            default_vault_id: entry.default_vault_id.clone(),
            current: current == Some(entry.id.as_str()),
            key_file_present,
            storage_present,
        }
    }
}

/// Result of selecting one profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProfileSelection {
    pub(crate) profile_id: String,
    pub(crate) previous: Option<String>,
}

/// Shared profile application service consumed by CLI, TUI, and desktop IPC.
pub(crate) struct ProfileService {
    crypto: Arc<dyn CryptoPrimitives>,
    fs: Arc<dyn ProtectedFileSystemPort>,
    locking: Arc<dyn LockPort>,
    stores: Arc<dyn DatabaseStoreFactoryPort>,
    onboarding: Arc<OnboardingService>,
    clock: Arc<dyn Clock>,
}

impl ProfileService {
    /// Constructs the service from explicitly composed inward ports.
    pub(crate) fn new(
        crypto: Arc<dyn CryptoPrimitives>,
        fs: Arc<dyn ProtectedFileSystemPort>,
        locking: Arc<dyn LockPort>,
        stores: Arc<dyn DatabaseStoreFactoryPort>,
        onboarding: Arc<OnboardingService>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            crypto,
            fs,
            locking,
            stores,
            onboarding,
            clock,
        }
    }

    #[allow(clippy::unused_self)] // Service-method shape keeps registry access behind one boundary.
    fn registry_path(&self, config_dir: Option<&str>) -> Result<ProtectedPathBuf, ProfileError> {
        registry_path(config_dir).map_err(|_| validation("profile configuration path is invalid"))
    }

    fn read_registry(
        &self,
        config_dir: Option<&str>,
    ) -> Result<(ProtectedPathBuf, ProfileRegistry), ProfileError> {
        let path = self.registry_path(config_dir)?;
        let registry = read_registry(self.fs.as_ref(), &path).map_err(|_| {
            ProfileError::new(
                ProfileErrorCategory::Unsafe,
                "profile registry is malformed or unsafe",
            )
        })?;
        Ok((path, registry))
    }

    fn registry_lock_path(path: &ProtectedPathBuf) -> Result<ProtectedPathBuf, ProfileError> {
        ProtectedPathBuf::new(format!("{}.lock", path.as_path().display()))
            .map_err(|_| validation("profile registry lock path is invalid"))
    }

    /// Atomically mutates the registry under a cross-process lock. The file is
    /// replaced only after the complete canonical document is serialized.
    fn mutate_registry<T>(
        &self,
        config_dir: Option<&str>,
        operation: &str,
        mutate: impl FnOnce(&mut ProfileRegistry) -> Result<T, ProfileError>,
    ) -> Result<T, ProfileError> {
        let (path, _) = self.read_registry(config_dir)?;
        if let Some(parent) = path.as_path().parent()
            && let Ok(directory) = ProtectedPathBuf::new(parent)
        {
            self.fs
                .ensure_owner_only_directory(&directory)
                .map_err(|_| {
                    ProfileError::new(
                        ProfileErrorCategory::Unsafe,
                        "profile configuration directory is unsafe",
                    )
                })?;
        }
        let lock_path = Self::registry_lock_path(&path)?;
        let metadata = format!(
            "{{\"ownerPid\":{},\"purpose\":\"profile-registry-{operation}\"}}\n",
            std::process::id()
        );
        let _guard = self
            .locking
            .try_acquire(&lock_path, metadata.as_bytes())
            .map_err(|_| {
                ProfileError::new(
                    ProfileErrorCategory::Conflict,
                    "another profile-registry operation is in progress",
                )
            })?;
        let mut registry = read_registry(self.fs.as_ref(), &path).map_err(|_| {
            ProfileError::new(
                ProfileErrorCategory::Unsafe,
                "profile registry is malformed or unsafe",
            )
        })?;
        let result = mutate(&mut registry)?;
        let bytes = registry_to_bytes(&registry);
        match self.fs.inspect_path(&path) {
            Ok(PathOccupant::Vacant) => self
                .fs
                .create_owner_only_file(&path, &bytes)
                .map_err(|error| map_protection(&error))?,
            Ok(PathOccupant::ProtectedFile { .. }) => self
                .fs
                .replace_owner_only_file(&path, &bytes)
                .map_err(|error| map_protection(&error))?,
            Ok(_) => {
                return Err(ProfileError::new(
                    ProfileErrorCategory::Unsafe,
                    "profile registry path is unsafe",
                ));
            }
            Err(error) => return Err(map_protection(&error)),
        }
        Ok(result)
    }

    /// Lists all registered profiles in stable registry order.
    pub(crate) fn list(
        &self,
        config_dir: Option<&str>,
    ) -> Result<Vec<ProfileSummary>, ProfileError> {
        let (_, registry) = self.read_registry(config_dir)?;
        Ok(registry
            .profiles
            .iter()
            .map(|entry| {
                ProfileSummary::from_entry(self.fs.as_ref(), entry, registry.current.as_deref())
            })
            .collect())
    }

    /// Resolves and describes the explicit or current profile.
    pub(crate) fn status(
        &self,
        config_dir: Option<&str>,
        profile_id: Option<&str>,
    ) -> Result<ProfileSummary, ProfileError> {
        let (_, registry) = self.read_registry(config_dir)?;
        let entry = resolve_profile(&registry, profile_id).map_err(|error| match error {
            crate::modules::profile::access::ProfileAccessError::MissingProfile => {
                ProfileError::new(ProfileErrorCategory::Missing, "profile does not exist")
            }
            crate::modules::profile::access::ProfileAccessError::AmbiguousProfile => {
                ProfileError::new(
                    ProfileErrorCategory::Ambiguous,
                    "profile selection is ambiguous; pass an explicit profile id",
                )
            }
            _ => ProfileError::new(
                ProfileErrorCategory::Unsafe,
                "profile registry is malformed or unsafe",
            ),
        })?;
        Ok(ProfileSummary::from_entry(
            self.fs.as_ref(),
            entry,
            registry.current.as_deref(),
        ))
    }

    /// Validates a profile id using the same vocabulary as initialization.
    fn validate_profile_id(profile_id: &str) -> Result<(), ProfileError> {
        validate_identifier(profile_id, "profile id").map_err(|error| validation(error.message))?;
        if profile_id.len() > 64 {
            return Err(validation("profile id must be at most 64 characters"));
        }
        Ok(())
    }

    fn validate_storage(
        &self,
        storage: &ProfileStorageInput,
        mongo_uri: Option<&SecretString>,
    ) -> Result<(), ProfileError> {
        match storage {
            ProfileStorageInput::File { data_file } => {
                if data_file.trim().is_empty() || data_file.chars().any(char::is_control) {
                    return Err(validation("database file path is invalid"));
                }
                ProtectedPathBuf::new(data_file)
                    .map_err(|_| validation("database file path is invalid"))?;
            }
            ProfileStorageInput::MongoDb {
                database,
                database_collection,
                vault_collection,
                allow_insecure_transport,
            } => {
                validate_mongo_name(database, "database name", 63)
                    .map_err(|error| validation(error.message))?;
                validate_mongo_name(database_collection, "database collection", 64)
                    .map_err(|error| validation(error.message))?;
                validate_mongo_name(vault_collection, "vault collection", 64)
                    .map_err(|error| validation(error.message))?;
                if database_collection == vault_collection {
                    return Err(validation("database and vault collections must differ"));
                }
                let Some(uri) = mongo_uri else {
                    return Err(validation(
                        "MongoDB profile operations require a per-operation connection URI",
                    ));
                };
                self.stores
                    .validate_mongo_transport(uri.expose_secret(), *allow_insecure_transport)
                    .map_err(|_| {
                        ProfileError::new(
                            ProfileErrorCategory::Connection,
                            "MongoDB connection string is invalid or uses insecure remote transport without explicit opt-in",
                        )
                    })?;
            }
        }
        Ok(())
    }

    /// Initializes a brand-new database and profile using the complete shared
    /// onboarding engine. No initialization step is duplicated here.
    #[allow(clippy::needless_pass_by_value)] // Ownership transfers secret-bearing initialization input into this service scope.
    pub(crate) fn create_initialized(
        &self,
        request: InitializationRequest,
    ) -> Result<crate::modules::onboarding::service::InitializationReceipt, ProfileError> {
        self.onboarding
            .engine()
            .onboarding_initialize_additional_profile(&request, &NeverCancelled, None)
            .map_err(|error| {
                let category = match error.category {
                    crate::modules::onboarding::service::FailureCategory::Validation => {
                        ProfileErrorCategory::Validation
                    }
                    crate::modules::onboarding::service::FailureCategory::ExistingInstallation
                    | crate::modules::onboarding::service::FailureCategory::Conflict => {
                        ProfileErrorCategory::Conflict
                    }
                    crate::modules::onboarding::service::FailureCategory::UnsafeDestination => {
                        ProfileErrorCategory::Unsafe
                    }
                    crate::modules::onboarding::service::FailureCategory::Connection => {
                        ProfileErrorCategory::Connection
                    }
                    crate::modules::onboarding::service::FailureCategory::UnsupportedStorage => {
                        ProfileErrorCategory::Unsupported
                    }
                    crate::modules::onboarding::service::FailureCategory::Authentication => {
                        ProfileErrorCategory::Authentication
                    }
                    _ => ProfileErrorCategory::Internal,
                };
                ProfileError::new(category, error.message)
            })
    }

    /// Registers a profile for an already initialized database after proving
    /// the supplied passphrase opens the owner key file and that the key-file
    /// database identity matches the database read from storage.
    #[allow(clippy::needless_pass_by_value)] // Ownership transfers secret-bearing registration input into this service scope.
    pub(crate) fn register_existing(
        &self,
        request: RegisterProfileRequest,
    ) -> Result<ProfileSummary, ProfileError> {
        Self::validate_profile_id(&request.profile_id)?;
        self.validate_storage(&request.storage, request.mongo_uri.as_ref())?;
        let key_path = ProtectedPathBuf::new(&request.key_file)
            .map_err(|_| validation("key file path is invalid"))?;
        let key_bytes = self
            .fs
            .read_owner_only_file(&key_path, KEYFILE_MAX_BYTES)
            .map_err(|error| map_protection(&error))?;
        let (_portable_key, database_id, key_slot_id) = open_key_file(
            self.crypto.as_ref(),
            &key_bytes,
            request.passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| {
            ProfileError::new(
                ProfileErrorCategory::Authentication,
                "key file passphrase or binding is invalid",
            )
        })?;
        let mut store = self.open_store(&request.storage, request.mongo_uri.as_ref())?;
        let database = store
            .read_database(&database_id)
            .map_err(|_| {
                ProfileError::new(
                    ProfileErrorCategory::Connection,
                    "database could not be read",
                )
            })?
            .ok_or_else(|| {
                ProfileError::new(
                    ProfileErrorCategory::Missing,
                    "key file is not bound to a database present in the selected storage",
                )
            })?;
        if database.key_slot.id != key_slot_id {
            return Err(ProfileError::new(
                ProfileErrorCategory::Authentication,
                "owner key slot does not match the database",
            ));
        }
        let entry = ProfileEntry {
            id: request.profile_id.clone(),
            key_file: request.key_file.clone(),
            storage: request.storage.registry_storage(),
            database_id: Some(database_id),
            default_vault_id: None,
        };
        let config_dir = request.config_dir.as_deref();
        let select = request.select;
        self.mutate_registry(config_dir, "register", move |registry| {
            if registry
                .profiles
                .iter()
                .any(|profile| profile.id == entry.id)
            {
                return Err(ProfileError::new(
                    ProfileErrorCategory::Conflict,
                    "profile id is already registered",
                ));
            }
            registry.profiles.push(entry.clone());
            if select || registry.current.is_none() {
                registry.current = Some(entry.id.clone());
            }
            Ok(())
        })?;
        self.status(config_dir, Some(&request.profile_id))
    }

    fn open_store<'a>(
        &'a self,
        storage: &ProfileStorageInput,
        mongo_uri: Option<&'a SecretString>,
    ) -> Result<Box<dyn crate::modules::database::store::DatabaseStorePort + 'a>, ProfileError>
    {
        match storage {
            ProfileStorageInput::File { data_file } => {
                let path = ProtectedPathBuf::new(data_file)
                    .map_err(|_| validation("database file path is invalid"))?;
                Ok(self.stores.file_store(self.fs.as_ref(), path))
            }
            ProfileStorageInput::MongoDb {
                database,
                database_collection,
                vault_collection,
                allow_insecure_transport,
            } => {
                let uri = mongo_uri.ok_or_else(|| {
                    validation("MongoDB profile operations require a per-operation connection URI")
                })?;
                self.stores
                    .mongo_store(
                        uri.expose_secret(),
                        database,
                        database_collection,
                        vault_collection,
                        *allow_insecure_transport,
                    )
                    .map_err(|error| {
                        ProfileError::new(
                            match error {
                                crate::modules::database::store::StoreError::Authentication => {
                                    ProfileErrorCategory::Authentication
                                }
                                crate::modules::database::store::StoreError::Unsupported => {
                                    ProfileErrorCategory::Unsupported
                                }
                                _ => ProfileErrorCategory::Connection,
                            },
                            "MongoDB connection failed",
                        )
                    })
            }
        }
    }

    /// Selects the current non-secret profile routing entry.
    pub(crate) fn select(
        &self,
        config_dir: Option<&str>,
        profile_id: &str,
    ) -> Result<ProfileSelection, ProfileError> {
        Self::validate_profile_id(profile_id)?;
        self.mutate_registry(config_dir, "select", |registry| {
            if !registry
                .profiles
                .iter()
                .any(|profile| profile.id == profile_id)
            {
                return Err(ProfileError::new(
                    ProfileErrorCategory::Missing,
                    "profile does not exist",
                ));
            }
            let previous = registry.current.clone();
            registry.current = Some(profile_id.to_owned());
            Ok(ProfileSelection {
                profile_id: profile_id.to_owned(),
                previous,
            })
        })
    }

    /// Renames a profile id without changing the underlying database routing
    /// or identity binding.
    #[allow(dead_code)]
    pub(crate) fn rename(
        &self,
        config_dir: Option<&str>,
        profile_id: &str,
        new_profile_id: &str,
    ) -> Result<(), ProfileError> {
        Self::validate_profile_id(profile_id)?;
        Self::validate_profile_id(new_profile_id)?;
        self.mutate_registry(config_dir, "rename", |registry| {
            if registry
                .profiles
                .iter()
                .any(|profile| profile.id == new_profile_id)
            {
                return Err(ProfileError::new(
                    ProfileErrorCategory::Conflict,
                    "new profile id is already registered",
                ));
            }
            let index = registry
                .profiles
                .iter()
                .position(|profile| profile.id == profile_id)
                .ok_or_else(|| {
                    ProfileError::new(ProfileErrorCategory::Missing, "profile does not exist")
                })?;
            new_profile_id.clone_into(&mut registry.profiles[index].id);
            if registry.current.as_deref() == Some(profile_id) {
                registry.current = Some(new_profile_id.to_owned());
            }
            Ok(())
        })
    }

    /// Updates non-secret routing metadata for an existing profile. Database
    /// identity and default vault binding are intentionally immutable here.
    #[allow(dead_code, clippy::needless_pass_by_value)] // Owned patches move exactly once into registry mutation.
    pub(crate) fn update_routing(
        &self,
        config_dir: Option<&str>,
        profile_id: &str,
        key_file: Option<String>,
        storage: Option<ProfileStorageInput>,
    ) -> Result<(), ProfileError> {
        if key_file.is_none() && storage.is_none() {
            return Err(validation(
                "at least one profile routing update is required",
            ));
        }
        // Validation cannot authenticate MongoDB without a URI; structural
        // collection validation still runs here and connection validation is
        // performed by status/test operations with the operator's URI.
        if let Some(ProfileStorageInput::MongoDb {
            database,
            database_collection,
            vault_collection,
            ..
        }) = &storage
        {
            validate_mongo_name(database, "database name", 63)
                .map_err(|error| validation(error.message))?;
            validate_mongo_name(database_collection, "database collection", 64)
                .map_err(|error| validation(error.message))?;
            validate_mongo_name(vault_collection, "vault collection", 64)
                .map_err(|error| validation(error.message))?;
            if database_collection == vault_collection {
                return Err(validation("database and vault collections must differ"));
            }
        }
        if let Some(key_file) = &key_file {
            ProtectedPathBuf::new(key_file).map_err(|_| validation("key file path is invalid"))?;
        }
        self.mutate_registry(config_dir, "update", |registry| {
            let index = registry
                .profiles
                .iter()
                .position(|profile| profile.id == profile_id)
                .ok_or_else(|| {
                    ProfileError::new(ProfileErrorCategory::Missing, "profile does not exist")
                })?;
            if let Some(key_file) = &key_file {
                registry.profiles[index].key_file.clone_from(key_file);
            }
            if let Some(storage) = &storage {
                registry.profiles[index].storage = storage.registry_storage();
            }
            Ok(())
        })
    }

    /// Removes a registry entry while preserving the underlying encrypted
    /// database, owner key file, recovery kit, anchors, and all vault data.
    pub(crate) fn remove(
        &self,
        config_dir: Option<&str>,
        profile_id: &str,
    ) -> Result<(), ProfileError> {
        self.mutate_registry(config_dir, "remove", |registry| {
            let index = registry
                .profiles
                .iter()
                .position(|profile| profile.id == profile_id)
                .ok_or_else(|| {
                    ProfileError::new(ProfileErrorCategory::Missing, "profile does not exist")
                })?;
            registry.profiles.remove(index);
            if registry.current.as_deref() == Some(profile_id) {
                registry.current = None;
            }
            Ok(())
        })
    }

    /// Tests non-secret storage reachability. MongoDB URIs remain per-operation
    /// secrets and are never copied into the profile registry.
    #[allow(dead_code)]
    pub(crate) fn test_connection(
        &self,
        config_dir: Option<&str>,
        profile_id: Option<&str>,
        mongo_uri: Option<&SecretString>,
        allow_insecure_transport: bool,
    ) -> Result<crate::modules::database::store::StoreProbe, ProfileError> {
        let profile = self.status(config_dir, profile_id)?;
        match &profile.storage {
            ProfileStorage::File { data_file } => {
                let path = ProtectedPathBuf::new(data_file)
                    .map_err(|_| validation("database file path is invalid"))?;
                let mut store = self.stores.file_store(self.fs.as_ref(), path);
                let database_id = profile.database_id.clone().ok_or_else(|| {
                    ProfileError::new(
                        ProfileErrorCategory::Validation,
                        "profile does not carry a database identity binding",
                    )
                })?;
                match store.read_database(&database_id) {
                    Ok(Some(_)) => Ok(crate::modules::database::store::StoreProbe {
                        ok: true,
                        transaction_capable: true,
                        detail: "local encrypted database is readable".into(),
                    }),
                    Ok(None) => Ok(crate::modules::database::store::StoreProbe {
                        ok: false,
                        transaction_capable: false,
                        detail: "database identity is absent from local encrypted storage".into(),
                    }),
                    Err(_) => Ok(crate::modules::database::store::StoreProbe {
                        ok: false,
                        transaction_capable: false,
                        detail: "local encrypted database is unreadable or malformed".into(),
                    }),
                }
            }
            ProfileStorage::MongoDb { .. } => {
                let uri = mongo_uri.ok_or_else(|| {
                    validation("MongoDB connection tests require a per-operation connection URI")
                })?;
                Ok(self
                    .stores
                    .probe_mongo(uri.expose_secret(), allow_insecure_transport))
            }
        }
    }

    /// Current monotonic timestamp. Included in the service boundary so audit
    /// and future registry metadata share one injected clock.
    #[allow(dead_code)]
    pub(crate) fn now_unix_millis(&self) -> u64 {
        crate::core::types::time::Timestamp::new(self.clock.now()).unix_millis()
    }

    /// Executes one authorized feature operation. Typed interfaces call the
    /// narrow methods above; this generic boundary remains fail-closed because
    /// the generic invocation contract is secret-free and insufficiently typed.
    #[allow(clippy::unused_self)] // Fail-closed generic boundary mirrors every feature service.
    pub(crate) fn execute_operation(
        &self,
        invocation: &CommandInvocation,
        context: &AppContext,
    ) -> Result<CommandOutcome, AppError> {
        let _ = (invocation, context);
        Err(AppError::internal(
            "profile operations require the typed profile service boundary",
        ))
    }
}

impl FeatureService for ProfileService {
    fn execute(
        &self,
        invocation: &CommandInvocation,
        context: &AppContext,
    ) -> Result<CommandOutcome, AppError> {
        self.execute_operation(invocation, context)
    }
}
