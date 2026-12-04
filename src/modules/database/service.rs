//! Owned encrypted-database administration service.
//!
//! This service performs structural, non-secret database inspection and
//! connectivity checks. It never receives or exposes plaintext vault payloads;
//! authenticated cryptographic verification remains routed through credential
//! and vault services.

use std::sync::Arc;

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome, FeatureService};
use crate::core::errors::AppError;
use crate::modules::database::store::DatabaseStoreFactoryPort;
use crate::modules::profile::access::{read_registry, registry_path, resolve_profile};
use crate::modules::profile::registry::{ProfileEntry, ProfileStorage};
use crate::security::protection::{PathOccupant, ProtectedFileSystemPort};
use crate::security::secrets::SecretString;
use crate::shared::paths::ProtectedPathBuf;

/// Stable database-service failure category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum DatabaseErrorCategory {
    Validation,
    Missing,
    Ambiguous,
    Unsafe,
    Connection,
    Unsupported,
    Internal,
}

/// Typed database service failure with secret-free detail.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub(crate) struct DatabaseError {
    pub(crate) category: DatabaseErrorCategory,
    pub(crate) message: String,
}

impl DatabaseError {
    fn new(category: DatabaseErrorCategory, message: impl Into<String>) -> Self {
        Self {
            category,
            message: message.into(),
        }
    }
}

fn validation(message: impl Into<String>) -> DatabaseError {
    DatabaseError::new(DatabaseErrorCategory::Validation, message)
}

/// Secret-free structural database status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DatabaseStatus {
    pub(crate) profile_id: String,
    pub(crate) backend: String,
    pub(crate) database_id: Option<String>,
    pub(crate) default_vault_id: Option<String>,
    pub(crate) storage_location: String,
    pub(crate) storage_present: bool,
    pub(crate) database_present: bool,
    pub(crate) database_revision: Option<u64>,
    pub(crate) vault_count: Option<usize>,
    pub(crate) malformed: bool,
    pub(crate) detail: String,
}

/// Connectivity/transaction-capability result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DatabaseConnectionStatus {
    pub(crate) ok: bool,
    pub(crate) transaction_capable: bool,
    pub(crate) detail: String,
}

/// Shared database administration service consumed by all interfaces.
pub(crate) struct DatabaseService {
    fs: Arc<dyn ProtectedFileSystemPort>,
    stores: Arc<dyn DatabaseStoreFactoryPort>,
}

impl DatabaseService {
    /// Constructs the service from explicitly composed inward ports.
    pub(crate) fn new(
        fs: Arc<dyn ProtectedFileSystemPort>,
        stores: Arc<dyn DatabaseStoreFactoryPort>,
    ) -> Self {
        Self { fs, stores }
    }

    fn resolve_profile(
        &self,
        config_dir: Option<&str>,
        profile_id: Option<&str>,
    ) -> Result<ProfileEntry, DatabaseError> {
        let path = registry_path(config_dir)
            .map_err(|_| validation("profile configuration path is invalid"))?;
        let registry = read_registry(self.fs.as_ref(), &path).map_err(|_| {
            DatabaseError::new(
                DatabaseErrorCategory::Unsafe,
                "profile registry is malformed or unsafe",
            )
        })?;
        resolve_profile(&registry, profile_id)
            .map_err(|error| match error {
                crate::modules::profile::access::ProfileAccessError::MissingProfile => {
                    DatabaseError::new(DatabaseErrorCategory::Missing, "profile does not exist")
                }
                crate::modules::profile::access::ProfileAccessError::AmbiguousProfile => {
                    DatabaseError::new(
                        DatabaseErrorCategory::Ambiguous,
                        "profile selection is ambiguous; pass an explicit profile id",
                    )
                }
                _ => {
                    DatabaseError::new(DatabaseErrorCategory::Unsafe, "profile routing is invalid")
                }
            })
            .cloned()
    }

    /// Performs bounded structural inspection of the selected profile's
    /// encrypted database. No passphrase, key, URI, or plaintext payload is
    /// required or exposed.
    pub(crate) fn status(
        &self,
        config_dir: Option<&str>,
        profile_id: Option<&str>,
    ) -> Result<DatabaseStatus, DatabaseError> {
        let profile = self.resolve_profile(config_dir, profile_id)?;
        match &profile.storage {
            ProfileStorage::File { data_file } => {
                let location = data_file.clone();
                let path = ProtectedPathBuf::new(data_file)
                    .map_err(|_| validation("database file path is invalid"))?;
                let occupant = self.fs.inspect_path(&path).map_err(|_| {
                    DatabaseError::new(
                        DatabaseErrorCategory::Unsafe,
                        "database file could not be inspected safely",
                    )
                })?;
                let storage_present = matches!(
                    occupant,
                    PathOccupant::ProtectedFile { .. } | PathOccupant::ExposedFile { .. }
                );
                if !storage_present {
                    return Ok(DatabaseStatus {
                        profile_id: profile.id,
                        backend: "file".into(),
                        database_id: profile.database_id,
                        default_vault_id: profile.default_vault_id,
                        storage_location: location,
                        storage_present,
                        database_present: false,
                        database_revision: None,
                        vault_count: None,
                        malformed: !matches!(occupant, PathOccupant::Vacant),
                        detail: match occupant {
                            PathOccupant::Vacant => "database file is absent",
                            _ => "database path is occupied by an unsafe object",
                        }
                        .into(),
                    });
                }
                let mut store = self.stores.file_store(self.fs.as_ref(), path);
                let database_id = profile.database_id.clone().ok_or_else(|| {
                    validation("profile does not carry a database identity binding")
                })?;
                let mut vault_count = None;
                let mut malformed = false;
                let mut database_present = false;
                let mut revision = None;
                let detail = match store.read_database(&database_id) {
                    Ok(Some(database)) => {
                        database_present = true;
                        revision = Some(database.revision);
                        if let Ok(contents) = store.inspect_contents() {
                            vault_count = Some(contents.vault_records.len());
                            if contents.malformed_vault_records != 0
                                || contents.malformed_database_records != 0
                            {
                                malformed = true;
                                "database is readable with malformed or unrelated records"
                            } else {
                                "database is structurally readable"
                            }
                        } else {
                            malformed = true;
                            "database record is readable but vault contents are malformed"
                        }
                    }
                    Ok(None) => "database identity is absent from the encrypted file",
                    Err(_) => {
                        malformed = true;
                        "database file is unreadable or malformed"
                    }
                };
                Ok(DatabaseStatus {
                    profile_id: profile.id,
                    backend: "file".into(),
                    database_id: profile.database_id,
                    default_vault_id: profile.default_vault_id,
                    storage_location: location,
                    storage_present,
                    database_present,
                    database_revision: revision,
                    vault_count,
                    malformed,
                    detail: detail.into(),
                })
            }
            ProfileStorage::MongoDb {
                database,
                database_collection,
                vault_collection,
            } => Ok(DatabaseStatus {
                profile_id: profile.id,
                backend: "mongodb".into(),
                database_id: profile.database_id,
                default_vault_id: profile.default_vault_id,
                storage_location: format!("{database}.{database_collection}/{vault_collection}"),
                storage_present: true,
                database_present: false,
                database_revision: None,
                vault_count: None,
                malformed: false,
                detail: "MongoDB inspection requires a per-operation connection URI".into(),
            }),
        }
    }

    /// Tests backend connectivity. For MongoDB the URI is supplied only for
    /// this operation and is never persisted in profile metadata.
    pub(crate) fn test_connection(
        &self,
        config_dir: Option<&str>,
        profile_id: Option<&str>,
        mongo_uri: Option<&SecretString>,
        allow_insecure_transport: bool,
    ) -> Result<DatabaseConnectionStatus, DatabaseError> {
        let profile = self.resolve_profile(config_dir, profile_id)?;
        match &profile.storage {
            ProfileStorage::File { .. } => {
                let status = self.status(config_dir, Some(&profile.id))?;
                Ok(DatabaseConnectionStatus {
                    ok: status.storage_present && status.database_present && !status.malformed,
                    transaction_capable: status.storage_present && status.database_present,
                    detail: status.detail,
                })
            }
            ProfileStorage::MongoDb { .. } => {
                let uri = mongo_uri.ok_or_else(|| {
                    validation("MongoDB connection tests require a per-operation connection URI")
                })?;
                let probe = self
                    .stores
                    .probe_mongo(uri.expose_secret(), allow_insecure_transport);
                Ok(DatabaseConnectionStatus {
                    ok: probe.ok,
                    transaction_capable: probe.transaction_capable,
                    detail: probe.detail,
                })
            }
        }
    }

    /// Executes the generic secret-free feature boundary. Typed interfaces use
    /// the narrow methods above.
    pub(crate) fn execute_operation(
        invocation: &CommandInvocation,
        context: &AppContext,
    ) -> Result<CommandOutcome, AppError> {
        let _ = (invocation, context);
        Err(AppError::internal(
            "database operations require the typed database service boundary",
        ))
    }
}

impl FeatureService for DatabaseService {
    fn execute(
        &self,
        invocation: &CommandInvocation,
        context: &AppContext,
    ) -> Result<CommandOutcome, AppError> {
        Self::execute_operation(invocation, context)
    }
}
