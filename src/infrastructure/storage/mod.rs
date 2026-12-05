//! Storage adapters: protected file-container store, MongoDB store, and
//! connection probing. Structurally zero-knowledge: only ciphertext
//! envelopes and routing metadata pass through this layer.

use std::sync::Mutex;

use crate::infrastructure::locking::LocalLocking;
use crate::modules::database::documents::{
    DatabaseDocument, FileContainer, VaultDocument, container_from_bytes, container_to_bytes,
    database_document_from_json, database_document_to_json, vault_document_from_json,
    vault_document_to_json,
};
use crate::modules::database::store::{
    DatabaseStoreFactoryPort, DatabaseStorePort, DatabaseVaultRead, STORE_INSPECTION_SCAN_LIMIT,
    StoreError, StoreInspection, StoreProbe,
};
use crate::security::protection::{
    LockGuard, LockPort, ProtectedFileSystemPort, ProtectionErrorKind,
};
use crate::shared::paths::ProtectedPathBuf;

/// File-container store: one database per file, atomic whole-container
/// publication through the protected filesystem port.
pub struct FileDatabaseStore<'a> {
    fs: &'a dyn ProtectedFileSystemPort,
    path: ProtectedPathBuf,
}

impl<'a> FileDatabaseStore<'a> {
    pub fn new(fs: &'a dyn ProtectedFileSystemPort, path: ProtectedPathBuf) -> Self {
        Self { fs, path }
    }

    fn read_container(&mut self) -> Result<Option<FileContainer>, StoreError> {
        let bytes = match self.fs.read_owner_only_file(
            &self.path,
            crate::modules::database::documents::CONTAINER_MAX_BYTES,
        ) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ProtectionErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(StoreError::Operation),
        };
        container_from_bytes(&bytes)
            .map(Some)
            .ok_or(StoreError::Invalid)
    }

    fn mutation_lock_path(&self) -> Result<ProtectedPathBuf, StoreError> {
        let mut name = self.path.as_path().as_os_str().to_os_string();
        name.push(".lock");
        ProtectedPathBuf::new(std::path::PathBuf::from(name)).map_err(|_| StoreError::Invalid)
    }

    /// Serializes the read/check/publish sequence across cooperating Kavrix
    /// processes. The lock is held by the returned guard for the entire
    /// mutation; without it two processes could both pass the revision check
    /// and silently overwrite each other's encrypted container.
    fn acquire_mutation_lock(&self) -> Result<Box<dyn LockGuard>, StoreError> {
        let path = self.mutation_lock_path()?;
        let metadata = format!(
            "{{\"ownerPid\":{},\"purpose\":\"kavrix-database-container\"}}",
            std::process::id()
        );
        LocalLocking::new()
            .try_acquire(&path, metadata.as_bytes())
            .map_err(|error| match error.kind() {
                ProtectionErrorKind::Busy | ProtectionErrorKind::Exists => StoreError::Conflict,
                ProtectionErrorKind::Unsafe => StoreError::Unsupported,
                _ => StoreError::Operation,
            })
    }

    fn write_container(
        &mut self,
        container: &FileContainer,
        create: bool,
    ) -> Result<(), StoreError> {
        let bytes = container_to_bytes(container);
        let result = if create {
            self.fs.create_owner_only_file(&self.path, bytes.as_bytes())
        } else {
            self.fs
                .replace_owner_only_file(&self.path, bytes.as_bytes())
        };
        match result {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ProtectionErrorKind::Exists => Err(StoreError::Conflict),
            Err(_) => Err(StoreError::Operation),
        }
    }
}

impl DatabaseStorePort for FileDatabaseStore<'_> {
    fn create_database(&mut self, database: &DatabaseDocument) -> Result<(), StoreError> {
        let container = FileContainer {
            database: database.clone(),
            vaults: vec![],
        };
        self.write_container(&container, true)
    }

    fn create_vault_transactional(
        &mut self,
        database: &DatabaseDocument,
        expected_revision: u64,
        vault: &VaultDocument,
    ) -> Result<(), StoreError> {
        let _mutation_lock = self.acquire_mutation_lock()?;
        let mut container = self.read_container()?.ok_or(StoreError::Invalid)?;
        if container.database.revision != expected_revision
            || database.revision != expected_revision + 1
        {
            return Err(StoreError::Conflict);
        }
        if container
            .vaults
            .iter()
            .any(|existing| existing.id == vault.id)
        {
            return Err(StoreError::Conflict);
        }
        container.database = database.clone();
        container.vaults.push(vault.clone());
        self.write_container(&container, false)
    }

    fn update_database(
        &mut self,
        database: &DatabaseDocument,
        expected_revision: u64,
    ) -> Result<(), StoreError> {
        let _mutation_lock = self.acquire_mutation_lock()?;
        let mut container = self.read_container()?.ok_or(StoreError::Invalid)?;
        if container.database.id != database.id
            || container.database.revision != expected_revision
            || database.revision != expected_revision + 1
        {
            return Err(StoreError::Conflict);
        }
        container.database = database.clone();
        self.write_container(&container, false)
    }

    fn read_database(&mut self, database_id: &str) -> Result<Option<DatabaseDocument>, StoreError> {
        let container = self.read_container()?;
        Ok(container
            .filter(|container| container.database.id == database_id)
            .map(|container| container.database))
    }

    fn read_vault(
        &mut self,
        database_id: &str,
        vault_id: &str,
    ) -> Result<Option<VaultDocument>, StoreError> {
        let Some(container) = self.read_container()? else {
            return Ok(None);
        };
        if container.database.id != database_id {
            return Ok(None);
        }
        Ok(container
            .vaults
            .into_iter()
            .find(|vault| vault.database_id == database_id && vault.id == vault_id))
    }

    fn read_database_with_vaults(
        &mut self,
        database_id: &str,
    ) -> Result<Option<(DatabaseDocument, Vec<VaultDocument>)>, StoreError> {
        let Some(container) = self.read_container()? else {
            return Ok(None);
        };
        if container.database.id != database_id {
            return Ok(None);
        }
        Ok(Some((container.database, container.vaults)))
    }

    fn read_database_and_vault(
        &mut self,
        database_id: &str,
        vault_id: &str,
    ) -> Result<DatabaseVaultRead, StoreError> {
        let Some(container) = self.read_container()? else {
            return Ok(DatabaseVaultRead::DatabaseMissing);
        };
        if container.database.id != database_id {
            return Ok(DatabaseVaultRead::DatabaseMissing);
        }
        let Some(vault) = container
            .vaults
            .into_iter()
            .find(|vault| vault.database_id == database_id && vault.id == vault_id)
        else {
            return Ok(DatabaseVaultRead::VaultMissing);
        };
        Ok(DatabaseVaultRead::Found {
            database: Box::new(container.database),
            vault: Box::new(vault),
        })
    }

    fn update_vault(
        &mut self,
        vault: &VaultDocument,
        expected_revision: u64,
    ) -> Result<(), StoreError> {
        let _mutation_lock = self.acquire_mutation_lock()?;
        let mut container = self.read_container()?.ok_or(StoreError::Invalid)?;
        if container.database.id != vault.database_id
            || vault.revision != expected_revision.saturating_add(1)
        {
            return Err(StoreError::Conflict);
        }
        let Some(existing) = container
            .vaults
            .iter_mut()
            .find(|existing| existing.id == vault.id && existing.database_id == vault.database_id)
        else {
            return Err(StoreError::Conflict);
        };
        if existing.revision != expected_revision {
            return Err(StoreError::Conflict);
        }
        *existing = vault.clone();
        self.write_container(&container, false)
    }

    fn delete_vault_transactional(
        &mut self,
        database: &DatabaseDocument,
        expected_database_revision: u64,
        vault_id: &str,
        expected_vault_revision: u64,
    ) -> Result<(), StoreError> {
        let _mutation_lock = self.acquire_mutation_lock()?;
        let mut container = self.read_container()?.ok_or(StoreError::Invalid)?;
        if container.database.id != database.id
            || container.database.revision != expected_database_revision
            || database.revision != expected_database_revision + 1
        {
            return Err(StoreError::Conflict);
        }
        let position = container
            .vaults
            .iter()
            .position(|vault| vault.database_id == database.id && vault.id == vault_id)
            .ok_or(StoreError::Conflict)?;
        if container.vaults[position].revision != expected_vault_revision {
            return Err(StoreError::Conflict);
        }
        container.vaults.remove(position);
        container.database = database.clone();
        self.write_container(&container, false)
    }

    fn list_vaults(&mut self, database_id: &str) -> Result<Vec<VaultDocument>, StoreError> {
        let container = self.read_container()?;
        container.map_or_else(
            || Ok(vec![]),
            |container| {
                if container.database.id == database_id {
                    Ok(container.vaults)
                } else {
                    Ok(vec![])
                }
            },
        )
    }

    fn inspect_contents(&mut self) -> Result<StoreInspection, StoreError> {
        let Some(container) = self.read_container()? else {
            return Ok(StoreInspection::empty());
        };
        Ok(StoreInspection {
            database_records: vec![container.database],
            malformed_database_records: 0,
            vault_records: container.vaults,
            malformed_vault_records: 0,
        })
    }
}

/// MongoDB store over the official synchronous driver. Documents are stored
/// in `databaseCollection` keyed by `_id = databaseId` and in
/// `vaultCollection` keyed by `_id = "<databaseId>:<vaultId>"`. Vault
/// creation runs inside a multi-document transaction with snapshot read
/// concern and majority write concern.
pub struct MongoDatabaseStore {
    client: mongodb::sync::Client,
    database: mongodb::sync::Database,
    database_collection: String,
    vault_collection: String,
}

fn bson_document(value: &serde_json::Value) -> Result<mongodb::bson::Document, StoreError> {
    match mongodb::bson::to_bson(value).map_err(|_| StoreError::Operation)? {
        mongodb::bson::Bson::Document(document) => Ok(document),
        _ => Err(StoreError::Operation),
    }
}

fn keyed_json_document(
    document: mongodb::bson::Document,
) -> Result<(String, serde_json::Value), StoreError> {
    let mut document = document;
    let Some(mongodb::bson::Bson::String(key)) = document.remove("_id") else {
        return Err(StoreError::Invalid);
    };
    let json =
        mongodb::bson::from_bson::<serde_json::Value>(mongodb::bson::Bson::Document(document))
            .map_err(|_| StoreError::Invalid)?;
    Ok((key, json))
}

fn database_record_from_bson(
    document: mongodb::bson::Document,
) -> Result<DatabaseDocument, StoreError> {
    let (key, json) = keyed_json_document(document)?;
    let database = database_document_from_json(&json).ok_or(StoreError::Invalid)?;
    if key != database.id {
        return Err(StoreError::Invalid);
    }
    Ok(database)
}

fn vault_record_from_bson(document: mongodb::bson::Document) -> Result<VaultDocument, StoreError> {
    let (key, json) = keyed_json_document(document)?;
    let vault = vault_document_from_json(&json).ok_or(StoreError::Invalid)?;
    if key != format!("{}:{}", vault.database_id, vault.id) {
        return Err(StoreError::Invalid);
    }
    Ok(vault)
}

fn scan_records<T>(
    collection: &mongodb::sync::Collection<mongodb::bson::Document>,
    parse: fn(mongodb::bson::Document) -> Result<T, StoreError>,
) -> Result<(Vec<T>, usize), StoreError> {
    use mongodb::bson::doc;

    let limit = i64::try_from(STORE_INSPECTION_SCAN_LIMIT).map_err(|_| StoreError::Operation)?;
    let mut cursor = collection
        .find(doc! {})
        .limit(limit)
        .run()
        .map_err(|error| map_error(&error))?;
    let mut valid = Vec::new();
    let mut malformed = 0usize;
    for document in cursor.by_ref() {
        let document = document.map_err(|error| map_error(&error))?;
        match parse(document) {
            Ok(record) => valid.push(record),
            Err(StoreError::Invalid) => malformed += 1,
            Err(error) => return Err(error),
        }
    }
    Ok((valid, malformed))
}

fn map_error(error: &mongodb::error::Error) -> StoreError {
    use mongodb::error::ErrorKind;
    match *error.kind {
        ErrorKind::Authentication { .. } => StoreError::Authentication,
        ErrorKind::ServerSelection { .. } | ErrorKind::Io(_) => StoreError::Connection,
        ErrorKind::Write(mongodb::error::WriteFailure::WriteError(ref write_error))
            if write_error.code == 11000 =>
        {
            StoreError::Conflict
        }
        _ => StoreError::Operation,
    }
}

fn durable_write_concern() -> mongodb::options::WriteConcern {
    mongodb::options::WriteConcern::builder()
        .w(mongodb::options::Acknowledgment::Majority)
        .journal(true)
        .build()
}

/// Classifies a mutation failure conservatively. Connectivity and write-concern
/// failures can occur after the server applied the write, so they are ambiguous
/// rather than safely retryable connection/operation failures.
fn map_mutation_error(error: &mongodb::error::Error) -> StoreError {
    use mongodb::error::ErrorKind;
    match *error.kind {
        ErrorKind::Authentication { .. } => StoreError::Authentication,
        ErrorKind::ServerSelection { .. } | ErrorKind::Io(_) => StoreError::Ambiguous,
        ErrorKind::Write(mongodb::error::WriteFailure::WriteError(ref write_error))
            if write_error.code == 11000 =>
        {
            StoreError::Conflict
        }
        ErrorKind::Write(mongodb::error::WriteFailure::WriteConcernError(_)) => {
            StoreError::Ambiguous
        }
        _ => StoreError::Operation,
    }
}

impl MongoDatabaseStore {
    #[must_use]
    pub fn new(
        client: mongodb::sync::Client,
        database: &str,
        database_collection: &str,
        vault_collection: &str,
    ) -> Self {
        Self {
            database: client.database(database),
            client,
            database_collection: database_collection.to_string(),
            vault_collection: vault_collection.to_string(),
        }
    }

    fn databases(&self) -> mongodb::sync::Collection<mongodb::bson::Document> {
        self.database
            .collection::<mongodb::bson::Document>(&self.database_collection)
    }

    fn vaults(&self) -> mongodb::sync::Collection<mongodb::bson::Document> {
        self.database
            .collection::<mongodb::bson::Document>(&self.vault_collection)
    }
}

impl DatabaseStorePort for MongoDatabaseStore {
    fn create_database(&mut self, database: &DatabaseDocument) -> Result<(), StoreError> {
        let mut document = bson_document(&database_document_to_json(database))?;
        document.insert("_id", database.id.clone());
        self.databases()
            .insert_one(document)
            .write_concern(durable_write_concern())
            .run()
            .map_err(|error| map_mutation_error(&error))?;
        Ok(())
    }

    fn create_vault_transactional(
        &mut self,
        database: &DatabaseDocument,
        expected_revision: u64,
        vault: &VaultDocument,
    ) -> Result<(), StoreError> {
        use mongodb::bson::doc;
        use mongodb::options::{ReadConcern, WriteConcern};
        let mut session = self
            .client
            .start_session()
            .run()
            .map_err(|error| map_error(&error))?;
        session
            .start_transaction()
            .read_concern(ReadConcern::snapshot())
            .write_concern(
                WriteConcern::builder()
                    .w(mongodb::options::Acknowledgment::Majority)
                    .journal(true)
                    .build(),
            )
            .run()
            .map_err(|_| StoreError::Unsupported)?;
        let result = (|| -> Result<(), StoreError> {
            let mut db_document = bson_document(&database_document_to_json(database))?;
            db_document.insert("_id", database.id.clone());
            let updated = self
                .databases()
                .update_one(
                    doc! { "_id": database.id.clone(), "revision": i64::try_from(expected_revision).map_err(|_| StoreError::Invalid)? },
                    doc! { "$set": db_document },
                )
                .session(&mut session)
                .run()
                .map_err(|error| map_error(&error))?;
            if updated.matched_count != 1 {
                return Err(StoreError::Conflict);
            }
            let mut vault_document = bson_document(&vault_document_to_json(vault))?;
            vault_document.insert("_id", format!("{}:{}", vault.database_id, vault.id));
            self.vaults()
                .insert_one(vault_document)
                .session(&mut session)
                .run()
                .map_err(|error| map_error(&error))?;
            Ok(())
        })();
        match result {
            Ok(()) => session
                .commit_transaction()
                .run()
                .map_err(|_| StoreError::Ambiguous),
            Err(error) => {
                let _ = session.abort_transaction().run();
                Err(error)
            }
        }
    }

    fn update_database(
        &mut self,
        database: &DatabaseDocument,
        expected_revision: u64,
    ) -> Result<(), StoreError> {
        use mongodb::bson::doc;
        let mut document = bson_document(&database_document_to_json(database))?;
        document.insert("_id", database.id.clone());
        let updated = self
            .databases()
            .update_one(
                doc! {
                    "_id": database.id.clone(),
                    "revision": i64::try_from(expected_revision).map_err(|_| StoreError::Invalid)?,
                },
                doc! { "$set": document },
            )
            .write_concern(durable_write_concern())
            .run()
            .map_err(|error| map_mutation_error(&error))?;
        if updated.matched_count != 1 {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    fn read_database(&mut self, database_id: &str) -> Result<Option<DatabaseDocument>, StoreError> {
        use mongodb::bson::doc;
        let found = self
            .databases()
            .find_one(doc! { "_id": database_id })
            .run()
            .map_err(|error| map_error(&error))?;
        match found {
            Some(document) => database_record_from_bson(document).map(Some),
            None => Ok(None),
        }
    }

    fn read_vault(
        &mut self,
        database_id: &str,
        vault_id: &str,
    ) -> Result<Option<VaultDocument>, StoreError> {
        use mongodb::bson::doc;
        let found = self
            .vaults()
            .find_one(doc! { "_id": format!("{database_id}:{vault_id}") })
            .run()
            .map_err(|error| map_error(&error))?;
        match found {
            Some(document) => vault_record_from_bson(document).map(Some),
            None => Ok(None),
        }
    }

    fn update_vault(
        &mut self,
        vault: &VaultDocument,
        expected_revision: u64,
    ) -> Result<(), StoreError> {
        use mongodb::bson::doc;
        if vault.revision != expected_revision.saturating_add(1) {
            return Err(StoreError::Conflict);
        }
        let mut document = bson_document(&vault_document_to_json(vault))?;
        let key = format!("{}:{}", vault.database_id, vault.id);
        document.insert("_id", key.clone());
        let updated = self
            .vaults()
            .update_one(
                doc! {
                    "_id": key,
                    "databaseId": vault.database_id.clone(),
                    "revision": i64::try_from(expected_revision).map_err(|_| StoreError::Invalid)?,
                },
                doc! { "$set": document },
            )
            .write_concern(durable_write_concern())
            .run()
            .map_err(|error| map_mutation_error(&error))?;
        if updated.matched_count != 1 {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    fn delete_vault_transactional(
        &mut self,
        database: &DatabaseDocument,
        expected_database_revision: u64,
        vault_id: &str,
        expected_vault_revision: u64,
    ) -> Result<(), StoreError> {
        use mongodb::bson::doc;
        use mongodb::options::{ReadConcern, WriteConcern};
        let mut session = self
            .client
            .start_session()
            .run()
            .map_err(|error| map_error(&error))?;
        session
            .start_transaction()
            .read_concern(ReadConcern::snapshot())
            .write_concern(
                WriteConcern::builder()
                    .w(mongodb::options::Acknowledgment::Majority)
                    .journal(true)
                    .build(),
            )
            .run()
            .map_err(|_| StoreError::Unsupported)?;
        let result = (|| -> Result<(), StoreError> {
            let mut db_document = bson_document(&database_document_to_json(database))?;
            db_document.insert("_id", database.id.clone());
            let updated = self
                .databases()
                .update_one(
                    doc! { "_id": database.id.clone(), "revision": i64::try_from(expected_database_revision).map_err(|_| StoreError::Invalid)? },
                    doc! { "$set": db_document },
                )
                .session(&mut session)
                .run()
                .map_err(|error| map_error(&error))?;
            if updated.matched_count != 1 {
                return Err(StoreError::Conflict);
            }
            let deleted = self
                .vaults()
                .delete_one(doc! {
                    "_id": format!("{}:{}", database.id, vault_id),
                    "databaseId": database.id.clone(),
                    "revision": i64::try_from(expected_vault_revision).map_err(|_| StoreError::Invalid)?,
                })
                .session(&mut session)
                .run()
                .map_err(|error| map_error(&error))?;
            if deleted.deleted_count != 1 {
                return Err(StoreError::Conflict);
            }
            Ok(())
        })();
        match result {
            Ok(()) => session
                .commit_transaction()
                .run()
                .map_err(|_| StoreError::Ambiguous),
            Err(error) => {
                let _ = session.abort_transaction().run();
                Err(error)
            }
        }
    }

    fn list_vaults(&mut self, database_id: &str) -> Result<Vec<VaultDocument>, StoreError> {
        use mongodb::bson::doc;
        let prefix = format!("{database_id}:");
        let mut cursor = self
            .vaults()
            .find(doc! { "_id": { "$regex": format!("^{}", regex_escape(&prefix)) } })
            .run()
            .map_err(|error| map_error(&error))?;
        let mut out = Vec::new();
        for document in cursor.by_ref() {
            let document = document.map_err(|error| map_error(&error))?;
            let vault = vault_record_from_bson(document)?;
            if vault.database_id == database_id {
                out.push(vault);
            }
        }
        Ok(out)
    }

    fn inspect_contents(&mut self) -> Result<StoreInspection, StoreError> {
        let (database_records, malformed_database_records) =
            scan_records(&self.databases(), database_record_from_bson)?;
        let (vault_records, malformed_vault_records) =
            scan_records(&self.vaults(), vault_record_from_bson)?;
        Ok(StoreInspection {
            database_records,
            malformed_database_records,
            vault_records,
            malformed_vault_records,
        })
    }
}

fn regex_escape(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            if matches!(
                c,
                '.' | '^' | '$' | '|' | '?' | '*' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '\\'
            ) {
                vec!['\\', c]
            } else {
                vec![c]
            }
        })
        .collect()
}

/// Outcome of a MongoDB connection probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MongoProbeOutcome {
    pub ok: bool,
    pub transaction_capable: bool,
    pub detail: String,
}

fn loopback_host(host: &str) -> bool {
    let normalized = host
        .trim()
        .trim_matches('[')
        .trim_matches(']')
        .to_ascii_lowercase();
    if normalized == "localhost" || normalized == "localhost.localdomain" {
        return true;
    }
    normalized
        .parse::<std::net::IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}

fn transport_policy_failure() -> mongodb::error::Error {
    mongodb::error::Error::from(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "insecure remote transport is not enabled",
    ))
}

#[cfg(unix)]
fn unix_socket_is_owner_only(path: &std::path::Path) -> bool {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    metadata.file_type().is_socket()
        && metadata.uid() == rustix::process::geteuid().as_raw()
        && metadata.mode().trailing_zeros() >= 6
}

fn validate_transport_options(
    options: &mongodb::options::ClientOptions,
    allow_insecure_transport: bool,
) -> Result<(), mongodb::error::Error> {
    use mongodb::options::Tls;
    if let Some(Tls::Enabled(tls_options)) = &options.tls
        && tls_options.allow_invalid_certificates == Some(true)
    {
        return Err(transport_policy_failure());
    }
    let tls_enabled = matches!(options.tls, Some(Tls::Enabled(_)));
    if tls_enabled {
        return Ok(());
    }
    let all_loopback = options.hosts.iter().all(|address| match address {
        mongodb::options::ServerAddress::Tcp { host, .. } => loopback_host(host),
        #[cfg(unix)]
        mongodb::options::ServerAddress::Unix { path } => unix_socket_is_owner_only(path),
        _ => false,
    });
    if all_loopback || allow_insecure_transport {
        Ok(())
    } else {
        Err(transport_policy_failure())
    }
}

fn uri_query_bool_true(uri: &str, wanted_key: &str) -> bool {
    let Some((_, query)) = uri.split_once('?') else {
        return false;
    };
    query.split('&').any(|pair| {
        let Some((key, value)) = pair.split_once('=') else {
            return false;
        };
        key.eq_ignore_ascii_case(wanted_key) && value.eq_ignore_ascii_case("true")
    })
}

fn validate_transport_uri(
    uri: &str,
    allow_insecure_transport: bool,
) -> Result<mongodb::options::ClientOptions, StoreError> {
    // rustls does not implement hostname-verification bypass and the driver
    // rejects this option in this build, but reject it explicitly before
    // driver parsing so the policy remains closed if TLS backends/features
    // change. It is never an acceptable transport-security downgrade.
    if uri_query_bool_true(uri, "tlsAllowInvalidHostnames")
        || uri_query_bool_true(uri, "tlsInsecure")
    {
        return Err(StoreError::Connection);
    }
    let options = mongodb::options::ClientOptions::parse(uri)
        .run()
        .map_err(|_| StoreError::Connection)?;
    validate_transport_options(&options, allow_insecure_transport)
        .map_err(|_| StoreError::Connection)?;
    Ok(options)
}

/// Proves transaction capability with a real write-free transaction. The
/// probe starts a snapshot/majority transaction, performs a read in a dedicated
/// non-existent probe namespace, and commits the transaction. It intentionally
/// performs no insert/update/delete, so a successful probe does not persist
/// user-visible state or mutate the target collections.
fn write_free_transaction_probe(client: &mongodb::sync::Client) -> bool {
    use mongodb::bson::doc;
    use mongodb::options::{ReadConcern, WriteConcern};

    let Ok(mut session) = client.start_session().run() else {
        return false;
    };
    if session
        .start_transaction()
        .read_concern(ReadConcern::snapshot())
        .write_concern(
            WriteConcern::builder()
                .w(mongodb::options::Acknowledgment::Majority)
                .journal(true)
                .build(),
        )
        .run()
        .is_err()
    {
        return false;
    }
    let probe_database = client
        .default_database()
        .unwrap_or_else(|| client.database("admin"));
    let probe_read = probe_database
        .collection::<mongodb::bson::Document>("kavrix_transaction_capability_probe")
        .find_one(doc! { "_id": "write-free-transaction-probe" })
        .session(&mut session)
        .run();
    if probe_read.is_err() {
        let _ = session.abort_transaction().run();
        return false;
    }
    if session.commit_transaction().run().is_ok() {
        true
    } else {
        let _ = session.abort_transaction().run();
        false
    }
}

/// Probes a MongoDB deployment: ping, `hello` topology inspection for truthful
/// diagnostics, and a real write-free transaction probe as capability evidence.
/// The URI is consumed in memory only and never logged, persisted, or
/// returned. Errors are classified without echoing the URI.
#[must_use]
pub fn probe_mongo(uri: &str, allow_insecure_transport: bool) -> MongoProbeOutcome {
    use mongodb::bson::doc;

    let Ok(mut options) = validate_transport_uri(uri, allow_insecure_transport) else {
        return MongoProbeOutcome {
            ok: false,
            transaction_capable: false,
            detail: "connection string is invalid or its transport is not permitted".into(),
        };
    };
    options.server_selection_timeout = Some(std::time::Duration::from_secs(5));
    let Ok(client) = mongodb::sync::Client::with_options(options) else {
        return MongoProbeOutcome {
            ok: false,
            transaction_capable: false,
            detail: "client construction failed".into(),
        };
    };
    let admin = client.database("admin");
    if admin.run_command(doc! { "ping": 1 }).run().is_err() {
        return MongoProbeOutcome {
            ok: false,
            transaction_capable: false,
            detail: "server unreachable or authentication failed".into(),
        };
    }
    let hello = admin.run_command(doc! { "hello": 1 }).run();
    let topology_indicates_transactions = match hello {
        Ok(response) => {
            response.get_str("setName").is_ok()
                || response.get_str("msg").is_ok_and(|m| m == "isdbgrid")
        }
        Err(_) => false,
    };
    let transaction_capable = write_free_transaction_probe(&client);
    MongoProbeOutcome {
        ok: true,
        transaction_capable,
        detail: if transaction_capable {
            "server reachable; transaction capability proven by a write-free transaction probe"
                .into()
        } else if topology_indicates_transactions {
            "server reachable; transaction capability could not be proven by the write-free transaction probe".into()
        } else {
            "server reachable; transactions not supported by the write-free transaction probe (single-node deployment)".into()
        },
    }
}

/// Maximum number of MongoDB connection pools retained by one factory.
/// A process normally serves one profile, so this bound only guards against
/// unbounded growth when callers alternate URIs.
const MAX_MONGO_CLIENTS: usize = 4;

/// Connection identity for one MongoDB client. The URI itself is digested
/// rather than retained so a cached entry cannot extend the lifetime of
/// embedded credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MongoClientKey {
    uri_digest: [u8; 32],
    database: String,
    database_collection: String,
    vault_collection: String,
    allow_insecure_transport: bool,
}

fn mongo_client_key(
    uri: &str,
    database: &str,
    database_collection: &str,
    vault_collection: &str,
    allow_insecure_transport: bool,
) -> MongoClientKey {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(uri.as_bytes());
    MongoClientKey {
        uri_digest: hasher.finalize().into(),
        database: database.to_owned(),
        database_collection: database_collection.to_owned(),
        vault_collection: vault_collection.to_owned(),
        allow_insecure_transport,
    }
}

/// Bounded, thread-safe cache for expensive-to-create infrastructure clients.
///
/// Entries are evicted wholesale when the bound is exceeded, which drops the
/// old connection pools instead of accumulating them for the life of the
/// process. A poisoned lock degrades to creating a fresh value; the cache
/// never holds a correctness invariant.
#[derive(Debug)]
struct ClientCache<K, V> {
    entries: Mutex<Vec<(K, V)>>,
    max_entries: usize,
}

impl<K: PartialEq, V: Clone> ClientCache<K, V> {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            max_entries: max_entries.max(1),
        }
    }

    fn get_or_create<E>(&self, key: K, create: impl FnOnce() -> Result<V, E>) -> Result<V, E> {
        if let Ok(entries) = self.entries.lock()
            && let Some((_, value)) = entries.iter().find(|(candidate, _)| *candidate == key)
        {
            return Ok(value.clone());
        }
        let value = create()?;
        if let Ok(mut entries) = self.entries.lock() {
            if entries.len() >= self.max_entries {
                entries.clear();
            }
            entries.push((key, value.clone()));
        }
        Ok(value)
    }
}

/// Production store factory implementing the inward feature port.
pub struct LocalDatabaseStoreFactory {
    mongo_clients: ClientCache<MongoClientKey, mongodb::sync::Client>,
}

impl std::fmt::Debug for LocalDatabaseStoreFactory {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocalDatabaseStoreFactory")
            .finish_non_exhaustive()
    }
}

impl Default for LocalDatabaseStoreFactory {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalDatabaseStoreFactory {
    /// Constructs the factory with an empty client cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            mongo_clients: ClientCache::new(MAX_MONGO_CLIENTS),
        }
    }
}

impl DatabaseStoreFactoryPort for LocalDatabaseStoreFactory {
    fn file_store<'a>(
        &'a self,
        fs: &'a dyn ProtectedFileSystemPort,
        path: ProtectedPathBuf,
    ) -> Box<dyn DatabaseStorePort + 'a> {
        Box::new(FileDatabaseStore::new(fs, path))
    }

    fn mongo_store(
        &self,
        uri: &str,
        database: &str,
        database_collection: &str,
        vault_collection: &str,
        allow_insecure_transport: bool,
    ) -> Result<Box<dyn DatabaseStorePort>, StoreError> {
        let options = validate_transport_uri(uri, allow_insecure_transport)?;
        // Reuse the connection pool for repeated operations against the same
        // storage; a fresh client per vault read would reconnect and re-spawn
        // topology monitoring every time.
        let key = mongo_client_key(
            uri,
            database,
            database_collection,
            vault_collection,
            allow_insecure_transport,
        );
        let client = self.mongo_clients.get_or_create(key, || {
            mongodb::sync::Client::with_options(options).map_err(|_| StoreError::Connection)
        })?;
        Ok(Box::new(MongoDatabaseStore::new(
            client,
            database,
            database_collection,
            vault_collection,
        )))
    }

    fn validate_mongo_transport(
        &self,
        uri: &str,
        allow_insecure_transport: bool,
    ) -> Result<(), StoreError> {
        validate_transport_uri(uri, allow_insecure_transport).map(|_| ())
    }

    fn probe_mongo(&self, uri: &str, allow_insecure_transport: bool) -> StoreProbe {
        let outcome = probe_mongo(uri, allow_insecure_transport);
        StoreProbe {
            ok: outcome.ok,
            transaction_capable: outcome.transaction_capable,
            detail: outcome.detail,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{loopback_host, validate_transport_uri};

    #[test]
    fn loopback_recognition_uses_ip_parsing_not_text_prefixes() {
        assert!(loopback_host("localhost"));
        assert!(loopback_host("127.0.0.1"));
        assert!(loopback_host("::1"));
        assert!(!loopback_host("127.000.1"));
        assert!(!loopback_host("127.1.evil.example"));
        assert!(!loopback_host("203.0.113.10"));
    }

    #[test]
    fn transport_policy_accepts_loopback_and_tls_but_rejects_remote_plaintext() {
        assert!(validate_transport_uri("mongodb://127.0.0.1:27017/kavrix", false).is_ok());
        assert!(validate_transport_uri("mongodb://localhost:27017/kavrix", false).is_ok());
        assert!(validate_transport_uri("mongodb://example.com/kavrix?tls=true", false).is_ok());
        assert!(validate_transport_uri("mongodb://203.0.113.10:27017/kavrix", false).is_err());
        assert!(validate_transport_uri("mongodb://203.0.113.10:27017/kavrix", true).is_ok());
    }

    #[test]
    fn transport_policy_rejects_tls_validation_bypasses() {
        for uri in [
            "mongodb://example.com/kavrix?tls=true&tlsAllowInvalidCertificates=true",
            "mongodb://example.com/kavrix?tls=true&tlsInsecure=true",
            "mongodb://example.com/kavrix?tls=true&tlsAllowInvalidHostnames=true",
        ] {
            assert!(
                validate_transport_uri(uri, true).is_err(),
                "{uri} must be rejected"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_transport_requires_owner_only_socket() {
        use std::os::unix::fs::PermissionsExt as _;

        // Unix socket paths have a short platform length limit, so this test
        // uses a deliberately short repository-local path under `target`.
        let directory = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("ms");
        std::fs::create_dir_all(&directory).expect("directory");
        let socket = directory.join(format!("s{}.sock", std::process::id()));
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind socket");
        let uri = format!("mongodb://{}", urlencoded_socket_path(&socket));
        // A freshly bound listener inherits the process umask. Make the two
        // safety states explicit rather than depending on the host umask.
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
            .expect("chmod socket");
        assert!(validate_transport_uri(&uri, false).is_ok());
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666))
            .expect("chmod exposed socket");
        assert!(validate_transport_uri(&uri, false).is_err());
        drop(listener);
        std::fs::remove_file(&socket).expect("remove socket");
        let _ = std::fs::remove_dir(&directory);
    }

    #[cfg(unix)]
    fn urlencoded_socket_path(path: &std::path::Path) -> String {
        // MongoDB URI Unix socket hosts are percent-encoded path strings.
        // Test paths are ASCII, so byte-wise percent encoding of separators is
        // sufficient and avoids adding a dependency.
        path.to_string_lossy()
            .bytes()
            .map(|byte| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    (byte as char).to_string()
                }
                _ => format!("%{byte:02X}"),
            })
            .collect()
    }

    #[test]
    fn client_cache_reuses_by_key_and_evicts_at_the_bound() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cache = super::ClientCache::<String, Arc<AtomicUsize>>::new(2);
        let creations = Arc::new(AtomicUsize::new(0));
        let make = |key: &str| {
            let creations = creations.clone();
            cache
                .get_or_create(key.to_owned(), move || {
                    creations.fetch_add(1, Ordering::Relaxed);
                    Ok::<_, ()>(Arc::new(AtomicUsize::new(0)))
                })
                .expect("infallible creation")
        };

        let first = make("a");
        let second = make("a");
        assert!(
            Arc::ptr_eq(&first, &second),
            "same key must reuse the value"
        );
        assert_eq!(creations.load(Ordering::Relaxed), 1);
        let _ = make("b");
        assert_eq!(creations.load(Ordering::Relaxed), 2);
        // The bound is 2, so a third distinct key clears the cache.
        let _ = make("c");
        assert_eq!(creations.load(Ordering::Relaxed), 3);
        let _ = make("a");
        assert_eq!(creations.load(Ordering::Relaxed), 4);
    }
}
