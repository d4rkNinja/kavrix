//! End-to-end onboarding initialization test under repository-controlled
//! temp directories. This integration test lives in `infrastructure` because
//! it intentionally exercises concrete cryptographic, filesystem, locking,
//! and storage adapters.

#[cfg(test)]
mod tests {
    use crate::infrastructure::crypto::RustCryptoPrimitives;
    use crate::infrastructure::filesystem::LocalProtectedFileSystem;
    use crate::infrastructure::locking::LocalLocking;
    use crate::infrastructure::storage::LocalDatabaseStoreFactory;
    use crate::modules::onboarding::service::{
        ArtifactConsistency, IncompleteInspectionRequest, InitializationReceipt,
        InitializationRequest, NeverCancelled, OnboardingEngine, StorageSelection,
    };

    use crate::security::protection::ProtectedFileSystemPort;
    use crate::security::secrets::SecretString;
    use crate::shared::paths::ProtectedPathBuf;

    fn test_dir() -> std::path::PathBuf {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = format!(
            "e2e-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
            NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("kavrix-test-tmp")
            .join(unique);
        std::fs::create_dir_all(&dir).expect("create test dir");
        crate::infrastructure::windows_acl::harden_test_dir_for_windows(&dir);
        dir
    }

    struct CancelAfterCalls {
        calls: std::cell::Cell<usize>,
        trigger: usize,
    }

    impl crate::modules::onboarding::service::CancellationToken for CancelAfterCalls {
        fn cancelled(&self) -> bool {
            let call = self.calls.get() + 1;
            self.calls.set(call);
            call >= self.trigger
        }
    }

    fn local_request(dir: &std::path::Path) -> InitializationRequest {
        InitializationRequest {
            profile_id: None,
            storage: StorageSelection::File {
                data_file: dir.join("kavrix.vault").to_string_lossy().into_owned(),
            },
            key_file: dir.join("kavrix.key").to_string_lossy().into_owned(),
            recovery_file: dir.join("kavrix.recovery").to_string_lossy().into_owned(),
            vault_name: "Personal".into(),
            master_passphrase: SecretString::new("owner-passphrase-16+".to_string()),
            master_passphrase_confirmation: SecretString::new("owner-passphrase-16+".to_string()),
            recovery_passphrase: SecretString::new("recovery-passphrase-16+".to_string()),
            recovery_passphrase_confirmation: SecretString::new(
                "recovery-passphrase-16+".to_string(),
            ),
            mongo_uri: None,
            config_dir: Some(dir.join("config").to_string_lossy().into_owned()),
        }
    }

    fn prepare_config(dir: &std::path::Path) {
        let config_dir = dir.join("config");
        std::fs::create_dir_all(&config_dir).expect("config dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod config");
        }
        crate::infrastructure::windows_acl::harden_test_dir_for_windows(&config_dir);
    }

    fn engine<'a>(
        crypto: &'a RustCryptoPrimitives,
        fs: &'a LocalProtectedFileSystem,
        locking: &'a LocalLocking,
        stores: &'a LocalDatabaseStoreFactory,
        clock: &'a crate::core::types::time::SystemClock,
    ) -> OnboardingEngine<'a> {
        OnboardingEngine {
            crypto,
            fs,
            locking,
            stores,
            clock,
        }
    }

    #[test]
    fn passphrase_policy_allows_eight_byte_master_but_requires_sixteen_byte_recovery() {
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = engine(&crypto, &fs, &locking, &stores, &clock);
        engine
            .onboarding_validate_passphrase(&SecretString::new("12345678".to_string()))
            .expect("eight-byte master passphrase satisfies the approved policy");
        assert!(
            engine
                .onboarding_validate_passphrase(&SecretString::new("1234567".to_string()))
                .is_err(),
            "seven-byte master passphrase must fail"
        );
        engine
            .onboarding_validate_passphrase_pair(
                &SecretString::new("recovery-pass-16".to_string()),
                &SecretString::new("recovery-pass-16".to_string()),
                true,
            )
            .expect("sixteen-byte recovery passphrase satisfies the stronger policy");
        assert!(
            engine
                .onboarding_validate_passphrase_pair(
                    &SecretString::new("12345678".to_string()),
                    &SecretString::new("12345678".to_string()),
                    true,
                )
                .is_err(),
            "eight-byte recovery passphrase must fail"
        );
    }

    /// Test-only protected-filesystem wrapper that corrupts one selected
    /// artifact on authenticated read-back. It models host/media tampering
    /// without weakening the production filesystem adapter.
    struct CorruptingFs<'a> {
        inner: &'a LocalProtectedFileSystem,
        target_name: &'static str,
        corrupted: std::sync::atomic::AtomicBool,
    }

    impl CorruptingFs<'_> {
        fn new<'a>(
            inner: &'a LocalProtectedFileSystem,
            target_name: &'static str,
        ) -> CorruptingFs<'a> {
            CorruptingFs {
                inner,
                target_name,
                corrupted: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    impl crate::security::protection::ProtectedFileSystemPort for CorruptingFs<'_> {
        fn validate_new_file_destination(
            &self,
            path: &ProtectedPathBuf,
        ) -> Result<(), crate::security::protection::ProtectionError> {
            self.inner.validate_new_file_destination(path)
        }

        fn inspect_path(
            &self,
            path: &ProtectedPathBuf,
        ) -> Result<
            crate::security::protection::PathOccupant,
            crate::security::protection::ProtectionError,
        > {
            self.inner.inspect_path(path)
        }

        fn create_owner_only_file(
            &self,
            path: &ProtectedPathBuf,
            bytes: &[u8],
        ) -> Result<(), crate::security::protection::ProtectionError> {
            self.inner.create_owner_only_file(path, bytes)
        }

        fn replace_owner_only_file(
            &self,
            path: &ProtectedPathBuf,
            bytes: &[u8],
        ) -> Result<(), crate::security::protection::ProtectionError> {
            self.inner.replace_owner_only_file(path, bytes)
        }

        fn read_owner_only_file(
            &self,
            path: &ProtectedPathBuf,
            maximum_bytes: u64,
        ) -> Result<Vec<u8>, crate::security::protection::ProtectionError> {
            let mut bytes = self.inner.read_owner_only_file(path, maximum_bytes)?;
            if path.as_path().file_name().and_then(|name| name.to_str()) == Some(self.target_name)
                && self
                    .corrupted
                    .compare_exchange(
                        false,
                        true,
                        std::sync::atomic::Ordering::SeqCst,
                        std::sync::atomic::Ordering::SeqCst,
                    )
                    .is_ok()
                && let Some(first) = bytes.first_mut()
            {
                *first ^= 0x01;
            }
            Ok(bytes)
        }

        fn ensure_owner_only_directory(
            &self,
            path: &ProtectedPathBuf,
        ) -> Result<(), crate::security::protection::ProtectionError> {
            self.inner.ensure_owner_only_directory(path)
        }

        fn delete_regular_file(
            &self,
            path: &ProtectedPathBuf,
        ) -> Result<(), crate::security::protection::ProtectionError> {
            self.inner.delete_regular_file(path)
        }

        fn remove_empty_directory(
            &self,
            path: &ProtectedPathBuf,
        ) -> Result<(), crate::security::protection::ProtectionError> {
            self.inner.remove_empty_directory(path)
        }

        fn canonicalize_for_comparison(
            &self,
            path: &std::path::Path,
        ) -> Result<std::path::PathBuf, crate::security::protection::ProtectionError> {
            self.inner.canonicalize_for_comparison(path)
        }

        fn canonicalize_operational(
            &self,
            path: &std::path::Path,
        ) -> Result<std::path::PathBuf, crate::security::protection::ProtectionError> {
            self.inner.canonicalize_operational(path)
        }
    }

    /// Test-only filesystem wrapper that performs registry publication and
    /// then reports failure, modeling an ambiguous post-commit host crash or
    /// I/O error without weakening production publication behavior.
    struct PostCommitRegistryFailureFs<'a> {
        inner: &'a LocalProtectedFileSystem,
        failed: std::sync::atomic::AtomicBool,
    }

    impl crate::security::protection::ProtectedFileSystemPort for PostCommitRegistryFailureFs<'_> {
        fn validate_new_file_destination(
            &self,
            path: &ProtectedPathBuf,
        ) -> Result<(), crate::security::protection::ProtectionError> {
            self.inner.validate_new_file_destination(path)
        }

        fn inspect_path(
            &self,
            path: &ProtectedPathBuf,
        ) -> Result<
            crate::security::protection::PathOccupant,
            crate::security::protection::ProtectionError,
        > {
            self.inner.inspect_path(path)
        }

        fn create_owner_only_file(
            &self,
            path: &ProtectedPathBuf,
            bytes: &[u8],
        ) -> Result<(), crate::security::protection::ProtectionError> {
            if path.as_path().file_name().and_then(|name| name.to_str()) == Some("profiles.json")
                && self
                    .failed
                    .compare_exchange(
                        false,
                        true,
                        std::sync::atomic::Ordering::SeqCst,
                        std::sync::atomic::Ordering::SeqCst,
                    )
                    .is_ok()
            {
                self.inner.create_owner_only_file(path, bytes)?;
                return Err(crate::security::protection::ProtectionError::new(
                    crate::security::protection::ProtectionErrorKind::OperationFailed,
                    "injected post-commit registry publication failure",
                ));
            }
            self.inner.create_owner_only_file(path, bytes)
        }

        fn replace_owner_only_file(
            &self,
            path: &ProtectedPathBuf,
            bytes: &[u8],
        ) -> Result<(), crate::security::protection::ProtectionError> {
            self.inner.replace_owner_only_file(path, bytes)
        }

        fn read_owner_only_file(
            &self,
            path: &ProtectedPathBuf,
            maximum_bytes: u64,
        ) -> Result<Vec<u8>, crate::security::protection::ProtectionError> {
            self.inner.read_owner_only_file(path, maximum_bytes)
        }

        fn ensure_owner_only_directory(
            &self,
            path: &ProtectedPathBuf,
        ) -> Result<(), crate::security::protection::ProtectionError> {
            self.inner.ensure_owner_only_directory(path)
        }

        fn delete_regular_file(
            &self,
            path: &ProtectedPathBuf,
        ) -> Result<(), crate::security::protection::ProtectionError> {
            self.inner.delete_regular_file(path)
        }

        fn remove_empty_directory(
            &self,
            path: &ProtectedPathBuf,
        ) -> Result<(), crate::security::protection::ProtectionError> {
            self.inner.remove_empty_directory(path)
        }

        fn canonicalize_for_comparison(
            &self,
            path: &std::path::Path,
        ) -> Result<std::path::PathBuf, crate::security::protection::ProtectionError> {
            self.inner.canonicalize_for_comparison(path)
        }

        fn canonicalize_operational(
            &self,
            path: &std::path::Path,
        ) -> Result<std::path::PathBuf, crate::security::protection::ProtectionError> {
            self.inner.canonicalize_operational(path)
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn initialize_produces_verified_end_to_end_artifacts() {
        let dir = test_dir();
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = OnboardingEngine {
            crypto: &crypto,
            fs: &fs,
            locking: &locking,
            stores: &stores,
            clock: &clock,
        };
        let config_dir = dir.join("config");
        std::fs::create_dir_all(&config_dir).expect("config dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod config");
        }
        crate::infrastructure::windows_acl::harden_test_dir_for_windows(&config_dir);
        let request = InitializationRequest {
            profile_id: None,
            storage: StorageSelection::File {
                data_file: dir.join("kavrix.vault").to_string_lossy().into_owned(),
            },
            key_file: dir.join("kavrix.key").to_string_lossy().into_owned(),
            recovery_file: dir.join("kavrix.recovery").to_string_lossy().into_owned(),
            vault_name: "Personal".into(),
            master_passphrase: SecretString::new("owner-passphrase-16+".to_string()),
            master_passphrase_confirmation: SecretString::new("owner-passphrase-16+".to_string()),
            recovery_passphrase: SecretString::new("recovery-passphrase-16+".to_string()),
            recovery_passphrase_confirmation: SecretString::new(
                "recovery-passphrase-16+".to_string(),
            ),
            mongo_uri: None,
            config_dir: Some(config_dir.to_string_lossy().into_owned()),
        };
        let mut events = Vec::new();
        let receipt = {
            let mut sink = |event: crate::modules::onboarding::service::ProgressEvent| {
                events.push(event.stage);
            };
            engine
                .onboarding_initialize(&request, &NeverCancelled, Some(&mut sink))
                .expect("initialization must succeed")
        };
        // All ten stages emitted exactly once, in order.
        assert_eq!(
            events,
            crate::modules::onboarding::service::PROGRESS_STAGES.to_vec()
        );
        // Artifacts exist and are owner-only protected.
        for artifact in [
            "kavrix.vault",
            "kavrix.key",
            "kavrix.recovery",
            "kavrix.key.database-anchor",
            "kavrix.recovery.database-anchor",
        ] {
            let path = dir.join(artifact);
            assert!(path.exists(), "{artifact} must exist");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "{artifact} must be owner-only");
            }
        }
        // Lock file is released.
        assert!(!dir.join("kavrix.vault.lock").exists());
        // Registry published with the profile selected and no secrets inside.
        let registry_bytes = std::fs::read(config_dir.join("profiles.json")).expect("registry");
        let registry_text = String::from_utf8(registry_bytes).expect("utf8");
        assert!(registry_text.contains("\"current\":\"default\""));
        assert!(!registry_text.contains("uri"));
        assert!(!registry_text.contains("passphrase"));
        // Key file reopens with the master passphrase and binds the receipt.
        let key_path = ProtectedPathBuf::new(dir.join("kavrix.key")).expect("path");
        let key_bytes = fs
            .read_owner_only_file(
                &key_path,
                crate::modules::database::keyfile::KEYFILE_MAX_BYTES,
            )
            .expect("read key file");
        let (_portable, database_id, slot_id) = crate::modules::database::keyfile::open_key_file(
            &crypto,
            &key_bytes,
            b"owner-passphrase-16+",
        )
        .expect("key file must authenticate");
        assert_eq!(database_id, receipt.database_id);
        assert_eq!(slot_id, receipt.key_slot_id);
        // Wrong passphrase fails authentication.
        assert!(
            crate::modules::database::keyfile::open_key_file(
                &crypto,
                &key_bytes,
                b"wrong-passphrase-16+"
            )
            .is_err()
        );
        // Recovery kit reopens with the recovery passphrase.
        let recovery_path = ProtectedPathBuf::new(dir.join("kavrix.recovery")).expect("path");
        let kit_bytes = fs
            .read_owner_only_file(
                &recovery_path,
                crate::modules::recovery::kit::RECOVERY_KIT_MAX_BYTES,
            )
            .expect("read kit");
        let (_recovery_key, rdb, rslot) = crate::modules::recovery::kit::open_recovery_kit(
            &crypto,
            &kit_bytes,
            b"recovery-passphrase-16+",
        )
        .expect("kit must authenticate");
        assert_eq!(rdb, receipt.database_id);
        assert_eq!(rslot, receipt.recovery_slot_id);
        // The container is canonical and re-parseable with strict validation.
        let container_bytes = std::fs::read(dir.join("kavrix.vault")).expect("container");
        let container = crate::modules::database::documents::container_from_bytes(&container_bytes)
            .expect("container must parse strictly");
        assert_eq!(container.database.id, receipt.database_id);
        assert_eq!(container.database.revision, 2);
        assert_eq!(container.vaults.len(), 1);
        assert_eq!(container.vaults[0].id, receipt.vault_id);
        assert_eq!(container.vaults[0].database_revision, 1);
        assert_eq!(container.database.recovery_slots.len(), 1);
        // Completed initialization has no incomplete-setup evidence when the
        // exact non-secret artifact locations are supplied. This inspection is
        // metadata-only and does not decrypt artifacts.
        let inspection = engine
            .onboarding_inspect_incomplete(&IncompleteInspectionRequest {
                profile_id: Some("default".into()),
                storage: Some(request.storage.clone()),
                key_file: Some(request.key_file.clone()),
                recovery_file: Some(request.recovery_file.clone()),
                config_dir: request.config_dir.clone(),
                mongo_uri: None,
            })
            .expect("inspection must use explicit non-secret artifact locations");
        assert_eq!(inspection.assessment, "complete-no-incomplete-evidence");
        assert!(inspection.profile_registered);
        assert!(inspection.lock_file.is_vacant());
        assert_eq!(
            inspection.recovery_anchor_file,
            crate::security::protection::PathOccupant::ProtectedFile { size: 407 }
        );
        // A second initialization over the same destinations fails closed.
        let request2 = InitializationRequest {
            profile_id: Some("second".into()),
            storage: StorageSelection::File {
                data_file: dir.join("kavrix.vault").to_string_lossy().into_owned(),
            },
            key_file: dir.join("other.key").to_string_lossy().into_owned(),
            recovery_file: dir.join("other.recovery").to_string_lossy().into_owned(),
            vault_name: "Other".into(),
            master_passphrase: SecretString::new("owner-passphrase-16+".to_string()),
            master_passphrase_confirmation: SecretString::new("owner-passphrase-16+".to_string()),
            recovery_passphrase: SecretString::new("recovery-passphrase-16+".to_string()),
            recovery_passphrase_confirmation: SecretString::new(
                "recovery-passphrase-16+".to_string(),
            ),
            mongo_uri: None,
            config_dir: Some(config_dir.to_string_lossy().into_owned()),
        };
        let failure = engine
            .onboarding_initialize(&request2, &NeverCancelled, None)
            .expect_err("existing data file must fail closed");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::ExistingInstallation
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn cancellation_before_datastore_mutation_removes_only_invocation_key_artifact() {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = engine(&crypto, &fs, &locking, &stores, &clock);
        let request = local_request(&dir);
        let token = CancelAfterCalls {
            calls: std::cell::Cell::new(0),
            trigger: 4,
        };
        let failure = engine
            .onboarding_initialize(&request, &token, None)
            .expect_err("cancellation must fail initialization");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::Cancelled
        );
        assert!(!dir.join("kavrix.key").exists());
        assert!(!dir.join("kavrix.vault").exists());
        assert!(!dir.join("config").join("profiles.json").exists());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn cancellation_after_datastore_mutation_retains_key_and_datastore_together() {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = engine(&crypto, &fs, &locking, &stores, &clock);
        let request = local_request(&dir);
        let token = CancelAfterCalls {
            calls: std::cell::Cell::new(0),
            trigger: 5,
        };
        let failure = engine
            .onboarding_initialize(&request, &token, None)
            .expect_err("post-mutation cancellation must fail initialization");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::Incomplete
        );
        assert!(dir.join("kavrix.key").exists());
        assert!(dir.join("kavrix.vault").exists());
        assert!(!dir.join("config").join("profiles.json").exists());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum StoreFailurePoint {
        /// The first mutating storage operation itself fails. This is the
        /// regression case for the mutation-boundary defect: the operation's
        /// outcome cannot always be proven negative, so the failure must be
        /// reconciled as post-mutation with every artifact retained.
        DatabaseCreation,
        BeforeVaultMutation,
        BeforeRecoveryCatalogMutation,
        /// The vault transaction reports an outcome-uncertain store error,
        /// the exact shape produced by uncertain commit outcomes (for example
        /// a MongoDB write-concern timeout or an error after commit).
        AmbiguousVaultMutation,
    }

    struct FailingStore<'a> {
        inner: Box<dyn crate::modules::database::store::DatabaseStorePort + 'a>,
        point: StoreFailurePoint,
    }

    impl crate::modules::database::store::DatabaseStorePort for FailingStore<'_> {
        fn create_database(
            &mut self,
            database: &crate::modules::database::documents::DatabaseDocument,
        ) -> Result<(), crate::modules::database::store::StoreError> {
            if self.point == StoreFailurePoint::DatabaseCreation {
                return Err(crate::modules::database::store::StoreError::Operation);
            }
            self.inner.create_database(database)
        }

        fn create_vault_transactional(
            &mut self,
            database: &crate::modules::database::documents::DatabaseDocument,
            expected_revision: u64,
            vault: &crate::modules::database::documents::VaultDocument,
        ) -> Result<(), crate::modules::database::store::StoreError> {
            if self.point == StoreFailurePoint::BeforeVaultMutation {
                return Err(crate::modules::database::store::StoreError::Operation);
            }
            if self.point == StoreFailurePoint::AmbiguousVaultMutation {
                return Err(crate::modules::database::store::StoreError::Ambiguous);
            }
            self.inner
                .create_vault_transactional(database, expected_revision, vault)
        }

        fn update_database(
            &mut self,
            database: &crate::modules::database::documents::DatabaseDocument,
            expected_revision: u64,
        ) -> Result<(), crate::modules::database::store::StoreError> {
            if self.point == StoreFailurePoint::BeforeRecoveryCatalogMutation {
                return Err(crate::modules::database::store::StoreError::Operation);
            }
            self.inner.update_database(database, expected_revision)
        }

        fn read_database(
            &mut self,
            database_id: &str,
        ) -> Result<
            Option<crate::modules::database::documents::DatabaseDocument>,
            crate::modules::database::store::StoreError,
        > {
            self.inner.read_database(database_id)
        }

        fn read_vault(
            &mut self,
            database_id: &str,
            vault_id: &str,
        ) -> Result<
            Option<crate::modules::database::documents::VaultDocument>,
            crate::modules::database::store::StoreError,
        > {
            self.inner.read_vault(database_id, vault_id)
        }

        fn update_vault(
            &mut self,
            vault: &crate::modules::database::documents::VaultDocument,
            expected_revision: u64,
        ) -> Result<(), crate::modules::database::store::StoreError> {
            self.inner.update_vault(vault, expected_revision)
        }

        fn delete_vault_transactional(
            &mut self,
            _database: &crate::modules::database::documents::DatabaseDocument,
            _expected_database_revision: u64,
            _vault_id: &str,
            _expected_vault_revision: u64,
        ) -> Result<(), crate::modules::database::store::StoreError> {
            Err(crate::modules::database::store::StoreError::Unsupported)
        }

        fn list_vaults(
            &mut self,
            database_id: &str,
        ) -> Result<
            Vec<crate::modules::database::documents::VaultDocument>,
            crate::modules::database::store::StoreError,
        > {
            self.inner.list_vaults(database_id)
        }

        fn inspect_contents(
            &mut self,
        ) -> Result<
            crate::modules::database::store::StoreInspection,
            crate::modules::database::store::StoreError,
        > {
            self.inner.inspect_contents()
        }
    }

    struct StoreFailureFactory<'a> {
        inner: &'a LocalDatabaseStoreFactory,
        point: StoreFailurePoint,
    }

    impl crate::modules::database::store::DatabaseStoreFactoryPort for StoreFailureFactory<'_> {
        fn file_store<'a>(
            &'a self,
            fs: &'a dyn crate::security::protection::ProtectedFileSystemPort,
            path: crate::shared::paths::ProtectedPathBuf,
        ) -> Box<dyn crate::modules::database::store::DatabaseStorePort + 'a> {
            Box::new(FailingStore {
                inner: self.inner.file_store(fs, path),
                point: self.point,
            })
        }

        fn mongo_store(
            &self,
            uri: &str,
            database: &str,
            database_collection: &str,
            vault_collection: &str,
            allow_insecure_transport: bool,
        ) -> Result<
            Box<dyn crate::modules::database::store::DatabaseStorePort>,
            crate::modules::database::store::StoreError,
        > {
            self.inner.mongo_store(
                uri,
                database,
                database_collection,
                vault_collection,
                allow_insecure_transport,
            )
        }

        fn validate_mongo_transport(
            &self,
            uri: &str,
            allow_insecure_transport: bool,
        ) -> Result<(), crate::modules::database::store::StoreError> {
            self.inner
                .validate_mongo_transport(uri, allow_insecure_transport)
        }

        fn probe_mongo(
            &self,
            uri: &str,
            allow_insecure_transport: bool,
        ) -> crate::modules::database::store::StoreProbe {
            self.inner.probe_mongo(uri, allow_insecure_transport)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum MemoryFailureMode {
        None,
        Connect,
        InvalidRead,
        ConnectionRead,
    }

    #[derive(Default)]
    struct MemoryMongoState {
        databases: std::collections::HashMap<
            String,
            crate::modules::database::documents::DatabaseDocument,
        >,
        vaults:
            std::collections::HashMap<String, crate::modules::database::documents::VaultDocument>,
    }

    struct MemoryMongoStore {
        state: std::sync::Arc<std::sync::Mutex<MemoryMongoState>>,
        failure_mode: std::sync::Arc<std::sync::Mutex<MemoryFailureMode>>,
    }

    impl MemoryMongoStore {
        fn mode(&self) -> MemoryFailureMode {
            *self.failure_mode.lock().expect("memory failure mode lock")
        }
    }

    impl crate::modules::database::store::DatabaseStorePort for MemoryMongoStore {
        fn create_database(
            &mut self,
            database: &crate::modules::database::documents::DatabaseDocument,
        ) -> Result<(), crate::modules::database::store::StoreError> {
            let mut state = self.state.lock().expect("memory mongo lock");
            if state.databases.contains_key(&database.id) {
                return Err(crate::modules::database::store::StoreError::Conflict);
            }
            state
                .databases
                .insert(database.id.clone(), database.clone());
            Ok(())
        }

        fn create_vault_transactional(
            &mut self,
            database: &crate::modules::database::documents::DatabaseDocument,
            expected_revision: u64,
            vault: &crate::modules::database::documents::VaultDocument,
        ) -> Result<(), crate::modules::database::store::StoreError> {
            let mut state = self.state.lock().expect("memory mongo lock");
            if state
                .databases
                .get(&database.id)
                .is_none_or(|stored| stored.revision != expected_revision)
                || state.vaults.contains_key(&vault.id)
            {
                return Err(crate::modules::database::store::StoreError::Conflict);
            }
            state
                .databases
                .insert(database.id.clone(), database.clone());
            state.vaults.insert(vault.id.clone(), vault.clone());
            Ok(())
        }

        fn update_database(
            &mut self,
            database: &crate::modules::database::documents::DatabaseDocument,
            expected_revision: u64,
        ) -> Result<(), crate::modules::database::store::StoreError> {
            let mut state = self.state.lock().expect("memory mongo lock");
            if state
                .databases
                .get(&database.id)
                .is_none_or(|stored| stored.revision != expected_revision)
            {
                return Err(crate::modules::database::store::StoreError::Conflict);
            }
            state
                .databases
                .insert(database.id.clone(), database.clone());
            Ok(())
        }

        fn read_database(
            &mut self,
            database_id: &str,
        ) -> Result<
            Option<crate::modules::database::documents::DatabaseDocument>,
            crate::modules::database::store::StoreError,
        > {
            match self.mode() {
                MemoryFailureMode::InvalidRead => {
                    return Err(crate::modules::database::store::StoreError::Invalid);
                }
                MemoryFailureMode::ConnectionRead => {
                    return Err(crate::modules::database::store::StoreError::Connection);
                }
                MemoryFailureMode::None | MemoryFailureMode::Connect => {}
            }
            Ok(self
                .state
                .lock()
                .expect("memory mongo lock")
                .databases
                .get(database_id)
                .cloned())
        }

        fn read_vault(
            &mut self,
            database_id: &str,
            vault_id: &str,
        ) -> Result<
            Option<crate::modules::database::documents::VaultDocument>,
            crate::modules::database::store::StoreError,
        > {
            Ok(self
                .state
                .lock()
                .expect("memory mongo lock")
                .vaults
                .values()
                .find(|vault| vault.database_id == database_id && vault.id == vault_id)
                .cloned())
        }

        fn update_vault(
            &mut self,
            vault: &crate::modules::database::documents::VaultDocument,
            expected_revision: u64,
        ) -> Result<(), crate::modules::database::store::StoreError> {
            let mut state = self.state.lock().expect("memory mongo lock");
            let Some(existing) = state
                .vaults
                .values()
                .find(|existing| {
                    existing.database_id == vault.database_id && existing.id == vault.id
                })
                .cloned()
            else {
                return Err(crate::modules::database::store::StoreError::Conflict);
            };
            if existing.revision != expected_revision || vault.revision != expected_revision + 1 {
                return Err(crate::modules::database::store::StoreError::Conflict);
            }
            state.vaults.insert(vault.id.clone(), vault.clone());
            Ok(())
        }

        fn delete_vault_transactional(
            &mut self,
            _database: &crate::modules::database::documents::DatabaseDocument,
            _expected_database_revision: u64,
            _vault_id: &str,
            _expected_vault_revision: u64,
        ) -> Result<(), crate::modules::database::store::StoreError> {
            Err(crate::modules::database::store::StoreError::Unsupported)
        }

        fn list_vaults(
            &mut self,
            database_id: &str,
        ) -> Result<
            Vec<crate::modules::database::documents::VaultDocument>,
            crate::modules::database::store::StoreError,
        > {
            match self.mode() {
                MemoryFailureMode::InvalidRead => {
                    return Err(crate::modules::database::store::StoreError::Invalid);
                }
                MemoryFailureMode::ConnectionRead => {
                    return Err(crate::modules::database::store::StoreError::Connection);
                }
                MemoryFailureMode::None | MemoryFailureMode::Connect => {}
            }
            Ok(self
                .state
                .lock()
                .expect("memory mongo lock")
                .vaults
                .values()
                .filter(|vault| vault.database_id == database_id)
                .cloned()
                .collect())
        }

        fn inspect_contents(
            &mut self,
        ) -> Result<
            crate::modules::database::store::StoreInspection,
            crate::modules::database::store::StoreError,
        > {
            match self.mode() {
                MemoryFailureMode::ConnectionRead => {
                    return Err(crate::modules::database::store::StoreError::Connection);
                }
                MemoryFailureMode::None
                | MemoryFailureMode::Connect
                | MemoryFailureMode::InvalidRead => {}
            }
            let malformed = usize::from(self.mode() == MemoryFailureMode::InvalidRead);
            let state = self.state.lock().expect("memory mongo lock");
            Ok(crate::modules::database::store::StoreInspection {
                database_records: if malformed == 0 {
                    state.databases.values().cloned().collect()
                } else {
                    Vec::new()
                },
                malformed_database_records: malformed,
                vault_records: state.vaults.values().cloned().collect(),
                malformed_vault_records: 0,
            })
        }
    }

    struct MemoryMongoFactory {
        inner: LocalDatabaseStoreFactory,
        state: std::sync::Arc<std::sync::Mutex<MemoryMongoState>>,
        failure_mode: std::sync::Arc<std::sync::Mutex<MemoryFailureMode>>,
    }

    impl MemoryMongoFactory {
        fn new() -> Self {
            Self {
                inner: LocalDatabaseStoreFactory::new(),
                state: std::sync::Arc::new(std::sync::Mutex::new(MemoryMongoState::default())),
                failure_mode: std::sync::Arc::new(std::sync::Mutex::new(MemoryFailureMode::None)),
            }
        }

        fn set_failure_mode(&self, mode: MemoryFailureMode) {
            *self.failure_mode.lock().expect("memory failure mode lock") = mode;
        }
    }

    impl crate::modules::database::store::DatabaseStoreFactoryPort for MemoryMongoFactory {
        fn file_store<'a>(
            &'a self,
            fs: &'a dyn crate::security::protection::ProtectedFileSystemPort,
            path: crate::shared::paths::ProtectedPathBuf,
        ) -> Box<dyn crate::modules::database::store::DatabaseStorePort + 'a> {
            self.inner.file_store(fs, path)
        }

        fn mongo_store(
            &self,
            _uri: &str,
            _database: &str,
            _database_collection: &str,
            _vault_collection: &str,
            _allow_insecure_transport: bool,
        ) -> Result<
            Box<dyn crate::modules::database::store::DatabaseStorePort>,
            crate::modules::database::store::StoreError,
        > {
            if self
                .failure_mode
                .lock()
                .expect("memory failure mode lock")
                .eq(&MemoryFailureMode::Connect)
            {
                return Err(crate::modules::database::store::StoreError::Connection);
            }
            Ok(Box::new(MemoryMongoStore {
                state: std::sync::Arc::clone(&self.state),
                failure_mode: std::sync::Arc::clone(&self.failure_mode),
            }))
        }

        fn validate_mongo_transport(
            &self,
            _uri: &str,
            _allow_insecure_transport: bool,
        ) -> Result<(), crate::modules::database::store::StoreError> {
            Ok(())
        }

        fn probe_mongo(
            &self,
            _uri: &str,
            _allow_insecure_transport: bool,
        ) -> crate::modules::database::store::StoreProbe {
            let connect_failure = self
                .failure_mode
                .lock()
                .expect("memory failure mode lock")
                .eq(&MemoryFailureMode::Connect);
            crate::modules::database::store::StoreProbe {
                ok: !connect_failure,
                transaction_capable: !connect_failure,
                detail: if connect_failure {
                    "memory mongo unavailable".into()
                } else {
                    "memory mongo transaction-capable".into()
                },
            }
        }
    }

    fn mongo_request(dir: &std::path::Path) -> InitializationRequest {
        let mut request = local_request(dir);
        request.storage = StorageSelection::MongoDb {
            database: "kavrix".into(),
            database_collection: "databases".into(),
            vault_collection: "vaults".into(),
            allow_insecure_transport: false,
        };
        request.mongo_uri = Some(SecretString::new("mongodb://127.0.0.1:27017/kavrix"));
        request
    }

    fn inspection_query(
        request: &InitializationRequest,
        mongo_uri: Option<SecretString>,
    ) -> IncompleteInspectionRequest {
        IncompleteInspectionRequest {
            profile_id: Some("default".into()),
            storage: Some(request.storage.clone()),
            key_file: Some(request.key_file.clone()),
            recovery_file: Some(request.recovery_file.clone()),
            config_dir: request.config_dir.clone(),
            mongo_uri,
        }
    }

    fn initialized_memory_mongo(
        dir: &std::path::Path,
    ) -> (
        MemoryMongoFactory,
        InitializationRequest,
        InitializationReceipt,
    ) {
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = MemoryMongoFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let request = mongo_request(dir);
        let receipt = {
            let engine = OnboardingEngine {
                crypto: &crypto,
                fs: &fs,
                locking: &locking,
                stores: &stores,
                clock: &clock,
            };
            engine
                .onboarding_initialize(&request, &NeverCancelled, None)
                .expect("memory MongoDB initialization must succeed")
        };
        (stores, request, receipt)
    }

    #[test]
    fn mongodb_preexisting_records_block_initialization_before_mutation() {
        let first_dir = test_dir();
        prepare_config(&first_dir);
        let (stores, _first_request, _first_receipt) = initialized_memory_mongo(&first_dir);
        let initial_database_count = stores
            .state
            .lock()
            .expect("memory mongo lock")
            .databases
            .len();
        let initial_vault_count = stores.state.lock().expect("memory mongo lock").vaults.len();

        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = OnboardingEngine {
            crypto: &crypto,
            fs: &fs,
            locking: &locking,
            stores: &stores,
            clock: &clock,
        };
        let request = mongo_request(&dir);
        let failure = engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect_err("occupied MongoDB collections must block initialization");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::ExistingInstallation
        );
        assert!(
            failure
                .message
                .contains("already contain initialization records"),
            "occupancy failure must name the blocking collections"
        );
        assert!(!dir.join("kavrix.key").exists());
        assert!(!dir.join("kavrix.key.database-anchor").exists());
        assert!(!dir.join("kavrix.recovery").exists());
        let state = stores.state.lock().expect("memory mongo lock");
        assert_eq!(state.databases.len(), initial_database_count);
        assert_eq!(state.vaults.len(), initial_vault_count);
        drop(state);
        std::fs::remove_dir_all(&first_dir).expect("cleanup first");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    fn inspect_initialized_memory_mongo(
        stores: &MemoryMongoFactory,
        query: &IncompleteInspectionRequest,
    ) -> crate::modules::onboarding::service::IncompleteInspection {
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = OnboardingEngine {
            crypto: &crypto,
            fs: &fs,
            locking: &locking,
            stores,
            clock: &clock,
        };
        engine
            .onboarding_inspect_incomplete(query)
            .expect("memory MongoDB inspection must return evidence")
    }

    fn persisted_container_revision(dir: &std::path::Path) -> u64 {
        let bytes = std::fs::read(dir.join("kavrix.vault")).expect("container bytes");
        crate::modules::database::documents::container_from_bytes(&bytes)
            .expect("container must parse")
            .database
            .revision
    }

    fn persisted_owner_anchor_revision(dir: &std::path::Path) -> u64 {
        let bytes = std::fs::read(dir.join("kavrix.key.database-anchor")).expect("anchor bytes");
        let (metadata, _) = crate::modules::database::documents::revision_anchor_parse(&bytes)
            .expect("anchor must parse");
        metadata
            .get("databaseRevision")
            .and_then(serde_json::Value::as_u64)
            .expect("anchor revision")
    }

    fn datastore_failure_retains_matching_stage_anchor(
        point: StoreFailurePoint,
        expected_revision: u64,
    ) {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let real_stores = LocalDatabaseStoreFactory::new();
        let stores = StoreFailureFactory {
            inner: &real_stores,
            point,
        };
        let clock = crate::core::types::time::SystemClock;
        let engine = OnboardingEngine {
            crypto: &crypto,
            fs: &fs,
            locking: &locking,
            stores: &stores,
            clock: &clock,
        };
        let request = local_request(&dir);
        let failure = engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect_err("injected datastore mutation failure");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::Incomplete
        );
        assert!(
            failure.message.contains("incomplete setup inspection"),
            "post-mutation failure must direct operators to non-destructive inspection"
        );
        assert_eq!(persisted_container_revision(&dir), expected_revision);
        assert_eq!(persisted_owner_anchor_revision(&dir), expected_revision);
        assert!(dir.join("kavrix.key").exists());
        assert!(!dir.join("kavrix.recovery").exists());
        assert!(!dir.join("kavrix.recovery.database-anchor").exists());
        assert!(!dir.join("config").join("profiles.json").exists());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn failure_before_vault_mutation_leaves_revision_zero_anchor_with_datastore() {
        datastore_failure_retains_matching_stage_anchor(StoreFailurePoint::BeforeVaultMutation, 0);
    }

    #[test]
    fn failure_before_recovery_catalog_mutation_leaves_revision_one_anchor_with_datastore() {
        datastore_failure_retains_matching_stage_anchor(
            StoreFailurePoint::BeforeRecoveryCatalogMutation,
            1,
        );
    }

    #[test]
    fn failure_during_database_creation_is_post_mutation_and_retains_owner_key() {
        // Regression for the mutation-boundary defect: when the first
        // mutating storage operation itself fails, the outcome cannot be
        // proven negative (server-side application and post-commit validation
        // are not atomic with their error responses). Initialization must
        // therefore reconcile the failure as post-mutation, retaining the
        // owner key with the inspection guidance, instead of deleting the key
        // as though nothing had been attempted.
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let real_stores = LocalDatabaseStoreFactory::new();
        let stores = StoreFailureFactory {
            inner: &real_stores,
            point: StoreFailurePoint::DatabaseCreation,
        };
        let clock = crate::core::types::time::SystemClock;
        let engine = OnboardingEngine {
            crypto: &crypto,
            fs: &fs,
            locking: &locking,
            stores: &stores,
            clock: &clock,
        };
        let request = local_request(&dir);
        let failure = engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect_err("injected database creation failure");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::Incomplete
        );
        assert!(
            failure.message.contains("incomplete setup inspection"),
            "first-mutation failure must direct operators to non-destructive inspection"
        );
        assert!(
            failure.message.contains("nothing was deleted"),
            "post-mutation guidance must state retention definitively"
        );
        assert!(
            dir.join("kavrix.key").exists(),
            "owner key must be retained because the mutation outcome is unproven"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn ambiguous_store_failure_is_reported_as_uncertain_outcome() {
        // An outcome-uncertain mutation failure (the exact shape produced by
        // uncertain commit outcomes) must stay ambiguous rather than being
        // flattened into ordinary incompleteness, because the installation
        // could be partially or even fully applied.
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let real_stores = LocalDatabaseStoreFactory::new();
        let stores = StoreFailureFactory {
            inner: &real_stores,
            point: StoreFailurePoint::AmbiguousVaultMutation,
        };
        let clock = crate::core::types::time::SystemClock;
        let engine = OnboardingEngine {
            crypto: &crypto,
            fs: &fs,
            locking: &locking,
            stores: &stores,
            clock: &clock,
        };
        let request = local_request(&dir);
        let failure = engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect_err("injected ambiguous mutation failure");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::Ambiguous
        );
        assert!(
            failure.message.contains("outcome"),
            "ambiguous failure must describe the uncertain outcome"
        );
        assert!(
            failure.message.contains("incomplete setup inspection"),
            "ambiguous failure must direct operators to non-destructive inspection"
        );
        assert!(
            dir.join("kavrix.key").exists(),
            "owner key must be retained for an uncertain outcome"
        );
        assert_eq!(
            persisted_container_revision(&dir),
            0,
            "only the revision-zero mutation committed before the ambiguous failure"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn mongodb_occupancy_scan_failure_blocks_initialization_before_mutation() {
        // A failed occupancy scan must fail closed before any mutation: the
        // collections' contents could not be established, so initialization
        // must not write into them, must not leave artifact debris behind,
        // and must not claim post-mutation state.
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = MemoryMongoFactory::new();
        stores.set_failure_mode(MemoryFailureMode::ConnectionRead);
        let clock = crate::core::types::time::SystemClock;
        let engine = OnboardingEngine {
            crypto: &crypto,
            fs: &fs,
            locking: &locking,
            stores: &stores,
            clock: &clock,
        };
        let request = mongo_request(&dir);
        let failure = engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect_err("unscannable collections must block initialization");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::Connection
        );
        assert!(
            !failure.message.contains("incomplete setup inspection"),
            "pre-mutation failure must not claim post-mutation state"
        );
        assert!(
            !dir.join("kavrix.key").exists(),
            "scan failure happens before artifact creation"
        );
        assert!(!dir.join("kavrix.key.database-anchor").exists());
        assert!(!dir.join("kavrix.recovery").exists());
        let state = stores.state.lock().expect("memory mongo lock");
        assert!(
            state.databases.is_empty() && state.vaults.is_empty(),
            "scan failure must happen before any server-side mutation"
        );
        drop(state);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn validation_rejects_control_bearing_passphrases_without_artifacts() {
        // Passphrases are contractually single-line UTF-8 secrets. NUL,
        // carriage return, and line-feed bytes in either passphrase position
        // reject validation before any artifact creation.
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = validation_engine(&crypto, &fs, &locking, &stores, &clock);

        for (label, mutate) in [
            (
                "carriage return in master passphrase",
                Box::new(|request: &mut InitializationRequest| {
                    request.master_passphrase = SecretString::new("owner-passphrase\r16+");
                    request.master_passphrase_confirmation =
                        SecretString::new("owner-passphrase\r16+");
                }) as Box<dyn FnOnce(&mut InitializationRequest)>,
            ),
            (
                "NUL in master passphrase",
                Box::new(|request: &mut InitializationRequest| {
                    request.master_passphrase = SecretString::new("owner-passphras\0e16+");
                    request.master_passphrase_confirmation =
                        SecretString::new("owner-passphras\0e16+");
                }),
            ),
            (
                "line feed in recovery passphrase",
                Box::new(|request: &mut InitializationRequest| {
                    request.recovery_passphrase = SecretString::new("recovery-pass\nphrase16+");
                    request.recovery_passphrase_confirmation =
                        SecretString::new("recovery-pass\nphrase16+");
                }),
            ),
            (
                "NUL in recovery passphrase",
                Box::new(|request: &mut InitializationRequest| {
                    request.recovery_passphrase = SecretString::new("recovery-pass\0phrase16+");
                    request.recovery_passphrase_confirmation =
                        SecretString::new("recovery-pass\0phrase16+");
                }),
            ),
        ] {
            let mut request = local_request(&dir);
            mutate(&mut request);
            let failure = engine.validate_request(&request).expect_err(label);
            assert_eq!(
                failure.category,
                crate::modules::onboarding::service::FailureCategory::Validation,
                "{label}"
            );
            assert!(
                failure.message.contains("single line") || failure.message.contains("NUL"),
                "{label}: control rejection must name the violated shape"
            );
            assert!(!dir.join("kavrix.key").exists(), "{label}");
            assert!(!dir.join("kavrix.vault").exists(), "{label}");
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn initialization_with_mixed_case_artifact_names_succeeds() {
        // Operational canonicalization must preserve real component casing
        // rather than case-folding, so mixed-case artifact names flow through
        // initialization unchanged and every derived artifact (anchors, lock,
        // registry) is written with the operator-requested spelling.
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = OnboardingEngine {
            crypto: &crypto,
            fs: &fs,
            locking: &locking,
            stores: &stores,
            clock: &clock,
        };
        let mut request = local_request(&dir);
        request.key_file = dir.join("OwNeR.KeY").to_string_lossy().into_owned();
        request.recovery_file = dir.join("ReCoVeRy.KiT").to_string_lossy().into_owned();
        let receipt = engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect("mixed-case initialization must succeed");
        assert!(receipt.recovery_ready);
        assert!(
            dir.join("OwNeR.KeY").exists(),
            "owner key keeps the requested casing"
        );
        assert!(dir.join("OwNeR.KeY.database-anchor").exists());
        assert!(dir.join("ReCoVeRy.KiT").exists());
        assert!(dir.join("ReCoVeRy.KiT.database-anchor").exists());
        assert!(dir.join("kavrix.vault").exists());
        assert!(
            !dir.join("kavrix.vault.lock").exists(),
            "locks release after completion"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn post_commit_registry_publication_error_is_ambiguous_and_reconcilable() {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let real_fs = LocalProtectedFileSystem::new();
        let fs = PostCommitRegistryFailureFs {
            inner: &real_fs,
            failed: std::sync::atomic::AtomicBool::new(false),
        };
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = OnboardingEngine {
            crypto: &crypto,
            fs: &fs,
            locking: &locking,
            stores: &stores,
            clock: &clock,
        };
        let request = local_request(&dir);
        let error = engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect_err("injected post-commit failure must not report success");
        assert_eq!(
            error.category,
            crate::modules::onboarding::service::FailureCategory::Ambiguous
        );
        let inspection = engine
            .onboarding_inspect_incomplete(&IncompleteInspectionRequest {
                profile_id: Some("default".into()),
                storage: Some(request.storage.clone()),
                key_file: Some(request.key_file.clone()),
                recovery_file: Some(request.recovery_file.clone()),
                config_dir: request.config_dir.clone(),
                mongo_uri: None,
            })
            .expect("post-commit inspection");
        assert_eq!(inspection.assessment, "complete-no-incomplete-evidence");
        assert!(inspection.profile_registered);
        assert_eq!(inspection.data_consistency, ArtifactConsistency::Consistent);
        assert_eq!(inspection.key_consistency, ArtifactConsistency::Consistent);
        assert_eq!(
            inspection.recovery_consistency,
            ArtifactConsistency::Consistent
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn validation_rejects_casefolded_artifact_collision() {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = engine(&crypto, &fs, &locking, &stores, &clock);
        let mut request = local_request(&dir);
        request.key_file = dir.join("KAVRIX.KEY").to_string_lossy().into_owned();
        request.recovery_file = dir.join("kavrix.key").to_string_lossy().into_owned();
        let error = engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect_err("case-folded collision must fail closed");
        assert_eq!(
            error.category,
            crate::modules::onboarding::service::FailureCategory::Validation
        );
        assert!(error.message.contains("distinct paths"));
        assert!(!dir.join("KAVRIX.KEY").exists());
        assert!(!dir.join("kavrix.key").exists());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    fn inspect_failed_revision_zero_after(
        tamper: impl FnOnce(&std::path::Path),
    ) -> crate::modules::onboarding::service::IncompleteInspection {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let real_stores = LocalDatabaseStoreFactory::new();
        let stores = StoreFailureFactory {
            inner: &real_stores,
            point: StoreFailurePoint::BeforeVaultMutation,
        };
        let clock = crate::core::types::time::SystemClock;
        let engine = OnboardingEngine {
            crypto: &crypto,
            fs: &fs,
            locking: &locking,
            stores: &stores,
            clock: &clock,
        };
        let request = local_request(&dir);
        let inspection_query = IncompleteInspectionRequest {
            profile_id: Some("default".into()),
            storage: Some(request.storage.clone()),
            key_file: Some(request.key_file.clone()),
            recovery_file: Some(request.recovery_file.clone()),
            config_dir: request.config_dir.clone(),
            mongo_uri: None,
        };
        let _failure = engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect_err("fixture setup requires injected revision-zero failure");
        tamper(&dir);
        let inspection = engine
            .onboarding_inspect_incomplete(&inspection_query)
            .expect("inspection must be available for partial artifacts");
        std::fs::remove_dir_all(&dir).expect("cleanup");
        inspection
    }

    #[test]
    fn coherent_revision_zero_partial_is_retained_without_false_retry_claim() {
        let inspection = inspect_failed_revision_zero_after(|_dir| {});
        assert_eq!(inspection.assessment, "partial-artifacts-coherent-retained");
        assert_eq!(inspection.data_consistency, ArtifactConsistency::Consistent);
        assert_eq!(inspection.key_consistency, ArtifactConsistency::Consistent);
        assert_eq!(
            inspection.anchor_consistency,
            ArtifactConsistency::Consistent
        );
    }

    #[test]
    fn malformed_owner_key_makes_partial_artifacts_inconsistent() {
        let inspection = inspect_failed_revision_zero_after(|dir| {
            std::fs::write(
                dir.join("kavrix.key"),
                b"not-a-key-file
",
            )
            .expect("tamper key");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(
                    dir.join("kavrix.key"),
                    std::fs::Permissions::from_mode(0o600),
                )
                .expect("chmod key");
            }
        });
        assert_eq!(inspection.assessment, "partial-artifacts-inconsistent");
        assert_eq!(
            inspection.key_consistency,
            ArtifactConsistency::Inconsistent
        );
    }

    #[test]
    fn mismatched_anchor_revision_makes_partial_artifacts_inconsistent() {
        let inspection = inspect_failed_revision_zero_after(|dir| {
            let path = dir.join("kavrix.key.database-anchor");
            let bytes = std::fs::read(&path).expect("read anchor");
            let text = String::from_utf8(bytes).expect("anchor utf8");
            let tampered = text.replacen("\"databaseRevision\":0", "\"databaseRevision\":1", 1);
            assert_ne!(tampered, text);
            std::fs::write(&path, tampered).expect("write anchor");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                    .expect("chmod anchor");
            }
        });
        assert_eq!(inspection.assessment, "partial-artifacts-inconsistent");
        assert_eq!(
            inspection.anchor_consistency,
            ArtifactConsistency::Inconsistent
        );
        assert_eq!(
            inspection.data_consistency,
            ArtifactConsistency::Inconsistent
        );
    }

    #[test]
    fn exposed_owner_key_is_unverified_rather_than_structurally_bound() {
        let inspection = inspect_failed_revision_zero_after(|dir| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(
                    dir.join("kavrix.key"),
                    std::fs::Permissions::from_mode(0o644),
                )
                .expect("chmod exposed key");
            }
            #[cfg(windows)]
            {
                // Broaden the DACL past owner-only through the OS so the
                // inspection observes an exposed key: grant World full
                // control without re-hardening.
                let status = std::process::Command::new("icacls")
                    .arg(dir.join("kavrix.key"))
                    .arg("/grant")
                    .arg("*S-1-1-0:F")
                    .status()
                    .expect("broaden key DACL");
                assert!(status.success(), "icacls must broaden the key DACL");
            }
        });
        assert_eq!(
            inspection.assessment,
            "partial-artifacts-retained-unverified"
        );
        assert_eq!(inspection.key_consistency, ArtifactConsistency::Unknown);
    }

    fn validation_engine<'a>(
        crypto: &'a RustCryptoPrimitives,
        fs: &'a LocalProtectedFileSystem,
        locking: &'a LocalLocking,
        stores: &'a LocalDatabaseStoreFactory,
        clock: &'a crate::core::types::time::SystemClock,
    ) -> OnboardingEngine<'a> {
        engine(crypto, fs, locking, stores, clock)
    }

    #[test]
    fn validation_rejects_secret_contract_violations_without_artifacts() {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = validation_engine(&crypto, &fs, &locking, &stores, &clock);

        for (label, mutate) in [
            (
                "short master passphrase",
                Box::new(|request: &mut InitializationRequest| {
                    request.master_passphrase = SecretString::new("short");
                    request.master_passphrase_confirmation = SecretString::new("short");
                }) as Box<dyn FnOnce(&mut InitializationRequest)>,
            ),
            (
                "line break in master passphrase",
                Box::new(|request: &mut InitializationRequest| {
                    request.master_passphrase = SecretString::new("owner-passphrase\n16+");
                    request.master_passphrase_confirmation =
                        SecretString::new("owner-passphrase\n16+");
                }),
            ),
            (
                "master confirmation mismatch",
                Box::new(|request: &mut InitializationRequest| {
                    request.master_passphrase_confirmation =
                        SecretString::new("different-passphrase-16+");
                }),
            ),
            (
                "recovery confirmation mismatch",
                Box::new(|request: &mut InitializationRequest| {
                    request.recovery_passphrase_confirmation =
                        SecretString::new("different-passphrase-16+");
                }),
            ),
            (
                "same master and recovery passphrase",
                Box::new(|request: &mut InitializationRequest| {
                    request.recovery_passphrase = SecretString::new("owner-passphrase-16+");
                    request.recovery_passphrase_confirmation =
                        SecretString::new("owner-passphrase-16+");
                }),
            ),
        ] {
            let mut request = local_request(&dir);
            mutate(&mut request);
            let failure = engine.validate_request(&request).expect_err(label);
            assert_eq!(
                failure.category,
                crate::modules::onboarding::service::FailureCategory::Validation,
                "{label}"
            );
            assert!(!dir.join("kavrix.key").exists(), "{label}");
            assert!(!dir.join("kavrix.vault").exists(), "{label}");
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn validation_rejects_invalid_vault_and_derived_path_collision() {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = validation_engine(&crypto, &fs, &locking, &stores, &clock);

        let mut request = local_request(&dir);
        request.vault_name = "bad\u{7}vault".into();
        let failure = engine
            .validate_request(&request)
            .expect_err("control vault name must fail");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::Validation
        );

        // A recovery file occupying the derived owner-anchor destination is
        // not distinct merely because the user-facing file names differ.
        let mut request = local_request(&dir);
        request.recovery_file = format!("{}.database-anchor", request.key_file);
        let failure = engine
            .validate_request(&request)
            .expect_err("derived anchor collision must fail");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::Validation
        );
        assert!(failure.message.contains("distinct paths"));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn validation_rejects_mongodb_shape_and_insecure_remote_transport() {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = validation_engine(&crypto, &fs, &locking, &stores, &clock);

        let mut request = local_request(&dir);
        request.storage = StorageSelection::MongoDb {
            database: "kavrix".into(),
            database_collection: "databases".into(),
            vault_collection: "vaults".into(),
            allow_insecure_transport: false,
        };
        let failure = engine
            .validate_request(&request)
            .expect_err("missing URI must fail");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::Validation
        );

        request.mongo_uri = Some(crate::security::secrets::SecretString::new(
            "mongodb://user:pass@203.0.113.10:27017/kavrix",
        ));
        let failure = engine
            .validate_request(&request)
            .expect_err("remote plaintext without opt-in must fail");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::Connection
        );

        request.storage = StorageSelection::MongoDb {
            database: "kavrix".into(),
            database_collection: "same".into(),
            vault_collection: "same".into(),
            allow_insecure_transport: false,
        };
        request.mongo_uri = Some(crate::security::secrets::SecretString::new(
            "mongodb://127.0.0.1:27017/kavrix",
        ));
        let failure = engine
            .validate_request(&request)
            .expect_err("identical collections must fail");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::Validation
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn occupied_owner_key_is_not_modified_or_deleted() {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = validation_engine(&crypto, &fs, &locking, &stores, &clock);
        let key_path = dir.join("kavrix.key");
        std::fs::write(&key_path, b"pre-existing-user-key").expect("plant key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod planted key");
        }
        let before = std::fs::read(&key_path).expect("read planted key");
        let request = local_request(&dir);
        let failure = engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect_err("occupied key destination must fail closed");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::ExistingInstallation
        );
        assert_eq!(std::fs::read(&key_path).expect("read planted key"), before);
        assert!(!dir.join("kavrix.vault").exists());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn concurrent_initialization_has_exactly_one_winner() {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = validation_engine(&crypto, &fs, &locking, &stores, &clock);
        let request = local_request(&dir);

        let results = std::thread::scope(|scope| {
            let first =
                scope.spawn(|| engine.onboarding_initialize(&request, &NeverCancelled, None));
            let second =
                scope.spawn(|| engine.onboarding_initialize(&request, &NeverCancelled, None));
            [
                first.join().expect("first thread"),
                second.join().expect("second thread"),
            ]
        });
        let successes = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(successes, 1, "exactly one initialization may succeed");
        let failure = results
            .iter()
            .find_map(|result| result.as_ref().err())
            .expect("one initialization must fail");
        assert!(
            matches!(
                failure.category,
                crate::modules::onboarding::service::FailureCategory::Conflict
                    | crate::modules::onboarding::service::FailureCategory::ExistingInstallation
            ),
            "unexpected loser category: {:?}",
            failure.category
        );
        assert!(dir.join("kavrix.vault").exists());
        assert!(dir.join("kavrix.key").exists());
        assert!(dir.join("config").join("profiles.json").exists());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
    #[test]
    fn recovery_readback_tampering_fails_authentication_and_retains_artifacts() {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let corrupting_fs = CorruptingFs::new(&fs, "kavrix.recovery");
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = OnboardingEngine {
            crypto: &crypto,
            fs: &corrupting_fs,
            locking: &locking,
            stores: &stores,
            clock: &clock,
        };
        let request = local_request(&dir);
        let failure = engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect_err("tampered recovery read-back must fail");
        assert_eq!(
            failure.category,
            crate::modules::onboarding::service::FailureCategory::Authentication
        );
        // Verification failure happens after datastore publication. The
        // owner key, recovery kit, and datastore are retained together for
        // operator reconciliation instead of deleting sole key material.
        assert!(dir.join("kavrix.vault").exists());
        assert!(dir.join("kavrix.key").exists());
        assert!(dir.join("kavrix.recovery").exists());
        assert!(!dir.join("config").join("profiles.json").exists());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
    #[test]
    fn mongodb_server_side_inspection_requires_uri_and_reconciles_server_state() {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = MemoryMongoFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = OnboardingEngine {
            crypto: &crypto,
            fs: &fs,
            locking: &locking,
            stores: &stores,
            clock: &clock,
        };
        let request = mongo_request(&dir);
        let receipt = engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect("memory MongoDB initialization must succeed");

        let uninspected = engine
            .onboarding_inspect_incomplete(&inspection_query(&request, None))
            .expect("inspection without MongoDB URI must still return truthful local evidence");
        assert_eq!(
            uninspected.mongo_server_inspection.state,
            crate::modules::onboarding::service::MongoServerState::UnknownUriAbsent
        );
        assert_eq!(
            uninspected.assessment,
            "ambiguous-mongodb-server-unverified"
        );
        assert_eq!(uninspected.data_consistency, ArtifactConsistency::Unknown);
        assert!(uninspected.data_file.is_vacant());

        let inspected = engine
            .onboarding_inspect_incomplete(&inspection_query(
                &request,
                Some(SecretString::new("mongodb://127.0.0.1:27017/kavrix")),
            ))
            .expect("server-side MongoDB inspection must succeed");
        assert_eq!(
            inspected.mongo_server_inspection.state,
            crate::modules::onboarding::service::MongoServerState::RevisionTwo
        );
        assert_eq!(inspected.assessment, "complete-no-incomplete-evidence");
        assert_eq!(inspected.datastore_kind, "mongodb");
        assert_eq!(inspected.data_consistency, ArtifactConsistency::Consistent);
        assert!(matches!(
            inspected.data_file,
            crate::security::protection::PathOccupant::Other
        ));
        assert!(
            inspected
                .data_file_path
                .as_deref()
                .is_some_and(|location| location.starts_with("mongodb:kavrix/databases/"))
        );
        let inspection_debug = format!("{inspected:?}");
        assert!(!inspection_debug.contains("mongodb://127.0.0.1"));

        stores
            .state
            .lock()
            .expect("memory mongo lock")
            .databases
            .remove(&receipt.database_id);
        let missing_server_document = engine
            .onboarding_inspect_incomplete(&inspection_query(
                &request,
                Some(SecretString::new("mongodb://127.0.0.1:27017/kavrix")),
            ))
            .expect("inspection after server document removal must return evidence");
        assert_eq!(
            missing_server_document.mongo_server_inspection.state,
            crate::modules::onboarding::service::MongoServerState::Mismatched
        );
        assert!(matches!(
            missing_server_document.data_file,
            crate::security::protection::PathOccupant::Other
        ));
        assert_eq!(
            missing_server_document.data_consistency,
            ArtifactConsistency::Inconsistent
        );
        assert_eq!(
            missing_server_document.assessment,
            "partial-artifacts-inconsistent"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn mongodb_server_side_inspection_marks_connection_and_malformed_state_conservatively() {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = MemoryMongoFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = OnboardingEngine {
            crypto: &crypto,
            fs: &fs,
            locking: &locking,
            stores: &stores,
            clock: &clock,
        };
        let request = mongo_request(&dir);
        engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect("memory MongoDB initialization must succeed");

        stores.set_failure_mode(MemoryFailureMode::Connect);
        let connect_failure = engine
            .onboarding_inspect_incomplete(&inspection_query(
                &request,
                Some(SecretString::new("mongodb://127.0.0.1:27017/kavrix")),
            ))
            .expect("connection failure must be reported as inspection evidence");
        assert_eq!(
            connect_failure.mongo_server_inspection.state,
            crate::modules::onboarding::service::MongoServerState::UnknownInaccessible
        );
        assert_eq!(
            connect_failure.assessment,
            "ambiguous-mongodb-server-unverified"
        );

        stores.set_failure_mode(MemoryFailureMode::InvalidRead);
        let malformed = engine
            .onboarding_inspect_incomplete(&inspection_query(
                &request,
                Some(SecretString::new("mongodb://127.0.0.1:27017/kavrix")),
            ))
            .expect("malformed server state must be reported as inspection evidence");
        assert_eq!(
            malformed.mongo_server_inspection.state,
            crate::modules::onboarding::service::MongoServerState::Malformed
        );
        assert!(matches!(
            malformed.data_file,
            crate::security::protection::PathOccupant::Other
        ));
        assert_eq!(
            malformed.data_consistency,
            ArtifactConsistency::Inconsistent
        );
        assert_eq!(malformed.assessment, "partial-artifacts-inconsistent");

        stores.set_failure_mode(MemoryFailureMode::ConnectionRead);
        let read_failure = engine
            .onboarding_inspect_incomplete(&inspection_query(
                &request,
                Some(SecretString::new("mongodb://127.0.0.1:27017/kavrix")),
            ))
            .expect("read failure must be reported as inspection evidence");
        assert_eq!(
            read_failure.mongo_server_inspection.state,
            crate::modules::onboarding::service::MongoServerState::UnknownInaccessible
        );
        assert_eq!(
            read_failure.assessment,
            "ambiguous-mongodb-server-unverified"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn inspection_rejects_mongodb_uri_for_local_storage() {
        let dir = test_dir();
        prepare_config(&dir);
        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = engine(&crypto, &fs, &locking, &stores, &clock);
        let request = local_request(&dir);
        let error = engine
            .onboarding_inspect_incomplete(&inspection_query(
                &request,
                Some(SecretString::new("mongodb://127.0.0.1:27017/kavrix")),
            ))
            .expect_err("local inspection must reject a MongoDB secret URI");
        assert_eq!(
            error.category,
            crate::modules::onboarding::service::FailureCategory::Validation
        );
        assert!(!error.message.contains("mongodb://127.0.0.1"));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn mongodb_revision_zero_and_one_are_not_reported_complete() {
        let dir = test_dir();
        prepare_config(&dir);
        let (stores, request, receipt) = initialized_memory_mongo(&dir);
        let uri = || Some(SecretString::new("mongodb://127.0.0.1:27017/kavrix"));

        {
            let mut state = stores.state.lock().expect("memory mongo lock");
            let database = state
                .databases
                .get_mut(&receipt.database_id)
                .expect("database record");
            database.revision = 1;
            database.recovery_slots.clear();
        }
        let revision_one =
            inspect_initialized_memory_mongo(&stores, &inspection_query(&request, uri()));
        assert_eq!(
            revision_one.mongo_server_inspection.state,
            crate::modules::onboarding::service::MongoServerState::RevisionOne
        );
        assert_ne!(revision_one.assessment, "complete-no-incomplete-evidence");

        let vault_id = {
            let mut state = stores.state.lock().expect("memory mongo lock");
            let database = state
                .databases
                .get_mut(&receipt.database_id)
                .expect("database record");
            database.revision = 0;
            let vault_id = state
                .vaults
                .values()
                .next()
                .expect("vault record")
                .id
                .clone();
            state.vaults.remove(&vault_id);
            vault_id
        };
        assert_eq!(vault_id, receipt.vault_id);
        let revision_zero =
            inspect_initialized_memory_mongo(&stores, &inspection_query(&request, uri()));
        assert_eq!(
            revision_zero.mongo_server_inspection.state,
            crate::modules::onboarding::service::MongoServerState::RevisionZero
        );
        assert_ne!(revision_zero.assessment, "complete-no-incomplete-evidence");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn mongodb_multiple_records_are_ambiguous_and_never_retry_safe() {
        let dir = test_dir();
        prepare_config(&dir);
        let (stores, request, receipt) = initialized_memory_mongo(&dir);
        {
            let mut state = stores.state.lock().expect("memory mongo lock");
            let mut duplicate = state
                .databases
                .get(&receipt.database_id)
                .expect("database record")
                .clone();
            duplicate.id = "00000000-0000-4000-8000-000000000099".into();
            state.databases.insert(duplicate.id.clone(), duplicate);
        }
        let inspection = inspect_initialized_memory_mongo(
            &stores,
            &inspection_query(
                &request,
                Some(SecretString::new("mongodb://127.0.0.1:27017/kavrix")),
            ),
        );
        assert_eq!(
            inspection.mongo_server_inspection.state,
            crate::modules::onboarding::service::MongoServerState::MultipleOrAmbiguous
        );
        assert_eq!(
            inspection.mongo_server_inspection.database_records_observed,
            Some(2)
        );
        assert_eq!(
            inspection.data_consistency,
            ArtifactConsistency::Inconsistent
        );
        assert_eq!(inspection.assessment, "partial-artifacts-inconsistent");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn anchors_and_recovery_metadata_do_not_establish_mongodb_lookup_identity() {
        let dir = test_dir();
        prepare_config(&dir);
        let (stores, request, _receipt) = initialized_memory_mongo(&dir);
        std::fs::remove_file(&request.key_file).expect("remove owner key for identity test");
        let empty_config = dir.join("empty-config");
        std::fs::create_dir_all(&empty_config).expect("empty config");
        let query = IncompleteInspectionRequest {
            profile_id: Some("default".into()),
            storage: Some(request.storage.clone()),
            key_file: Some(request.key_file.clone()),
            recovery_file: Some(request.recovery_file.clone()),
            config_dir: Some(empty_config.to_string_lossy().into_owned()),
            mongo_uri: Some(SecretString::new("mongodb://127.0.0.1:27017/kavrix")),
        };
        let inspection = inspect_initialized_memory_mongo(&stores, &query);
        assert_eq!(
            inspection.mongo_server_inspection.state,
            crate::modules::onboarding::service::MongoServerState::UnknownIdentityUnavailable
        );
        assert_eq!(
            inspection.mongo_server_inspection.database_records_observed, None,
            "server scan must not run without owner-key/profile identity"
        );
        assert_eq!(inspection.assessment, "ambiguous-mongodb-server-unverified");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(any(unix, windows))]
    struct MongodProcess(std::process::Child);

    #[cfg(any(unix, windows))]
    impl Drop for MongodProcess {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Automated real MongoDB lifecycle evidence. This test is ignored by
    /// default because it requires an external `mongod` binary supplied through
    /// `KAVRIX_MONGOD`; CI/release evidence must provide that binary explicitly.
    /// It uses a temporary single-node replica set only because standalone
    /// MongoDB cannot perform the required multi-document transaction.
    #[test]
    #[ignore = "requires KAVRIX_MONGOD and starts a repository-local mongod"]
    #[allow(clippy::too_many_lines)]
    fn mongodb_initialization_end_to_end_against_replica_set() {
        use mongodb::bson::doc;

        let mongod = std::env::var("KAVRIX_MONGOD").expect("KAVRIX_MONGOD must name mongod");
        let dir = test_dir();
        prepare_config(&dir);
        let dbpath = dir.join("mongo-data");
        let logdir = dir.join("mongo-log");
        std::fs::create_dir_all(&dbpath).expect("dbpath");
        std::fs::create_dir_all(&logdir).expect("logdir");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve port");
        let port = listener.local_addr().expect("port").port();
        drop(listener);
        let logfile = logdir.join("mongod.log");
        let child = std::process::Command::new(mongod)
            .args([
                "--dbpath",
                dbpath.to_str().expect("dbpath utf8"),
                "--bind_ip",
                "127.0.0.1",
                "--port",
                &port.to_string(),
                "--replSet",
                "rs0",
                "--logpath",
                logfile.to_str().expect("log utf8"),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn mongod");
        let mongod = MongodProcess(child);
        let initiation_uri = format!("mongodb://127.0.0.1:{port}/admin?directConnection=true");
        let uri = format!("mongodb://127.0.0.1:{port}/admin?replicaSet=rs0");
        let mut options = mongodb::options::ClientOptions::parse(&initiation_uri)
            .run()
            .expect("parse local uri");
        options.server_selection_timeout = Some(std::time::Duration::from_millis(500));
        let client = mongodb::sync::Client::with_options(options).expect("client");
        let admin = client.database("admin");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut initiated = false;
        while std::time::Instant::now() < deadline && !initiated {
            if admin.run_command(doc! {"ping": 1}).run().is_ok() {
                let initiate = admin
                    .run_command(doc! {
                        "replSetInitiate": {
                            "_id": "rs0",
                            "members": [{"_id": 0, "host": format!("127.0.0.1:{port}")}],
                        }
                    })
                    .run();
                initiated = initiate.is_ok()
                    || initiate
                        .err()
                        .is_some_and(|error| error.to_string().contains("already initialized"));
            }
            if !initiated {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
        assert!(initiated, "replica set initiation timed out");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let primary = admin
                .run_command(doc! {"hello": 1})
                .run()
                .ok()
                .and_then(|response| response.get_bool("isWritablePrimary").ok())
                .unwrap_or(false);
            if primary {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "replica set did not become writable"
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }

        let crypto = RustCryptoPrimitives::new();
        let fs = LocalProtectedFileSystem::new();
        let locking = LocalLocking::new();
        let stores = LocalDatabaseStoreFactory::new();
        let clock = crate::core::types::time::SystemClock;
        let engine = engine(&crypto, &fs, &locking, &stores, &clock);
        let database_name = format!("onb{}", std::process::id());
        let mut request = local_request(&dir);
        request.storage = StorageSelection::MongoDb {
            database: database_name.clone(),
            database_collection: "databases".into(),
            vault_collection: "vaults".into(),
            allow_insecure_transport: false,
        };
        request.mongo_uri = Some(crate::security::secrets::SecretString::new(uri.clone()));
        let receipt = engine
            .onboarding_initialize(&request, &NeverCancelled, None)
            .expect("MongoDB initialization must succeed");

        let probe = engine.onboarding_test_connection(
            request.mongo_uri.as_ref().expect("live MongoDB URI"),
            false,
        );
        assert_eq!(
            probe.get("ok").and_then(serde_json::Value::as_bool),
            Some(true)
        );
        assert_eq!(
            probe
                .get("transactionCapable")
                .and_then(serde_json::Value::as_bool),
            Some(true),
            "single-node replica-set probe must prove a real write-free transaction"
        );
        let inspection = engine
            .onboarding_inspect_incomplete(&IncompleteInspectionRequest {
                profile_id: Some("default".into()),
                storage: Some(request.storage.clone()),
                key_file: Some(request.key_file.clone()),
                recovery_file: Some(request.recovery_file.clone()),
                config_dir: request.config_dir.clone(),
                mongo_uri: request
                    .mongo_uri
                    .as_ref()
                    .map(crate::security::secrets::SecretString::clone_secret),
            })
            .expect("live server-side inspection");
        assert_eq!(
            inspection.mongo_server_inspection.state,
            crate::modules::onboarding::service::MongoServerState::RevisionTwo
        );
        assert_eq!(
            inspection.mongo_server_inspection.database_records_observed,
            Some(1)
        );
        assert_eq!(
            inspection.mongo_server_inspection.vault_records_observed,
            Some(1)
        );
        assert_eq!(inspection.assessment, "complete-no-incomplete-evidence");
        assert_eq!(inspection.data_consistency, ArtifactConsistency::Consistent);

        let database = client.database(&database_name);
        let database_document = database
            .collection::<mongodb::bson::Document>("databases")
            .find_one(doc! {"_id": receipt.database_id.clone()})
            .run()
            .expect("database query")
            .expect("database document");
        assert_eq!(database_document.get_i64("revision").expect("revision"), 2);
        let vault_count = database
            .collection::<mongodb::bson::Document>("vaults")
            .count_documents(doc! {})
            .run()
            .expect("vault count");
        assert_eq!(vault_count, 1);
        let serialized = format!("{database_document:?}");
        for forbidden in [
            "owner-passphrase-16+",
            "recovery-passphrase-16+",
            "mongodb://",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "MongoDB document contains forbidden plaintext marker {forbidden}"
            );
        }
        let registry =
            std::fs::read_to_string(dir.join("config").join("profiles.json")).expect("registry");
        assert!(!registry.contains("mongodb://"));
        assert!(!registry.contains("owner-passphrase"));
        drop(mongod);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
