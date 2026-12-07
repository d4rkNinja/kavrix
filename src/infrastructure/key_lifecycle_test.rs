//! End-to-end key lifecycle tests over disposable encrypted file databases.
//! All secrets are synthetic and artifacts stay under `target/kavrix-test-tmp/`.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::infrastructure::crypto::RustCryptoPrimitives;
    use crate::infrastructure::filesystem::LocalProtectedFileSystem;
    use crate::infrastructure::locking::LocalLocking;
    use crate::infrastructure::storage::LocalDatabaseStoreFactory;
    use crate::modules::credential::service::{CredentialService, UnlockRequest};
    use crate::modules::database::store::DatabaseStoreFactoryPort;
    use crate::modules::key::{KeyContextRequest, KeyErrorCategory, KeyService};
    use crate::modules::onboarding::service::{
        InitializationRequest, NeverCancelled, OnboardingEngine, StorageSelection,
    };
    use crate::security::protection::LockPort;
    use crate::security::secrets::SecretString;

    const OWNER: &str = "owner-passphrase-16+";
    const OWNER_NEW: &str = "owner-new-passphrase-16+";
    const COPY: &str = "copy-passphrase-16+";
    const SHARE: &str = "share-passphrase-16+";

    fn test_dir() -> std::path::PathBuf {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = format!(
            "key-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos()),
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

    struct Fixture {
        dir: std::path::PathBuf,
        service: KeyService,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = test_dir();
            let crypto = Arc::new(RustCryptoPrimitives::new());
            let fs = Arc::new(LocalProtectedFileSystem::new());
            let stores = Arc::new(LocalDatabaseStoreFactory::new());
            let clock = Arc::new(crate::core::types::time::SystemClock);
            let locking = LocalLocking::new();
            let engine = OnboardingEngine {
                crypto: crypto.as_ref(),
                fs: fs.as_ref(),
                locking: &locking,
                stores: stores.as_ref(),
                clock: clock.as_ref(),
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
                master_passphrase: SecretString::new(OWNER.to_owned()),
                master_passphrase_confirmation: SecretString::new(OWNER.to_owned()),
                recovery_passphrase: SecretString::new("recovery-passphrase-16+".to_owned()),
                recovery_passphrase_confirmation: SecretString::new(
                    "recovery-passphrase-16+".to_owned(),
                ),
                mongo_uri: None,
                config_dir: Some(config_dir.to_string_lossy().into_owned()),
            };
            engine
                .onboarding_initialize(&request, &NeverCancelled, None)
                .expect("initialization must succeed");
            Self {
                dir,
                service: KeyService::new(
                    crypto,
                    fs,
                    stores,
                    clock,
                    Arc::new(crate::infrastructure::locking::LocalLocking::new()),
                ),
            }
        }

        fn context(&self) -> KeyContextRequest {
            KeyContextRequest {
                profile_id: None,
                config_dir: Some(self.dir.join("config").to_string_lossy().into_owned()),
                key_file_override: None,
                mongo_uri: None,
                allow_insecure_transport: false,
            }
        }

        fn path(&self, name: &str) -> String {
            self.dir.join(name).to_string_lossy().into_owned()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            if self.dir.exists() {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }
    }

    fn secret(value: &str) -> SecretString {
        SecretString::new(value.to_owned())
    }

    #[test]
    fn owner_key_status_and_full_verification_succeed() {
        let fixture = Fixture::new();
        let status = fixture
            .service
            .status(&fixture.context())
            .expect("status must succeed");
        assert!(status.file_exists);
        assert!(status.file_protected);
        assert!(status.armor_valid);
        assert_eq!(status.format_version, Some(1));
        assert!(status.anchor_exists);
        assert!(status.anchor_protected);
        assert_eq!(status.authentication, "not-run");

        let verified = fixture
            .service
            .verify(&fixture.context(), &secret(OWNER))
            .expect("verification must succeed");
        assert!(verified.file_validated);
        assert!(verified.passphrase_authenticated);
        assert!(verified.binding_verified);
        assert!(verified.database_access_verified);
        assert!(verified.catalog_verified);
        assert!(verified.vaults_verified);
        assert!(verified.anchor_verified);
        assert_eq!(verified.vault_count, 1);
    }

    #[test]
    fn wrong_passphrase_fails_without_partial_verification() {
        let fixture = Fixture::new();
        let error = fixture
            .service
            .verify(&fixture.context(), &secret("wrong-passphrase-16+"))
            .expect_err("wrong passphrase must fail");
        assert_eq!(error.category, KeyErrorCategory::Authentication);
    }

    #[test]
    fn passphrase_rewrap_preserves_database_access_and_is_not_rotation() {
        let fixture = Fixture::new();
        let before = fixture
            .service
            .verify(&fixture.context(), &secret(OWNER))
            .expect("initial verification");
        let receipt = fixture
            .service
            .change_passphrase(
                &fixture.context(),
                &secret(OWNER),
                &secret(OWNER_NEW),
                &secret(OWNER_NEW),
            )
            .expect("rewrap must succeed");
        assert_eq!(receipt.semantics, "passphrase-rewrap-not-key-rotation");
        assert_eq!(receipt.key_slot_id, before.key_slot_id);
        let error = fixture
            .service
            .verify(&fixture.context(), &secret(OWNER))
            .expect_err("old passphrase must no longer open the same file");
        assert_eq!(error.category, KeyErrorCategory::Authentication);
        let after = fixture
            .service
            .verify(&fixture.context(), &secret(OWNER_NEW))
            .expect("new passphrase must verify");
        assert_eq!(after.database_revision, before.database_revision);
        assert_eq!(after.key_slot_id, before.key_slot_id);
    }

    #[test]
    fn protected_copy_requires_overwrite_and_verifies_independently() {
        let fixture = Fixture::new();
        let destination = fixture.path("copied.key");
        let receipt = fixture
            .service
            .copy_protected_key(
                &fixture.context(),
                &secret(OWNER),
                &destination,
                &secret(COPY),
                &secret(COPY),
                false,
            )
            .expect("copy must succeed");
        assert_eq!(receipt.semantics, "protected-copy-same-database-authority");
        let mut copy_context = fixture.context();
        copy_context.key_file_override = Some(destination.clone());
        let verified = fixture
            .service
            .verify(&copy_context, &secret(COPY))
            .expect("copied key must verify");
        assert!(verified.binding_verified);
        let conflict = fixture
            .service
            .copy_protected_key(
                &fixture.context(),
                &secret(OWNER),
                &destination,
                &secret(COPY),
                &secret(COPY),
                false,
            )
            .expect_err("copy must not overwrite implicitly");
        assert_eq!(conflict.category, KeyErrorCategory::Conflict);

        // Overwrite is intentionally narrow: an arbitrary protected artifact is
        // not a valid target even when the caller explicitly requests overwrite.
        for artifact in ["kavrix.vault", "kavrix.key.database-anchor"] {
            let artifact_path = fixture.path(artifact);
            let before = std::fs::read(&artifact_path).expect("artifact bytes");
            let rejected = fixture
                .service
                .copy_protected_key(
                    &fixture.context(),
                    &secret(OWNER),
                    &artifact_path,
                    &secret(COPY),
                    &secret(COPY),
                    true,
                )
                .expect_err("non-key protected artifact must not be overwritten");
            assert_eq!(rejected.category, KeyErrorCategory::Validation);
            assert_eq!(
                std::fs::read(&artifact_path).expect("artifact bytes after"),
                before,
                "{artifact} must remain byte-identical"
            );
        }

        fixture
            .service
            .copy_protected_key(
                &fixture.context(),
                &secret(OWNER),
                &destination,
                &secret(COPY),
                &secret(COPY),
                true,
            )
            .expect("valid same-database owner key copy may be overwritten explicitly");
    }

    #[test]
    fn share_key_is_v2_and_carries_exact_snapshot_bootstrap() {
        let fixture = Fixture::new();
        let destination = fixture.path("share.key");
        let receipt = fixture
            .service
            .create_share_key(
                &fixture.context(),
                &secret(OWNER),
                &destination,
                &secret(SHARE),
                &secret(SHARE),
            )
            .expect("share-key creation must succeed");
        assert_eq!(receipt.format_version, 2);
        assert_eq!(
            receipt.semantics,
            "whole-database-share-key-one-time-bootstrap"
        );
        let bytes = std::fs::read(&destination).expect("share key");
        let parsed = crate::modules::database::keyfile::parse_key_file(&bytes)
            .expect("share armor must parse");
        assert_eq!(parsed.format_version, 2);
        let opened = crate::modules::database::keyfile::open_key_file_rich(
            &RustCryptoPrimitives::new(),
            &bytes,
            SHARE.as_bytes(),
        )
        .expect("share key must open");
        assert!(matches!(
            opened.payload_kind,
            crate::modules::database::keyfile::KeyFilePayloadKind::LocalShare {
                bootstrap: Some(_)
            }
        ));
    }

    #[test]
    fn recovery_reset_rotates_owner_slot_and_new_passphrase_unlocks() {
        let fixture = Fixture::new();
        let before = fixture
            .service
            .verify(&fixture.context(), &secret(OWNER))
            .expect("initial verification");
        let key_before = std::fs::read(fixture.path("kavrix.key")).expect("owner key before");
        // Advance the catalog through a real vault mutation before recovery.
        // The recovery slot is intentionally not rewrapped by catalog-only
        // revisions, so this exercises disaster recovery after revision 2.
        let credentials = Arc::new(CredentialService::new(
            Arc::new(RustCryptoPrimitives::new()),
            Arc::new(LocalProtectedFileSystem::new()),
            Arc::new(LocalDatabaseStoreFactory::new()),
            Arc::new(crate::core::types::time::SystemClock),
            Arc::new(crate::infrastructure::locking::LocalLocking::new()),
        ));
        credentials
            .unlock(&UnlockRequest {
                passphrase: secret(OWNER),
                profile_id: None,
                config_dir: Some(fixture.dir.join("config").to_string_lossy().into_owned()),
                vault_id: None,
                mongo_uri: None,
                allow_insecure_transport: false,
            })
            .expect("owner unlock before vault rename");
        let vaults = crate::modules::vault::VaultService::new(credentials.clone());
        vaults
            .rename("Personal", "Personal Renamed")
            .expect("vault rename must advance database revision");
        credentials.lock().expect("lock after vault rename");
        let receipt = fixture
            .service
            .reset_passphrase_with_recovery(
                &fixture.context(),
                &fixture.path("kavrix.recovery"),
                &secret("recovery-passphrase-16+"),
                &secret("reset-8chr"),
                &secret("reset-8chr"),
            )
            .expect("recovery-authenticated reset must succeed");
        assert_eq!(
            receipt.semantics,
            "recovery-owner-key-rotation-not-database-root-rotation"
        );
        assert_ne!(receipt.key_slot_id, before.key_slot_id);
        assert_ne!(
            std::fs::read(fixture.path("kavrix.key")).expect("owner key after"),
            key_before
        );
        let old = fixture
            .service
            .verify(&fixture.context(), &secret(OWNER))
            .expect_err("old passphrase must fail after owner replacement");
        assert_eq!(old.category, KeyErrorCategory::Authentication);
        let after = fixture
            .service
            .verify(&fixture.context(), &secret("reset-8chr"))
            .expect("new passphrase must verify");
        assert_eq!(after.key_slot_id, receipt.key_slot_id);
        assert_eq!(after.database_revision, before.database_revision + 2);
    }

    #[test]
    fn recovery_reset_rejects_wrong_or_tampered_recovery_input_without_mutation() {
        for (passphrase, tamper) in [
            ("wrong-recovery-16+", false),
            ("recovery-passphrase-16+", true),
        ] {
            let fixture = Fixture::new();
            let revision = fixture
                .service
                .verify(&fixture.context(), &secret(OWNER))
                .expect("initial verification")
                .database_revision;
            let key_before = std::fs::read(fixture.path("kavrix.key")).expect("owner key before");
            let recovery_path = fixture.path("kavrix.recovery");
            let original_recovery = std::fs::read(&recovery_path).expect("recovery kit");
            if tamper {
                let mut damaged = original_recovery.clone();
                let index = damaged.len().saturating_sub(30);
                damaged[index] = if damaged[index] == b'A' { b'B' } else { b'A' };
                std::fs::write(&recovery_path, damaged).expect("write tampered recovery");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    std::fs::set_permissions(
                        &recovery_path,
                        std::fs::Permissions::from_mode(0o600),
                    )
                    .expect("chmod recovery");
                }
            }
            let error = fixture
                .service
                .reset_passphrase_with_recovery(
                    &fixture.context(),
                    &recovery_path,
                    &secret(passphrase),
                    &secret("reset-8chr"),
                    &secret("reset-8chr"),
                )
                .expect_err("invalid recovery input must fail");
            assert_eq!(error.category, KeyErrorCategory::Authentication);
            assert_eq!(
                std::fs::read(fixture.path("kavrix.key")).expect("owner key after"),
                key_before
            );
            assert_eq!(
                fixture
                    .service
                    .verify(&fixture.context(), &secret(OWNER))
                    .expect("owner access must survive rejected reset")
                    .database_revision,
                revision
            );
            if tamper {
                std::fs::write(&recovery_path, original_recovery).expect("restore recovery");
            }
        }
    }

    #[test]
    fn recovery_reset_rejects_binding_mismatch_and_confirmation_mismatch() {
        let fixture = Fixture::new();
        let other = Fixture::new();
        let before = fixture
            .service
            .verify(&fixture.context(), &secret(OWNER))
            .expect("initial verification");
        let mismatched = fixture
            .service
            .reset_passphrase_with_recovery(
                &fixture.context(),
                &other.path("kavrix.recovery"),
                &secret("recovery-passphrase-16+"),
                &secret("reset-8chr"),
                &secret("reset-8chr"),
            )
            .expect_err("foreign recovery kit must fail binding validation");
        assert_eq!(mismatched.category, KeyErrorCategory::Binding);
        let confirmation = fixture
            .service
            .reset_passphrase_with_recovery(
                &fixture.context(),
                &fixture.path("kavrix.recovery"),
                &secret("recovery-passphrase-16+"),
                &secret("reset-8chr"),
                &secret("different-8"),
            )
            .expect_err("mismatched confirmation must fail validation");
        assert_eq!(confirmation.category, KeyErrorCategory::Validation);
        let after = fixture
            .service
            .verify(&fixture.context(), &secret(OWNER))
            .expect("rejected resets must not mutate owner access");
        assert_eq!(after.database_revision, before.database_revision);
        assert_eq!(after.key_slot_id, before.key_slot_id);
    }

    #[test]
    fn recovery_reset_observes_transition_lock_and_rejects_non_key_occupant() {
        let fixture = Fixture::new();
        let transition_lock_path = crate::shared::paths::ProtectedPathBuf::new(
            fixture.dir.join("kavrix.vault.transition.lock"),
        )
        .expect("transition lock path");
        let held = LocalLocking::new()
            .try_acquire(
                &transition_lock_path,
                b"{\"ownerPid\":1,\"purpose\":\"test\"}",
            )
            .expect("test lock acquisition");
        let conflict = fixture
            .service
            .reset_passphrase_with_recovery(
                &fixture.context(),
                &fixture.path("kavrix.recovery"),
                &secret("recovery-passphrase-16+"),
                &secret("reset-8chr"),
                &secret("reset-8chr"),
            )
            .expect_err("held transition lock must serialize reset");
        assert_eq!(conflict.category, KeyErrorCategory::Conflict);
        drop(held);

        let key_path = fixture.path("kavrix.key");
        let original_key = std::fs::read(&key_path).expect("owner key");
        std::fs::write(
            &key_path,
            std::fs::read(fixture.path("kavrix.vault")).expect("vault"),
        )
        .expect("replace key with non-key bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod key");
        }
        let invalid = fixture
            .service
            .reset_passphrase_with_recovery(
                &fixture.context(),
                &fixture.path("kavrix.recovery"),
                &secret("recovery-passphrase-16+"),
                &secret("reset-8chr"),
                &secret("reset-8chr"),
            )
            .expect_err("non-key occupant must not be overwritten");
        assert_eq!(invalid.category, KeyErrorCategory::Validation);
        assert_ne!(
            std::fs::read(&key_path).expect("occupant unchanged"),
            original_key,
            "non-key occupant must remain untouched"
        );
    }

    #[test]
    fn malformed_or_tampered_key_file_fails_closed() {
        let fixture = Fixture::new();
        let bytes = std::fs::read(fixture.path("kavrix.key")).expect("key file");
        let mut tampered = bytes.clone();
        let position = tampered.len().saturating_sub(30);
        tampered[position] = if tampered[position] == b'A' {
            b'B'
        } else {
            b'A'
        };
        let tampered_path = fixture.path("tampered.key");
        std::fs::write(&tampered_path, tampered).expect("write tampered");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&tampered_path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod tampered");
        }
        let mut context = fixture.context();
        context.key_file_override = Some(tampered_path);
        let error = fixture
            .service
            .verify(&context, &secret(OWNER))
            .expect_err("tampered key file must fail");
        assert!(matches!(
            error.category,
            KeyErrorCategory::Authentication | KeyErrorCategory::Unsafe
        ));
        assert!(bytes.len() > 100);
    }

    #[test]
    fn share_key_first_unlock_creates_anchor_and_consumes_bootstrap_once() {
        let fixture = Fixture::new();
        let destination = fixture.path("share-first-use.key");
        fixture
            .service
            .create_share_key(
                &fixture.context(),
                &secret(OWNER),
                &destination,
                &secret(SHARE),
                &secret(SHARE),
            )
            .expect("share-key creation must succeed");
        assert!(!std::path::Path::new(&format!("{destination}.database-anchor")).exists());

        // Repoint the disposable profile registry at the recipient's share key.
        let registry_path = fixture.dir.join("config").join("profiles.json");
        let registry = std::fs::read_to_string(&registry_path).expect("registry");
        let owner_path = fixture.path("kavrix.key");
        // The registry is JSON: on Windows the stored path carries escaped
        // backslashes, so match the escaped form there.
        let owner_pattern = owner_path.replace('\\', "\\\\");
        let destination_pattern = destination.replace('\\', "\\\\");
        let repointed = registry.replace(&owner_pattern, &destination_pattern);
        assert_ne!(repointed, registry, "registry must reference the owner key");
        std::fs::write(&registry_path, repointed).expect("repoint registry");

        let crypto = Arc::new(RustCryptoPrimitives::new());
        let fs = Arc::new(LocalProtectedFileSystem::new());
        let stores = Arc::new(LocalDatabaseStoreFactory::new());
        let clock = Arc::new(crate::core::types::time::SystemClock);
        let credentials = CredentialService::new(
            crypto,
            fs,
            stores,
            clock,
            Arc::new(crate::infrastructure::locking::LocalLocking::new()),
        );
        let unlock = || {
            credentials.unlock(&UnlockRequest {
                passphrase: secret(SHARE),
                profile_id: None,
                config_dir: Some(fixture.dir.join("config").to_string_lossy().into_owned()),
                vault_id: None,
                mongo_uri: None,
                allow_insecure_transport: false,
            })
        };
        let transition_lock_path = crate::shared::paths::ProtectedPathBuf::new(
            fixture.dir.join("kavrix.vault.transition.lock"),
        )
        .expect("transition lock path");
        let transition_lock_metadata = format!(
            "{{\"ownerPid\":{},\"purpose\":\"test\"}}",
            std::process::id()
        );
        let held_transition_lock = LocalLocking::new()
            .try_acquire(&transition_lock_path, transition_lock_metadata.as_bytes())
            .expect("test transition lock acquisition");
        let locked_bootstrap =
            unlock().expect_err("share bootstrap must not bypass a held transition lock");
        assert!(matches!(
            locked_bootstrap,
            crate::modules::credential::domain::CredentialError::Conflict
        ));
        drop(held_transition_lock);
        unlock().expect("first share-key unlock must bootstrap");
        assert!(std::path::Path::new(&format!("{destination}.database-anchor")).exists());
        let bytes = std::fs::read(&destination).expect("share key after use");
        let opened = crate::modules::database::keyfile::open_key_file_rich(
            &RustCryptoPrimitives::new(),
            &bytes,
            SHARE.as_bytes(),
        )
        .expect("share key must still open");
        assert!(matches!(
            opened.payload_kind,
            crate::modules::database::keyfile::KeyFilePayloadKind::LocalShare { bootstrap: None }
        ));
        credentials.lock().expect("lock");
        unlock().expect("second share-key unlock must use the created anchor");
    }

    #[test]
    fn file_store_database_and_vault_creation_mutations_observe_container_lock() {
        let fixture = Fixture::new();
        let fs = LocalProtectedFileSystem::new();
        let stores = LocalDatabaseStoreFactory::new();
        let data_file = fixture.path("kavrix.vault");
        let store_path = crate::shared::paths::ProtectedPathBuf::new(&data_file)
            .expect("database path must be protected");
        let mut store = stores.file_store(&fs, store_path);
        let inspection = store.inspect_contents().expect("inspect initialized store");
        let database = inspection
            .database_records
            .first()
            .expect("initialized database")
            .clone();
        let vault = inspection
            .vault_records
            .first()
            .expect("initialized vault")
            .clone();
        let mut next_database = database.clone();
        next_database.revision = database.revision + 1;
        let mut new_vault = vault.clone();
        new_vault.id = "vault_regression_additional".into();

        let lock_path = crate::shared::paths::ProtectedPathBuf::new(format!("{data_file}.lock"))
            .expect("lock path must be protected");
        let held_lock = LocalLocking::new()
            .try_acquire(&lock_path, b"{\"ownerPid\":1,\"purpose\":\"test\"}")
            .expect("test lock acquisition");
        let update_result = store.update_database(&next_database, database.revision);
        assert_eq!(
            update_result,
            Err(crate::modules::database::store::StoreError::Conflict),
            "database update must not bypass a held container mutation lock"
        );
        let create_result =
            store.create_vault_transactional(&next_database, database.revision, &new_vault);
        assert_eq!(
            create_result,
            Err(crate::modules::database::store::StoreError::Conflict),
            "vault creation must not bypass a held container mutation lock"
        );
        drop(held_lock);
        store
            .update_database(&next_database, database.revision)
            .expect("database update must proceed after the test lock is released");
    }

    #[test]
    fn key_operation_results_and_errors_do_not_expose_secret_canaries() {
        let fixture = Fixture::new();
        let status = fixture
            .service
            .status(&fixture.context())
            .expect("status succeeds without authentication");
        let wrong = fixture
            .service
            .verify(&fixture.context(), &secret("wrong-passphrase-canary-001"))
            .expect_err("wrong passphrase must fail");
        let combined = format!(
            "status={status:?}; error={wrong:?}; error-display={wrong}; verification-input-canary={}",
            "wrong-passphrase-canary-001"
        );
        assert!(!format!("{status:?}").contains(OWNER));
        assert!(!format!("{wrong:?}").contains("wrong-passphrase-canary-001"));
        assert!(combined.contains("verification-input-canary")); // test construction sanity only
    }
}
