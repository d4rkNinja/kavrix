//! End-to-end credential-engine tests over the concrete protected file store.
//! Test secrets are synthetic and all artifacts stay under
//! `target/kavrix-test-tmp/` and are removed at test end.

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::infrastructure::crypto::RustCryptoPrimitives;
    use crate::infrastructure::filesystem::LocalProtectedFileSystem;
    use crate::infrastructure::storage::{FileDatabaseStore, LocalDatabaseStoreFactory};
    use crate::modules::credential::domain::CredentialError;
    use crate::modules::credential::domain::{
        CredentialFieldType, CredentialSort, FieldValueInput, MaskedUpdate, SortDirection,
        TagMatch, ValidationConstraints,
    };
    use crate::modules::credential::history::{
        FieldChangeStatus, HistoryCompareRequest, HistoryEndpoint, HistoryListRequest,
        HistoryRestoreFieldsRequest, HistoryRestoreRequest, HistoryVersionRequest,
    };
    use crate::modules::credential::service::{
        AddFieldRequest, CreateCredentialRequest, CredentialReference, CredentialService,
        DuplicateCredentialRequest, FieldValueUpdate, ListCredentialsRequest,
        RemoveCredentialRequest, RemoveFieldRequest, RenameCredentialRequest, ReorderFieldsRequest,
        RevealFieldRequest, RevealedFieldValue, UnlockRequest, UpdateCredentialRequest,
        UpdateCustomFieldLabelRequest, UpdateFieldRequest,
    };
    use crate::modules::database::store::{DatabaseStorePort, DatabaseVaultRead};
    use crate::modules::onboarding::service::{
        InitializationRequest, NeverCancelled, OnboardingEngine, StorageSelection,
    };
    use crate::security::protection::{
        LockPort, PathOccupant, ProtectedFileSystemPort, ProtectionError,
    };
    use crate::security::secrets::SecretString;
    use crate::shared::paths::ProtectedPathBuf;

    fn test_dir() -> std::path::PathBuf {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = format!(
            "cred-{}-{}-{}",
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

    struct Fixture {
        dir: std::path::PathBuf,
        service: Arc<CredentialService>,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = test_dir();
            let crypto = Arc::new(RustCryptoPrimitives::new());
            let fs = Arc::new(LocalProtectedFileSystem::new());
            let stores = Arc::new(LocalDatabaseStoreFactory::new());
            let clock = Arc::new(crate::core::types::time::SystemClock);
            let locking = crate::infrastructure::locking::LocalLocking::new();
            let engine = OnboardingEngine {
                crypto: crypto.as_ref(),
                fs: fs.as_ref(),
                locking: &locking,
                stores: stores.as_ref(),
                clock: clock.as_ref(),
            };
            let request = InitializationRequest {
                profile_id: None,
                storage: StorageSelection::File {
                    data_file: dir.join("kavrix.vault").to_string_lossy().into_owned(),
                },
                key_file: dir.join("kavrix.key").to_string_lossy().into_owned(),
                recovery_file: dir.join("kavrix.recovery").to_string_lossy().into_owned(),
                vault_name: "Personal".into(),
                master_passphrase: SecretString::new("owner-passphrase-16+".to_string()),
                master_passphrase_confirmation: SecretString::new(
                    "owner-passphrase-16+".to_string(),
                ),
                recovery_passphrase: SecretString::new("recovery-passphrase-16+".to_string()),
                recovery_passphrase_confirmation: SecretString::new(
                    "recovery-passphrase-16+".to_string(),
                ),
                mongo_uri: None,
                config_dir: Some(dir.join("config").to_string_lossy().into_owned()),
            };
            engine
                .onboarding_initialize(&request, &NeverCancelled, None)
                .expect("initialization must succeed");
            let service = Arc::new(CredentialService::new(
                crypto,
                fs,
                stores,
                clock,
                Arc::new(crate::infrastructure::locking::LocalLocking::new()),
            ));
            service
                .unlock(&UnlockRequest {
                    passphrase: SecretString::new("owner-passphrase-16+".to_string()),
                    profile_id: None,
                    config_dir: Some(dir.join("config").to_string_lossy().into_owned()),
                    vault_id: None,
                    mongo_uri: None,
                    allow_insecure_transport: false,
                })
                .expect("unlock must succeed");
            Self { dir, service }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self
                .dir
                .exists()
                .then(|| std::fs::remove_dir_all(&self.dir));
        }
    }

    fn login_create(name: &str, password: &str) -> CreateCredentialRequest {
        CreateCredentialRequest {
            vault_id: None,
            name: name.into(),
            description: Some("synthetic test login".into()),
            folder: None,
            tags: vec!["test".into()],
            expires_at: None,
            rotation_interval_days: None,
            custom_fields: vec![
                crate::modules::credential::service::CustomFieldInput {
                    key: "username".into(),
                    label: "Username".into(),
                    description: None,
                    field_type: CredentialFieldType::Text,
                    required: false,
                    repeatable: false,
                    sensitive: Some(false),
                    validation: ValidationConstraints::default(),
                    value: Some(FieldValueInput::Text("alice@example.test".into())),
                },
                crate::modules::credential::service::CustomFieldInput {
                    key: "password".into(),
                    label: "Password".into(),
                    description: None,
                    field_type: CredentialFieldType::Password,
                    required: true,
                    repeatable: false,
                    sensitive: Some(true),
                    validation: ValidationConstraints::default(),
                    value: Some(FieldValueInput::Secret(SecretString::new(
                        password.to_owned(),
                    ))),
                },
            ],
        }
    }

    fn generated_key_field(
        key: &str,
        label: &str,
        field_type: CredentialFieldType,
        required: bool,
        value: &str,
    ) -> crate::modules::credential::service::CustomFieldInput {
        crate::modules::credential::service::CustomFieldInput {
            key: key.into(),
            label: label.into(),
            description: None,
            field_type,
            required,
            repeatable: false,
            sensitive: None,
            validation: ValidationConstraints::default(),
            value: Some(FieldValueInput::Secret(SecretString::new(value.to_owned()))),
        }
    }

    /// Full path: empty keys are generated collision-checked by the service.
    /// A label that already satisfies the stable-key grammar becomes the key;
    /// any other label gets an opaque generated key. Two fields of the same
    /// type with the same label therefore coexist under distinct keys.
    #[test]
    fn create_generates_stable_keys_for_empty_key_fields() {
        let fixture = Fixture::new();
        let receipt = fixture
            .service
            .create_credential(CreateCredentialRequest {
                vault_id: None,
                name: "Generated keys".into(),
                description: None,
                folder: None,
                tags: vec![],
                expires_at: None,
                rotation_interval_days: None,
                custom_fields: vec![
                    generated_key_field(
                        "",
                        "password",
                        CredentialFieldType::Password,
                        true,
                        "synthetic-primary",
                    ),
                    generated_key_field(
                        "",
                        "password",
                        CredentialFieldType::Password,
                        false,
                        "synthetic-secondary",
                    ),
                    generated_key_field(
                        "",
                        "Recovery Phrase 2026",
                        CredentialFieldType::ApiKey,
                        false,
                        "synthetic-third",
                    ),
                ],
            })
            .expect("create with generated keys must succeed");
        let details = fixture
            .service
            .get_credential_details(
                None,
                &CredentialReference::Id(receipt.credential_id.clone()),
            )
            .expect("details read-back");
        assert_eq!(details.fields.len(), 3);
        let keys: Vec<&str> = details
            .fields
            .iter()
            .map(|field| field.key.as_str())
            .collect();
        assert_eq!(keys[0], "password", "grammar-valid label becomes the key");
        assert_ne!(keys[1], keys[0], "duplicate label must not reuse the key");
        assert!(
            keys[2].starts_with("field"),
            "non-grammar label gets an opaque generated key: {}",
            keys[2]
        );
        assert_eq!(
            keys.iter().collect::<std::collections::BTreeSet<_>>().len(),
            3,
            "all generated keys are unique"
        );
    }

    #[test]
    fn explicit_duplicate_keys_still_fail_closed() {
        let fixture = Fixture::new();
        let text_field = |label: &str| crate::modules::credential::service::CustomFieldInput {
            key: "same".into(),
            label: label.into(),
            description: None,
            field_type: CredentialFieldType::Text,
            required: false,
            repeatable: false,
            sensitive: Some(false),
            validation: ValidationConstraints::default(),
            value: None,
        };
        let duplicate = fixture.service.create_credential(CreateCredentialRequest {
            vault_id: None,
            name: "Duplicate keys".into(),
            description: None,
            folder: None,
            tags: vec![],
            expires_at: None,
            rotation_interval_days: None,
            custom_fields: vec![text_field("One"), text_field("Two")],
        });
        assert!(
            matches!(duplicate, Err(CredentialError::DuplicateFieldKey)),
            "explicit duplicate keys must be rejected"
        );
    }

    #[test]
    fn add_field_generates_key_against_existing_fields() {
        let fixture = Fixture::new();
        let receipt = fixture
            .service
            .create_credential(CreateCredentialRequest {
                vault_id: None,
                name: "Add generation".into(),
                description: None,
                folder: None,
                tags: vec![],
                expires_at: None,
                rotation_interval_days: None,
                custom_fields: vec![generated_key_field(
                    "password",
                    "Password",
                    CredentialFieldType::Password,
                    true,
                    "synthetic-primary",
                )],
            })
            .expect("seed credential must be created");
        // add_field with an empty key generates against existing field keys.
        let added = fixture
            .service
            .add_field(AddFieldRequest {
                vault_id: None,
                reference: CredentialReference::Id(receipt.credential_id.clone()),
                expected_revision: receipt.credential_revision,
                field: generated_key_field(
                    "",
                    "password",
                    CredentialFieldType::Password,
                    false,
                    "synthetic-added",
                ),
            })
            .expect("add with generated key must succeed");
        let details = fixture
            .service
            .get_credential_details(None, &CredentialReference::Id(receipt.credential_id))
            .expect("details read-back after add");
        assert_eq!(details.fields.len(), 2);
        assert_eq!(details.revision, added.credential_revision);
        let all_keys: std::collections::BTreeSet<&str> = details
            .fields
            .iter()
            .map(|field| field.key.as_str())
            .collect();
        assert_eq!(all_keys.len(), 2, "generated add key must not collide");
        assert!(all_keys.contains("password"));
    }

    fn independently_unlocked_service(dir: &std::path::Path) -> Arc<CredentialService> {
        let service = Arc::new(CredentialService::new(
            Arc::new(RustCryptoPrimitives::new()),
            Arc::new(LocalProtectedFileSystem::new()),
            Arc::new(LocalDatabaseStoreFactory::new()),
            Arc::new(crate::core::types::time::SystemClock),
            Arc::new(crate::infrastructure::locking::LocalLocking::new()),
        ));
        service
            .unlock(&UnlockRequest {
                passphrase: SecretString::new("owner-passphrase-16+".to_owned()),
                profile_id: None,
                config_dir: Some(dir.join("config").to_string_lossy().into_owned()),
                vault_id: None,
                mongo_uri: None,
                allow_insecure_transport: false,
            })
            .expect("independent unlock");
        service
    }

    #[test]
    fn concurrent_file_store_vault_creation_never_reports_a_lost_success() {
        let fixture = Fixture::new();
        let second_service = independently_unlocked_service(&fixture.dir);
        let first_vaults = crate::modules::vault::VaultService::new(fixture.service.clone());
        let second_vaults = crate::modules::vault::VaultService::new(second_service);
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| first_vaults.create("Concurrent Alpha", false, false));
            let second = scope.spawn(|| second_vaults.create("Concurrent Beta", false, false));
            (
                first.join().expect("first creation thread"),
                second.join().expect("second creation thread"),
            )
        });
        assert!(
            first.is_ok() || second.is_ok(),
            "at least one serialized creation must succeed"
        );
        let successful_names = [
            ("Concurrent Alpha", first.is_ok()),
            ("Concurrent Beta", second.is_ok()),
        ]
        .into_iter()
        .filter_map(|(name, succeeded)| succeeded.then_some(name))
        .collect::<Vec<_>>();
        let final_names = first_vaults
            .list()
            .expect("list final vaults")
            .into_iter()
            .map(|vault| vault.name)
            .collect::<Vec<_>>();
        for name in successful_names {
            assert!(
                final_names.iter().any(|final_name| final_name == name),
                "successful creation of {name} must survive in the final catalog: {final_names:?}"
            );
        }
    }

    #[test]
    fn payload_mutations_observe_revision_transition_lock() {
        let fixture = Fixture::new();
        let lock_path = crate::shared::paths::ProtectedPathBuf::new(
            fixture.dir.join("kavrix.vault.transition.lock"),
        )
        .expect("transition lock path");
        let held_lock = crate::infrastructure::locking::LocalLocking::new()
            .try_acquire(&lock_path, b"{\"ownerPid\":1,\"purpose\":\"test\"}")
            .expect("test transition lock acquisition");
        let conflict = fixture
            .service
            .create_credential(login_create("locked-transition", "synthetic-password"))
            .expect_err("mutation must not bypass a held transition lock");
        assert!(matches!(conflict, CredentialError::Conflict));
        drop(held_lock);
        fixture
            .service
            .create_credential(login_create("locked-transition", "synthetic-password"))
            .expect("mutation succeeds after the test transition lock is released");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn file_store_credential_crud_reveal_and_revision_guards() {
        let fixture = Fixture::new();
        assert!(!fixture.service.status().expect("status").locked);

        let created = fixture
            .service
            .create_credential(login_create("example-login", "synthetic-password"))
            .expect("create credential");
        assert_eq!(created.credential_revision, 0);
        assert!(created.vault_revision > 0);

        let reference = CredentialReference::Id(created.credential_id.clone());
        let details = fixture
            .service
            .get_credential_details(None, &reference)
            .expect("details");
        assert_eq!(details.name, "example-login");
        assert_eq!(details.template_id.as_str(), "custom");
        assert!(details.fields.iter().all(|field| !matches!(field.value_state, crate::modules::credential::domain::FieldValueState::Present { redacted: false, .. } if field.sensitive)));
        let debug = format!("{details:?}");
        assert!(!debug.contains("synthetic-password"));

        let duplicate = fixture
            .service
            .create_credential(login_create("example-login", "other"));
        assert!(matches!(duplicate, Err(CredentialError::DuplicateName)));

        let list = |query: &str, case_sensitive: bool| ListCredentialsRequest {
            vault_id: None,
            case_sensitive,
            query: Some(query.into()),

            tags: vec!["test".into()],
            tag_match: TagMatch::All,
            without_tags: false,
            folder: None,
            unfiled: false,
            include_descendants: false,
            include_removed: false,
            sort: CredentialSort::Name,
            direction: SortDirection::Ascending,
            offset: 0,
            limit: 10,
        };
        // The query is folded too, so an upper-case pattern still matches in
        // the default case-insensitive mode.
        let page = fixture
            .service
            .list_credentials(&list("EXAMPLE", false))
            .expect("list");
        assert_eq!(page.total, 1);
        assert_eq!(page.items[0].name, "example-login");
        let exact_upper = fixture
            .service
            .list_credentials(&list("EXAMPLE", true))
            .expect("list");
        assert_eq!(exact_upper.total, 0);
        let exact_lower = fixture
            .service
            .list_credentials(&list("example", true))
            .expect("list");
        assert_eq!(exact_lower.total, 1);

        let denied = fixture.service.reveal_field(&RevealFieldRequest {
            vault_id: None,
            reference: reference.clone(),
            field_key: "password".into(),
            confirmed: false,
        });
        assert!(matches!(denied, Err(CredentialError::ConfirmationRequired)));
        let revealed = fixture
            .service
            .reveal_field(&RevealFieldRequest {
                vault_id: None,
                reference: reference.clone(),
                field_key: "password".into(),
                confirmed: true,
            })
            .expect("confirmed reveal");
        match revealed {
            RevealedFieldValue::Secret(secret) => {
                assert_eq!(secret.expose_secret(), "synthetic-password");
            }
            _ => panic!("password must reveal as a secret scalar"),
        }

        let stale = fixture.service.update_credential(UpdateCredentialRequest {
            vault_id: None,
            reference: reference.clone(),
            expected_revision: 99,
            name: MaskedUpdate::Keep,
            description: MaskedUpdate::Keep,
            tags: MaskedUpdate::Keep,
            expires_at: MaskedUpdate::Keep,
            rotation_interval_days: MaskedUpdate::Keep,
            field_updates: vec![],
        });
        assert!(matches!(stale, Err(CredentialError::Conflict)));

        let updated = fixture
            .service
            .update_credential(UpdateCredentialRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: 0,
                name: MaskedUpdate::Keep,
                description: MaskedUpdate::Clear,
                tags: MaskedUpdate::Keep,
                expires_at: MaskedUpdate::Keep,
                rotation_interval_days: MaskedUpdate::Keep,
                field_updates: vec![FieldValueUpdate {
                    key: "password".into(),
                    value: MaskedUpdate::Replace(FieldValueInput::Secret(SecretString::new(
                        "replacement-password".to_owned(),
                    ))),
                }],
            })
            .expect("masked replace update");
        assert_eq!(updated.credential_revision, 1);
        let revealed = fixture
            .service
            .reveal_field(&RevealFieldRequest {
                vault_id: None,
                reference: reference.clone(),
                field_key: "password".into(),
                confirmed: true,
            })
            .expect("replacement reveal");
        match revealed {
            RevealedFieldValue::Secret(secret) => {
                assert_eq!(secret.expose_secret(), "replacement-password");
            }
            _ => panic!("password must remain a secret scalar"),
        }

        let renamed = fixture
            .service
            .rename_credential(RenameCredentialRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: 1,
                new_name: "renamed-login".into(),
            })
            .expect("rename");
        assert_eq!(renamed.credential_revision, 2);

        let unauthorized_duplicate =
            fixture
                .service
                .duplicate_credential(&DuplicateCredentialRequest {
                    vault_id: None,
                    reference: reference.clone(),
                    new_name: "copied-login".into(),
                    explicitly_authorized: false,
                });
        assert!(matches!(
            unauthorized_duplicate,
            Err(CredentialError::AuthorizationDenied)
        ));
        let copy = fixture
            .service
            .duplicate_credential(&DuplicateCredentialRequest {
                vault_id: None,
                reference: reference.clone(),
                new_name: "copied-login".into(),
                explicitly_authorized: true,
            })
            .expect("authorized duplicate");
        assert_ne!(copy.credential_id, created.credential_id);

        let remove_without_confirmation =
            fixture.service.remove_credential(&RemoveCredentialRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: 2,
                confirmation_name: "wrong-name".into(),
            });
        assert!(matches!(
            remove_without_confirmation,
            Err(CredentialError::ConfirmationRequired)
        ));
        let removed = fixture
            .service
            .remove_credential(&RemoveCredentialRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: 2,
                confirmation_name: "renamed-login".into(),
            })
            .expect("confirmed remove");
        assert_eq!(removed.credential_revision, 3);
        assert!(matches!(
            fixture.service.get_credential_metadata(None, &reference),
            Err(CredentialError::NotFound)
        ));

        fixture.service.lock().expect("lock");
        assert!(fixture.service.status().expect("locked status").locked);
        assert!(matches!(
            fixture.service.list_credentials(&ListCredentialsRequest {
                vault_id: None,
                case_sensitive: false,
                query: None,
                tags: vec![],
                tag_match: TagMatch::All,
                without_tags: false,
                folder: None,
                unfiled: false,
                include_descendants: false,
                include_removed: false,
                sort: CredentialSort::Name,
                direction: SortDirection::Ascending,
                offset: 0,
                limit: 10,
            }),
            Err(CredentialError::Locked)
        ));
    }

    #[test]
    fn collection_field_types_and_custom_fields_round_trip_redacted() {
        let fixture = Fixture::new();
        let created = fixture
            .service
            .create_credential(CreateCredentialRequest {
                vault_id: None,
                name: "application-env".into(),
                description: None,
                folder: None,
                tags: vec![],
                expires_at: None,
                rotation_interval_days: None,
                custom_fields: vec![crate::modules::credential::service::CustomFieldInput {
                    key: "variables".into(),
                    label: "Variables".into(),
                    description: None,
                    field_type: CredentialFieldType::EnvironmentMap,
                    required: true,
                    repeatable: false,
                    sensitive: Some(true),
                    validation: ValidationConstraints::default(),
                    value: Some(FieldValueInput::EnvironmentMap(vec![
                        crate::modules::credential::domain::EnvironmentMapEntryInput {
                            key: "APP_TOKEN".into(),
                            value: crate::modules::credential::domain::EnvironmentMapValueInput::Secret(
                                SecretString::new("synthetic-token".to_owned()),
                            ),
                        },
                    ])),
                }, crate::modules::credential::service::CustomFieldInput {
                    key: "notes".into(),
                    label: "Notes".into(),
                    description: None,
                    field_type: CredentialFieldType::MultilineText,
                    required: false,
                    repeatable: false,
                    sensitive: Some(false),
                    validation: ValidationConstraints::default(),
                    value: Some(FieldValueInput::Text("line one\nline two".into())),
                }],
            })
            .expect("create env credential");
        let reference = CredentialReference::Id(created.credential_id);
        let details = fixture
            .service
            .get_credential_details(None, &reference)
            .expect("details");
        assert!(
            details
                .fields
                .iter()
                .any(|field| field.key.as_str() == "notes")
        );
        let revealed = fixture
            .service
            .reveal_field(&RevealFieldRequest {
                vault_id: None,
                reference,
                field_key: "variables".into(),
                confirmed: true,
            })
            .expect("reveal environment map");
        match revealed {
            RevealedFieldValue::EnvironmentMap(entries) => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].key, "APP_TOKEN");
            }
            _ => panic!("environment map must retain its typed shape"),
        }
    }
    #[test]
    #[allow(clippy::too_many_lines)]
    fn field_lifecycle_reorder_cross_vault_and_corruption_fail_closed() {
        let fixture = Fixture::new();
        let created = fixture
            .service
            .create_credential(CreateCredentialRequest {
                vault_id: None,
                name: "field-lifecycle".into(),
                description: None,
                folder: None,
                tags: vec![],
                expires_at: None,
                rotation_interval_days: None,
                custom_fields: vec![crate::modules::credential::service::CustomFieldInput {
                    key: "value".into(),
                    label: "Value".into(),
                    description: None,
                    field_type: CredentialFieldType::Secret,
                    required: true,
                    repeatable: false,
                    sensitive: Some(true),
                    validation: ValidationConstraints::default(),
                    value: Some(FieldValueInput::Secret(SecretString::new(
                        "synthetic-secret".to_owned(),
                    ))),
                }],
            })
            .expect("create");
        let reference = CredentialReference::Id(created.credential_id.clone());

        let added = fixture
            .service
            .add_field(AddFieldRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: 0,
                field: crate::modules::credential::service::CustomFieldInput {
                    key: "api_token".into(),
                    label: "API token".into(),
                    description: None,
                    field_type: CredentialFieldType::ApiKey,
                    required: false,
                    repeatable: false,
                    sensitive: None,
                    validation: ValidationConstraints::default(),
                    value: Some(FieldValueInput::Secret(SecretString::new(
                        "synthetic-api-token".to_owned(),
                    ))),
                },
            })
            .expect("add custom field");
        assert_eq!(added.credential_revision, 1);
        let before_relabel = fixture
            .service
            .get_credential_details(None, &reference)
            .expect("details before relabel");
        let original_field_id = before_relabel
            .fields
            .iter()
            .find(|field| field.key.as_str() == "api_token")
            .expect("custom field before relabel")
            .id
            .clone();

        let relabeled = fixture
            .service
            .update_custom_field_label(&UpdateCustomFieldLabelRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: 1,
                field_key: "api_token".into(),
                new_label: "Secondary API token".into(),
            })
            .expect("relabel custom field");
        assert_eq!(relabeled.credential_revision, 2);
        let relabeled_details = fixture
            .service
            .get_credential_details(None, &reference)
            .expect("details after relabel");
        let relabeled_field = relabeled_details
            .fields
            .iter()
            .find(|field| field.key.as_str() == "api_token")
            .expect("custom field after relabel");
        assert_eq!(relabeled_field.id, original_field_id);
        assert_eq!(relabeled_field.label, "Secondary API token");
        // The primary inline field is relabelable like any other custom
        // field; the revision moves to 3.
        let relabeled_primary = fixture
            .service
            .update_custom_field_label(&UpdateCustomFieldLabelRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: 2,
                field_key: "value".into(),
                new_label: "Primary value".into(),
            })
            .expect("relabel primary inline field");
        assert_eq!(relabeled_primary.credential_revision, 3);

        let cleared = fixture
            .service
            .update_field(UpdateFieldRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: 3,
                field_key: "api_token".into(),
                value: MaskedUpdate::Clear,
            })
            .expect("clear optional custom field");
        assert_eq!(cleared.credential_revision, 4);
        let details = fixture
            .service
            .get_credential_details(None, &reference)
            .expect("details after clear");
        let field = details
            .fields
            .iter()
            .find(|field| field.key.as_str() == "api_token")
            .expect("field remains after clear");
        assert_eq!(
            field.value_state,
            crate::modules::credential::domain::FieldValueState::Empty
        );
        let empty_reveal = fixture
            .service
            .reveal_field(&RevealFieldRequest {
                vault_id: None,
                reference: reference.clone(),
                field_key: "api_token".into(),
                confirmed: true,
            })
            .expect("explicit empty state remains revealable as empty");
        assert!(matches!(empty_reveal, RevealedFieldValue::Empty));

        let removed = fixture
            .service
            .remove_field(&RemoveFieldRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: 4,
                field_key: "api_token".into(),
                confirmed: true,
            })
            .expect("remove custom field");
        assert_eq!(removed.credential_revision, 5);
        let details = fixture
            .service
            .get_credential_details(None, &reference)
            .expect("details after remove");
        assert!(
            !details
                .fields
                .iter()
                .any(|field| field.key.as_str() == "api_token")
        );

        let added_notes = fixture
            .service
            .add_field(AddFieldRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: 5,
                field: crate::modules::credential::service::CustomFieldInput {
                    key: "notes".into(),
                    label: "Notes".into(),
                    description: None,
                    field_type: CredentialFieldType::MultilineText,
                    required: false,
                    repeatable: false,
                    sensitive: Some(false),
                    validation: ValidationConstraints::default(),
                    value: Some(FieldValueInput::Text("synthetic note".to_owned())),
                },
            })
            .expect("add notes field");
        assert_eq!(added_notes.credential_revision, 6);

        let reordered = fixture
            .service
            .reorder_fields(&ReorderFieldsRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: 6,
                ordered_keys: vec!["notes".into(), "value".into()],
            })
            .expect("reorder active fields");
        assert_eq!(reordered.credential_revision, 7);
        let details = fixture
            .service
            .get_credential_details(None, &reference)
            .expect("details after reorder");
        let keys = details
            .fields
            .iter()
            .map(|field| field.key.as_str().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(keys, vec!["notes", "value"]);

        let foreign_vault = "vault_00000000-0000-4000-8000-000000000000";
        assert!(matches!(
            fixture
                .service
                .get_credential_details(Some(foreign_vault), &reference),
            Err(CredentialError::CrossVault)
        ));
        let mut invalid_create = login_create("invalid-expiration", "synthetic-password");
        invalid_create.expires_at = Some("not-a-timestamp".into());
        assert!(matches!(
            fixture.service.create_credential(invalid_create),
            Err(CredentialError::Validation(_))
        ));

        // Corrupt the protected container after unlocking. Every subsequent
        // operation must fail closed; no error may carry plaintext and no
        // partial credential projection may be returned.
        let data_file = fixture.dir.join("kavrix.vault");
        let mut bytes = std::fs::read(&data_file).expect("read container");
        let midpoint = bytes.len() / 2;
        bytes[midpoint] ^= 0x01;
        std::fs::write(&data_file, bytes).expect("write corrupted container");
        assert!(
            fixture
                .service
                .get_credential_details(None, &reference)
                .is_err()
        );
    }

    #[test]
    fn create_rejects_active_field_count_bound_before_write() {
        let fixture = Fixture::new();
        let custom_fields = (0..101)
            .map(
                |index| crate::modules::credential::service::CustomFieldInput {
                    key: format!("field_{index}"),
                    label: format!("Field {index}"),
                    description: None,
                    field_type: CredentialFieldType::Text,
                    required: false,
                    repeatable: false,
                    sensitive: Some(false),
                    validation: ValidationConstraints::default(),
                    value: None,
                },
            )
            .collect::<Vec<_>>();
        let result = fixture.service.create_credential(CreateCredentialRequest {
            vault_id: None,
            name: "too-many-fields".into(),
            description: None,
            folder: None,
            tags: vec![],
            expires_at: None,
            rotation_interval_days: None,
            custom_fields,
        });
        assert!(matches!(result, Err(CredentialError::Validation(_))));
        let page = fixture
            .service
            .list_credentials(&ListCredentialsRequest {
                vault_id: None,
                case_sensitive: false,
                query: None,
                tags: vec![],
                tag_match: TagMatch::All,
                without_tags: false,
                folder: None,
                unfiled: false,
                include_descendants: false,
                include_removed: false,
                sort: CredentialSort::Name,
                direction: SortDirection::Ascending,
                offset: 0,
                limit: 10,
            })
            .expect("list after rejected create");
        assert_eq!(page.total, 0);
    }

    struct RecordingClipboard {
        copied: std::sync::Mutex<Option<SecretString>>,
    }

    impl crate::modules::credential::clipboard::ClipboardPort for RecordingClipboard {
        fn copy_text(
            &self,
            text: &SecretString,
            clear_after_seconds: Option<u64>,
        ) -> Result<(), CredentialError> {
            let _ = clear_after_seconds;
            *self.copied.lock().expect("clipboard lock") = Some(text.clone_secret());
            Ok(())
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn draft_validation_copy_and_structured_paths() {
        let fixture = Fixture::new();

        // Draft validation aggregates sanitized findings over inline fields.
        let invalid_draft = fixture.service.validate_draft(
            crate::modules::credential::service::CredentialDraftRequest {
                name: Some("  ".into()),
                custom_fields: vec![
                    crate::modules::credential::service::CustomFieldInput {
                        key: "username".into(),
                        label: "Username".into(),
                        description: None,
                        field_type: CredentialFieldType::Text,
                        required: false,
                        repeatable: false,
                        sensitive: Some(false),
                        validation: ValidationConstraints::default(),
                        value: Some(FieldValueInput::Text("alice@example.test".into())),
                    },
                    crate::modules::credential::service::CustomFieldInput {
                        key: "username".into(),
                        label: "Username again".into(),
                        description: None,
                        field_type: CredentialFieldType::Text,
                        required: false,
                        repeatable: false,
                        sensitive: Some(false),
                        validation: ValidationConstraints::default(),
                        value: Some(FieldValueInput::Text("bob@example.test".into())),
                    },
                    crate::modules::credential::service::CustomFieldInput {
                        key: "password".into(),
                        label: "Password".into(),
                        description: None,
                        field_type: CredentialFieldType::Password,
                        required: true,
                        repeatable: false,
                        sensitive: Some(true),
                        validation: ValidationConstraints::default(),
                        value: None,
                    },
                ],
            },
        );
        assert!(!invalid_draft.valid);
        assert!(
            invalid_draft
                .issues
                .iter()
                .any(|issue| issue.code == "INVALID_NAME")
        );
        assert!(
            invalid_draft
                .issues
                .iter()
                .any(|issue| issue.code == "DUPLICATE_FIELD_KEY")
        );
        assert!(
            invalid_draft
                .issues
                .iter()
                .any(|issue| issue.code == "REQUIRED_FIELD_MISSING")
        );
        let debug = format!("{invalid_draft:?}");
        assert!(!debug.contains("alice@example.test"));

        let valid_draft = fixture.service.validate_draft(
            crate::modules::credential::service::CredentialDraftRequest {
                name: Some("draft-login".into()),
                custom_fields: vec![
                    crate::modules::credential::service::CustomFieldInput {
                        key: "username".into(),
                        label: "Username".into(),
                        description: None,
                        field_type: CredentialFieldType::Text,
                        required: false,
                        repeatable: false,
                        sensitive: Some(false),
                        validation: ValidationConstraints::default(),
                        value: Some(FieldValueInput::Text("alice@example.test".into())),
                    },
                    crate::modules::credential::service::CustomFieldInput {
                        key: "password".into(),
                        label: "Password".into(),
                        description: None,
                        field_type: CredentialFieldType::Password,
                        required: true,
                        repeatable: false,
                        sensitive: Some(true),
                        validation: ValidationConstraints::default(),
                        value: Some(FieldValueInput::Secret(SecretString::new(
                            "synthetic-password".to_owned(),
                        ))),
                    },
                ],
            },
        );
        assert!(valid_draft.valid);
        let empty_draft = fixture.service.validate_draft(
            crate::modules::credential::service::CredentialDraftRequest {
                name: Some("empty-draft".into()),
                custom_fields: vec![],
            },
        );
        assert!(!empty_draft.valid);
        assert!(
            empty_draft
                .issues
                .iter()
                .any(|issue| issue.code == "REQUIRED_FIELD_MISSING")
        );
        // Vault selector metadata is secret-free and reflects the profile vault.
        let vaults = fixture.service.list_vaults().expect("list vaults");
        assert_eq!(vaults.len(), 1);
        assert!(vaults[0].id.starts_with("vault_"));

        // Duplicate-name reporting backs the pre-create duplicate check.
        assert_eq!(
            fixture
                .service
                .duplicate_name_report(None, "dup-check")
                .expect("empty report"),
            []
        );
        let created = fixture
            .service
            .create_credential(login_create("dup-check", "synthetic-password"))
            .expect("create");
        let report = fixture
            .service
            .duplicate_name_report(None, "dup-check")
            .expect("report");
        assert_eq!(report.len(), 1);
        assert_eq!(report[0].id.as_str(), created.credential_id);

        // Legacy structured addressing resolves through context/group names.
        // New credentials live in the "Custom credential" group.
        let structured = CredentialReference::Structured {
            context: "Default project".into(),
            service: "Custom credential".into(),
            item: "dup-check".into(),
        };
        let details = fixture
            .service
            .get_credential_details(None, &structured)
            .expect("structured resolution");
        assert_eq!(details.name, "dup-check");
        assert!(matches!(
            fixture.service.get_credential_details(
                None,
                &CredentialReference::Structured {
                    context: "missing".into(),
                    service: "Custom credential".into(),
                    item: "dup-check".into(),
                },
            ),
            Err(CredentialError::NotFound)
        ));

        // Clipboard copy enforces policy without returning plaintext.
        assert!(matches!(
            fixture
                .service
                .copy_field(&crate::modules::credential::service::CopyFieldRequest {
                    vault_id: None,
                    reference: structured.clone(),
                    field_key: "password".into(),
                    confirmed: true,
                    auto_clear_seconds: None,
                },),
            Err(CredentialError::Unsupported)
        ));
        let mut service = CredentialService::new(
            Arc::new(RustCryptoPrimitives::new()),
            Arc::new(LocalProtectedFileSystem::new()),
            Arc::new(LocalDatabaseStoreFactory::new()),
            Arc::new(crate::core::types::time::SystemClock),
            Arc::new(crate::infrastructure::locking::LocalLocking::new()),
        );
        service
            .unlock(&UnlockRequest {
                passphrase: SecretString::new("owner-passphrase-16+".to_string()),
                profile_id: None,
                config_dir: Some(fixture.dir.join("config").to_string_lossy().into_owned()),
                vault_id: None,
                mongo_uri: None,
                allow_insecure_transport: false,
            })
            .expect("unlock second service");
        let clipboard = Arc::new(RecordingClipboard {
            copied: std::sync::Mutex::new(None),
        });
        service.set_clipboard_port(clipboard.clone());
        let unconfirmed =
            service.copy_field(&crate::modules::credential::service::CopyFieldRequest {
                vault_id: None,
                reference: structured.clone(),
                field_key: "password".into(),
                confirmed: false,
                auto_clear_seconds: None,
            });
        assert!(matches!(
            unconfirmed,
            Err(CredentialError::ConfirmationRequired)
        ));
        service
            .copy_field(&crate::modules::credential::service::CopyFieldRequest {
                vault_id: None,
                reference: structured,
                field_key: "password".into(),
                confirmed: true,
                auto_clear_seconds: None,
            })
            .expect("confirmed copy");
        let copied = clipboard.copied.lock().expect("copied");
        assert_eq!(
            copied
                .as_ref()
                .map(|value| value.expose_secret().to_owned()),
            Some("synthetic-password".to_owned())
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn folder_hierarchy_movement_filtering_and_removal_are_atomic() {
        use crate::modules::credential::folders::{
            CreateFolderRequest, FolderRemoveStrategy, FolderService, MoveCredentialsRequest,
            RemoveFolderRequest, UpdateFolderRequest,
        };

        let fixture = Fixture::new();
        let folders = FolderService::new(fixture.service.clone());
        let development = folders
            .create(CreateFolderRequest {
                vault_id: None,
                parent: None,
                name: "Development".into(),
                description: Some("synthetic folder".into()),
                icon: Some("folder".into()),
                color: Some("blue".into()),
                sort_order: 0,
            })
            .expect("create root folder");
        assert_eq!(development.folder_revision, 0);
        let production = folders
            .create(CreateFolderRequest {
                vault_id: None,
                parent: Some("Development".into()),
                name: "Production".into(),
                description: None,
                icon: None,
                color: None,
                sort_order: 0,
            })
            .expect("create nested folder");
        assert_eq!(
            folders
                .get(None, "Development/Production")
                .expect("path resolution")
                .id,
            production.folder_id
        );
        assert!(
            folders
                .create(CreateFolderRequest {
                    vault_id: None,
                    parent: None,
                    name: "development".into(),
                    description: None,
                    icon: None,
                    color: None,
                    sort_order: 0,
                })
                .is_err()
        );
        assert!(
            folders
                .move_folder(None, "Development", 0, Some("Development/Production"))
                .is_err()
        );

        let mut create = login_create("foldered-login", "synthetic-password");
        create.tags.clear();
        create.folder = Some("Development/Production".into());
        let credential = fixture
            .service
            .create_credential(create)
            .expect("create foldered credential");
        let page = fixture
            .service
            .list_credentials(&ListCredentialsRequest {
                vault_id: None,
                case_sensitive: false,
                query: None,
                tags: vec![],
                tag_match: TagMatch::All,
                without_tags: false,
                folder: Some("Development".into()),
                unfiled: false,
                include_descendants: true,
                include_removed: false,
                sort: CredentialSort::Name,
                direction: SortDirection::Ascending,
                offset: 0,
                limit: 10,
            })
            .expect("folder-filtered list");
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].id.as_str(), credential.credential_id);

        let moved = folders
            .move_credentials(MoveCredentialsRequest {
                vault_id: None,
                references: vec![CredentialReference::Id(credential.credential_id.clone())],
                expected_revisions: vec![None],
                target_folder: None,
            })
            .expect("move credential to root");
        assert_eq!(moved.credential_ids, vec![credential.credential_id.clone()]);
        let unfiled = fixture
            .service
            .list_credentials(&ListCredentialsRequest {
                vault_id: None,
                case_sensitive: false,
                query: None,
                tags: vec![],
                tag_match: TagMatch::All,
                without_tags: false,
                folder: None,
                unfiled: true,
                include_descendants: false,
                include_removed: false,
                sort: CredentialSort::Name,
                direction: SortDirection::Ascending,
                offset: 0,
                limit: 10,
            })
            .expect("unfiled list");
        assert_eq!(unfiled.items.len(), 1);

        folders
            .move_credentials(MoveCredentialsRequest {
                vault_id: None,
                references: vec![CredentialReference::Id(credential.credential_id.clone())],
                expected_revisions: vec![None],
                target_folder: Some("Development/Production".into()),
            })
            .expect("move credential back");
        let renamed = folders
            .update(UpdateFolderRequest {
                vault_id: None,
                reference: "Development".into(),
                expected_revision: 0,
                name: MaskedUpdate::Replace("Engineering".into()),
                description: MaskedUpdate::Keep,
                icon: MaskedUpdate::Keep,
                color: MaskedUpdate::Keep,
                sort_order: MaskedUpdate::Keep,
            })
            .expect("rename folder");
        assert_eq!(renamed.folder_revision, 1);
        assert_eq!(
            folders
                .get(None, "Engineering/Production")
                .expect("moved path")
                .id,
            production.folder_id
        );
        assert!(
            folders
                .remove(RemoveFolderRequest {
                    vault_id: None,
                    reference: "Engineering/Production".into(),
                    expected_revision: 0,
                    strategy: FolderRemoveStrategy::Empty,
                    confirmed: false,
                })
                .is_err()
        );
        let removed = folders
            .remove(RemoveFolderRequest {
                vault_id: None,
                reference: "Engineering/Production".into(),
                expected_revision: 0,
                strategy: FolderRemoveStrategy::MoveContentsToParent,
                confirmed: false,
            })
            .expect("non-destructive folder removal");
        assert_eq!(removed.affected_credentials, 1);
        let details = fixture
            .service
            .get_credential_metadata(
                None,
                &CredentialReference::Id(credential.credential_id.clone()),
            )
            .expect("credential survives folder removal");
        assert_eq!(
            details.folder_id.as_deref(),
            Some(development.folder_id.as_str())
        );
        assert!(
            folders
                .remove(RemoveFolderRequest {
                    vault_id: None,
                    reference: "Engineering".into(),
                    expected_revision: 1,
                    strategy: FolderRemoveStrategy::Recursive,
                    confirmed: false,
                })
                .is_err()
        );
        let recursive = folders
            .remove(RemoveFolderRequest {
                vault_id: None,
                reference: "Engineering".into(),
                expected_revision: 1,
                strategy: FolderRemoveStrategy::Recursive,
                confirmed: true,
            })
            .expect("confirmed recursive removal");
        assert_eq!(recursive.affected_credentials, 1);
        let tombstoned = fixture
            .service
            .get_credential_metadata(None, &CredentialReference::Id(credential.credential_id));
        assert!(matches!(tombstoned, Err(CredentialError::NotFound)));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn managed_tags_normalize_assign_filter_merge_and_preserve_credentials() {
        use crate::modules::credential::tags::{CreateTagRequest, TagService, UpdateTagRequest};

        let fixture = Fixture::new();
        let tags = TagService::new(fixture.service.clone());
        let production = tags
            .create(CreateTagRequest {
                vault_id: None,
                name: "production".into(),
                color: Some("red".into()),
            })
            .expect("create tag");
        assert!(
            tags.create(CreateTagRequest {
                vault_id: None,
                name: "Production".into(),
                color: None,
            })
            .is_err()
        );

        let mut create = login_create("tagged-login", "synthetic-password");
        create.tags = vec!["production".into(), "api-key".into()];
        let credential = fixture
            .service
            .create_credential(create)
            .expect("create tagged credential");
        let reference = CredentialReference::Id(credential.credential_id.clone());
        let details = fixture
            .service
            .get_credential_details(None, &reference)
            .expect("tagged details");
        assert!(details.tags.contains(&"production".to_owned()));
        assert!(details.tags.contains(&"api-key".to_owned()));
        assert_eq!(details.tag_ids.len(), 2);

        tags.assign(None, &reference, None, &["rotation-required".into()])
            .expect("assign creates missing tag");
        let all = fixture
            .service
            .list_credentials(&ListCredentialsRequest {
                vault_id: None,
                case_sensitive: false,
                query: None,
                tags: vec!["production".into(), "api-key".into()],
                tag_match: TagMatch::All,
                without_tags: false,
                folder: None,
                unfiled: false,
                include_descendants: false,
                include_removed: false,
                sort: CredentialSort::Name,
                direction: SortDirection::Ascending,
                offset: 0,
                limit: 10,
            })
            .expect("match-all list");
        assert_eq!(all.items.len(), 1);
        let any = fixture.service.list_credentials(&ListCredentialsRequest {
            vault_id: None,
            case_sensitive: false,
            query: None,
            tags: vec!["production".into(), "missing-tag".into()],
            tag_match: TagMatch::Any,
            without_tags: false,
            folder: None,
            unfiled: false,
            include_descendants: false,
            include_removed: false,
            sort: CredentialSort::Name,
            direction: SortDirection::Ascending,
            offset: 0,
            limit: 10,
        });
        assert!(matches!(any, Err(CredentialError::NotFound)));
        let renamed = tags
            .update(UpdateTagRequest {
                vault_id: None,
                reference: "production".into(),
                expected_revision: production.tag_revision,
                name: MaskedUpdate::Replace("live".into()),
                color: MaskedUpdate::Keep,
            })
            .expect("rename tag");
        assert_eq!(renamed.tag_revision, 1);
        tags.create(CreateTagRequest {
            vault_id: None,
            name: "prod".into(),
            color: None,
        })
        .expect("create merge target");
        tags.merge(None, "live", "prod", 1)
            .expect("merge tags transactionally");
        let details = fixture
            .service
            .get_credential_details(None, &reference)
            .expect("details after merge");
        assert_eq!(
            details
                .tag_ids
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            details.tag_ids.len(),
            "merge must deduplicate tag associations"
        );
        let prod = tags.get(None, "prod").expect("merge target details");
        assert!(prod.usage_count <= 1);
        assert!(tags.remove(None, "prod", 0, true).is_err());
        let current = tags.get(None, "prod").expect("current prod");
        tags.remove(None, "prod", current.revision, true)
            .expect("confirmed tag removal");
        assert!(
            fixture
                .service
                .get_credential_metadata(None, &reference)
                .is_ok()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn secure_notes_are_unified_masked_revisable_and_credential_scoped() {
        use crate::modules::credential::folders::{CreateFolderRequest, FolderService};
        use crate::modules::note::{
            CreateNoteRequest, ListNotesRequest, NoteFormat, NoteReference, NoteSensitivity,
            NoteService, UpdateNoteRequest,
        };

        let fixture = Fixture::new();
        let notes = NoteService::new(fixture.service.clone());
        let folders = FolderService::new(fixture.service.clone());
        folders
            .create(CreateFolderRequest {
                vault_id: None,
                parent: None,
                name: "Runbooks".into(),
                description: None,
                icon: None,
                color: None,
                sort_order: 0,
            })
            .expect("note folder");
        let reference = NoteReference {
            reference: "Deployment instructions".into(),
            credential: None,
        };
        let created = notes
            .create(CreateNoteRequest {
                vault_id: None,
                title: "Deployment instructions".into(),
                content: SecretString::new("# Deploy\nUse synthetic secret material"),
                format: NoteFormat::Markdown,
                sensitivity: NoteSensitivity::Sensitive,
                credential: None,
                folder: Some("Runbooks".into()),
                tags: vec!["production".into()],
                pinned: false,
            })
            .expect("create standalone note");
        assert_eq!(created.note_revision, 0);
        assert!(matches!(
            notes.reveal_content(None, &reference, false),
            Err(CredentialError::ConfirmationRequired)
        ));
        let revealed = notes
            .reveal_content(None, &reference, true)
            .expect("confirmed reveal");
        assert_eq!(
            revealed.expose_secret(),
            "# Deploy\nUse synthetic secret material"
        );
        let metadata = notes.get_metadata(None, &reference).expect("note metadata");
        assert_eq!(metadata.format, "markdown");
        assert_eq!(metadata.sensitivity, "sensitive");
        assert!(metadata.folder_id.is_some());
        assert_eq!(metadata.tags, vec!["production".to_owned()]);

        let updated = notes.update(UpdateNoteRequest {
            vault_id: None,
            reference: reference.clone(),
            expected_revision: metadata.revision,
            title: MaskedUpdate::Replace("Deployment runbook".into()),
            content: MaskedUpdate::Replace(SecretString::new("updated\ncontent")),
            format: MaskedUpdate::Keep,
            sensitivity: MaskedUpdate::Replace(NoteSensitivity::Standard),
            folder: MaskedUpdate::Keep,
            tags: MaskedUpdate::Keep,
            pinned: MaskedUpdate::Keep,
            confirm_sensitivity_downgrade: false,
        });
        assert!(matches!(
            updated,
            Err(CredentialError::ConfirmationRequired)
        ));
        notes
            .update(UpdateNoteRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: metadata.revision,
                title: MaskedUpdate::Replace("Deployment runbook".into()),
                content: MaskedUpdate::Replace(SecretString::new("updated\ncontent")),
                format: MaskedUpdate::Keep,
                sensitivity: MaskedUpdate::Replace(NoteSensitivity::Standard),
                folder: MaskedUpdate::Keep,
                tags: MaskedUpdate::Keep,
                pinned: MaskedUpdate::Keep,
                confirm_sensitivity_downgrade: true,
            })
            .expect("confirmed note edit");
        let edited_reference = NoteReference {
            reference: "Deployment runbook".into(),
            credential: None,
        };
        assert_eq!(
            notes
                .reveal_content(None, &edited_reference, false)
                .expect("standard notes do not require reveal confirmation")
                .expose_secret(),
            "updated\ncontent"
        );
        notes.pin(None, &edited_reference, true).expect("pin note");
        let mut credential_create = login_create("note-owner", "synthetic-password");
        credential_create.tags.clear();
        let credential = fixture
            .service
            .create_credential(credential_create)
            .expect("credential owner");
        let credential_reference = CredentialReference::Id(credential.credential_id.clone());
        notes
            .create(CreateNoteRequest {
                vault_id: None,
                title: "Rotation instructions".into(),
                content: SecretString::new("Rotate using the synthetic runbook"),
                format: NoteFormat::Plain,
                sensitivity: NoteSensitivity::Sensitive,
                credential: Some(credential_reference.clone()),
                folder: None,
                tags: vec![],
                pinned: false,
            })
            .expect("create attached note");
        assert_eq!(
            notes
                .list_for_credential(None, &credential_reference)
                .expect("attached list")
                .len(),
            1
        );
        let standalone = notes
            .list(&ListNotesRequest {
                vault_id: None,
                credential: None,
                folder: Some("Runbooks".into()),
                tags: vec!["production".into()],
                pinned_only: true,
                query: None,
                include_archived: false,
                limit: 10,
            })
            .expect("filtered standalone list");
        assert_eq!(standalone.len(), 1);
        assert!(standalone[0].pinned);

        let current = fixture
            .service
            .get_credential_metadata(None, &credential_reference)
            .expect("owner metadata");
        fixture
            .service
            .remove_credential(&RemoveCredentialRequest {
                vault_id: None,
                reference: credential_reference,
                expected_revision: current.revision,
                confirmation_name: "note-owner".into(),
            })
            .expect("remove owner");
        assert!(matches!(
            notes.list_for_credential(None, &CredentialReference::Id(credential.credential_id)),
            Err(CredentialError::NotFound)
        ));
        assert_eq!(
            notes
                .list(&ListNotesRequest {
                    vault_id: None,
                    credential: None,
                    folder: None,
                    tags: vec![],
                    pinned_only: false,
                    query: Some("Rotation".into()),
                    include_archived: false,
                    limit: 10,
                })
                .expect("active note list after owner removal")
                .len(),
            0
        );
        notes
            .remove(None, &edited_reference, 2, true)
            .expect("confirmed note removal");
        assert_eq!(
            notes
                .list(&ListNotesRequest {
                    vault_id: None,
                    credential: None,
                    folder: None,
                    tags: vec![],
                    pinned_only: false,
                    query: Some("Deployment".into()),
                    include_archived: false,
                    limit: 10,
                })
                .expect("post-removal list")
                .len(),
            0
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn secure_note_history_duplicate_and_restore_are_revision_safe() {
        use crate::modules::note::{
            CreateNoteRequest, NoteFormat, NoteHistoryListRequest, NoteHistoryRestoreRequest,
            NoteHistoryVersionRequest, NoteReference, NoteSensitivity, NoteService,
            UpdateNoteRequest,
        };

        let fixture = Fixture::new();
        let notes = NoteService::new(fixture.service.clone());
        let reference = NoteReference {
            reference: "Runbook".into(),
            credential: None,
        };
        let created = notes
            .create(CreateNoteRequest {
                vault_id: None,
                title: "Runbook".into(),
                content: SecretString::new("version one"),
                format: NoteFormat::Markdown,
                sensitivity: NoteSensitivity::Sensitive,
                credential: None,
                folder: None,
                tags: vec![],
                pinned: false,
            })
            .expect("create sensitive note");
        assert_eq!(created.note_revision, 0);
        // Duplicate of a sensitive note requires explicit confirmation and
        // never returns plaintext to the caller.
        assert!(matches!(
            notes.duplicate(None, &reference, None, false),
            Err(CredentialError::ConfirmationRequired)
        ));
        let copy = notes
            .duplicate(None, &reference, None, true)
            .expect("confirmed duplicate");
        assert_eq!(copy.note_revision, 0);
        let copy_reference = NoteReference {
            reference: copy.note_id.clone(),
            credential: None,
        };
        let copy_metadata = notes
            .get_metadata(None, &copy_reference)
            .expect("copy metadata");
        assert_eq!(copy_metadata.title, "Runbook (copy)");
        assert_eq!(copy_metadata.sensitivity, "sensitive");
        assert!(matches!(
            notes.reveal_content(None, &copy_reference, false),
            Err(CredentialError::ConfirmationRequired)
        ));
        assert_eq!(
            notes
                .reveal_content(None, &copy_reference, true)
                .expect("copy reveal")
                .expose_secret(),
            "version one"
        );

        // Editing captures the prior state as history.
        notes
            .update(UpdateNoteRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: 0,
                title: MaskedUpdate::Keep,
                content: MaskedUpdate::Replace(SecretString::new("version two")),
                format: MaskedUpdate::Keep,
                sensitivity: MaskedUpdate::Keep,
                folder: MaskedUpdate::Keep,
                tags: MaskedUpdate::Keep,
                pinned: MaskedUpdate::Keep,
                confirm_sensitivity_downgrade: false,
            })
            .expect("edit note");
        let history = notes
            .history_list(&NoteHistoryListRequest {
                vault_id: None,
                reference: reference.clone(),
                include_archived: false,
                limit: 10,
            })
            .expect("history list");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].source_revision, 0);
        assert_eq!(history[0].changed_fields, vec!["content".to_owned()]);
        // Historical reveal keeps the sensitive gate.
        assert!(matches!(
            notes.history_reveal(&NoteHistoryVersionRequest {
                vault_id: None,
                reference: reference.clone(),
                version_id: history[0].version_id.clone(),
                include_archived: false,
                confirmed: false,
            }),
            Err(CredentialError::ConfirmationRequired)
        ));
        let historical = notes
            .history_reveal(&NoteHistoryVersionRequest {
                vault_id: None,
                reference: reference.clone(),
                version_id: history[0].version_id.clone(),
                include_archived: false,
                confirmed: true,
            })
            .expect("confirmed history reveal");
        assert_eq!(historical.expose_secret(), "version one");

        // Restore creates a new revision; the pre-restore state is captured
        // as the next history entry (undo chain).
        let restored = notes
            .history_restore(&NoteHistoryRestoreRequest {
                vault_id: None,
                reference: reference.clone(),
                version_id: history[0].version_id.clone(),
                expected_revision: 1,
                confirmed: true,
                include_archived: false,
            })
            .expect("history restore");
        assert_eq!(restored.note_revision, 2);
        assert_eq!(
            notes
                .reveal_content(None, &reference, true)
                .expect("restored reveal")
                .expose_secret(),
            "version one"
        );
        let after_restore = notes
            .history_list(&NoteHistoryListRequest {
                vault_id: None,
                reference: reference.clone(),
                include_archived: false,
                limit: 10,
            })
            .expect("history after restore");
        assert_eq!(after_restore.len(), 2);
        assert_eq!(after_restore[0].change_category, "restoration");
        assert_eq!(after_restore[0].source_revision, 1);

        // Archiving keeps content reachable only through history/unarchive.
        notes
            .remove(None, &reference, 2, true)
            .expect("archive note");
        assert!(matches!(
            notes.get_metadata(None, &reference),
            Err(CredentialError::NotFound)
        ));
        let archived = notes.list_archived(None, None, 10).expect("archived list");
        assert_eq!(archived.len(), 1);
        assert!(matches!(
            notes.restore_archived(None, &reference, 3, false),
            Err(CredentialError::ConfirmationRequired)
        ));
        let unarchived = notes
            .restore_archived(None, &reference, 3, true)
            .expect("unarchive");
        assert_eq!(unarchived.note_revision, 4);
        assert_eq!(
            notes
                .reveal_content(None, &reference, true)
                .expect("unarchived reveal")
                .expose_secret(),
            "version one"
        );
        let final_history = notes
            .history_list(&NoteHistoryListRequest {
                vault_id: None,
                reference: reference.clone(),
                include_archived: true,
                limit: 10,
            })
            .expect("final history");
        // edit, restore, archive, unarchive transitions were all captured.
        assert!(final_history.len() >= 4);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // End-to-end history evidence keeps setup, tampering, and restoration assertions ordered.
    fn automatic_history_compare_and_restore_are_revision_safe() {
        let fixture = Fixture::new();
        let created = fixture
            .service
            .create_credential(login_create("history-login", "first-secret"))
            .expect("create credential");
        let reference = CredentialReference::Id(created.credential_id.clone());
        let updated = fixture
            .service
            .update_credential(UpdateCredentialRequest {
                vault_id: None,
                reference: reference.clone(),
                expected_revision: 0,
                name: MaskedUpdate::Keep,
                description: MaskedUpdate::Keep,
                tags: MaskedUpdate::Keep,
                expires_at: MaskedUpdate::Keep,
                rotation_interval_days: MaskedUpdate::Keep,
                field_updates: vec![FieldValueUpdate {
                    key: "password".into(),
                    value: MaskedUpdate::Replace(FieldValueInput::Secret(SecretString::new(
                        "second-secret".to_owned(),
                    ))),
                }],
            })
            .expect("meaningful update");
        assert_eq!(updated.credential_revision, 1);

        let (versions, total) = fixture
            .service
            .history_list(&HistoryListRequest {
                vault_id: None,
                reference: reference.clone(),
                offset: 0,
                limit: 50,
            })
            .expect("history list");
        assert_eq!(total, 1);
        assert_eq!(versions.len(), 1);
        let version = &versions[0];
        assert_eq!(version.source_revision, 0);
        assert!(version.restorable);
        assert!(!version.metadata_only);
        assert_eq!(version.changed_fields, vec!["password".to_owned()]);
        assert!(!version.change_summary.contains("first-secret"));

        let comparison = fixture
            .service
            .history_compare(&HistoryCompareRequest {
                vault_id: None,
                reference: reference.clone(),
                left: HistoryEndpoint::Version(version.version_id.clone()),
                right: HistoryEndpoint::Current,
            })
            .expect("comparison");
        let password = comparison
            .fields
            .iter()
            .find(|field| field.key == "password")
            .expect("password row");
        assert_eq!(password.status, FieldChangeStatus::Modified);
        let username = comparison
            .fields
            .iter()
            .find(|field| field.key == "username")
            .expect("username row");
        assert_eq!(username.status, FieldChangeStatus::Unchanged);
        let debug = format!("{comparison:?}");
        assert!(!debug.contains("first-secret"));
        assert!(!debug.contains("second-secret"));

        let denied = fixture.service.history_restore(&HistoryRestoreRequest {
            vault_id: None,
            reference: reference.clone(),
            version_id: version.version_id.clone(),
            expected_revision: 1,
            confirmed: false,
        });
        assert!(matches!(denied, Err(CredentialError::ConfirmationRequired)));
        let restored = fixture
            .service
            .history_restore(&HistoryRestoreRequest {
                vault_id: None,
                reference: reference.clone(),
                version_id: version.version_id.clone(),
                expected_revision: 1,
                confirmed: true,
            })
            .expect("confirmed complete restore");
        assert_eq!(restored.credential_revision, 2);
        let revealed = fixture
            .service
            .reveal_field(&RevealFieldRequest {
                vault_id: None,
                reference: reference.clone(),
                field_key: "password".into(),
                confirmed: true,
            })
            .expect("post-restore reveal");
        match revealed {
            RevealedFieldValue::Secret(secret) => {
                assert_eq!(secret.expose_secret(), "first-secret");
            }
            _ => panic!("password must reveal as a scalar"),
        }

        let (versions_after, total_after) = fixture
            .service
            .history_list(&HistoryListRequest {
                vault_id: None,
                reference: reference.clone(),
                offset: 0,
                limit: 50,
            })
            .expect("post-restore history list");
        assert_eq!(total_after, 2);
        assert!(versions_after.iter().any(|entry| {
            entry.restored_from_version.as_deref() == Some(version.version_id.as_str())
        }));

        let latest_before_selective = versions_after
            .iter()
            .find(|entry| entry.source_revision == 1)
            .expect("pre-restoration state snapshot");
        let selective = fixture
            .service
            .history_restore_fields(&HistoryRestoreFieldsRequest {
                vault_id: None,
                reference: reference.clone(),
                version_id: latest_before_selective.version_id.clone(),
                expected_revision: 2,
                field_keys: vec!["password".into()],
                confirmed: true,
            })
            .expect("selective restore");
        assert_eq!(selective.credential_revision, 3);
        let preview = fixture
            .service
            .history_preview_restore(&HistoryVersionRequest {
                vault_id: None,
                reference,
                version_id: version.version_id.clone(),
            })
            .expect("restore preview");
        assert_eq!(preview.current_revision, 3);
        assert_ne!(preview.warning, "");
    }

    #[test]
    fn vault_remove_revalidates_active_and_confirmation_inside_transition() {
        let fixture = Fixture::new();
        let vaults = crate::modules::vault::VaultService::new(fixture.service.clone());
        vaults
            .create("Work", false, false)
            .expect("create removable vault");
        let preview = vaults.preview_remove("Work").expect("preview removal");
        vaults.select("Work").expect("select work vault");
        let active_rejection = vaults
            .remove("Work", "Work", preview.expected_vault_revision)
            .expect_err("active-vault predicate must be rechecked inside the mutation");
        assert!(matches!(active_rejection, CredentialError::Validation(_)));
        vaults.select("Personal").expect("reselect initial vault");
        vaults
            .rename("Work", "Infrastructure")
            .expect("rename after preview");
        let stale_confirmation = vaults
            .remove("Infrastructure", "Work", preview.expected_vault_revision)
            .expect_err("stale confirmation name must be rejected inside the mutation");
        assert!(matches!(
            stale_confirmation,
            CredentialError::ConfirmationRequired
        ));
        vaults
            .remove(
                "Infrastructure",
                "Infrastructure",
                preview.expected_vault_revision,
            )
            .expect("current confirmation succeeds after revalidation");
    }

    #[test]
    fn default_vault_registry_update_observes_profile_registry_lock() {
        let fixture = Fixture::new();
        let vaults = crate::modules::vault::VaultService::new(fixture.service.clone());
        vaults.create("Work", false, false).expect("create vault");
        let lock_path = crate::shared::paths::ProtectedPathBuf::new(
            fixture.dir.join("config").join("profiles.json.lock"),
        )
        .expect("registry lock path");
        let held_lock = crate::infrastructure::locking::LocalLocking::new()
            .try_acquire(&lock_path, b"{\"ownerPid\":1,\"purpose\":\"test\"}")
            .expect("test registry lock acquisition");
        let conflict = vaults
            .set_default("Work")
            .expect_err("registry update must not bypass a held registry lock");
        assert!(matches!(conflict, CredentialError::Conflict));
        drop(held_lock);
        vaults
            .set_default("Work")
            .expect("default update succeeds after lock release");
    }

    #[test]
    fn vault_create_select_rename_default_verify_and_remove_are_safe() {
        let fixture = Fixture::new();
        let vaults = crate::modules::vault::VaultService::new(fixture.service.clone());
        let created = vaults
            .create("Work", true, false)
            .expect("create second vault");
        assert_eq!(created.vault_revision, Some(0));
        let active = fixture.service.status().expect("status");
        assert_eq!(active.vault_id.as_deref(), Some(created.vault_id.as_str()));

        fixture
            .service
            .create_credential(login_create("vault-scoped-login", "vault-secret"))
            .expect("create in selected vault");
        let metadata = vaults
            .verify_integrity(Some("Work"))
            .expect("verify created vault");
        assert_eq!(metadata.credential_count, 1);
        assert!(metadata.active);
        assert!(!metadata.default);

        vaults
            .rename("Work", "Infrastructure")
            .expect("rename vault");
        let renamed = vaults
            .verify_integrity(Some("Infrastructure"))
            .expect("verify renamed vault");
        assert_eq!(renamed.id, created.vault_id);
        assert_eq!(renamed.name, "Infrastructure");

        let removal = vaults
            .preview_remove("Infrastructure")
            .expect("preview removal");
        assert!(removal.active_vault);
        assert_eq!(removal.vault.credential_count, 1);
        let active_remove = vaults.remove(
            "Infrastructure",
            "Infrastructure",
            removal.expected_vault_revision,
        );
        assert!(matches!(active_remove, Err(CredentialError::Validation(_))));

        vaults.select("Personal").expect("select initial vault");
        vaults.set_default("Personal").expect("set initial default");
        let stale = vaults.remove(
            "Infrastructure",
            "Infrastructure",
            removal.expected_vault_revision.saturating_add(1),
        );
        assert!(matches!(stale, Err(CredentialError::Conflict)));
        let removed = vaults
            .remove(
                "Infrastructure",
                "Infrastructure",
                removal.expected_vault_revision,
            )
            .expect("confirmed vault removal");
        assert_eq!(removed.vault_id, created.vault_id);
        let remaining = vaults.list().expect("list after removal");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].name, "Personal");
        assert!(remaining[0].default);
    }

    struct CountingFileSystem {
        inner: LocalProtectedFileSystem,
        reads: AtomicUsize,
    }

    impl CountingFileSystem {
        fn new() -> Self {
            Self {
                inner: LocalProtectedFileSystem::new(),
                reads: AtomicUsize::new(0),
            }
        }

        fn reads(&self) -> usize {
            self.reads.load(Ordering::Relaxed)
        }

        fn reset(&self) {
            self.reads.store(0, Ordering::Relaxed);
        }
    }

    impl ProtectedFileSystemPort for CountingFileSystem {
        fn validate_new_file_destination(
            &self,
            path: &ProtectedPathBuf,
        ) -> Result<(), ProtectionError> {
            self.inner.validate_new_file_destination(path)
        }

        fn inspect_path(&self, path: &ProtectedPathBuf) -> Result<PathOccupant, ProtectionError> {
            self.inner.inspect_path(path)
        }

        fn create_owner_only_file(
            &self,
            path: &ProtectedPathBuf,
            bytes: &[u8],
        ) -> Result<(), ProtectionError> {
            self.inner.create_owner_only_file(path, bytes)
        }

        fn replace_owner_only_file(
            &self,
            path: &ProtectedPathBuf,
            bytes: &[u8],
        ) -> Result<(), ProtectionError> {
            self.inner.replace_owner_only_file(path, bytes)
        }

        fn read_owner_only_file(
            &self,
            path: &ProtectedPathBuf,
            maximum_bytes: u64,
        ) -> Result<Vec<u8>, ProtectionError> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.read_owner_only_file(path, maximum_bytes)
        }

        fn ensure_owner_only_directory(
            &self,
            path: &ProtectedPathBuf,
        ) -> Result<(), ProtectionError> {
            self.inner.ensure_owner_only_directory(path)
        }

        fn delete_regular_file(&self, path: &ProtectedPathBuf) -> Result<(), ProtectionError> {
            self.inner.delete_regular_file(path)
        }

        fn remove_empty_directory(&self, path: &ProtectedPathBuf) -> Result<(), ProtectionError> {
            self.inner.remove_empty_directory(path)
        }

        fn canonicalize_for_comparison(
            &self,
            path: &Path,
        ) -> Result<std::path::PathBuf, ProtectionError> {
            self.inner.canonicalize_for_comparison(path)
        }

        fn canonicalize_operational(
            &self,
            path: &Path,
        ) -> Result<std::path::PathBuf, ProtectionError> {
            self.inner.canonicalize_operational(path)
        }
    }

    #[test]
    fn file_store_snapshot_reads_parse_the_container_once() {
        let fixture = Fixture::new();
        let status = fixture.service.status().expect("status");
        let database_id = status.database_id.expect("database id");
        let vault_id = status.vault_id.expect("vault id");
        let path = ProtectedPathBuf::new(fixture.dir.join("kavrix.vault")).expect("protected path");
        let fs = CountingFileSystem::new();

        {
            let mut store = FileDatabaseStore::new(&fs, path.clone());
            let database = store
                .read_database(&database_id)
                .expect("database read")
                .expect("database present");
            let vaults = store.list_vaults(&database_id).expect("vault list");
            let vault = store
                .read_vault(&database_id, &vault_id)
                .expect("vault read")
                .expect("vault present");
            assert_eq!(database.id, database_id);
            assert_eq!(vault.id, vault_id);
            assert_eq!(vaults.len(), 1);
            assert_eq!(fs.reads(), 3, "the narrow reads parse three times");
        }

        {
            fs.reset();
            let mut store = FileDatabaseStore::new(&fs, path.clone());
            let (database, vaults) = store
                .read_database_with_vaults(&database_id)
                .expect("snapshot read")
                .expect("snapshot present");
            assert_eq!(database.id, database_id);
            assert_eq!(vaults.len(), 1);
            assert_eq!(fs.reads(), 1, "the snapshot parses the container once");
        }

        {
            fs.reset();
            let mut store = FileDatabaseStore::new(&fs, path);
            let result = store
                .read_database_and_vault(&database_id, &vault_id)
                .expect("paired read");
            let DatabaseVaultRead::Found { database, vault } = result else {
                panic!("expected paired records");
            };
            assert_eq!(database.id, database_id);
            assert_eq!(vault.id, vault_id);
            assert_eq!(fs.reads(), 1, "the paired read parses the container once");
        }
    }

    #[test]
    fn missing_local_artifacts_are_reported_as_missing_not_authentication() {
        let fixture = Fixture::new();
        fixture.service.lock().expect("lock initialized fixture");

        let config_dir = fixture.dir.join("config").to_string_lossy().into_owned();
        let unlock = |service: &CredentialService| {
            service.unlock(&UnlockRequest {
                passphrase: SecretString::new("owner-passphrase-16+".to_owned()),
                profile_id: None,
                config_dir: Some(config_dir.clone()),
                vault_id: None,
                mongo_uri: None,
                allow_insecure_transport: false,
            })
        };

        // Owner key removed first: unlock must identify the missing artifact
        // instead of blaming the (correct) passphrase.
        let key_file = fixture.dir.join("kavrix.key");
        std::fs::remove_file(&key_file).expect("remove owner key fixture");
        assert!(
            matches!(
                unlock(&fixture.service),
                Err(CredentialError::ArtifactMissing)
            ),
            "absent owner key file must not collapse into authentication failure"
        );

        // Restore the key by rebuilding the fixture artifacts is not possible
        // without reinitializing; use a fresh fixture for the vault-file case.
        drop(fixture);
        let fixture = Fixture::new();
        fixture.service.lock().expect("lock second fixture");
        let config_dir = fixture.dir.join("config").to_string_lossy().into_owned();
        std::fs::remove_file(fixture.dir.join("kavrix.vault")).expect("remove vault fixture");
        let error = fixture
            .service
            .unlock(&UnlockRequest {
                passphrase: SecretString::new("owner-passphrase-16+".to_owned()),
                profile_id: None,
                config_dir: Some(config_dir),
                vault_id: None,
                mongo_uri: None,
                allow_insecure_transport: false,
            })
            .expect_err("absent vault file must not unlock");
        assert!(
            matches!(error, CredentialError::ArtifactMissing),
            "absent vault file must be ArtifactMissing, got {error:?}"
        );
    }

    struct FailingClipboard;

    impl crate::modules::credential::clipboard::ClipboardPort for FailingClipboard {
        fn copy_text(
            &self,
            _text: &SecretString,
            _clear_after_seconds: Option<u64>,
        ) -> Result<(), CredentialError> {
            Err(CredentialError::Unsupported)
        }
    }

    fn unlocked_service(dir: &std::path::Path) -> CredentialService {
        let service = CredentialService::new(
            Arc::new(RustCryptoPrimitives::new()),
            Arc::new(LocalProtectedFileSystem::new()),
            Arc::new(LocalDatabaseStoreFactory::new()),
            Arc::new(crate::core::types::time::SystemClock),
            Arc::new(crate::infrastructure::locking::LocalLocking::new()),
        );
        service
            .unlock(&UnlockRequest {
                passphrase: SecretString::new("owner-passphrase-16+".to_string()),
                profile_id: None,
                config_dir: Some(dir.join("config").to_string_lossy().into_owned()),
                vault_id: None,
                mongo_uri: None,
                allow_insecure_transport: false,
            })
            .expect("unlock extra service");
        service
    }

    fn list_usage_events(
        usage: &crate::modules::activity::UsageService,
    ) -> Vec<crate::modules::activity::UsageEventOutput> {
        usage
            .list_events(&crate::modules::activity::UsageListRequest {
                limit: 200,
                ..Default::default()
            })
            .expect("list usage events")
            .events
    }

    fn count_event_type(
        events: &[crate::modules::activity::UsageEventOutput],
        event_type: &str,
    ) -> usize {
        events
            .iter()
            .filter(|event| event.event_type == event_type)
            .count()
    }

    /// Credential disclosure seam: denied and failed-clipboard operations
    /// record nothing; successful reveal/copy record exactly one
    /// value-free event each.
    #[test]
    fn credential_disclosures_record_once_and_never_carry_values() {
        use crate::modules::activity::UsageService;
        use crate::modules::credential::service::CopyFieldRequest;

        let fixture = Fixture::new();
        let created = fixture
            .service
            .create_credential(login_create("disclosure-check", "synthetic-password"))
            .expect("create credential");
        let credential_id = created.credential_id;
        let reference = CredentialReference::Id(credential_id.clone());
        let usage = UsageService::new(fixture.service.clone());

        // Unconfirmed reveal is denied before recording.
        assert!(matches!(
            fixture.service.reveal_field(&RevealFieldRequest {
                vault_id: None,
                reference: reference.clone(),
                field_key: "password".into(),
                confirmed: false,
            }),
            Err(CredentialError::ConfirmationRequired)
        ));
        assert_eq!(
            count_event_type(&list_usage_events(&usage), "credential-reveal"),
            0
        );

        // Confirmed reveal records exactly one event keyed by field only.
        fixture
            .service
            .reveal_field(&RevealFieldRequest {
                vault_id: None,
                reference: reference.clone(),
                field_key: "password".into(),
                confirmed: true,
            })
            .expect("confirmed reveal");
        let events = list_usage_events(&usage);
        assert_eq!(count_event_type(&events, "credential-reveal"), 1);
        let reveal_event = events
            .iter()
            .find(|event| event.event_type == "credential-reveal")
            .expect("reveal event");
        assert_eq!(
            reveal_event.credential_id.as_deref(),
            Some(credential_id.as_str())
        );
        let metadata = reveal_event.metadata.clone().expect("field key metadata");
        assert_eq!(
            metadata.get("fieldKey").and_then(|v| v.as_str()),
            Some("password")
        );
        assert!(
            !serde_json::to_string(&events)
                .expect("serialize events")
                .contains("synthetic-password"),
            "usage events must never carry the revealed value"
        );

        // Failed clipboard write records nothing; a working clipboard
        // records exactly once.
        let mut copier = unlocked_service(&fixture.dir);
        copier.set_clipboard_port(Arc::new(FailingClipboard));
        let copy_request = |confirmed| CopyFieldRequest {
            vault_id: None,
            reference: reference.clone(),
            field_key: "password".into(),
            confirmed,
            auto_clear_seconds: None,
        };
        assert!(copier.copy_field(&copy_request(true)).is_err());
        assert_eq!(
            count_event_type(&list_usage_events(&usage), "credential-copy"),
            0
        );
        copier.set_clipboard_port(Arc::new(RecordingClipboard {
            copied: std::sync::Mutex::new(None),
        }));
        copier
            .copy_field(&copy_request(true))
            .expect("confirmed copy");
        assert_eq!(
            count_event_type(&list_usage_events(&usage), "credential-copy"),
            1
        );
    }

    /// Note disclosure seam: unconfirmed sensitive reveal records nothing;
    /// confirmed reveal and copy each record exactly one value-free event.
    #[test]
    fn note_disclosures_record_once_and_never_carry_values() {
        use crate::modules::activity::UsageService;
        use crate::modules::note::{
            CreateNoteRequest, NoteFormat, NoteReference, NoteSensitivity, NoteService,
        };

        let fixture = Fixture::new();
        let usage = UsageService::new(fixture.service.clone());
        let mut note_credentials = unlocked_service(&fixture.dir);
        note_credentials.set_clipboard_port(Arc::new(RecordingClipboard {
            copied: std::sync::Mutex::new(None),
        }));
        let notes = NoteService::new(Arc::new(note_credentials));
        notes
            .create(CreateNoteRequest {
                vault_id: None,
                title: "Disclosure note".into(),
                content: SecretString::new("note-canary-body".to_owned()),
                format: NoteFormat::Markdown,
                sensitivity: NoteSensitivity::Sensitive,
                credential: None,
                folder: None,
                tags: Vec::new(),
                pinned: false,
            })
            .expect("create note");
        let note_reference = NoteReference {
            reference: "Disclosure note".into(),
            credential: None,
        };
        assert!(matches!(
            notes.reveal_content(None, &note_reference, false),
            Err(CredentialError::ConfirmationRequired)
        ));
        assert_eq!(
            count_event_type(&list_usage_events(&usage), "note-reveal"),
            0
        );
        notes
            .reveal_content(None, &note_reference, true)
            .expect("confirmed note reveal");
        notes
            .copy_content(None, &note_reference, true, None)
            .expect("confirmed note copy");
        let events = list_usage_events(&usage);
        assert_eq!(count_event_type(&events, "note-reveal"), 1);
        assert_eq!(count_event_type(&events, "note-copy"), 1);
        assert!(
            !serde_json::to_string(&events)
                .expect("serialize events")
                .contains("note-canary-body"),
            "usage events must never carry note content"
        );
    }
}
