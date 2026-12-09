//! End-to-end legacy organization migration tests over the concrete protected
//! file store. Test secrets are synthetic and all artifacts stay under
//! `target/kavrix-test-tmp/` and are removed at test end.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::infrastructure::crypto::RustCryptoPrimitives;
    use crate::infrastructure::filesystem::LocalProtectedFileSystem;
    use crate::infrastructure::storage::LocalDatabaseStoreFactory;
    use crate::modules::credential::domain::{
        CredentialError, CredentialFieldType, FieldValueInput, ValidationConstraints,
    };
    use crate::modules::credential::legacy::LegacyFolder;
    use crate::modules::credential::service::{
        CreateCredentialRequest, CredentialService, CustomFieldInput, UnlockRequest,
    };
    use crate::modules::migration::{
        ApplyMigrationRequest, ConflictKind, ConflictSeverity, FolderSource, MigrationError,
        MigrationService, MigrationStatus, NoteSource, NoteTagDisposition, build_migration_plan,
    };
    use crate::modules::onboarding::service::{
        InitializationRequest, NeverCancelled, OnboardingEngine, StorageSelection,
    };
    use crate::security::secrets::SecretString;
    use serde_json::{Value, json};

    fn test_dir() -> std::path::PathBuf {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = format!(
            "migration-{}-{}-{}",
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
        credentials: Arc<CredentialService>,
        migration: MigrationService,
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
            let credentials = Arc::new(CredentialService::new(
                crypto,
                fs,
                stores,
                clock,
                Arc::new(crate::infrastructure::locking::LocalLocking::new()),
            ));
            credentials
                .unlock(&UnlockRequest {
                    passphrase: SecretString::new("owner-passphrase-16+".to_string()),
                    profile_id: None,
                    config_dir: Some(dir.join("config").to_string_lossy().into_owned()),
                    vault_id: None,
                    mongo_uri: None,
                    allow_insecure_transport: false,
                })
                .expect("unlock must succeed");
            let migration = MigrationService::new(credentials.clone());
            Self {
                dir,
                credentials,
                migration,
            }
        }

        fn backup_path(&self) -> String {
            self.dir
                .join("migration.backup")
                .to_string_lossy()
                .into_owned()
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

    fn login_create(name: &str) -> CreateCredentialRequest {
        CreateCredentialRequest {
            vault_id: None,
            name: name.into(),
            description: None,
            folder: None,
            tags: vec!["Direct".into(), "direct".into()],
            expires_at: None,
            rotation_interval_days: None,
            custom_fields: vec![
                CustomFieldInput {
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
                CustomFieldInput {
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
        }
    }

    fn legacy_note(
        id: &str,
        title: &str,
        content: &str,
        sensitive: bool,
        pinned: bool,
        tags: &[&str],
        archived_at: Option<&str>,
    ) -> Value {
        let mut note = json!({
            "id": id,
            "title": title,
            "content": content,
            "isSensitive": sensitive,
            "isPinned": pinned,
            "tags": tags,
            "sortOrder": 7,
            "createdAt": "2025-01-01T00:00:00.000Z",
            "updatedAt": "2025-01-02T00:00:00.000Z",
            "legacyUnknownFutureField": {"ignored": true},
        });
        if let Some(archived_at) = archived_at {
            note["archivedAt"] = json!(archived_at);
        }
        note
    }

    #[test]
    #[allow(clippy::too_many_lines)] // End-to-end evidence keeps preview, apply, and post-state assertions ordered.
    fn migration_converts_well_formed_item_and_group_notes_without_exposing_content() {
        let fixture = Fixture::new();
        let created = fixture
            .credentials
            .create_credential(login_create("note-login"))
            .expect("create credential");
        fixture
            .credentials
            .mutate(None, |payload, _timestamp, _crypto| {
                let group = payload
                    .groups
                    .iter_mut()
                    .find(|group| group.id != "service.default")
                    .ok_or(CredentialError::Internal)?;
                group.notes.push(legacy_note(
                    "note group",
                    "Group runbook",
                    "group-only-secret",
                    false,
                    false,
                    &["Runbook", "runbook"],
                    Some("2025-01-03T00:00:00.000Z"),
                ));
                let item = payload
                    .items
                    .iter_mut()
                    .find(|item| item.id == created.credential_id)
                    .ok_or(CredentialError::Internal)?;
                item.notes.push(legacy_note(
                    "note.item.1",
                    "   ",
                    "item-only-secret",
                    true,
                    true,
                    &["CredentialNote"],
                    Some("2025-01-04T00:00:00.000Z"),
                ));
                Ok(())
            })
            .expect("add embedded legacy notes");

        let preview = fixture.migration.preview(None).expect("preview");
        let plan = preview.plan.expect("unmigrated plan");
        assert_eq!(plan.notes.len(), 2);
        let planned_group = plan
            .notes
            .iter()
            .find(|note| note.source == NoteSource::Group)
            .expect("planned group note");
        assert_eq!(
            planned_group.tag_disposition,
            NoteTagDisposition::StandaloneNote
        );
        assert_eq!(planned_group.tag_names, vec!["Runbook".to_owned()]);
        assert!(!planned_group.preserve_legacy_id);
        assert!(planned_group.target_folder_key.is_some());
        let planned_item = plan
            .notes
            .iter()
            .find(|note| note.source == NoteSource::Item)
            .expect("planned item note");
        assert_eq!(
            planned_item.tag_disposition,
            NoteTagDisposition::CredentialUnion
        );
        assert!(planned_item.preserve_legacy_id);
        assert!(planned_item.title_fallback);
        assert!(plan.items.iter().any(|item| {
            item.embedded_note_tag_count == 1
                && item
                    .derived_tag_names
                    .iter()
                    .any(|tag| tag == "CredentialNote")
        }));
        assert!(plan.conflicts.iter().any(|conflict| {
            conflict.kind == ConflictKind::LegacyNoteTitleFallback
                && conflict.severity == ConflictSeverity::Informational
        }));
        assert!(plan.conflicts.iter().any(|conflict| {
            conflict.kind == ConflictKind::LegacyNoteIdRemapped
                && conflict.severity == ConflictSeverity::Informational
        }));
        assert!(plan.conflicts.iter().any(|conflict| {
            conflict.kind == ConflictKind::ItemNoteTagsMergedIntoCredential
                && conflict.severity == ConflictSeverity::Informational
        }));
        assert!(!plan.blocking());

        let report = fixture
            .migration
            .apply(&ApplyMigrationRequest {
                vault_id: None,
                backup_file: fixture.backup_path(),
                confirmed: true,
            })
            .expect("migration apply");
        assert_eq!(report.notes.len(), 2);
        assert_eq!(report.verification.planned_notes_verified, 2);
        assert!(report.verification.embedded_note_counts_preserved);
        assert!(!format!("{report:?}").contains("item-only-secret"));
        assert!(!format!("{report:?}").contains("group-only-secret"));

        fixture
            .credentials
            .read_payload(None, |payload| {
                assert_eq!(payload.secure_notes.len(), 2);
                let item = payload
                    .items
                    .iter()
                    .find(|item| item.id == created.credential_id)
                    .ok_or(CredentialError::Internal)?;
                assert_eq!(item.notes.len(), 1, "original embedded item note remains");
                let group = payload
                    .groups
                    .iter()
                    .find(|group| group.id == item.group_id)
                    .ok_or(CredentialError::Internal)?;
                assert_eq!(group.notes.len(), 1, "original embedded group note remains");
                let item_note = payload
                    .secure_notes
                    .iter()
                    .find(|note| note.credential_id.as_deref() == Some(item.id.as_str()))
                    .ok_or(CredentialError::Internal)?;
                assert_eq!(item_note.id, "note.item.1");
                assert_eq!(item_note.content, "item-only-secret");
                assert_eq!(item_note.content_format, "plain");
                assert_eq!(item_note.sensitivity, "sensitive");
                assert!(item_note.pinned);
                assert_eq!(
                    item_note.archived_at.as_deref(),
                    Some("2025-01-04T00:00:00.000Z")
                );
                assert!(item_note.folder_id.is_none());
                assert_eq!(item_note.tag_ids.len(), 0);
                assert_eq!(item_note.created_at, "2025-01-01T00:00:00.000Z");
                assert_eq!(item_note.updated_at, "2025-01-02T00:00:00.000Z");
                assert!(item.tag_ids.iter().any(|tag_id| {
                    payload
                        .tag_definitions
                        .iter()
                        .any(|tag| tag.id == *tag_id && tag.normalized_name == "credentialnote")
                }));
                let group_note = payload
                    .secure_notes
                    .iter()
                    .find(|note| note.credential_id.is_none())
                    .ok_or(CredentialError::Internal)?;
                assert_ne!(group_note.id, "note group");
                assert!(group_note.id.starts_with("note_"));
                assert_eq!(group_note.folder_id, item.folder_id);
                assert_eq!(group_note.content, "group-only-secret");
                assert_eq!(group_note.sensitivity, "standard");
                assert!(!group_note.pinned);
                assert_eq!(group_note.tag_ids.len(), 1);
                assert!(payload.tag_definitions.iter().any(|tag| {
                    tag.id == group_note.tag_ids[0] && tag.normalized_name == "runbook"
                }));
                Ok(())
            })
            .expect("verify secure notes");

        let post = fixture.migration.preview(None).expect("post preview");
        assert_eq!(post.status, MigrationStatus::AlreadyMigrated);
    }

    #[test]
    fn unarchived_note_on_deleted_credential_is_archived_at_credential_deletion_time() {
        let fixture = Fixture::new();
        let created = fixture
            .credentials
            .create_credential(login_create("deleted-note-login"))
            .expect("create credential");
        fixture
            .credentials
            .mutate(None, |payload, _timestamp, _crypto| {
                let item = payload
                    .items
                    .iter_mut()
                    .find(|item| item.id == created.credential_id)
                    .ok_or(CredentialError::Internal)?;
                item.deleted_at = Some("2025-01-05T00:00:00.000Z".to_owned());
                item.notes.push(legacy_note(
                    "note.deleted.1",
                    "Deleted credential note",
                    "deleted-credential-secret",
                    false,
                    false,
                    &[],
                    None,
                ));
                Ok(())
            })
            .expect("delete credential and add note");

        let preview = fixture.migration.preview(None).expect("preview");
        let plan = preview.plan.expect("unmigrated plan");
        assert!(plan.notes.iter().any(|note| {
            note.archived_for_deleted_credential
                && note.archived_at.as_deref() == Some("2025-01-05T00:00:00.000Z")
        }));
        assert!(plan.conflicts.iter().any(|conflict| {
            conflict.kind == ConflictKind::DeletedCredentialNoteArchived
                && conflict.severity == ConflictSeverity::Warning
        }));

        let report = fixture
            .migration
            .apply(&ApplyMigrationRequest {
                vault_id: None,
                backup_file: fixture.backup_path(),
                confirmed: true,
            })
            .expect("migration apply");
        assert_eq!(report.notes.len(), 1);
        fixture
            .credentials
            .read_payload(None, |payload| {
                let note = payload
                    .secure_notes
                    .iter()
                    .find(|note| {
                        note.credential_id.as_deref() == Some(created.credential_id.as_str())
                    })
                    .ok_or(CredentialError::Internal)?;
                assert_eq!(
                    note.archived_at.as_deref(),
                    Some("2025-01-05T00:00:00.000Z")
                );
                Ok(())
            })
            .expect("verify archived attached note");
    }

    #[test]
    fn malformed_and_oversized_notes_are_per_note_conflicts_without_blocking() {
        let fixture = Fixture::new();
        let created = fixture
            .credentials
            .create_credential(login_create("malformed-note-login"))
            .expect("create credential");
        let oversized = "x".repeat(1_048_577);
        fixture
            .credentials
            .mutate(None, |payload, _timestamp, _crypto| {
                let item = payload
                    .items
                    .iter_mut()
                    .find(|item| item.id == created.credential_id)
                    .ok_or(CredentialError::Internal)?;
                item.notes.push(json!({
                    "id": "note.missing-content",
                    "title": "Missing content",
                    "isSensitive": false,
                    "isPinned": false,
                    "tags": [],
                    "sortOrder": 0,
                    "createdAt": "2025-01-01T00:00:00.000Z",
                    "updatedAt": "2025-01-01T00:00:00.000Z",
                }));
                item.notes.push(legacy_note(
                    "note.oversized",
                    "Oversized",
                    &oversized,
                    false,
                    false,
                    &[],
                    None,
                ));
                item.notes.push(legacy_note(
                    "note.invalid-tag",
                    "Invalid tag",
                    "unmigrated-secret",
                    false,
                    false,
                    &[" surrounding-whitespace "],
                    None,
                ));
                item.notes.push(json!(false));
                Ok(())
            })
            .expect("add malformed embedded notes");

        let preview = fixture.migration.preview(None).expect("preview");
        let plan = preview.plan.expect("unmigrated plan");
        assert_eq!(plan.notes.len(), 0);
        assert!(!plan.blocking());
        assert_eq!(
            plan.conflicts
                .iter()
                .filter(|conflict| conflict.kind == ConflictKind::MalformedLegacyNote)
                .count(),
            3
        );
        assert_eq!(
            plan.conflicts
                .iter()
                .filter(|conflict| conflict.kind == ConflictKind::OversizedLegacyNote)
                .count(),
            1
        );
        assert!(plan.conflicts.iter().all(|conflict| {
            conflict.kind != ConflictKind::MalformedLegacyNote
                || conflict.severity == ConflictSeverity::Warning
        }));

        let report = fixture
            .migration
            .apply(&ApplyMigrationRequest {
                vault_id: None,
                backup_file: fixture.backup_path(),
                confirmed: true,
            })
            .expect("malformed notes must not block migration");
        assert_eq!(report.notes.len(), 0);
        assert_eq!(report.verification.planned_notes_verified, 0);
        assert!(report.verification.embedded_note_counts_preserved);
        fixture
            .credentials
            .read_payload(None, |payload| {
                assert_eq!(payload.secure_notes.len(), 0);
                let item = payload
                    .items
                    .iter()
                    .find(|item| item.id == created.credential_id)
                    .ok_or(CredentialError::Internal)?;
                assert_eq!(
                    item.notes.len(),
                    4,
                    "malformed opaque notes remain preserved"
                );
                Ok(())
            })
            .expect("verify malformed preservation");
    }

    #[test]
    fn migration_apply_is_atomic_verified_idempotent_and_preserves_credentials() {
        let fixture = Fixture::new();
        let created = fixture
            .credentials
            .create_credential(login_create("migration-login"))
            .expect("create credential");
        fixture
            .credentials
            .mutate(None, |payload, _timestamp, _crypto| {
                let group = payload
                    .groups
                    .iter_mut()
                    .find(|group| group.id != "service.default")
                    .ok_or(CredentialError::Internal)?;
                group.tags = vec!["Inherited".to_owned(), "INHERITED".to_owned()];
                let item = payload
                    .items
                    .iter_mut()
                    .find(|item| item.id == created.credential_id)
                    .ok_or(CredentialError::Internal)?;
                item.tags = vec!["Direct".to_owned(), "direct".to_owned()];
                Ok(())
            })
            .expect("add legacy group tags");
        let preview = fixture.migration.preview(None).expect("preview");
        assert_eq!(preview.status, MigrationStatus::Unmigrated);
        let plan = preview.plan.expect("unmigrated plan");
        assert!(plan.folders.len() >= 2);
        assert_eq!(plan.item_count, 1);
        assert!(
            plan.items[0]
                .derived_tag_names
                .iter()
                .any(|tag| tag == "Inherited")
        );
        assert!(plan.conflicts.iter().any(|conflict| {
            conflict.kind == ConflictKind::DuplicateTagMerged
                || conflict.kind == ConflictKind::ExistingTagReused
        }));

        let denied = fixture.migration.apply(&ApplyMigrationRequest {
            vault_id: None,
            backup_file: fixture.backup_path(),
            confirmed: false,
        });
        assert!(matches!(denied, Err(MigrationError::ConfirmationRequired)));

        let report = fixture
            .migration
            .apply(&ApplyMigrationRequest {
                vault_id: None,
                backup_file: fixture.backup_path(),
                confirmed: true,
            })
            .expect("migration apply");
        assert!(report.backup.readback_verified);
        assert!(std::path::Path::new(&report.backup.path).exists());
        assert_eq!(report.verification.item_count_verified, 1);
        assert!(report.verification.item_ids_preserved);
        assert!(report.verification.field_counts_preserved);
        assert!(report.verification.non_organization_metadata_preserved);
        assert!(report.verification.marker_present);
        assert_eq!(report.items.len(), 1);
        assert!(report.items[0].folder_id.is_some());
        assert!(report.items[0].tag_ids.len() >= 2);
        assert_eq!(report.migration.status, "complete");
        assert_eq!(report.migration.item_count, 1);

        fixture
            .credentials
            .read_payload(None, |payload| {
                assert_eq!(payload.version, 3);
                assert!(payload.organization_migration.is_some());
                assert!(!payload.folders.is_empty());
                let item = payload
                    .items
                    .iter()
                    .find(|item| item.id == created.credential_id)
                    .ok_or(CredentialError::Internal)?;
                assert!(item.folder_id.is_some());
                assert_eq!(item.tags, vec!["Direct".to_owned(), "direct".to_owned()]);
                Ok(())
            })
            .expect("post migration payload");

        let second_path = fixture
            .dir
            .join("second.backup")
            .to_string_lossy()
            .into_owned();
        let second = fixture.migration.apply(&ApplyMigrationRequest {
            vault_id: None,
            backup_file: second_path,
            confirmed: true,
        });
        assert!(matches!(second, Err(MigrationError::AlreadyMigrated)));
    }

    #[test]
    fn existing_backup_destination_blocks_apply_without_mutating_vault() {
        let fixture = Fixture::new();
        std::fs::write(fixture.backup_path(), b"occupied").expect("occupy backup path");
        let result = fixture.migration.apply(&ApplyMigrationRequest {
            vault_id: None,
            backup_file: fixture.backup_path(),
            confirmed: true,
        });
        assert!(matches!(result, Err(MigrationError::BackupFailed)));
        let unmigrated = fixture
            .credentials
            .read_payload(None, |payload| {
                Ok(payload.organization_migration.is_none() && payload.version == 1)
            })
            .expect("read unmigrated payload");
        assert!(unmigrated);
    }

    #[test]
    fn planner_suffixes_preexisting_folder_and_adjusts_legacy_edge_whitespace() {
        let fixture = Fixture::new();
        let mut payload = fixture
            .credentials
            .read_payload(None, |payload| Ok(payload.clone()))
            .expect("clone payload");
        payload.version = 3;
        payload.folders.push(LegacyFolder {
            id: "folder.existing".to_owned(),
            vault_id: payload.vault_id.clone(),
            parent_id: None,
            name: "Default project".to_owned(),
            description: None,
            icon: None,
            color: None,
            sort_order: 0,
            revision: 0,
            created_at: "2025-01-01T00:00:00.000Z".to_owned(),
            updated_at: "2025-01-01T00:00:00.000Z".to_owned(),
        });
        payload.project_contexts[0].name = " Default project ".to_owned();
        let plan = build_migration_plan(&payload).expect("plan collision");
        let context_folder = plan
            .folders
            .iter()
            .find(|folder| folder.source == FolderSource::Context)
            .expect("context folder");
        assert!(context_folder.suffixed);
        assert_ne!(context_folder.final_name, "Default project");
        assert!(
            plan.conflicts
                .iter()
                .any(|conflict| { conflict.kind == ConflictKind::ExistingFolderSuffixed })
        );
        assert!(
            plan.conflicts
                .iter()
                .any(|conflict| { conflict.kind == ConflictKind::LegacyNameAdjusted })
        );
    }

    #[test]
    fn planner_reports_missing_group_and_assigns_item_to_root() {
        let fixture = Fixture::new();
        fixture
            .credentials
            .create_credential(login_create("root-fallback-login"))
            .expect("create credential");
        let mut payload = fixture
            .credentials
            .read_payload(None, |payload| Ok(payload.clone()))
            .expect("clone payload");
        let item_id = payload.items[0].id.clone();
        payload.items[0].group_id = "service.missing".to_owned();
        let plan = build_migration_plan(&payload).expect("plan invalid reference");
        let planned = plan
            .items
            .iter()
            .find(|item| item.item_id == item_id)
            .expect("planned item");
        assert!(planned.missing_reference);
        assert_eq!(planned.target_path, "<root>");
        assert!(plan.conflicts.iter().any(|conflict| {
            conflict.kind == ConflictKind::MissingGroupSkippedToRoot
                && conflict.severity == ConflictSeverity::Warning
        }));
    }

    #[test]
    fn planner_merges_normalized_duplicates_and_reports_root_fallback() {
        let fixture = Fixture::new();
        let payload = fixture
            .credentials
            .read_payload(None, |payload| Ok(payload.clone()))
            .expect("clone payload");
        let plan = build_migration_plan(&payload).expect("plan");
        assert_eq!(plan.folders.len(), 2);
        assert_eq!(
            plan.conflicts.len(),
            0,
            "unexpected conflicts: {:?}",
            plan.conflicts
        );

        let mut synthetic = payload.clone();
        let mut context = synthetic.project_contexts[0].clone();
        context.id = "project.case".to_owned();
        context.name = "default project".to_owned();
        synthetic.project_contexts.push(context);
        let mut group = synthetic.groups[0].clone();
        group.id = "service.case".to_owned();
        group.project_context_id = "project.case".to_owned();
        group.name = "default service".to_owned();
        synthetic.groups.push(group);
        let conflicted = build_migration_plan(&synthetic).expect("conflicted plan");
        assert_eq!(
            conflicted
                .folders
                .iter()
                .filter(|folder| folder.source == FolderSource::Context)
                .count(),
            1
        );
        assert!(conflicted.conflicts.iter().any(|conflict| {
            conflict.kind == ConflictKind::MergedDuplicateContext
                && conflict.severity == ConflictSeverity::Warning
        }));
    }
}
