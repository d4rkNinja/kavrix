//! Raw Tauri IPC probes for Feature 04/05 organization and secure-note commands.
//!
//! These tests invoke the production credential/organization routing table
//! through `tauri::test::get_ipc_response` against disposable encrypted file
//! vaults. They verify real command routing, serde transport enforcement, and
//! shared-service authorization/validation. They are not live-webview evidence.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use tauri::ipc::InvokeResponseBody;
use tauri::test::MockRuntime;

use crate::infrastructure::crypto::RustCryptoPrimitives;
use crate::infrastructure::filesystem::LocalProtectedFileSystem;
use crate::infrastructure::storage::LocalDatabaseStoreFactory;
use crate::modules::activity::UsageService;
use crate::modules::credential::domain::FieldValueInput;
use crate::modules::credential::domain::{CredentialFieldType, ValidationConstraints};
use crate::modules::credential::service::{
    CreateCredentialRequest, CredentialService, CustomFieldInput, UnlockRequest,
};
use crate::modules::environment::EnvironmentService;
use crate::modules::execution::ExecutionService;
use crate::modules::key::KeyService;
use crate::modules::onboarding::service::{
    InitializationRequest, NeverCancelled, OnboardingEngine, StorageSelection,
};
use crate::modules::project::ProjectService;
use crate::modules::security::SecurityService;
use crate::security::secrets::SecretString;

use super::credential::DesktopCredentialState;
use super::organization::DesktopOrganizationState;
use super::project::DesktopProjectState;
use super::security::DesktopKeySecurityState;
use super::tauri::credential_organization_invoke_handler;

const MASTER: &str = "ipc-probe-master-passphrase-canary-001";
const RECOVERY: &str = "ipc-probe-recovery-passphrase-canary-001";
const CREDENTIAL_SECRET: &str = "ipc-probe-credential-secret-canary-001";
const NOTE_SECRET: &str = "ipc-probe-note-content-canary-001";
const NEW_MASTER: &str = "ipc-probe-new-master-passphrase-canary-001";
const COPY_PASSPHRASE: &str = "ipc-probe-copy-passphrase-canary-001";
const SHARE_PASSPHRASE: &str = "ipc-probe-share-passphrase-canary-001";
const RESET_PASSPHRASE: &str = "ipc-probe-reset-passphrase-canary-001";
const PROJECT_SECRET: &str = "ipc-probe-project-value-canary-001";
const CANARIES: [&str; 9] = [
    MASTER,
    RECOVERY,
    CREDENTIAL_SECRET,
    NOTE_SECRET,
    NEW_MASTER,
    COPY_PASSPHRASE,
    SHARE_PASSPHRASE,
    RESET_PASSPHRASE,
    PROJECT_SECRET,
];

fn test_dir(tag: &str) -> PathBuf {
    static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let unique = format!(
        "ipc-probe-{tag}-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos()),
        NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("kavrix-test-tmp")
        .join(unique);
    std::fs::create_dir_all(&dir).expect("create IPC probe directory");
    crate::infrastructure::windows_acl::harden_test_dir_for_windows(&dir);
    dir
}

fn unlock_service(service: &CredentialService, dir: &Path) {
    service
        .unlock(&UnlockRequest {
            passphrase: SecretString::new(MASTER.to_owned()),
            profile_id: None,
            config_dir: Some(dir.join("config").to_string_lossy().into_owned()),
            vault_id: None,
            mongo_uri: None,
            allow_insecure_transport: false,
        })
        .expect("direct fixture unlock");
}

fn initialized_service(dir: &Path) -> Arc<CredentialService> {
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
    engine
        .onboarding_initialize(
            &InitializationRequest {
                profile_id: None,
                storage: StorageSelection::File {
                    data_file: dir.join("kavrix.vault").to_string_lossy().into_owned(),
                },
                key_file: dir.join("kavrix.key").to_string_lossy().into_owned(),
                recovery_file: dir.join("kavrix.recovery").to_string_lossy().into_owned(),
                vault_name: "Personal".into(),
                master_passphrase: SecretString::new(MASTER.to_owned()),
                master_passphrase_confirmation: SecretString::new(MASTER.to_owned()),
                recovery_passphrase: SecretString::new(RECOVERY.to_owned()),
                recovery_passphrase_confirmation: SecretString::new(RECOVERY.to_owned()),
                mongo_uri: None,
                config_dir: Some(dir.join("config").to_string_lossy().into_owned()),
            },
            &NeverCancelled,
            None,
        )
        .expect("initialize disposable vault");
    let service = Arc::new(CredentialService::new(
        crypto,
        fs,
        stores,
        clock,
        Arc::new(crate::infrastructure::locking::LocalLocking::new()),
    ));
    unlock_service(&service, dir);
    service
}

struct ProbeFixture {
    dir: PathBuf,
    service: Arc<CredentialService>,
    _app: tauri::App<MockRuntime>,
    webview: tauri::WebviewWindow<MockRuntime>,
    vault_id: String,
    credential_id: String,
}

impl ProbeFixture {
    fn new(tag: &str) -> Self {
        Self::with_credential(tag, true)
    }

    fn fresh(tag: &str) -> Self {
        Self::with_credential(tag, false)
    }

    fn with_credential(tag: &str, create_probe_credential: bool) -> Self {
        let dir = test_dir(tag);
        let service = initialized_service(&dir);
        let created = create_probe_credential.then(|| {
            service
                .create_credential(CreateCredentialRequest {
                    vault_id: None,
                    name: "ipc-probe-credential".into(),
                    description: None,
                    folder: None,
                    tags: vec![],
                    expires_at: None,
                    rotation_interval_days: None,
                    custom_fields: vec![CustomFieldInput {
                        key: "value".into(),
                        label: "Value".into(),
                        description: None,
                        field_type: CredentialFieldType::Secret,
                        required: true,
                        repeatable: false,
                        sensitive: Some(true),
                        validation: ValidationConstraints::default(),
                        value: Some(FieldValueInput::Secret(SecretString::new(
                            CREDENTIAL_SECRET.to_owned(),
                        ))),
                    }],
                })
                .expect("create probe credential")
        });
        let vault_id = service
            .status()
            .expect("credential status")
            .vault_id
            .expect("unlocked vault id");
        let key_service = Arc::new(KeyService::new(
            Arc::new(RustCryptoPrimitives::new()),
            Arc::new(LocalProtectedFileSystem::new()),
            Arc::new(LocalDatabaseStoreFactory::new()),
            Arc::new(crate::core::types::time::SystemClock),
            Arc::new(crate::infrastructure::locking::LocalLocking::new()),
        ));
        let security_service = Arc::new(SecurityService::new(key_service.clone()));
        let projects = Arc::new(ProjectService::new(service.clone()));
        let environments = Arc::new(EnvironmentService::new(projects.clone()));
        let run_configurations = Arc::new(crate::modules::project::RunConfigurationService::new(
            service.clone(),
        ));
        let usage = Arc::new(UsageService::new(service.clone()));
        let roots = Arc::new(
            crate::infrastructure::project_roots::FsProjectRootResolver::new(
                Arc::new(LocalProtectedFileSystem::new()),
                Some(dir.join("config").to_string_lossy().into_owned()),
            ),
        );
        let execution = Arc::new(ExecutionService::new(
            projects.clone(),
            environments.clone(),
            run_configurations.clone(),
            usage.clone(),
            Arc::new(crate::infrastructure::process::LocalProcessRunner::new()),
            roots.clone(),
        ));
        let app = tauri::test::mock_builder()
            .manage(DesktopCredentialState::new(service.clone()))
            .manage(DesktopOrganizationState::new(
                crate::modules::credential::folders::FolderService::new(service.clone()),
                crate::modules::credential::tags::TagService::new(service.clone()),
                crate::modules::note::NoteService::new(service.clone()),
            ))
            .manage(DesktopKeySecurityState::new(key_service, security_service))
            .manage(DesktopProjectState::new(
                service.clone(),
                projects,
                environments,
                run_configurations,
                roots,
                usage,
                execution,
                super::updater::DesktopExecutionActivity::default(),
            ))
            .invoke_handler(credential_organization_invoke_handler())
            .build(tauri::generate_context!(
                "desktop/tauri.conf.json",
                assets = tauri::test::noop_assets(),
                test = true
            ))
            .expect("build mock Tauri app");
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", tauri::WebviewUrl::default())
            .build()
            .expect("build mock webview");
        Self {
            dir,
            service,
            _app: app,
            webview,
            vault_id,
            credential_id: created.map_or_else(String::new, |created| created.credential_id),
        }
    }
}

impl Drop for ProbeFixture {
    fn drop(&mut self) {
        let _result = std::fs::remove_dir_all(&self.dir);
    }
}

fn ipc_url() -> &'static str {
    if cfg!(any(windows, target_os = "android")) {
        "http://tauri.localhost"
    } else {
        "tauri://localhost"
    }
}

fn invoke_body(
    webview: &tauri::WebviewWindow<MockRuntime>,
    command: &str,
    request: Option<Value>,
    url: &str,
) -> Result<Value, Value> {
    let body = request.map_or_else(tauri::ipc::InvokeBody::default, |request| {
        tauri::ipc::InvokeBody::Json(json!({ "request": request }))
    });
    let response = tauri::test::get_ipc_response(
        webview,
        tauri::webview::InvokeRequest {
            cmd: command.into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: url.parse().expect("IPC probe URL"),
            body,
            headers: tauri::http::HeaderMap::default(),
            invoke_key: tauri::test::INVOKE_KEY.to_owned(),
        },
    );
    response.map(|body| match body {
        InvokeResponseBody::Json(text) => {
            serde_json::from_str(&text).expect("JSON IPC response must deserialize")
        }
        InvokeResponseBody::Raw(bytes) => {
            serde_json::from_slice(&bytes).expect("raw IPC response must deserialize")
        }
    })
}

fn invoke(fixture: &ProbeFixture, command: &str, request: Option<Value>) -> Result<Value, Value> {
    invoke_body(&fixture.webview, command, request, ipc_url())
}

fn scan_canaries(value: &Value) -> Vec<String> {
    let serialized = value.to_string();
    CANARIES
        .iter()
        .filter(|canary| serialized.contains(**canary))
        .map(|canary| (*canary).to_owned())
        .collect()
}

fn assert_no_canaries(value: &Value, context: &str) {
    let leaks = scan_canaries(value);
    assert!(leaks.is_empty(), "{context} leaked canaries {leaks:?}");
}

fn expect_success(fixture: &ProbeFixture, command: &str, request: Value, context: &str) -> Value {
    let response = invoke(fixture, command, Some(request)).unwrap_or_else(|error| {
        panic!("{context}: {command} unexpectedly failed: {error}");
    });
    assert_no_canaries(&response, context);
    response
}

fn expect_error(
    fixture: &ProbeFixture,
    command: &str,
    request: Option<Value>,
    category: &str,
    context: &str,
) -> Value {
    let error = match invoke(fixture, command, request) {
        Ok(response) => panic!("{context}: {command} unexpectedly succeeded: {response}"),
        Err(error) => error,
    };
    assert_no_canaries(&error, context);
    if category != "transport" {
        assert_eq!(
            error.get("category").and_then(Value::as_str),
            Some(category),
            "{context}: unexpected error classification: {error}"
        );
    }
    error
}

fn wrong_vault_id(valid: &str) -> String {
    let mut wrong = valid.to_owned();
    let replacement = if wrong.contains('0') { '1' } else { '0' };
    wrong.replace_range(6..7, &replacement.to_string());
    if wrong == valid {
        wrong.push('0');
    }
    wrong
}

fn contains_key_recursive(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(map) => {
            map.contains_key(key) || map.values().any(|child| contains_key_recursive(child, key))
        }
        Value::Array(rows) => rows.iter().any(|child| contains_key_recursive(child, key)),
        _ => false,
    }
}

#[test]
#[allow(clippy::too_many_lines)] // A single unlocked fixture keeps these adversarial probes ordered and observable.
fn raw_ipc_organization_and_note_security_probes() {
    let fixture = ProbeFixture::new("security");
    let reference = json!({ "id": fixture.credential_id });

    // Folder setup through the real IPC route.
    let root = expect_success(
        &fixture,
        "folder_create",
        json!({"name":"Operations"}),
        "create root folder",
    );
    let root_id = root["folderId"]
        .as_str()
        .expect("root folder id")
        .to_owned();
    assert_eq!(root["folderRevision"].as_u64(), Some(0));
    let child = expect_success(
        &fixture,
        "folder_create",
        json!({"name":"Production","parent":root_id}),
        "create child folder",
    );
    let child_id = child["folderId"]
        .as_str()
        .expect("child folder id")
        .to_owned();

    // Invalid and circular folder operations fail closed.
    expect_error(
        &fixture,
        "folder_get",
        Some(json!({"reference":""})),
        "validation",
        "empty folder reference",
    );
    expect_error(
        &fixture,
        "folder_get",
        Some(json!({"reference":"x".repeat(513)})),
        "validation",
        "oversized folder reference",
    );
    expect_error(
        &fixture,
        "folder_create",
        Some(json!({"name":" surrounding-space"})),
        "validation",
        "invalid folder name",
    );
    let circular = expect_error(
        &fixture,
        "folder_move",
        Some(json!({"reference":root_id,"expectedRevision":0,"parent":child_id,"moveParent":true})),
        "validation",
        "circular folder movement",
    );
    assert!(
        circular["message"]
            .as_str()
            .is_some_and(|message| message.contains("descendant")),
        "circular movement must be identified as descendant rejection: {circular}"
    );
    expect_error(
        &fixture,
        "folder_move",
        Some(json!({"reference":root_id,"expectedRevision":0,"parent":root_id,"moveParent":true})),
        "validation",
        "self-parent folder movement",
    );

    // Wrong vault scopes fail before object resolution for folder, tag, and note operations.
    let wrong_vault = wrong_vault_id(&fixture.vault_id);
    assert_ne!(wrong_vault, fixture.vault_id);
    for (command, request) in [
        (
            "folder_move",
            json!({"vaultId":wrong_vault,"reference":root_id,"expectedRevision":0,"root":true,"moveParent":true}),
        ),
        (
            "tag_assign",
            json!({"vaultId":wrong_vault,"credential":reference,"tags":["wrong-vault-tag"]}),
        ),
        (
            "note_get_metadata",
            json!({"vaultId":wrong_vault,"reference":"missing-note"}),
        ),
    ] {
        expect_error(
            &fixture,
            command,
            Some(request),
            "authorization-denied",
            "cross-vault scope probe",
        );
    }

    // Locking through IPC makes subsequent organization access fail closed.
    let locked = invoke(&fixture, "credential_lock", None)
        .unwrap_or_else(|error| panic!("credential_lock failed: {error}"));
    assert!(locked.is_null());
    expect_error(
        &fixture,
        "folder_list",
        Some(json!({})),
        "authentication",
        "locked-vault folder access",
    );
    unlock_service(&fixture.service, &fixture.dir);

    // Credential organization movement and tag assignment succeed in-vault.
    expect_success(
        &fixture,
        "credential_move",
        json!({"references":[reference],"targetFolder":root_id}),
        "move credential into folder",
    );
    expect_success(
        &fixture,
        "tag_create",
        json!({"name":"production","color":"#ff0000"}),
        "create tag",
    );
    expect_success(
        &fixture,
        "tag_assign",
        json!({"credential":reference,"tags":["production"],"expectedRevision":1}),
        "assign managed tag",
    );

    // Sensitive-note creation returns only a secret-free receipt.
    let note = expect_success(
        &fixture,
        "note_create",
        json!({"title":"launch-runbook","content":NOTE_SECRET,"format":"markdown","sensitivity":"sensitive","folder":root_id,"tags":["production"],"pinned":true}),
        "create sensitive note",
    );
    let note_id = note["noteId"].as_str().expect("note id").to_owned();
    assert_eq!(note["noteRevision"].as_u64(), Some(0));
    assert!(!contains_key_recursive(&note, "content"));

    // Disclosure operations require explicit confirmation before any clipboard access.
    expect_error(
        &fixture,
        "note_reveal_content",
        Some(json!({"reference":note_id,"confirmed":false})),
        "confirmation-required",
        "unconfirmed sensitive note reveal",
    );
    expect_error(
        &fixture,
        "note_copy_content",
        Some(json!({"reference":note_id,"confirmed":false})),
        "confirmation-required",
        "unconfirmed sensitive note clipboard copy",
    );

    // Revisioned mutation rejects stale authority.
    expect_error(
        &fixture,
        "note_update",
        Some(json!({"reference":note_id,"expectedRevision":99,"title":"stale-write"})),
        "conflict",
        "stale note revision edit",
    );

    // Service resource bounds reject oversized content without echoing it.
    let oversized = "x".repeat(1_048_577);
    expect_error(
        &fixture,
        "note_create",
        Some(json!({"title":"oversized","content":oversized})),
        "validation",
        "oversized note content",
    );

    // Metadata and list endpoints carry no note content, even though the vault contains it.
    let metadata = expect_success(
        &fixture,
        "note_get_metadata",
        json!({"reference":note_id}),
        "read note metadata",
    );
    assert!(!contains_key_recursive(&metadata, "content"));
    let list = expect_success(
        &fixture,
        "note_list",
        json!({"query":"launch"}),
        "list note metadata",
    );
    assert!(!contains_key_recursive(&list, "content"));
    assert_eq!(list["items"].as_array().map(Vec::len), Some(1));

    // Duplicate, history, and restore probes over the same note.
    expect_error(
        &fixture,
        "note_duplicate",
        Some(json!({"reference":note_id,"confirmed":false})),
        "confirmation-required",
        "unconfirmed sensitive note duplicate",
    );
    expect_error(
        &fixture,
        "note_history_list",
        Some(json!({"vaultId":wrong_vault,"reference":note_id})),
        "authorization-denied",
        "cross-vault note history list",
    );
    let duplicated = expect_success(
        &fixture,
        "note_duplicate",
        json!({"reference":note_id,"confirmed":true}),
        "confirmed note duplicate",
    );
    let copy_id = duplicated["noteId"].as_str().expect("copy id").to_owned();
    assert_ne!(copy_id, note_id);
    assert!(!contains_key_recursive(&duplicated, "content"));

    // Editing the original captures a history entry; history stays secret-free.
    let edited = expect_success(
        &fixture,
        "note_update",
        json!({"reference":note_id,"expectedRevision":0,"content":"edited runbook body"}),
        "edit note for history",
    );
    assert_eq!(edited["noteRevision"].as_u64(), Some(1));
    let history = expect_success(
        &fixture,
        "note_history_list",
        json!({"reference":note_id}),
        "list note history",
    );
    assert!(!contains_key_recursive(&history, "content"));
    let entries = history["items"].as_array().expect("history items");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["sourceRevision"].as_u64(), Some(0));
    let version_id = entries[0]["versionId"]
        .as_str()
        .expect("history version id")
        .to_owned();

    // Historical reveal keeps the sensitive gate; stale restore conflicts.
    expect_error(
        &fixture,
        "note_history_reveal",
        Some(json!({"reference":note_id,"versionId":version_id})),
        "confirmation-required",
        "unconfirmed historical note reveal",
    );
    // A confirmed historical reveal is the one probe allowed to carry the
    // note canary back, so it bypasses the ambient canary scan deliberately
    // and asserts the exact recorded plaintext instead.
    let historical = invoke(
        &fixture,
        "note_history_reveal",
        Some(json!({"reference":note_id,"versionId":version_id,"confirmed":true})),
    )
    .unwrap_or_else(|error| panic!("confirmed historical note reveal failed: {error}"));
    assert_eq!(historical["content"].as_str(), Some(NOTE_SECRET));
    expect_error(
        &fixture,
        "note_history_restore",
        Some(
            json!({"reference":note_id,"versionId":version_id,"expectedRevision":99,"confirmed":true}),
        ),
        "conflict",
        "stale note history restore",
    );
    let restored = expect_success(
        &fixture,
        "note_history_restore",
        json!({"reference":note_id,"versionId":version_id,"expectedRevision":1,"confirmed":true}),
        "note history restore",
    );
    assert_eq!(restored["noteRevision"].as_u64(), Some(2));

    // Archive then unarchive through the dedicated routes; archived metadata
    // is visible but the note leaves the live list.
    let removed = expect_success(
        &fixture,
        "note_remove",
        json!({"reference":note_id,"expectedRevision":2,"confirmed":true}),
        "archive note",
    );
    assert_eq!(removed["noteRevision"].as_u64(), Some(3));
    let archived_list = expect_success(
        &fixture,
        "note_list_archived",
        json!({}),
        "list archived notes",
    );
    assert!(!contains_key_recursive(&archived_list, "content"));
    let archived_items = archived_list["items"].as_array().expect("archived items");
    assert!(
        archived_items
            .iter()
            .any(|item| item["id"].as_str() == Some(note_id.as_str()))
    );
    let unarchived = expect_success(
        &fixture,
        "note_restore_archived",
        json!({"reference":note_id,"expectedRevision":3,"confirmed":true}),
        "restore archived note",
    );
    assert_eq!(unarchived["noteRevision"].as_u64(), Some(4));

    // Recursive folder deletion is destructive and requires explicit confirmation.
    expect_error(
        &fixture,
        "folder_remove",
        Some(
            json!({"reference":root_id,"expectedRevision":0,"strategy":"recursive","confirmed":false}),
        ),
        "confirmation-required",
        "unconfirmed recursive folder deletion",
    );
}

#[test]
fn raw_ipc_transport_shape_and_acl_probes() {
    let fixture = ProbeFixture::new("transport");

    // Missing fields, wrong types, and unknown properties are rejected by real serde/Tauri deserialization.
    for (label, payload) in [
        ("missing folder name", json!({"parent":null})),
        ("wrong folder name type", json!({"name":42})),
        (
            "unknown folder property",
            json!({"name":"transport","unexpected":true}),
        ),
    ] {
        let error = match invoke(&fixture, "folder_create", Some(payload)) {
            Ok(response) => panic!("{label} unexpectedly succeeded: {response}"),
            Err(error) => error,
        };
        assert_no_canaries(&error, label);
        let serialized = error.to_string();
        assert!(
            serialized.contains("invalid args") || serialized.contains("unknown field"),
            "{label}: expected Tauri/serde transport rejection, got {serialized}"
        );
    }

    // A bytes body is not a valid typed command payload and fails before service invocation.
    let bytes_response = tauri::test::get_ipc_response(
        &fixture.webview,
        tauri::webview::InvokeRequest {
            cmd: "folder_create".into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: ipc_url().parse().expect("IPC URL"),
            body: tauri::ipc::InvokeBody::Raw(br#"{"request":{"name":"bytes"}}"#.to_vec()),
            headers: tauri::http::HeaderMap::default(),
            invoke_key: tauri::test::INVOKE_KEY.to_owned(),
        },
    );
    let bytes_error = bytes_response.expect_err("bytes payload must be rejected");
    assert!(bytes_error.to_string().contains("bytes payload"));

    // The generated production context includes the app ACL. Remote origins are
    // not capability-granted and must be rejected before command execution.
    let remote = invoke_body(
        &fixture.webview,
        "folder_list",
        Some(json!({})),
        "https://remote-attacker.example/",
    )
    .expect_err("remote origin must be rejected by ACL");
    assert!(
        remote.to_string().contains("not allowed"),
        "remote rejection must be an ACL denial: {remote}"
    );
    assert_no_canaries(&remote, "remote ACL denial");
}

#[test]
#[allow(clippy::too_many_lines)] // Ordered raw-probe sequence keeps transport and lifecycle evidence explicit.
fn key_security_ipc_round_trip_and_transport_boundaries() {
    let fixture = ProbeFixture::fresh("key-security");
    let config_dir = fixture.dir.join("config").to_string_lossy().into_owned();
    let context = json!({ "context": { "configDir": config_dir } });

    for command in [
        "security_status",
        "security_inspect",
        "security_integrity_status",
        "key_status",
    ] {
        let response = invoke(&fixture, command, Some(context.clone()))
            .unwrap_or_else(|error| panic!("{command} must succeed: {error}"));
        assert_no_canaries(&response, command);
    }
    let crypto = invoke(&fixture, "security_crypto_information", None)
        .expect("cryptographic information succeeds");
    assert_eq!(crypto["authenticatedEncryption"], "xchacha20-poly1305-ietf");
    assert_no_canaries(&crypto, "cryptographic information");

    let key_verify = invoke(
        &fixture,
        "key_verify",
        Some(json!({ "context": { "configDir": config_dir }, "passphrase": MASTER })),
    )
    .expect("key verification succeeds");
    assert_eq!(key_verify["passphraseAuthenticated"], true);
    assert_eq!(key_verify["anchorVerified"], true);
    assert_no_canaries(&key_verify, "key verification");

    let security_verify = invoke(
        &fixture,
        "security_verify",
        Some(json!({ "context": { "configDir": config_dir }, "passphrase": MASTER })),
    )
    .expect("security verification succeeds");
    assert_eq!(security_verify["result"], "verified");
    assert_eq!(security_verify["revisionAnchorVerified"], true);
    assert_no_canaries(&security_verify, "security verification");

    let unconfirmed = invoke(
        &fixture,
        "key_create_share",
        Some(json!({
            "context": { "configDir": config_dir },
            "currentPassphrase": MASTER,
            "destination": fixture.dir.join("share.key").to_string_lossy(),
            "sharePassphrase": SHARE_PASSPHRASE,
            "sharePassphraseConfirmation": SHARE_PASSPHRASE
        })),
    )
    .expect_err("share creation without confirmation must fail closed");
    assert_eq!(unconfirmed["category"], "confirmation-required");
    assert_no_canaries(&unconfirmed, "unconfirmed share error");

    let changed = invoke(
        &fixture,
        "key_change_passphrase",
        Some(json!({
            "context": { "configDir": config_dir },
            "currentPassphrase": MASTER,
            "newPassphrase": NEW_MASTER,
            "newPassphraseConfirmation": NEW_MASTER,
            "confirmRewrap": true
        })),
    )
    .expect("passphrase rewrap succeeds");
    assert_eq!(changed["semantics"], "passphrase-rewrap-not-key-rotation");
    assert_no_canaries(&changed, "passphrase rewrap receipt");

    let copied = invoke(
        &fixture,
        "key_copy_protected",
        Some(json!({
            "context": { "configDir": config_dir },
            "currentPassphrase": NEW_MASTER,
            "destination": fixture.dir.join("copy.key").to_string_lossy(),
            "destinationPassphrase": COPY_PASSPHRASE,
            "destinationPassphraseConfirmation": COPY_PASSPHRASE,
            "overwrite": false,
            "confirmSameAuthority": true,
            "confirmOverwrite": false
        })),
    )
    .expect("protected copy succeeds");
    assert_eq!(
        copied["semantics"],
        "protected-copy-same-database-authority"
    );
    assert_no_canaries(&copied, "protected copy receipt");

    let shared = invoke(
        &fixture,
        "key_create_share",
        Some(json!({
            "context": { "configDir": config_dir },
            "currentPassphrase": NEW_MASTER,
            "destination": fixture.dir.join("share.key").to_string_lossy(),
            "sharePassphrase": SHARE_PASSPHRASE,
            "sharePassphraseConfirmation": SHARE_PASSPHRASE,
            "confirmWholeDatabaseAccess": true
        })),
    )
    .expect("share key succeeds");
    assert_eq!(
        shared["semantics"],
        "whole-database-share-key-one-time-bootstrap"
    );
    assert_no_canaries(&shared, "share-key receipt");

    let unconfirmed_reset = invoke(
        &fixture,
        "key_recovery_reset",
        Some(json!({
            "context": { "configDir": config_dir },
            "recoveryFile": fixture.dir.join("kavrix.recovery").to_string_lossy(),
            "recoveryPassphrase": RECOVERY,
            "newPassphrase": RESET_PASSPHRASE,
            "newPassphraseConfirmation": RESET_PASSPHRASE
        })),
    )
    .expect_err("owner replacement without confirmation must fail closed");
    assert_eq!(unconfirmed_reset["category"], "confirmation-required");
    assert_no_canaries(&unconfirmed_reset, "unconfirmed recovery reset error");

    let reset = invoke(
        &fixture,
        "key_recovery_reset",
        Some(json!({
            "context": { "configDir": config_dir },
            "recoveryFile": fixture.dir.join("kavrix.recovery").to_string_lossy(),
            "recoveryPassphrase": RECOVERY,
            "newPassphrase": RESET_PASSPHRASE,
            "newPassphraseConfirmation": RESET_PASSPHRASE,
            "confirmOwnerReplacement": true
        })),
    )
    .expect("recovery-authenticated owner replacement succeeds");
    assert_eq!(reset["verified"], true);
    assert_eq!(
        reset["semantics"],
        "recovery-owner-key-rotation-not-database-root-rotation"
    );
    assert_no_canaries(&reset, "recovery reset receipt");

    let old_key_rejected = invoke(
        &fixture,
        "key_verify",
        Some(json!({ "context": { "configDir": config_dir }, "passphrase": NEW_MASTER })),
    )
    .expect_err("old owner passphrase must fail after recovery owner replacement");
    assert_no_canaries(&old_key_rejected, "old-key rejection");
    let new_key_verify = invoke(
        &fixture,
        "key_verify",
        Some(json!({ "context": { "configDir": config_dir }, "passphrase": RESET_PASSPHRASE })),
    )
    .expect("replacement owner passphrase verifies");
    assert_eq!(new_key_verify["passphraseAuthenticated"], true);
    assert_no_canaries(&new_key_verify, "replacement key verification");

    let unknown = invoke(
        &fixture,
        "key_status",
        Some(json!({ "context": { "configDir": config_dir, "unexpected": true } })),
    )
    .expect_err("unknown nested context fields must be rejected");
    assert_no_canaries(&unknown, "unknown-field transport error");

    let remote = invoke_body(
        &fixture.webview,
        "security_status",
        Some(json!({ "context": {} })),
        "https://remote-attacker.example/",
    )
    .expect_err("remote origin must not receive key/security command access");
    assert!(remote.to_string().contains("not allowed"));
    assert_no_canaries(&remote, "remote key/security ACL denial");
}

#[test]
#[allow(clippy::too_many_lines)] // One unlocked fixture keeps the project/environment probe sequence observable.
fn raw_ipc_project_environment_and_usage_probes() {
    let fixture = ProbeFixture::fresh("projects");

    let created = expect_success(
        &fixture,
        "project_create",
        json!({"name":"ipc-project"}),
        "create project",
    );
    assert_eq!(created["projectRevision"].as_u64(), Some(0));
    expect_error(
        &fixture,
        "project_create",
        Some(json!({"name":"IPC-Project"})),
        "conflict",
        "normalized duplicate project name",
    );
    let listed = expect_success(&fixture, "project_list", json!({}), "list projects");
    assert_eq!(listed["total"].as_u64(), Some(1));
    let project = expect_success(
        &fixture,
        "project_get",
        json!({"project":"ipc-project"}),
        "get project",
    );
    assert_eq!(project["project"]["name"], "ipc-project");

    // Project icon/color clear semantics: absent = keep, present =
    // replace, `clearIcon`/`clearColor` = clear to unset (clear wins).
    // An empty-string value stays a stored value, never a silent clear.
    expect_success(
        &fixture,
        "project_update",
        json!({"project":"ipc-project","icon":"server","color":"#3b82f6"}),
        "set project icon and color",
    );
    let marked = expect_success(
        &fixture,
        "project_get",
        json!({"project":"ipc-project"}),
        "get marked project",
    );
    assert_eq!(marked["project"]["icon"], "server");
    assert_eq!(marked["project"]["color"], "#3b82f6");
    expect_success(
        &fixture,
        "project_update",
        json!({"project":"ipc-project","clearColor":true}),
        "clear project color only",
    );
    let cleared = expect_success(
        &fixture,
        "project_get",
        json!({"project":"ipc-project"}),
        "get project after color clear",
    );
    assert_eq!(cleared["project"]["icon"], "server");
    assert!(
        cleared["project"].get("color").is_none_or(Value::is_null),
        "clearColor must unset the stored color"
    );
    expect_success(
        &fixture,
        "project_update",
        json!({"project":"ipc-project","icon":"database","clearIcon":true}),
        "clear flag wins over a simultaneous icon value",
    );
    let icon_cleared = expect_success(
        &fixture,
        "project_get",
        json!({"project":"ipc-project"}),
        "get project after icon clear",
    );
    assert!(
        icon_cleared["project"]
            .get("icon")
            .is_none_or(Value::is_null),
        "clearIcon must unset the stored icon even when a value is present"
    );

    let environment = expect_success(
        &fixture,
        "environment_create",
        json!({"project":"ipc-project","name":"customer-demo"}),
        "create dynamic environment",
    );
    assert!(environment["environmentId"].is_string());
    expect_success(
        &fixture,
        "environment_create",
        json!({"project":"ipc-project","name":"worker"}),
        "create second environment",
    );
    expect_error(
        &fixture,
        "environment_create",
        Some(json!({"project":"ipc-project","name":"Customer-Demo"})),
        "conflict",
        "duplicate environment name",
    );

    let added = expect_success(
        &fixture,
        "environment_variable_add",
        json!({
            "project":"ipc-project",
            "environment":"customer-demo",
            "variable":"CANARY_VAR",
            "value":PROJECT_SECRET
        }),
        "add direct variable",
    );
    assert!(added["environmentRevision"].is_number());
    let details = expect_success(
        &fixture,
        "environment_get",
        json!({"project":"ipc-project","environment":"customer-demo"}),
        "get environment",
    );
    let variables = details["variables"]
        .as_array()
        .expect("variables array response");
    assert_eq!(variables.len(), 1);
    assert_eq!(variables[0]["name"], "CANARY_VAR");
    assert!(
        variables[0].get("value").is_none(),
        "environment metadata must never include direct values"
    );
    assert!(details["revisionHistory"].is_array());

    expect_success(
        &fixture,
        "environment_variable_update",
        json!({
            "project":"ipc-project",
            "environment":"customer-demo",
            "variable":"CANARY_VAR",
            "sensitive":false,
            "description":"non-secret classification"
        }),
        "update variable metadata",
    );

    let comparison = expect_success(
        &fixture,
        "environment_compare",
        json!({
            "project":"ipc-project",
            "environment":"customer-demo",
            "otherEnvironment":"worker"
        }),
        "compare environments",
    );
    assert_eq!(comparison["differences"].as_u64(), Some(1));

    let preview = expect_success(
        &fixture,
        "environment_import_preview",
        json!({
            "project":"ipc-project",
            "environment":"customer-demo",
            "content":"CANARY_VAR=replacement\nNEW_VAR=\n"
        }),
        "preview dotenv import",
    );
    assert_eq!(preview["valid"], true);
    assert_eq!(preview["total"].as_u64(), Some(2));
    assert_eq!(preview["conflictCount"].as_u64(), Some(1));
    assert_eq!(preview["newCount"].as_u64(), Some(1));
    let previewed_new = preview["variables"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["name"] == "NEW_VAR"))
        .expect("NEW_VAR preview row");
    assert_eq!(previewed_new["empty"], true);

    expect_error(
        &fixture,
        "environment_import",
        Some(json!({
            "project":"ipc-project",
            "environment":"customer-demo",
            "content":"CANARY_VAR=replacement\nNEW_VAR=value\n"
        })),
        "conflict",
        "default import conflict rejection",
    );
    let imported = expect_success(
        &fixture,
        "environment_import",
        json!({
            "project":"ipc-project",
            "environment":"customer-demo",
            "content":"CANARY_VAR=replacement\nNEW_VAR=value\n",
            "conflictStrategy":"skip"
        }),
        "skip-conflict import",
    );
    assert_eq!(imported["added"].as_u64(), Some(1));
    assert_eq!(imported["skipped"].as_u64(), Some(1));

    // Atomic batch add: every row lands in one transaction, or none does.
    let batch = expect_success(
        &fixture,
        "environment_variable_add_batch",
        json!({
            "project":"ipc-project",
            "environment":"customer-demo",
            "variables":[
                {"variable":"BATCH_A","value":"batch-value-a","sensitive":true},
                {"variable":"BATCH_B","value":"batch-value-b","sensitive":false,"required":true,"description":"batch row"}
            ]
        }),
        "add variables as one atomic batch",
    );
    assert_eq!(batch["added"].as_u64(), Some(2));
    // A case-insensitive duplicate inside the batch aborts the whole batch,
    // including the otherwise-valid first row.
    expect_error(
        &fixture,
        "environment_variable_add_batch",
        Some(json!({
            "project":"ipc-project",
            "environment":"customer-demo",
            "variables":[
                {"variable":"BATCH_ROLLBACK","value":"x"},
                {"variable":"batch_a","value":"y"}
            ]
        })),
        "validation",
        "duplicate name aborts the whole batch",
    );
    let after_batch = expect_success(
        &fixture,
        "environment_get",
        json!({"project":"ipc-project","environment":"customer-demo"}),
        "get environment after batch probes",
    );
    let names = after_batch["variables"]
        .as_array()
        .expect("variables array response")
        .iter()
        .map(|variable| variable["name"].as_str().unwrap_or_default().to_owned())
        .collect::<Vec<_>>();
    assert!(names.contains(&"BATCH_A".to_owned()));
    assert!(names.contains(&"BATCH_B".to_owned()));
    assert!(
        !names.contains(&"BATCH_ROLLBACK".to_owned()),
        "a failed batch must not land partially"
    );
    // An empty batch is a transport-level validation failure.
    expect_error(
        &fixture,
        "environment_variable_add_batch",
        Some(json!({
            "project":"ipc-project",
            "environment":"customer-demo",
            "variables":[]
        })),
        "validation",
        "empty batch rejected",
    );

    // Selective import: only selected names land; an unselected conflict
    // (NEW_VAR already exists) does not abort the selected new name.
    let selective = expect_success(
        &fixture,
        "environment_import_selected",
        json!({
            "project":"ipc-project",
            "environment":"customer-demo",
            "content":"SELECTED_NEW=selected-value\nNEW_VAR=must-not-land\n",
            "selected":["SELECTED_NEW"]
        }),
        "selective import lands only the chosen row",
    );
    assert_eq!(selective["added"].as_u64(), Some(1));
    assert_eq!(selective["skipped"].as_u64(), Some(0));
    // A selected conflict with the default reject strategy aborts.
    expect_error(
        &fixture,
        "environment_import_selected",
        Some(json!({
            "project":"ipc-project",
            "environment":"customer-demo",
            "content":"NEW_VAR=must-not-land\n",
            "selected":["NEW_VAR"]
        })),
        "conflict",
        "selected conflict respects the reject strategy",
    );
    // An empty selection is rejected before anything mutates.
    expect_error(
        &fixture,
        "environment_import_selected",
        Some(json!({
            "project":"ipc-project",
            "environment":"customer-demo",
            "content":"SELECTED_NEW=selected-value\n",
            "selected":[]
        })),
        "validation",
        "empty selection rejected",
    );

    let report = expect_success(
        &fixture,
        "environment_validate",
        json!({"project":"ipc-project","environment":"customer-demo"}),
        "validate environment",
    );
    assert_eq!(report["valid"], true);

    expect_error(
        &fixture,
        "project_create",
        Some(json!({"name":"bad","unknown":true})),
        "transport",
        "unknown request field",
    );
    expect_error(
        &fixture,
        "project_list",
        Some(json!({"vaultId":wrong_vault_id(&fixture.vault_id)})),
        "authorization-denied",
        "cross-vault project scope",
    );
    expect_error(
        &fixture,
        "environment_import",
        Some(json!({
            "project":"ipc-project",
            "environment":"customer-demo",
            "content":"A=1",
            "conflictStrategy":"merge"
        })),
        "validation",
        "unsupported conflict strategy",
    );

    // Machine-local project root: absent until explicitly mapped, stored
    // only in the fixture config dir (never in the vault payload).
    let root_before = expect_success(
        &fixture,
        "project_root_get",
        json!({"project":"ipc-project"}),
        "root mapping starts unmapped",
    );
    assert!(root_before["path"].is_null(), "no root mapped initially");
    let fixture_root = fixture.dir.to_string_lossy().into_owned();
    expect_success(
        &fixture,
        "project_root_set",
        json!({"project":"ipc-project","path":fixture_root}),
        "map machine-local project root",
    );
    let root_after = expect_success(
        &fixture,
        "project_root_get",
        json!({"project":"ipc-project"}),
        "read back machine-local root",
    );
    let mapped_path = root_after["path"].as_str().expect("mapped root path");
    let leaf = fixture
        .dir
        .file_name()
        .expect("fixture leaf")
        .to_string_lossy();
    assert!(
        mapped_path.ends_with(leaf.as_ref()),
        "mapped root should end with the fixture directory name: {mapped_path}"
    );

    // Run configuration lifecycle.
    let current_exe = std::env::current_exe()
        .expect("current test executable")
        .to_string_lossy()
        .into_owned();
    let config = expect_success(
        &fixture,
        "run_configuration_create",
        json!({
            "project":"ipc-project",
            "name":"frontend",
            "executable":current_exe,
            "arguments":["--list"],
            "environments":["customer-demo"],
            "isDefault":true
        }),
        "create run configuration",
    );
    let run_configuration_id = config["runConfigurationId"]
        .as_str()
        .expect("run configuration id")
        .to_owned();
    expect_error(
        &fixture,
        "run_configuration_create",
        Some(json!({
            "project":"ipc-project",
            "name":"FRONTEND",
            "executable":current_exe,
            "environments":["customer-demo"]
        })),
        "conflict",
        "duplicate run configuration name",
    );
    let configs = expect_success(
        &fixture,
        "run_configuration_list",
        json!({"project":"ipc-project"}),
        "list run configurations",
    );
    assert_eq!(configs["total"].as_u64(), Some(1));
    assert_eq!(configs["items"][0]["isDefault"], true);
    assert_eq!(configs["items"][0]["environments"][0], "customer-demo");

    // No working-directory segment and no one-time override must block:
    // Kavrix never falls back to its own process directory.
    expect_error(
        &fixture,
        "execution_preview",
        Some(json!({
            "project":"ipc-project",
            "environments":["customer-demo"],
            "executable":current_exe,
            "arguments":["--list"],
            "confirmed":true
        })),
        "validation",
        "unconfigured working directory blocks preview",
    );

    // A portable project segment resolves under the machine-local root.
    expect_success(
        &fixture,
        "project_update",
        json!({"project":"ipc-project","workingDirectory":"config"}),
        "set portable project working-directory segment",
    );
    let preview = expect_success(
        &fixture,
        "execution_preview",
        json!({
            "project":"ipc-project",
            "environments":["customer-demo"],
            "executable":current_exe,
            "arguments":["--list"],
            "runConfigurationId":run_configuration_id,
            "confirmed":true
        }),
        "preview run configuration execution",
    );
    assert_eq!(preview["workingDirectorySource"], "project");
    let preview_cwd = preview["workingDirectory"].as_str().expect("preview cwd");
    assert!(
        preview_cwd.ends_with("config"),
        "preview cwd should resolve root + segment: {preview_cwd}"
    );
    assert_eq!(preview["runConfigurationName"], "frontend");
    assert_eq!(preview["conflictStrategy"], "reject");

    // Real shell-free execution of the saved configuration. The harmless
    // child is this test binary in `--list` mode (prints tests, runs none).
    let run = expect_success(
        &fixture,
        "execution_run",
        json!({
            "project":"ipc-project",
            "environments":["customer-demo"],
            "executable":current_exe,
            "arguments":["--list"],
            "runConfigurationId":run_configuration_id,
            "confirmed":true
        }),
        "execute saved run configuration",
    );
    assert_eq!(run["status"], "completed");
    let execution_id = run["executionId"]
        .as_str()
        .expect("execution id")
        .to_owned();

    let detail = expect_success(
        &fixture,
        "usage_get_execution",
        json!({"executionId":execution_id}),
        "read execution evidence",
    );
    assert_eq!(
        detail["execution"]["runConfigurationId"],
        run_configuration_id
    );
    assert_eq!(detail["execution"]["runConfigurationName"], "frontend");
    assert_eq!(detail["execution"]["conflictStrategy"], "reject");
    assert!(detail["execution"]["arguments"].is_array());
    assert!(detail["execution"]["credentialReferences"].is_array());
    assert!(detail["execution"]["timeline"].is_array());
    assert!(detail["execution"]["authorizedVariableCount"].is_number());
    assert!(detail["execution"]["deliveredVariableCount"].is_number());
    assert!(detail["execution"]["credentialReferenceCount"].is_number());

    // Update + duplicate + remove keep exactly one default.
    expect_success(
        &fixture,
        "run_configuration_update",
        json!({
            "project":"ipc-project",
            "runConfiguration":"frontend",
            "description":"probe frontend config"
        }),
        "update run configuration",
    );
    expect_success(
        &fixture,
        "run_configuration_duplicate",
        json!({
            "project":"ipc-project",
            "runConfiguration":"frontend",
            "name":"frontend-copy"
        }),
        "duplicate run configuration",
    );
    let configs = expect_success(
        &fixture,
        "run_configuration_list",
        json!({"project":"ipc-project"}),
        "list after duplicate",
    );
    assert_eq!(configs["total"].as_u64(), Some(2));
    expect_success(
        &fixture,
        "run_configuration_remove",
        json!({"project":"ipc-project","runConfiguration":"frontend"}),
        "remove original run configuration",
    );
    let configs = expect_success(
        &fixture,
        "run_configuration_list",
        json!({"project":"ipc-project"}),
        "list after remove promotes copy",
    );
    assert_eq!(configs["total"].as_u64(), Some(1));
    assert_eq!(configs["items"][0]["name"], "frontend-copy");
    assert_eq!(
        configs["items"][0]["isDefault"], true,
        "removing the default promotes the remaining configuration"
    );

    // An environment still referenced by a run configuration cannot be
    // removed (the reference would orphan).
    expect_success(
        &fixture,
        "run_configuration_create",
        json!({
            "project":"ipc-project",
            "name":"worker-cfg",
            "executable":current_exe,
            "environments":["worker"]
        }),
        "create config referencing worker environment",
    );
    expect_error(
        &fixture,
        "environment_remove",
        Some(json!({"project":"ipc-project","environment":"worker"})),
        "validation",
        "environment referenced by run configuration is protected",
    );
    expect_success(
        &fixture,
        "run_configuration_remove",
        json!({"project":"ipc-project","runConfiguration":"worker-cfg"}),
        "remove referencing configuration",
    );

    // Clearing the mapping removes it locally only.
    expect_success(
        &fixture,
        "project_root_clear",
        json!({"project":"ipc-project"}),
        "clear machine-local root",
    );
    let root_cleared = expect_success(
        &fixture,
        "project_root_get",
        json!({"project":"ipc-project"}),
        "root mapping cleared",
    );
    assert!(root_cleared["path"].is_null());

    let usage = expect_success(
        &fixture,
        "usage_list",
        json!({"executions":true}),
        "list executions",
    );
    assert_eq!(usage["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(usage["items"][0]["runConfigurationName"], "frontend");
    assert!(usage["items"][0]["authorizedVariableCount"].is_number());
    assert!(usage["items"][0]["deliveredVariableCount"].is_number());
    assert!(usage["items"][0]["credentialReferenceCount"].is_number());
    let started_events = expect_success(
        &fixture,
        "usage_list",
        json!({"eventType":"process-started"}),
        "filter usage events by type",
    );
    assert!(started_events["items"].as_array().is_some_and(|items| {
        !items.is_empty()
            && items
                .iter()
                .all(|event| event["eventType"] == "process-started")
    }));
    let stats = expect_success(&fixture, "usage_stats", json!({}), "usage statistics");
    assert_eq!(stats["totalExecutions"].as_u64(), Some(1));
}
