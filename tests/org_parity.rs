//! Black-box CLI organization behavior and multi-process mutation evidence.
//!
//! The executable is the only public cross-interface surface in this package.
//! Internal organization services are intentionally `pub(crate)`, so this test
//! cannot make direct engine calls without changing production visibility.
//! It therefore proves executable observable consistency and concurrency
//! integrity; the raw IPC probe module covers the shared-service boundary.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(0);

const MASTER: &str = "org-parity-master-passphrase-canary-001";
const RECOVERY: &str = "org-parity-recovery-passphrase-canary-001";

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "org-parity-{tag}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos()),
            NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed)
        );
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("kavrix-test-tmp")
            .join(unique);
        std::fs::create_dir_all(&path).expect("create organization test directory");
        Self { path }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _result = std::fs::remove_dir_all(&self.path);
    }
}

fn frames(passphrase: &str, extra: &[&str]) -> Vec<u8> {
    let mut input = format!("{passphrase}\n");
    for frame in extra {
        input.push_str(frame);
        input.push('\n');
    }
    input.into_bytes()
}

fn spawn(args: &[String], input: &[u8]) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kavrix"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kavrix");
    child
        .stdin
        .as_mut()
        .expect("piped child stdin")
        .write_all(input)
        .expect("write protected stdin frames");
    drop(child.stdin.take());
    child
}

fn run(args: &[String], input: &[u8]) -> Output {
    spawn(args, input)
        .wait_with_output()
        .expect("wait for kavrix")
}

fn json_stdout(output: &Output, context: &str) -> serde_json::Value {
    assert!(
        output.status.success(),
        "{context} failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("command stdout must be one JSON value")
}

fn config_arg(dir: &TestDir) -> String {
    dir.path.join("config").to_string_lossy().into_owned()
}

fn init_vault(dir: &TestDir) -> String {
    let artifacts = dir.path.join("artifacts");
    std::fs::create_dir_all(&artifacts).expect("create artifact directory");
    let config = config_arg(dir);
    let args = [
        "init".to_owned(),
        "--json".to_owned(),
        "--non-interactive".to_owned(),
        "--datastore".to_owned(),
        "file".to_owned(),
        "--data-file".to_owned(),
        artifacts
            .join("kavrix.vault")
            .to_string_lossy()
            .into_owned(),
        "--key-file".to_owned(),
        artifacts.join("kavrix.key").to_string_lossy().into_owned(),
        "--recovery-file".to_owned(),
        artifacts
            .join("kavrix.recovery")
            .to_string_lossy()
            .into_owned(),
        "--config-dir".to_owned(),
        config.clone(),
        "--vault-name".to_owned(),
        "Personal".to_owned(),
        "--profile".to_owned(),
        "default".to_owned(),
    ];
    let output = run(
        &args,
        format!("{MASTER}\n{MASTER}\n{RECOVERY}\n{RECOVERY}\n").as_bytes(),
    );
    assert!(
        output.status.success(),
        "vault initialization failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    config
}

fn org_args(config: &str, route: &[&str]) -> Vec<String> {
    let mut args = route
        .iter()
        .map(|part| (*part).to_owned())
        .collect::<Vec<_>>();
    args.extend([
        "--passphrase-stdin".to_owned(),
        "--config-dir".to_owned(),
        config.to_owned(),
        "--json".to_owned(),
    ]);
    args
}

fn assert_no_canaries(output: &Output, canaries: &[&str]) {
    for canary in canaries {
        assert!(
            !output
                .stdout
                .windows(canary.len())
                .any(|window| window == canary.as_bytes()),
            "stdout echoed secret canary"
        );
        assert!(
            !output
                .stderr
                .windows(canary.len())
                .any(|window| window == canary.as_bytes()),
            "stderr echoed secret canary"
        );
    }
}

fn contains_key_recursive(value: &serde_json::Value, key: &str) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            map.contains_key(key) || map.values().any(|child| contains_key_recursive(child, key))
        }
        serde_json::Value::Array(rows) => {
            rows.iter().any(|child| contains_key_recursive(child, key))
        }
        _ => false,
    }
}

#[test]
#[allow(clippy::too_many_lines)] // Ordered black-box evidence intentionally exercises one end-to-end workflow.
fn cli_organization_round_trips_keep_revisioned_engine_state_coherent() {
    let dir = TestDir::new("roundtrip");
    let config = init_vault(&dir);
    let pass_frames = frames(MASTER, &[]);

    // Folder creation, lookup, nesting, and revision receipts cohere across CLI reads.
    let root_output = run(
        &org_args(&config, &["folder", "create", "Operations"]),
        &pass_frames,
    );
    let root = json_stdout(&root_output, "create root folder");
    let root_id = root["folderId"].as_str().expect("root folder id");
    assert_eq!(root["folderRevision"].as_u64(), Some(0));
    assert_eq!(root["vaultRevision"].as_u64(), Some(1));

    let child_args = org_args(&config, &["folder", "create", "Production"]);
    let mut child_args = child_args;
    child_args.extend(["--parent".to_owned(), root_id.to_owned()]);
    let child_output = run(&child_args, &pass_frames);
    let child = json_stdout(&child_output, "create child folder");
    let child_id = child["folderId"].as_str().expect("child folder id");
    assert_eq!(child["vaultRevision"].as_u64(), Some(2));

    let show_output = run(
        &org_args(&config, &["folder", "show", root_id]),
        &pass_frames,
    );
    let shown = json_stdout(&show_output, "show root folder");
    assert_eq!(shown["id"].as_str(), Some(root_id));
    assert_eq!(shown["path"].as_str(), Some("Operations"));
    assert_eq!(shown["childCount"].as_u64(), Some(1));

    let tree_output = run(&org_args(&config, &["folder", "tree"]), &pass_frames);
    let tree = json_stdout(&tree_output, "folder tree");
    assert_eq!(tree["items"][0]["folder"]["id"].as_str(), Some(root_id));
    assert_eq!(
        tree["items"][0]["children"][0]["folder"]["id"].as_str(),
        Some(child_id)
    );

    // Tag creation and standalone secure-note metadata cohere without content disclosure.
    let tag_output = run(
        &org_args(&config, &["tag", "create", "production"]),
        &pass_frames,
    );
    let tag = json_stdout(&tag_output, "create tag");
    assert_eq!(tag["tagRevision"].as_u64(), Some(0));

    let note_secret = "org-parity-note-content-canary-001";
    let note_args = org_args(&config, &["note", "create", "launch-runbook"]);
    let mut note_args = note_args;
    note_args.extend([
        "--content-stdin".to_owned(),
        "--format".to_owned(),
        "markdown".to_owned(),
        "--folder".to_owned(),
        root_id.to_owned(),
        "--tag".to_owned(),
        "production".to_owned(),
        "--pin".to_owned(),
    ]);
    let note_output = run(&note_args, &frames(MASTER, &[note_secret]));
    assert_no_canaries(&note_output, &[MASTER, RECOVERY, note_secret]);
    let note = json_stdout(&note_output, "create secure note");
    let note_id = note["noteId"].as_str().expect("note id");
    assert_eq!(note["noteRevision"].as_u64(), Some(0));
    assert!(!contains_key_recursive(&note, "content"));

    let metadata_output = run(&org_args(&config, &["note", "show", note_id]), &pass_frames);
    assert_no_canaries(&metadata_output, &[MASTER, RECOVERY, note_secret]);
    let metadata = json_stdout(&metadata_output, "note metadata");
    assert_eq!(metadata["id"].as_str(), Some(note_id));
    assert_eq!(metadata["title"].as_str(), Some("launch-runbook"));
    assert_eq!(metadata["format"].as_str(), Some("markdown"));
    assert_eq!(metadata["sensitivity"].as_str(), Some("sensitive"));
    assert_eq!(metadata["folderId"].as_str(), Some(root_id));
    assert_eq!(metadata["tags"], serde_json::json!(["production"]));
    assert_eq!(metadata["pinned"].as_bool(), Some(true));
    assert!(!contains_key_recursive(&metadata, "content"));

    // Unconfirmed reveal fails before disclosure; explicit confirmation returns
    // exactly the protected content through the intentional reveal boundary.
    let unconfirmed_args = org_args(&config, &["note", "show", note_id]);
    let mut unconfirmed_args = unconfirmed_args;
    unconfirmed_args.push("--reveal".to_owned());
    let unconfirmed = run(&unconfirmed_args, &pass_frames);
    assert!(!unconfirmed.status.success());
    assert_no_canaries(&unconfirmed, &[MASTER, RECOVERY, note_secret]);

    let reveal_args = org_args(&config, &["note", "show", note_id]);
    let mut reveal_args = reveal_args;
    reveal_args.extend(["--reveal".to_owned(), "--confirm".to_owned()]);
    let revealed_output = run(&reveal_args, &pass_frames);
    let revealed = json_stdout(&revealed_output, "confirmed note reveal");
    assert_eq!(revealed["content"].as_str(), Some(note_secret));

    // Pin/unpin and edit operations are revisioned engine mutations observed
    // through receipts and subsequent metadata rather than adapter-local state.
    let unpin_output = run(
        &org_args(&config, &["note", "unpin", note_id]),
        &pass_frames,
    );
    let unpin = json_stdout(&unpin_output, "unpin note");
    assert_eq!(unpin["noteRevision"].as_u64(), Some(1));
    let edit_args = org_args(&config, &["note", "edit", note_id]);
    let mut edit_args = edit_args;
    edit_args.extend(["--new-title".to_owned(), "launch-runbook-v2".to_owned()]);
    let edit_output = run(&edit_args, &pass_frames);
    let edit = json_stdout(&edit_output, "rename note");
    assert_eq!(edit["noteRevision"].as_u64(), Some(2));
    let after_output = run(
        &org_args(&config, &["note", "show", "launch-runbook-v2"]),
        &pass_frames,
    );
    let after = json_stdout(&after_output, "post-edit metadata");
    assert_eq!(after["revision"].as_u64(), Some(2));
    assert_eq!(after["pinned"].as_bool(), Some(false));
}

#[test]
fn concurrent_cli_note_mutations_are_exactly_once_and_fail_closed() {
    let dir = TestDir::new("concurrency");
    let config = init_vault(&dir);
    let titles = (0..6)
        .map(|index| format!("race-note-{index}"))
        .collect::<Vec<_>>();
    let contents = (0..6)
        .map(|index| format!("race-content-canary-{index}"))
        .collect::<Vec<_>>();

    // Spawn all writers before waiting so their independent unlock/read/check/publish
    // sequences overlap at the vault mutation lock.
    let children = titles
        .iter()
        .zip(&contents)
        .map(|(title, content)| {
            let mut args = org_args(&config, &["note", "create", title]);
            args.push("--content-stdin".to_owned());
            (
                title.clone(),
                content.clone(),
                spawn(&args, &frames(MASTER, &[content])),
            )
        })
        .collect::<Vec<_>>();

    let mut successful_titles = Vec::new();
    let mut outcomes = Vec::new();
    let mut failure_envelopes = Vec::new();
    for (title, content, child) in children {
        let output = child
            .wait_with_output()
            .expect("wait for concurrent writer");
        assert_no_canaries(&output, &[MASTER, RECOVERY, &content]);
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("panicked"),
            "concurrent writer must not panic"
        );
        if output.status.success() {
            let receipt: serde_json::Value =
                serde_json::from_slice(&output.stdout).expect("success receipt JSON");
            assert_eq!(receipt["noteRevision"].as_u64(), Some(0));
            successful_titles.push(title.clone());
        } else {
            // Unique valid mutations may only fail as typed machine errors. In
            // particular they must not produce partial success output or plaintext.
            let envelope: serde_json::Value =
                serde_json::from_slice(&output.stdout).expect("failure envelope JSON");
            assert!(
                envelope.get("error").is_some(),
                "failure is typed: {envelope}"
            );
            failure_envelopes.push(envelope);
        }
        outcomes.push((title, output.status.code()));
    }

    eprintln!("concurrent writer outcomes: {outcomes:?}");
    eprintln!("concurrent failure envelopes: {failure_envelopes:?}");
    assert!(
        !successful_titles.is_empty(),
        "at least one valid unique writer should complete: {outcomes:?}"
    );
    successful_titles.sort();
    successful_titles.dedup();

    let list_output = run(
        &org_args(&config, &["note", "list", "--limit", "100"]),
        &frames(MASTER, &[]),
    );
    let list = json_stdout(&list_output, "post-concurrency note list");
    let mut persisted = list["items"]
        .as_array()
        .expect("note list items")
        .iter()
        .filter_map(|item| item["title"].as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    persisted.sort();
    assert_eq!(
        persisted, successful_titles,
        "successful mutations must be exactly the persisted mutations; no partial or lost writes: {outcomes:?}"
    );
    assert!(!contains_key_recursive(&list, "content"));
}
