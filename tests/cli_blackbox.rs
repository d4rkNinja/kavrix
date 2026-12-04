//! Black-box CLI initialization, interruption, concurrency, and plaintext-canary boundary evidence.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(0);
static BLACKBOX_SERIAL: Mutex<()> = Mutex::new(());

fn blackbox_serial() -> MutexGuard<'static, ()> {
    BLACKBOX_SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> Self {
        let sequence = NEXT_TEST_DIR.fetch_add(1, Ordering::SeqCst);
        let unique = format!(
            "cli-blackbox-{}-{}-{sequence}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        );
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("kavrix-test-tmp")
            .join(unique);
        std::fs::create_dir_all(&path).expect("create black-box test directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _result = std::fs::remove_dir_all(&self.path);
    }
}

struct InitChild {
    child: Option<Child>,
}

impl InitChild {
    fn spawn(
        artifact_dir: &Path,
        config_dir: &Path,
        profile_id: &str,
        protected_frames: &[u8],
    ) -> Self {
        let data_file = artifact_dir.join("kavrix.vault");
        let key_file = artifact_dir.join("kavrix.key");
        let recovery_file = artifact_dir.join("kavrix.recovery");
        let mut child = Command::new(env!("CARGO_BIN_EXE_kavrix"))
            .args([
                "init",
                "--json",
                "--non-interactive",
                "--datastore",
                "file",
                "--data-file",
                data_file.to_str().expect("utf8 data path"),
                "--key-file",
                key_file.to_str().expect("utf8 key path"),
                "--recovery-file",
                recovery_file.to_str().expect("utf8 recovery path"),
                "--config-dir",
                config_dir.to_str().expect("utf8 config path"),
                "--vault-name",
                "Personal",
                "--profile",
                profile_id,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kavrix");

        let write_result = child
            .stdin
            .as_mut()
            .expect("piped child stdin")
            .write_all(protected_frames);
        drop(child.stdin.take());
        if let Err(error) = write_result {
            let _kill_result = child.kill();
            let _wait_result = child.wait();
            panic!("failed to write protected stdin frames: {error}");
        }
        Self { child: Some(child) }
    }

    #[cfg(unix)]
    fn id(&self) -> u32 {
        self.child.as_ref().expect("child present").id()
    }

    fn wait_with_output(mut self) -> Output {
        self.child
            .take()
            .expect("child present")
            .wait_with_output()
            .expect("wait for kavrix")
    }
}

impl Drop for InitChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _kill_result = child.kill();
            let _wait_result = child.wait();
        }
    }
}

fn scan_files(dir: &Path, canaries: &[&str], output: &mut Vec<String>) {
    if !dir.exists() {
        return;
    }
    for entry in std::fs::read_dir(dir).expect("read test directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            scan_files(&path, canaries, output);
        } else if path.is_file()
            && let Ok(bytes) = std::fs::read(&path)
        {
            for canary in canaries {
                if bytes
                    .windows(canary.len())
                    .any(|window| window == canary.as_bytes())
                {
                    output.push(format!("{} contains {canary}", path.display()));
                }
            }
        }
    }
}

fn assert_output_has_no_canaries(output: &Output, canaries: &[&str]) {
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

fn assert_stderr_empty(output: &Output) {
    assert_eq!(output.stderr, Vec::<u8>::new());
}

fn error_envelope(output: &Output) -> serde_json::Value {
    let stdout = String::from_utf8(output.stdout.clone()).expect("stdout utf8");
    assert_eq!(
        stdout.lines().count(),
        1,
        "machine errors use one JSON line"
    );
    serde_json::from_str(&stdout).expect("machine error JSON")
}

fn framed_input(master: &str, recovery: &str) -> String {
    format!("{master}\n{master}\n{recovery}\n{recovery}\n")
}

#[test]
fn hidden_frames_init_documents_modern_mandatory_recovery_contract() {
    let output = Command::new(env!("CARGO_BIN_EXE_kavrix"))
        .args(["frames", "init"])
        .output()
        .expect("run kavrix frames init");
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_stderr_empty(&output);
    let stdout = String::from_utf8(output.stdout).expect("frames stdout utf8");
    assert!(stdout.contains("kavrix init"));
    assert!(stdout.contains(
        "passphrase, passphrase-confirm, recovery-passphrase, recovery-passphrase-confirm"
    ));
    assert!(stdout.contains("modern database-container init"));
    assert!(stdout.contains("--database-url-stdin"));
    assert!(!stdout.contains("when --recovery-file"));
    assert!(!stdout.contains("init --legacy"));
}

#[test]
fn clap_parse_error_with_json_intent_uses_machine_envelope() {
    let _serial = blackbox_serial();
    let output = Command::new(env!("CARGO_BIN_EXE_kavrix"))
        .args(["init", "--json", "--definitely-bad"])
        .output()
        .expect("run kavrix with invalid argument");
    assert_eq!(output.status.code(), Some(2));
    assert_stderr_empty(&output);
    let envelope = error_envelope(&output);
    assert_eq!(
        envelope
            .pointer("/error/code")
            .and_then(serde_json::Value::as_str),
        Some("USAGE_ERROR")
    );
    assert_eq!(
        envelope
            .pointer("/error/exitCode")
            .and_then(serde_json::Value::as_u64),
        Some(2)
    );
}

#[test]
fn noninteractive_cli_initialization_never_persists_or_echoes_secret_canaries() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let artifact_dir = dir.path().join("artifacts");
    let config_dir = dir.path().join("config");
    std::fs::create_dir_all(&artifact_dir).expect("create artifact directory");
    let master = "blackbox-master-passphrase-canary-001";
    let recovery = "blackbox-recovery-passphrase-canary-001";
    let input = framed_input(master, recovery);

    let child = InitChild::spawn(&artifact_dir, &config_dir, "default", input.as_bytes());
    let output = child.wait_with_output();
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout.clone()).expect("stdout utf8");
    assert_eq!(stdout.lines().count(), 1);
    assert!(stdout.contains("\"status\":\"completed\""));
    assert_stderr_empty(&output);
    assert_output_has_no_canaries(&output, &[master, recovery]);

    let mut leaks = Vec::new();
    scan_files(dir.path(), &[master, recovery], &mut leaks);
    assert!(leaks.is_empty(), "plaintext canary leaks: {leaks:?}");
    assert!(artifact_dir.join("kavrix.vault").is_file());
    assert!(artifact_dir.join("kavrix.key").is_file());
    assert!(artifact_dir.join("kavrix.recovery").is_file());
    assert!(config_dir.join("profiles.json").is_file());
}

#[test]
#[allow(clippy::too_many_lines)] // Ordered end-to-end recovery evidence keeps setup, reset, verification, and canary scans explicit.
fn public_auth_verify_and_recovery_reset_round_trip_without_secret_echo() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let artifact_dir = dir.path().join("artifacts");
    let config_dir = dir.path().join("config");
    std::fs::create_dir_all(&artifact_dir).expect("create artifact directory");
    let master = "blackbox-master-passphrase-canary-002";
    let recovery = "blackbox-recovery-passphrase-canary-002";
    let replacement = "new-master-passphrase-canary-002";
    let init = InitChild::spawn(
        &artifact_dir,
        &config_dir,
        "default",
        framed_input(master, recovery).as_bytes(),
    );
    let init_output = init.wait_with_output();
    assert!(
        init_output.status.success(),
        "init stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&init_output.stdout),
        String::from_utf8_lossy(&init_output.stderr)
    );

    let mut verify = Command::new(env!("CARGO_BIN_EXE_kavrix"))
        .args([
            "auth",
            "verify",
            "--json",
            "--passphrase-stdin",
            "--config-dir",
            config_dir.to_str().expect("utf8 config path"),
            "--profile",
            "default",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn auth verify");
    verify
        .stdin
        .as_ref()
        .expect("verify stdin")
        .write_all(format!("{master}\n").as_bytes())
        .expect("write verify frame");
    drop(verify.stdin.take());
    let verify_output = verify.wait_with_output().expect("wait for auth verify");
    assert!(
        verify_output.status.success(),
        "verify stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&verify_output.stdout),
        String::from_utf8_lossy(&verify_output.stderr)
    );
    assert_output_has_no_canaries(&verify_output, &[master, recovery]);

    let recovery_file = artifact_dir.join("kavrix.recovery");
    let mut reset = Command::new(env!("CARGO_BIN_EXE_kavrix"))
        .args([
            "auth",
            "recover",
            "--json",
            "--passphrase-stdin",
            "--config-dir",
            config_dir.to_str().expect("utf8 config path"),
            "--profile",
            "default",
            "--recovery-file",
            recovery_file.to_str().expect("utf8 recovery path"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn auth recover");
    reset
        .stdin
        .as_ref()
        .expect("recover stdin")
        .write_all(format!("{recovery}\n{replacement}\n{replacement}\n").as_bytes())
        .expect("write recovery frames");
    drop(reset.stdin.take());
    let reset_output = reset.wait_with_output().expect("wait for auth recover");
    assert!(
        reset_output.status.success(),
        "recover stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&reset_output.stdout),
        String::from_utf8_lossy(&reset_output.stderr)
    );
    let reset_stdout = String::from_utf8(reset_output.stdout.clone()).expect("recover stdout utf8");
    assert!(reset_stdout.contains("recovery-owner-key-rotation-not-database-root-rotation"));
    assert_output_has_no_canaries(&reset_output, &[master, recovery, replacement]);

    let mut verify_new = Command::new(env!("CARGO_BIN_EXE_kavrix"))
        .args([
            "auth",
            "verify",
            "--json",
            "--passphrase-stdin",
            "--config-dir",
            config_dir.to_str().expect("utf8 config path"),
            "--profile",
            "default",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn post-reset auth verify");
    verify_new
        .stdin
        .as_ref()
        .expect("post-reset stdin")
        .write_all(format!("{replacement}\n").as_bytes())
        .expect("write post-reset frame");
    drop(verify_new.stdin.take());
    let verify_new_output = verify_new
        .wait_with_output()
        .expect("wait for post-reset verify");
    assert!(
        verify_new_output.status.success(),
        "post-reset verify stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&verify_new_output.stdout),
        String::from_utf8_lossy(&verify_new_output.stderr)
    );
    assert_output_has_no_canaries(&verify_new_output, &[master, recovery, replacement]);

    let mut leaks = Vec::new();
    scan_files(dir.path(), &[master, recovery, replacement], &mut leaks);
    assert!(leaks.is_empty(), "plaintext canary leaks: {leaks:?}");
}

#[test]
fn hidden_frames_destroy_documents_exact_database_confirmations() {
    let output = Command::new(env!("CARGO_BIN_EXE_kavrix"))
        .args(["frames", "destroy"])
        .output()
        .expect("run kavrix frames destroy");
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("frames stdout utf8");
    assert!(stdout.contains("DESTROY <databaseId>"));
    assert!(stdout.contains("DELETE REVISION <revision>"));
    assert!(!stdout.contains("<vaultId>"));
}

#[test]
fn malformed_secret_frames_are_machine_errors_without_echoing_input() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let invalid_utf8 = vec![0xff, b'\n', b'\n', b'\n', b'\n'];
    let cases = [
        (
            "wrong-count",
            b"wrong-count-canary\n".to_vec(),
            b"wrong-count-canary".to_vec(),
        ),
        ("invalid-utf8", invalid_utf8, vec![0xff]),
        (
            "embedded-cr",
            b"embedded-cr-canary\rtext\n\n\n\n".to_vec(),
            b"embedded-cr-canary".to_vec(),
        ),
    ];

    for (name, input, canary) in cases {
        let artifact_dir = dir.path().join(name).join("artifacts");
        let config_dir = dir.path().join(name).join("config");
        std::fs::create_dir_all(&artifact_dir).expect("create artifact directory");
        let child = InitChild::spawn(&artifact_dir, &config_dir, "default", &input);
        let output = child.wait_with_output();
        assert_eq!(
            output.status.code(),
            Some(2),
            "{name} must be a usage error"
        );
        assert_stderr_empty(&output);
        let envelope = error_envelope(&output);
        assert_eq!(
            envelope
                .pointer("/error/code")
                .and_then(serde_json::Value::as_str),
            Some("USAGE_ERROR")
        );
        assert_eq!(
            envelope
                .pointer("/error/exitCode")
                .and_then(serde_json::Value::as_u64),
            Some(2)
        );
        assert!(
            !output
                .stdout
                .windows(canary.len())
                .any(|window| window == canary.as_slice()),
            "{name} stdout echoed malformed frame content"
        );
        assert!(
            !output
                .stderr
                .windows(canary.len())
                .any(|window| window == canary.as_slice()),
            "{name} stderr echoed malformed frame content"
        );
        assert!(!artifact_dir.join("kavrix.vault").exists());
        assert!(!artifact_dir.join("kavrix.key").exists());
        assert!(!artifact_dir.join("kavrix.recovery").exists());
        assert!(!config_dir.join("profiles.json").exists());
    }
}

#[test]
fn initialization_validation_error_is_machine_safe_and_does_not_echo_secrets() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let artifact_dir = dir.path().join("artifacts");
    let config_dir = dir.path().join("config");
    std::fs::create_dir_all(&artifact_dir).expect("create artifact directory");
    let master = "blackbox-master-passphrase-16-plus";
    let mismatch = "blackbox-master-mismatch-16-plus";
    let recovery = "blackbox-recovery-passphrase-16-plus";
    let input = format!("{master}\n{mismatch}\n{recovery}\n{recovery}\n");

    let child = InitChild::spawn(&artifact_dir, &config_dir, "default", input.as_bytes());
    let output = child.wait_with_output();
    assert_eq!(output.status.code(), Some(2));
    assert_stderr_empty(&output);
    let envelope = error_envelope(&output);
    assert_eq!(
        envelope
            .pointer("/error/code")
            .and_then(serde_json::Value::as_str),
        Some("USAGE_ERROR")
    );
    assert!(
        envelope
            .pointer("/error/message")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|message| message.contains("confirmation")),
        "validation message should identify the non-secret failure class"
    );
    assert_output_has_no_canaries(&output, &[master, mismatch, recovery]);
    assert!(!artifact_dir.join("kavrix.vault").exists());
    assert!(!artifact_dir.join("kavrix.key").exists());
    assert!(!artifact_dir.join("kavrix.recovery").exists());
    assert!(!config_dir.join("profiles.json").exists());
}

#[test]
fn equal_master_and_recovery_passphrases_fail_before_artifact_creation_without_echo() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let artifact_dir = dir.path().join("artifacts");
    let config_dir = dir.path().join("config");
    std::fs::create_dir_all(&artifact_dir).expect("create artifact directory");
    let shared = "blackbox-shared-passphrase-canary-16-plus";
    let input = framed_input(shared, shared);

    let child = InitChild::spawn(&artifact_dir, &config_dir, "default", input.as_bytes());
    let output = child.wait_with_output();
    assert_eq!(output.status.code(), Some(2));
    assert_stderr_empty(&output);
    let envelope = error_envelope(&output);
    assert_eq!(
        envelope
            .pointer("/error/code")
            .and_then(serde_json::Value::as_str),
        Some("USAGE_ERROR")
    );
    assert!(
        envelope
            .pointer("/error/message")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|message| message.contains("must differ")),
        "validation message should identify independent-passphrase failure"
    );
    assert_output_has_no_canaries(&output, &[shared]);
    assert!(!artifact_dir.join("kavrix.vault").exists());
    assert!(!artifact_dir.join("kavrix.key").exists());
    assert!(!artifact_dir.join("kavrix.recovery").exists());
    assert!(!config_dir.join("profiles.json").exists());
}

#[test]
fn concurrent_cli_initializations_allow_exactly_one_completion_and_duplicate_fails_closed() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let shared_config = dir.path().join("shared-config");
    let first_artifacts = dir.path().join("first-artifacts");
    let second_artifacts = dir.path().join("second-artifacts");
    std::fs::create_dir_all(&first_artifacts).expect("create first artifact directory");
    std::fs::create_dir_all(&second_artifacts).expect("create second artifact directory");
    let first_master = "blackbox-first-master-passphrase-16";
    let first_recovery = "blackbox-first-recovery-passphrase-16";
    let second_master = "blackbox-second-master-passphrase-16";
    let second_recovery = "blackbox-second-recovery-passphrase-16";
    let first_input = framed_input(first_master, first_recovery);
    let second_input = framed_input(second_master, second_recovery);

    let first = InitChild::spawn(
        &first_artifacts,
        &shared_config,
        "first",
        first_input.as_bytes(),
    );
    let second = InitChild::spawn(
        &second_artifacts,
        &shared_config,
        "second",
        second_input.as_bytes(),
    );
    let first_output = first.wait_with_output();
    let second_output = second.wait_with_output();
    let first_success = first_output.status.success();
    let second_success = second_output.status.success();
    assert!(
        first_success ^ second_success,
        "exactly one initialization must complete\nfirst stdout:\n{}\nfirst stderr:\n{}\nsecond stdout:\n{}\nsecond stderr:\n{}",
        String::from_utf8_lossy(&first_output.stdout),
        String::from_utf8_lossy(&first_output.stderr),
        String::from_utf8_lossy(&second_output.stdout),
        String::from_utf8_lossy(&second_output.stderr)
    );
    let failure = if first_success {
        &second_output
    } else {
        &first_output
    };
    assert_eq!(failure.status.code(), Some(14));
    assert_stderr_empty(failure);
    let envelope = error_envelope(failure);
    assert_eq!(
        envelope
            .pointer("/error/code")
            .and_then(serde_json::Value::as_str),
        Some("INVALID_CONFIGURATION")
    );

    let canaries = [first_master, first_recovery, second_master, second_recovery];
    assert_output_has_no_canaries(&first_output, &canaries);
    assert_output_has_no_canaries(&second_output, &canaries);
    let mut leaks = Vec::new();
    scan_files(dir.path(), &canaries, &mut leaks);
    assert!(leaks.is_empty(), "plaintext canary leaks: {leaks:?}");

    let completed_datafiles = [&first_artifacts, &second_artifacts]
        .iter()
        .filter(|artifact_dir| artifact_dir.join("kavrix.vault").is_file())
        .count();
    assert_eq!(completed_datafiles, 1);
    assert!(shared_config.join("profiles.json").is_file());

    // A later duplicate invocation reaches the existing-installation gate
    // before frame parsing; therefore even empty stdin produces the typed
    // configuration failure rather than a frame-count usage error.
    let duplicate_artifacts = dir.path().join("duplicate-artifacts");
    let duplicate = InitChild::spawn(&duplicate_artifacts, &shared_config, "duplicate", b"");
    let duplicate_output = duplicate.wait_with_output();
    assert_eq!(duplicate_output.status.code(), Some(14));
    assert_stderr_empty(&duplicate_output);
    let duplicate_envelope = error_envelope(&duplicate_output);
    assert_eq!(
        duplicate_envelope
            .pointer("/error/code")
            .and_then(serde_json::Value::as_str),
        Some("INVALID_CONFIGURATION")
    );
    assert!(
        duplicate_envelope
            .pointer("/error/message")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|message| message.contains("already configured"))
    );
}

#[cfg(unix)]
fn wait_for_path(path: &Path, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    path.exists()
}

#[cfg(unix)]
#[test]
fn sigint_during_noninteractive_initialization_uses_graceful_cancellation_checkpoint() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let artifact_dir = dir.path().join("artifacts");
    let config_dir = dir.path().join("config");
    std::fs::create_dir_all(&artifact_dir).expect("create artifact directory");
    let master = "blackbox-cancel-master-passphrase-16";
    let recovery = "blackbox-cancel-recovery-passphrase-16";
    let input = framed_input(master, recovery);
    let child = InitChild::spawn(&artifact_dir, &config_dir, "default", input.as_bytes());

    let initialization_started = wait_for_path(&config_dir, std::time::Duration::from_secs(3));
    if !initialization_started {
        let output = child.wait_with_output();
        panic!(
            "initialization did not reach protected-storage preparation\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let raw_pid = i32::try_from(child.id()).expect("child pid fits in pid_t");
    let pid = rustix::process::Pid::from_raw(raw_pid).expect("child pid is positive");
    let signal_result = rustix::process::kill_process(pid, rustix::process::Signal::INT);
    let output = child.wait_with_output();
    assert!(signal_result.is_ok(), "failed to signal child process");

    assert_eq!(
        output.status.code(),
        Some(17),
        "SIGINT must produce a graceful typed cancellation rather than signal death\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_stderr_empty(&output);
    let envelope = error_envelope(&output);
    assert_eq!(
        envelope
            .pointer("/error/code")
            .and_then(serde_json::Value::as_str),
        Some("CONFIRMATION_REQUIRED")
    );
    assert!(
        envelope
            .pointer("/error/message")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|message| message.contains("cancelled"))
    );
    assert_output_has_no_canaries(&output, &[master, recovery]);

    assert!(!artifact_dir.join("kavrix.vault").exists());
    assert!(!artifact_dir.join("kavrix.vault.lock").exists());
    assert!(!artifact_dir.join("kavrix.key").exists());
    assert!(!artifact_dir.join("kavrix.recovery").exists());
    assert!(!config_dir.join("profiles.json").exists());
    assert!(
        !config_dir
            .join("profiles.json.initialization.lock")
            .exists()
    );

    let mut leaks = Vec::new();
    scan_files(dir.path(), &[master, recovery], &mut leaks);
    assert!(leaks.is_empty(), "plaintext canary leaks: {leaks:?}");
}

#[cfg(unix)]
#[test]
fn sigkill_leaves_stale_initialization_lock_and_retry_reconciles_dead_owner() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let artifact_dir = dir.path().join("artifacts");
    let config_dir = dir.path().join("config");
    std::fs::create_dir_all(&artifact_dir).expect("create artifact directory");
    let first_master = "blackbox-kill-master-passphrase-16";
    let first_recovery = "blackbox-kill-recovery-passphrase-16";
    let input = framed_input(first_master, first_recovery);
    let child = InitChild::spawn(&artifact_dir, &config_dir, "default", input.as_bytes());
    let initialization_lock = config_dir.join("profiles.json.initialization.lock");

    let lock_created = wait_for_path(&initialization_lock, std::time::Duration::from_secs(3));
    if !lock_created {
        let output = child.wait_with_output();
        panic!(
            "initialization did not acquire the cross-process lock\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let raw_pid = i32::try_from(child.id()).expect("child pid fits in pid_t");
    let pid = rustix::process::Pid::from_raw(raw_pid).expect("child pid is positive");
    rustix::process::kill_process(pid, rustix::process::Signal::KILL)
        .expect("SIGKILL child process");
    let output = child.wait_with_output();
    assert_eq!(
        output.status.code(),
        None,
        "SIGKILL must terminate by signal"
    );
    assert!(
        initialization_lock.is_file(),
        "SIGKILL must leave the stale lock"
    );

    assert!(!artifact_dir.join("kavrix.vault").exists());
    assert!(!artifact_dir.join("kavrix.key").exists());
    assert!(!artifact_dir.join("kavrix.recovery").exists());
    assert!(!config_dir.join("profiles.json").exists());

    let second_master = "blackbox-retry-master-passphrase-16";
    let second_recovery = "blackbox-retry-recovery-passphrase-16";
    let retry_input = framed_input(second_master, second_recovery);
    let retry = InitChild::spawn(
        &artifact_dir,
        &config_dir,
        "default",
        retry_input.as_bytes(),
    );
    let retry_output = retry.wait_with_output();
    assert!(
        retry_output.status.success(),
        "dead-owner stale lock must be reconciled and initialization must complete\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&retry_output.stdout),
        String::from_utf8_lossy(&retry_output.stderr)
    );
    assert_stderr_empty(&retry_output);
    assert!(!initialization_lock.exists());
    assert!(artifact_dir.join("kavrix.vault").is_file());
    assert!(artifact_dir.join("kavrix.key").is_file());
    assert!(artifact_dir.join("kavrix.recovery").is_file());
    assert!(config_dir.join("profiles.json").is_file());

    let canaries = [first_master, first_recovery, second_master, second_recovery];
    assert_output_has_no_canaries(&output, &canaries);
    assert_output_has_no_canaries(&retry_output, &canaries);
    let mut leaks = Vec::new();
    scan_files(dir.path(), &canaries, &mut leaks);
    assert!(leaks.is_empty(), "plaintext canary leaks: {leaks:?}");
}

/// Runs one kavrix invocation with the given protected stdin frames and
/// captures output. Frames are newline-delimited; the passphrase frame always
/// comes first for credential-engine commands.
fn run_with_frames(args: &[&str], frames: &[u8]) -> Output {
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
        .write_all(frames)
        .expect("write protected stdin frames");
    drop(child.stdin.take());
    child.wait_with_output().expect("wait for kavrix")
}

const ADAPTER_MASTER: &str = "blackbox-adapter-master-passphrase-16";
const ADAPTER_RECOVERY: &str = "blackbox-adapter-recovery-passphrase-16";

/// Initializes a synthetic vault and returns the config directory path used
/// for profile routing in subsequent commands.
fn init_adapter_vault(dir: &TestDir) -> PathBuf {
    let artifact_dir = dir.path().join("artifacts");
    std::fs::create_dir_all(&artifact_dir).expect("create artifact dir");
    let config_dir = dir.path().join("config");
    let input = framed_input(ADAPTER_MASTER, ADAPTER_RECOVERY);
    let output = InitChild::spawn(&artifact_dir, &config_dir, "default", input.as_bytes())
        .wait_with_output();
    assert!(
        output.status.success(),
        "vault initialization must succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    config_dir
}

fn config_arg(config_dir: &Path) -> String {
    config_dir.to_str().expect("utf8 config path").to_owned()
}

fn run_with_owned_frames(args: &[String], frames: &[u8]) -> Output {
    let borrowed = args.iter().map(String::as_str).collect::<Vec<_>>();
    run_with_frames(&borrowed, frames)
}

fn frames_for(passphrase: &str, command_frames: &[&str]) -> Vec<u8> {
    let mut frames = format!("{passphrase}\n");
    for frame in command_frames {
        frames.push_str(frame);
        frames.push('\n');
    }
    frames.into_bytes()
}

#[test]
#[allow(clippy::too_many_lines)] // Destruction evidence requires ordered setup, refusal, execution, and artifact assertions.
fn hidden_destroy_removes_file_backed_database_and_only_validated_artifacts() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let config_dir = init_adapter_vault(&dir);
    let artifact_dir = dir.path().join("artifacts");
    let original_recovery = artifact_dir.join("kavrix.recovery");
    let custom_recovery = artifact_dir.join("custom-recovery-copy");
    std::fs::rename(&original_recovery, &custom_recovery).expect("rename recovery artifact");
    std::fs::rename(
        artifact_dir.join("kavrix.recovery.database-anchor"),
        artifact_dir.join("custom-recovery-copy.database-anchor"),
    )
    .expect("rename recovery anchor artifact");

    let config = config_arg(&config_dir);
    let verify = run_with_frames(
        &[
            "auth",
            "verify",
            "--json",
            "--passphrase-stdin",
            "--config-dir",
            &config,
            "--profile",
            "default",
        ],
        format!("{ADAPTER_MASTER}\n").as_bytes(),
    );
    assert!(
        verify.status.success(),
        "verify stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_json: serde_json::Value =
        serde_json::from_slice(&verify.stdout).expect("verify JSON output");
    let database_id = verify_json["databaseId"]
        .as_str()
        .expect("database id in verify output")
        .to_owned();
    let revision = verify_json["databaseRevision"]
        .as_u64()
        .expect("database revision in verify output");
    let database_confirmation = format!("DESTROY {database_id}");
    let revision_confirmation = format!("DELETE REVISION {revision}");

    let destroy_args = |extra_artifact: Option<&str>| {
        let mut args = vec![
            "destroy".to_owned(),
            "--json".to_owned(),
            "--passphrase-stdin".to_owned(),
            "--confirmation-stdin".to_owned(),
            "--config-dir".to_owned(),
            config.clone(),
            "--profile".to_owned(),
            "default".to_owned(),
        ];
        if let Some(artifact) = extra_artifact {
            args.push("--artifact".to_owned());
            args.push(artifact.to_owned());
        }
        args
    };
    let correct_frames = frames_for(
        ADAPTER_MASTER,
        &[&database_confirmation, &revision_confirmation],
    );

    // A custom recovery kit in an undiscoverable location is a hard precondition:
    // the command must not delete the database while complete artifact scope is unknown.
    let missing_artifact = run_with_owned_frames(&destroy_args(None), &correct_frames);
    assert!(
        !missing_artifact.status.success(),
        "destruction without the custom recovery artifact must fail"
    );
    assert!(artifact_dir.join("kavrix.vault").is_file());
    assert!(artifact_dir.join("kavrix.key").is_file());
    assert!(custom_recovery.is_file());

    let custom_recovery_text = custom_recovery
        .to_str()
        .expect("utf8 recovery path")
        .to_owned();
    let arbitrary = artifact_dir.join("not-a-kavrix-artifact");
    std::fs::write(&arbitrary, b"synthetic user content that must survive\n")
        .expect("write arbitrary protected file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&arbitrary, std::fs::Permissions::from_mode(0o600))
            .expect("chmod arbitrary artifact");
    }
    let arbitrary_text = arbitrary.to_str().expect("utf8 arbitrary path").to_owned();
    let mut foreign_scope_args = destroy_args(Some(&custom_recovery_text));
    foreign_scope_args.push("--artifact".to_owned());
    foreign_scope_args.push(arbitrary_text);
    let foreign_scope = run_with_owned_frames(&foreign_scope_args, &correct_frames);
    assert!(
        !foreign_scope.status.success(),
        "an arbitrary artifact must reject the entire destruction scope"
    );
    assert!(arbitrary.is_file());
    assert!(artifact_dir.join("kavrix.vault").is_file());
    assert!(custom_recovery.is_file());

    let wrong_confirmation = frames_for(
        ADAPTER_MASTER,
        &["DESTROY wrong-database", &revision_confirmation],
    );
    let refused = run_with_owned_frames(
        &destroy_args(Some(&custom_recovery_text)),
        &wrong_confirmation,
    );
    assert!(
        !refused.status.success(),
        "wrong exact destruction confirmation must fail"
    );
    assert!(artifact_dir.join("kavrix.vault").is_file());
    assert!(artifact_dir.join("kavrix.key").is_file());
    assert!(custom_recovery.is_file());

    let destroyed =
        run_with_owned_frames(&destroy_args(Some(&custom_recovery_text)), &correct_frames);
    assert!(
        destroyed.status.success(),
        "destroy stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&destroyed.stdout),
        String::from_utf8_lossy(&destroyed.stderr)
    );
    let receipt: serde_json::Value =
        serde_json::from_slice(&destroyed.stdout).expect("destroy JSON receipt");
    assert_eq!(receipt["complete"].as_bool(), Some(true));
    assert_eq!(receipt["databaseId"].as_str(), Some(database_id.as_str()));
    assert_eq!(receipt["databaseRevision"].as_u64(), Some(revision));
    assert_eq!(receipt["profileRemoved"].as_bool(), Some(true));
    assert_eq!(receipt["registryRemoved"].as_bool(), Some(true));

    for path in [
        artifact_dir.join("kavrix.vault"),
        artifact_dir.join("kavrix.key"),
        artifact_dir.join("kavrix.key.database-anchor"),
        custom_recovery.clone(),
        artifact_dir.join("custom-recovery-copy.database-anchor"),
        config_dir.join("profiles.json"),
    ] {
        assert!(!path.exists(), "{} must be destroyed", path.display());
    }
    assert!(!config_dir.exists());
    assert_output_has_no_canaries(&destroyed, &[ADAPTER_MASTER, ADAPTER_RECOVERY]);
    let mut leaks = Vec::new();
    scan_files(dir.path(), &[ADAPTER_MASTER, ADAPTER_RECOVERY], &mut leaks);
    assert!(leaks.is_empty(), "plaintext canary leaks: {leaks:?}");
}

#[test]
fn hidden_destroy_discovers_default_recovery_artifact() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let config_dir = init_adapter_vault(&dir);
    let artifact_dir = dir.path().join("artifacts");
    let config = config_arg(&config_dir);
    let verify = run_with_frames(
        &[
            "auth",
            "verify",
            "--json",
            "--passphrase-stdin",
            "--config-dir",
            &config,
            "--profile",
            "default",
        ],
        format!("{ADAPTER_MASTER}\n").as_bytes(),
    );
    assert!(verify.status.success());
    let verify_json: serde_json::Value =
        serde_json::from_slice(&verify.stdout).expect("verify JSON output");
    let database_id = verify_json["databaseId"].as_str().expect("database id");
    let revision = verify_json["databaseRevision"]
        .as_u64()
        .expect("database revision");
    let database_confirmation = format!("DESTROY {database_id}");
    let revision_confirmation = format!("DELETE REVISION {revision}");
    let output = run_with_frames(
        &[
            "destroy",
            "--json",
            "--passphrase-stdin",
            "--confirmation-stdin",
            "--config-dir",
            &config,
            "--profile",
            "default",
        ],
        &frames_for(
            ADAPTER_MASTER,
            &[&database_confirmation, &revision_confirmation],
        ),
    );
    assert!(
        output.status.success(),
        "destroy stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let receipt: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("destroy JSON receipt");
    assert_eq!(receipt["complete"].as_bool(), Some(true));
    assert!(!artifact_dir.join("kavrix.vault").exists());
    assert!(!artifact_dir.join("kavrix.key").exists());
    assert!(!artifact_dir.join("kavrix.recovery").exists());
    assert!(
        !artifact_dir
            .join("kavrix.recovery.database-anchor")
            .exists()
    );
    assert!(!config_dir.join("profiles.json").exists());
}

#[test]
#[allow(clippy::too_many_lines)] // End-to-end black-box regression requires ordered setup, invocation, and secret-scan assertions.
fn credential_adapters_map_inputs_without_clap_panics() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let config_dir = init_adapter_vault(&dir);
    let config = config_arg(&config_dir);
    let pass = ADAPTER_MASTER;

    // Legacy flat `add` route: the unlock adapter must not panic when
    // value-shaped routing overrides exist in the clap definition.
    let add = run_with_frames(
        &[
            "add",
            "flatcred",
            "--passphrase-stdin",
            "--value-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(pass, &["synthetic-secret-value"]),
    );
    assert!(
        add.status.success(),
        "legacy add must succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&add.stdout),
        String::from_utf8_lossy(&add.stderr)
    );
    let add_stderr = String::from_utf8_lossy(&add.stderr);
    assert!(
        !add_stderr.contains("panicked"),
        "legacy add must not panic: {add_stderr}"
    );
    // Legacy flat `ls` route lists the credential.
    let list = run_with_frames(
        &["ls", "--passphrase-stdin", "--config-dir", &config],
        &frames_for(pass, &[]),
    );
    assert!(
        list.status.success(),
        "legacy ls must succeed\nstderr:\n{}",
        String::from_utf8_lossy(&list.stderr)
    );
    assert!(String::from_utf8_lossy(&list.stdout).contains("flatcred"));

    // `credential field edit --values-stdin` regression: the boolean flag
    // must not be read as a string value (clap downcast panic).
    let edit = run_with_frames(
        &[
            "credential",
            "field",
            "edit",
            "flatcred",
            "value",
            "--values-stdin",
            "--passphrase-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(pass, &["{\"value\":\"updated-synthetic-value\"}"]),
    );
    assert!(
        edit.status.success(),
        "field edit with --values-stdin must succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&edit.stdout),
        String::from_utf8_lossy(&edit.stderr)
    );
    assert!(!String::from_utf8_lossy(&edit.stderr).contains("panicked"));

    // Mixed secret-input/clear actions fail closed with a usage error before
    // any frame is consumed.
    let mixed = run_with_frames(
        &[
            "credential",
            "field",
            "edit",
            "flatcred",
            "value",
            "--values-stdin",
            "--clear",
            "--passphrase-stdin",
            "--config-dir",
            &config,
        ],
        &frames_for(pass, &[]),
    );
    assert_eq!(
        mixed.status.code(),
        Some(2),
        "mixed input actions must be a usage error\nstderr:\n{}",
        String::from_utf8_lossy(&mixed.stderr)
    );
    let mixed_create = run_with_frames(
        &[
            "add",
            "mixedcred",
            "--value-stdin",
            "--values-stdin",
            "--passphrase-stdin",
            "--config-dir",
            &config,
        ],
        &frames_for(pass, &[]),
    );
    assert_eq!(
        mixed_create.status.code(),
        Some(2),
        "mixed create input channels must be a usage error\nstderr:\n{}",
        String::from_utf8_lossy(&mixed_create.stderr)
    );

    let canaries = [pass, ADAPTER_RECOVERY, "synthetic-secret-value"];
    for output in [&add, &list, &edit] {
        assert_output_has_no_canaries(output, &canaries);
    }
}

#[test]
#[allow(clippy::too_many_lines)] // End-to-end black-box regression requires ordered setup, invocation, and secret-scan assertions.
fn credential_adapter_flags_are_wired_to_the_service() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let config_dir = init_adapter_vault(&dir);
    let config = config_arg(&config_dir);
    let pass = ADAPTER_MASTER;

    let add = run_with_frames(
        &[
            "add",
            "flatcred",
            "--passphrase-stdin",
            "--value-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(pass, &["synthetic-secret-value"]),
    );
    assert!(
        add.status.success(),
        "legacy add must succeed\nstderr:\n{}",
        String::from_utf8_lossy(&add.stderr)
    );
    let add_json: serde_json::Value =
        serde_json::from_slice(&add.stdout).expect("add emits json receipt");
    let item_id = add_json["id"].as_str().expect("receipt id").to_owned();

    // `credential create --tag` is repeatable.
    let tagged = run_with_frames(
        &[
            "credential",
            "create",
            "--name",
            "taggedcred",
            "--tag",
            "one",
            "--tag",
            "two",
            "--passphrase-stdin",
            "--value-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(pass, &["synthetic-tagged-value"]),
    );
    assert!(
        tagged.status.success(),
        "repeatable --tag must be accepted\nstderr:\n{}",
        String::from_utf8_lossy(&tagged.stderr)
    );

    // `credential show --id` must not require the positional name.
    let show = run_with_frames(
        &[
            "credential",
            "show",
            "--id",
            &item_id,
            "--passphrase-stdin",
            "--config-dir",
            &config,
        ],
        &frames_for(pass, &[]),
    );
    assert!(
        show.status.success(),
        "show --id without a positional name must succeed\nstderr:\n{}",
        String::from_utf8_lossy(&show.stderr)
    );
    assert!(String::from_utf8_lossy(&show.stdout).contains("flatcred"));

    // `credential list --template` wires the filter through to the service.
    let filtered = run_with_frames(
        &[
            "credential",
            "list",
            "--template",
            "login",
            "--passphrase-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(pass, &[]),
    );
    assert!(
        filtered.status.success(),
        "template-filtered list must succeed\nstderr:\n{}",
        String::from_utf8_lossy(&filtered.stderr)
    );
    let filtered_json: serde_json::Value =
        serde_json::from_slice(&filtered.stdout).expect("list emits json");
    assert_eq!(
        filtered_json["total"].as_u64(),
        Some(0),
        "no login-template credentials exist, so the filter must yield an empty page"
    );

    // `--clear-description` is declared and wired through the edit adapter.
    let cleared = run_with_frames(
        &[
            "edit",
            "flatcred",
            "--clear-description",
            "--passphrase-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(pass, &[]),
    );
    assert!(
        cleared.status.success(),
        "edit --clear-description must succeed\nstderr:\n{}",
        String::from_utf8_lossy(&cleared.stderr)
    );

    // Mutually exclusive description set/clear is a usage error.
    let conflicting = run_with_frames(
        &[
            "edit",
            "flatcred",
            "--description",
            "x",
            "--clear-description",
            "--passphrase-stdin",
            "--config-dir",
            &config,
        ],
        &frames_for(pass, &[]),
    );
    assert_eq!(conflicting.status.code(), Some(2));

    let canaries = [pass, ADAPTER_RECOVERY, "synthetic-secret-value"];
    for output in [&add, &tagged, &show] {
        assert_output_has_no_canaries(output, &canaries);
    }
}

#[test]
#[allow(clippy::too_many_lines)] // End-to-end black-box regression requires ordered setup, invocation, and secret-scan assertions.
fn destructive_commands_enforce_explicit_confirmation() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let config_dir = init_adapter_vault(&dir);
    let config = config_arg(&config_dir);
    let pass = ADAPTER_MASTER;

    let create = run_with_frames(
        &[
            "credential",
            "create",
            "--name",
            "doomed",
            "--passphrase-stdin",
            "--value-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(pass, &["synthetic-doomed-value"]),
    );
    assert!(
        create.status.success(),
        "create must succeed\nstderr:\n{}",
        String::from_utf8_lossy(&create.stderr)
    );

    // Legacy `item remove` without a confirmation flag fails closed with the
    // confirmation-required exit code before any unlock or resolution.
    let unconfirmed = run_with_frames(
        &[
            "item",
            "remove",
            "doomed",
            "--context",
            "ctx",
            "--service",
            "generic-secret",
            "--passphrase-stdin",
            "--config-dir",
            &config,
        ],
        &frames_for(pass, &[]),
    );
    assert_eq!(
        unconfirmed.status.code(),
        Some(17),
        "non-interactive removal without confirmation must exit 17\nstderr:\n{}",
        String::from_utf8_lossy(&unconfirmed.stderr)
    );

    // The legacy `item remove` adapter now accepts the explicit confirmation
    // flag instead of rejecting it at the clap layer.
    let confirmed = run_with_frames(
        &[
            "item",
            "remove",
            "doomed",
            "--context",
            "ctx",
            "--service",
            "generic-secret",
            "--passphrase-stdin",
            "--yes",
            "--config-dir",
            &config,
        ],
        &frames_for(pass, &[]),
    );
    assert!(
        !String::from_utf8_lossy(&confirmed.stderr).contains("unexpected argument"),
        "--yes must be accepted by the item remove adapter\nstderr:\n{}",
        String::from_utf8_lossy(&confirmed.stderr)
    );
    assert_ne!(
        confirmed.status.code(),
        Some(17),
        "explicit --yes must pass the confirmation gate"
    );

    // Legacy `field remove` behaves the same way.
    let field_unconfirmed = run_with_frames(
        &[
            "field",
            "remove",
            "value",
            "--context",
            "ctx",
            "--service",
            "generic-secret",
            "--item",
            "doomed",
            "--passphrase-stdin",
            "--config-dir",
            &config,
        ],
        &frames_for(pass, &[]),
    );
    assert_eq!(
        field_unconfirmed.status.code(),
        Some(17),
        "field removal without confirmation must exit 17\nstderr:\n{}",
        String::from_utf8_lossy(&field_unconfirmed.stderr)
    );
    let field_confirmed = run_with_frames(
        &[
            "field",
            "remove",
            "value",
            "--context",
            "ctx",
            "--service",
            "generic-secret",
            "--item",
            "doomed",
            "--passphrase-stdin",
            "--yes",
            "--config-dir",
            &config,
        ],
        &frames_for(pass, &[]),
    );
    assert!(
        !String::from_utf8_lossy(&field_confirmed.stderr).contains("unexpected argument"),
        "--yes must be accepted by the field remove adapter\nstderr:\n{}",
        String::from_utf8_lossy(&field_confirmed.stderr)
    );

    // Full success path through the shared removal logic: the credential
    // remove adapter confirms non-interactively with --yes and removes the
    // credential.
    let removed = run_with_frames(
        &[
            "credential",
            "remove",
            "doomed",
            "--yes",
            "--passphrase-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(pass, &[]),
    );
    assert!(
        removed.status.success(),
        "confirmed credential removal must succeed\nstderr:\n{}",
        String::from_utf8_lossy(&removed.stderr)
    );
    let after = run_with_frames(
        &["ls", "--passphrase-stdin", "--config-dir", &config],
        &frames_for(pass, &[]),
    );
    assert!(
        !String::from_utf8_lossy(&after.stdout).contains("doomed"),
        "removed credential must no longer be listed"
    );
}

#[test]
fn frames_output_documents_passphrase_first_for_engine_routes() {
    for route in [
        "add",
        "credential create",
        "credential field edit",
        "field set",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_kavrix"))
            .args(["frames", route])
            .output()
            .expect("run kavrix frames");
        assert!(
            output.status.success(),
            "frames {route} must succeed\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8_lossy(&output.stdout);
        let line = text
            .lines()
            .find(|line| line.contains("passphrase"))
            .unwrap_or_else(|| panic!("frames {route} must mention the passphrase frame"));
        let passphrase_at = line.find("passphrase").expect("passphrase present");
        if let Some(mongo_at) = line.find("mongodb") {
            assert!(
                passphrase_at < mongo_at,
                "passphrase frame must precede the mongodb frame for `{route}`: {line}"
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)] // End-to-end black-box regression requires ordered setup, invocation, and secret-scan assertions.
fn credential_field_edit_label_relabels_custom_fields_and_fails_closed() {
    let _serial = blackbox_serial();
    let dir = TestDir::new();
    let config_dir = init_adapter_vault(&dir);
    let config = config_arg(&config_dir);
    let pass = ADAPTER_MASTER;
    let value_canary = "synthetic-field-value-canary-001";
    let login_password_canary = "synthetic-login-password-canary-001";

    // A login-template credential supplies template-owned fields whose labels
    // the relabel operation must reject.
    let create = run_with_frames(
        &[
            "credential",
            "create",
            "--name",
            "logincred",
            "--template",
            "login",
            "--values-stdin",
            "--passphrase-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(
            pass,
            &[&format!(
                r#"{{"username":"synthetic-user","password":"{login_password_canary}"}}"#
            )],
        ),
    );
    assert!(
        create.status.success(),
        "login-template credential create must succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&create.stdout),
        String::from_utf8_lossy(&create.stderr)
    );

    // An inline custom field carrying a secret-bearing value.
    let add_field = run_with_frames(
        &[
            "credential",
            "field",
            "add",
            "logincred",
            "--key",
            "notes",
            "--label",
            "Notes",
            "--type",
            "text",
            "--value-stdin",
            "--passphrase-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(pass, &[value_canary]),
    );
    assert!(
        add_field.status.success(),
        "custom field add must succeed\nstderr:\n{}",
        String::from_utf8_lossy(&add_field.stderr)
    );

    // `--label` alone performs the relabel; no command value frame is required.
    let relabel = run_with_frames(
        &[
            "credential",
            "field",
            "edit",
            "logincred",
            "notes",
            "--label",
            "Renamed notes",
            "--passphrase-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(pass, &[]),
    );
    assert!(
        relabel.status.success(),
        "custom field relabel must succeed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&relabel.stdout),
        String::from_utf8_lossy(&relabel.stderr)
    );

    // The stable key and stored value survive the relabel; only the label changed.
    let get = run_with_frames(
        &[
            "credential",
            "field",
            "get",
            "logincred",
            "notes",
            "--passphrase-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(pass, &[]),
    );
    assert!(
        get.status.success(),
        "field get must succeed\nstderr:\n{}",
        String::from_utf8_lossy(&get.stderr)
    );
    let get_json: serde_json::Value =
        serde_json::from_slice(&get.stdout).expect("field get emits json");
    assert_eq!(get_json["key"].as_str(), Some("notes"));
    assert_eq!(get_json["label"].as_str(), Some("Renamed notes"));
    assert_eq!(get_json["value"]["state"].as_str(), Some("present"));

    // Template-owned field labels are immutable: the service reports the typed
    // unsupported outcome as a nonzero exit.
    let template_relabel = run_with_frames(
        &[
            "credential",
            "field",
            "edit",
            "logincred",
            "username",
            "--label",
            "Hijacked label",
            "--passphrase-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(pass, &[]),
    );
    assert_eq!(
        template_relabel.status.code(),
        Some(1),
        "template field relabel must fail with the typed unsupported outcome\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&template_relabel.stdout),
        String::from_utf8_lossy(&template_relabel.stderr)
    );
    let template_envelope = error_envelope(&template_relabel);
    assert_eq!(
        template_envelope
            .pointer("/error/code")
            .and_then(serde_json::Value::as_str),
        Some("UNCLASSIFIED_FAILURE")
    );

    // `--label` mixed with a value-update flag is a usage failure (exit 2)
    // raised before any protected command frame is consumed; the supplied
    // secret frame is never echoed.
    let mixed = run_with_frames(
        &[
            "credential",
            "field",
            "edit",
            "logincred",
            "notes",
            "--label",
            "Conflicting label",
            "--value-stdin",
            "--passphrase-stdin",
            "--config-dir",
            &config,
            "--json",
        ],
        &frames_for(pass, &[value_canary]),
    );
    assert_eq!(
        mixed.status.code(),
        Some(2),
        "mixed label+value input must be a usage error\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&mixed.stdout),
        String::from_utf8_lossy(&mixed.stderr)
    );
    let mixed_envelope = error_envelope(&mixed);
    assert_eq!(
        mixed_envelope
            .pointer("/error/code")
            .and_then(serde_json::Value::as_str),
        Some("USAGE_ERROR")
    );

    // The legacy `field set` alias shares the same handler and enforces the
    // same mutual exclusion before frame consumption.
    let legacy_mixed = run_with_frames(
        &[
            "field",
            "set",
            "notes",
            "--context",
            "ctx",
            "--service",
            "generic-secret",
            "--item",
            "logincred",
            "--type",
            "text",
            "--label",
            "Conflicting label",
            "--clear",
            "--passphrase-stdin",
            "--config-dir",
            &config,
        ],
        &frames_for(pass, &[]),
    );
    assert_eq!(
        legacy_mixed.status.code(),
        Some(2),
        "legacy field set must reject mixed label+clear usage\nstderr:\n{}",
        String::from_utf8_lossy(&legacy_mixed.stderr)
    );

    let canaries = [pass, ADAPTER_RECOVERY, value_canary, login_password_canary];
    for output in [
        &create,
        &add_field,
        &relabel,
        &get,
        &template_relabel,
        &mixed,
        &legacy_mixed,
    ] {
        assert_output_has_no_canaries(output, &canaries);
    }
}
