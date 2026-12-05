//! Managed shell-free execution over authorized project environments.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome, FeatureService};
use crate::core::errors::{AppError, ErrorCode};
use crate::modules::activity::UsageService;
use crate::modules::activity::model::{ExecutionCredentialReference, ExecutionRecord};
use crate::modules::credential::domain::CredentialError;
use crate::modules::environment::EnvironmentService;
use crate::modules::execution::process::{
    ProcessExit, ProcessInvocation, ProcessRunner, ProcessSpawn, ProcessSpawnFailure,
    SecretEnvironment, base_environment,
};
use crate::modules::project::ProjectService;
use crate::security::secrets::SecretBytes;
use crate::shared::identifiers::prefixed_uuid4_from_bytes;
use crate::shared::time::format_canonical_timestamp;

const MAX_CAPTURE_BYTES: usize = 64 * 1024;
const MAX_ENVIRONMENTS: usize = 8;
const MAX_ARGS: usize = 128;

#[derive(Debug, Clone)]
pub(crate) struct ManagedRunRequest {
    pub vault_id: Option<String>,
    pub project: String,
    pub environments: Vec<String>,
    pub executable: String,
    pub arguments: Vec<String>,
    pub working_directory: Option<PathBuf>,
    pub confirmed: bool,
    pub timeout_ms: Option<u64>,
    pub capture_output: bool,
    pub request_source: String,
    pub agent_id: Option<String>,
}

#[derive(Debug)]
pub(crate) struct ManagedRunResult {
    pub execution_id: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub stdout: Option<Zeroizing<Vec<u8>>>,
    pub stderr: Option<Zeroizing<Vec<u8>>>,
    pub timed_out: bool,
    pub output_limit: bool,
    pub duration_ms: u64,
}

/// Secret-free execution plan projection shared by `--dry-run` and future
/// interfaces. It contains identities, counts, and source kinds only; resolved
/// values never leave the resolver that produced them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManagedRunPreview {
    pub vault_id: String,
    pub project_id: String,
    pub project_name: String,
    pub environment_ids: Vec<String>,
    pub environment_names: Vec<String>,
    pub environment_revisions: Vec<u64>,
    pub executable: String,
    pub resolved_executable: Option<String>,
    pub arguments: Vec<String>,
    pub working_directory: String,
    pub authorized_variable_count: usize,
    pub delivered_variable_count: usize,
    pub source_kinds: Vec<(String, usize)>,
    pub sensitive_variable_count: usize,
    pub credential_reference_count: usize,
}

/// One resolved variable owned by the execution module. The environment
/// service's resolved type is deliberately not re-exported, so this module
/// maps it into a locally owned zeroizing representation.
struct PlannedVariable {
    name: String,
    value: Zeroizing<String>,
    sensitive: bool,
    environment_id: String,
    credential_id: Option<String>,
    credential_revision: Option<u64>,
    field_key: Option<String>,
}

impl PlannedVariable {
    fn source_kind(&self) -> &'static str {
        if self.credential_id.is_some() {
            "credentialReference"
        } else {
            "direct"
        }
    }
}

/// One authorized execution plan produced by the single resolver path shared
/// by managed execution and secret-free preview.
struct ExecutionPlan {
    vault_id: String,
    project_id: String,
    project_name: String,
    environment_ids: Vec<String>,
    environment_names: Vec<String>,
    environment_revisions: Vec<u64>,
    credential_references: Vec<ExecutionCredentialReference>,
    variables: Vec<PlannedVariable>,
    working_directory: PathBuf,
}

pub(crate) struct ExecutionService {
    projects: Arc<ProjectService>,
    environments: Arc<EnvironmentService>,
    usage: Arc<UsageService>,
    process: Arc<dyn ProcessRunner>,
}

fn now_timestamp() -> Result<String, CredentialError> {
    format_canonical_timestamp(std::time::SystemTime::now()).ok_or(CredentialError::Internal)
}

fn opaque_id(prefix: &str) -> Result<String, CredentialError> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| CredentialError::Crypto)?;
    Ok(prefixed_uuid4_from_bytes(prefix, &bytes))
}

fn validate_invocation(request: &ManagedRunRequest) -> Result<(), CredentialError> {
    if request.agent_id.is_some() {
        return Err(CredentialError::Unsupported);
    }
    if request.environments.is_empty() || request.environments.len() > MAX_ENVIRONMENTS {
        return Err(CredentialError::Validation(
            "one to eight environments may be selected".into(),
        ));
    }
    if request.executable.is_empty()
        || request.executable.len() > 4096
        || request.executable.chars().any(char::is_control)
    {
        return Err(CredentialError::Validation(
            "executable is outside bounds".into(),
        ));
    }
    if cfg!(windows)
        && Path::new(&request.executable)
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| {
                extension.eq_ignore_ascii_case("cmd") || extension.eq_ignore_ascii_case("bat")
            })
    {
        return Err(CredentialError::Validation(
            "Windows command scripts cannot be spawned shell-free".into(),
        ));
    }
    if request.arguments.len() > MAX_ARGS
        || request
            .arguments
            .iter()
            .any(|arg| arg.len() > 4096 || arg.chars().any(char::is_control))
    {
        return Err(CredentialError::Validation(
            "child arguments are outside bounds".into(),
        ));
    }
    Ok(())
}

/// Resolves an executable name against a PATH value without spawning it.
/// Explicit paths (absolute or containing a separator) are checked directly.
fn resolve_executable(executable: &str, path_value: Option<&str>) -> Option<PathBuf> {
    fn usable_file(path: &Path) -> Option<PathBuf> {
        let metadata = std::fs::metadata(path).ok()?;
        if !metadata.is_file() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if metadata.permissions().mode() & 0o111 == 0 {
                return None;
            }
        }
        Some(path.to_path_buf())
    }
    let direct = Path::new(executable);
    if direct.is_absolute() || direct.components().count() > 1 {
        return usable_file(direct);
    }
    let path_value = path_value.unwrap_or_default();
    for directory in std::env::split_paths(path_value) {
        let candidate = directory.join(executable);
        if let Some(found) = usable_file(&candidate) {
            return Some(found);
        }
        #[cfg(windows)]
        if let Some(found) = usable_file(&candidate.with_extension("exe")) {
            return Some(found);
        }
    }
    None
}

fn redact_bytes(input: &[u8], secrets: &[Zeroizing<String>]) -> Zeroizing<Vec<u8>> {
    let mut output = input.to_vec();
    for secret in secrets {
        let needle = secret.as_bytes();
        if needle.is_empty() {
            continue;
        }
        let mut next = Vec::with_capacity(output.len());
        let mut cursor = 0usize;
        while cursor < output.len() {
            if output[cursor..].starts_with(needle) {
                next.extend_from_slice(b"[REDACTED]");
                cursor += needle.len();
            } else {
                next.push(output[cursor]);
                cursor += 1;
            }
        }
        output = next;
    }
    Zeroizing::new(output)
}

struct CaptureState {
    bytes: Vec<u8>,
    limit_exceeded: bool,
}

fn spawn_capture(
    mut reader: impl Read + Send + 'static,
    limit_flag: Arc<AtomicBool>,
) -> std::thread::JoinHandle<CaptureState> {
    std::thread::spawn(move || {
        let mut state = CaptureState {
            bytes: Vec::new(),
            limit_exceeded: false,
        };
        let mut buffer = [0u8; 8192];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    let remaining = MAX_CAPTURE_BYTES.saturating_sub(state.bytes.len());
                    if count > remaining {
                        state.limit_exceeded = true;
                        limit_flag.store(true, Ordering::Relaxed);
                    }
                    state
                        .bytes
                        .extend_from_slice(&buffer[..count.min(remaining)]);
                }
            }
        }
        state
    })
}

fn update_record_status(
    usage: &UsageService,
    vault_id: Option<&str>,
    execution_id: &str,
    mutate: impl FnOnce(&mut ExecutionRecord),
) {
    if let Ok(mut record) = usage.read_execution_record(vault_id, execution_id) {
        mutate(&mut record);
        record.revision = record.revision.saturating_add(1);
        let _ = usage.upsert_execution(vault_id, record);
    }
}

impl ExecutionService {
    pub(crate) fn new(
        projects: Arc<ProjectService>,
        environments: Arc<EnvironmentService>,
        usage: Arc<UsageService>,
        process: Arc<dyn ProcessRunner>,
    ) -> Self {
        Self {
            projects,
            environments,
            usage,
            process,
        }
    }

    /// Authorizes one managed invocation and returns its resolved plan. Both
    /// real execution and secret-free preview use this single resolver path so
    /// a dry run cannot disagree with an actual run about authorization,
    /// duplicate effective names, or argument safety.
    fn plan(&self, request: &ManagedRunRequest) -> Result<ExecutionPlan, CredentialError> {
        validate_invocation(request)?;
        let project = self
            .projects
            .get(request.vault_id.as_deref(), &request.project)?;
        let variables = self
            .environments
            .resolve_authorized(
                request.vault_id.as_deref(),
                &request.project,
                &request.environments,
                request.confirmed,
            )?
            .into_iter()
            .map(|variable| PlannedVariable {
                name: variable.name,
                value: variable.value,
                sensitive: variable.sensitive,
                environment_id: variable.environment_id,
                credential_id: variable.credential_id,
                credential_revision: variable.credential_revision,
                field_key: variable.field_key,
            })
            .collect::<Vec<_>>();
        if variables.iter().any(|variable| {
            !variable.value.is_empty()
                && request
                    .arguments
                    .iter()
                    .any(|argument| argument.contains(variable.value.as_str()))
        }) {
            return Err(CredentialError::Validation(
                "child arguments must not contain resolved secret values".into(),
            ));
        }
        let mut environment_ids = Vec::new();
        let mut environment_names = Vec::new();
        let mut environment_revisions = Vec::new();
        for environment in &project.environments {
            if variables
                .iter()
                .any(|variable| variable.environment_id == environment.id)
            {
                environment_ids.push(environment.id.clone());
                environment_names.push(environment.name.clone());
                environment_revisions.push(environment.revision);
            }
        }
        let mut credential_references = variables
            .iter()
            .filter_map(|variable| {
                Some(ExecutionCredentialReference {
                    credential_id: variable.credential_id.clone()?,
                    credential_revision: variable.credential_revision?,
                    field_key: variable.field_key.clone()?,
                })
            })
            .collect::<Vec<_>>();
        credential_references.sort_by(|a, b| {
            a.credential_id
                .cmp(&b.credential_id)
                .then(a.field_key.cmp(&b.field_key))
        });
        credential_references
            .dedup_by(|a, b| a.credential_id == b.credential_id && a.field_key == b.field_key);
        let working_directory = request
            .working_directory
            .clone()
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));
        Ok(ExecutionPlan {
            vault_id: project.summary.vault_id,
            project_id: project.summary.id,
            project_name: project.summary.name,
            environment_ids,
            environment_names,
            environment_revisions,
            credential_references,
            variables,
            working_directory,
        })
    }

    /// Produces the secret-free dry-run projection. No child is spawned, no
    /// usage record is written, and only identities, counts, and source kinds
    /// leave this method.
    pub(crate) fn preview(
        &self,
        request: ManagedRunRequest,
    ) -> Result<ManagedRunPreview, CredentialError> {
        let plan = self.plan(&request)?;
        let mut source_kinds = BTreeMap::<String, usize>::new();
        for variable in &plan.variables {
            *source_kinds
                .entry(variable.source_kind().to_owned())
                .or_insert(0) += 1;
        }
        let path_value = base_environment()
            .get("PATH")
            .map(String::as_str)
            .map(str::to_owned);
        let resolved_executable = resolve_executable(&request.executable, path_value.as_deref())
            .map(|path| path.to_string_lossy().into_owned());
        Ok(ManagedRunPreview {
            vault_id: plan.vault_id,
            project_id: plan.project_id,
            project_name: plan.project_name,
            environment_ids: plan.environment_ids,
            environment_names: plan.environment_names,
            environment_revisions: plan.environment_revisions,
            executable: request.executable,
            resolved_executable,
            arguments: request.arguments,
            working_directory: plan.working_directory.to_string_lossy().into_owned(),
            authorized_variable_count: plan.variables.len(),
            delivered_variable_count: 0,
            source_kinds: source_kinds.into_iter().collect(),
            sensitive_variable_count: plan
                .variables
                .iter()
                .filter(|variable| variable.sensitive)
                .count(),
            credential_reference_count: plan.credential_references.len(),
        })
    }

    /// Executes one authorized child shell-free. The child is deliberately not
    /// a sandbox: it receives plaintext environment values and may disclose them.
    /// This service enforces no-shell invocation, minimal inherited environment,
    /// bounded captured output, timeout termination, and encrypted redacted traces.
    ///
    /// One lifecycle transaction is kept together deliberately: authorization,
    /// encrypted record writes, spawn, supervision, and terminal classification
    /// must not be reordered by a caller. The request stays by value because the
    /// shared CLI and desktop IPC contract construct it owned.
    #[allow(clippy::too_many_lines, clippy::needless_pass_by_value)]
    pub(crate) fn run_managed(
        &self,
        request: ManagedRunRequest,
    ) -> Result<ManagedRunResult, CredentialError> {
        let plan = self.plan(&request)?;
        let requested_at = now_timestamp()?;
        let execution_id = opaque_id("exec_")?;
        let correlation_id = opaque_id("corr_")?;
        let cwd_text = plan.working_directory.to_string_lossy().into_owned();
        let authorized_variable_count = plan.variables.len();
        let mut record = ExecutionRecord {
            id: execution_id.clone(),
            correlation_id,
            vault_id: plan.vault_id.clone(),
            profile_id: None,
            database_id: None,
            project_id: plan.project_id.clone(),
            project_name: plan.project_name.clone(),
            environment_ids: plan.environment_ids.clone(),
            environment_names: plan.environment_names.clone(),
            environment_revisions: plan.environment_revisions.clone(),
            credential_references: plan.credential_references.clone(),
            requester: "local-user".into(),
            request_source: request.request_source.clone(),
            agent_id: request.agent_id.clone(),
            working_directory: cwd_text,
            executable: request.executable.clone(),
            arguments: request.arguments.clone(),
            process_id: None,
            runner_process_id: std::process::id(),
            status: "requested".into(),
            requested_at,
            started_at: None,
            completed_at: None,
            duration_ms: None,
            authorized_variable_count,
            delivered_variable_count: 0,
            exit_code: None,
            failure_classification: None,
            termination_reason: None,
            cleanup_outcome: None,
            revision: 0,
        };
        self.usage
            .upsert_execution(request.vault_id.as_deref(), record.clone())?;
        let _ = self.usage.append_event(
            request.vault_id.as_deref(),
            "execution-requested",
            "execution",
            Some(execution_id.clone()),
            Some(execution_id.clone()),
            Some(record.project_id.clone()),
            None,
            None,
            "requested",
            None,
        );

        let mut secret_environment = SecretEnvironment::default();
        let mut secrets = Vec::new();
        for variable in &plan.variables {
            secret_environment.insert(
                variable.name.clone(),
                SecretBytes::from_slice(variable.value.as_bytes()),
            );
            // Redaction only runs over captured output; without capture the
            // child writes straight to the inherited descriptors, so no
            // second copy of each secret is needed in this process.
            if request.capture_output {
                secrets.push(Zeroizing::new(variable.value.to_string()));
            }
        }
        let invocation = ProcessInvocation::new(&request.executable, request.arguments.clone())
            .with_working_directory(Path::new(&record.working_directory).to_path_buf());
        let spawn = ProcessSpawn::new(invocation, secret_environment, request.capture_output);

        let attempt_started = Instant::now();
        let mut child = match self.process.spawn(&spawn) {
            Ok(child) => child,
            Err(ProcessSpawnFailure::NotFound) => {
                finalize_failure(
                    self,
                    &request,
                    &execution_id,
                    "spawn-not-found",
                    "failed",
                    attempt_started,
                );
                return Err(CredentialError::NotFound);
            }
            Err(ProcessSpawnFailure::Failed) => {
                finalize_failure(
                    self,
                    &request,
                    &execution_id,
                    "spawn-failed",
                    "failed",
                    attempt_started,
                );
                return Err(CredentialError::Validation(
                    "child process could not be spawned".into(),
                ));
            }
        };
        let started_clock = Instant::now();
        record.process_id = Some(child.id());
        record.status = "running".into();
        record.started_at = Some(now_timestamp()?);
        record.delivered_variable_count = authorized_variable_count;
        update_record_status(
            &self.usage,
            request.vault_id.as_deref(),
            &execution_id,
            |existing| {
                existing.process_id = record.process_id;
                existing.status = "running".into();
                existing.started_at.clone_from(&record.started_at);
                existing.delivered_variable_count = authorized_variable_count;
            },
        );
        let _ = self.usage.append_event(
            request.vault_id.as_deref(),
            "process-started",
            "execution",
            Some(execution_id.clone()),
            Some(execution_id.clone()),
            Some(record.project_id.clone()),
            None,
            None,
            "running",
            None,
        );

        let output_limit_flag = Arc::new(AtomicBool::new(false));
        let stdout_handle = child
            .take_stdout()
            .map(|reader| spawn_capture(reader, Arc::clone(&output_limit_flag)));
        let stderr_handle = child
            .take_stderr()
            .map(|reader| spawn_capture(reader, Arc::clone(&output_limit_flag)));
        let timeout = request.timeout_ms.map(Duration::from_millis);
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    if output_limit_flag.load(Ordering::Relaxed) {
                        child.terminate();
                        let _ = child.wait();
                        break None;
                    }
                    if timeout.is_some_and(|limit| started_clock.elapsed() >= limit) {
                        timed_out = true;
                        child.terminate();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break None,
            }
        };
        let stdout_capture = stdout_handle.and_then(|handle| handle.join().ok());
        let stderr_capture = stderr_handle.and_then(|handle| handle.join().ok());
        let output_limit = stdout_capture
            .as_ref()
            .is_some_and(|capture| capture.limit_exceeded)
            || stderr_capture
                .as_ref()
                .is_some_and(|capture| capture.limit_exceeded);
        let duration_ms = u64::try_from(started_clock.elapsed().as_millis()).unwrap_or(u64::MAX);
        let exit_code = status.and_then(ProcessExit::code);
        let signal = status.and_then(ProcessExit::signal);
        let final_status = if timed_out {
            "timed-out"
        } else if output_limit || signal.is_some() {
            "failed"
        } else if status.is_some() {
            "completed"
        } else {
            "unknown"
        };
        let failure_classification = if timed_out {
            Some("timeout")
        } else if output_limit {
            Some("output-limit")
        } else if signal.is_some() {
            Some("child-signal")
        } else if exit_code.is_some_and(|code| code != 0) {
            Some("child-exit")
        } else {
            None
        };
        update_record_status(
            &self.usage,
            request.vault_id.as_deref(),
            &execution_id,
            |existing| {
                existing.status = final_status.into();
                existing.completed_at = format_canonical_timestamp(std::time::SystemTime::now());
                existing.duration_ms = Some(duration_ms);
                existing.exit_code = exit_code;
                existing.failure_classification = failure_classification.map(str::to_owned);
                existing.termination_reason = if timed_out {
                    Some("timeout".to_owned())
                } else if output_limit {
                    Some("output-limit".to_owned())
                } else {
                    None
                };
                existing.cleanup_outcome = Some(if timed_out || output_limit {
                    "direct-child-terminated".into()
                } else {
                    "not-needed".into()
                });
            },
        );
        let _ = self.usage.append_event(
            request.vault_id.as_deref(),
            "process-exited",
            "execution",
            Some(execution_id.clone()),
            Some(execution_id.clone()),
            Some(record.project_id.clone()),
            None,
            None,
            final_status,
            None,
        );
        let stdout = stdout_capture.map(|capture| redact_bytes(&capture.bytes, &secrets));
        let stderr = stderr_capture.map(|capture| redact_bytes(&capture.bytes, &secrets));
        drop(secrets);
        Ok(ManagedRunResult {
            execution_id,
            status: final_status.into(),
            exit_code,
            signal,
            stdout,
            stderr,
            timed_out,
            output_limit,
            duration_ms,
        })
    }

    /// Legacy generic feature dispatch remains fail-closed; real execution enters
    /// through typed `run_managed` use cases rather than stringly operation replay.
    pub(crate) fn execute_operation(
        _invocation: &CommandInvocation,
        _context: &AppContext,
    ) -> Result<CommandOutcome, AppError> {
        Err(AppError::new(
            ErrorCode::Unimplemented,
            "execution is only available through typed managed-run use cases",
        ))
    }
}

fn finalize_failure(
    service: &ExecutionService,
    request: &ManagedRunRequest,
    execution_id: &str,
    classification: &'static str,
    status: &'static str,
    started: Instant,
) {
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    update_record_status(
        &service.usage,
        request.vault_id.as_deref(),
        execution_id,
        |record| {
            record.status = status.into();
            record.completed_at = format_canonical_timestamp(std::time::SystemTime::now());
            record.duration_ms = Some(duration_ms);
            record.failure_classification = Some(classification.into());
        },
    );
}

impl FeatureService for ExecutionService {
    fn execute(
        &self,
        invocation: &CommandInvocation,
        context: &AppContext,
    ) -> Result<CommandOutcome, AppError> {
        Self::execute_operation(invocation, context)
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::{PlannedVariable, resolve_executable};

    #[test]
    fn executable_resolution_never_spawns_and_fails_closed() {
        assert!(resolve_executable("relative/not-here", None).is_none());
        assert!(
            resolve_executable(
                "definitely-not-a-real-executable-kavrix",
                Some("/bin:/usr/bin")
            )
            .is_none()
        );
        #[cfg(unix)]
        {
            assert_eq!(
                resolve_executable("/bin/sh", None),
                Some(std::path::PathBuf::from("/bin/sh"))
            );
            assert_eq!(
                resolve_executable("sh", Some("/bin:/usr/bin")),
                Some(std::path::PathBuf::from("/bin/sh"))
            );
        }
    }

    #[test]
    fn planned_variable_source_kinds_are_classified_without_values() {
        let direct = PlannedVariable {
            name: "DIRECT".into(),
            value: Zeroizing::new("synthetic-secret".into()),
            sensitive: true,
            environment_id: "env_direct".into(),
            credential_id: None,
            credential_revision: None,
            field_key: None,
        };
        assert_eq!(direct.source_kind(), "direct");
        let reference = PlannedVariable {
            name: "REFERENCE".into(),
            value: Zeroizing::new("synthetic-secret".into()),
            sensitive: false,
            environment_id: "env_reference".into(),
            credential_id: Some("cred_reference".into()),
            credential_revision: Some(1),
            field_key: Some("value".into()),
        };
        assert_eq!(reference.source_kind(), "credentialReference");
    }
}
