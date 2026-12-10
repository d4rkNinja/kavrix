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
use crate::modules::environment::{EnvironmentService, ExecutionConflictStrategy};
use crate::modules::execution::process::{
    ProcessExit, ProcessInvocation, ProcessRunner, ProcessSpawn, ProcessSpawnFailure,
    SecretEnvironment, base_environment,
};
use crate::modules::project::model::{MAX_TIMEOUT_MS, normalize_name};
use crate::modules::project::{ProjectService, RunConfigurationService};
use crate::security::secrets::SecretBytes;
use crate::shared::identifiers::prefixed_uuid4_from_bytes;
use crate::shared::time::format_canonical_timestamp;

const MAX_CAPTURE_BYTES: usize = 64 * 1024;
const MAX_ENVIRONMENTS: usize = 8;
const MAX_ARGS: usize = 128;

/// Machine-local lookup of the absolute directory a project lives in on
/// this machine. Vaults store only portable relative segments below that
/// root; the mapping itself never enters the vault. Implementations are
/// infrastructure adapters over protected local storage.
pub(crate) trait ProjectRootResolver: Send + Sync {
    /// Returns the mapped root for one profile/vault/project triple, or
    /// `None` when no mapping exists (execution then fails closed).
    fn project_root(&self, profile_id: &str, vault_id: &str, project_id: &str) -> Option<PathBuf>;
}

#[derive(Debug, Clone)]
pub(crate) struct ManagedRunRequest {
    pub vault_id: Option<String>,
    /// Unlocked profile that owns the vault session. Required to resolve
    /// stored working-directory segments against machine-local roots and
    /// recorded as execution evidence.
    pub profile_id: Option<String>,
    pub project: String,
    pub environments: Vec<String>,
    pub executable: String,
    pub arguments: Vec<String>,
    /// One-time working directory override. Never persisted; wins over any
    /// stored segment. `None` means "resolve from run configuration,
    /// environment, then project storage".
    pub working_directory: Option<PathBuf>,
    /// Reusable run configuration to execute as saved. When present, its
    /// executable, arguments, environments, and timeout are authoritative
    /// and the same-named request fields must still be supplied by the
    /// caller (they are ignored for planning).
    pub run_configuration_id: Option<String>,
    /// Per-run conflict strategy override. `None` falls back to the run
    /// configuration's saved strategy, then to `reject`.
    pub conflict_strategy: Option<ExecutionConflictStrategy>,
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
    /// Which precedence tier supplied the working directory: `oneTime`,
    /// `runConfiguration`, `environment`, or `project`.
    pub working_directory_source: &'static str,
    pub authorized_variable_count: usize,
    pub delivered_variable_count: usize,
    /// Definitions overridden by later environments under `lastWins`.
    pub overridden_variable_count: usize,
    /// Effective conflict strategy wire value (`reject` or `lastWins`).
    pub conflict_strategy: &'static str,
    pub run_configuration_id: Option<String>,
    pub run_configuration_name: Option<String>,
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
    working_directory_source: &'static str,
    executable: String,
    arguments: Vec<String>,
    timeout_ms: Option<u64>,
    conflict_strategy: ExecutionConflictStrategy,
    overridden_variable_count: usize,
    run_configuration_id: Option<String>,
    run_configuration_name: Option<String>,
}

pub(crate) struct ExecutionService {
    projects: Arc<ProjectService>,
    environments: Arc<EnvironmentService>,
    run_configurations: Arc<RunConfigurationService>,
    usage: Arc<UsageService>,
    process: Arc<dyn ProcessRunner>,
    roots: Arc<dyn ProjectRootResolver>,
}

/// Requested environments resolved in caller order, retaining zero-variable
/// environments for evidence and canonical names for authorization.
struct ResolvedEnvironmentSelection {
    ids: Vec<String>,
    names: Vec<String>,
    revisions: Vec<u64>,
    working_directory_segments: Vec<Option<String>>,
    canonical_references: Vec<String>,
}

fn resolve_environment_selection(
    available: &[crate::modules::environment::EnvironmentSummary],
    environments: &[String],
) -> Result<ResolvedEnvironmentSelection, CredentialError> {
    let mut selection = ResolvedEnvironmentSelection {
        ids: Vec::with_capacity(environments.len()),
        names: Vec::with_capacity(environments.len()),
        revisions: Vec::with_capacity(environments.len()),
        working_directory_segments: Vec::with_capacity(environments.len()),
        canonical_references: Vec::with_capacity(environments.len()),
    };
    for reference in environments {
        let normalized = normalize_name(reference);
        let Some(environment) = available.iter().find(|candidate| {
            candidate.id == *reference
                || candidate.name.to_lowercase() == normalized
                || normalize_name(&candidate.name) == normalized
        }) else {
            return Err(CredentialError::NotFound);
        };
        if selection.ids.contains(&environment.id) {
            return Err(CredentialError::Validation(
                "environments must be unique".into(),
            ));
        }
        selection.ids.push(environment.id.clone());
        selection.names.push(environment.name.clone());
        selection.revisions.push(environment.revision);
        selection
            .working_directory_segments
            .push(environment.working_directory.clone());
        selection
            .canonical_references
            .push(environment.name.clone());
    }
    Ok(selection)
}

fn credential_references(variables: &[PlannedVariable]) -> Vec<ExecutionCredentialReference> {
    let mut references = variables
        .iter()
        .filter_map(|variable| {
            Some(ExecutionCredentialReference {
                credential_id: variable.credential_id.clone()?,
                credential_revision: variable.credential_revision?,
                field_key: variable.field_key.clone()?,
            })
        })
        .collect::<Vec<_>>();
    references.sort_by(|a, b| {
        a.credential_id
            .cmp(&b.credential_id)
            .then(a.field_key.cmp(&b.field_key))
    });
    references.dedup_by(|a, b| a.credential_id == b.credential_id && a.field_key == b.field_key);
    references
}

fn now_timestamp() -> Result<String, CredentialError> {
    format_canonical_timestamp(std::time::SystemTime::now()).ok_or(CredentialError::Internal)
}

fn opaque_id(prefix: &str) -> Result<String, CredentialError> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| CredentialError::Crypto)?;
    Ok(prefixed_uuid4_from_bytes(prefix, &bytes))
}

fn validate_invocation(
    agent_id: Option<&str>,
    environments: &[String],
    executable: &str,
    arguments: &[String],
    timeout_ms: Option<u64>,
) -> Result<(), CredentialError> {
    if agent_id.is_some() {
        return Err(CredentialError::Unsupported);
    }
    if environments.is_empty() || environments.len() > MAX_ENVIRONMENTS {
        return Err(CredentialError::Validation(
            "one to eight environments may be selected".into(),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for reference in environments {
        if !seen.insert(normalize_name(reference)) {
            return Err(CredentialError::Validation(
                "environments must be unique".into(),
            ));
        }
    }
    if executable.is_empty() || executable.len() > 4096 || executable.chars().any(char::is_control)
    {
        return Err(CredentialError::Validation(
            "executable is outside bounds".into(),
        ));
    }
    if cfg!(windows)
        && Path::new(executable)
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
    if arguments.len() > MAX_ARGS
        || arguments
            .iter()
            .any(|arg| arg.len() > 4096 || arg.chars().any(char::is_control))
    {
        return Err(CredentialError::Validation(
            "child arguments are outside bounds".into(),
        ));
    }
    if timeout_ms.is_some_and(|timeout| timeout > MAX_TIMEOUT_MS) {
        return Err(CredentialError::Validation(
            "timeout exceeds the 24 hour bound".into(),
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
    mutate: impl FnMut(&mut ExecutionRecord),
) {
    let _ = usage.update_execution(vault_id, execution_id, mutate);
}

impl ExecutionService {
    pub(crate) fn new(
        projects: Arc<ProjectService>,
        environments: Arc<EnvironmentService>,
        run_configurations: Arc<RunConfigurationService>,
        usage: Arc<UsageService>,
        process: Arc<dyn ProcessRunner>,
        roots: Arc<dyn ProjectRootResolver>,
    ) -> Self {
        Self {
            projects,
            environments,
            run_configurations,
            usage,
            process,
            roots,
        }
    }

    /// Authorizes one managed invocation and returns its resolved plan. Both
    /// real execution and secret-free preview use this single resolver path so
    /// a dry run cannot disagree with an actual run about authorization,
    /// duplicate effective names, or argument safety.
    fn plan(&self, request: &ManagedRunRequest) -> Result<ExecutionPlan, CredentialError> {
        // Effective invocation: a saved run configuration is authoritative
        // for executable, arguments, environments, and timeout. Deliberate
        // non-override: a caller that edits the command runs ad-hoc instead
        // of silently diverging from the saved definition.
        let configuration = match &request.run_configuration_id {
            Some(reference) => Some(self.run_configurations.resolve_for_execution(
                request.vault_id.as_deref(),
                &request.project,
                reference,
            )?),
            None => None,
        };
        let executable = configuration
            .as_ref()
            .map_or_else(|| request.executable.clone(), |c| c.executable.clone());
        let arguments = configuration
            .as_ref()
            .map_or_else(|| request.arguments.clone(), |c| c.arguments.clone());
        let environments = configuration
            .as_ref()
            .map_or_else(|| request.environments.clone(), |c| c.environments.clone());
        let timeout_ms = configuration
            .as_ref()
            .map_or(request.timeout_ms, |c| c.timeout_ms);
        let conflict_strategy = request
            .conflict_strategy
            .or_else(|| {
                configuration
                    .as_ref()
                    .and_then(|c| c.conflict_strategy.as_deref())
                    .and_then(ExecutionConflictStrategy::from_wire)
            })
            .unwrap_or_default();
        validate_invocation(
            request.agent_id.as_deref(),
            &environments,
            &executable,
            &arguments,
            timeout_ms,
        )?;

        let project = self
            .projects
            .get(request.vault_id.as_deref(), &request.project)?;

        // Evidence lists follow the *requested* environment order and keep
        // environments that contribute no variables, so the record shows
        // exactly what was selected, in selection order.
        let resolved_selection =
            resolve_environment_selection(&project.environments, &environments)?;
        let (resolved, resolution) = self.environments.resolve_authorized(
            request.vault_id.as_deref(),
            &request.project,
            &resolved_selection.canonical_references,
            request.confirmed,
            conflict_strategy,
        )?;
        let variables = resolved
            .into_iter()
            .map(|variable| PlannedVariable {
                name: variable.name,
                value: variable.value,
                sensitive: variable.sensitive,
                credential_id: variable.credential_id,
                credential_revision: variable.credential_revision,
                field_key: variable.field_key,
            })
            .collect::<Vec<_>>();
        if variables.iter().any(|variable| {
            !variable.value.is_empty()
                && arguments
                    .iter()
                    .any(|argument| argument.contains(variable.value.as_str()))
        }) {
            return Err(CredentialError::Validation(
                "child arguments must not contain resolved secret values".into(),
            ));
        }
        let credential_references = credential_references(&variables);

        let (working_directory, source) = self.resolve_working_directory(
            request,
            &project.summary,
            configuration
                .as_ref()
                .and_then(|c| c.working_directory.as_deref()),
            &resolved_selection.working_directory_segments,
        )?;

        Ok(ExecutionPlan {
            vault_id: project.summary.vault_id,
            project_id: project.summary.id,
            project_name: project.summary.name,
            environment_ids: resolved_selection.ids,
            environment_names: resolved_selection.names,
            environment_revisions: resolved_selection.revisions,
            credential_references,
            variables,
            working_directory,
            working_directory_source: source,
            executable,
            arguments,
            timeout_ms,
            conflict_strategy,
            overridden_variable_count: resolution.overridden_count,
            run_configuration_id: configuration.as_ref().map(|c| c.id.clone()),
            run_configuration_name: configuration.as_ref().map(|c| c.name.clone()),
        })
    }

    /// Working-directory precedence: one-time override, run-configuration
    /// segment, first environment segment in requested order, project
    /// segment. There is deliberately no fallback to the Kavrix process
    /// directory: an unconfigured run blocks with an actionable error.
    /// Stored segments resolve under the machine-local project root and the
    /// final candidate must exist as a directory.
    fn resolve_working_directory(
        &self,
        request: &ManagedRunRequest,
        summary: &crate::modules::project::ProjectSummary,
        configuration_segment: Option<&str>,
        environment_segments: &[Option<String>],
    ) -> Result<(PathBuf, &'static str), CredentialError> {
        let (candidate, source): (PathBuf, &'static str) = if let Some(override_path) =
            &request.working_directory
        {
            (override_path.clone(), "oneTime")
        } else {
            let (segment, source) = if let Some(segment) = configuration_segment {
                (Some(segment.to_owned()), "runConfiguration")
            } else if let Some(segment) = environment_segments.iter().flatten().next() {
                (Some(segment.clone()), "environment")
            } else {
                (summary.working_directory.clone(), "project")
            };
            let Some(segment) = segment else {
                return Err(CredentialError::Validation(
                        "no working directory is configured for this run; choose one in the run panel or with --working-directory (Kavrix never substitutes its own process directory)"
                            .into(),
                    ));
            };
            let Some(profile_id) = request.profile_id.as_deref().filter(|id| !id.is_empty()) else {
                return Err(CredentialError::Validation(
                        "a profile-scoped local working directory cannot be resolved without the active profile id"
                            .into(),
                    ));
            };
            let Some(root) = self
                .roots
                .project_root(profile_id, &summary.vault_id, &summary.id)
            else {
                return Err(CredentialError::Validation(
                        "no local project root is mapped on this machine for this project; choose the project directory once and Kavrix will remember it locally"
                            .into(),
                    ));
            };
            let mut joined = root;
            for component in segment.split('/').filter(|part| !part.is_empty()) {
                joined.push(component);
            }
            (joined, source)
        };
        // A relative one-time override resolves against the invoker's
        // directory (the user named it explicitly); stored segments always
        // join under an absolute mapped root above. Either way the final
        // candidate must canonicalize to an existing directory.
        let working_directory = std::fs::canonicalize(&candidate).map_err(|_| {
            CredentialError::Validation(format!(
                "working directory {} does not exist or is not a directory",
                candidate.display()
            ))
        })?;
        if !working_directory.is_dir() {
            return Err(CredentialError::Validation(format!(
                "working directory {} does not exist or is not a directory",
                candidate.display()
            )));
        }
        Ok((working_directory, source))
    }

    /// Best-effort encrypted evidence for an authorization refusal. The
    /// refusal itself remains authoritative; recording must never turn it
    /// into a success or a different error. Only errors produced after the
    /// project/environment selection was validated are recorded here.
    #[allow(clippy::too_many_lines)] // Denial evidence is one coherent encrypted record construction; splitting it would obscure the lifecycle invariant.
    fn record_authorization_denial(&self, request: &ManagedRunRequest, error: &CredentialError) {
        let classification = match error {
            CredentialError::ConfirmationRequired => "confirmation-required",
            CredentialError::AuthorizationDenied => "authorization-denied",
            _ => return,
        };
        let configuration = match &request.run_configuration_id {
            Some(reference) => match self.run_configurations.resolve_for_execution(
                request.vault_id.as_deref(),
                &request.project,
                reference,
            ) {
                Ok(configuration) => Some(configuration),
                Err(_) => return,
            },
            None => None,
        };
        let executable = configuration
            .as_ref()
            .map_or_else(|| request.executable.clone(), |c| c.executable.clone());
        let arguments = configuration
            .as_ref()
            .map_or_else(|| request.arguments.clone(), |c| c.arguments.clone());
        let environments = configuration
            .as_ref()
            .map_or_else(|| request.environments.clone(), |c| c.environments.clone());
        let conflict_strategy = request
            .conflict_strategy
            .or_else(|| {
                configuration
                    .as_ref()
                    .and_then(|c| c.conflict_strategy.as_deref())
                    .and_then(ExecutionConflictStrategy::from_wire)
            })
            .unwrap_or_default();
        let Ok(project) = self
            .projects
            .get(request.vault_id.as_deref(), &request.project)
        else {
            return;
        };
        let Ok(selection) = resolve_environment_selection(&project.environments, &environments)
        else {
            return;
        };
        let working_directory = self
            .resolve_working_directory(
                request,
                &project.summary,
                configuration
                    .as_ref()
                    .and_then(|c| c.working_directory.as_deref()),
                &selection.working_directory_segments,
            )
            .map(|(path, _)| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let Ok(timestamp) = now_timestamp() else {
            return;
        };
        let (Ok(execution_id), Ok(correlation_id)) = (opaque_id("exec_"), opaque_id("corr_"))
        else {
            return;
        };
        let credential_references = self
            .environments
            .credential_references_until_authorization_boundary(
                request.vault_id.as_deref(),
                &request.project,
                &selection.canonical_references,
                request.confirmed,
                conflict_strategy,
            )
            .unwrap_or_default();
        let record = ExecutionRecord {
            id: execution_id.clone(),
            correlation_id,
            vault_id: project.summary.vault_id.clone(),
            profile_id: request.profile_id.clone(),
            database_id: None,
            project_id: project.summary.id.clone(),
            project_name: project.summary.name.clone(),
            environment_ids: selection.ids,
            environment_names: selection.names,
            environment_revisions: selection.revisions,
            // References reached before the authorization boundary are evidence
            // of what was requested, not what was delivered; delivery remains zero.
            credential_references,
            requester: "local-user".into(),
            request_source: request.request_source.clone(),
            agent_id: request.agent_id.clone(),
            working_directory,
            executable,
            arguments,
            process_id: None,
            runner_process_id: std::process::id(),
            status: "denied".into(),
            requested_at: timestamp.clone(),
            started_at: None,
            completed_at: Some(timestamp),
            duration_ms: None,
            authorized_variable_count: 0,
            delivered_variable_count: 0,
            run_configuration_id: configuration.as_ref().map(|c| c.id.clone()),
            run_configuration_name: configuration.as_ref().map(|c| c.name.clone()),
            overridden_variable_count: 0,
            conflict_strategy: Some(conflict_strategy.as_wire().to_owned()),
            exit_code: None,
            failure_classification: Some(classification.into()),
            termination_reason: Some("authorization".into()),
            cleanup_outcome: Some("not-needed".into()),
            revision: 0,
        };
        let _ = self.usage.upsert_execution_with_event(
            request.vault_id.as_deref(),
            record,
            "execution-denied",
            "execution",
            Some(execution_id.clone()),
            Some(execution_id),
            Some(project.summary.id.clone()),
            None,
            None,
            "denied",
            Some(serde_json::json!({"reason": classification})),
        );
    }

    /// Produces the secret-free dry-run projection. No child is spawned, no
    /// usage record is written, and only identities, counts, and source kinds
    /// leave this method.
    pub(crate) fn preview(
        &self,
        request: &ManagedRunRequest,
    ) -> Result<ManagedRunPreview, CredentialError> {
        let plan = self.plan(request)?;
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
        let resolved_executable = resolve_executable(&plan.executable, path_value.as_deref())
            .map(|path| path.to_string_lossy().into_owned());
        Ok(ManagedRunPreview {
            vault_id: plan.vault_id,
            project_id: plan.project_id,
            project_name: plan.project_name,
            environment_ids: plan.environment_ids,
            environment_names: plan.environment_names,
            environment_revisions: plan.environment_revisions,
            executable: plan.executable,
            resolved_executable,
            arguments: plan.arguments,
            working_directory: plan.working_directory.to_string_lossy().into_owned(),
            working_directory_source: plan.working_directory_source,
            authorized_variable_count: plan.variables.len(),
            delivered_variable_count: 0,
            overridden_variable_count: plan.overridden_variable_count,
            conflict_strategy: plan.conflict_strategy.as_wire(),
            run_configuration_id: plan.run_configuration_id,
            run_configuration_name: plan.run_configuration_name,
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
        let plan = match self.plan(&request) {
            Ok(plan) => plan,
            Err(error) => {
                self.record_authorization_denial(&request, &error);
                return Err(error);
            }
        };
        let requested_at = now_timestamp()?;
        let execution_id = opaque_id("exec_")?;
        let correlation_id = opaque_id("corr_")?;
        let cwd_text = plan.working_directory.to_string_lossy().into_owned();
        let authorized_variable_count = plan.variables.len();
        let mut record = ExecutionRecord {
            id: execution_id.clone(),
            correlation_id,
            vault_id: plan.vault_id.clone(),
            profile_id: request.profile_id.clone(),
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
            executable: plan.executable.clone(),
            arguments: plan.arguments.clone(),
            process_id: None,
            runner_process_id: std::process::id(),
            status: "requested".into(),
            requested_at,
            started_at: None,
            completed_at: None,
            duration_ms: None,
            authorized_variable_count,
            delivered_variable_count: 0,
            run_configuration_id: plan.run_configuration_id.clone(),
            run_configuration_name: plan.run_configuration_name.clone(),
            overridden_variable_count: plan.overridden_variable_count,
            conflict_strategy: Some(plan.conflict_strategy.as_wire().to_owned()),
            exit_code: None,
            failure_classification: None,
            termination_reason: None,
            cleanup_outcome: None,
            revision: 0,
        };
        self.usage.upsert_execution_with_event(
            request.vault_id.as_deref(),
            record.clone(),
            "execution-requested",
            "execution",
            Some(execution_id.clone()),
            Some(execution_id.clone()),
            Some(record.project_id.clone()),
            None,
            None,
            "requested",
            None,
        )?;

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
        let invocation = ProcessInvocation::new(&plan.executable, plan.arguments.clone())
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
        let _ = self.usage.update_execution_lifecycle_with_event(
            request.vault_id.as_deref(),
            &execution_id,
            &record.project_id,
            "process-started",
            "running",
            None,
            |existing| {
                existing.process_id = record.process_id;
                existing.status = "running".into();
                existing.started_at.clone_from(&record.started_at);
                existing.delivered_variable_count = authorized_variable_count;
            },
        );

        let output_limit_flag = Arc::new(AtomicBool::new(false));
        let stdout_handle = child
            .take_stdout()
            .map(|reader| spawn_capture(reader, Arc::clone(&output_limit_flag)));
        let stderr_handle = child
            .take_stderr()
            .map(|reader| spawn_capture(reader, Arc::clone(&output_limit_flag)));
        let timeout = plan.timeout_ms.map(Duration::from_millis);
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
        let _ = self.usage.update_execution_lifecycle_with_event(
            request.vault_id.as_deref(),
            &execution_id,
            &record.project_id,
            "process-exited",
            final_status,
            None,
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
            credential_id: None,
            credential_revision: None,
            field_key: None,
        };
        assert_eq!(direct.source_kind(), "direct");
        let reference = PlannedVariable {
            name: "REFERENCE".into(),
            value: Zeroizing::new("synthetic-secret".into()),
            sensitive: false,
            credential_id: Some("cred_reference".into()),
            credential_revision: Some(1),
            field_key: Some("value".into()),
        };
        assert_eq!(reference.source_kind(), "credentialReference");
    }
}
