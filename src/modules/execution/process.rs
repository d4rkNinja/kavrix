//! Shell-free child-process port for managed execution.
//!
//! A process invocation is always an executable plus an argument vector. There
//! is no shell interpolation path. Secret environment values remain owned by
//! `SecretBytes` until the runner boundary injects them.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

use crate::security::secrets::SecretBytes;

/// Shell-free child invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInvocation {
    executable: String,
    args: Vec<String>,
    working_directory: Option<PathBuf>,
}

impl ProcessInvocation {
    /// Creates a shell-free invocation. Empty executables are rejected by the
    /// runner adapter even though this value type intentionally avoids
    /// filesystem lookup side effects.
    #[must_use]
    pub fn new(executable: impl Into<String>, args: impl Into<Vec<String>>) -> Self {
        Self {
            executable: executable.into(),
            args: args.into(),
            working_directory: None,
        }
    }

    /// Adds a working directory constraint.
    #[must_use]
    pub fn with_working_directory(mut self, path: PathBuf) -> Self {
        self.working_directory = Some(path);
        self
    }

    /// Executable path or name. Never a shell command string.
    #[must_use]
    pub fn executable(&self) -> &str {
        &self.executable
    }

    /// Argument vector.
    #[must_use]
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Optional working directory.
    #[must_use]
    pub fn working_directory(&self) -> Option<&std::path::Path> {
        self.working_directory.as_deref()
    }
}

/// The only parent environment a child may inherit. Shared by the runner
/// adapter and by executable resolution so both agree on `PATH`.
pub(crate) fn base_environment() -> BTreeMap<String, String> {
    let mut output = BTreeMap::new();
    for key in [
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "TMPDIR",
        "TEMP",
        "TMP",
        "SystemRoot",
    ] {
        if let Ok(value) = std::env::var(key)
            && value.len() <= 4096
            && !value.contains('\0')
        {
            output.insert(key.to_owned(), value);
        }
    }
    if !output.contains_key("PATH") {
        output.insert(
            "PATH".into(),
            if cfg!(windows) {
                String::new()
            } else {
                "/usr/bin:/bin".into()
            },
        );
    }
    output
}

/// Secret environment additions keyed by non-secret variable names.
#[derive(Debug, Default)]
pub struct SecretEnvironment {
    values: BTreeMap<String, SecretBytes>,
}

impl SecretEnvironment {
    /// Inserts one secret value for one destination variable.
    pub fn insert(&mut self, variable: impl Into<String>, value: SecretBytes) {
        self.values.insert(variable.into(), value);
    }

    /// Iterates names and protected values at the process-injection boundary.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&str, &SecretBytes)> {
        self.values
            .iter()
            .map(|(name, value)| (name.as_str(), value))
    }
}

/// One spawn request: argv, secret environment, and whether output is piped.
#[derive(Debug)]
pub struct ProcessSpawn {
    invocation: ProcessInvocation,
    secret_environment: SecretEnvironment,
    capture_output: bool,
}

impl ProcessSpawn {
    /// Builds a spawn request.
    #[must_use]
    pub fn new(
        invocation: ProcessInvocation,
        secret_environment: SecretEnvironment,
        capture_output: bool,
    ) -> Self {
        Self {
            invocation,
            secret_environment,
            capture_output,
        }
    }

    /// The argv-only invocation.
    #[must_use]
    pub fn invocation(&self) -> &ProcessInvocation {
        &self.invocation
    }

    /// Secret environment to inject.
    #[must_use]
    pub fn secret_environment(&self) -> &SecretEnvironment {
        &self.secret_environment
    }

    /// Whether stdout/stderr are piped to the caller.
    #[must_use]
    pub fn capture_output(&self) -> bool {
        self.capture_output
    }
}

/// Classified spawn failure. Kept secret-free and small so callers can map it
/// to their own typed errors without parsing messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessSpawnFailure {
    /// The executable does not exist.
    NotFound,
    /// The child could not be started for any other reason.
    Failed,
}

/// Result of a finished child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessExit {
    code: Option<i32>,
    signal: Option<i32>,
}

impl ProcessExit {
    /// Creates a process exit observation.
    #[must_use]
    pub fn new(code: Option<i32>, signal: Option<i32>) -> Self {
        Self { code, signal }
    }

    /// OS exit code when one exists.
    #[must_use]
    pub fn code(self) -> Option<i32> {
        self.code
    }

    /// Terminating signal on Unix, when the child was signalled.
    #[must_use]
    pub fn signal(self) -> Option<i32> {
        self.signal
    }
}

/// A child spawned and owned by the infrastructure adapter.
///
/// The handle keeps all platform details (process group, signals, descriptors)
/// inside the adapter while letting the caller supervise timeout and output.
pub trait RunningProcess: Send {
    /// Operating-system process id.
    fn id(&self) -> u32;
    /// Takes the piped stdout reader, when output is captured.
    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>>;
    /// Takes the piped stderr reader, when output is captured.
    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>>;
    /// Observes exit without blocking.
    ///
    /// # Errors
    /// Returns an I/O error when the child state cannot be observed.
    fn try_wait(&mut self) -> Result<Option<ProcessExit>, std::io::Error>;
    /// Terminates the child and its process group (Unix), then reaps it.
    fn terminate(&mut self);
    /// Blocks until the child exits.
    ///
    /// # Errors
    /// Returns an I/O error when the child cannot be reaped.
    fn wait(&mut self) -> Result<ProcessExit, std::io::Error>;
}

/// Shell-free process boundary. Implementations own argv-only spawning,
/// environment clearing, and platform process control.
pub trait ProcessRunner: Send + Sync {
    /// Spawns one child without invoking a shell.
    ///
    /// # Errors
    /// Returns a classified failure when the executable is missing or the
    /// child cannot be started.
    fn spawn(&self, request: &ProcessSpawn)
    -> Result<Box<dyn RunningProcess>, ProcessSpawnFailure>;
}
