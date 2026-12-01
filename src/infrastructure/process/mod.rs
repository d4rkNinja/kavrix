//! Shell-free child-process port contracts.
//!
//! A process invocation is always an executable plus an argument vector. There
//! is no shell interpolation path. Secret environment values remain owned by
//! `SecretBytes` until the runner boundary injects them.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::infrastructure::InfrastructureError;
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
    /// future runner adapter even though this value type intentionally avoids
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

    /// Number of injected variables without exposing names or values.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether no variables are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

/// Result of a finished child process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessExit {
    code: Option<i32>,
    terminated_by_signal: bool,
}

impl ProcessExit {
    /// Creates a process exit observation.
    #[must_use]
    pub fn new(code: Option<i32>, terminated_by_signal: bool) -> Self {
        Self {
            code,
            terminated_by_signal,
        }
    }

    /// OS exit code when one exists.
    #[must_use]
    pub fn code(self) -> Option<i32> {
        self.code
    }

    /// Whether termination was signal-driven.
    #[must_use]
    pub fn terminated_by_signal(self) -> bool {
        self.terminated_by_signal
    }
}

/// Shell-free runner boundary with bounded, redacted output handling.
pub trait ProcessRunner: Send + Sync {
    /// Executes without invoking a shell. Implementations must bound captured
    /// output and redact injected secret values before returning or rendering.
    ///
    /// # Errors
    /// Returns an infrastructure error when the supervised process cannot be executed.
    fn run(
        &self,
        invocation: &ProcessInvocation,
        secret_environment: SecretEnvironment,
    ) -> Result<ProcessExit, InfrastructureError>;
}
