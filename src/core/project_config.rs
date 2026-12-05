//! Inward contract for strict, non-secret project configuration discovery.
//!
//! The concrete file parser lives in `config`; command adapters only see this
//! pure contract through `AppContext`. Project files are untrusted routing
//! metadata and never grant authority.

use std::path::{Path, PathBuf};

/// Validated non-secret project binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectFileConfig {
    /// Optional vault binding.
    pub vault: Option<String>,
    /// Project name or stable reference.
    pub project: String,
    /// Optional default environment name.
    pub default_environment: Option<String>,
    /// Explicit ordered environment selection.
    pub environments: Vec<String>,
}

/// Typed project-configuration failures.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum ProjectConfigError {
    /// More than one candidate file exists.
    #[error("project configuration discovery is ambiguous")]
    Ambiguous,
    /// The file could not be read or written.
    #[error("project configuration file could not be read")]
    Io,
    /// The destination already exists and overwrite was not authorized.
    #[error("project configuration file already exists")]
    Exists,
    /// The content is malformed, unsupported, or contains unknown properties.
    #[error("project configuration is malformed or unsupported")]
    Malformed,
}

/// Non-secret project configuration surface exposed to command adapters.
pub trait ProjectConfigSource: std::fmt::Debug + Send + Sync {
    /// Discovers or reads a configuration file. `disabled` always returns no
    /// configuration; an explicit path without an available source fails.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectConfigError::Ambiguous`] when multiple candidate files
    /// exist, [`ProjectConfigError::Io`] when the file cannot be read, and
    /// [`ProjectConfigError::Malformed`] when the content is invalid.
    fn discover(
        &self,
        cwd: &Path,
        explicit: Option<&str>,
        disabled: bool,
    ) -> Result<Option<(PathBuf, ProjectFileConfig)>, ProjectConfigError>;

    /// Writes a validated project file, refusing to replace it unless
    /// `overwrite` is explicitly authorized.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectConfigError::Exists`] when the destination exists
    /// without authorization, [`ProjectConfigError::Malformed`] when the
    /// configuration cannot be represented safely, and
    /// [`ProjectConfigError::Io`] for filesystem failures or unsafe targets.
    fn write(
        &self,
        path: &Path,
        config: &ProjectFileConfig,
        overwrite: bool,
    ) -> Result<(), ProjectConfigError>;
}

/// Default source used when the composition root injects nothing.
#[derive(Debug)]
pub(crate) struct UnavailableProjectConfig;

impl ProjectConfigSource for UnavailableProjectConfig {
    fn discover(
        &self,
        _cwd: &Path,
        explicit: Option<&str>,
        disabled: bool,
    ) -> Result<Option<(PathBuf, ProjectFileConfig)>, ProjectConfigError> {
        if disabled || explicit.is_none() {
            Ok(None)
        } else {
            Err(ProjectConfigError::Io)
        }
    }

    fn write(
        &self,
        _path: &Path,
        _config: &ProjectFileConfig,
        _overwrite: bool,
    ) -> Result<(), ProjectConfigError> {
        Err(ProjectConfigError::Io)
    }
}
