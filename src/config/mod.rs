//! Non-secret configuration model.
//!
//! Phase 1 does not read or mutate configuration files. This module defines
//! the immutable configuration snapshot and precedence vocabulary consumed by
//! the composition root. Future loaders must validate permissions through the
//! filesystem infrastructure port before trusting file contents.

pub(crate) mod project;

use std::path::PathBuf;

use crate::shared::paths::ProtectedPathBuf;

/// Precedence for a configuration value, highest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConfigPrecedence {
    /// Built-in product default.
    Default,
    /// User-level non-secret configuration.
    UserFile,
    /// Project-local non-secret configuration.
    ProjectFile,
    /// Explicit environment variable.
    Environment,
    /// Explicit command-line value.
    CommandLine,
}

/// Immutable non-secret configuration known at invocation start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigSnapshot {
    profile_config_dir: Option<ProtectedPathBuf>,
    project_config_file: Option<PathBuf>,
    no_color: bool,
}

impl ConfigSnapshot {
    /// Creates an empty default snapshot.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Returns a snapshot with a protected profile configuration directory.
    #[must_use]
    pub fn with_profile_config_dir(mut self, path: ProtectedPathBuf) -> Self {
        self.profile_config_dir = Some(path);
        self
    }

    /// Returns a snapshot with a project configuration path. The path is
    /// non-secret routing metadata and is not read by Phase 1.
    #[must_use]
    pub fn with_project_config_file(mut self, path: PathBuf) -> Self {
        self.project_config_file = Some(path);
        self
    }

    /// Returns a snapshot with color disabled.
    #[must_use]
    pub fn with_no_color(mut self, no_color: bool) -> Self {
        self.no_color = no_color;
        self
    }

    /// Protected profile configuration directory when explicitly selected.
    #[must_use]
    pub fn profile_config_dir(&self) -> Option<&ProtectedPathBuf> {
        self.profile_config_dir.as_ref()
    }

    /// Project configuration file path when explicitly selected.
    #[must_use]
    pub fn project_config_file(&self) -> Option<&std::path::Path> {
        self.project_config_file.as_deref()
    }

    /// Whether color is disabled by non-secret configuration.
    #[must_use]
    pub fn no_color(&self) -> bool {
        self.no_color
    }
}

impl crate::core::context::NonSecretConfig for ConfigSnapshot {
    fn no_color(&self) -> bool {
        self.no_color()
    }
}

#[cfg(test)]
mod tests {
    use super::{ConfigPrecedence, ConfigSnapshot};
    use crate::shared::paths::ProtectedPathBuf;

    #[test]
    fn snapshots_are_explicit_and_immutable() {
        let snapshot = ConfigSnapshot::empty()
            .with_profile_config_dir(ProtectedPathBuf::new("./profiles").unwrap())
            .with_no_color(true);
        assert!(snapshot.no_color());
        assert!(snapshot.profile_config_dir().is_some());
        assert!(ConfigPrecedence::CommandLine > ConfigPrecedence::Default);
    }
}
