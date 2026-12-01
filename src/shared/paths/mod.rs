//! Lexical path safety helpers and protected-path value types.

use std::path::{Path, PathBuf};

/// Returns whether a path component is free of NUL and terminal control characters.
#[must_use]
pub fn is_safe_path_component(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && component
            .chars()
            .all(|character| !character.is_control() && character != '\0')
}

/// Protected filesystem object kind used by permission and size policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtectedFileKind {
    /// Portable or database-owner key file.
    KeyFile,
    /// Encrypted local database file.
    DatabaseFile,
    /// Trusted rollback/anchor metadata.
    AnchorFile,
    /// Recovery kit.
    RecoveryFile,
    /// Backup or transfer archive.
    ArchiveFile,
    /// Non-secret configuration or profile registry.
    ConfigurationFile,
    /// Another protected local object.
    Other,
}

/// Lexically validated protected path.
///
/// This type is not a permission proof. It only rejects empty and control-
/// bearing paths before the value reaches filesystem infrastructure. Ownership,
/// file type, symlink, permission, and race-resistant publication checks remain
/// the responsibility of the infrastructure adapter that consumes it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtectedPathBuf(PathBuf);

impl ProtectedPathBuf {
    /// Validates and constructs a protected path.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidProtectedPath`] when the path is empty or contains a
    /// control character. Validation is intentionally lexical and side-effect
    /// free.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, InvalidProtectedPath> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(InvalidProtectedPath::Empty);
        }
        if path.to_string_lossy().chars().any(char::is_control) {
            return Err(InvalidProtectedPath::ControlCharacter);
        }
        Ok(Self(path))
    }

    /// Borrows the path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for ProtectedPathBuf {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

/// Why a path cannot enter the protected-file boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidProtectedPath {
    /// The path was empty.
    #[error("protected path is empty")]
    Empty,
    /// The path contained terminal or string control content.
    #[error("protected path contains control characters")]
    ControlCharacter,
}

#[cfg(test)]
mod tests {
    use super::{InvalidProtectedPath, ProtectedPathBuf, is_safe_path_component};

    #[test]
    fn validates_lexical_path_text() {
        assert!(ProtectedPathBuf::new("./kavrix.key").is_ok());
        assert_eq!(
            ProtectedPathBuf::new("").unwrap_err(),
            InvalidProtectedPath::Empty
        );
        assert_eq!(
            ProtectedPathBuf::new("bad\npath").unwrap_err(),
            InvalidProtectedPath::ControlCharacter
        );
    }

    #[test]
    fn safe_components_reject_dot_segments_and_controls() {
        assert!(is_safe_path_component("vault"));
        assert!(!is_safe_path_component(".."));
        assert!(!is_safe_path_component("bad\u{7f}"));
    }
}
