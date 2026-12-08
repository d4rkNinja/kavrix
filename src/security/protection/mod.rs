//! Protected-filesystem and cross-process locking contracts.
//!
//! These traits are the inward dependency-inversion boundary for owner-only
//! file protection and initialization locking. Implementations live in
//! `infrastructure`; feature modules consume the boundary without performing
//! platform-specific permission work themselves. The contract requires:
//!
//! - owner-only creation and permissions for secret-bearing files;
//! - strict type, link, permission, ownership, and size validation before
//!   reads;
//! - atomic same-directory publication (temporary file plus rename or
//!   hard-link publication) so partial content never appears at the target
//!   path;
//! - cross-process lock acquisition that fails closed on contention and never
//!   deletes another live process's lock.

use std::path::Path;

use crate::shared::paths::ProtectedPathBuf;

/// Stable classification of protected-I/O failure, safe for typed error
/// mapping across feature boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtectionErrorKind {
    /// The path is structurally unusable: empty, control-bearing, invalid
    /// basename, missing or non-directory parent.
    InvalidPath,
    /// A protected object required for reading does not exist.
    NotFound,
    /// The destination of an exclusive create already exists.
    Exists,
    /// Ownership, type, link, permission, or identity validation failed.
    Unsafe,
    /// A cross-process lock is held or its state is ambiguous.
    Busy,
    /// The platform operation failed for another reason.
    OperationFailed,
}

/// Protected-I/O failure. Messages are operator-safe and must not contain
/// secret material; filesystem paths are non-secret routing metadata.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ProtectionError {
    kind: ProtectionErrorKind,
    message: String,
}

impl ProtectionError {
    /// Creates an operator-safe failure with a stable classification.
    #[must_use]
    pub fn new(kind: ProtectionErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Stable failure classification.
    #[must_use]
    pub fn kind(&self) -> ProtectionErrorKind {
        self.kind
    }

    /// Operator-safe detail.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// What occupies a filesystem path, observed without following the final
/// symlink. Used for vacancy checks, destination validation, and incomplete
/// setup inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathOccupant {
    /// Nothing exists at the path.
    Vacant,
    /// A regular file with owner-only permissions as required for protected
    /// objects on this platform.
    ProtectedFile {
        /// File size in bytes, bounded by the platform metadata width.
        size: u64,
    },
    /// A regular file whose permissions are broader than the owner-only
    /// protected requirement.
    ExposedFile {
        /// File size in bytes.
        size: u64,
    },
    /// A symlink or reparse point. Never followed by protected operations.
    Link,
    /// A directory.
    Directory,
    /// Any other object type (socket, device, pipe, unknown).
    Other,
}

impl PathOccupant {
    /// Whether nothing exists at the inspected path.
    #[must_use]
    pub fn is_vacant(self) -> bool {
        matches!(self, Self::Vacant)
    }
}

/// Protected filesystem boundary. Every method is required to fail closed:
/// ambiguity, corruption, foreign ownership, links, and permission drift are
/// errors, never silent passes.
pub trait ProtectedFileSystemPort: Send + Sync {
    /// Validates that `path` is a safe destination for creating a new
    /// protected file: the parent directory chain resolves to a real,
    /// non-link directory and the basename is valid on this platform.
    ///
    /// The parent directory is deliberately NOT required to be owner-only.
    /// Secrecy is enforced at the file object: the created file always
    /// carries its own owner-only DACL/mode, is published through a
    /// create-new staging object, and is revalidated after publication, so
    /// broad parent permissions cannot expose protected plaintext. Write
    /// access is proven by the publication itself.
    ///
    /// Does not require the target itself to be vacant; use
    /// [`ProtectedFileSystemPort::inspect_path`] for occupancy decisions.
    ///
    /// # Errors
    /// Returns [`ProtectionError`] with kind `InvalidPath` or `Unsafe`.
    fn validate_new_file_destination(&self, path: &ProtectedPathBuf)
    -> Result<(), ProtectionError>;

    /// Observes what occupies a path without following the final symlink.
    ///
    /// # Errors
    /// Returns [`ProtectionError`] when the observation itself fails for a
    /// reason other than absence.
    fn inspect_path(&self, path: &ProtectedPathBuf) -> Result<PathOccupant, ProtectionError>;

    /// Atomically creates a new owner-only file with exactly `bytes`, failing
    /// when the target already exists. Implementations write a temporary file
    /// in the same directory, synchronize it, and publish atomically so
    /// partial content never appears at the target path.
    ///
    /// # Errors
    /// Returns [`ProtectionError`] with kind `Exists` when the target is
    /// occupied, `Unsafe` for permission or race-validation failure, or
    /// `OperationFailed` for other I/O failure.
    fn create_owner_only_file(
        &self,
        path: &ProtectedPathBuf,
        bytes: &[u8],
    ) -> Result<(), ProtectionError>;

    /// Atomically replaces (or creates) a file with owner-only permissions
    /// through same-directory temporary publication.
    ///
    /// # Errors
    /// Returns [`ProtectionError`] when publication cannot complete safely.
    fn replace_owner_only_file(
        &self,
        path: &ProtectedPathBuf,
        bytes: &[u8],
    ) -> Result<(), ProtectionError>;

    /// Reads a protected file only after strict validation: regular file, not
    /// a symlink, owner-owned, owner-only permissions, size within
    /// `maximum_bytes`. Reads are bounded; oversized files fail before their
    /// content is consumed.
    ///
    /// # Errors
    /// Returns [`ProtectionError`] with kind `NotFound` when absent, `Unsafe`
    /// for validation failure, or `OperationFailed` for other I/O failure.
    fn read_owner_only_file(
        &self,
        path: &ProtectedPathBuf,
        maximum_bytes: u64,
    ) -> Result<Vec<u8>, ProtectionError>;

    /// Ensures a directory exists, creating it with owner-only permissions
    /// (0700 on POSIX, hardened DACL on Windows) when absent.
    ///
    /// A pre-existing directory is accepted as-is when it is a real,
    /// non-link directory; it is NOT required to be owner-only itself,
    /// because protected files created inside carry their own owner-only
    /// DACL/mode and are independently validated on every read. This keeps
    /// user-chosen folders (home subdirectories, shared drives, arbitrary
    /// drive roots) usable while preserving file-level secrecy.
    ///
    /// # Errors
    /// Returns [`ProtectionError`] when the directory cannot be safely used.
    fn ensure_owner_only_directory(&self, path: &ProtectedPathBuf) -> Result<(), ProtectionError>;

    /// Deletes a file only when it is a regular file owned by the current
    /// user. Used for non-destructive cleanup of artifacts conclusively
    /// created by a failed operation. Never follows symlinks.
    ///
    /// # Errors
    /// Returns [`ProtectionError`] when the file cannot be safely removed.
    fn delete_regular_file(&self, path: &ProtectedPathBuf) -> Result<(), ProtectionError>;

    /// Removes a directory only when it is already empty. This is a cleanup
    /// primitive, not recursive deletion: implementations must never remove
    /// directory contents or follow symlinks.
    ///
    /// # Errors
    /// Returns [`ProtectionError`] when the path is not an empty real
    /// directory or cannot be safely removed.
    fn remove_empty_directory(&self, path: &ProtectedPathBuf) -> Result<(), ProtectionError>;

    /// Resolves the canonical form of a path for collision comparison:
    /// absolute, with the parent directory chain resolved through the platform
    /// realpath when it exists, and the final component preserved lexically.
    /// No validation of occupancy or safety is implied.
    ///
    /// # Errors
    /// Returns [`ProtectionError`] with kind `InvalidPath` when the path is
    /// structurally unusable.
    fn canonicalize_for_comparison(
        &self,
        path: &Path,
    ) -> Result<std::path::PathBuf, ProtectionError>;

    /// Resolves the canonical operational filesystem path without applying
    /// case-insensitive comparison normalization. The result preserves the
    /// platform's real path casing and is suitable for constructing sibling
    /// artifacts such as lock files.
    ///
    /// # Errors
    /// Returns [`ProtectionError`] with kind `InvalidPath` when the path is
    /// structurally unusable.
    fn canonicalize_operational(&self, path: &Path) -> Result<std::path::PathBuf, ProtectionError>;
}

/// Opaque cross-process lock guard. Dropping the guard releases exactly the
/// acquired lock.
pub trait LockGuard: Send {
    /// Stable non-secret lock identifier for diagnostics.
    fn lock_id(&self) -> &str;
}

/// Cross-process mutual exclusion boundary.
pub trait LockPort: Send + Sync {
    /// Acquires the lock at `path` or fails immediately. Implementations
    /// create the lock file exclusively with owner-only permissions and never
    /// delete another process's lock merely because it exists. Lock metadata
    /// is non-secret diagnostic content (for example the owning process id
    /// and acquisition time).
    ///
    /// # Errors
    /// Returns [`ProtectionError`] with kind `Busy` when the lock is held or
    /// its state is ambiguous, or `OperationFailed` for other I/O failure.
    fn try_acquire(
        &self,
        path: &ProtectedPathBuf,
        metadata: &[u8],
    ) -> Result<Box<dyn LockGuard>, ProtectionError>;
}

#[cfg(test)]
mod tests {
    use super::{PathOccupant, ProtectionError, ProtectionErrorKind};

    #[test]
    fn error_kind_is_stable() {
        let error = ProtectionError::new(ProtectionErrorKind::Busy, "held");
        assert_eq!(error.kind(), ProtectionErrorKind::Busy);
        assert_eq!(error.message(), "held");
    }

    #[test]
    fn vacancy_predicate() {
        assert!(PathOccupant::Vacant.is_vacant());
        assert!(!PathOccupant::Directory.is_vacant());
    }
}
