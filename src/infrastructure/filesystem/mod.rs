//! Protected filesystem port contracts.
//!
//! Path validation alone is not safe publication. Future adapters must verify
//! ownership and platform permissions before reading trust anchors, keys,
//! databases, or configuration, and must write through owner-only temporary
//! files followed by atomic publication.

use crate::infrastructure::InfrastructureError;
use crate::shared::paths::{ProtectedFileKind, ProtectedPathBuf};

/// Owner-only permission requirement for protected files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionRequirement {
    /// Readable and writable only by the owner on platforms with POSIX modes,
    /// or an equivalent owner-only ACL elsewhere.
    OwnerOnly,
    /// Non-secret configuration may be owner-writable but need not be secret-file strict.
    OwnerWritable,
}

/// Expected protected file properties checked before use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedFilePolicy {
    kind: ProtectedFileKind,
    permissions: PermissionRequirement,
    maximum_bytes: u64,
}

impl ProtectedFilePolicy {
    /// Creates a bounded protected-file policy.
    #[must_use]
    pub fn new(
        kind: ProtectedFileKind,
        permissions: PermissionRequirement,
        maximum_bytes: u64,
    ) -> Self {
        Self {
            kind,
            permissions,
            maximum_bytes,
        }
    }

    /// Protected object kind.
    #[must_use]
    pub fn kind(self) -> ProtectedFileKind {
        self.kind
    }

    /// Permission requirement.
    #[must_use]
    pub fn permissions(self) -> PermissionRequirement {
        self.permissions
    }

    /// Maximum file size accepted before parsing.
    #[must_use]
    pub fn maximum_bytes(self) -> u64 {
        self.maximum_bytes
    }
}

/// Bounded bytes read from a protected file after permission validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedFileBytes(Vec<u8>);

impl ProtectedFileBytes {
    /// Creates bounded bytes. Constructing this type is an infrastructure
    /// assertion that the policy checks already happened.
    #[must_use]
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Protected filesystem boundary.
pub trait ProtectedFileSystem: Send + Sync {
    /// Reads after ownership, type, permission, and size checks.
    ///
    /// # Errors
    /// Returns an infrastructure error when the protected file cannot be safely read.
    fn read_protected(
        &self,
        path: &ProtectedPathBuf,
        policy: ProtectedFilePolicy,
    ) -> Result<ProtectedFileBytes, InfrastructureError>;

    /// Atomically publishes bytes with the required permissions. Existing
    /// files are replaced only when the feature explicitly requests overwrite.
    ///
    /// # Errors
    /// Returns an infrastructure error when atomic protected publication fails.
    fn publish_protected(
        &self,
        path: &ProtectedPathBuf,
        policy: ProtectedFilePolicy,
        bytes: &[u8],
        overwrite: bool,
    ) -> Result<(), InfrastructureError>;
}
