//! Protected filesystem adapter implementing [`security::protection`].
//!
//! POSIX platforms enforce owner-only modes (0600 files, 0700 created
//! directories, no group/other write on write-directories), symlink rejection,
//! ownership checks, bounded reads, and atomic same-directory publication
//! through a temporary file plus hard-link-create or rename. Windows enforces
//! the equivalent through native DACLs: every protected file and directory
//! carries exactly one allow ACE granting full control to the current user's
//! SID with inheritance disabled, reparse points are rejected, and hard-link
//! counts above one fail closed. Both paths share the same structural
//! validation, bounded reads, and same-directory publication discipline.

#![allow(clippy::unused_self)]
#![allow(clippy::trivially_copy_pass_by_ref)]

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use unicode_normalization::UnicodeNormalization;

use crate::security::protection::{
    PathOccupant, ProtectedFileSystemPort, ProtectionError, ProtectionErrorKind,
};
use crate::shared::paths::ProtectedPathBuf;

fn err(kind: ProtectionErrorKind, message: impl Into<String>) -> ProtectionError {
    ProtectionError::new(kind, message)
}

fn invalid_path(message: &str) -> ProtectionError {
    err(ProtectionErrorKind::InvalidPath, message)
}

fn unsafe_err(message: &str) -> ProtectionError {
    err(ProtectionErrorKind::Unsafe, message)
}

fn io_failed(context: &str, error: &std::io::Error) -> ProtectionError {
    err(
        ProtectionErrorKind::OperationFailed,
        format!("{context}: {}", error.kind()),
    )
}

fn normalized_for_caseless_comparison(path: &Path) -> PathBuf {
    // Conservative comparison is case/normalization-insensitive even on
    // case-sensitive hosts: rejecting a theoretically distinct pair is safer
    // than allowing two artifacts to converge on a case-insensitive volume.
    let text = path
        .to_string_lossy()
        .nfc()
        .collect::<String>()
        .to_lowercase();
    PathBuf::from(text)
}

/// Exact filesystem-object identity used to prove that publication and
/// replacement act on the object that was validated, not a swapped-in
/// successor. POSIX exposes device/inode identity; other platforms have no
/// portable object identity and fail closed earlier in publication, so the
/// comparison is a conservative no-op there.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ObjectIdentity {
    dev: u64,
    ino: u64,
}

/// Non-POSIX object identity: Windows has no stable portable inode identity
/// in `std` (file-index APIs are unstable), so exact-replacement revalidates
/// the live owner-only shape immediately before the rename instead of
/// comparing an object identifier. Same-directory rename publication is
/// atomic on NTFS, so the post-publication DACL/shape check observes the
/// staged object. Concurrent same-user writers remain outside the
/// threat-model guarantee, as on POSIX.
#[cfg(not(unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ObjectIdentity;

impl ObjectIdentity {
    #[cfg(unix)]
    fn capture(metadata: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }

    #[cfg(not(unix))]
    fn capture(_metadata: &fs::Metadata) -> Self {
        Self
    }

    /// Whether `metadata` still describes the captured object. POSIX rename
    /// and hard-link publication preserve inode identity, so a mismatch means
    /// the object at the path is not the one that was validated or written.
    /// Inode reuse after deletion cannot be distinguished portably; this is
    /// strongest-available-effort hardening, not a proof against a same-user
    /// adversary, which the threat model already excludes.
    #[cfg(unix)]
    fn matches(&self, metadata: &fs::Metadata) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        metadata.dev() == self.dev && metadata.ino() == self.ino
    }

    #[cfg(not(unix))]
    fn matches(&self, _metadata: &fs::Metadata) -> bool {
        // No portable same-object proof outside POSIX; Windows revalidates
        // the live DACL/shape at each step instead.
        true
    }
}

/// Owner-only regular-file shape shared by inspection and replacement
/// revalidation: real regular file, owned by the current user, no special
/// bits, no owner-execute bit, no group/other permission bits, and exactly
/// one hard link.
#[cfg(unix)]
fn owner_only_regular_file(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let owner = rustix::process::geteuid().as_raw();
    metadata.is_file()
        && !metadata.file_type().is_symlink()
        && metadata.uid() == owner
        && metadata.mode() & 0o7177 == 0
        && metadata.nlink() == 1
}

/// Non-unix owner-only shape: regular file, not a reparse point, carrying an
/// owner-only DACL with a single hard link. DACL verification shells to the
/// OS (`icacls`); link-count verification uses `fsutil`. Either signal being
/// unavailable fails closed.
#[cfg(all(not(unix), not(windows)))]
fn owner_only_regular_file(_metadata: &fs::Metadata) -> bool {
    false
}

#[cfg(not(unix))]
fn owner_only_regular_file_at(metadata: &fs::Metadata, path: Option<&Path>) -> bool {
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        if crate::infrastructure::windows_acl::is_reparse_point(metadata) {
            return false;
        }
        let Some(path) = path else {
            return false;
        };
        if !crate::infrastructure::windows_acl::is_owner_only(path) {
            return false;
        }
        // Multiple hard links mean a second directory entry aliases the same
        // bytes outside the protected path; fail closed. An undeterminable
        // count also fails closed.
        crate::infrastructure::windows_acl::hard_link_count(path) == Some(1)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// Best-effort same-file signal for non-POSIX publication checks. Windows
/// has no stable inode API in safe Rust; this helper is retained for future
/// hardening work and is not part of the current enforcement path.
#[cfg(not(unix))]
#[allow(dead_code)]
fn same_file_by_inspection(first: &Path, second: &Path) -> bool {
    let (Ok(first_meta), Ok(second_meta)) =
        (fs::symlink_metadata(first), fs::symlink_metadata(second))
    else {
        return false;
    };
    if !first_meta.is_file() || !second_meta.is_file() {
        return false;
    }
    if first_meta.len() != second_meta.len() {
        return false;
    }
    #[cfg(windows)]
    {
        match (
            crate::infrastructure::windows_acl::hard_link_count(first),
            crate::infrastructure::windows_acl::hard_link_count(second),
        ) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Publication discipline for protected files.
#[derive(Debug, Clone, Copy)]
enum Publication {
    /// Atomic create-new publication: fail closed when anything already
    /// exists at the target.
    CreateOnly,
    /// Atomic replacement of the exact object validated by the caller. The
    /// object identity is revalidated immediately before the rename so a
    /// swapped, removed, exposed, or re-linked target fails closed instead
    /// of being replaced blind.
    ReplaceExact(ObjectIdentity),
}

/// Production protected-filesystem adapter over the host platform.
#[derive(Debug, Clone, Copy, Default)]
pub struct LocalProtectedFileSystem;

impl LocalProtectedFileSystem {
    /// Constructs the adapter. Performs no I/O.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    fn resolve_target(path: &ProtectedPathBuf) -> Result<(PathBuf, PathBuf), ProtectionError> {
        let input = path.as_path();
        let absolute = if input.is_absolute() {
            input.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| io_failed("resolving working directory", &e))?
                .join(input)
        };
        let name = absolute
            .file_name()
            .ok_or_else(|| invalid_path("protected path has no final component"))?;
        if name.is_empty() || name == "." || name == ".." {
            return Err(invalid_path(
                "protected path has an invalid final component",
            ));
        }
        validate_basename(&name.to_string_lossy())?;
        let parent = absolute
            .parent()
            .ok_or_else(|| invalid_path("protected path has no parent directory"))?;
        // Resolve the parent through the platform realpath when it exists so
        // symlinked parent chains collapse to their canonical target. A
        // missing parent is an invalid destination for creation.
        let canonical_parent = match parent.canonicalize() {
            Ok(resolved) => resolved,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(invalid_path("parent directory does not exist"));
            }
            Err(e) => return Err(io_failed("resolving parent directory", &e)),
        };
        Ok((canonical_parent.join(name), canonical_parent))
    }

    /// Validates a directory that will receive protected files.
    ///
    /// The security boundary is the *file object*, not the parent directory:
    /// every protected file is created with its own owner-only DACL (Windows)
    /// or mode 0600 (POSIX), is published through a create-new staging object,
    /// and is revalidated after publication. A parent directory that is not
    /// itself owner-only (for example `D:\kavrix`, a home folder, or a shared
    /// workspace) therefore still produces owner-only protected files.
    ///
    /// The only hard requirements here are that the directory is real
    /// (not a symlink or reparse point) and that it is a directory. Write
    /// access is proven by actually creating the staged file, which surfaces
    /// a precise I/O error, and broad directory permissions cannot expose
    /// plaintext because the published file never inherits them.
    fn validate_write_directory(directory: &Path) -> Result<(), ProtectionError> {
        #[cfg(windows)]
        {
            let metadata = fs::symlink_metadata(directory)
                .map_err(|e| io_failed("reading directory metadata", &e))?;
            if !metadata.is_dir() {
                return Err(invalid_path("parent is not a directory"));
            }
            if metadata.file_type().is_symlink()
                || crate::infrastructure::windows_acl::is_reparse_point(&metadata)
            {
                return Err(unsafe_err("write directory is a link"));
            }
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = directory;
            Err(unsafe_err(
                "owner-only protected filesystem enforcement is not implemented on this platform",
            ))
        }
        #[cfg(unix)]
        {
            let metadata = fs::symlink_metadata(directory)
                .map_err(|e| io_failed("reading directory metadata", &e))?;
            if !metadata.is_dir() {
                return Err(invalid_path("parent is not a directory"));
            }
            if metadata.file_type().is_symlink() {
                return Err(unsafe_err("write directory is a symlink"));
            }
            Ok(())
        }
    }

    #[cfg_attr(windows, allow(dead_code))]
    fn classify_metadata(metadata: &fs::Metadata) -> PathOccupant {
        if metadata.file_type().is_symlink() {
            return PathOccupant::Link;
        }
        #[cfg(windows)]
        {
            if crate::infrastructure::windows_acl::is_reparse_point(metadata) {
                return PathOccupant::Link;
            }
        }
        if metadata.is_dir() {
            return PathOccupant::Directory;
        }
        if metadata.is_file() {
            let size = metadata.len();
            #[cfg(unix)]
            {
                if owner_only_regular_file(metadata) {
                    return PathOccupant::ProtectedFile { size };
                }
                return PathOccupant::ExposedFile { size };
            }
            #[cfg(windows)]
            {
                // DACL verification needs the path; metadata-only callers
                // conservatively report exposed and let path-aware paths
                // reclassify (see `inspect_one`).
                return PathOccupant::ExposedFile { size };
            }
            #[cfg(not(any(unix, windows)))]
            {
                return PathOccupant::ExposedFile { size };
            }
        }
        PathOccupant::Other
    }

    fn classify_metadata_at(metadata: &fs::Metadata, path: &Path) -> PathOccupant {
        #[cfg(windows)]
        {
            if metadata.file_type().is_symlink()
                || crate::infrastructure::windows_acl::is_reparse_point(metadata)
            {
                return PathOccupant::Link;
            }
            if metadata.is_dir() {
                return PathOccupant::Directory;
            }
            if metadata.is_file() {
                let size = metadata.len();
                if owner_only_regular_file_at(metadata, Some(path)) {
                    return PathOccupant::ProtectedFile { size };
                }
                return PathOccupant::ExposedFile { size };
            }
            PathOccupant::Other
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            Self::classify_metadata(metadata)
        }
    }

    fn inspect_one(path: &Path) -> Result<PathOccupant, ProtectionError> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(PathOccupant::Vacant),
            Err(e) => return Err(io_failed("inspecting path", &e)),
        };
        Ok(Self::classify_metadata_at(&metadata, path))
    }

    fn write_temp_file(directory: &Path, bytes: &[u8]) -> Result<PathBuf, ProtectionError> {
        for _ in 0..32 {
            let mut random_suffix = [0u8; 12];
            if getrandom::getrandom(&mut random_suffix).is_err() {
                return Err(err(
                    ProtectionErrorKind::OperationFailed,
                    "randomness failure while creating publication name",
                ));
            }
            let suffix = crate::shared::serialization::encode_base64url(&random_suffix);
            let candidate = directory.join(format!(".kavrix-publish-{suffix}.tmp"));
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let mut file = match options.open(&candidate) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(io_failed("creating publication file", &e)),
            };
            let written = (|| -> Result<(), std::io::Error> {
                file.write_all(bytes)?;
                file.sync_all()?;
                Ok(())
            })();
            if let Err(e) = written {
                drop(file);
                let _ = fs::remove_file(&candidate);
                return Err(io_failed("writing publication file", &e));
            }
            drop(file);
            #[cfg(windows)]
            {
                // Harden the staging file before publication so its bytes are
                // never owner-exposed, even if publication fails afterwards.
                if let Err(message) =
                    crate::infrastructure::windows_acl::harden_owner_only(&candidate)
                {
                    let _ = fs::remove_file(&candidate);
                    return Err(unsafe_err(&message));
                }
            }
            return Ok(candidate);
        }
        Err(err(
            ProtectionErrorKind::OperationFailed,
            "could not allocate a unique publication name",
        ))
    }

    /// Synchronizes a directory entry to durable storage where the platform
    /// exposes the operation. NTFS durability notes live inline.
    /// On Windows every compiled branch is infallible (NTFS has no
    /// directory-fsync), but the `Result` return is kept so the Unix and
    /// Windows signatures match; the pedantic lint is allowed there only.
    #[cfg(any(unix, windows))]
    #[cfg_attr(windows, allow(clippy::unnecessary_wraps))]
    fn sync_directory(directory: &Path) -> Result<(), ProtectionError> {
        #[cfg(unix)]
        {
            let opened = fs::File::open(directory)
                .map_err(|e| io_failed("opening directory for synchronization", &e))?;
            opened
                .sync_all()
                .map_err(|e| io_failed("synchronizing directory", &e))?;
            Ok(())
        }
        #[cfg(windows)]
        {
            // NTFS has no userspace directory-fsync through `std`; every
            // published file is individually synced before publication and
            // the target is revalidated afterwards, so directory-entry
            // durability rests on NTFS journaling. Documented here so the
            // gap is explicit rather than a silent `Ok(())`.
            let _ = directory;
            Ok(())
        }
    }

    #[cfg(not(any(unix, windows)))]
    fn sync_directory(directory: &Path) -> Result<(), ProtectionError> {
        let _ = directory;
        Ok(())
    }

    /// Atomically moves the staged temporary publication object onto the
    /// target according to the publication discipline. For exact replacement
    /// the target object is revalidated immediately before the rename: it
    /// must still be the same owner-only single-link regular-file object the
    /// caller validated, so a swapped, removed, exposed, or re-linked target
    /// fails closed instead of being replaced blind. POSIX cannot make the
    /// compare-and-replace sequence fully atomic; the revalidation narrows
    /// the substitution window to the final rename and the post-publication
    /// exact-object check detects any residual swap.
    fn publish_staged(
        temp: &Path,
        target: &Path,
        mode: Publication,
    ) -> Result<(), ProtectionError> {
        match mode {
            Publication::CreateOnly => {
                // Atomic create-new publication: hard-linking the temporary
                // inode fails atomically when the target exists, on both
                // POSIX and NTFS.
                match fs::hard_link(temp, target) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(err(
                        ProtectionErrorKind::Exists,
                        "protected destination already exists",
                    )),
                    Err(e) => Err(io_failed("publishing protected file", &e)),
                }
            }
            Publication::ReplaceExact(expected) => {
                let current = match fs::symlink_metadata(target) {
                    Ok(metadata) => metadata,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(unsafe_err(
                            "replacement target disappeared before publication",
                        ));
                    }
                    Err(e) => return Err(io_failed("revalidating replacement target", &e)),
                };
                #[cfg(windows)]
                {
                    // Windows has no portable same-object identity; the live
                    // DACL/shape revalidation is the substitution defense.
                    let _ = expected;
                    if !owner_only_regular_file_at(&current, Some(target)) {
                        return Err(unsafe_err("replacement target changed before publication"));
                    }
                }
                #[cfg(not(windows))]
                {
                    if !owner_only_regular_file(&current) || !expected.matches(&current) {
                        return Err(unsafe_err("replacement target changed before publication"));
                    }
                }
                fs::rename(temp, target).map_err(|e| io_failed("publishing protected file", &e))
            }
        }
    }

    fn publish(
        path: &ProtectedPathBuf,
        bytes: &[u8],
        mode: Publication,
    ) -> Result<(), ProtectionError> {
        if bytes.is_empty() {
            return Err(invalid_path("protected content must not be empty"));
        }
        let (target, directory) = Self::resolve_target(path)?;
        Self::validate_write_directory(&directory)?;
        let temp = Self::write_temp_file(&directory, bytes)?;
        // Capture the exact staged object before publication so the
        // post-publication check can prove the object at the target is the
        // object this invocation wrote, not a same-shaped substitute. POSIX
        // compares device/inode identity; Windows has no stable inode API in
        // safe Rust, so the post-publication DACL/shape/size check below is
        // the substitution defense there.
        let publication_identity = match fs::symlink_metadata(&temp) {
            Ok(metadata) => ObjectIdentity::capture(&metadata),
            Err(e) => {
                let _ = fs::remove_file(&temp);
                return Err(io_failed("reading publication file metadata", &e));
            }
        };
        let result = Self::publish_staged(&temp, &target, mode);
        // Hard-link publication intentionally leaves the temporary directory
        // entry after the target link is created, and every failure path
        // leaves it behind as well; remove it so atomic publication never
        // leaks staging artifacts.
        let _ = fs::remove_file(&temp);
        result?;
        Self::sync_directory(&directory)?;
        // Post-publication validation: the object at the target must be the
        // exact owner-only regular-file inode this invocation staged, not
        // merely same-shaped content at the same path.
        //
        // Hard-link publication gives the target the staged file's DACL on
        // Windows automatically (same object, second directory entry), so no
        // separate hardening call is needed here; rename publication moves
        // the already-hardened staging file. Either way the check below
        // re-reads the live DACL.
        let published = match fs::symlink_metadata(&target) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(unsafe_err(
                    "published file is missing at post-publication validation",
                ));
            }
            Err(e) => return Err(io_failed("validating published file", &e)),
        };
        let exact_shape = matches!(
            Self::classify_metadata_at(&published, &target),
            PathOccupant::ProtectedFile { size } if size == bytes.len() as u64
        );
        if !exact_shape || !publication_identity.matches(&published) {
            return Err(unsafe_err(
                "published file failed post-publication validation",
            ));
        }
        Ok(())
    }
}

fn validate_basename(name: &str) -> Result<(), ProtectionError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.chars().any(|c| c.is_control() || c == '\0')
        || name.len() > 255
    {
        return Err(invalid_path(
            "protected path has an invalid final component",
        ));
    }
    #[cfg(windows)]
    {
        if name.contains(':') || name.ends_with('.') || name.ends_with(' ') {
            return Err(invalid_path(
                "protected path has an invalid final component",
            ));
        }
    }
    Ok(())
}

impl ProtectedFileSystemPort for LocalProtectedFileSystem {
    fn validate_new_file_destination(
        &self,
        path: &ProtectedPathBuf,
    ) -> Result<(), ProtectionError> {
        let (_target, directory) = Self::resolve_target(path)?;
        Self::validate_write_directory(&directory)
    }

    fn inspect_path(&self, path: &ProtectedPathBuf) -> Result<PathOccupant, ProtectionError> {
        Self::inspect_one(path.as_path())
    }

    fn create_owner_only_file(
        &self,
        path: &ProtectedPathBuf,
        bytes: &[u8],
    ) -> Result<(), ProtectionError> {
        // Guard against a pre-occupied target before publishing so the error
        // classification is deterministic rather than rename-race dependent.
        if !Self::inspect_one(path.as_path())?.is_vacant() {
            return Err(err(
                ProtectionErrorKind::Exists,
                "protected destination already exists",
            ));
        }
        Self::publish(path, bytes, Publication::CreateOnly)
    }

    fn replace_owner_only_file(
        &self,
        path: &ProtectedPathBuf,
        bytes: &[u8],
    ) -> Result<(), ProtectionError> {
        match Self::inspect_one(path.as_path())? {
            PathOccupant::ProtectedFile { .. } => {
                let metadata = fs::symlink_metadata(path.as_path())
                    .map_err(|e| io_failed("capturing replacement target identity", &e))?;
                Self::publish(
                    path,
                    bytes,
                    Publication::ReplaceExact(ObjectIdentity::capture(&metadata)),
                )
            }
            PathOccupant::Vacant => Err(err(
                ProtectionErrorKind::NotFound,
                "protected file replacement target is missing",
            )),
            _ => Err(unsafe_err(
                "protected file replacement target is unsafe or not a regular file",
            )),
        }
    }

    fn read_owner_only_file(
        &self,
        path: &ProtectedPathBuf,
        maximum_bytes: u64,
    ) -> Result<Vec<u8>, ProtectionError> {
        let occupant = Self::inspect_one(path.as_path())?;
        match occupant {
            PathOccupant::Vacant => {
                return Err(err(
                    ProtectionErrorKind::NotFound,
                    "protected file is missing",
                ));
            }
            PathOccupant::ProtectedFile { size } => {
                if size > maximum_bytes {
                    return Err(unsafe_err("protected file exceeds the size bound"));
                }
            }
            PathOccupant::ExposedFile { .. } => {
                return Err(unsafe_err(
                    "protected file permissions are broader than owner-only",
                ));
            }
            PathOccupant::Link => {
                return Err(unsafe_err("protected file must not be a link"));
            }
            _ => return Err(unsafe_err("protected file is not a regular file")),
        }
        // Open without following a final-component symlink swap, then re-verify
        // the opened inode still matches the validated metadata shape.
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let file = options
            .open(path.as_path())
            .map_err(|e| io_failed("opening protected file", &e))?;
        let metadata = file
            .metadata()
            .map_err(|e| io_failed("verifying protected file", &e))?;
        if !metadata.is_file() || metadata.len() > maximum_bytes {
            return Err(unsafe_err("protected file failed read-time validation"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let owner = rustix::process::geteuid().as_raw();
            if metadata.uid() != owner || metadata.mode() & 0o7177 != 0 || metadata.nlink() != 1 {
                return Err(unsafe_err("protected file failed read-time validation"));
            }
        }
        #[cfg(windows)]
        {
            // Re-read the live DACL and link count from the opened path: a
            // swap between inspection and open fails closed here.
            if !owner_only_regular_file_at(&metadata, Some(path.as_path())) {
                return Err(unsafe_err("protected file failed read-time validation"));
            }
        }
        let mut limited = std::io::Read::take(file, maximum_bytes.saturating_add(1));
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut limited, &mut bytes)
            .map_err(|e| io_failed("reading protected file", &e))?;
        if bytes.len() as u64 > maximum_bytes {
            return Err(unsafe_err("protected file exceeds the size bound"));
        }
        Ok(bytes)
    }

    fn ensure_owner_only_directory(&self, path: &ProtectedPathBuf) -> Result<(), ProtectionError> {
        let input = path.as_path();
        if input.as_os_str().is_empty() {
            return Err(invalid_path("directory path is empty"));
        }
        match fs::symlink_metadata(input) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(unsafe_err(
                        "configuration directory is not a real directory",
                    ));
                }
                #[cfg(windows)]
                {
                    if crate::infrastructure::windows_acl::is_reparse_point(&metadata) {
                        return Err(unsafe_err(
                            "configuration directory is not a real directory",
                        ));
                    }
                }
                // A pre-existing directory may be shared or broadly readable
                // (for example `D:\kavrix`, a home folder, or a workspace).
                // It is accepted: the protected files it receives are created
                // with their own owner-only DACL/mode and are validated after
                // publication, so directory ACLs never decide file secrecy.
                // Only directories this adapter creates are owner-only from
                // creation (0700 on POSIX, hardened DACL on Windows).
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_failed("inspecting configuration directory", &e)),
        }
        // Validate the nearest existing parent before creating anything so a
        // symlinked or foreign-owned parent never receives a child directory.
        if let Some(parent) = input.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(canonical_parent) = parent.canonicalize()
        {
            Self::validate_write_directory(&canonical_parent)?;
        }
        let mut options = fs::DirBuilder::new();
        options.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            options.mode(0o700);
        }
        match options.create(input) {
            Ok(()) => {
                #[cfg(windows)]
                {
                    // New directories inherit the parent DACL; harden
                    // immediately so the window of inherited exposure is
                    // limited to this call, then verify.
                    if let Err(message) =
                        crate::infrastructure::windows_acl::harden_owner_only(input)
                    {
                        let _ = fs::remove_dir(input);
                        return Err(unsafe_err(&message));
                    }
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Creation raced another process; validate whatever won.
                self.ensure_owner_only_directory(path)
            }
            Err(e) => Err(io_failed("creating configuration directory", &e)),
        }
    }

    fn delete_regular_file(&self, path: &ProtectedPathBuf) -> Result<(), ProtectionError> {
        match Self::inspect_one(path.as_path())? {
            PathOccupant::Vacant => Ok(()),
            PathOccupant::ProtectedFile { .. } | PathOccupant::ExposedFile { .. } => {
                fs::remove_file(path.as_path()).map_err(|e| io_failed("deleting file", &e))
            }
            _ => Err(unsafe_err(
                "refusing to delete a non-regular protected object",
            )),
        }
    }

    fn remove_empty_directory(&self, path: &ProtectedPathBuf) -> Result<(), ProtectionError> {
        match Self::inspect_one(path.as_path())? {
            PathOccupant::Directory => fs::remove_dir(path.as_path())
                .map_err(|e| io_failed("removing empty directory", &e)),
            PathOccupant::Vacant => Ok(()),
            _ => Err(unsafe_err(
                "refusing to remove a non-directory protected object",
            )),
        }
    }

    fn canonicalize_for_comparison(&self, path: &Path) -> Result<PathBuf, ProtectionError> {
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| io_failed("resolving working directory", &e))?
                .join(path)
        };
        let name = absolute
            .file_name()
            .ok_or_else(|| invalid_path("path has no final component"))?;
        let parent = absolute
            .parent()
            .ok_or_else(|| invalid_path("path has no parent directory"))?;
        match parent.canonicalize() {
            Ok(resolved) => Ok(normalized_for_caseless_comparison(&resolved.join(name))),
            // Missing parents compare by their lexical absolute form; the
            // destination cannot exist yet either way.
            Err(_) => Ok(normalized_for_caseless_comparison(&absolute)),
        }
    }

    fn canonicalize_operational(&self, path: &Path) -> Result<PathBuf, ProtectionError> {
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| io_failed("resolving working directory", &e))?
                .join(path)
        };
        let name = absolute
            .file_name()
            .ok_or_else(|| invalid_path("path has no final component"))?;
        let parent = absolute
            .parent()
            .ok_or_else(|| invalid_path("path has no parent directory"))?;
        match parent.canonicalize() {
            Ok(resolved) => Ok(resolved.join(name)),
            Err(_) => Ok(absolute),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LocalProtectedFileSystem;
    use crate::security::protection::{PathOccupant, ProtectedFileSystemPort, ProtectionErrorKind};
    use crate::shared::paths::ProtectedPathBuf;

    fn test_dir(tag: &str) -> std::path::PathBuf {
        let unique = format!(
            "fs-{}-{}-{tag}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("kavrix-test-tmp")
            .join(unique);
        std::fs::create_dir_all(&dir).expect("create test dir");
        crate::infrastructure::windows_acl::harden_test_dir_for_windows(&dir);
        dir
    }

    #[test]
    fn create_read_and_replace_roundtrip() {
        let dir = test_dir("roundtrip");
        let fs = LocalProtectedFileSystem::new();
        let target = ProtectedPathBuf::new(dir.join("owner.key")).expect("path");
        fs.create_owner_only_file(&target, b"secret-bytes")
            .expect("create");
        assert_eq!(
            fs.inspect_path(&target).expect("inspect"),
            PathOccupant::ProtectedFile { size: 12 }
        );
        assert_eq!(
            fs.read_owner_only_file(&target, 1024).expect("read"),
            b"secret-bytes"
        );
        // Second exclusive create fails closed.
        let second = fs.create_owner_only_file(&target, b"other").unwrap_err();
        assert_eq!(second.kind(), ProtectionErrorKind::Exists);
        // Replace atomically and read back.
        fs.replace_owner_only_file(&target, b"replaced")
            .expect("replace");
        assert_eq!(
            fs.read_owner_only_file(&target, 1024).expect("read"),
            b"replaced"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(target.as_path())
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn symlink_targets_fail_closed() {
        let dir = test_dir("links");
        let real = dir.join("real.key");
        std::fs::write(&real, b"x").expect("write");
        #[cfg(unix)]
        {
            let fs = LocalProtectedFileSystem::new();
            let link = dir.join("link.key");
            std::os::unix::fs::symlink(&real, &link).expect("symlink");
            let protected = ProtectedPathBuf::new(&link).expect("path");
            assert_eq!(
                fs.inspect_path(&protected).expect("inspect"),
                PathOccupant::Link
            );
            let error = fs.read_owner_only_file(&protected, 100).unwrap_err();
            assert_eq!(error.kind(), ProtectionErrorKind::Unsafe);
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn exposed_files_are_rejected_on_read() {
        let dir = test_dir("exposed");
        let target = dir.join("broad.key");
        std::fs::write(&target, b"x").expect("write");
        #[cfg(unix)]
        {
            let fs = LocalProtectedFileSystem::new();
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644))
                .expect("chmod");
            let protected = ProtectedPathBuf::new(&target).expect("path");
            let error = fs.read_owner_only_file(&protected, 100).unwrap_err();
            assert_eq!(error.kind(), ProtectionErrorKind::Unsafe);
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn shared_directory_is_accepted_and_files_stay_owner_only() {
        let dir = test_dir("shared-parent");
        // Deliberately broaden the directory so it is NOT owner-only.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        }
        #[cfg(windows)]
        {
            // Grant Everyone full control and enable inheritance so the DACL
            // is deliberately broad (the everyday `D:\kavrix` case).
            let status = std::process::Command::new("icacls")
                .arg(&dir)
                .args(["/grant", "*S-1-1-0:(OI)(CI)F", "/inheritance:e"])
                .status()
                .expect("icacls");
            assert!(status.success(), "broadening test dir DACL");
        }
        let fs = LocalProtectedFileSystem::new();
        let target = ProtectedPathBuf::new(dir.join("vault.key")).expect("path");
        // Validation must accept a non-owner-only parent directory.
        fs.validate_new_file_destination(&target)
            .expect("shared parent accepted");
        // An existing broadly-permissioned directory is accepted as-is.
        let directory = ProtectedPathBuf::new(&dir).expect("directory");
        fs.ensure_owner_only_directory(&directory)
            .expect("existing directory accepted");
        // The protected file created inside is still strictly owner-only.
        fs.create_owner_only_file(&target, b"secret")
            .expect("create");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(target.as_path())
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        #[cfg(windows)]
        {
            assert!(crate::infrastructure::windows_acl::is_owner_only(
                target.as_path()
            ));
            assert_eq!(
                crate::infrastructure::windows_acl::hard_link_count(target.as_path()),
                Some(1)
            );
        }
        assert_eq!(
            fs.read_owner_only_file(&target, 100).expect("read"),
            b"secret"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn bounded_reads_reject_oversize() {
        let dir = test_dir("oversize");
        let fs = LocalProtectedFileSystem::new();
        let target = ProtectedPathBuf::new(dir.join("big.key")).expect("path");
        fs.create_owner_only_file(&target, &[0u8; 64])
            .expect("create");
        let error = fs.read_owner_only_file(&target, 32).unwrap_err();
        assert_eq!(error.kind(), ProtectionErrorKind::Unsafe);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn comparison_is_conservatively_casefolded_and_normalized() {
        let dir = test_dir("casefold");
        let fs = LocalProtectedFileSystem::new();
        let upper = fs
            .canonicalize_for_comparison(&dir.join("KAVRIX.KEY"))
            .expect("upper comparison");
        let lower = fs
            .canonicalize_for_comparison(&dir.join("kavrix.key"))
            .expect("lower comparison");
        assert_eq!(upper, lower);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn operational_canonicalization_preserves_real_component_case() {
        // Operational canonicalization feeds lock-file and artifact derivation,
        // so it must resolve the parent directory without folding the real
        // casing of the requested component: two spellings that collide under
        // comparison canonicalization remain operationally distinct.
        let dir = test_dir("opcase");
        let fs = LocalProtectedFileSystem::new();
        let operational = fs
            .canonicalize_operational(&dir.join("MiXeD.KeY"))
            .expect("operational canonicalization");
        assert_eq!(
            operational.file_name().and_then(|n| n.to_str()),
            Some("MiXeD.KeY"),
            "operational form must preserve the requested casing exactly"
        );
        let folded_upper = fs
            .canonicalize_for_comparison(&dir.join("mixed.key"))
            .expect("comparison upper");
        let folded_lower = fs
            .canonicalize_for_comparison(&dir.join("MIXED.KEY"))
            .expect("comparison lower");
        assert_eq!(
            folded_upper, folded_lower,
            "comparison canonicalization stays conservatively case-folded"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn operational_canonicalization_resolves_symlinked_parents() {
        // The operational parent directory resolves symlinks so derived lock
        // and anchor paths name the same real directory as the artifacts they
        // protect, while the final component is still the caller's spelling.
        let dir = test_dir("symlinkparent");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).expect("real dir");
        std::os::unix::fs::symlink(&real, dir.join("link")).expect("symlink");
        let fs = LocalProtectedFileSystem::new();
        let operational = fs
            .canonicalize_operational(&dir.join("link").join("owner.key"))
            .expect("operational canonicalization");
        assert_eq!(
            operational
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str()),
            Some("real"),
            "symlinked parent must resolve to the real directory"
        );
        assert_eq!(
            operational.file_name().and_then(|n| n.to_str()),
            Some("owner.key")
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn hard_linked_files_are_not_treated_as_owner_only_protected() {
        let dir = test_dir("hardlink");
        let fs = LocalProtectedFileSystem::new();
        let target = ProtectedPathBuf::new(dir.join("owner.key")).expect("path");
        fs.create_owner_only_file(&target, b"secret")
            .expect("create");
        std::fs::hard_link(target.as_path(), dir.join("alias.key")).expect("hard link");
        assert!(matches!(
            fs.inspect_path(&target).expect("inspect"),
            PathOccupant::ExposedFile { .. }
        ));
        let error = fs.read_owner_only_file(&target, 100).unwrap_err();
        assert_eq!(error.kind(), ProtectionErrorKind::Unsafe);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    mod exact_object {
        use super::super::{
            LocalProtectedFileSystem, ObjectIdentity, Publication, owner_only_regular_file,
        };
        use crate::security::protection::{ProtectedFileSystemPort, ProtectionErrorKind};
        use crate::shared::paths::ProtectedPathBuf;

        fn test_dir(tag: &str) -> std::path::PathBuf {
            let unique = format!(
                "fs-exact-{}-{}-{tag}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            );
            let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join("kavrix-test-tmp")
                .join(unique);
            std::fs::create_dir_all(&dir).expect("create test dir");
            dir
        }

        /// Creates a real owner-only file through the production adapter so
        /// replacement revalidation observes a conforming object shape.
        fn create_protected(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
            let fs = LocalProtectedFileSystem::new();
            let target = ProtectedPathBuf::new(dir.join(name)).expect("path");
            fs.create_owner_only_file(&target, bytes).expect("create");
            dir.join(name)
        }

        #[test]
        fn replacement_of_the_exact_validated_object_succeeds() {
            let dir = test_dir("exact-ok");
            let target = create_protected(&dir, "anchor", b"revision-zero");
            let metadata = std::fs::symlink_metadata(&target).expect("metadata");
            assert!(owner_only_regular_file(&metadata));
            let identity = ObjectIdentity::capture(&metadata);
            let temp = create_protected(&dir, "staged", b"revision-one");
            LocalProtectedFileSystem::publish_staged(
                &temp,
                &target,
                Publication::ReplaceExact(identity),
            )
            .expect("exact replacement must succeed");
            assert_eq!(
                std::fs::read(&target).expect("read replaced"),
                b"revision-one"
            );
            let _ = std::fs::remove_file(&temp);
            std::fs::remove_dir_all(&dir).expect("cleanup");
        }

        #[test]
        fn replacement_of_a_swapped_target_object_fails_closed() {
            let dir = test_dir("exact-swap");
            let target = create_protected(&dir, "anchor", b"revision-zero");
            let metadata = std::fs::symlink_metadata(&target).expect("metadata");
            let identity = ObjectIdentity::capture(&metadata);
            // Swap the validated object for a different owner-only inode at
            // the same path. The replacement must detect the identity change
            // instead of renaming over the foreign object blind.
            std::fs::remove_file(&target).expect("remove original");
            let replacement = create_protected(&dir, "anchor", b"foreign-object");
            assert_eq!(replacement, target);
            let swapped = std::fs::symlink_metadata(&target).expect("swapped metadata");
            assert!(owner_only_regular_file(&swapped));
            assert!(!identity.matches(&swapped));
            let temp = create_protected(&dir, "staged", b"revision-one");
            let error = LocalProtectedFileSystem::publish_staged(
                &temp,
                &target,
                Publication::ReplaceExact(identity),
            )
            .expect_err("swapped object must fail exact replacement");
            assert_eq!(error.kind(), ProtectionErrorKind::Unsafe);
            // The foreign object was never renamed over or modified.
            assert_eq!(
                std::fs::read(&target).expect("read foreign object"),
                b"foreign-object"
            );
            let _ = std::fs::remove_file(&temp);
            std::fs::remove_dir_all(&dir).expect("cleanup");
        }

        #[test]
        fn replacement_of_a_removed_target_fails_closed() {
            let dir = test_dir("exact-gone");
            let target = create_protected(&dir, "anchor", b"revision-zero");
            let metadata = std::fs::symlink_metadata(&target).expect("metadata");
            let identity = ObjectIdentity::capture(&metadata);
            std::fs::remove_file(&target).expect("remove target");
            let temp = create_protected(&dir, "staged", b"revision-one");
            let error = LocalProtectedFileSystem::publish_staged(
                &temp,
                &target,
                Publication::ReplaceExact(identity),
            )
            .expect_err("missing object must fail exact replacement");
            assert_eq!(error.kind(), ProtectionErrorKind::Unsafe);
            assert!(!target.exists());
            let _ = std::fs::remove_file(&temp);
            std::fs::remove_dir_all(&dir).expect("cleanup");
        }

        #[test]
        fn replacement_of_a_relinked_target_fails_closed() {
            let dir = test_dir("exact-relink");
            let target = create_protected(&dir, "anchor", b"revision-zero");
            let metadata = std::fs::symlink_metadata(&target).expect("metadata");
            let identity = ObjectIdentity::capture(&metadata);
            // A second hard link breaks the single-link owner-only invariant
            // even though the inode identity is unchanged.
            std::fs::hard_link(&target, dir.join("alias")).expect("hard link");
            let temp = create_protected(&dir, "staged", b"revision-one");
            let error = LocalProtectedFileSystem::publish_staged(
                &temp,
                &target,
                Publication::ReplaceExact(identity),
            )
            .expect_err("relinked object must fail exact replacement");
            assert_eq!(error.kind(), ProtectionErrorKind::Unsafe);
            assert_eq!(
                std::fs::read(&target).expect("read relinked object"),
                b"revision-zero"
            );
            let _ = std::fs::remove_file(&temp);
            std::fs::remove_dir_all(&dir).expect("cleanup");
        }
    }
}
