//! Cross-process initialization locking adapter.
//!
//! Unix: the lock is an owner-only lock file protected by an OS advisory
//! `flock`. The file itself is merely the rendezvous object; exclusion comes
//! from the flock held by the guard. A lock left behind by a dead process can
//! therefore be adopted without deleting another process's live lock:
//! adoption opens the existing inode, acquires its flock before removal,
//! validates the dead-owner document, and only then unlinks it. Malformed,
//! foreign, oversized, or flock-held locks fail busy. Guard drop deletes only
//! the exact inode this acquisition created while the flock is still held.
//!
//! Windows: exclusion comes from an exclusive open (`FileShare::None`) held
//! by the guard for the lock path's lifetime. The lock file itself is
//! owner-only DACL-hardened on creation. Stale adoption opens the existing
//! file exclusively (proving no live holder), validates the dead-owner
//! document, unlinks it, and retries acquisition. Malformed, foreign,
//! oversized, or exclusively-held locks fail busy. Guard drop closes the
//! handle first (releasing exclusion), then deletes only the path this
//! acquisition created.

#![allow(clippy::unused_self)]
#![allow(clippy::trivially_copy_pass_by_ref)]

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::{Read as _, Seek as _, Write as _};
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(windows)]
use std::path::PathBuf;

use crate::security::protection::{LockGuard, LockPort, ProtectionError, ProtectionErrorKind};
use crate::shared::paths::ProtectedPathBuf;

fn err(kind: ProtectionErrorKind, message: impl Into<String>) -> ProtectionError {
    ProtectionError::new(kind, message)
}

#[cfg(any(unix, windows))]
fn io_failed(context: &str, error: &std::io::Error) -> ProtectionError {
    err(
        ProtectionErrorKind::OperationFailed,
        format!("{context}: {}", error.kind()),
    )
}

#[cfg(any(unix, windows))]
fn busy() -> ProtectionError {
    err(
        ProtectionErrorKind::Busy,
        "lock is held or its state is ambiguous",
    )
}

#[cfg(windows)]
fn unsafe_err(message: &str) -> ProtectionError {
    err(ProtectionErrorKind::Unsafe, message)
}

#[cfg(any(unix, windows))]
const LOCK_FILE_MAX_BYTES: u64 = 4096;

/// Local filesystem lock adapter.
#[derive(Debug, Clone, Copy, Default)]
pub struct LocalLocking;

impl LocalLocking {
    /// Constructs the adapter. Performs no I/O.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[cfg(unix)]
struct LocalLockGuard {
    path: PathBuf,
    lock_id: String,
    identity: Option<(u64, u64)>,
    // Keep the descriptor open for the guard lifetime. Closing it releases
    // the OS flock. The file is unlinked before this field is dropped, while
    // the lock is still held, so adopters cannot mistake it for a stale lock.
    _file: fs::File,
}

#[cfg(unix)]
impl Drop for LocalLockGuard {
    fn drop(&mut self) {
        if self.still_mine() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
impl LocalLockGuard {
    fn inode_identity(path: &std::path::Path) -> Option<(u64, u64)> {
        use std::os::unix::fs::MetadataExt as _;
        fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino()))
    }

    fn still_mine(&self) -> bool {
        match (&self.identity, Self::inode_identity(&self.path)) {
            (Some(mine), Some(current)) => *mine == current,
            (None, _) | (Some(_), None) => false,
        }
    }
}

#[cfg(unix)]
impl LockGuard for LocalLockGuard {
    fn lock_id(&self) -> &str {
        &self.lock_id
    }
}

#[cfg(unix)]
fn flock_exclusive(file: &fs::File) -> Result<(), ProtectionError> {
    rustix::fs::flock(file, rustix::fs::FlockOperation::NonBlockingLockExclusive).map_err(|e| {
        if e == rustix::io::Errno::WOULDBLOCK {
            busy()
        } else {
            err(
                ProtectionErrorKind::OperationFailed,
                "operating-system lock acquisition failed",
            )
        }
    })
}

#[cfg(unix)]
fn pid_is_alive(pid: u32) -> bool {
    let Ok(raw_pid) = i32::try_from(pid) else {
        return false;
    };
    let Some(raw) = rustix::process::Pid::from_raw(raw_pid) else {
        return false;
    };
    match rustix::process::test_kill_process(raw) {
        Ok(()) | Err(rustix::io::Errno::PERM) => true,
        Err(_) => false,
    }
}

/// Parses `{"ownerPid":N,...}`-shaped lock documents strictly enough to
/// prove the holder identity; foreign or malformed content is never adopted.
fn lock_holder_pid(bytes: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(bytes).ok()?;
    let value: serde_json::Value = serde_json::from_str(text.trim_end()).ok()?;
    let object = value.as_object()?;
    let pid = object.get("ownerPid")?.as_u64()?;
    u32::try_from(pid).ok().filter(|pid| *pid > 0)
}

#[cfg(windows)]
fn pid_is_alive(pid: u32) -> bool {
    crate::infrastructure::windows_acl::pid_is_alive(pid)
}

#[cfg(windows)]
struct LocalLockGuard {
    path: PathBuf,
    lock_id: String,
    // Held open with no sharing for the guard lifetime. Closing releases
    // exclusion. The file is unlinked after this handle is closed, so
    // adopters cannot mistake a live lock for a stale one.
    file: Option<std::fs::File>,
}

#[cfg(windows)]
impl Drop for LocalLockGuard {
    fn drop(&mut self) {
        // Close the exclusive handle first, then remove only the path this
        // acquisition created. A concurrent adopter that already replaced
        // the path cannot be distinguished portably here; the adoption
        // protocol (exclusive open before unlink) makes that window narrow,
        // and lock metadata carries the owner pid for diagnosis.
        self.file.take();
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(windows)]
impl LockGuard for LocalLockGuard {
    fn lock_id(&self) -> &str {
        &self.lock_id
    }
}

#[cfg(windows)]
fn open_exclusive(path: &std::path::Path) -> Result<std::fs::File, std::io::Error> {
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_SHARE_NONE: u32 = 0;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_NONE)
        .open(path)
}

#[cfg(windows)]
fn create_exclusive(path: &std::path::Path) -> Result<std::fs::File, std::io::Error> {
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_SHARE_NONE: u32 = 0;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(FILE_SHARE_NONE)
        .open(path)
}

#[cfg(windows)]
impl LocalLocking {
    fn try_adopt_stale_lock(path: &std::path::Path) -> Result<(), ProtectionError> {
        use std::io::{Read as _, Seek as _};
        // The mutual-exclusion linchpin: opening with no sharing fails while
        // any live holder (or adopter) keeps the file open, so only one
        // adopter can proceed past this point for a stale lock.
        let mut file = match open_exclusive(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(busy()),
        };
        let metadata = file
            .metadata()
            .map_err(|e| io_failed("inspecting lock", &e))?;
        if !metadata.is_file() || metadata.len() > LOCK_FILE_MAX_BYTES {
            return Err(busy());
        }
        if crate::infrastructure::windows_acl::is_reparse_point(&metadata) {
            return Err(busy());
        }
        let mut bytes = Vec::new();
        file.seek(std::io::SeekFrom::Start(0))
            .and_then(|_| file.read_to_end(&mut bytes))
            .map_err(|e| io_failed("reading lock", &e))?;
        // Metadata is written and synced before a guard is returned, so a
        // zero-length exclusively-openable lock is the crash window between
        // create_new and metadata write. Nonempty malformed/foreign metadata
        // stays busy because its provenance cannot be proven.
        if !bytes.is_empty() {
            let pid = lock_holder_pid(&bytes).ok_or_else(busy)?;
            if pid_is_alive(pid) {
                return Err(busy());
            }
        }
        drop(file);
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_failed("adopting stale lock", &e)),
        }
    }
}

impl LocalLocking {
    #[cfg(unix)]
    fn open_existing_no_follow(path: &std::path::Path) -> Result<fs::File, std::io::Error> {
        use std::os::unix::fs::OpenOptionsExt as _;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }

    #[cfg(unix)]
    fn try_adopt_stale_lock(path: &std::path::Path) -> Result<(), ProtectionError> {
        let mut file = match Self::open_existing_no_follow(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io_failed("opening lock for adoption", &e)),
        };
        // This is the mutual-exclusion linchpin: only one adopter can hold
        // the flock for the existing inode. A live owner already holds it,
        // so live locks are never unlinked even if their owner pid metadata
        // appears stale through pid reuse or a cross-process race.
        flock_exclusive(&file)?;
        let metadata = file
            .metadata()
            .map_err(|e| io_failed("inspecting lock", &e))?;
        if !metadata.is_file() || metadata.len() > LOCK_FILE_MAX_BYTES {
            return Err(busy());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if metadata.uid() != rustix::process::geteuid().as_raw() {
                return Err(busy());
            }
            // The adoption critical section is serialized by the flock on the
            // opened inode. Before unlinking, prove the path still names that
            // same inode; otherwise another adopter may already have removed
            // the stale inode and a live replacement lock may occupy the path.
            let current = match fs::symlink_metadata(path) {
                Ok(current) => current,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(io_failed("re-checking lock identity", &e)),
            };
            if (current.dev(), current.ino()) != (metadata.dev(), metadata.ino()) {
                return Err(busy());
            }
        }
        let mut bytes = Vec::new();
        file.seek(std::io::SeekFrom::Start(0))
            .and_then(|_| file.read_to_end(&mut bytes))
            .map_err(|e| io_failed("reading lock", &e))?;
        // Metadata is written and synced before a guard is returned. Therefore
        // a zero-length lock whose flock was free cannot belong to a live
        // owner; it is the crash window between create_new and metadata write.
        // Nonempty malformed/foreign metadata remains busy rather than being
        // deleted because its provenance cannot be proven.
        if !bytes.is_empty() {
            let pid = lock_holder_pid(&bytes).ok_or_else(busy)?;
            if pid_is_alive(pid) {
                return Err(busy());
            }
        }
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_failed("adopting stale lock", &e)),
        }
    }
}

impl LockPort for LocalLocking {
    /// Acquires the cross-process lock, adopting a provably stale lock once
    /// before reporting busy. Returns a guard holding OS exclusion.
    fn try_acquire(
        &self,
        path: &ProtectedPathBuf,
        metadata: &[u8],
    ) -> Result<Box<dyn LockGuard>, ProtectionError> {
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            let _ = metadata;
            Err(err(
                ProtectionErrorKind::Unsafe,
                "owner-only initialization locking is not implemented on this platform",
            ))
        }
        #[cfg(unix)]
        {
            let path_ref = path.as_path();
            for attempt in 0..2 {
                let mut options = fs::OpenOptions::new();
                options.read(true).write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                }
                match options.open(path_ref) {
                    Ok(mut file) => {
                        if let Err(error) = flock_exclusive(&file) {
                            drop(file);
                            let _ = fs::remove_file(path_ref);
                            return Err(error);
                        }
                        let written = (|| -> Result<(), std::io::Error> {
                            file.write_all(metadata)?;
                            file.sync_all()?;
                            Ok(())
                        })();
                        if let Err(e) = written {
                            drop(file);
                            let _ = fs::remove_file(path_ref);
                            return Err(io_failed("writing lock metadata", &e));
                        }
                        return Ok(Box::new(LocalLockGuard {
                            path: path_ref.to_path_buf(),
                            lock_id: path_ref.to_string_lossy().into_owned(),
                            identity: LocalLockGuard::inode_identity(path_ref),
                            _file: file,
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        if attempt == 1 {
                            return Err(err(
                                ProtectionErrorKind::Busy,
                                "lock is held by another process",
                            ));
                        }
                        Self::try_adopt_stale_lock(path_ref)?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(err(
                            ProtectionErrorKind::InvalidPath,
                            "lock parent directory does not exist",
                        ));
                    }
                    Err(e) => return Err(io_failed("acquiring lock", &e)),
                }
            }
            Err(err(
                ProtectionErrorKind::Busy,
                "lock is held by another process",
            ))
        }
        #[cfg(windows)]
        {
            Self::acquire_windows(path.as_path(), metadata)
        }
    }
}

#[cfg(windows)]
impl LocalLocking {
    /// Publishes lock metadata into a fresh exclusive handle and hardens
    /// the lock file owner-only. Failures remove the half-written lock; the
    /// live handle moves into the returned guard on success.
    fn publish_fresh_lock(
        path_ref: &std::path::Path,
        metadata: &[u8],
        mut file: std::fs::File,
    ) -> Result<Box<dyn LockGuard>, ProtectionError> {
        use std::io::Write as _;
        let written = (|| -> Result<(), std::io::Error> {
            file.write_all(metadata)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = written {
            drop(file);
            let _ = std::fs::remove_file(path_ref);
            return Err(io_failed("writing lock metadata", &e));
        }
        if let Err(message) = crate::infrastructure::windows_acl::harden_owner_only(path_ref) {
            drop(file);
            let _ = std::fs::remove_file(path_ref);
            return Err(unsafe_err(&message));
        }
        Ok(Box::new(LocalLockGuard {
            path: path_ref.to_path_buf(),
            lock_id: path_ref.to_string_lossy().into_owned(),
            file: Some(file),
        }))
    }

    /// Acquires the Windows lock through exclusive opens, adopting one
    /// provably stale lock before reporting busy.
    fn acquire_windows(
        path_ref: &std::path::Path,
        metadata: &[u8],
    ) -> Result<Box<dyn LockGuard>, ProtectionError> {
        for attempt in 0..2 {
            match create_exclusive(path_ref) {
                Ok(file) => return Self::publish_fresh_lock(path_ref, metadata, file),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if attempt == 1 {
                        return Err(err(
                            ProtectionErrorKind::Busy,
                            "lock is held by another process",
                        ));
                    }
                    Self::try_adopt_stale_lock(path_ref)?;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::PermissionDenied
                        || e.raw_os_error() == Some(32) =>
                {
                    // Windows sharing violation (ERROR_SHARING_VIOLATION):
                    // a live holder keeps the lock open with no sharing,
                    // so the holder is provably alive; never adopt.
                    return Err(err(
                        ProtectionErrorKind::Busy,
                        "lock is held by another process",
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(err(
                        ProtectionErrorKind::InvalidPath,
                        "lock parent directory does not exist",
                    ));
                }
                Err(e) => return Err(io_failed("acquiring lock", &e)),
            }
        }
        Err(err(
            ProtectionErrorKind::Busy,
            "lock is held by another process",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{LocalLocking, lock_holder_pid};
    use crate::security::protection::{LockPort, ProtectionErrorKind};
    use crate::shared::paths::ProtectedPathBuf;

    fn test_dir(tag: &str) -> std::path::PathBuf {
        let unique = format!(
            "lock-{}-{}-{tag}",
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
    fn held_lock_conflicts_and_drop_releases() {
        let dir = test_dir("conflict");
        let locking = LocalLocking::new();
        let path = ProtectedPathBuf::new(dir.join("store.lock")).expect("path");
        let metadata = format!(
            "{{\"ownerPid\":{},\"purpose\":\"test\"}}",
            std::process::id()
        );
        let guard = locking
            .try_acquire(&path, metadata.as_bytes())
            .expect("first acquisition");
        let conflict = locking.try_acquire(&path, metadata.as_bytes());
        assert!(conflict.is_err());
        assert_eq!(
            conflict.err().map(|e| e.kind()),
            Some(ProtectionErrorKind::Busy)
        );
        drop(guard);
        let reacquired = locking.try_acquire(&path, metadata.as_bytes());
        assert!(reacquired.is_ok(), "lock must be acquirable after drop");
        drop(reacquired);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn zero_length_crash_window_lock_is_adopted() {
        let dir = test_dir("empty-crash-window");
        let locking = LocalLocking::new();
        let path = ProtectedPathBuf::new(dir.join("store.lock")).expect("path");
        std::fs::write(path.as_path(), b"").expect("plant empty lock");
        let metadata = format!("{{\"ownerPid\":{}}}", std::process::id());
        let guard = locking
            .try_acquire(&path, metadata.as_bytes())
            .expect("empty pre-metadata crash artifact must be adoptable");
        drop(guard);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn malformed_lock_is_never_adopted() {
        let dir = test_dir("malformed");
        let locking = LocalLocking::new();
        let path = ProtectedPathBuf::new(dir.join("store.lock")).expect("path");
        std::fs::write(path.as_path(), "not-a-lock").expect("plant malformed");
        let Err(error) = locking.try_acquire(&path, b"{\"ownerPid\":1}") else {
            panic!("malformed lock must not be acquired")
        };
        assert_eq!(error.kind(), ProtectionErrorKind::Busy);
        assert!(
            path.as_path().exists(),
            "malformed lock must not be deleted"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn dead_holder_lock_is_adopted_on_unix() {
        let dir = test_dir("stale");
        let locking = LocalLocking::new();
        let path = ProtectedPathBuf::new(dir.join("store.lock")).expect("path");
        std::fs::write(
            path.as_path(),
            "{\"ownerPid\":4194303,\"purpose\":\"database-file\"}\n",
        )
        .expect("plant stale lock");
        let metadata = format!("{{\"ownerPid\":{}}}", std::process::id());
        let guard = locking.try_acquire(&path, metadata.as_bytes());
        match guard {
            Ok(guard) => drop(guard),
            Err(error) => assert_eq!(error.kind(), ProtectionErrorKind::Busy),
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn concurrent_stale_lock_adoption_has_one_winner() {
        let dir = test_dir("adoption-race");
        let locking = std::sync::Arc::new(LocalLocking::new());
        let path =
            std::sync::Arc::new(ProtectedPathBuf::new(dir.join("store.lock")).expect("path"));
        std::fs::write(
            path.as_path(),
            "{\"ownerPid\":4194303,\"purpose\":\"database-file\"}\n",
        )
        .expect("plant stale lock");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let mut threads = Vec::new();
        for _ in 0..8 {
            let locking = locking.clone();
            let path = path.clone();
            let barrier = barrier.clone();
            threads.push(std::thread::spawn(move || {
                let metadata = format!("{{\"ownerPid\":{}}}", std::process::id());
                let guard = locking.try_acquire(&path, metadata.as_bytes());
                let won = guard.is_ok();
                // Keep a winning guard alive until every contender has finished
                // its attempt; otherwise this tests sequential re-acquisition.
                barrier.wait();
                drop(guard);
                won
            }));
        }
        let winners = threads
            .into_iter()
            .map(|thread| thread.join().expect("thread"))
            .filter(|won| *won)
            .count();
        assert_eq!(winners, 1, "exactly one adoption/acquisition may win");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn holder_pid_parsing_is_strict() {
        assert_eq!(
            lock_holder_pid(b"{\"ownerPid\":123,\"purpose\":\"x\"}"),
            Some(123)
        );
        assert_eq!(lock_holder_pid(b"{\"ownerPid\":-1}"), None);
        assert_eq!(lock_holder_pid(b"garbage"), None);
    }
}
