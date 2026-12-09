//! Native Windows owner-only enforcement over the OS security API.
//!
//! The standard library exposes Windows file attributes but no DACL
//! inspection or modification API, and this package forbids `unsafe`, so raw
//! Win32 security-descriptor FFI is not an option. This module instead shells
//! the enforcement boundary to the OS-native `icacls.exe` through an argv
//! array (never a shell), keeping all Rust code safe. Process execution here
//! is privilege enforcement, not sandboxing: `icacls` runs as the current
//! user and can only harden objects that user already owns.
//!
//! Owner-only shape on Windows: the object DACL grants full control to
//! exactly the current user's SID, protected from inheritance (`D:PAI` with
//! one `(A;;FA;;;SID)` allow ACE), no deny ACEs, no other allow ACEs. This
//! matches the POSIX 0600/0700 posture: SYSTEM and Administrators entries are
//! removed, so backup/AV admin access is intentionally not preserved.
//!
//! `icacls /save` emits SDDL text, but its framing is locale and
//! version sensitive, so this module parses only the stable `D:` DACL core:
//! protection flag plus the ordered ACE list. Anything unparseable fails
//! closed.

use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

/// Builds a helper-process command that never flashes a console window.
/// The desktop app is a GUI-subsystem binary with no console of its own, so
/// every console-subsystem helper spawn would otherwise surface a visible
/// terminal window that opens and closes per ACL operation.
fn helper_command(program: &str) -> Command {
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        // CREATE_NO_WINDOW: suppress the console window for this child.
        command.creation_flags(0x0800_0000);
    }
    command
}

/// Current user's SID in `S-...` string form, resolved once per process
/// from `whoami /user /fo csv /nh` and cached. The SID is immutable for the
/// lifetime of a logon session; re-resolving it on every ACL operation
/// spawned a process per check, which is both slow and visible.
fn current_user_sid() -> Result<String, String> {
    static CACHED_SID: OnceLock<String> = OnceLock::new();
    if let Some(sid) = CACHED_SID.get() {
        return Ok(sid.clone());
    }
    let resolved = resolve_current_user_sid()?;
    let _ = CACHED_SID.set(resolved.clone());
    Ok(resolved)
}

fn resolve_current_user_sid() -> Result<String, String> {
    let output = helper_command("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .map_err(|e| format!("resolving current user SID: {}", e.kind()))?;
    if !output.status.success() {
        return Err("resolving current user SID: whoami failed".to_owned());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    // CSV shape: `"DOMAIN\user","S-1-5-..."`. The SID is the last field and
    // the only field that must start with `S-`.
    for field in text.trim().rsplit(',') {
        let candidate = field.trim().trim_matches('"').trim();
        if candidate.starts_with("S-")
            && candidate
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Ok(candidate.to_owned());
        }
    }
    Err("resolving current user SID: unparseable whoami output".to_owned())
}

/// Runs `icacls` with an argv array and returns stdout on success. Stderr and
/// exit status are mapped to operator-safe messages; the target path is never
/// echoed back, and `icacls` output is never surfaced (it contains paths and
/// account names).
fn run_icacls(args: &[&str]) -> Result<Vec<u8>, String> {
    let output = helper_command("icacls")
        .args(args)
        .output()
        .map_err(|e| format!("invoking icacls: {}", e.kind()))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err("icacls reported failure".to_owned())
    }
}

/// Reads the raw SDDL of `path` through `icacls <path> /save <temp>`, then
/// deletes the temp file. The save file is UTF-16 with a short header; only
/// the `D:...` DACL line is returned.
///
/// The export target is a unique sibling derived from the path's *file name*
/// (not `with_extension`, which would collide for sibling files sharing a
/// stem) and is removed unconditionally afterwards.
fn read_dacl_sddl(path: &Path) -> Result<String, String> {
    let path_str = path.to_str().ok_or("path is not valid Unicode")?;
    let parent = path.parent().ok_or("ACL path has no parent directory")?;
    let name = path
        .file_name()
        .ok_or("ACL path has no file name")?
        .to_string_lossy();
    let unique = format!(
        ".{name}.kavrix-acl-{}-{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let staging = parent.join(unique);
    let staging_str = staging
        .to_str()
        .ok_or("staging path is not valid Unicode")?;
    let _ = std::fs::remove_file(&staging);
    let result = run_icacls(&[path_str, "/save", staging_str]).map(|_| ());
    let bytes = result.and_then(|()| {
        let read = std::fs::read(&staging).map_err(|e| format!("reading ACL export: {}", e.kind()));
        let _ = std::fs::remove_file(&staging);
        read
    });
    let bytes = bytes?;
    // `icacls /save` writes UTF-16LE. Decode manually to avoid a new
    // encoding dependency; a malformed export fails closed.
    if bytes.len() % 2 != 0 || bytes.len() > 65536 {
        return Err("ACL export is malformed".to_owned());
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let text = String::from_utf16(&units).map_err(|_| "ACL export is malformed".to_owned())?;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("D:") {
            return Ok(trimmed.to_owned());
        }
    }
    Err("ACL export has no DACL".to_owned())
}

/// Splits the top-level parenthesized ACE list of a `D:...` SDDL string.
/// Nested parens are illegal in ACE syntax, so a depth counter suffices.
fn split_aces(dacl: &str) -> Result<Vec<&str>, String> {
    let mut aces = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    for (index, char) in dacl.char_indices() {
        match char {
            '(' => {
                if depth == 0 {
                    start = Some(index);
                }
                depth += 1;
            }
            ')' => {
                if depth == 0 {
                    return Err("ACL is malformed".to_owned());
                }
                depth -= 1;
                if depth == 0
                    && let Some(begin) = start.take()
                {
                    aces.push(&dacl[begin..=index]);
                }
            }
            _ => {}
        }
    }
    if depth != 0 || start.is_some() {
        return Err("ACL is malformed".to_owned());
    }
    Ok(aces)
}

/// Whether the DACL grants full control to exactly `sid` and nobody else:
/// `D:` with the protected flag (`P`), one ACE, allow-only (`A`), full
/// access (`FA`), naming `sid` case-insensitively. Any deny ACE, any second
/// allow ACE, inherited-only shapes, or unparseable text fail closed.
pub(crate) fn is_owner_only_dacl(dacl: &str, sid: &str) -> bool {
    let Some(flags) = dacl.strip_prefix("D:") else {
        return false;
    };
    let flag_end = flags.find('(').unwrap_or(flags.len());
    if !flags[..flag_end].contains('P') {
        return false;
    }
    let Ok(aces) = split_aces(dacl) else {
        return false;
    };
    if aces.len() != 1 {
        return false;
    }
    let ace = aces[0];
    // ACE shape: (type;flags;rights;guid1;guid2;sid).
    let inner = ace.trim_matches(|c| c == '(' || c == ')');
    let fields: Vec<&str> = inner.split(';').collect();
    if fields.len() != 6 {
        return false;
    }
    // Reject inherited (ID/IH), object/callback, and audit ACEs: only an
    // explicit, simple allow ACE with full access and no GUID scopes or
    // inheritance flags is the owner-only shape. Empty flags and empty GUID
    // fields are required so a crafted SDDL cannot smuggle rights.
    fields[0] == "A"
        && fields[1].is_empty()
        && fields[2].eq_ignore_ascii_case("FA")
        && fields[3].is_empty()
        && fields[4].is_empty()
        && fields[5].eq_ignore_ascii_case(sid)
}

/// Whether `path` is owner-only protected right now. Any I/O, parse, or
/// identity failure returns `false`; callers map that to `Unsafe`.
pub(crate) fn is_owner_only(path: &Path) -> bool {
    let Ok(sid) = current_user_sid() else {
        return false;
    };
    let Ok(dacl) = read_dacl_sddl(path) else {
        return false;
    };
    is_owner_only_dacl(&dacl, &sid)
}

/// Applies the owner-only DACL to `path`: disables inheritance (removing all
/// inherited entries) and grants full control to exactly the current user
/// SID. Verified by re-reading the DACL afterwards; a hardening call that
/// does not observe its own effect fails.
///
/// `icacls /inheritance:r /grant:r` does not reliably remove explicit
/// non-inherited entries added by the OS (notably `SYSTEM` full control and
/// the per-logon-session `S-1-5-5-*` read/execute ACE the sandbox attaches to
/// new files). After the grant, any residual ACE whose SID is not the owner
/// is removed by explicit SID, then the DACL is re-read until it is exactly
/// owner-only.
pub(crate) fn harden_owner_only(path: &Path) -> Result<(), String> {
    let sid = current_user_sid()?;
    let path_str = path.to_str().ok_or("path is not valid Unicode")?;
    let grant = format!("*{sid}:F");
    run_icacls(&[path_str, "/inheritance:r", "/grant:r", grant.as_str()])?;
    // Convergence loop: each pass re-reads the live DACL, removes every
    // residual non-owner ACE by SID *and* by the rights-mask form, then
    // re-grants the owner entry in case a removal pass disturbed it. The
    // loop exits only on an observed owner-only DACL; anything else after
    // the bound fails closed with the residual shape named (counts only,
    // never paths or account names).
    for _ in 0..8 {
        let dacl = read_dacl_sddl(path)?;
        if is_owner_only_dacl(&dacl, &sid) {
            return Ok(());
        }
        remove_residual_aces(path_str, &residual_sids(&dacl, &sid));
        run_icacls(&[path_str, "/grant:r", grant.as_str()])?;
    }
    let dacl = read_dacl_sddl(path)?;
    if is_owner_only_dacl(&dacl, &sid) {
        Ok(())
    } else {
        let residuals = residual_sids(&dacl, &sid).len();
        Err(format!(
            "hardening did not produce an owner-only DACL ({residuals} residual ACE(s) remain)"
        ))
    }
}

/// Removes every residual non-owner ACE by SID. Removal failures are not
/// fatal per call: the caller re-reads the DACL, re-grants the owner entry,
/// and either observes owner-only or reports the residual count.
fn remove_residual_aces(path_str: &str, residuals: &[String]) {
    for residual in residuals {
        let target = format!("*{residual}");
        let _ = run_icacls(&[path_str, "/remove", target.as_str()]);
    }
}

/// SIDs named by the DACL that are not `owner`: removal candidates. Entries
/// use either `S-...` SID form or well-known SDDL aliases (`SY` for Local
/// System, `BA` for Built-in Administrators, ...); both are returned
/// verbatim as `icacls /remove` targets.
fn residual_sids(dacl: &str, owner: &str) -> Vec<String> {
    const KNOWN_ALIASES: &[&str] = &[
        "SY", "BA", "AU", "BU", "IU", "NU", "SU", "ED", "AN", "WD", "RC", "OW", "PS", "CO", "SY",
    ];
    let mut out = Vec::new();
    let Ok(aces) = split_aces(dacl) else {
        return out;
    };
    for ace in aces {
        let inner = ace.trim_matches(|c| c == '(' || c == ')');
        let fields: Vec<&str> = inner.split(';').collect();
        if fields.len() != 6 {
            continue;
        }
        let sid = fields[5].trim();
        if sid.eq_ignore_ascii_case(owner) || sid.is_empty() {
            continue;
        }
        let known = sid.starts_with("S-") || KNOWN_ALIASES.contains(&sid);
        if known && !out.iter().any(|s| s == sid) {
            out.push(sid.to_owned());
        }
    }
    out
}

/// Whether `path` names a symlink, mount point, or other reparse point.
/// `std` symlink metadata reports reparse points through the readonly flag
/// combination, but the stable signal is the `FILE_ATTRIBUTE_REPARSE_POINT`
/// bit (`0x400`).
pub(crate) fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Best-effort hard-link count through `fsutil hardlink list`. The count is
/// a TOCTOU observation, not a stable identity: callers must treat it as a
/// hardening signal alongside the DACL check, never as a same-object proof.
/// Returns `None` when the count cannot be determined; callers fail closed.
pub(crate) fn hard_link_count(path: &Path) -> Option<usize> {
    // `fs::Metadata::number_of_links` is still unstable on Windows
    // (`windows_by_handle`, rust#63010), so the count comes from `fsutil`
    // through the hidden helper so no console window flashes.
    let path_str = path.to_str()?;
    let output = helper_command("fsutil")
        .args(["hardlink", "list", path_str])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let count = text.lines().filter(|line| !line.trim().is_empty()).count();
    if count == 0 { None } else { Some(count) }
}

/// Whether the current process is still alive, by process id. Used for
/// stale-lock adoption: `tasklist /FI "PID eq N"` lists exactly one data row
/// for a live pid. Unknown output fails closed to alive (never adopt).
pub(crate) fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let filter = format!("PID eq {pid}");
    let Ok(output) = helper_command("tasklist")
        .args(["/FI", filter.as_str(), "/FO", "CSV", "/NH"])
        .output()
    else {
        return true;
    };
    if !output.status.success() {
        return true;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let pid_text = pid.to_string();
    text.lines().any(|line| {
        let line = line.trim();
        // CSV row: "Image Name","PID","Session Name","Session#","Mem Usage".
        line.split(',')
            .nth(1)
            .is_some_and(|field| field.trim().trim_matches('"') == pid_text)
    })
}

#[cfg(test)]
pub(crate) fn harden_test_dir_for_windows(dir: &Path) {
    #[cfg(windows)]
    {
        harden_owner_only(dir).expect("harden test dir");
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
    }
}

#[cfg(test)]
mod tests {
    use super::{is_owner_only_dacl, residual_sids};

    #[test]
    fn canonical_owner_only_dacl_is_accepted() {
        assert!(is_owner_only_dacl(
            "D:PAI(A;;FA;;;S-1-5-21-1-2-3-1001)",
            "S-1-5-21-1-2-3-1001"
        ));
    }

    #[test]
    fn inherited_or_multi_ace_dacls_are_rejected() {
        // Missing the protected flag: inheritance still active.
        assert!(!is_owner_only_dacl(
            "D:AI(A;;FA;;;S-1-5-21-1-2-3-1001)",
            "S-1-5-21-1-2-3-1001"
        ));
        // Second ACE for anyone else.
        assert!(!is_owner_only_dacl(
            "D:PAI(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FR;;;SY)",
            "S-1-5-21-1-2-3-1001"
        ));
        // Deny ACE.
        assert!(!is_owner_only_dacl(
            "D:PAI(D;;FA;;;S-1-5-21-9-9-9-1002)",
            "S-1-5-21-1-2-3-1001"
        ));
        // Read-only grant is not full control.
        assert!(!is_owner_only_dacl(
            "D:PAI(A;;FR;;;S-1-5-21-1-2-3-1001)",
            "S-1-5-21-1-2-3-1001"
        ));
        // Wrong SID.
        assert!(!is_owner_only_dacl(
            "D:PAI(A;;FA;;;S-1-5-21-1-2-3-1001)",
            "S-1-5-21-1-2-3-1002"
        ));
        // Malformed.
        assert!(!is_owner_only_dacl("not-a-dacl", "S-1-5-21-1-2-3-1001"));
    }

    #[test]
    fn residual_sids_lists_non_owner_sids() {
        assert_eq!(
            residual_sids(
                "D:PAI(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FA;;;SY)(A;;0x1200a9;;;S-1-5-5-0-538454)",
                "S-1-5-21-1-2-3-1001",
            ),
            vec!["SY".to_owned(), "S-1-5-5-0-538454".to_owned()]
        );
        assert_eq!(
            residual_sids("D:PAI(A;;FA;;;S-1-5-21-1-2-3-1001)", "S-1-5-21-1-2-3-1001"),
            Vec::<String>::new()
        );
    }
}
