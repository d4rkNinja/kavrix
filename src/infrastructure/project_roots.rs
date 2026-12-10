//! Machine-local project-root mappings.
//!
//! Vaults store only portable relative working-directory segments. The
//! absolute directory a project lives in on *this* machine is recorded here,
//! beside `profiles.json`, keyed by `(profileId, vaultId, projectId)`. The
//! file contains no secrets: roots are ordinary directory paths. It is still
//! written through the protected filesystem port (owner-only publication)
//! and parsed fail-closed, mirroring the profile registry.
//!
//! Resolution semantics: a missing file means no mappings. A malformed or
//! newer-version file resolves to no mappings (execution then blocks with an
//! actionable error instead of guessing), and writes refuse to overwrite a
//! file this build cannot parse.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::modules::profile::access::default_config_dir;
use crate::security::protection::{PathOccupant, ProtectedFileSystemPort, ProtectionErrorKind};
use crate::shared::paths::ProtectedPathBuf;
use crate::shared::serialization::canonical_json;
use crate::shared::validation::is_legacy_opaque_id;

pub const PROJECT_ROOTS_VERSION: u32 = 1;
pub const PROJECT_ROOTS_MAX_BYTES: u64 = 256 * 1024;
pub const PROJECT_ROOTS_MAX_MAPPINGS: usize = 256;
const PROJECT_ROOTS_FILE: &str = "project-roots.json";

/// Machine-local mapping failure. Messages are operator-safe statics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProjectRootsError {
    #[error("project root mappings file is malformed or from a newer version")]
    Malformed,
    #[error("project root mappings file is unsafe")]
    Unsafe,
    #[error("project root must be an existing absolute directory")]
    NotDirectory,
    #[error("project root identifiers are invalid")]
    InvalidIdentifiers,
    #[error("project root mappings could not be read or written")]
    Unavailable,
}

impl ProjectRootsError {
    /// IPC-style category for interface mapping.
    #[must_use]
    pub fn category(self) -> &'static str {
        match self {
            Self::Malformed | Self::Unsafe | Self::Unavailable => "internal",
            Self::NotDirectory | Self::InvalidIdentifiers => "validation",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RootMapping {
    profile_id: String,
    vault_id: String,
    project_id: String,
    root: String,
}

pub(crate) struct FsProjectRootResolver {
    fs: Arc<dyn ProtectedFileSystemPort>,
    config_dir: Option<String>,
    write_lock: Mutex<()>,
}

fn mappings_to_json(mappings: &[RootMapping]) -> Value {
    let mut rows: Vec<&RootMapping> = mappings.iter().collect();
    rows.sort_by(|a, b| {
        (&a.profile_id, &a.vault_id, &a.project_id).cmp(&(
            &b.profile_id,
            &b.vault_id,
            &b.project_id,
        ))
    });
    json!({
        "version": PROJECT_ROOTS_VERSION,
        "mappings": rows.iter().map(|mapping| json!({
            "profileId": mapping.profile_id,
            "vaultId": mapping.vault_id,
            "projectId": mapping.project_id,
            "root": mapping.root,
        })).collect::<Vec<_>>(),
    })
}

fn mappings_to_bytes(mappings: &[RootMapping]) -> Vec<u8> {
    let mut out = canonical_json(&mappings_to_json(mappings)).unwrap_or_default();
    out.push('\n');
    out.into_bytes()
}

fn mappings_from_bytes(bytes: &[u8]) -> Result<Vec<RootMapping>, ProjectRootsError> {
    if bytes.len() as u64 > PROJECT_ROOTS_MAX_BYTES {
        return Err(ProjectRootsError::Malformed);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ProjectRootsError::Malformed)?;
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    let value: Value = serde_json::from_str(trimmed).map_err(|_| ProjectRootsError::Malformed)?;
    let object = value.as_object().ok_or(ProjectRootsError::Malformed)?;
    let allowed = ["version", "mappings"];
    if object.len() != allowed.len() || object.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(ProjectRootsError::Malformed);
    }
    if object.get("version").and_then(Value::as_u64) != Some(u64::from(PROJECT_ROOTS_VERSION)) {
        return Err(ProjectRootsError::Malformed);
    }
    let entries = object
        .get("mappings")
        .and_then(Value::as_array)
        .ok_or(ProjectRootsError::Malformed)?;
    if entries.len() > PROJECT_ROOTS_MAX_MAPPINGS {
        return Err(ProjectRootsError::Malformed);
    }
    let mut mappings = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(entry_object) = entry.as_object() else {
            return Err(ProjectRootsError::Malformed);
        };
        let allowed_keys = ["profileId", "vaultId", "projectId", "root"];
        if entry_object.len() != allowed_keys.len()
            || entry_object
                .keys()
                .any(|k| !allowed_keys.contains(&k.as_str()))
        {
            return Err(ProjectRootsError::Malformed);
        }
        let string_field = |key: &str| -> Result<String, ProjectRootsError> {
            entry_object
                .get(key)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or(ProjectRootsError::Malformed)
        };
        let mapping = RootMapping {
            profile_id: string_field("profileId")?,
            vault_id: string_field("vaultId")?,
            project_id: string_field("projectId")?,
            root: string_field("root")?,
        };
        if !is_legacy_opaque_id(&mapping.profile_id)
            || !is_legacy_opaque_id(&mapping.vault_id)
            || !is_legacy_opaque_id(&mapping.project_id)
            || mapping.root.is_empty()
            || mapping.root.len() > 4_096
            || mapping.root.chars().any(char::is_control)
            || !Path::new(&mapping.root).is_absolute()
        {
            return Err(ProjectRootsError::Malformed);
        }
        mappings.push(mapping);
    }
    Ok(mappings)
}

impl FsProjectRootResolver {
    pub(crate) fn new(fs: Arc<dyn ProtectedFileSystemPort>, config_dir: Option<String>) -> Self {
        Self {
            fs,
            config_dir,
            write_lock: Mutex::new(()),
        }
    }

    fn store_path(&self) -> Result<ProtectedPathBuf, ProjectRootsError> {
        let base = self
            .config_dir
            .as_ref()
            .map_or_else(default_config_dir, PathBuf::from);
        ProtectedPathBuf::new(base.join(PROJECT_ROOTS_FILE)).map_err(|_| ProjectRootsError::Unsafe)
    }

    /// Reads all mappings. A missing file is an empty store; a malformed
    /// file is an error so writers never silently overwrite it.
    fn read_mappings(&self) -> Result<Vec<RootMapping>, ProjectRootsError> {
        let path = self.store_path()?;
        match self.fs.read_owner_only_file(&path, PROJECT_ROOTS_MAX_BYTES) {
            Ok(bytes) => mappings_from_bytes(&bytes),
            Err(error) if error.kind() == ProtectionErrorKind::NotFound => Ok(Vec::new()),
            Err(_) => Err(ProjectRootsError::Unsafe),
        }
    }

    fn write_mappings(&self, mappings: &[RootMapping]) -> Result<(), ProjectRootsError> {
        let path = self.store_path()?;
        if let Some(parent) = path.as_path().parent() {
            let parent = ProtectedPathBuf::new(parent.to_path_buf())
                .map_err(|_| ProjectRootsError::Unsafe)?;
            self.fs
                .ensure_owner_only_directory(&parent)
                .map_err(|_| ProjectRootsError::Unsafe)?;
        }
        let bytes = mappings_to_bytes(mappings);
        match self.fs.inspect_path(&path) {
            Ok(PathOccupant::Vacant) => self
                .fs
                .create_owner_only_file(&path, &bytes)
                .map_err(|_| ProjectRootsError::Unavailable),
            Ok(PathOccupant::ProtectedFile { .. }) => self
                .fs
                .replace_owner_only_file(&path, &bytes)
                .map_err(|_| ProjectRootsError::Unavailable),
            Ok(_) => Err(ProjectRootsError::Unsafe),
            Err(_) => Err(ProjectRootsError::Unavailable),
        }
    }

    fn identifiers_valid(profile_id: &str, vault_id: &str, project_id: &str) -> bool {
        is_legacy_opaque_id(profile_id)
            && is_legacy_opaque_id(vault_id)
            && is_legacy_opaque_id(project_id)
    }

    /// Records the absolute root for one project on this machine.
    pub(crate) fn set_project_root(
        &self,
        profile_id: &str,
        vault_id: &str,
        project_id: &str,
        root: &Path,
    ) -> Result<(), ProjectRootsError> {
        if !Self::identifiers_valid(profile_id, vault_id, project_id) {
            return Err(ProjectRootsError::InvalidIdentifiers);
        }
        if !root.is_absolute() || !std::fs::metadata(root).is_ok_and(|metadata| metadata.is_dir()) {
            return Err(ProjectRootsError::NotDirectory);
        }
        let canonical = std::fs::canonicalize(root).map_err(|_| ProjectRootsError::NotDirectory)?;
        let root_text = canonical.to_string_lossy().into_owned();
        if root_text.len() > 4_096 || root_text.chars().any(char::is_control) {
            return Err(ProjectRootsError::NotDirectory);
        }
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| ProjectRootsError::Unavailable)?;
        let mut mappings = self.read_mappings()?;
        mappings.retain(|mapping| {
            !(mapping.profile_id == profile_id
                && mapping.vault_id == vault_id
                && mapping.project_id == project_id)
        });
        mappings.push(RootMapping {
            profile_id: profile_id.to_owned(),
            vault_id: vault_id.to_owned(),
            project_id: project_id.to_owned(),
            root: root_text,
        });
        if mappings.len() > PROJECT_ROOTS_MAX_MAPPINGS {
            return Err(ProjectRootsError::Malformed);
        }
        self.write_mappings(&mappings)
    }

    /// Removes the local root mapping for one project, if present.
    pub(crate) fn clear_project_root(
        &self,
        profile_id: &str,
        vault_id: &str,
        project_id: &str,
    ) -> Result<(), ProjectRootsError> {
        if !Self::identifiers_valid(profile_id, vault_id, project_id) {
            return Err(ProjectRootsError::InvalidIdentifiers);
        }
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| ProjectRootsError::Unavailable)?;
        let mut mappings = self.read_mappings()?;
        let before = mappings.len();
        mappings.retain(|mapping| {
            !(mapping.profile_id == profile_id
                && mapping.vault_id == vault_id
                && mapping.project_id == project_id)
        });
        if mappings.len() != before {
            self.write_mappings(&mappings)?;
        }
        Ok(())
    }
}

impl From<ProjectRootsError> for crate::core::contracts::ProjectRootStoreError {
    fn from(error: ProjectRootsError) -> Self {
        match error {
            ProjectRootsError::Malformed => Self::Malformed,
            ProjectRootsError::Unsafe => Self::Unsafe,
            ProjectRootsError::NotDirectory => Self::NotDirectory,
            ProjectRootsError::InvalidIdentifiers => Self::InvalidIdentifiers,
            ProjectRootsError::Unavailable => Self::Unavailable,
        }
    }
}

impl crate::core::contracts::ProjectRootStore for FsProjectRootResolver {
    fn project_root(&self, profile_id: &str, vault_id: &str, project_id: &str) -> Option<PathBuf> {
        <Self as crate::modules::execution::ProjectRootResolver>::project_root(
            self, profile_id, vault_id, project_id,
        )
    }

    fn set_project_root(
        &self,
        profile_id: &str,
        vault_id: &str,
        project_id: &str,
        root: &Path,
    ) -> Result<(), crate::core::contracts::ProjectRootStoreError> {
        self.set_project_root(profile_id, vault_id, project_id, root)
            .map_err(crate::core::contracts::ProjectRootStoreError::from)
    }

    fn clear_project_root(
        &self,
        profile_id: &str,
        vault_id: &str,
        project_id: &str,
    ) -> Result<(), crate::core::contracts::ProjectRootStoreError> {
        self.clear_project_root(profile_id, vault_id, project_id)
            .map_err(crate::core::contracts::ProjectRootStoreError::from)
    }
}

impl crate::modules::execution::ProjectRootResolver for FsProjectRootResolver {
    fn project_root(&self, profile_id: &str, vault_id: &str, project_id: &str) -> Option<PathBuf> {
        if !Self::identifiers_valid(profile_id, vault_id, project_id) {
            return None;
        }
        let mappings = self.read_mappings().ok()?;
        mappings
            .iter()
            .find(|mapping| {
                mapping.profile_id == profile_id
                    && mapping.vault_id == vault_id
                    && mapping.project_id == project_id
            })
            .map(|mapping| PathBuf::from(&mapping.root))
    }
}

#[cfg(test)]
mod tests {
    use super::{PROJECT_ROOTS_VERSION, RootMapping, mappings_from_bytes, mappings_to_bytes};

    fn mapping() -> RootMapping {
        RootMapping {
            profile_id: "profile_1".into(),
            vault_id: "vault_1".into(),
            project_id: "project_1".into(),
            root: if cfg!(windows) {
                "D:\\work\\app".into()
            } else {
                "/work/app".into()
            },
        }
    }

    #[test]
    fn mappings_round_trip() {
        let rows = vec![mapping()];
        let bytes = mappings_to_bytes(&rows);
        assert_eq!(mappings_from_bytes(&bytes).expect("round trip"), rows);
    }

    #[test]
    fn malformed_documents_fail_closed() {
        assert!(mappings_from_bytes(b"not json").is_err());
        assert!(mappings_from_bytes(b"{\"version\":99,\"mappings\":[]}").is_err());
        assert!(mappings_from_bytes(b"{\"version\":1,\"mappings\":[],\"extra\":true}").is_err());
        assert!(
            mappings_from_bytes(b"{\"version\":1,\"mappings\":[{\"profileId\":\"p\",\"vaultId\":\"v\",\"projectId\":\"x\",\"root\":\"relative\",\"extra\":1}]}")
                .is_err()
        );
        assert!(
            mappings_from_bytes(b"{\"version\":1,\"mappings\":[{\"profileId\":\"p\",\"vaultId\":\"v\",\"projectId\":\"x\",\"root\":\"relative\"}]}")
                .is_err()
        );
    }

    #[test]
    fn empty_store_is_valid_at_current_version() {
        let bytes = mappings_to_bytes(&[]);
        assert!(bytes.windows(9).any(|w| w == b"\"version\""));
        assert_eq!(mappings_from_bytes(&bytes).expect("empty"), Vec::new());
        assert_eq!(PROJECT_ROOTS_VERSION, 1);
    }
}
