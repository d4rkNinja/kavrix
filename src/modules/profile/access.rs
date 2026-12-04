//! Reusable non-secret profile routing resolution.
//!
//! Profiles never contain passphrases, MongoDB URIs, portable keys, or vault
//! key material. This module only reads the protected registry and resolves
//! non-secret routing metadata for feature services.

use std::path::PathBuf;

use crate::modules::profile::registry::{
    PROFILE_REGISTRY_MAX_BYTES, ProfileEntry, ProfileRegistry, registry_from_bytes,
};
use crate::security::protection::{ProtectedFileSystemPort, ProtectionErrorKind};
use crate::shared::paths::ProtectedPathBuf;

/// Profile access failure classification. Details are deliberately static and
/// never include file contents or secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ProfileAccessError {
    #[error("profile registry is malformed or unsafe")]
    MalformedRegistry,
    #[error("profile does not exist")]
    MissingProfile,
    #[error("profile selection is ambiguous")]
    AmbiguousProfile,
    #[error("profile routing is invalid")]
    InvalidRouting,
}

/// Platform default configuration directory used for `profiles.json`.
#[must_use]
pub(crate) fn default_config_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("kavrix");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(".config").join("kavrix");
    }
    PathBuf::from(".kavrix-config")
}

/// Resolves the protected registry path. `config_dir` is an explicit test or
/// interface override; business logic does not mutate the environment.
pub(crate) fn registry_path(
    config_dir: Option<&str>,
) -> Result<ProtectedPathBuf, ProfileAccessError> {
    let base = config_dir.map_or_else(default_config_dir, PathBuf::from);
    ProtectedPathBuf::new(base.join("profiles.json"))
        .map_err(|_| ProfileAccessError::InvalidRouting)
}

/// Reads the protected registry. A missing registry is an empty registry;
/// malformed or unsafe content fails closed.
pub(crate) fn read_registry(
    fs: &dyn ProtectedFileSystemPort,
    path: &ProtectedPathBuf,
) -> Result<ProfileRegistry, ProfileAccessError> {
    match fs.read_owner_only_file(path, PROFILE_REGISTRY_MAX_BYTES) {
        Ok(bytes) => registry_from_bytes(&bytes).map_err(|_| ProfileAccessError::MalformedRegistry),
        Err(error) if error.kind() == ProtectionErrorKind::NotFound => Ok(ProfileRegistry {
            current: None,
            profiles: vec![],
        }),
        Err(_) => Err(ProfileAccessError::MalformedRegistry),
    }
}

/// Resolves the explicitly requested profile or the registry's current
/// profile. If neither selects exactly one entry, resolution fails closed.
pub(crate) fn resolve_profile<'a>(
    registry: &'a ProfileRegistry,
    requested_profile_id: Option<&str>,
) -> Result<&'a ProfileEntry, ProfileAccessError> {
    if let Some(requested) = requested_profile_id {
        return registry
            .profiles
            .iter()
            .find(|profile| profile.id == requested)
            .ok_or(ProfileAccessError::MissingProfile);
    }
    if let Some(current) = &registry.current {
        return registry
            .profiles
            .iter()
            .find(|profile| profile.id == *current)
            .ok_or(ProfileAccessError::MissingProfile);
    }
    if registry.profiles.len() == 1 {
        return registry
            .profiles
            .first()
            .ok_or(ProfileAccessError::MissingProfile);
    }
    Err(ProfileAccessError::AmbiguousProfile)
}
