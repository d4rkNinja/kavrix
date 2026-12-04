//! Shared organization helpers for folders, tags, credentials, and notes.

use crate::modules::credential::domain::CredentialError;
use crate::modules::credential::legacy::{
    LegacyFolder, LegacyTagDefinition, StructuredVaultPayload, normalize_organization_name,
};
use crate::security::crypto::CryptoPrimitives;
use crate::shared::identifiers::prefixed_uuid4_from_bytes;

pub(crate) const MAX_FOLDER_DEPTH: usize = 5;
pub(crate) const MAX_BULK_CREDENTIALS: usize = 100;

pub(crate) fn invalid(message: impl Into<String>) -> CredentialError {
    CredentialError::Validation(message.into())
}

pub(crate) fn validate_folder_name(name: &str) -> Result<(), CredentialError> {
    if name.is_empty()
        || name.len() > 256
        || name.trim() != name
        || normalize_organization_name(name).is_empty()
        || name.chars().any(char::is_control)
    {
        return Err(invalid(
            "folder name must be 1-256 non-control bytes without surrounding whitespace",
        ));
    }
    Ok(())
}

pub(crate) fn validate_optional_text(
    value: Option<&str>,
    max: usize,
    field: &str,
) -> Result<(), CredentialError> {
    if let Some(value) = value
        && (value.len() > max || value.chars().any(char::is_control))
    {
        return Err(invalid(format!(
            "{field} must be at most {max} bytes without control characters"
        )));
    }
    Ok(())
}

pub(crate) fn ensure_organization_version(payload: &mut StructuredVaultPayload) {
    if payload.version < 3 {
        payload.version = 3;
    }
}

pub(crate) fn normalize_name(value: &str) -> String {
    normalize_organization_name(value)
}

pub(crate) fn folder_index(
    payload: &StructuredVaultPayload,
    reference: &str,
) -> Result<usize, CredentialError> {
    if reference.is_empty() || reference.len() > 512 {
        return Err(invalid("folder reference is outside bounds"));
    }
    if let Some(index) = payload
        .folders
        .iter()
        .position(|folder| folder.id == reference)
    {
        return Ok(index);
    }
    if reference.contains('/') {
        let parts = reference
            .split('/')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>();
        if parts.is_empty() || parts.len() > MAX_FOLDER_DEPTH {
            return Err(CredentialError::NotFound);
        }
        let mut parent: Option<String> = None;
        let mut current: Option<usize> = None;
        for part in parts {
            let matches = payload
                .folders
                .iter()
                .enumerate()
                .filter(|(_, folder)| folder.parent_id == parent && folder.name == part)
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            match matches.len() {
                1 => {
                    current = Some(matches[0]);
                    parent = Some(payload.folders[matches[0]].id.clone());
                }
                0 => return Err(CredentialError::NotFound),
                _ => return Err(CredentialError::Ambiguous),
            }
        }
        return current.ok_or(CredentialError::NotFound);
    }
    let matches = payload
        .folders
        .iter()
        .enumerate()
        .filter(|(_, folder)| {
            folder.name == reference || normalize_name(&folder.name) == normalize_name(reference)
        })
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    match matches.len() {
        0 => Err(CredentialError::NotFound),
        1 => Ok(matches[0]),
        _ => Err(CredentialError::Ambiguous),
    }
}

pub(crate) fn tag_index(
    payload: &StructuredVaultPayload,
    reference: &str,
) -> Result<usize, CredentialError> {
    if reference.is_empty() || reference.len() > 128 {
        return Err(invalid("tag reference is outside bounds"));
    }
    if let Some(index) = payload
        .tag_definitions
        .iter()
        .position(|tag| tag.id == reference)
    {
        return Ok(index);
    }
    let normalized = normalize_name(reference);
    let matches = payload
        .tag_definitions
        .iter()
        .enumerate()
        .filter(|(_, tag)| tag.name == reference || tag.normalized_name == normalized)
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    match matches.len() {
        0 => Err(CredentialError::NotFound),
        1 => Ok(matches[0]),
        _ => Err(CredentialError::Ambiguous),
    }
}

#[allow(clippy::assigning_clones)]
pub(crate) fn folder_depth(
    payload: &StructuredVaultPayload,
    folder_id: &str,
) -> Result<usize, CredentialError> {
    let mut depth = 1;
    let mut current = payload
        .folders
        .iter()
        .find(|folder| folder.id == folder_id)
        .ok_or(CredentialError::NotFound)?
        .parent_id
        .clone();
    let mut seen = std::collections::BTreeSet::new();
    while let Some(id) = current {
        if !seen.insert(id.clone()) {
            return Err(CredentialError::Malformed);
        }
        depth += 1;
        current = payload
            .folders
            .iter()
            .find(|folder| folder.id == id)
            .ok_or(CredentialError::Malformed)?
            .parent_id
            .clone();
    }
    Ok(depth)
}

pub(crate) fn descendant_folder_ids(payload: &StructuredVaultPayload, root: &str) -> Vec<String> {
    let mut output = vec![root.to_owned()];
    let mut cursor = 0;
    while cursor < output.len() {
        let parent = output[cursor].clone();
        for folder in payload
            .folders
            .iter()
            .filter(|folder| folder.parent_id.as_deref() == Some(parent.as_str()))
        {
            if !output.contains(&folder.id) {
                output.push(folder.id.clone());
            }
        }
        cursor += 1;
    }
    output
}

pub(crate) fn subtree_height(payload: &StructuredVaultPayload, root: &str) -> usize {
    fn visit(
        payload: &StructuredVaultPayload,
        id: &str,
        depth: usize,
        seen: &mut std::collections::BTreeSet<String>,
    ) -> usize {
        if !seen.insert(id.to_owned()) || depth > MAX_FOLDER_DEPTH {
            return depth;
        }
        payload
            .folders
            .iter()
            .filter(|folder| folder.parent_id.as_deref() == Some(id))
            .map(|folder| visit(payload, &folder.id, depth + 1, seen))
            .max()
            .unwrap_or(depth)
    }
    visit(payload, root, 1, &mut std::collections::BTreeSet::new())
}

#[allow(clippy::assigning_clones)]
pub(crate) fn folder_path(payload: &StructuredVaultPayload, folder: &LegacyFolder) -> String {
    let mut parts = vec![folder.name.clone()];
    let mut parent = folder.parent_id.clone();
    while let Some(id) = parent {
        let Some(parent_folder) = payload.folders.iter().find(|candidate| candidate.id == id)
        else {
            break;
        };
        parts.push(parent_folder.name.clone());
        parent = parent_folder.parent_id.clone();
    }
    parts.reverse();
    parts.join("/")
}

pub(crate) fn duplicate_sibling(
    folders: &[LegacyFolder],
    parent: Option<&str>,
    name: &str,
    except: Option<&str>,
) -> bool {
    let normalized = normalize_name(name);
    folders.iter().any(|folder| {
        folder.parent_id.as_deref() == parent
            && normalize_name(&folder.name) == normalized
            && Some(folder.id.as_str()) != except
    })
}

pub(crate) fn duplicate_tag(
    tags: &[LegacyTagDefinition],
    name: &str,
    except: Option<&str>,
) -> bool {
    let normalized = normalize_name(name);
    tags.iter()
        .any(|tag| tag.normalized_name == normalized && Some(tag.id.as_str()) != except)
}

/// Resolves or creates managed tags inside one vault mutation. Input order is
/// preserved, normalized duplicates are collapsed, and every returned id is a
/// stable tag identity. This helper is the single tag-materialization path for
/// credential creation/editing and tag assignment.
pub(crate) fn ensure_tag_ids(
    payload: &mut StructuredVaultPayload,
    names: &[String],
    timestamp: &str,
    crypto: &dyn CryptoPrimitives,
) -> Result<Vec<String>, CredentialError> {
    ensure_organization_version(payload);
    let mut output = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for name in names {
        crate::modules::credential::domain::validate_tag(name)?;
        let normalized = normalize_name(name);
        if normalized.is_empty() || !seen.insert(normalized.clone()) {
            if normalized.is_empty() {
                return Err(invalid("tag name is empty after normalization"));
            }
            continue;
        }
        if let Ok(index) = tag_index(payload, name) {
            output.push(payload.tag_definitions[index].id.clone());
            continue;
        }
        if let Some(existing) = payload
            .tag_definitions
            .iter()
            .find(|tag| tag.normalized_name == normalized)
        {
            output.push(existing.id.clone());
            continue;
        }
        let bytes = crypto
            .random_bytes(16)
            .map_err(|_| CredentialError::Crypto)?;
        let mut raw = [0u8; 16];
        raw.copy_from_slice(bytes.expose_secret());
        let id = prefixed_uuid4_from_bytes("tag_", &raw);
        payload.tag_definitions.push(LegacyTagDefinition {
            id: id.clone(),
            vault_id: payload.vault_id.clone(),
            name: name.clone(),
            normalized_name: normalized,
            color: None,
            revision: 0,
            created_at: timestamp.to_owned(),
            updated_at: timestamp.to_owned(),
        });
        output.push(id);
    }
    Ok(output)
}

/// Resolves managed tag references without creating anything. References may
/// be stable ids, exact display names, or normalized names.
pub(crate) fn resolve_tag_ids(
    payload: &StructuredVaultPayload,
    references: &[String],
) -> Result<Vec<String>, CredentialError> {
    let mut output = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for reference in references {
        let id = payload.tag_definitions[tag_index(payload, reference)?]
            .id
            .clone();
        if seen.insert(id.clone()) {
            output.push(id);
        }
    }
    Ok(output)
}
