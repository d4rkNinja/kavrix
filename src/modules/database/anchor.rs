//! Authenticated database revision-anchor lifecycle helpers.
//!
//! The persisted anchor is a local trusted monotonicity guard. These helpers
//! implement the legacy comparison rules: database rollback rejection,
//! same-revision catalog fork rejection, per-vault rollback/fork rejection,
//! and exact-vault-set verification for stable reads. They do not authorize
//! accepting a newer state by themselves; callers may advance only after they
//! have cryptographically authenticated the observed database and vault set.

use serde_json::Value;

use crate::modules::database::crypto::DatabaseCryptoError;
use crate::modules::database::documents::{
    DatabaseDocument, VaultDocument, revision_anchor_metadata, revision_anchor_parse,
};
use crate::modules::database::factory::{build_revision_anchor, verify_revision_anchor};
use crate::security::crypto::CryptoPrimitives;
use crate::shared::serialization::{canonical_json, decode_base64url_exact};
use crate::shared::validation::MAX_LEGACY_SAFE_REVISION;

/// Builds the logical observed anchor metadata for the authenticated database
/// state and its complete vault set. Vault entries are sorted through
/// canonical JSON serialization; insertion order is not security-significant.
pub(crate) fn observed_anchor_metadata(
    database: &DatabaseDocument,
    vaults: &[VaultDocument],
) -> Result<Value, DatabaseCryptoError> {
    let mut heads = serde_json::Map::new();
    for vault in vaults {
        if vault.database_id != database.id
            || vault.revision > MAX_LEGACY_SAFE_REVISION
            || decode_base64url_exact(&vault.payload_metadata_digest, 32).is_err()
        {
            return Err(DatabaseCryptoError::Malformed);
        }
        heads.insert(
            vault.id.clone(),
            serde_json::json!({
                "revision": vault.revision,
                "metadataDigest": vault.payload_metadata_digest,
            }),
        );
    }
    if database.revision > MAX_LEGACY_SAFE_REVISION
        || decode_base64url_exact(&database.catalog_metadata_digest, 32).is_err()
    {
        return Err(DatabaseCryptoError::Malformed);
    }
    Ok(revision_anchor_metadata(
        &database.id,
        database.revision,
        &database.catalog_metadata_digest,
        &heads,
    ))
}

/// Serializes an authenticated anchor document for `metadata` under the
/// database root key.
pub(crate) fn serialize_anchor(
    crypto: &dyn CryptoPrimitives,
    database_root: &[u8; 32],
    metadata: &Value,
) -> Result<String, DatabaseCryptoError> {
    let mut heads = serde_json::Map::new();
    let object = metadata
        .get("vaultHeads")
        .and_then(Value::as_object)
        .ok_or(DatabaseCryptoError::Malformed)?;
    for (key, value) in object {
        heads.insert(key.clone(), value.clone());
    }
    build_revision_anchor(
        crypto,
        &zeroize::Zeroizing::new(*database_root),
        metadata
            .get("databaseId")
            .and_then(Value::as_str)
            .ok_or(DatabaseCryptoError::Malformed)?,
        metadata
            .get("databaseRevision")
            .and_then(Value::as_u64)
            .ok_or(DatabaseCryptoError::Malformed)?,
        metadata
            .get("catalogMetadataDigest")
            .and_then(Value::as_str)
            .ok_or(DatabaseCryptoError::Malformed)?,
        &heads,
    )
}

fn vault_heads(metadata: &Value) -> Result<&serde_json::Map<String, Value>, DatabaseCryptoError> {
    metadata
        .get("vaultHeads")
        .and_then(Value::as_object)
        .ok_or(DatabaseCryptoError::Malformed)
}

fn database_revision(metadata: &Value) -> Result<u64, DatabaseCryptoError> {
    metadata
        .get("databaseRevision")
        .and_then(Value::as_u64)
        .filter(|revision| *revision <= MAX_LEGACY_SAFE_REVISION)
        .ok_or(DatabaseCryptoError::Malformed)
}

fn metadata_digest_shape(metadata: &Value, key: &str) -> Result<(), DatabaseCryptoError> {
    let digest = metadata
        .get(key)
        .and_then(Value::as_str)
        .ok_or(DatabaseCryptoError::Malformed)?;
    decode_base64url_exact(digest, 32)
        .map(|_| ())
        .map_err(|_| DatabaseCryptoError::Malformed)
}

fn validate_anchor_shape(metadata: &Value) -> Result<(), DatabaseCryptoError> {
    let database_id = metadata
        .get("databaseId")
        .and_then(Value::as_str)
        .ok_or(DatabaseCryptoError::Malformed)?;
    if !crate::shared::validation::is_legacy_opaque_id(database_id) {
        return Err(DatabaseCryptoError::Malformed);
    }
    let _ = database_revision(metadata)?;
    metadata_digest_shape(metadata, "catalogMetadataDigest")?;
    let heads = vault_heads(metadata)?;
    if heads.len() > 1000 {
        return Err(DatabaseCryptoError::Malformed);
    }
    for (vault_id, head) in heads {
        if !crate::shared::validation::is_legacy_opaque_id(vault_id) {
            return Err(DatabaseCryptoError::Malformed);
        }
        let object = head.as_object().ok_or(DatabaseCryptoError::Malformed)?;
        if object.len() != 2 {
            return Err(DatabaseCryptoError::Malformed);
        }
        let revision = object
            .get("revision")
            .and_then(Value::as_u64)
            .filter(|revision| *revision <= MAX_LEGACY_SAFE_REVISION)
            .ok_or(DatabaseCryptoError::Malformed)?;
        let _ = revision;
        metadata_digest_shape(head, "metadataDigest")?;
    }
    Ok(())
}

/// Legacy trusted/observed monotonicity comparison. Equal metadata is always
/// acceptable. A newer observed state is acceptable only when it advances all
/// retained vault heads monotonically; vault deletion requires a newer
/// database revision. Exact mode additionally requires an unchanged vault set.
pub(crate) fn verify_anchor_transition(
    trusted: &Value,
    observed: &Value,
    require_exact_vault_set: bool,
) -> Result<(), DatabaseCryptoError> {
    validate_anchor_shape(trusted)?;
    validate_anchor_shape(observed)?;
    if trusted.get("databaseId") != observed.get("databaseId") {
        return Err(DatabaseCryptoError::Authentication);
    }
    let prior_revision = database_revision(trusted)?;
    let current_revision = database_revision(observed)?;
    if current_revision < prior_revision {
        return Err(DatabaseCryptoError::Authentication);
    }
    if current_revision == prior_revision
        && trusted.get("catalogMetadataDigest") != observed.get("catalogMetadataDigest")
    {
        return Err(DatabaseCryptoError::Authentication);
    }

    let prior_heads = vault_heads(trusted)?;
    let current_heads = vault_heads(observed)?;
    if require_exact_vault_set && prior_heads.len() != current_heads.len() {
        return Err(DatabaseCryptoError::Authentication);
    }
    for (vault_id, before) in prior_heads {
        let Some(after) = current_heads.get(vault_id) else {
            if require_exact_vault_set || current_revision <= prior_revision {
                return Err(DatabaseCryptoError::Authentication);
            }
            continue;
        };
        let before_revision = before
            .get("revision")
            .and_then(Value::as_u64)
            .ok_or(DatabaseCryptoError::Malformed)?;
        let after_revision = after
            .get("revision")
            .and_then(Value::as_u64)
            .ok_or(DatabaseCryptoError::Malformed)?;
        if after_revision < before_revision {
            return Err(DatabaseCryptoError::Authentication);
        }
        if after_revision == before_revision
            && before.get("metadataDigest") != after.get("metadataDigest")
        {
            return Err(DatabaseCryptoError::Authentication);
        }
    }
    if require_exact_vault_set
        && current_heads
            .keys()
            .any(|vault_id| !prior_heads.contains_key(vault_id))
    {
        return Err(DatabaseCryptoError::Authentication);
    }
    Ok(())
}

/// Parses and authenticates a trusted anchor file, then applies the legacy
/// trusted/observed comparison. Returns the authenticated trusted metadata.
pub(crate) fn verify_anchor_file_against_observed(
    crypto: &dyn CryptoPrimitives,
    database_root: &[u8; 32],
    anchor_bytes: &[u8],
    observed: &Value,
    require_exact_vault_set: bool,
) -> Result<Value, DatabaseCryptoError> {
    let (trusted, _tag) =
        revision_anchor_parse(anchor_bytes).ok_or(DatabaseCryptoError::Malformed)?;
    verify_revision_anchor(crypto, database_root, anchor_bytes, &trusted)?;
    verify_anchor_transition(&trusted, observed, require_exact_vault_set)?;
    Ok(trusted)
}

/// Whether two logical anchor metadata values are canonically identical.
pub(crate) fn same_anchor_metadata(left: &Value, right: &Value) -> bool {
    match (canonical_json(left), canonical_json(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// Bootstrap anchor shape embedded inside version-2 local-share key files.
/// Unlike the HMAC metadata envelope, this object contains only the four
/// logical anchor fields (`databaseId`, `databaseRevision`,
/// `catalogMetadataDigest`, `vaultHeads`).
pub(crate) fn bootstrap_anchor_metadata(
    database: &DatabaseDocument,
    vaults: &[VaultDocument],
) -> Result<Value, DatabaseCryptoError> {
    let observed = observed_anchor_metadata(database, vaults)?;
    Ok(serde_json::json!({
        "databaseId": observed.get("databaseId").cloned().ok_or(DatabaseCryptoError::Malformed)?,
        "databaseRevision": observed.get("databaseRevision").cloned().ok_or(DatabaseCryptoError::Malformed)?,
        "catalogMetadataDigest": observed.get("catalogMetadataDigest").cloned().ok_or(DatabaseCryptoError::Malformed)?,
        "vaultHeads": observed.get("vaultHeads").cloned().ok_or(DatabaseCryptoError::Malformed)?,
    }))
}

/// Converts bootstrap payload metadata into the full logical anchor metadata
/// shape used by HMAC serialization and persisted-anchor comparison.
pub(crate) fn logical_anchor_from_bootstrap(
    bootstrap: &Value,
) -> Result<Value, DatabaseCryptoError> {
    let heads = bootstrap
        .get("vaultHeads")
        .and_then(Value::as_object)
        .ok_or(DatabaseCryptoError::Malformed)?;
    Ok(revision_anchor_metadata(
        bootstrap
            .get("databaseId")
            .and_then(Value::as_str)
            .ok_or(DatabaseCryptoError::Malformed)?,
        bootstrap
            .get("databaseRevision")
            .and_then(Value::as_u64)
            .ok_or(DatabaseCryptoError::Malformed)?,
        bootstrap
            .get("catalogMetadataDigest")
            .and_then(Value::as_str)
            .ok_or(DatabaseCryptoError::Malformed)?,
        heads,
    ))
}

/// Trusted-anchor path for one database key file.
pub(crate) fn anchor_path_for_key_file(key_file: &str) -> String {
    format!("{key_file}.database-anchor")
}

/// Verifies that the trusted local anchor authenticates and exactly matches
/// the authenticated observed state. Exact equality is required for ordinary
/// owner access: a merely newer state is not silently adopted because local
/// anchor advancement must happen as part of the mutation that produced it.
pub(crate) fn verify_current_anchor_exact(
    crypto: &dyn CryptoPrimitives,
    fs: &dyn crate::security::protection::ProtectedFileSystemPort,
    key_file: &str,
    database_root: &[u8; 32],
    observed: &Value,
) -> Result<(), DatabaseCryptoError> {
    let path = crate::shared::paths::ProtectedPathBuf::new(anchor_path_for_key_file(key_file))
        .map_err(|_| DatabaseCryptoError::Malformed)?;
    let bytes = fs
        .read_owner_only_file(
            &path,
            crate::modules::database::documents::REVISION_ANCHOR_MAX_BYTES,
        )
        .map_err(|_| DatabaseCryptoError::Authentication)?;
    let trusted =
        verify_anchor_file_against_observed(crypto, database_root, &bytes, observed, true)?;
    if same_anchor_metadata(&trusted, observed) {
        Ok(())
    } else {
        Err(DatabaseCryptoError::Authentication)
    }
}

/// Publishes the authenticated anchor for a successfully committed database
/// state. The caller must already have authenticated the state and completed
/// the store compare-and-write. If publication fails after commit, the caller
/// must treat the operation outcome as ambiguous and invalidate its runtime
/// authentication context rather than pretending rollback occurred.
pub(crate) fn publish_current_anchor(
    crypto: &dyn CryptoPrimitives,
    fs: &dyn crate::security::protection::ProtectedFileSystemPort,
    key_file: &str,
    database_root: &[u8; 32],
    observed: &Value,
) -> Result<(), DatabaseCryptoError> {
    let document = serialize_anchor(crypto, database_root, observed)?;
    let path = crate::shared::paths::ProtectedPathBuf::new(anchor_path_for_key_file(key_file))
        .map_err(|_| DatabaseCryptoError::Malformed)?;
    let occupant = fs
        .inspect_path(&path)
        .map_err(|_| DatabaseCryptoError::Crypto)?;
    let result = if occupant.is_vacant() {
        fs.create_owner_only_file(&path, document.as_bytes())
    } else {
        fs.replace_owner_only_file(&path, document.as_bytes())
    };
    result.map_err(|_| DatabaseCryptoError::Crypto)?;
    verify_current_anchor_exact(crypto, fs, key_file, database_root, observed)
}
