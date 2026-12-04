//! Database/vault initialization cryptography: builds the exact legacy
//! document set for a fresh onboarding (database document at revision 0,
//! then vault creation advancing the catalog to revision 1, recovery slot,
//! revision anchor) using only injected primitives. No I/O happens here.

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::modules::database::crypto::{
    CATALOG_DIGEST_DOMAIN, DatabaseAad, DatabaseCryptoError, RECOVERY_WRAP_CONTEXT,
    ROOT_WRAP_CONTEXT, VAULT_PAYLOAD_DIGEST_DOMAIN, metadata_digest, open_envelope, seal_envelope,
    unwrap_root_key, wrap_root_key,
};
use crate::modules::database::documents::{
    DatabaseDocument, KeySlot, SlotDerivation, VaultDocument, revision_anchor_document,
    revision_anchor_metadata,
};
use crate::modules::vault::payload::{VaultAad, empty_vault_payload, vault_seal};
use crate::security::crypto::{CryptoPrimitives, KEY_BYTES};
use crate::security::secrets::SecretBytes;
use crate::shared::identifiers::prefixed_uuid4_from_bytes;
use crate::shared::serialization::canonical_json;

const RECOVERY_SLOT_METADATA_DIGEST_DOMAIN: &str =
    "kavrix/database-recovery-slot-metadata-digest/v1";
pub(crate) const OWNER_SLOT_METADATA_DIGEST_DOMAIN: &str =
    "kavrix/database-owner-slot-metadata-digest/v1";

fn now_string(clock: &dyn crate::core::types::time::Clock) -> String {
    crate::shared::time::format_canonical_timestamp(clock.now())
        .unwrap_or_else(|| "1970-01-01T00:00:00.000Z".to_string())
}

fn prefixed_uuid4(
    crypto: &dyn CryptoPrimitives,
    prefix: &str,
) -> Result<String, crate::security::crypto::CryptoError> {
    let bytes = crypto.random_bytes(16)?;
    let mut raw = [0u8; 16];
    raw.copy_from_slice(bytes.expose_secret());
    Ok(prefixed_uuid4_from_bytes(prefix, &raw))
}

fn random_key(crypto: &dyn CryptoPrimitives) -> Result<SecretBytes, DatabaseCryptoError> {
    Ok(crypto.random_bytes(KEY_BYTES)?)
}

fn b64key(key: &SecretBytes) -> Zeroizing<[u8; 32]> {
    let mut out = [0u8; 32];
    out.copy_from_slice(key.expose_secret());
    Zeroizing::new(out)
}

/// All non-secret artifacts of a fresh initialization, plus the secret keys
/// needed by the caller to write key file / recovery kit. Nothing here
/// performs I/O; publication order is owned by the onboarding service.
pub struct InitializationArtifacts {
    pub database_id: String,
    pub key_slot_id: String,
    pub recovery_slot_id: String,
    pub vault_id: String,
    pub portable_key: SecretBytes,
    pub recovery_key: SecretBytes,
    pub database_revision_zero: DatabaseDocument,
    pub database_revision_one: DatabaseDocument,
    pub database_revision_two: DatabaseDocument,
    pub vault_document: VaultDocument,
    pub anchor_revision_zero: String,
    pub anchor_revision_one: String,
    pub anchor_after_creation: String,
}

fn catalog_bytes(label: &str, vaults: &[Value]) -> Vec<u8> {
    canonical_json(&json!({ "label": label, "vaults": vaults }))
        .unwrap_or_default()
        .into_bytes()
}

fn catalog_aad(database_id: &str, revision: u64, key_version: u32, digest: &str) -> DatabaseAad {
    DatabaseAad {
        version: 1,
        database_id: database_id.to_string(),
        vault_id: None,
        entity_type: "database-catalog".into(),
        entity_id: database_id.to_string(),
        purpose: "catalog".into(),
        schema_version: 1,
        key_version,
        revision,
        metadata_digest: digest.to_string(),
    }
}

fn catalog_digest(
    crypto: &dyn CryptoPrimitives,
    root: &[u8; 32],
    database_id: &str,
    revision: u64,
    current_key_version: u32,
    recovery_slot_ids: &[String],
    plaintext: &[u8],
) -> Result<String, DatabaseCryptoError> {
    metadata_digest(
        crypto,
        root,
        CATALOG_DIGEST_DOMAIN,
        &json!({
            "databaseId": database_id,
            "revision": revision,
            "currentKeyVersion": current_key_version,
            "recoverySlotIds": recovery_slot_ids,
        }),
        plaintext,
    )
}

/// Encodes the exact authenticated revision-anchor message. Legacy
/// authenticates the complete logical anchor envelope (`domain`, `format`,
/// `version`, and metadata), not merely the persisted metadata subset.
pub(crate) fn revision_anchor_message(metadata: &Value) -> Result<String, DatabaseCryptoError> {
    let mut envelope = Map::new();
    envelope.insert(
        "domain".into(),
        json!(crate::modules::database::documents::REVISION_ANCHOR_DOMAIN),
    );
    envelope.insert(
        "format".into(),
        json!(crate::modules::database::documents::REVISION_ANCHOR_FORMAT),
    );
    envelope.insert("version".into(), json!(1));
    let Some(metadata_object) = metadata.as_object() else {
        return Err(DatabaseCryptoError::Malformed);
    };
    for (key, value) in metadata_object {
        envelope.insert(key.clone(), value.clone());
    }
    canonical_json(&Value::Object(envelope)).map_err(|_| DatabaseCryptoError::Malformed)
}

pub(crate) fn build_revision_anchor(
    crypto: &dyn CryptoPrimitives,
    root: &Zeroizing<[u8; 32]>,
    database_id: &str,
    database_revision: u64,
    catalog_metadata_digest: &str,
    vault_heads: &Map<String, Value>,
) -> Result<String, DatabaseCryptoError> {
    let metadata = revision_anchor_metadata(
        database_id,
        database_revision,
        catalog_metadata_digest,
        vault_heads,
    );
    let zero_salt = [0u8; 32];
    let anchor_key = crypto.hkdf_sha256(
        root.as_slice(),
        &zero_salt,
        crate::modules::database::documents::REVISION_ANCHOR_DOMAIN.as_bytes(),
        KEY_BYTES,
    )?;
    let message = revision_anchor_message(&metadata)?;
    let mac = crypto.hmac_sha256(anchor_key.expose_secret(), message.as_bytes())?;
    Ok(revision_anchor_document(
        &metadata,
        &crate::shared::serialization::encode_base64url(&mac),
    ))
}

/// Builds the complete artifact set for a fresh onboarding.
///
/// The transition sequence intentionally matches the legacy database-session
/// lifecycle instead of inventing a one-shot format:
///
/// 1. revision 0: empty catalog, owner slot, no recovery slots;
/// 2. revision 1: vault catalog entry is added and the vault document is bound
///    to database revision 1;
/// 3. revision 2: the recovery slot is appended and the catalog is re-encrypted
///    with the active recovery-slot binding in its metadata digest.
#[allow(clippy::too_many_lines)]
pub fn build_initialization(
    crypto: &dyn CryptoPrimitives,
    clock: &dyn crate::core::types::time::Clock,
    database_label: &str,
    vault_label: &str,
) -> Result<InitializationArtifacts, DatabaseCryptoError> {
    let timestamp = now_string(clock);
    let database_id = prefixed_uuid4(crypto, "db_").map_err(|_| DatabaseCryptoError::Crypto)?;
    let key_slot_id = prefixed_uuid4(crypto, "slot_").map_err(|_| DatabaseCryptoError::Crypto)?;
    let recovery_slot_id =
        prefixed_uuid4(crypto, "recovery_").map_err(|_| DatabaseCryptoError::Crypto)?;
    let vault_id = prefixed_uuid4(crypto, "vault_").map_err(|_| DatabaseCryptoError::Crypto)?;
    let portable_key = random_key(crypto)?;
    let recovery_key = random_key(crypto)?;
    let database_root = random_key(crypto)?;
    let root = b64key(&database_root);

    // ---- revision 0: empty catalog + owner key slot, no recovery slots ----
    let empty_catalog = catalog_bytes(database_label, &[]);
    let digest_zero = catalog_digest(crypto, &root, &database_id, 0, 1, &[], &empty_catalog)?;

    let mut owner_salt_bytes = [0u8; 32];
    crypto
        .fill_random(&mut owner_salt_bytes)
        .map_err(|_| DatabaseCryptoError::Crypto)?;
    let owner_slot_aad = DatabaseAad {
        version: 1,
        database_id: database_id.clone(),
        vault_id: None,
        entity_type: "wrapped-database-root".into(),
        entity_id: key_slot_id.clone(),
        purpose: "database-root".into(),
        schema_version: 1,
        key_version: 1,
        revision: 0,
        metadata_digest: digest_zero.clone(),
    };
    let (wrapped_root, owner_salt) = wrap_root_key(
        crypto,
        portable_key.expose_secret(),
        &owner_salt_bytes,
        ROOT_WRAP_CONTEXT,
        database_root.expose_secret(),
        owner_slot_aad,
    )?;
    let key_slot = KeySlot {
        slot_version: 1,
        id: key_slot_id.clone(),
        slot_type: "portable-key".into(),
        state: "active".into(),
        key_version: 1,
        derivation: SlotDerivation {
            salt: owner_salt,
            context: ROOT_WRAP_CONTEXT.into(),
        },
        wrapped_database_root: wrapped_root,
        created_at: timestamp.clone(),
        revoked_at: None,
    };

    let encrypted_catalog_zero = seal_envelope(
        crypto,
        root.as_slice(),
        catalog_aad(&database_id, 0, 1, &digest_zero),
        &empty_catalog,
    )?;
    let database_zero = DatabaseDocument {
        id: database_id.clone(),
        schema_version: 1,
        cryptographic_version: 1,
        current_key_version: 1,
        key_slot,
        recovery_slots: vec![],
        revision: 0,
        encrypted_catalog: encrypted_catalog_zero,
        catalog_metadata_digest: digest_zero.clone(),
        created_at: timestamp.clone(),
        updated_at: timestamp.clone(),
    };
    let anchor_revision_zero =
        build_revision_anchor(crypto, &root, &database_id, 0, &digest_zero, &Map::new())?;

    // ---- revision 1: catalog gains the vault entry ----
    let vault_entry = json!({
        "id": vault_id,
        "label": vault_label,
        "createdAt": timestamp,
    });
    let catalog_one = catalog_bytes(database_label, &[vault_entry]);
    let digest_one = catalog_digest(crypto, &root, &database_id, 1, 1, &[], &catalog_one)?;
    let encrypted_catalog_one = seal_envelope(
        crypto,
        root.as_slice(),
        catalog_aad(&database_id, 1, 1, &digest_one),
        &catalog_one,
    )?;
    let mut database_one = database_zero.clone();
    database_one.revision = 1;
    database_one.encrypted_catalog = encrypted_catalog_one;
    database_one.catalog_metadata_digest.clone_from(&digest_one);
    database_one.updated_at = now_string(clock);

    // ---- vault document bound to database revision 1, vault revision 0 ----
    let vault_root = random_key(crypto)?;
    let vroot = b64key(&vault_root);
    let payload = empty_vault_payload(&vault_id, &timestamp);
    let payload_bytes = canonical_json(&payload)
        .map_err(|_| DatabaseCryptoError::Malformed)?
        .into_bytes();
    let payload_metadata = json!({
        "databaseId": database_id,
        "id": vault_id,
        "schemaVersion": 1,
        "cryptographicVersion": 1,
        "currentKeyVersion": 1,
        "databaseRevision": 1,
        "revision": 0,
        "createdAt": timestamp,
        "updatedAt": timestamp,
    });
    let payload_digest = metadata_digest(
        crypto,
        vroot.as_slice(),
        VAULT_PAYLOAD_DIGEST_DOMAIN,
        &payload_metadata,
        &payload_bytes,
    )?;
    let wrap_aad = DatabaseAad {
        version: 1,
        database_id: database_id.clone(),
        vault_id: Some(vault_id.clone()),
        entity_type: "wrapped-vault-root".into(),
        entity_id: vault_id.clone(),
        purpose: "vault-root".into(),
        schema_version: 1,
        key_version: 1,
        revision: 1,
        metadata_digest: payload_digest.clone(),
    };
    let wrapped_vault_root = seal_envelope(
        crypto,
        root.as_slice(),
        wrap_aad,
        vault_root.expose_secret(),
    )?;
    let payload_aad = VaultAad {
        version: 1,
        vault_id: vault_id.clone(),
        entity_type: "vault-preferences".into(),
        entity_id: vault_id.clone(),
        group_id: None,
        parent_id: None,
        purpose: "vault-preferences".into(),
        schema_version: 1,
        key_version: 1,
    };
    let encrypted_payload = vault_seal(
        crypto,
        vroot.as_slice(),
        payload_aad,
        0,
        &payload_digest,
        &payload_bytes,
    )?;
    let vault_document = VaultDocument {
        database_id: database_id.clone(),
        id: vault_id.clone(),
        schema_version: 1,
        cryptographic_version: 1,
        current_key_version: 1,
        database_revision: 1,
        revision: 0,
        wrapped_vault_root,
        encrypted_payload,
        payload_metadata_digest: payload_digest.clone(),
        created_at: timestamp.clone(),
        updated_at: timestamp.clone(),
    };
    let mut vault_heads = Map::new();
    vault_heads.insert(
        vault_id.clone(),
        json!({
            "revision": 0,
            "metadataDigest": vault_document.payload_metadata_digest,
        }),
    );
    let anchor_revision_one =
        build_revision_anchor(crypto, &root, &database_id, 1, &digest_one, &vault_heads)?;

    // ---- revision 2: recovery slot is added through a catalog mutation ----
    let recovery_slot_metadata_digest = metadata_digest(
        crypto,
        root.as_slice(),
        RECOVERY_SLOT_METADATA_DIGEST_DOMAIN,
        &json!({
            "databaseId": database_id,
            "slotId": recovery_slot_id,
            "keyVersion": database_one.current_key_version,
        }),
        &[],
    )?;
    let mut recovery_salt_bytes = [0u8; 32];
    crypto
        .fill_random(&mut recovery_salt_bytes)
        .map_err(|_| DatabaseCryptoError::Crypto)?;
    let recovery_slot_aad = DatabaseAad {
        version: 1,
        database_id: database_id.clone(),
        vault_id: None,
        entity_type: "wrapped-database-root".into(),
        entity_id: recovery_slot_id.clone(),
        purpose: "database-root".into(),
        schema_version: database_one.schema_version,
        key_version: database_one.current_key_version,
        revision: 2,
        metadata_digest: recovery_slot_metadata_digest,
    };
    let (recovery_wrapped, recovery_derivation_salt) = wrap_root_key(
        crypto,
        recovery_key.expose_secret(),
        &recovery_salt_bytes,
        RECOVERY_WRAP_CONTEXT,
        database_root.expose_secret(),
        recovery_slot_aad,
    )?;
    let recovery_slot = KeySlot {
        slot_version: 1,
        id: recovery_slot_id.clone(),
        slot_type: "recovery-key".into(),
        state: "active".into(),
        key_version: database_one.current_key_version,
        derivation: SlotDerivation {
            salt: recovery_derivation_salt,
            context: RECOVERY_WRAP_CONTEXT.into(),
        },
        wrapped_database_root: recovery_wrapped,
        created_at: now_string(clock),
        revoked_at: None,
    };

    let recovery_slot_ids = vec![format!("{recovery_slot_id}:active")];
    let digest_two = catalog_digest(
        crypto,
        &root,
        &database_id,
        2,
        database_one.current_key_version,
        &recovery_slot_ids,
        &catalog_one,
    )?;
    let encrypted_catalog_two = seal_envelope(
        crypto,
        root.as_slice(),
        catalog_aad(
            &database_id,
            2,
            database_one.current_key_version,
            &digest_two,
        ),
        &catalog_one,
    )?;
    let mut database_two = database_one.clone();
    database_two.recovery_slots.push(recovery_slot);
    database_two.revision = 2;
    database_two.encrypted_catalog = encrypted_catalog_two;
    database_two.catalog_metadata_digest.clone_from(&digest_two);
    database_two.updated_at = now_string(clock);

    // ---- final revision anchor (database revision 2, one vault head) ----
    let anchor_after_creation =
        build_revision_anchor(crypto, &root, &database_id, 2, &digest_two, &vault_heads)?;

    Ok(InitializationArtifacts {
        database_id,
        key_slot_id,
        recovery_slot_id,
        vault_id,
        portable_key,
        recovery_key,
        database_revision_zero: database_zero,
        database_revision_one: database_one,
        database_revision_two: database_two,
        vault_document,
        anchor_revision_zero,
        anchor_revision_one,
        anchor_after_creation,
    })
}

fn verified_key_bytes(secret: &SecretBytes) -> Result<Zeroizing<[u8; 32]>, DatabaseCryptoError> {
    if secret.expose_secret().len() != KEY_BYTES {
        return Err(DatabaseCryptoError::Authentication);
    }
    let mut out = [0u8; KEY_BYTES];
    out.copy_from_slice(secret.expose_secret());
    Ok(Zeroizing::new(out))
}

fn require_digest_shape(digest: &str) -> Result<(), DatabaseCryptoError> {
    crate::shared::serialization::decode_base64url_exact(digest, 32)
        .map(|_| ())
        .map_err(|_| DatabaseCryptoError::Malformed)
}

/// Validates the owner key-slot context independently before decryption and
/// unwraps the database root. Owner slots created during initialization are
/// bound to revision zero; recovery-authenticated owner replacement is bound
/// to the database revision at which it committed and may therefore be newer,
/// but never newer than the containing database revision.
pub(crate) fn verify_owner_slot(
    crypto: &dyn CryptoPrimitives,
    database: &DatabaseDocument,
    portable_key: &[u8],
) -> Result<SecretBytes, DatabaseCryptoError> {
    let owner_envelope = &database.key_slot.wrapped_database_root;
    let owner_aad = &owner_envelope.aad;
    if owner_envelope.key_version != owner_aad.key_version
        || owner_aad.version != 1
        || owner_aad.database_id != database.id
        || owner_aad.vault_id.is_some()
        || owner_aad.entity_type != "wrapped-database-root"
        || owner_aad.entity_id != database.key_slot.id
        || owner_aad.purpose != "database-root"
        || owner_aad.schema_version != database.schema_version
        || owner_aad.key_version != database.key_slot.key_version
        || owner_aad.revision > database.revision
    {
        return Err(DatabaseCryptoError::Authentication);
    }
    require_digest_shape(&owner_aad.metadata_digest)?;
    if database.key_slot.derivation.context != ROOT_WRAP_CONTEXT
        || database.key_slot.derivation.salt.len() != 32
    {
        return Err(DatabaseCryptoError::Malformed);
    }
    unwrap_root_key(
        crypto,
        portable_key,
        &database.key_slot.derivation.salt,
        ROOT_WRAP_CONTEXT,
        owner_envelope,
    )
}

/// Verifies the catalog context, digest equality, canonical form, and the
/// catalog vault entry against the stored document header.
pub(crate) fn verify_catalog(
    crypto: &dyn CryptoPrimitives,
    database: &DatabaseDocument,
    vault: &VaultDocument,
    root_bytes: &[u8; 32],
) -> Result<(), DatabaseCryptoError> {
    let expected_catalog_aad = catalog_aad(
        &database.id,
        database.revision,
        database.current_key_version,
        &database.catalog_metadata_digest,
    );
    if database.encrypted_catalog.key_version != database.encrypted_catalog.aad.key_version
        || database.encrypted_catalog.aad != expected_catalog_aad
    {
        return Err(DatabaseCryptoError::Authentication);
    }
    require_digest_shape(&database.catalog_metadata_digest)?;
    let catalog_plaintext = open_envelope(crypto, root_bytes, &database.encrypted_catalog)?;
    let recovery_slot_ids = database
        .recovery_slots
        .iter()
        .map(|slot| format!("{}:{}", slot.id, slot.state))
        .collect::<Vec<_>>();
    let expected_catalog_digest = catalog_digest(
        crypto,
        root_bytes,
        &database.id,
        database.revision,
        database.current_key_version,
        &recovery_slot_ids,
        catalog_plaintext.expose_secret(),
    )?;
    if expected_catalog_digest != database.catalog_metadata_digest {
        return Err(DatabaseCryptoError::Authentication);
    }
    let catalog_value: Value = serde_json::from_slice(catalog_plaintext.expose_secret())
        .map_err(|_| DatabaseCryptoError::Malformed)?;
    let canonical_catalog = canonical_json(&catalog_value)
        .map_err(|_| DatabaseCryptoError::Malformed)?
        .into_bytes();
    if canonical_catalog != catalog_plaintext.expose_secret() {
        return Err(DatabaseCryptoError::Malformed);
    }
    let catalog_vault_matches = catalog_value
        .get("vaults")
        .and_then(Value::as_array)
        .is_some_and(|vaults| {
            vaults
                .iter()
                .any(|entry| entry.get("id").and_then(Value::as_str) == Some(vault.id.as_str()))
        });
    if !catalog_vault_matches {
        return Err(DatabaseCryptoError::Authentication);
    }
    Ok(())
}

/// Verifies the single active recovery slot binding digest and context, then
/// proves the recovery key unwraps the same database root constant-time.
pub(crate) fn verify_recovery_slot(
    crypto: &dyn CryptoPrimitives,
    database: &DatabaseDocument,
    recovery_key: &[u8],
    root: &SecretBytes,
    root_bytes: &[u8; 32],
) -> Result<(), DatabaseCryptoError> {
    if database.recovery_slots.len() != 1 {
        return Err(DatabaseCryptoError::Authentication);
    }
    let recovery_slot = &database.recovery_slots[0];
    if recovery_slot.slot_type != "recovery-key" || recovery_slot.state != "active" {
        return Err(DatabaseCryptoError::Authentication);
    }
    let expected_recovery_digest = metadata_digest(
        crypto,
        root_bytes,
        RECOVERY_SLOT_METADATA_DIGEST_DOMAIN,
        &json!({
            "databaseId": database.id,
            "slotId": recovery_slot.id,
            "keyVersion": database.current_key_version,
        }),
        &[],
    )?;
    let recovery_envelope = &recovery_slot.wrapped_database_root;
    let embedded_revision = recovery_envelope.aad.revision;
    if embedded_revision > database.revision {
        return Err(DatabaseCryptoError::Authentication);
    }
    let expected_recovery_aad = DatabaseAad {
        version: 1,
        database_id: database.id.clone(),
        vault_id: None,
        entity_type: "wrapped-database-root".into(),
        entity_id: recovery_slot.id.clone(),
        purpose: "database-root".into(),
        schema_version: database.schema_version,
        key_version: recovery_slot.key_version,
        // Recovery slots are not rewrapped on catalog-only revision advances.
        // The embedded revision is authenticated context and must be monotonic
        // relative to the containing database, but equality is not required.
        revision: embedded_revision,
        metadata_digest: expected_recovery_digest,
    };
    if recovery_envelope.key_version != recovery_envelope.aad.key_version
        || recovery_envelope.aad != expected_recovery_aad
    {
        return Err(DatabaseCryptoError::Authentication);
    }
    if recovery_slot.derivation.context != RECOVERY_WRAP_CONTEXT
        || recovery_slot.derivation.salt.len() != 32
    {
        return Err(DatabaseCryptoError::Malformed);
    }
    let recovery_root = unwrap_root_key(
        crypto,
        recovery_key,
        &recovery_slot.derivation.salt,
        RECOVERY_WRAP_CONTEXT,
        recovery_envelope,
    )?;
    if !crate::security::secrets::constant_time_eq(
        recovery_root.expose_secret(),
        root.expose_secret(),
    ) {
        return Err(DatabaseCryptoError::Authentication);
    }
    Ok(())
}

/// Verifies the vault root-wrap and payload contexts, canonical form, and
/// digest equality, returning the authenticated vault root and canonical
/// plaintext payload for callers that must inspect structured credentials.
/// Both envelopes are opened only after their independent routing, entity,
/// revision, digest, and key-version contexts match.
pub(crate) fn verify_and_open_vault(
    crypto: &dyn CryptoPrimitives,
    database: &DatabaseDocument,
    vault: &VaultDocument,
    root_bytes: &[u8; 32],
) -> Result<(zeroize::Zeroizing<[u8; 32]>, SecretBytes), DatabaseCryptoError> {
    let expected_wrap_aad = DatabaseAad {
        version: 1,
        database_id: database.id.clone(),
        vault_id: Some(vault.id.clone()),
        entity_type: "wrapped-vault-root".into(),
        entity_id: vault.id.clone(),
        purpose: "vault-root".into(),
        schema_version: vault.schema_version,
        key_version: vault.current_key_version,
        revision: vault.database_revision,
        metadata_digest: vault.payload_metadata_digest.clone(),
    };
    if vault.wrapped_vault_root.key_version != vault.wrapped_vault_root.aad.key_version
        || vault.wrapped_vault_root.aad != expected_wrap_aad
    {
        return Err(DatabaseCryptoError::Authentication);
    }
    let vault_root = open_envelope(crypto, root_bytes, &vault.wrapped_vault_root)?;
    let vroot = verified_key_bytes(&vault_root)?;

    let payload_envelope = &vault.encrypted_payload;
    let payload_aad = &payload_envelope.aad;
    if payload_envelope.key_version != payload_aad.key_version
        || payload_envelope.revision != vault.revision
        || payload_envelope.metadata_digest != vault.payload_metadata_digest
        || payload_aad.version != 1
        || payload_aad.vault_id != vault.id
        || payload_aad.entity_type != "vault-preferences"
        || payload_aad.entity_id != vault.id
        || payload_aad.group_id.is_some()
        || payload_aad.parent_id.is_some()
        || payload_aad.purpose != "vault-preferences"
        || payload_aad.schema_version != vault.schema_version
        || payload_aad.key_version != vault.current_key_version
    {
        return Err(DatabaseCryptoError::Authentication);
    }
    let payload_plaintext =
        crate::modules::vault::payload::vault_open(crypto, vroot.as_slice(), payload_envelope)
            .map_err(|_| DatabaseCryptoError::Authentication)?;
    let payload_value: Value = serde_json::from_slice(payload_plaintext.expose_secret())
        .map_err(|_| DatabaseCryptoError::Malformed)?;
    let payload_version = payload_value.get("version").and_then(Value::as_u64);
    if !matches!(payload_version, Some(1..=3))
        || payload_value.get("vaultId").and_then(Value::as_str) != Some(vault.id.as_str())
    {
        return Err(DatabaseCryptoError::Authentication);
    }
    let canonical_payload = canonical_json(&payload_value)
        .map_err(|_| DatabaseCryptoError::Malformed)?
        .into_bytes();
    if canonical_payload != payload_plaintext.expose_secret() {
        return Err(DatabaseCryptoError::Malformed);
    }
    let payload_metadata = json!({
        "databaseId": vault.database_id,
        "id": vault.id,
        "schemaVersion": vault.schema_version,
        "cryptographicVersion": vault.cryptographic_version,
        "currentKeyVersion": vault.current_key_version,
        "databaseRevision": vault.database_revision,
        "revision": vault.revision,
        "createdAt": vault.created_at,
        "updatedAt": vault.updated_at,
    });
    let expected_payload_digest = metadata_digest(
        crypto,
        vroot.as_slice(),
        VAULT_PAYLOAD_DIGEST_DOMAIN,
        &payload_metadata,
        payload_plaintext.expose_secret(),
    )?;
    if expected_payload_digest != vault.payload_metadata_digest {
        return Err(DatabaseCryptoError::Authentication);
    }
    Ok((vroot, payload_plaintext))
}

/// Verifies a vault without exposing its plaintext to the caller.
pub(crate) fn verify_vault(
    crypto: &dyn CryptoPrimitives,
    database: &DatabaseDocument,
    vault: &VaultDocument,
    root_bytes: &[u8; 32],
) -> Result<(), DatabaseCryptoError> {
    verify_and_open_vault(crypto, database, vault, root_bytes).map(|_| ())
}

/// Verifies the artifact set cryptographically after storage read-back:
/// owner slot unwrap, recovery slot unwrap, catalog decrypt+digest, vault
/// root unwrap, payload decrypt+digest. Any failure is authentication or
/// malformed — no partial passes.
pub fn verify_readback(
    crypto: &dyn CryptoPrimitives,
    database: &DatabaseDocument,
    vault: &VaultDocument,
    portable_key: &[u8],
    recovery_key: &[u8],
) -> Result<Zeroizing<[u8; 32]>, DatabaseCryptoError> {
    if database.revision != 2
        || vault.database_revision != 1
        || vault.revision != 0
        || vault.database_id != database.id
    {
        return Err(DatabaseCryptoError::Authentication);
    }
    let root = verify_owner_slot(crypto, database, portable_key)?;
    let root_bytes = verified_key_bytes(&root)?;
    verify_catalog(crypto, database, vault, &root_bytes)?;
    verify_recovery_slot(crypto, database, recovery_key, &root, &root_bytes)?;
    verify_vault(crypto, database, vault, &root_bytes)?;
    Ok(root_bytes)
}

/// Authenticates a revision anchor against the database root key and compares
/// it byte-for-byte semantically with the expected post-initialization state.
/// The parser is strict canonical JSON, the HKDF input is the legacy
/// `kavrix/database-revision-anchor/v1` domain, and tag comparison is
/// constant-time.
pub fn verify_revision_anchor(
    crypto: &dyn CryptoPrimitives,
    database_root: &[u8; 32],
    anchor_bytes: &[u8],
    expected_metadata: &Value,
) -> Result<(), DatabaseCryptoError> {
    let (metadata, tag) = crate::modules::database::documents::revision_anchor_parse(anchor_bytes)
        .ok_or(DatabaseCryptoError::Malformed)?;
    if metadata != *expected_metadata {
        return Err(DatabaseCryptoError::Authentication);
    }
    let supplied = crate::shared::serialization::decode_base64url_exact(&tag, 32)
        .map_err(|_| DatabaseCryptoError::Malformed)?;
    let zero_salt = [0u8; 32];
    let anchor_key = crypto.hkdf_sha256(
        database_root,
        &zero_salt,
        crate::modules::database::documents::REVISION_ANCHOR_DOMAIN.as_bytes(),
        KEY_BYTES,
    )?;
    let message = revision_anchor_message(&metadata)?;
    let expected = crypto.hmac_sha256(anchor_key.expose_secret(), message.as_bytes())?;
    if !crate::security::secrets::constant_time_eq(&supplied, &expected) {
        return Err(DatabaseCryptoError::Authentication);
    }
    Ok(())
}
