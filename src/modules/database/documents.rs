//! Encrypted database document, vault document, file container, and revision
//! anchor models with strict validation. Shapes match the legacy
//! `kavrix-encrypted-database` / `kavrix-file-database-container` /
//! `kavrix-database-revision-anchor` formats exactly.

use serde_json::{Map, Value, json};

use crate::modules::database::crypto::{DatabaseEnvelope, envelope_from_json, envelope_to_json};
use crate::modules::vault::payload::{
    VaultEnvelope, vault_envelope_from_json, vault_envelope_to_json,
};
use crate::shared::serialization::{canonical_json, decode_base64url_exact};

/// Strict JSON object helpers: exact-key validation, typed extraction.
fn object_exact<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a Map<String, Value>> {
    let object = value.as_object()?;
    if object.len() != keys.len() || object.keys().any(|key| !keys.contains(&key.as_str())) {
        return None;
    }
    Some(object)
}

fn string_at<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    object.get(key)?.as_str()
}

fn u64_at(object: &Map<String, Value>, key: &str) -> Option<u64> {
    object.get(key)?.as_u64()
}

/// An HKDF key-slot derivation as persisted.
#[derive(Debug, Clone, PartialEq)]
pub struct SlotDerivation {
    pub salt: Vec<u8>,
    pub context: String,
}

pub fn derivation_to_json(derivation: &SlotDerivation) -> Value {
    json!({
        "algorithm": "hkdf-sha256",
        "version": 1,
        "salt": crate::shared::serialization::encode_base64url(&derivation.salt),
        "context": derivation.context,
        "outputLength": 32,
    })
}

pub fn derivation_from_json(value: &Value, expected_context: &str) -> Option<SlotDerivation> {
    let object = object_exact(
        value,
        &["algorithm", "version", "salt", "context", "outputLength"],
    )?;
    if string_at(object, "algorithm")? != "hkdf-sha256" {
        return None;
    }
    if u64_at(object, "version")? != 1 {
        return None;
    }
    if u64_at(object, "outputLength")? != 32 {
        return None;
    }
    let context = string_at(object, "context")?;
    if context != expected_context {
        return None;
    }
    let salt = decode_base64url_exact(string_at(object, "salt")?, 32).ok()?;
    Some(SlotDerivation {
        salt,
        context: context.to_string(),
    })
}

/// A database key slot (`portable-key` or `recovery-key`).
#[derive(Debug, Clone, PartialEq)]
pub struct KeySlot {
    pub slot_version: u32,
    pub id: String,
    pub slot_type: String,
    pub state: String,
    pub key_version: u32,
    pub derivation: SlotDerivation,
    pub wrapped_database_root: DatabaseEnvelope,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

pub fn key_slot_to_json(slot: &KeySlot) -> Value {
    let mut object = Map::new();
    object.insert("slotVersion".into(), json!(slot.slot_version));
    object.insert("id".into(), json!(slot.id));
    object.insert("type".into(), json!(slot.slot_type));
    object.insert("state".into(), json!(slot.state));
    object.insert("keyVersion".into(), json!(slot.key_version));
    object.insert("derivation".into(), derivation_to_json(&slot.derivation));
    object.insert(
        "wrappedDatabaseRoot".into(),
        envelope_to_json(&slot.wrapped_database_root),
    );
    object.insert("createdAt".into(), json!(slot.created_at));
    if let Some(revoked_at) = &slot.revoked_at {
        object.insert("revokedAt".into(), json!(revoked_at));
    }
    Value::Object(object)
}

pub fn key_slot_from_json(value: &Value, expected_context: &str) -> Option<KeySlot> {
    let object = value.as_object()?;
    let mandatory = [
        "slotVersion",
        "id",
        "type",
        "state",
        "keyVersion",
        "derivation",
        "wrappedDatabaseRoot",
        "createdAt",
    ];
    if mandatory.iter().any(|key| !object.contains_key(*key))
        || object
            .keys()
            .any(|key| !mandatory.contains(&key.as_str()) && key != "revokedAt")
    {
        return None;
    }
    let slot_type = string_at(object, "type")?;
    if slot_type != "portable-key" && slot_type != "recovery-key" {
        return None;
    }
    let state = string_at(object, "state")?;
    if state != "active" && state != "revoked" {
        return None;
    }
    let revoked_at = match object.get("revokedAt") {
        Some(value) => Some(value.as_str()?.to_string()),
        None => None,
    };
    if slot_type == "portable-key" && state != "active" {
        return None;
    }
    if (state == "revoked") != revoked_at.is_some() {
        return None;
    }
    if !crate::shared::time::is_canonical_timestamp(string_at(object, "createdAt")?)
        || revoked_at
            .as_deref()
            .is_some_and(|value| !crate::shared::time::is_canonical_timestamp(value))
    {
        return None;
    }
    let slot_version = u32::try_from(u64_at(object, "slotVersion")?).ok()?;
    let key_version = u32::try_from(u64_at(object, "keyVersion")?).ok()?;
    if slot_version != 1 || key_version == 0 {
        return None;
    }
    Some(KeySlot {
        slot_version,
        id: string_at(object, "id")?.to_string(),
        slot_type: slot_type.to_string(),
        state: state.to_string(),
        key_version,
        derivation: derivation_from_json(object.get("derivation")?, expected_context)?,
        wrapped_database_root: envelope_from_json(object.get("wrappedDatabaseRoot")?)?,
        created_at: string_at(object, "createdAt")?.to_string(),
        revoked_at,
    })
}

/// The encrypted database document.
#[derive(Debug, Clone, PartialEq)]
pub struct DatabaseDocument {
    pub id: String,
    pub schema_version: u32,
    pub cryptographic_version: u32,
    pub current_key_version: u32,
    pub key_slot: KeySlot,
    pub recovery_slots: Vec<KeySlot>,
    pub revision: u64,
    pub encrypted_catalog: DatabaseEnvelope,
    pub catalog_metadata_digest: String,
    pub created_at: String,
    pub updated_at: String,
}

pub fn database_document_to_json(document: &DatabaseDocument) -> Value {
    json!({
        "format": "kavrix-encrypted-database",
        "version": 1,
        "id": document.id,
        "schemaVersion": document.schema_version,
        "cryptographicVersion": document.cryptographic_version,
        "currentKeyVersion": document.current_key_version,
        "keySlot": key_slot_to_json(&document.key_slot),
        "recoverySlots": document.recovery_slots.iter().map(key_slot_to_json).collect::<Vec<_>>(),
        "revision": document.revision,
        "encryptedCatalog": envelope_to_json(&document.encrypted_catalog),
        "catalogMetadataDigest": document.catalog_metadata_digest,
        "createdAt": document.created_at,
        "updatedAt": document.updated_at,
    })
}

pub fn database_document_from_json(value: &Value) -> Option<DatabaseDocument> {
    let object = object_exact(
        value,
        &[
            "format",
            "version",
            "id",
            "schemaVersion",
            "cryptographicVersion",
            "currentKeyVersion",
            "keySlot",
            "recoverySlots",
            "revision",
            "encryptedCatalog",
            "catalogMetadataDigest",
            "createdAt",
            "updatedAt",
        ],
    )?;
    if string_at(object, "format")? != "kavrix-encrypted-database" {
        return None;
    }
    if u64_at(object, "version")? != 1 {
        return None;
    }
    let recovery_slots = object
        .get("recoverySlots")?
        .as_array()?
        .iter()
        .map(|slot| {
            key_slot_from_json(
                slot,
                crate::modules::database::crypto::RECOVERY_WRAP_CONTEXT,
            )
        })
        .collect::<Option<Vec<_>>>()?;
    let document = DatabaseDocument {
        id: string_at(object, "id")?.to_string(),
        schema_version: u32::try_from(u64_at(object, "schemaVersion")?).ok()?,
        cryptographic_version: u32::try_from(u64_at(object, "cryptographicVersion")?).ok()?,
        current_key_version: u32::try_from(u64_at(object, "currentKeyVersion")?).ok()?,
        key_slot: key_slot_from_json(
            object.get("keySlot")?,
            crate::modules::database::crypto::ROOT_WRAP_CONTEXT,
        )?,
        recovery_slots,
        revision: u64_at(object, "revision")?,
        encrypted_catalog: envelope_from_json(object.get("encryptedCatalog")?)?,
        catalog_metadata_digest: string_at(object, "catalogMetadataDigest")?.to_string(),
        created_at: string_at(object, "createdAt")?.to_string(),
        updated_at: string_at(object, "updatedAt")?.to_string(),
    };
    let valid_shape = crate::shared::validation::is_legacy_opaque_id(&document.id)
        && document.schema_version == 1
        && document.cryptographic_version == 1
        && document.current_key_version > 0
        && document.revision <= crate::shared::validation::MAX_LEGACY_SAFE_REVISION
        && crate::shared::time::is_canonical_timestamp(&document.created_at)
        && crate::shared::time::is_canonical_timestamp(&document.updated_at)
        && decode_base64url_exact(&document.catalog_metadata_digest, 32).is_ok()
        && document.key_slot.slot_type == "portable-key"
        && document.key_slot.state == "active"
        && document.key_slot.key_version == document.current_key_version
        && document.key_slot.wrapped_database_root.aad.database_id == document.id
        && document.key_slot.wrapped_database_root.aad.entity_id == document.key_slot.id
        && document.key_slot.wrapped_database_root.key_version == document.current_key_version;
    if !valid_shape {
        return None;
    }
    let mut slot_ids = std::collections::BTreeSet::from([document.key_slot.id.clone()]);
    for slot in &document.recovery_slots {
        if slot.slot_type != "recovery-key"
            || slot.key_version != document.current_key_version
            || slot.wrapped_database_root.aad.database_id != document.id
            || slot.wrapped_database_root.aad.entity_id != slot.id
            || slot.wrapped_database_root.key_version != document.current_key_version
            || !slot_ids.insert(slot.id.clone())
        {
            return None;
        }
    }
    let catalog = &document.encrypted_catalog;
    if catalog.aad.entity_type != "database-catalog"
        || catalog.aad.purpose != "catalog"
        || catalog.aad.database_id != document.id
        || catalog.aad.entity_id != document.id
        || catalog.aad.schema_version != document.schema_version
        || catalog.aad.key_version != document.current_key_version
        || catalog.aad.revision != document.revision
        || catalog.aad.metadata_digest != document.catalog_metadata_digest
        || catalog.key_version != document.current_key_version
    {
        return None;
    }
    Some(document)
}

/// A database-scoped vault document.
#[derive(Debug, Clone, PartialEq)]
pub struct VaultDocument {
    pub database_id: String,
    pub id: String,
    pub schema_version: u32,
    pub cryptographic_version: u32,
    pub current_key_version: u32,
    pub database_revision: u64,
    pub revision: u64,
    pub wrapped_vault_root: DatabaseEnvelope,
    pub encrypted_payload: VaultEnvelope,
    pub payload_metadata_digest: String,
    pub created_at: String,
    pub updated_at: String,
}

pub fn vault_document_to_json(document: &VaultDocument) -> Value {
    json!({
        "databaseId": document.database_id,
        "id": document.id,
        "schemaVersion": document.schema_version,
        "cryptographicVersion": document.cryptographic_version,
        "currentKeyVersion": document.current_key_version,
        "databaseRevision": document.database_revision,
        "revision": document.revision,
        "wrappedVaultRoot": envelope_to_json(&document.wrapped_vault_root),
        "encryptedPayload": vault_envelope_to_json(&document.encrypted_payload),
        "payloadMetadataDigest": document.payload_metadata_digest,
        "createdAt": document.created_at,
        "updatedAt": document.updated_at,
    })
}

pub fn vault_document_from_json(value: &Value) -> Option<VaultDocument> {
    let object = object_exact(
        value,
        &[
            "databaseId",
            "id",
            "schemaVersion",
            "cryptographicVersion",
            "currentKeyVersion",
            "databaseRevision",
            "revision",
            "wrappedVaultRoot",
            "encryptedPayload",
            "payloadMetadataDigest",
            "createdAt",
            "updatedAt",
        ],
    )?;
    let document = VaultDocument {
        database_id: string_at(object, "databaseId")?.to_string(),
        id: string_at(object, "id")?.to_string(),
        schema_version: u32::try_from(u64_at(object, "schemaVersion")?).ok()?,
        cryptographic_version: u32::try_from(u64_at(object, "cryptographicVersion")?).ok()?,
        current_key_version: u32::try_from(u64_at(object, "currentKeyVersion")?).ok()?,
        database_revision: u64_at(object, "databaseRevision")?,
        revision: u64_at(object, "revision")?,
        wrapped_vault_root: envelope_from_json(object.get("wrappedVaultRoot")?)?,
        encrypted_payload: vault_envelope_from_json(object.get("encryptedPayload")?)?,
        payload_metadata_digest: string_at(object, "payloadMetadataDigest")?.to_string(),
        created_at: string_at(object, "createdAt")?.to_string(),
        updated_at: string_at(object, "updatedAt")?.to_string(),
    };
    let valid_shape = crate::shared::validation::is_legacy_opaque_id(&document.database_id)
        && crate::shared::validation::is_legacy_opaque_id(&document.id)
        && document.schema_version == 1
        && document.cryptographic_version == 1
        && document.current_key_version > 0
        && document.database_revision <= crate::shared::validation::MAX_LEGACY_SAFE_REVISION
        && document.revision <= crate::shared::validation::MAX_LEGACY_SAFE_REVISION
        && crate::shared::time::is_canonical_timestamp(&document.created_at)
        && crate::shared::time::is_canonical_timestamp(&document.updated_at)
        && decode_base64url_exact(&document.payload_metadata_digest, 32).is_ok();
    if !valid_shape {
        return None;
    }
    let wrapped_root = &document.wrapped_vault_root;
    if wrapped_root.aad.database_id != document.database_id
        || wrapped_root.aad.vault_id.as_ref() != Some(&document.id)
        || wrapped_root.aad.entity_id != document.id
        || wrapped_root.aad.schema_version != document.schema_version
        || wrapped_root.aad.key_version != document.current_key_version
        || wrapped_root.aad.revision != document.database_revision
        || wrapped_root.key_version != document.current_key_version
    {
        return None;
    }
    let payload = &document.encrypted_payload;
    if payload.aad.vault_id != document.id
        || payload.aad.entity_type != "vault-preferences"
        || payload.aad.purpose != "vault-preferences"
        || payload.aad.entity_id != document.id
        || payload.aad.schema_version != document.schema_version
        || payload.aad.key_version != document.current_key_version
        || payload.revision != document.revision
        || payload.metadata_digest != document.payload_metadata_digest
        || payload.key_version != document.current_key_version
    {
        return None;
    }
    Some(document)
}

/// Maximum accepted file container bytes (32 MiB, legacy bound).
pub const CONTAINER_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum vault documents in one container.
pub const CONTAINER_MAX_VAULTS: usize = 1000;

/// The file container: one database document plus its vault documents.
#[derive(Debug, Clone, PartialEq)]
pub struct FileContainer {
    pub database: DatabaseDocument,
    pub vaults: Vec<VaultDocument>,
}

fn quoted(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".into())
}

fn push_field(out: &mut String, first: &mut bool, name: &str, value: impl AsRef<str>) {
    if !*first {
        out.push(',');
    }
    *first = false;
    out.push_str(&quoted(name));
    out.push(':');
    out.push_str(value.as_ref());
}

fn database_aad_ordered_json(aad: &crate::modules::database::crypto::DatabaseAad) -> String {
    let mut out = String::from("{");
    let mut first = true;
    push_field(&mut out, &mut first, "version", aad.version.to_string());
    push_field(&mut out, &mut first, "databaseId", quoted(&aad.database_id));
    push_field(&mut out, &mut first, "entityType", quoted(&aad.entity_type));
    push_field(&mut out, &mut first, "entityId", quoted(&aad.entity_id));
    push_field(&mut out, &mut first, "purpose", quoted(&aad.purpose));
    push_field(
        &mut out,
        &mut first,
        "schemaVersion",
        aad.schema_version.to_string(),
    );
    push_field(
        &mut out,
        &mut first,
        "keyVersion",
        aad.key_version.to_string(),
    );
    push_field(&mut out, &mut first, "revision", aad.revision.to_string());
    if let Some(vault_id) = &aad.vault_id {
        push_field(&mut out, &mut first, "vaultId", quoted(vault_id));
    }
    push_field(
        &mut out,
        &mut first,
        "metadataDigest",
        quoted(&aad.metadata_digest),
    );
    out.push('}');
    out
}

fn database_envelope_ordered_json(envelope: &DatabaseEnvelope) -> String {
    let mut out = String::from("{");
    let mut first = true;
    push_field(&mut out, &mut first, "version", "1");
    push_field(
        &mut out,
        &mut first,
        "algorithm",
        quoted(crate::modules::database::crypto::AEAD_ALGORITHM),
    );
    push_field(
        &mut out,
        &mut first,
        "nonce",
        quoted(&crate::shared::serialization::encode_base64url(
            &envelope.nonce,
        )),
    );
    push_field(
        &mut out,
        &mut first,
        "ciphertext",
        quoted(&crate::shared::serialization::encode_base64url(
            &envelope.ciphertext,
        )),
    );
    push_field(
        &mut out,
        &mut first,
        "authenticationTag",
        quoted(&crate::shared::serialization::encode_base64url(
            &envelope.tag,
        )),
    );
    push_field(
        &mut out,
        &mut first,
        "aad",
        database_aad_ordered_json(&envelope.aad),
    );
    push_field(
        &mut out,
        &mut first,
        "keyVersion",
        envelope.key_version.to_string(),
    );
    out.push('}');
    out
}

fn vault_aad_ordered_json(
    aad: &crate::modules::vault::payload::VaultAad,
    revision: u64,
    digest: &str,
) -> String {
    let mut out = String::from("{");
    let mut first = true;
    push_field(&mut out, &mut first, "version", aad.version.to_string());
    push_field(
        &mut out,
        &mut first,
        "schemaVersion",
        aad.schema_version.to_string(),
    );
    push_field(
        &mut out,
        &mut first,
        "keyVersion",
        aad.key_version.to_string(),
    );
    push_field(&mut out, &mut first, "vaultId", quoted(&aad.vault_id));
    push_field(&mut out, &mut first, "revision", revision.to_string());
    push_field(&mut out, &mut first, "metadataDigest", quoted(digest));
    push_field(&mut out, &mut first, "entityType", quoted(&aad.entity_type));
    push_field(&mut out, &mut first, "entityId", quoted(&aad.entity_id));
    push_field(&mut out, &mut first, "purpose", quoted(&aad.purpose));
    if let Some(group_id) = &aad.group_id {
        push_field(&mut out, &mut first, "groupId", quoted(group_id));
    }
    if let Some(parent_id) = &aad.parent_id {
        push_field(&mut out, &mut first, "parentId", quoted(parent_id));
    }
    out.push('}');
    out
}

fn vault_envelope_ordered_json(envelope: &VaultEnvelope) -> String {
    let mut out = String::from("{");
    let mut first = true;
    push_field(&mut out, &mut first, "version", "1");
    push_field(
        &mut out,
        &mut first,
        "algorithm",
        quoted(crate::modules::database::crypto::AEAD_ALGORITHM),
    );
    push_field(
        &mut out,
        &mut first,
        "nonce",
        quoted(&crate::shared::serialization::encode_base64url(
            &envelope.nonce,
        )),
    );
    push_field(
        &mut out,
        &mut first,
        "ciphertext",
        quoted(&crate::shared::serialization::encode_base64url(
            &envelope.ciphertext,
        )),
    );
    push_field(
        &mut out,
        &mut first,
        "authenticationTag",
        quoted(&crate::shared::serialization::encode_base64url(
            &envelope.tag,
        )),
    );
    push_field(
        &mut out,
        &mut first,
        "aad",
        vault_aad_ordered_json(&envelope.aad, envelope.revision, &envelope.metadata_digest),
    );
    push_field(
        &mut out,
        &mut first,
        "keyVersion",
        envelope.key_version.to_string(),
    );
    out.push('}');
    out
}

fn derivation_ordered_json(derivation: &SlotDerivation) -> String {
    let mut out = String::from("{");
    let mut first = true;
    push_field(&mut out, &mut first, "algorithm", quoted("hkdf-sha256"));
    push_field(&mut out, &mut first, "version", "1");
    push_field(
        &mut out,
        &mut first,
        "salt",
        quoted(&crate::shared::serialization::encode_base64url(
            &derivation.salt,
        )),
    );
    push_field(&mut out, &mut first, "context", quoted(&derivation.context));
    push_field(&mut out, &mut first, "outputLength", "32");
    out.push('}');
    out
}

fn key_slot_ordered_json(slot: &KeySlot) -> String {
    let mut out = String::from("{");
    let mut first = true;
    push_field(
        &mut out,
        &mut first,
        "slotVersion",
        slot.slot_version.to_string(),
    );
    push_field(&mut out, &mut first, "id", quoted(&slot.id));
    push_field(&mut out, &mut first, "state", quoted(&slot.state));
    push_field(
        &mut out,
        &mut first,
        "keyVersion",
        slot.key_version.to_string(),
    );
    push_field(
        &mut out,
        &mut first,
        "wrappedDatabaseRoot",
        database_envelope_ordered_json(&slot.wrapped_database_root),
    );
    push_field(&mut out, &mut first, "createdAt", quoted(&slot.created_at));
    if let Some(revoked_at) = &slot.revoked_at {
        push_field(&mut out, &mut first, "revokedAt", quoted(revoked_at));
    }
    push_field(&mut out, &mut first, "type", quoted(&slot.slot_type));
    push_field(
        &mut out,
        &mut first,
        "derivation",
        derivation_ordered_json(&slot.derivation),
    );
    out.push('}');
    out
}

fn database_document_ordered_json(document: &DatabaseDocument) -> String {
    let mut out = String::from("{");
    let mut first = true;
    push_field(
        &mut out,
        &mut first,
        "format",
        quoted("kavrix-encrypted-database"),
    );
    push_field(&mut out, &mut first, "version", "1");
    push_field(&mut out, &mut first, "id", quoted(&document.id));
    push_field(
        &mut out,
        &mut first,
        "schemaVersion",
        document.schema_version.to_string(),
    );
    push_field(
        &mut out,
        &mut first,
        "cryptographicVersion",
        document.cryptographic_version.to_string(),
    );
    push_field(
        &mut out,
        &mut first,
        "currentKeyVersion",
        document.current_key_version.to_string(),
    );
    push_field(
        &mut out,
        &mut first,
        "keySlot",
        key_slot_ordered_json(&document.key_slot),
    );
    let recovery = document
        .recovery_slots
        .iter()
        .map(key_slot_ordered_json)
        .collect::<Vec<_>>()
        .join(",");
    push_field(
        &mut out,
        &mut first,
        "recoverySlots",
        format!("[{recovery}]"),
    );
    push_field(
        &mut out,
        &mut first,
        "revision",
        document.revision.to_string(),
    );
    push_field(
        &mut out,
        &mut first,
        "encryptedCatalog",
        database_envelope_ordered_json(&document.encrypted_catalog),
    );
    push_field(
        &mut out,
        &mut first,
        "catalogMetadataDigest",
        quoted(&document.catalog_metadata_digest),
    );
    push_field(
        &mut out,
        &mut first,
        "createdAt",
        quoted(&document.created_at),
    );
    push_field(
        &mut out,
        &mut first,
        "updatedAt",
        quoted(&document.updated_at),
    );
    out.push('}');
    out
}

fn vault_document_ordered_json(document: &VaultDocument) -> String {
    let mut out = String::from("{");
    let mut first = true;
    push_field(
        &mut out,
        &mut first,
        "databaseId",
        quoted(&document.database_id),
    );
    push_field(&mut out, &mut first, "id", quoted(&document.id));
    push_field(
        &mut out,
        &mut first,
        "schemaVersion",
        document.schema_version.to_string(),
    );
    push_field(
        &mut out,
        &mut first,
        "cryptographicVersion",
        document.cryptographic_version.to_string(),
    );
    push_field(
        &mut out,
        &mut first,
        "currentKeyVersion",
        document.current_key_version.to_string(),
    );
    push_field(
        &mut out,
        &mut first,
        "databaseRevision",
        document.database_revision.to_string(),
    );
    push_field(
        &mut out,
        &mut first,
        "revision",
        document.revision.to_string(),
    );
    push_field(
        &mut out,
        &mut first,
        "wrappedVaultRoot",
        database_envelope_ordered_json(&document.wrapped_vault_root),
    );
    push_field(
        &mut out,
        &mut first,
        "encryptedPayload",
        vault_envelope_ordered_json(&document.encrypted_payload),
    );
    push_field(
        &mut out,
        &mut first,
        "payloadMetadataDigest",
        quoted(&document.payload_metadata_digest),
    );
    push_field(
        &mut out,
        &mut first,
        "createdAt",
        quoted(&document.created_at),
    );
    push_field(
        &mut out,
        &mut first,
        "updatedAt",
        quoted(&document.updated_at),
    );
    out.push('}');
    out
}

/// Serializes the exact legacy file-container byte form. Legacy canonicalizes
/// vault-map key ordering but otherwise preserves schema insertion order through
/// ordinary `JSON.stringify`; it does not recursively sort every object key.
pub fn container_to_bytes(container: &FileContainer) -> String {
    let mut vaults = container.vaults.iter().collect::<Vec<_>>();
    vaults.sort_by(|left, right| left.id.cmp(&right.id));
    let vault_entries = vaults
        .iter()
        .map(|vault| {
            format!(
                "{}:{}",
                quoted(&vault.id),
                vault_document_ordered_json(vault)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let mut out = String::from("{");
    let mut first = true;
    push_field(
        &mut out,
        &mut first,
        "format",
        quoted("kavrix-file-database-container"),
    );
    push_field(&mut out, &mut first, "version", "1");
    push_field(
        &mut out,
        &mut first,
        "database",
        database_document_ordered_json(&container.database),
    );
    push_field(
        &mut out,
        &mut first,
        "vaults",
        format!("{{{vault_entries}}}"),
    );
    out.push('}');
    out.push('\n');
    out
}

pub fn container_from_bytes(bytes: &[u8]) -> Option<FileContainer> {
    if bytes.len() as u64 > CONTAINER_MAX_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.strip_suffix('\n')?;
    if trimmed.ends_with('\n') {
        return None;
    }
    if trimmed.contains('\r') {
        return None;
    }
    let value: Value = serde_json::from_str(trimmed).ok()?;
    let object = object_exact(&value, &["format", "version", "database", "vaults"])?;
    if string_at(object, "format")? != "kavrix-file-database-container" {
        return None;
    }
    if u64_at(object, "version")? != 1 {
        return None;
    }
    let database = database_document_from_json(object.get("database")?)?;
    let vaults_object = object.get("vaults")?.as_object()?;
    if vaults_object.len() > CONTAINER_MAX_VAULTS {
        return None;
    }
    let mut vaults = Vec::new();
    for (key, vault_value) in vaults_object {
        let vault = vault_document_from_json(vault_value)?;
        if vault.id != *key || vault.database_id != database.id {
            return None;
        }
        vaults.push(vault);
    }
    let container = FileContainer { database, vaults };
    if container_to_bytes(&container).as_bytes() != bytes {
        return None;
    }
    Some(container)
}

/// The revision anchor document. Authenticated by HMAC over the metadata
/// fields with a key derived from the database root key.
pub const REVISION_ANCHOR_FORMAT: &str = "kavrix-database-revision-anchor";
pub const REVISION_ANCHOR_DOMAIN: &str = "kavrix/database-revision-anchor/v1";
pub const REVISION_ANCHOR_MAX_BYTES: u64 = 128 * 1024;

/// Serializes the anchor metadata (pre-authentication object) to canonical
/// JSON for HMAC input construction.
pub fn revision_anchor_metadata(
    database_id: &str,
    database_revision: u64,
    catalog_metadata_digest: &str,
    vault_heads: &Map<String, Value>,
) -> Value {
    json!({
        "domain": REVISION_ANCHOR_DOMAIN,
        "format": REVISION_ANCHOR_FORMAT,
        "version": 1,
        "databaseId": database_id,
        "databaseRevision": database_revision,
        "catalogMetadataDigest": catalog_metadata_digest,
        "vaultHeads": Value::Object(vault_heads.clone()),
    })
}

/// Builds the full persistable anchor document.
pub fn revision_anchor_document(metadata: &Value, authentication_tag: &str) -> String {
    let mut object = Map::new();
    object.insert("format".into(), json!(REVISION_ANCHOR_FORMAT));
    object.insert("version".into(), json!(1));
    object.insert(
        "databaseId".into(),
        metadata.get("databaseId").cloned().unwrap_or(Value::Null),
    );
    object.insert(
        "databaseRevision".into(),
        metadata
            .get("databaseRevision")
            .cloned()
            .unwrap_or(Value::Null),
    );
    object.insert(
        "catalogMetadataDigest".into(),
        metadata
            .get("catalogMetadataDigest")
            .cloned()
            .unwrap_or(Value::Null),
    );
    object.insert(
        "vaultHeads".into(),
        metadata.get("vaultHeads").cloned().unwrap_or(Value::Null),
    );
    object.insert("authenticationTag".into(), json!(authentication_tag));
    let mut out = canonical_json(&Value::Object(object)).unwrap_or_default();
    out.push('\n');
    out
}

/// Parses an anchor document strictly, returning the metadata value used for
/// HMAC verification and the persisted tag.
pub fn revision_anchor_parse(bytes: &[u8]) -> Option<(Value, String)> {
    if bytes.len() as u64 > REVISION_ANCHOR_MAX_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.strip_suffix('\n')?;
    if trimmed.ends_with('\n') {
        return None;
    }
    let value: Value = serde_json::from_str(trimmed).ok()?;
    if format!("{}\n", canonical_json(&value).ok()?) != text {
        return None;
    }
    let object = object_exact(
        &value,
        &[
            "format",
            "version",
            "databaseId",
            "databaseRevision",
            "catalogMetadataDigest",
            "vaultHeads",
            "authenticationTag",
        ],
    )?;
    if string_at(object, "format")? != REVISION_ANCHOR_FORMAT {
        return None;
    }
    if u64_at(object, "version")? != 1 {
        return None;
    }
    let metadata = revision_anchor_metadata(
        string_at(object, "databaseId")?,
        u64_at(object, "databaseRevision")?,
        string_at(object, "catalogMetadataDigest")?,
        object.get("vaultHeads")?.as_object()?,
    );
    let tag = string_at(object, "authenticationTag")?.to_string();
    Some((metadata, tag))
}
