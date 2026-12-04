//! Credvault scoped-AEAD AAD (binary encoding distinct from the database
//! AAD: numerics and presence markers are NOT length-prefixed here) plus the
//! empty structured vault payload v1 construction.

use serde_json::{Map, Value, json};

use crate::security::crypto::{
    AEAD_NONCE_BYTES, AEAD_TAG_BYTES, CryptoPrimitives, MAX_ENVELOPE_CIPHERTEXT_BYTES,
};
use crate::security::secrets::SecretBytes;
use crate::shared::serialization::{decode_base64url_exact, encode_base64url};

pub const CREDVAULT_AAD_DOMAIN: &str = "credvault/aad/v1";

/// Credvault scoped AAD. Binary layout: length-prefixed strings, raw u32
/// numerics, single-byte presence markers (no length prefix).
#[derive(Debug, Clone, PartialEq)]
pub struct VaultAad {
    pub version: u32,
    pub vault_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub group_id: Option<String>,
    pub parent_id: Option<String>,
    pub purpose: String,
    pub schema_version: u32,
    pub key_version: u32,
}

impl VaultAad {
    #[allow(clippy::cast_possible_truncation)]
    pub fn encode(&self) -> Vec<u8> {
        fn push_string(out: &mut Vec<u8>, value: &str) {
            out.extend_from_slice(&(value.len() as u32).to_be_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        let mut out = Vec::new();
        push_string(&mut out, CREDVAULT_AAD_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        push_string(&mut out, &self.vault_id);
        push_string(&mut out, &self.entity_type);
        push_string(&mut out, &self.entity_id);
        match &self.group_id {
            Some(group) => {
                out.push(1);
                push_string(&mut out, group);
            }
            None => out.push(0),
        }
        match &self.parent_id {
            Some(parent) => {
                out.push(1);
                push_string(&mut out, parent);
            }
            None => out.push(0),
        }
        push_string(&mut out, &self.purpose);
        out.extend_from_slice(&self.schema_version.to_be_bytes());
        out.extend_from_slice(&self.key_version.to_be_bytes());
        out
    }

    pub fn to_json(&self, revision: u64, metadata_digest: &str) -> Value {
        let mut object = Map::new();
        object.insert("version".into(), json!(self.version));
        object.insert("vaultId".into(), json!(self.vault_id));
        object.insert("entityType".into(), json!(self.entity_type));
        object.insert("entityId".into(), json!(self.entity_id));
        if let Some(group) = &self.group_id {
            object.insert("groupId".into(), json!(group));
        }
        if let Some(parent) = &self.parent_id {
            object.insert("parentId".into(), json!(parent));
        }
        object.insert("purpose".into(), json!(self.purpose));
        object.insert("schemaVersion".into(), json!(self.schema_version));
        object.insert("keyVersion".into(), json!(self.key_version));
        object.insert("revision".into(), json!(revision));
        object.insert("metadataDigest".into(), json!(metadata_digest));
        Value::Object(object)
    }

    pub fn from_json(value: &Value) -> Option<(Self, u64, String)> {
        let object = value.as_object()?;
        let allowed = [
            "version",
            "vaultId",
            "entityType",
            "entityId",
            "groupId",
            "parentId",
            "purpose",
            "schemaVersion",
            "keyVersion",
            "revision",
            "metadataDigest",
        ];
        if object.keys().any(|key| !allowed.contains(&key.as_str())) {
            return None;
        }
        let aad = Self {
            version: u32::try_from(object.get("version")?.as_u64()?).ok()?,
            vault_id: object.get("vaultId")?.as_str()?.to_string(),
            entity_type: object.get("entityType")?.as_str()?.to_string(),
            entity_id: object.get("entityId")?.as_str()?.to_string(),
            group_id: object
                .get("groupId")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            parent_id: object
                .get("parentId")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            purpose: object.get("purpose")?.as_str()?.to_string(),
            schema_version: u32::try_from(object.get("schemaVersion")?.as_u64()?).ok()?,
            key_version: u32::try_from(object.get("keyVersion")?.as_u64()?).ok()?,
        };
        let revision = object.get("revision")?.as_u64()?;
        let digest = object.get("metadataDigest")?.as_str()?.to_string();
        decode_base64url_exact(&digest, 32).ok()?;
        let valid_fields = aad.version == 1
            && aad.schema_version == 1
            && aad.key_version > 0
            && revision <= crate::shared::validation::MAX_LEGACY_SAFE_REVISION
            && crate::shared::validation::is_legacy_opaque_id(&aad.vault_id)
            && crate::shared::validation::is_legacy_opaque_id(&aad.entity_id)
            && aad
                .group_id
                .as_deref()
                .is_none_or(crate::shared::validation::is_legacy_opaque_id)
            && aad
                .parent_id
                .as_deref()
                .is_none_or(crate::shared::validation::is_legacy_opaque_id)
            && crate::shared::validation::is_legacy_aad_ascii(&aad.entity_type)
            && crate::shared::validation::is_legacy_aad_ascii(&aad.purpose);
        if !valid_fields {
            return None;
        }
        Some((aad, revision, digest))
    }
}

/// A vault-scoped AEAD envelope (same outer shape as database envelopes).
#[derive(Debug, Clone, PartialEq)]
pub struct VaultEnvelope {
    pub nonce: [u8; AEAD_NONCE_BYTES],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; AEAD_TAG_BYTES],
    pub aad: VaultAad,
    pub revision: u64,
    pub metadata_digest: String,
    pub key_version: u32,
}

pub fn vault_envelope_to_json(envelope: &VaultEnvelope) -> Value {
    json!({
        "version": 1,
        "algorithm": "xchacha20-poly1305-ietf",
        "nonce": encode_base64url(&envelope.nonce),
        "ciphertext": encode_base64url(&envelope.ciphertext),
        "authenticationTag": encode_base64url(&envelope.tag),
        "aad": envelope.aad.to_json(envelope.revision, &envelope.metadata_digest),
        "keyVersion": envelope.key_version,
    })
}

pub fn vault_envelope_from_json(value: &Value) -> Option<VaultEnvelope> {
    let object = value.as_object()?;
    let allowed = [
        "version",
        "algorithm",
        "nonce",
        "ciphertext",
        "authenticationTag",
        "aad",
        "keyVersion",
    ];
    if object.len() != allowed.len() || object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return None;
    }
    if object.get("version")?.as_u64()? != 1
        || object.get("algorithm")?.as_str()? != "xchacha20-poly1305-ietf"
    {
        return None;
    }
    let nonce_vec =
        decode_base64url_exact(object.get("nonce")?.as_str()?, AEAD_NONCE_BYTES).ok()?;
    let mut nonce = [0u8; AEAD_NONCE_BYTES];
    nonce.copy_from_slice(&nonce_vec);
    let ciphertext = crate::shared::serialization::decode_base64url_bounded(
        object.get("ciphertext")?.as_str()?,
        MAX_ENVELOPE_CIPHERTEXT_BYTES,
    )
    .ok()
    .filter(|bytes| !bytes.is_empty())?;
    let tag_vec =
        decode_base64url_exact(object.get("authenticationTag")?.as_str()?, AEAD_TAG_BYTES).ok()?;
    let mut tag = [0u8; AEAD_TAG_BYTES];
    tag.copy_from_slice(&tag_vec);
    let (aad, revision, metadata_digest) = VaultAad::from_json(object.get("aad")?)?;
    let key_version = u32::try_from(object.get("keyVersion")?.as_u64()?).ok()?;
    if key_version != aad.key_version {
        return None;
    }
    if key_version != aad.key_version {
        return None;
    }
    Some(VaultEnvelope {
        nonce,
        ciphertext,
        tag,
        aad,
        revision,
        metadata_digest,
        key_version,
    })
}

pub fn vault_seal(
    crypto: &dyn CryptoPrimitives,
    key: &[u8],
    aad: VaultAad,
    revision: u64,
    metadata_digest: &str,
    plaintext: &[u8],
) -> Result<VaultEnvelope, crate::security::crypto::CryptoError> {
    if plaintext.is_empty() || plaintext.len() > MAX_ENVELOPE_CIPHERTEXT_BYTES {
        return Err(crate::security::crypto::CryptoError::InvalidInput);
    }
    let nonce_bytes = crypto.random_bytes(AEAD_NONCE_BYTES)?;
    let mut nonce = [0u8; AEAD_NONCE_BYTES];
    nonce.copy_from_slice(nonce_bytes.expose_secret());
    let (ciphertext, tag) = crypto.xchacha20poly1305_seal(key, &nonce, &aad.encode(), plaintext)?;
    let key_version = aad.key_version;
    Ok(VaultEnvelope {
        nonce,
        ciphertext,
        tag,
        aad,
        revision,
        metadata_digest: metadata_digest.to_string(),
        key_version,
    })
}

pub fn vault_open(
    crypto: &dyn CryptoPrimitives,
    key: &[u8],
    envelope: &VaultEnvelope,
) -> Result<SecretBytes, crate::security::crypto::CryptoError> {
    crypto.xchacha20poly1305_open(
        key,
        &envelope.nonce,
        &envelope.aad.encode(),
        &envelope.ciphertext,
        &envelope.tag,
    )
}

/// The empty structured vault payload v1 for a fresh vault: one default
/// project context, one default service group, no items. Ids follow the
/// legacy `project.default` / `service.default` / `template.default` shape.
pub fn empty_vault_payload(vault_id: &str, timestamp: &str) -> Value {
    json!({
        "version": 1,
        "vaultId": vault_id,
        "projectContexts": [{
            "id": "project.default",
            "name": "Default project",
            "environment": "default",
            "revision": 0,
            "createdAt": timestamp,
            "updatedAt": timestamp,
        }],
        "groups": [{
            "id": "service.default",
            "vaultId": vault_id,
            "projectContextId": "project.default",
            "name": "Default service",
            "aliases": [],
            "tags": [],
            "notes": [],
            "template": {
                "id": "template.default",
                "name": "Default",
                "version": 1,
                "fields": [],
                "createdAt": timestamp,
                "updatedAt": timestamp,
            },
            "sortOrder": 0,
            "revision": 0,
            "createdAt": timestamp,
            "updatedAt": timestamp,
        }],
        "items": [],
        "attachments": [],
        "history": [],
    })
}
