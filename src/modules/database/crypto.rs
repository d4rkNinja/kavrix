//! Legacy-compatible database cryptography: binary AAD, envelopes, key
//! slots, and metadata digests. Domain-separated exactly as the legacy
//! `kavrix/database-*` formats specify.

use serde_json::{Map, Value, json};

use crate::security::crypto::{
    AEAD_NONCE_BYTES, AEAD_TAG_BYTES, CryptoPrimitives, KEY_BYTES, MAX_ENVELOPE_CIPHERTEXT_BYTES,
};
use crate::security::secrets::SecretBytes;
use crate::shared::serialization::{canonical_json, decode_base64url_exact, encode_base64url};

pub const DB_AAD_DOMAIN: &str = "kavrix/database-aad/v1";
pub const ROOT_WRAP_CONTEXT: &str = "kavrix/database-root-wrap/v1";
pub const RECOVERY_WRAP_CONTEXT: &str = "kavrix/database-recovery-wrap/v1";
pub const CATALOG_DIGEST_DOMAIN: &str = "kavrix/database-catalog-digest/v1";
pub const VAULT_PAYLOAD_DIGEST_DOMAIN: &str = "kavrix/database-vault-payload-digest/v1";
pub const AEAD_ALGORITHM: &str = "xchacha20-poly1305-ietf";

/// Database AAD object as persisted inside envelopes (JSON form).
#[derive(Debug, Clone, PartialEq)]
pub struct DatabaseAad {
    pub version: u32,
    pub database_id: String,
    pub vault_id: Option<String>,
    pub entity_type: String,
    pub entity_id: String,
    pub purpose: String,
    pub schema_version: u32,
    pub key_version: u32,
    pub revision: u64,
    pub metadata_digest: String,
}

impl DatabaseAad {
    /// Binary encoding: u32be-length-prefixed printable-ASCII strings,
    /// big-endian u32/u64 numerics, single presence byte for the optional
    /// vault id. Must match the legacy byte layout exactly.
    #[allow(clippy::cast_possible_truncation)]
    pub fn encode(&self) -> Vec<u8> {
        fn push_string(out: &mut Vec<u8>, value: &str) {
            out.extend_from_slice(&(value.len() as u32).to_be_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        fn push_u32(out: &mut Vec<u8>, value: u32) {
            out.extend_from_slice(&4u32.to_be_bytes());
            out.extend_from_slice(&value.to_be_bytes());
        }
        let mut out = Vec::new();
        push_string(&mut out, DB_AAD_DOMAIN);
        push_u32(&mut out, self.version);
        push_string(&mut out, &self.database_id);
        // Presence marker is itself length-prefixed: [len=1][0|1].
        out.extend_from_slice(&1u32.to_be_bytes());
        match &self.vault_id {
            Some(vault) => {
                out.push(1);
                push_string(&mut out, vault);
            }
            None => out.push(0),
        }
        push_string(&mut out, &self.entity_type);
        push_string(&mut out, &self.entity_id);
        push_string(&mut out, &self.purpose);
        push_u32(&mut out, self.schema_version);
        push_u32(&mut out, self.key_version);
        out.extend_from_slice(&8u32.to_be_bytes());
        out.extend_from_slice(&self.revision.to_be_bytes());
        push_string(&mut out, &self.metadata_digest);
        out
    }

    /// JSON form persisted in the envelope `aad` member.
    pub fn to_json(&self) -> Value {
        let mut object = Map::new();
        object.insert("version".into(), json!(self.version));
        object.insert("databaseId".into(), json!(self.database_id));
        if let Some(vault) = &self.vault_id {
            object.insert("vaultId".into(), json!(vault));
        }
        object.insert("entityType".into(), json!(self.entity_type));
        object.insert("entityId".into(), json!(self.entity_id));
        object.insert("purpose".into(), json!(self.purpose));
        object.insert("schemaVersion".into(), json!(self.schema_version));
        object.insert("keyVersion".into(), json!(self.key_version));
        object.insert("revision".into(), json!(self.revision));
        object.insert("metadataDigest".into(), json!(self.metadata_digest));
        Value::Object(object)
    }

    /// Strictly parses the persisted JSON form, rejecting extra members,
    /// wrong types, and shape drift.
    pub fn from_json(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        let allowed = [
            "version",
            "databaseId",
            "vaultId",
            "entityType",
            "entityId",
            "purpose",
            "schemaVersion",
            "keyVersion",
            "revision",
            "metadataDigest",
        ];
        if object.keys().any(|key| !allowed.contains(&key.as_str())) {
            return None;
        }
        let version = object.get("version")?.as_u64()?;
        let database_id = object.get("databaseId")?.as_str()?.to_string();
        let vault_id = match object.get("vaultId") {
            Some(value) => Some(value.as_str()?.to_string()),
            None => None,
        };
        let entity_type = object.get("entityType")?.as_str()?.to_string();
        let entity_id = object.get("entityId")?.as_str()?.to_string();
        let purpose = object.get("purpose")?.as_str()?.to_string();
        let schema_version = object.get("schemaVersion")?.as_u64()?;
        let key_version = object.get("keyVersion")?.as_u64()?;
        let revision = object.get("revision")?.as_u64()?;
        let metadata_digest = object.get("metadataDigest")?.as_str()?.to_string();
        decode_base64url_exact(&metadata_digest, 32).ok()?;
        let aad = Self {
            version: u32::try_from(version).ok()?,
            database_id,
            vault_id,
            entity_type,
            entity_id,
            purpose,
            schema_version: u32::try_from(schema_version).ok()?,
            key_version: u32::try_from(key_version).ok()?,
            revision,
            metadata_digest,
        };
        let valid_relation = match aad.entity_type.as_str() {
            "database-catalog" => {
                aad.purpose == "catalog"
                    && aad.entity_id == aad.database_id
                    && aad.vault_id.is_none()
            }
            "wrapped-database-root" => aad.purpose == "database-root" && aad.vault_id.is_none(),
            "wrapped-vault-root" => {
                aad.purpose == "vault-root" && aad.vault_id.as_ref() == Some(&aad.entity_id)
            }
            _ => false,
        };
        let valid_fields = aad.version == 1
            && aad.schema_version == 1
            && aad.key_version > 0
            && aad.revision <= crate::shared::validation::MAX_LEGACY_SAFE_REVISION
            && crate::shared::validation::is_legacy_opaque_id(&aad.database_id)
            && crate::shared::validation::is_legacy_opaque_id(&aad.entity_id)
            && aad
                .vault_id
                .as_deref()
                .is_none_or(crate::shared::validation::is_legacy_opaque_id)
            && crate::shared::validation::is_legacy_aad_ascii(&aad.entity_type)
            && crate::shared::validation::is_legacy_aad_ascii(&aad.purpose);
        (valid_relation && valid_fields).then_some(aad)
    }
}

/// Sealed database envelope (in-memory form; JSON shape serialized through
/// [`envelope_to_json`]).
#[derive(Debug, Clone, PartialEq)]
pub struct DatabaseEnvelope {
    pub nonce: [u8; AEAD_NONCE_BYTES],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; AEAD_TAG_BYTES],
    pub aad: DatabaseAad,
    pub key_version: u32,
}

pub fn envelope_to_json(envelope: &DatabaseEnvelope) -> Value {
    let mut object = Map::new();
    object.insert("version".into(), json!(1));
    object.insert("algorithm".into(), json!(AEAD_ALGORITHM));
    object.insert("nonce".into(), json!(encode_base64url(&envelope.nonce)));
    object.insert(
        "ciphertext".into(),
        json!(encode_base64url(&envelope.ciphertext)),
    );
    object.insert(
        "authenticationTag".into(),
        json!(encode_base64url(&envelope.tag)),
    );
    object.insert("aad".into(), envelope.aad.to_json());
    object.insert("keyVersion".into(), json!(envelope.key_version));
    Value::Object(object)
}

pub fn envelope_from_json(value: &Value) -> Option<DatabaseEnvelope> {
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
    if object.get("version")?.as_u64()? != 1 {
        return None;
    }
    if object.get("algorithm")?.as_str()? != AEAD_ALGORITHM {
        return None;
    }
    let nonce_text = object.get("nonce")?.as_str()?;
    let nonce_vec = decode_base64url_exact(nonce_text, AEAD_NONCE_BYTES).ok()?;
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
    let aad = DatabaseAad::from_json(object.get("aad")?)?;
    let key_version = u32::try_from(object.get("keyVersion")?.as_u64()?).ok()?;
    if key_version != aad.key_version {
        return None;
    }
    if key_version != aad.key_version {
        return None;
    }
    Some(DatabaseEnvelope {
        nonce,
        ciphertext,
        tag,
        aad,
        key_version,
    })
}

/// Errors of the database cryptographic layer (no secrets in payloads).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DatabaseCryptoError {
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("authenticated content failed verification")]
    Authentication,
    #[error("persisted content is malformed")]
    Malformed,
}

impl From<crate::security::crypto::CryptoError> for DatabaseCryptoError {
    fn from(error: crate::security::crypto::CryptoError) -> Self {
        match error {
            crate::security::crypto::CryptoError::AuthenticationFailed => Self::Authentication,
            _ => Self::Crypto,
        }
    }
}

/// Seals `plaintext` under `key` with a fresh random nonce and the binary
/// form of `aad`, returning the persistable envelope.
pub fn seal_envelope(
    crypto: &dyn CryptoPrimitives,
    key: &[u8],
    aad: DatabaseAad,
    plaintext: &[u8],
) -> Result<DatabaseEnvelope, DatabaseCryptoError> {
    if plaintext.is_empty() || plaintext.len() > MAX_ENVELOPE_CIPHERTEXT_BYTES {
        return Err(DatabaseCryptoError::Crypto);
    }
    let nonce_bytes = crypto.random_bytes(AEAD_NONCE_BYTES)?;
    let mut nonce = [0u8; AEAD_NONCE_BYTES];
    nonce.copy_from_slice(nonce_bytes.expose_secret());
    let (ciphertext, tag) = crypto.xchacha20poly1305_seal(key, &nonce, &aad.encode(), plaintext)?;
    let key_version = aad.key_version;
    Ok(DatabaseEnvelope {
        nonce,
        ciphertext,
        tag,
        aad,
        key_version,
    })
}

/// Opens and authenticates an envelope. Callers validate binding fields
/// afterwards against expectations.
pub fn open_envelope(
    crypto: &dyn CryptoPrimitives,
    key: &[u8],
    envelope: &DatabaseEnvelope,
) -> Result<SecretBytes, DatabaseCryptoError> {
    Ok(crypto.xchacha20poly1305_open(
        key,
        &envelope.nonce,
        &envelope.aad.encode(),
        &envelope.ciphertext,
        &envelope.tag,
    )?)
}

/// Wraps a database or vault root key with a KEK derived through HKDF-SHA256
/// exactly as the legacy slot formats specify: `HKDF(wrapping_key, salt,
/// context, 32)` then AEAD with the wrap AAD. The wrap AAD uses the binary
/// database-AAD encoding with entity `wrapped-database-root`/`database-root`
/// (or vault equivalents) and key version 1.
#[allow(clippy::too_many_arguments)]
pub fn wrap_root_key(
    crypto: &dyn CryptoPrimitives,
    wrapping_key: &[u8],
    salt: &[u8; 32],
    hkdf_context: &str,
    root_key: &[u8],
    aad: DatabaseAad,
) -> Result<(DatabaseEnvelope, Vec<u8>), DatabaseCryptoError> {
    let kek = crypto.hkdf_sha256(wrapping_key, salt, hkdf_context.as_bytes(), KEY_BYTES)?;
    let envelope = seal_envelope(crypto, kek.expose_secret(), aad, root_key)?;
    let salt_vec = salt.to_vec();
    Ok((envelope, salt_vec))
}

/// Unwraps a root key from a slot given the same derivation inputs.
pub fn unwrap_root_key(
    crypto: &dyn CryptoPrimitives,
    wrapping_key: &[u8],
    salt: &[u8],
    hkdf_context: &str,
    envelope: &DatabaseEnvelope,
) -> Result<SecretBytes, DatabaseCryptoError> {
    if salt.len() != 32 {
        return Err(DatabaseCryptoError::Malformed);
    }
    let kek = crypto.hkdf_sha256(wrapping_key, salt, hkdf_context.as_bytes(), KEY_BYTES)?;
    open_envelope(crypto, kek.expose_secret(), envelope)
}

/// Content digest exactly as the legacy metadata-digest construction:
/// `key = HKDF-SHA256(authentication_key, salt=32 zero bytes,
/// "<domain>/key", 32)`, then `HMAC-SHA256(key, domain || NUL ||
/// canonicalJson(metadata) || NUL || plaintext)` base64url-encoded.
pub fn metadata_digest(
    crypto: &dyn CryptoPrimitives,
    authentication_key: &[u8],
    domain: &str,
    metadata: &Value,
    plaintext: &[u8],
) -> Result<String, DatabaseCryptoError> {
    let zero_salt = [0u8; 32];
    let info = format!("{domain}/key");
    let key = crypto.hkdf_sha256(authentication_key, &zero_salt, info.as_bytes(), KEY_BYTES)?;
    let mut message = Vec::new();
    message.extend_from_slice(domain.as_bytes());
    message.push(0);
    message.extend_from_slice(
        canonical_json(metadata)
            .map_err(|_| DatabaseCryptoError::Malformed)?
            .as_bytes(),
    );
    message.push(0);
    message.extend_from_slice(plaintext);
    let mac = crypto.hmac_sha256(key.expose_secret(), &message)?;
    Ok(encode_base64url(&mac))
}
