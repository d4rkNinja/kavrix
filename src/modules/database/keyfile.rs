//! Legacy `KAVRIX DATABASE KEY` armor: exactly 10 strict-ASCII LF-terminated
//! lines. Version 1 is the passphrase-protected owner-key representation;
//! version 2 is the local whole-database share representation whose protected
//! payload may carry a one-time bootstrap revision anchor. Byte-compatible
//! with legacy `database-key-files.ts` format versions 1 and 2.

use serde_json::Value;
use zeroize::Zeroizing;

use crate::security::crypto::{
    AEAD_NONCE_BYTES, AEAD_TAG_BYTES, CryptoPrimitives, KEY_BYTES, argon2id_parameters_supported,
};
use crate::security::secrets::SecretBytes;
use crate::shared::serialization::{canonical_json, decode_base64url_exact, encode_base64url};
use crate::shared::validation::MAX_LEGACY_SAFE_REVISION;

pub const KEYFILE_BEGIN: &str = "-----BEGIN KAVRIX DATABASE KEY-----";
pub const KEYFILE_END: &str = "-----END KAVRIX DATABASE KEY-----";
pub const KEYFILE_PROTECTION: &str = "argon2id+xchacha20-poly1305";
pub const KEYFILE_AAD_DOMAIN: &str = "kavrix/database-key-file/v1";
pub const KEYFILE_MAX_BYTES: u64 = 256 * 1024;
pub const OWNER_FORMAT_VERSION: u32 = 1;
pub const LOCAL_SHARE_FORMAT_VERSION: u32 = 2;
const SHARE_PAYLOAD_PREFIX_BYTES: usize = 5;

/// Argon2id passphrase derivation as persisted inside the armor.
#[derive(Debug, Clone, PartialEq)]
pub struct PassphraseDerivation {
    pub salt: [u8; 16],
    pub memory_kib: u32,
    pub passes: u32,
    pub parallelism: u32,
}

impl PassphraseDerivation {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "algorithm": "argon2id",
            "version": 1,
            "salt": encode_base64url(&self.salt),
            "memoryKiB": self.memory_kib,
            "passes": self.passes,
            "parallelism": self.parallelism,
            "outputLength": 32,
        })
    }

    pub fn from_json(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        if object.len() != 7 {
            return None;
        }
        if object.get("algorithm")?.as_str()? != "argon2id" {
            return None;
        }
        if object.get("version")?.as_u64()? != 1 {
            return None;
        }
        if object.get("outputLength")?.as_u64()? != 32 {
            return None;
        }
        let salt_vec = decode_base64url_exact(object.get("salt")?.as_str()?, 16).ok()?;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_vec);
        Some(Self {
            salt,
            memory_kib: u32::try_from(object.get("memoryKiB")?.as_u64()?).ok()?,
            passes: u32::try_from(object.get("passes")?.as_u64()?).ok()?,
            parallelism: u32::try_from(object.get("parallelism")?.as_u64()?).ok()?,
        })
    }

    /// Whether the persisted derivation is inside the bounded legacy parameter
    /// envelope. This check must run before any Argon2 memory allocation.
    #[must_use]
    pub fn parameters_supported(&self) -> bool {
        argon2id_parameters_supported(self.memory_kib, self.passes, self.parallelism)
    }

    /// Canonical encoded form: base64url of the canonical JSON document.
    pub fn encode(&self) -> String {
        encode_base64url(
            canonical_json(&self.to_json())
                .unwrap_or_default()
                .as_bytes(),
        )
    }

    pub fn decode(encoded: &str) -> Option<Self> {
        let bytes = crate::shared::serialization::decode_base64url_bounded(encoded, 1024)
            .ok()
            .filter(|bytes| !bytes.is_empty())?;
        let text = std::str::from_utf8(&bytes).ok()?;
        let value: Value = serde_json::from_str(text).ok()?;
        let derivation = Self::from_json(&value)?;
        // Canonical round-trip: the encoding must be exactly canonical.
        if canonical_json(&value).unwrap_or_default() != text || derivation.encode() != encoded {
            return None;
        }
        Some(derivation)
    }
}

/// Armor AAD: canonical JSON of the binding object, as specified by the
/// legacy format.
fn keyfile_aad(
    database_id: &str,
    key_slot_id: &str,
    encoded_derivation: &str,
    format_version: u32,
) -> Vec<u8> {
    canonical_json(&serde_json::json!({
        "domain": KEYFILE_AAD_DOMAIN,
        "format": KEYFILE_BEGIN,
        "version": format_version,
        "databaseId": database_id,
        "keySlotId": key_slot_id,
        "protection": KEYFILE_PROTECTION,
        "derivation": encoded_derivation,
    }))
    .unwrap_or_default()
    .into_bytes()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyFileError {
    #[error("key file is malformed or fails validation")]
    Malformed,
    #[error("key file authentication failed")]
    Authentication,
    #[error("cryptographic operation failed")]
    Crypto,
}

fn serialize_armor(
    crypto: &dyn CryptoPrimitives,
    portable_key: &[u8],
    database_id: &str,
    key_slot_id: &str,
    passphrase: &[u8],
    format_version: u32,
    bootstrap_anchor: Option<&Value>,
) -> Result<Vec<u8>, KeyFileError> {
    if portable_key.len() != KEY_BYTES
        || !matches!(
            format_version,
            OWNER_FORMAT_VERSION | LOCAL_SHARE_FORMAT_VERSION
        )
        || (format_version == OWNER_FORMAT_VERSION && bootstrap_anchor.is_some())
        || !(8..=1_048_576).contains(&passphrase.len())
        || !crate::shared::validation::is_legacy_opaque_id(database_id)
        || !crate::shared::validation::is_legacy_opaque_id(key_slot_id)
    {
        return Err(KeyFileError::Malformed);
    }
    let mut payload = Zeroizing::new(Vec::new());
    let plaintext: &[u8] = if format_version == LOCAL_SHARE_FORMAT_VERSION {
        let anchor_bytes = if let Some(anchor) = bootstrap_anchor {
            if !valid_bootstrap_anchor(anchor, database_id) {
                return Err(KeyFileError::Malformed);
            }
            canonical_json(anchor)
                .map_err(|_| KeyFileError::Malformed)?
                .into_bytes()
        } else {
            Vec::new()
        };
        if anchor_bytes.len() > usize::try_from(KEYFILE_MAX_BYTES).unwrap_or(0) {
            return Err(KeyFileError::Malformed);
        }
        payload.reserve(SHARE_PAYLOAD_PREFIX_BYTES + KEY_BYTES + anchor_bytes.len());
        payload.push(u8::from(bootstrap_anchor.is_some()));
        let anchor_len = u32::try_from(anchor_bytes.len()).map_err(|_| KeyFileError::Malformed)?;
        payload.extend_from_slice(&anchor_len.to_be_bytes());
        payload.extend_from_slice(portable_key);
        payload.extend_from_slice(&anchor_bytes);
        payload.as_slice()
    } else {
        portable_key
    };

    let mut salt = [0u8; 16];
    crypto
        .fill_random(&mut salt)
        .map_err(|_| KeyFileError::Crypto)?;
    let derivation = PassphraseDerivation {
        salt,
        memory_kib: 65_536,
        passes: 3,
        parallelism: 4,
    };
    let encoded_derivation = derivation.encode();
    let kek = crypto
        .argon2id_derive(
            passphrase,
            &salt,
            derivation.memory_kib,
            derivation.passes,
            derivation.parallelism,
            32,
        )
        .map_err(|_| KeyFileError::Crypto)?;
    let nonce_bytes = crypto
        .random_bytes(AEAD_NONCE_BYTES)
        .map_err(|_| KeyFileError::Crypto)?;
    let mut nonce = [0u8; AEAD_NONCE_BYTES];
    nonce.copy_from_slice(nonce_bytes.expose_secret());
    let aad = keyfile_aad(
        database_id,
        key_slot_id,
        &encoded_derivation,
        format_version,
    );
    let (ciphertext, tag) = crypto
        .xchacha20poly1305_seal(kek.expose_secret(), &nonce, &aad, plaintext)
        .map_err(|_| KeyFileError::Crypto)?;
    let document = [
        KEYFILE_BEGIN.to_string(),
        format!("Version: {format_version}"),
        format!("Database-ID: {database_id}"),
        format!("Key-ID: {key_slot_id}"),
        format!("Protection: {KEYFILE_PROTECTION}"),
        format!("Derivation: {encoded_derivation}"),
        format!("Nonce: {}", encode_base64url(&nonce)),
        format!("Ciphertext: {}", encode_base64url(&ciphertext)),
        format!("Tag: {}", encode_base64url(&tag)),
        KEYFILE_END.to_string(),
        String::new(),
    ]
    .join("\n");
    Ok(document.into_bytes())
}

/// Serializes the version-1 owner-key armor for a 32-byte portable key.
/// Returns the exact file bytes (single trailing LF, strict ASCII).
pub fn serialize_key_file(
    crypto: &dyn CryptoPrimitives,
    portable_key: &[u8],
    database_id: &str,
    key_slot_id: &str,
    passphrase: &[u8],
) -> Result<Vec<u8>, KeyFileError> {
    serialize_armor(
        crypto,
        portable_key,
        database_id,
        key_slot_id,
        passphrase,
        OWNER_FORMAT_VERSION,
        None,
    )
}

/// Serializes a version-2 local-share key. `bootstrap_anchor` is the exact
/// unauthenticated anchor metadata object protected inside the encrypted
/// payload; `None` represents a consumed one-time bootstrap.
pub fn serialize_local_share_key_file(
    crypto: &dyn CryptoPrimitives,
    portable_key: &[u8],
    database_id: &str,
    key_slot_id: &str,
    passphrase: &[u8],
    bootstrap_anchor: Option<&Value>,
) -> Result<Vec<u8>, KeyFileError> {
    serialize_armor(
        crypto,
        portable_key,
        database_id,
        key_slot_id,
        passphrase,
        LOCAL_SHARE_FORMAT_VERSION,
        bootstrap_anchor,
    )
}

pub struct ParsedKeyFile {
    pub format_version: u32,
    pub database_id: String,
    pub key_slot_id: String,
    pub derivation: PassphraseDerivation,
    pub nonce: [u8; AEAD_NONCE_BYTES],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; AEAD_TAG_BYTES],
}

fn strict_lines(bytes: &[u8]) -> Option<Vec<String>> {
    if bytes.is_empty() || bytes.len() as u64 > KEYFILE_MAX_BYTES {
        return None;
    }
    if !bytes
        .iter()
        .all(|byte| (0x20..=0x7e).contains(byte) || *byte == b'\n')
    {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if !text.ends_with('\n') || text.ends_with("\n\n") {
        return None;
    }
    Some(
        text[..text.len() - 1]
            .split('\n')
            .map(str::to_string)
            .collect(),
    )
}

fn header_value<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let prefix = format!("{name}: ");
    let value = line.strip_prefix(&prefix)?;
    if value.is_empty() {
        return None;
    }
    Some(value)
}

/// Parses and strictly validates the armor structure without decrypting.
pub fn parse_key_file(bytes: &[u8]) -> Result<ParsedKeyFile, KeyFileError> {
    let lines = strict_lines(bytes).ok_or(KeyFileError::Malformed)?;
    if lines.len() != 10 || lines[0] != KEYFILE_BEGIN || lines[9] != KEYFILE_END {
        return Err(KeyFileError::Malformed);
    }
    let format_version = match lines[1].as_str() {
        "Version: 1" => OWNER_FORMAT_VERSION,
        "Version: 2" => LOCAL_SHARE_FORMAT_VERSION,
        _ => return Err(KeyFileError::Malformed),
    };
    if lines[4] != format!("Protection: {KEYFILE_PROTECTION}") {
        return Err(KeyFileError::Malformed);
    }
    let database_id = header_value(&lines[2], "Database-ID").ok_or(KeyFileError::Malformed)?;
    let key_slot_id = header_value(&lines[3], "Key-ID").ok_or(KeyFileError::Malformed)?;
    if !crate::shared::validation::is_legacy_opaque_id(database_id)
        || !crate::shared::validation::is_legacy_opaque_id(key_slot_id)
    {
        return Err(KeyFileError::Malformed);
    }
    let derivation = PassphraseDerivation::decode(
        header_value(&lines[5], "Derivation").ok_or(KeyFileError::Malformed)?,
    )
    .ok_or(KeyFileError::Malformed)?;
    let nonce_vec = decode_base64url_exact(
        header_value(&lines[6], "Nonce").ok_or(KeyFileError::Malformed)?,
        AEAD_NONCE_BYTES,
    )
    .map_err(|_| KeyFileError::Malformed)?;
    let mut nonce = [0u8; AEAD_NONCE_BYTES];
    nonce.copy_from_slice(&nonce_vec);
    let ciphertext_text = header_value(&lines[7], "Ciphertext").ok_or(KeyFileError::Malformed)?;
    let ciphertext = if format_version == OWNER_FORMAT_VERSION {
        decode_base64url_exact(ciphertext_text, KEY_BYTES)
    } else {
        crate::shared::serialization::decode_base64url_bounded(
            ciphertext_text,
            usize::try_from(KEYFILE_MAX_BYTES).unwrap_or(0),
        )
        .and_then(|bytes| {
            if bytes.len() < SHARE_PAYLOAD_PREFIX_BYTES + KEY_BYTES {
                Err(crate::shared::serialization::Base64UrlError::Length)
            } else {
                Ok(bytes)
            }
        })
    }
    .map_err(|_| KeyFileError::Malformed)?;
    let tag_vec = decode_base64url_exact(
        header_value(&lines[8], "Tag").ok_or(KeyFileError::Malformed)?,
        AEAD_TAG_BYTES,
    )
    .map_err(|_| KeyFileError::Malformed)?;
    let mut tag = [0u8; AEAD_TAG_BYTES];
    tag.copy_from_slice(&tag_vec);
    Ok(ParsedKeyFile {
        format_version,
        database_id: database_id.to_string(),
        key_slot_id: key_slot_id.to_string(),
        derivation,
        nonce,
        ciphertext,
        tag,
    })
}

/// Local-share payload state after authenticated decryption.
#[derive(Debug, Clone, PartialEq)]
pub enum KeyFilePayloadKind {
    /// Version-1 owner key file.
    Owner,
    /// Version-2 local-share key file. `Some` is a still-unused one-time
    /// bootstrap anchor; `None` means the bootstrap was consumed.
    LocalShare { bootstrap: Option<Value> },
}

/// Authenticated key-file plaintext and public binding. The portable key is
/// secret-bearing and remains inside [`SecretBytes`].
pub struct OpenedKeyFile {
    pub portable_key: SecretBytes,
    pub database_id: String,
    pub key_slot_id: String,
    pub format_version: u32,
    pub payload_kind: KeyFilePayloadKind,
}

impl std::fmt::Debug for OpenedKeyFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenedKeyFile")
            .field("database_id", &self.database_id)
            .field("key_slot_id", &self.key_slot_id)
            .field("format_version", &self.format_version)
            .field("payload_kind", &self.payload_kind)
            .field("portable_key", &"[REDACTED]")
            .finish()
    }
}

fn valid_revision(value: &Value) -> bool {
    value
        .as_u64()
        .is_some_and(|revision| revision <= MAX_LEGACY_SAFE_REVISION)
}

fn valid_digest(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|digest| decode_base64url_exact(digest, 32).is_ok())
}

/// Validates the unauthenticated bootstrap metadata protected inside a
/// version-2 payload. This is schema validation only; trust comes from the
/// authenticated key-file encryption and subsequent exact-state comparison.
pub fn valid_bootstrap_anchor(value: &Value, expected_database_id: &str) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let allowed = [
        "databaseId",
        "databaseRevision",
        "catalogMetadataDigest",
        "vaultHeads",
    ];
    if object.len() != allowed.len() || object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return false;
    }
    if object.get("databaseId").and_then(Value::as_str) != Some(expected_database_id)
        || !valid_revision(&object["databaseRevision"])
        || !valid_digest(&object["catalogMetadataDigest"])
    {
        return false;
    }
    let Some(heads) = object.get("vaultHeads").and_then(Value::as_object) else {
        return false;
    };
    if heads.len() > 1000 {
        return false;
    }
    let mut previous: Option<&str> = None;
    for (vault_id, head) in heads {
        if !crate::shared::validation::is_legacy_opaque_id(vault_id)
            || previous.is_some_and(|prior| prior > vault_id.as_str())
        {
            return false;
        }
        previous = Some(vault_id);
        let Some(head_object) = head.as_object() else {
            return false;
        };
        if head_object.len() != 2
            || !valid_revision(&head_object["revision"])
            || !valid_digest(&head_object["metadataDigest"])
        {
            return false;
        }
    }
    true
}

fn decode_payload(
    plaintext: SecretBytes,
    format_version: u32,
    database_id: &str,
) -> Result<(SecretBytes, KeyFilePayloadKind), KeyFileError> {
    if format_version == OWNER_FORMAT_VERSION {
        if plaintext.len() != KEY_BYTES {
            return Err(KeyFileError::Malformed);
        }
        return Ok((plaintext, KeyFilePayloadKind::Owner));
    }
    let bytes = plaintext.expose_secret();
    if bytes.len() < SHARE_PAYLOAD_PREFIX_BYTES + KEY_BYTES {
        return Err(KeyFileError::Malformed);
    }
    let has_bootstrap = bytes[0];
    if has_bootstrap != 0 && has_bootstrap != 1 {
        return Err(KeyFileError::Malformed);
    }
    let anchor_len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if bytes.len() != SHARE_PAYLOAD_PREFIX_BYTES + KEY_BYTES + anchor_len {
        return Err(KeyFileError::Malformed);
    }
    let portable = SecretBytes::from_slice(
        &bytes[SHARE_PAYLOAD_PREFIX_BYTES..SHARE_PAYLOAD_PREFIX_BYTES + KEY_BYTES],
    );
    let bootstrap = if has_bootstrap == 1 {
        if anchor_len == 0 {
            return Err(KeyFileError::Malformed);
        }
        let anchor_bytes = &bytes[SHARE_PAYLOAD_PREFIX_BYTES + KEY_BYTES..];
        let text = std::str::from_utf8(anchor_bytes).map_err(|_| KeyFileError::Malformed)?;
        let value: Value = serde_json::from_str(text).map_err(|_| KeyFileError::Malformed)?;
        if canonical_json(&value).map_err(|_| KeyFileError::Malformed)? != text
            || !valid_bootstrap_anchor(&value, database_id)
        {
            return Err(KeyFileError::Malformed);
        }
        Some(value)
    } else {
        if anchor_len != 0 {
            return Err(KeyFileError::Malformed);
        }
        None
    };
    Ok((portable, KeyFilePayloadKind::LocalShare { bootstrap }))
}

/// Decrypts the portable key and authenticates the full armor binding. Unlock
/// accepts arbitrary-length passphrase input and fails uniformly; minimum
/// length is enforced only when creating/replacing protection.
pub fn open_key_file_rich(
    crypto: &dyn CryptoPrimitives,
    bytes: &[u8],
    passphrase: &[u8],
) -> Result<OpenedKeyFile, KeyFileError> {
    if passphrase.len() > 1_048_576 {
        return Err(KeyFileError::Authentication);
    }
    let parsed = parse_key_file(bytes)?;
    if !parsed.derivation.parameters_supported() {
        return Err(KeyFileError::Malformed);
    }
    let encoded_derivation = parsed.derivation.encode();
    let aad = keyfile_aad(
        &parsed.database_id,
        &parsed.key_slot_id,
        &encoded_derivation,
        parsed.format_version,
    );
    let kek = crypto
        .argon2id_derive(
            passphrase,
            &parsed.derivation.salt,
            parsed.derivation.memory_kib,
            parsed.derivation.passes,
            parsed.derivation.parallelism,
            32,
        )
        .map_err(|_| KeyFileError::Crypto)?;
    let plaintext = crypto
        .xchacha20poly1305_open(
            kek.expose_secret(),
            &parsed.nonce,
            &aad,
            &parsed.ciphertext,
            &parsed.tag,
        )
        .map_err(|error| match error {
            crate::security::crypto::CryptoError::AuthenticationFailed => {
                KeyFileError::Authentication
            }
            _ => KeyFileError::Crypto,
        })?;
    let (portable_key, payload_kind) =
        decode_payload(plaintext, parsed.format_version, &parsed.database_id)?;
    Ok(OpenedKeyFile {
        portable_key,
        database_id: parsed.database_id,
        key_slot_id: parsed.key_slot_id,
        format_version: parsed.format_version,
        payload_kind,
    })
}

/// Compatibility wrapper for callers that only need owner-key material and
/// binding. Local-share payload metadata is intentionally discarded here;
/// lifecycle operations must use [`open_key_file_rich`].
pub fn open_key_file(
    crypto: &dyn CryptoPrimitives,
    bytes: &[u8],
    passphrase: &[u8],
) -> Result<(SecretBytes, String, String), KeyFileError> {
    let opened = open_key_file_rich(crypto, bytes, passphrase)?;
    Ok((opened.portable_key, opened.database_id, opened.key_slot_id))
}
