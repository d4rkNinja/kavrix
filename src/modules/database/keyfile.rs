//! Legacy `KAVRIX DATABASE KEY` armor: exactly 10 strict-ASCII LF-terminated
//! lines, passphrase-protected portable key. Byte-compatible with the legacy
//! `database-key-files.ts` format version 1.

use serde_json::Value;

use crate::security::crypto::{AEAD_NONCE_BYTES, AEAD_TAG_BYTES, CryptoPrimitives, KEY_BYTES};
use crate::security::secrets::SecretBytes;
use crate::shared::serialization::{canonical_json, decode_base64url_exact, encode_base64url};

pub const KEYFILE_BEGIN: &str = "-----BEGIN KAVRIX DATABASE KEY-----";
pub const KEYFILE_END: &str = "-----END KAVRIX DATABASE KEY-----";
pub const KEYFILE_PROTECTION: &str = "argon2id+xchacha20-poly1305";
pub const KEYFILE_AAD_DOMAIN: &str = "kavrix/database-key-file/v1";
pub const KEYFILE_MAX_BYTES: u64 = 256 * 1024;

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

/// Serializes the armor for a 32-byte portable key. Returns the exact file
/// bytes (single trailing LF, strict ASCII).
pub fn serialize_key_file(
    crypto: &dyn CryptoPrimitives,
    portable_key: &[u8],
    database_id: &str,
    key_slot_id: &str,
    passphrase: &[u8],
) -> Result<Vec<u8>, KeyFileError> {
    if portable_key.len() != KEY_BYTES {
        return Err(KeyFileError::Malformed);
    }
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
    let aad = keyfile_aad(database_id, key_slot_id, &encoded_derivation, 1);
    let (ciphertext, tag) = crypto
        .xchacha20poly1305_seal(kek.expose_secret(), &nonce, &aad, portable_key)
        .map_err(|_| KeyFileError::Crypto)?;
    let document = [
        KEYFILE_BEGIN.to_string(),
        "Version: 1".to_string(),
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

pub struct ParsedKeyFile {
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
    if lines.len() != 10
        || lines[0] != KEYFILE_BEGIN
        || lines[1] != "Version: 1"
        || lines[9] != KEYFILE_END
    {
        return Err(KeyFileError::Malformed);
    }
    if lines[4] != format!("Protection: {KEYFILE_PROTECTION}") {
        return Err(KeyFileError::Malformed);
    }
    let database_id = header_value(&lines[2], "Database-ID").ok_or(KeyFileError::Malformed)?;
    let key_slot_id = header_value(&lines[3], "Key-ID").ok_or(KeyFileError::Malformed)?;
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
    let ciphertext = decode_base64url_exact(
        header_value(&lines[7], "Ciphertext").ok_or(KeyFileError::Malformed)?,
        KEY_BYTES,
    )
    .map_err(|_| KeyFileError::Malformed)?;
    let tag_vec = decode_base64url_exact(
        header_value(&lines[8], "Tag").ok_or(KeyFileError::Malformed)?,
        AEAD_TAG_BYTES,
    )
    .map_err(|_| KeyFileError::Malformed)?;
    let mut tag = [0u8; AEAD_TAG_BYTES];
    tag.copy_from_slice(&tag_vec);
    Ok(ParsedKeyFile {
        database_id: database_id.to_string(),
        key_slot_id: key_slot_id.to_string(),
        derivation,
        nonce,
        ciphertext,
        tag,
    })
}

/// Decrypts the portable key, authenticating the full armor binding.
pub fn open_key_file(
    crypto: &dyn CryptoPrimitives,
    bytes: &[u8],
    passphrase: &[u8],
) -> Result<(SecretBytes, String, String), KeyFileError> {
    if !(16..=1_048_576).contains(&passphrase.len()) {
        return Err(KeyFileError::Authentication);
    }
    let parsed = parse_key_file(bytes)?;
    let encoded_derivation = parsed.derivation.encode();
    let aad = keyfile_aad(
        &parsed.database_id,
        &parsed.key_slot_id,
        &encoded_derivation,
        1,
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
    Ok((plaintext, parsed.database_id, parsed.key_slot_id))
}
