//! Database recovery kit format: canonical-JSON document plus trailing LF,
//! passphrase-protected recovery key. Byte-compatible with the legacy
//! `kavrix-database-recovery-kit` format.

use serde_json::Value;

use crate::modules::database::keyfile::PassphraseDerivation;
use crate::security::crypto::{AEAD_NONCE_BYTES, AEAD_TAG_BYTES, CryptoPrimitives, KEY_BYTES};
use crate::security::secrets::SecretBytes;
use crate::shared::serialization::{canonical_json, decode_base64url_exact, encode_base64url};

pub const RECOVERY_KIT_FORMAT: &str = "kavrix-database-recovery-kit";
pub const RECOVERY_KIT_DOMAIN: &str = "kavrix/database-recovery-kit/v1";
pub const RECOVERY_KIT_MAX_BYTES: u64 = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryKitError {
    #[error("recovery kit is malformed")]
    Malformed,
    #[error("recovery kit authentication failed")]
    Authentication,
    #[error("cryptographic operation failed")]
    Crypto,
}

fn kit_aad(
    database_id: &str,
    recovery_slot_id: &str,
    derivation: &Value,
    nonce_b64: &str,
) -> Vec<u8> {
    canonical_json(&serde_json::json!({
        "domain": RECOVERY_KIT_DOMAIN,
        "format": RECOVERY_KIT_FORMAT,
        "version": 1,
        "databaseId": database_id,
        "recoverySlotId": recovery_slot_id,
        "derivation": derivation,
        "nonce": nonce_b64,
    }))
    .unwrap_or_default()
    .into_bytes()
}

/// Serializes a recovery kit protecting `recovery_key` (32 bytes) with the
/// passphrase. Returns the canonical file bytes.
pub fn serialize_recovery_kit(
    crypto: &dyn CryptoPrimitives,
    recovery_key: &[u8],
    database_id: &str,
    recovery_slot_id: &str,
    passphrase: &[u8],
) -> Result<Vec<u8>, RecoveryKitError> {
    if recovery_key.len() != KEY_BYTES {
        return Err(RecoveryKitError::Malformed);
    }
    let mut salt = [0u8; 16];
    crypto
        .fill_random(&mut salt)
        .map_err(|_| RecoveryKitError::Crypto)?;
    let derivation = PassphraseDerivation {
        salt,
        memory_kib: 65_536,
        passes: 3,
        parallelism: 4,
    };
    let derivation_json = derivation.to_json();
    let kek = crypto
        .argon2id_derive(passphrase, &salt, 65_536, 3, 4, 32)
        .map_err(|_| RecoveryKitError::Crypto)?;
    let nonce_bytes = crypto
        .random_bytes(AEAD_NONCE_BYTES)
        .map_err(|_| RecoveryKitError::Crypto)?;
    let mut nonce = [0u8; AEAD_NONCE_BYTES];
    nonce.copy_from_slice(nonce_bytes.expose_secret());
    let nonce_b64 = encode_base64url(&nonce);
    let aad = kit_aad(database_id, recovery_slot_id, &derivation_json, &nonce_b64);
    let (ciphertext, tag) = crypto
        .xchacha20poly1305_seal(kek.expose_secret(), &nonce, &aad, recovery_key)
        .map_err(|_| RecoveryKitError::Crypto)?;
    let document = serde_json::json!({
        "format": RECOVERY_KIT_FORMAT,
        "version": 1,
        "databaseId": database_id,
        "recoverySlotId": recovery_slot_id,
        "derivation": derivation_json,
        "nonce": nonce_b64,
        "ciphertext": encode_base64url(&ciphertext),
        "authenticationTag": encode_base64url(&tag),
    });
    let mut out = canonical_json(&document).map_err(|_| RecoveryKitError::Malformed)?;
    out.push('\n');
    Ok(out.into_bytes())
}

/// Non-secret binding metadata visible in a well-formed recovery kit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryKitMetadata {
    pub database_id: String,
    pub recovery_slot_id: String,
}

struct ParsedRecoveryKit {
    metadata: RecoveryKitMetadata,
    derivation: PassphraseDerivation,
    derivation_json: Value,
    nonce: [u8; AEAD_NONCE_BYTES],
    nonce_b64: String,
    ciphertext: Vec<u8>,
    tag: [u8; AEAD_TAG_BYTES],
}

fn parse_recovery_kit(bytes: &[u8]) -> Result<ParsedRecoveryKit, RecoveryKitError> {
    if bytes.is_empty() || bytes.len() as u64 > RECOVERY_KIT_MAX_BYTES {
        return Err(RecoveryKitError::Malformed);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| RecoveryKitError::Malformed)?;
    let trimmed = text.strip_suffix('\n').ok_or(RecoveryKitError::Malformed)?;
    let value: Value = serde_json::from_str(trimmed).map_err(|_| RecoveryKitError::Malformed)?;
    // Canonical-form enforcement: serialization must round-trip exactly.
    if canonical_json(&value).unwrap_or_default() != trimmed {
        return Err(RecoveryKitError::Malformed);
    }
    let object = value.as_object().ok_or(RecoveryKitError::Malformed)?;
    let keys = [
        "format",
        "version",
        "databaseId",
        "recoverySlotId",
        "derivation",
        "nonce",
        "ciphertext",
        "authenticationTag",
    ];
    if object.len() != keys.len() || object.keys().any(|k| !keys.contains(&k.as_str())) {
        return Err(RecoveryKitError::Malformed);
    }
    if object.get("format").and_then(Value::as_str) != Some(RECOVERY_KIT_FORMAT)
        || object.get("version").and_then(Value::as_u64) != Some(1)
    {
        return Err(RecoveryKitError::Malformed);
    }
    let metadata = RecoveryKitMetadata {
        database_id: object
            .get("databaseId")
            .and_then(Value::as_str)
            .ok_or(RecoveryKitError::Malformed)?
            .to_string(),
        recovery_slot_id: object
            .get("recoverySlotId")
            .and_then(Value::as_str)
            .ok_or(RecoveryKitError::Malformed)?
            .to_string(),
    };
    let derivation_json = object
        .get("derivation")
        .ok_or(RecoveryKitError::Malformed)?
        .clone();
    let derivation =
        PassphraseDerivation::from_json(&derivation_json).ok_or(RecoveryKitError::Malformed)?;
    let nonce_b64 = object
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or(RecoveryKitError::Malformed)?
        .to_string();
    let nonce_vec = decode_base64url_exact(&nonce_b64, AEAD_NONCE_BYTES)
        .map_err(|_| RecoveryKitError::Malformed)?;
    let mut nonce = [0u8; AEAD_NONCE_BYTES];
    nonce.copy_from_slice(&nonce_vec);
    let ciphertext = decode_base64url_exact(
        object
            .get("ciphertext")
            .and_then(Value::as_str)
            .ok_or(RecoveryKitError::Malformed)?,
        KEY_BYTES,
    )
    .map_err(|_| RecoveryKitError::Malformed)?;
    let tag_vec = decode_base64url_exact(
        object
            .get("authenticationTag")
            .and_then(Value::as_str)
            .ok_or(RecoveryKitError::Malformed)?,
        AEAD_TAG_BYTES,
    )
    .map_err(|_| RecoveryKitError::Malformed)?;
    let mut tag = [0u8; AEAD_TAG_BYTES];
    tag.copy_from_slice(&tag_vec);
    Ok(ParsedRecoveryKit {
        metadata,
        derivation,
        derivation_json,
        nonce,
        nonce_b64,
        ciphertext,
        tag,
    })
}

/// Parses strict recovery-kit structure and returns only non-secret binding
/// metadata. This does not decrypt or authenticate the protected recovery key.
pub fn parse_recovery_kit_metadata(bytes: &[u8]) -> Result<RecoveryKitMetadata, RecoveryKitError> {
    parse_recovery_kit(bytes).map(|parsed| parsed.metadata)
}

/// Opens and authenticates a recovery kit, returning the recovery key and
/// binding identifiers.
pub fn open_recovery_kit(
    crypto: &dyn CryptoPrimitives,
    bytes: &[u8],
    passphrase: &[u8],
) -> Result<(SecretBytes, String, String), RecoveryKitError> {
    if !(16..=1_048_576).contains(&passphrase.len()) {
        return Err(RecoveryKitError::Authentication);
    }
    let parsed = parse_recovery_kit(bytes)?;
    let kek = crypto
        .argon2id_derive(
            passphrase,
            &parsed.derivation.salt,
            parsed.derivation.memory_kib,
            parsed.derivation.passes,
            parsed.derivation.parallelism,
            32,
        )
        .map_err(|_| RecoveryKitError::Crypto)?;
    let aad = kit_aad(
        &parsed.metadata.database_id,
        &parsed.metadata.recovery_slot_id,
        &parsed.derivation_json,
        &parsed.nonce_b64,
    );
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
                RecoveryKitError::Authentication
            }
            _ => RecoveryKitError::Crypto,
        })?;
    Ok((
        plaintext,
        parsed.metadata.database_id,
        parsed.metadata.recovery_slot_id,
    ))
}
