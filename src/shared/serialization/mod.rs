//! Deterministic serialization helpers.
//!
//! Canonical JSON and canonical unpadded base64url are compatibility-critical
//! encodings: authenticated envelopes, key-file armor, recovery kits, revision
//! anchors, and digests in the legacy persistence formats all depend on their
//! exact byte shapes. These helpers are the single seam through which those
//! encodings pass.

use serde_json::Value;

/// Serialization contract failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalJsonError {
    /// Serde could not emit the value.
    #[error("canonical JSON serialization failed")]
    SerializationFailed,
}

/// Serializes JSON without insignificant whitespace.
///
/// `serde_json::Map` uses sorted keys unless the `preserve_order` feature is
/// enabled, and this package does not enable that feature. Compact output with
/// sorted object keys matches the legacy `canonicalJson` byte shape for the
/// integer/string/boolean/null/array/object values persisted in Kavrix
/// formats.
///
/// # Errors
/// Returns [`CanonicalJsonError`] when serialization fails.
pub fn canonical_json(value: &Value) -> Result<String, CanonicalJsonError> {
    // `preserve_order` is feature-unified into serde_json elsewhere in the
    // dependency graph, so `Map` iteration order cannot be relied upon. Sort
    // keys explicitly and recursively — this is a hard legacy-compatibility
    // requirement, not a cosmetic one.
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(object) => {
                let mut entries: Vec<(&String, &Value)> = object.iter().collect();
                entries.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
                let mut map = serde_json::Map::new();
                for (key, child) in entries {
                    map.insert(key.clone(), sorted(child));
                }
                Value::Object(map)
            }
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&sorted(value)).map_err(|_| CanonicalJsonError::SerializationFailed)
}

/// Canonical unpadded base64url encoding/decoding failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Base64UrlError {
    /// The value contains characters outside the base64url alphabet or padding.
    #[error("value is not canonical unpadded base64url")]
    Malformed,
    /// The value decodes to a byte length outside the accepted bound.
    #[error("decoded byte length is outside the accepted bound")]
    Length,
}

/// Encodes bytes as canonical unpadded base64url (`[A-Za-z0-9_-]`, no `=`).
#[must_use]
pub fn encode_base64url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Returns true when the string is canonical unpadded base64url.
///
/// Canonical form rejects padding, whitespace, empty strings, non-canonical
/// terminal bits, and lengths congruent to 1 modulo 4, matching the legacy
/// schema refinement `Buffer.from(value, 'base64url').toString('base64url')
/// === value`.
#[must_use]
pub fn is_canonical_base64url(value: &str) -> bool {
    use base64::Engine as _;
    if value.is_empty() || value.len() % 4 == 1 {
        return false;
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return false;
    }
    let Ok(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value) else {
        return false;
    };
    encode_base64url(&decoded) == value
}

/// Decodes canonical unpadded base64url with an exact byte-length requirement.
///
/// # Errors
/// Returns [`Base64UrlError::Malformed`] for non-canonical input and
/// [`Base64UrlError::Length`] when the decoded length differs from
/// `exact_bytes`.
pub fn decode_base64url_exact(value: &str, exact_bytes: usize) -> Result<Vec<u8>, Base64UrlError> {
    let decoded = decode_base64url_bounded(value, exact_bytes)?;
    if decoded.len() != exact_bytes {
        return Err(Base64UrlError::Length);
    }
    Ok(decoded)
}

/// Decodes canonical unpadded base64url with a maximum byte-length bound.
///
/// # Errors
/// Returns [`Base64UrlError::Malformed`] for non-canonical input and
/// [`Base64UrlError::Length`] when the decoded length exceeds
/// `maximum_bytes`.
pub fn decode_base64url_bounded(
    value: &str,
    maximum_bytes: usize,
) -> Result<Vec<u8>, Base64UrlError> {
    use base64::Engine as _;
    if !is_canonical_base64url(value) {
        return Err(Base64UrlError::Malformed);
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| Base64UrlError::Malformed)?;
    if decoded.len() > maximum_bytes {
        return Err(Base64UrlError::Length);
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        canonical_json, decode_base64url_bounded, decode_base64url_exact, encode_base64url,
        is_canonical_base64url,
    };

    #[test]
    fn canonical_json_sorts_keys_and_omits_whitespace() {
        let value = json!({"z": 1, "a": {"b": [1, 2], "a": null}, "m": "x"});
        assert_eq!(
            canonical_json(&value).expect("serialization"),
            r#"{"a":{"a":null,"b":[1,2]},"m":"x","z":1}"#
        );
    }

    #[test]
    fn base64url_roundtrip_is_canonical() {
        let bytes = [0u8, 1, 2, 250, 251, 252, 253, 254, 255];
        let encoded = encode_base64url(&bytes);
        assert!(is_canonical_base64url(&encoded));
        assert_eq!(
            decode_base64url_exact(&encoded, bytes.len()).expect("decode"),
            bytes
        );
    }

    #[test]
    fn base64url_rejects_padding_and_noncanonical_terminal_bits() {
        assert!(!is_canonical_base64url("QQ=="));
        assert!(!is_canonical_base64url(""));
        assert!(!is_canonical_base64url("A"));
        // "QB" decodes to one byte but has non-zero trailing bits; the
        // canonical re-encoding of 0x40 is "QA".
        assert!(!is_canonical_base64url("QB"));
        assert!(is_canonical_base64url("QA"));
    }

    #[test]
    fn decode_bounds_are_enforced() {
        assert!(decode_base64url_exact("QA", 2).is_err());
        assert!(decode_base64url_bounded("QUJD", 2).is_err());
        assert!(decode_base64url_bounded("QUJD", 3).is_ok());
    }
}
