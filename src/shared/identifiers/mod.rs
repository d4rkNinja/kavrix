//! Identifier generation boundary.

use std::fmt::Write as _;

/// Generates an opaque random identifier using an injected random byte source.
#[must_use]
pub fn identifier_from_bytes(prefix: &str, bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(prefix.len() + bytes.len() * 2);
    encoded.push_str(prefix);
    for byte in bytes {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

/// Formats 16 random bytes as a lowercase RFC 4122 version-4 UUID text value
/// and returns it with the given legacy identifier prefix (for example
/// `db_`, `slot_`, or `vault_`).
///
/// The version and variant bits are set inside this function; callers supply
/// raw OS randomness only. The result matches the legacy
/// `<prefix>${randomUUID()}` identifier shape and the opaque-identifier
/// alphabet.
#[must_use]
pub fn prefixed_uuid4_from_bytes(prefix: &str, bytes: &[u8; 16]) -> String {
    let mut uuid = *bytes;
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    let mut encoded = String::with_capacity(prefix.len() + 36);
    encoded.push_str(prefix);
    for (index, byte) in uuid.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            encoded.push('-');
        }
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::prefixed_uuid4_from_bytes;

    #[test]
    fn uuid4_shape_matches_legacy_identifiers() {
        let bytes = [0x42u8; 16];
        let id = prefixed_uuid4_from_bytes("db_", &bytes);
        assert_eq!(id.len(), 3 + 36);
        assert!(id.starts_with("db_"));
        let uuid = &id[3..];
        assert_eq!(uuid.chars().filter(|c| *c == '-').count(), 4);
        assert_eq!(uuid.as_bytes()[14], b'4');
        assert!(matches!(uuid.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
        assert!(
            uuid.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase() || c == '-')
        );
    }
}
