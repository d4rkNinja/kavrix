//! Identifier generation boundary.

/// Generates an opaque random identifier using an injected random byte source.
#[must_use]
pub fn identifier_from_bytes(prefix: &str, bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(prefix.len() + bytes.len() * 2);
    encoded.push_str(prefix);
    for byte in bytes {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}
