//! Deterministic serialization helpers.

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
/// enabled, and this package does not enable that feature. This helper is the
/// single seam through which persisted canonical JSON must pass; byte-exact
/// legacy compatibility fixtures are required before migrating encrypted
/// formats.
/// # Errors
/// Returns [`CanonicalJsonError`] when serialization fails.
pub fn canonical_json(value: &Value) -> Result<String, CanonicalJsonError> {
    serde_json::to_string(value).map_err(|_| CanonicalJsonError::SerializationFailed)
}
