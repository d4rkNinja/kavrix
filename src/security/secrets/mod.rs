//! Secret ownership types.

use zeroize::{Zeroize, Zeroizing};

use crate::security::redaction::SECRET_MASK;

/// Owned zeroizing secret text.
///
/// `Debug` is deliberately redacted. Use `expose_secret` only at a controlled
/// trust boundary; do not pass the exposed value to logs, errors, process
/// arguments, or terminal output.
pub struct SecretString {
    inner: Zeroizing<String>,
}

impl SecretString {
    /// Takes ownership of secret text.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: Zeroizing::new(value.into()),
        }
    }

    /// Exposes secret text for a controlled operation.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    /// Returns whether the secret is empty without exposing it.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Creates an explicit independently zeroized copy. This exists only for
    /// controlled trust-boundary adaptations that must borrow the original
    /// while validating through an owning request type; prefer moving secrets
    /// instead of cloning them.
    #[must_use]
    pub fn clone_secret(&self) -> Self {
        Self::new(self.expose_secret().to_owned())
    }
}

impl Zeroize for SecretString {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "SecretString({SECRET_MASK})")
    }
}

/// Owned zeroizing secret bytes.
///
/// This is the common container for passphrase frames, derived key inputs, and
/// other variable-length secret material. It deliberately implements neither
/// `Clone` nor `Display`; copies must be explicit and auditable.
pub struct SecretBytes {
    inner: Zeroizing<Vec<u8>>,
}

impl SecretBytes {
    /// Adopts a byte buffer without creating another copy.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            inner: Zeroizing::new(bytes),
        }
    }

    /// Copies a slice into an owned zeroizing buffer. The caller remains
    /// responsible for erasing the source allocation when appropriate.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self::new(bytes.to_vec())
    }

    /// Exposes secret bytes at a controlled cryptographic or process-injection boundary.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.inner
    }

    /// Byte length. Length can itself be sensitive for passphrases and must
    /// not be rendered in ordinary diagnostics.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether the buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Creates an explicit independently zeroized copy.
    #[must_use]
    pub fn clone_secret(&self) -> Self {
        Self::from_slice(self.expose_secret())
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "SecretBytes({SECRET_MASK})")
    }
}

/// Compares two byte slices without short-circuiting on their content.
///
/// This is best-effort constant-time with respect to byte content. Execution
/// time still depends on public input lengths; use it for fixed-length keys,
/// tags, and digest comparisons or for direct passphrase confirmation where a
/// length difference is already non-secret inside the process boundary.
#[must_use]
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let max_len = left.len().max(right.len());
    let mut difference = left.len() ^ right.len();
    for index in 0..max_len {
        let left_byte = left.get(index).copied().unwrap_or(0);
        let right_byte = right.get(index).copied().unwrap_or(0);
        difference |= usize::from(left_byte ^ right_byte);
    }
    difference == 0
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.expose_secret(), other.expose_secret())
    }
}

impl Eq for SecretBytes {}

#[cfg(test)]
mod tests {
    use zeroize::Zeroize;

    use super::{SecretBytes, SecretString, constant_time_eq};

    #[test]
    fn debug_never_contains_secret_text() {
        let text = SecretString::new("hunter2");
        let bytes = SecretBytes::from_slice(b"hunter2");
        assert!(!format!("{text:?}").contains("hunter2"));
        assert!(!format!("{bytes:?}").contains("hunter2"));
    }

    #[test]
    fn explicit_zeroize_erases_bytes() {
        let mut secret = SecretBytes::from_slice(b"ephemeral");
        secret.zeroize();
        assert!(secret.expose_secret().iter().all(|byte| *byte == 0));
    }

    #[test]
    fn constant_time_eq_detects_content_and_length_mismatch() {
        assert!(constant_time_eq(b"same", b"same"));
        assert!(!constant_time_eq(b"same", b"sami"));
        assert!(!constant_time_eq(b"same", b"same-longer"));
    }

    #[test]
    fn secret_byte_equality_does_not_short_circuit_semantically() {
        assert_eq!(SecretBytes::from_slice(b"a"), SecretBytes::from_slice(b"a"));
        assert_ne!(
            SecretBytes::from_slice(b"a"),
            SecretBytes::from_slice(b"ab")
        );
    }
}
