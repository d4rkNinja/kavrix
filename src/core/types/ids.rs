//! Strongly validated opaque identifier newtypes.

use std::fmt;

/// Structural identifier validation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidOpaqueId {
    /// Empty identifier.
    #[error("identifier is empty")]
    Empty,
    /// Identifier exceeds 128 characters.
    #[error("identifier exceeds 128 characters")]
    TooLong,
    /// Initial character is not ASCII alphanumeric.
    #[error("identifier must start with an ASCII alphanumeric character")]
    InvalidInitial,
    /// Later character is outside `[A-Za-z0-9._~-]`.
    #[error("identifier contains a character outside [A-Za-z0-9._~-]")]
    InvalidCharacter,
}

fn validate(value: &str) -> Result<(), InvalidOpaqueId> {
    if value.is_empty() {
        return Err(InvalidOpaqueId::Empty);
    }
    if value.len() > 128 {
        return Err(InvalidOpaqueId::TooLong);
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(InvalidOpaqueId::InvalidInitial);
    }
    if bytes[1..]
        .iter()
        .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b'~' | b'-')))
    {
        return Err(InvalidOpaqueId::InvalidCharacter);
    }
    Ok(())
}

macro_rules! opaque_id {
    ($name:ident) => {
        /// Validated opaque identifier.
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// Validates and constructs the identifier.
            ///
            /// # Errors
            /// Returns the first structural validation failure.
            pub fn new(value: impl Into<String>) -> Result<Self, InvalidOpaqueId> {
                let value = value.into();
                validate(&value)?;
                Ok(Self(value))
            }

            /// Validated identifier text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{}({:?})", stringify!($name), self.0)
            }
        }
    };
}

opaque_id!(VaultId);
opaque_id!(DatabaseId);
opaque_id!(ProfileId);
opaque_id!(PolicyId);
opaque_id!(GrantId);
opaque_id!(ItemId);

#[cfg(test)]
mod tests {
    use super::VaultId;

    #[test]
    fn accepts_legacy_identifier_alphabet() {
        assert!(VaultId::new("vault_a.b~c-1").is_ok());
    }

    #[test]
    fn rejects_whitespace_and_empty() {
        assert!(VaultId::new("").is_err());
        assert!(VaultId::new("vault a").is_err());
    }
}
