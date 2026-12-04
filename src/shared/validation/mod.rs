//! Shared input validation.

/// Environment variable names are portable POSIX-style names with the legacy 128-character form.
#[must_use]
pub fn validate_environment_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

/// Bare executable names allowed in policy command allowlists.
#[must_use]
pub fn validate_policy_command_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b'+' | b'-'))
}

/// Returns true when text contains no C0, DEL, or C1 terminal controls.
#[must_use]
pub fn is_terminal_safe_text(value: &str) -> bool {
    value.chars().all(|character| {
        let code = u32::from(character);
        code >= 0x20 && !(0x7f..=0x9f).contains(&code)
    })
}

/// Maximum database/vault revision accepted by the legacy numeric schema
/// (`Number.MAX_SAFE_INTEGER`).
pub const MAX_LEGACY_SAFE_REVISION: u64 = 9_007_199_254_740_991;

/// Legacy opaque identifier shape: 1-128 characters, ASCII alphanumeric first,
/// then ASCII alphanumeric or `.`/`_`/`~`/`-`.
#[must_use]
pub fn is_legacy_opaque_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b'~' | b'-'))
}

/// Legacy database/vault AAD strings are printable non-space ASCII.
#[must_use]
pub fn is_legacy_aad_ascii(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::{validate_environment_name, validate_policy_command_name};

    #[test]
    fn validates_environment_names() {
        assert!(validate_environment_name("APP_TOKEN"));
        assert!(!validate_environment_name("1APP"));
    }

    #[test]
    fn rejects_paths_as_command_names() {
        assert!(validate_policy_command_name("cargo"));
        assert!(!validate_policy_command_name("bin/cargo"));
    }
}
