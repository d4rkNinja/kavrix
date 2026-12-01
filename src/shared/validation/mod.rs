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
