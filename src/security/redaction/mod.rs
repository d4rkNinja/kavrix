//! Redaction and audit-preview helpers.

/// Fixed mask for sensitive values in human output.
pub const SECRET_MASK: &str = "[REDACTED]";

/// Invocation-wide redaction posture.
///
/// The only production default is masking. A per-operation explicit reveal may
/// temporarily bypass this policy inside the implementing service, but the
/// shared context must never become a global reveal switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RedactionPolicy {
    /// Sensitive values render as [`SECRET_MASK`] unless an operation-specific
    /// authorized reveal is explicitly requested and permitted.
    #[default]
    MaskedByDefault,
}

impl RedactionPolicy {
    /// Redacts a sensitive display value. The input is intentionally not read
    /// or copied into the result.
    #[must_use]
    pub fn mask(self) -> &'static str {
        match self {
            Self::MaskedByDefault => SECRET_MASK,
        }
    }
}

impl crate::core::context::RedactionBoundary for RedactionPolicy {
    fn secret_mask(&self) -> &'static str {
        self.mask()
    }
}

/// Produces the legacy-style bounded argv preview used in audit metadata.
#[must_use]
pub fn bounded_argv_preview(
    argv: &[String],
    maximum_entries: usize,
    maximum_chars: usize,
) -> Vec<String> {
    argv.iter()
        .take(maximum_entries)
        .map(|argument| {
            let sanitized: String = argument
                .chars()
                .map(|character| {
                    if character.is_control() {
                        '?'
                    } else {
                        character
                    }
                })
                .take(maximum_chars)
                .collect();
            if argument.chars().count() > maximum_chars {
                format!("{sanitized}...")
            } else {
                sanitized
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{RedactionPolicy, SECRET_MASK, bounded_argv_preview};

    #[test]
    fn default_policy_masks() {
        assert_eq!(RedactionPolicy::default().mask(), SECRET_MASK);
    }

    #[test]
    fn argv_preview_is_bounded_and_control_safe() {
        let preview = bounded_argv_preview(&["abcdef\u{1b}".to_owned()], 1, 3);
        assert_eq!(preview, ["abc..."]);
    }
}
