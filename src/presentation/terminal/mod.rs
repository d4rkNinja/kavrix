//! Terminal safety and capability primitives.

pub use crate::shared::text::sanitize_control_text;

/// Terminal color policy for machine-safe output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorPolicy {
    /// Color may be used because output is interactive and not disabled.
    Enabled,
    /// Color is disabled for non-interactive, dumb, or explicitly configured output.
    Disabled,
}

impl ColorPolicy {
    /// Computes the policy from explicit process inputs.
    #[must_use]
    pub fn detect(is_tty: bool, no_color: bool, term_dumb: bool) -> Self {
        if is_tty && !no_color && !term_dumb {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ColorPolicy, sanitize_control_text};

    #[test]
    fn sanitizes_control_sequences() {
        assert_eq!(
            sanitize_control_text("a\u{1b}\u{7f}\u{9b}"),
            "a\\u001b\\u007f\\u009b"
        );
    }

    #[test]
    fn disables_color_non_interactively() {
        assert_eq!(
            ColorPolicy::detect(false, false, false),
            ColorPolicy::Disabled
        );
    }
}
