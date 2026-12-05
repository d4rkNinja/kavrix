//! Business-independent text sanitization helpers.

/// Replaces terminal control characters with escaped forms.
///
/// C0 controls other than newline, DEL, and C1 controls are never emitted
/// directly. This prevents command names, paths, labels, and errors from
/// smuggling terminal control sequences into human output.
#[must_use]
pub fn sanitize_control_text(value: &str) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        let code = u32::from(character);
        if code < 0x20 && character != '\n' || (0x7f..=0x9f).contains(&code) {
            let _ = write!(output, "\\u{code:04x}");
        } else {
            output.push(character);
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::sanitize_control_text;

    #[test]
    fn sanitizes_control_sequences() {
        assert_eq!(
            sanitize_control_text("a\u{1b}\u{7f}\u{9b}"),
            "a\\u001b\\u007f\\u009b"
        );
    }

    #[test]
    fn preserves_newline_and_printable_text() {
        assert_eq!(sanitize_control_text("ok\nnext"), "ok\nnext");
    }
}
