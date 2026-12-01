//! Shared formatting helpers.

/// Truncates text to a maximum number of Unicode scalar values and appends an ellipsis when truncated.
#[must_use]
pub fn truncate_chars(value: &str, maximum: usize) -> String {
    let mut chars = value.chars();
    let prefix: String = chars.by_ref().take(maximum).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

/// Converts operator-safe text into one bounded machine-message line.
#[must_use]
pub fn machine_message(value: &str) -> String {
    const MAXIMUM_CHARS: usize = 1024;
    let flattened = value.replace(['\n', '\r'], " ");
    truncate_chars(&flattened, MAXIMUM_CHARS)
}
