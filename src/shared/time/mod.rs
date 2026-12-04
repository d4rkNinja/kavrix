//! Shared time parsing and arithmetic helpers.
//!
//! Fundamental clock and timestamp types live in `core` so lifecycle types do
//! not depend outward on shared utilities.

pub use crate::core::types::time::{Clock, SystemClock, Timestamp};

/// Exact character length of the canonical persisted timestamp format.
pub const CANONICAL_TIMESTAMP_CHARS: usize = 24;

const CANONICAL_DIGIT_POSITIONS: [usize; 17] =
    [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18, 20, 21, 22];

/// Formats a system time as the canonical persisted timestamp
/// `YYYY-MM-DDTHH:MM:SS.sssZ` (exactly 24 ASCII characters, millisecond
/// precision, UTC). This is the legacy `timestampSchema` wire shape used in
/// every persisted document.
///
/// Returns `None` for times that cannot be represented in the proleptic
/// Gregorian calendar range supported by the `time` crate.
#[must_use]
pub fn format_canonical_timestamp(value: std::time::SystemTime) -> Option<String> {
    let elapsed = value.duration_since(std::time::UNIX_EPOCH).ok()?;
    let unix_seconds = elapsed.as_secs();
    let millis = i64::from(elapsed.subsec_millis());
    let seconds = i64::try_from(unix_seconds).ok()?;
    let datetime = time::OffsetDateTime::from_unix_timestamp(seconds).ok()?;
    let formatted = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        datetime.year(),
        u8::from(datetime.month()),
        datetime.day(),
        datetime.hour(),
        datetime.minute(),
        datetime.second(),
        millis,
    );
    (formatted.len() == CANONICAL_TIMESTAMP_CHARS).then_some(formatted)
}

/// Returns true when the value matches the canonical persisted timestamp
/// shape exactly: 24 characters, fixed punctuation, ASCII digits.
#[must_use]
pub fn is_canonical_timestamp(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != CANONICAL_TIMESTAMP_CHARS {
        return false;
    }
    for position in CANONICAL_DIGIT_POSITIONS {
        if !bytes[position].is_ascii_digit() {
            return false;
        }
    }
    bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b'.'
        && bytes[23] == b'Z'
}

/// Parses the legacy duration syntax `<positive integer><s|m|h|d>`, limited to 30 days.
#[must_use]
pub fn parse_legacy_duration_millis(value: &str) -> Option<u64> {
    if value.len() < 2 {
        return None;
    }
    let (digits, unit) = value.split_at(value.len() - 1);
    if digits.is_empty()
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
        || digits.starts_with('0')
    {
        return None;
    }
    let amount = digits.parse::<u64>().ok()?;
    if amount > 9_999_999 {
        return None;
    }
    let multiplier = match unit {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    let millis = amount.checked_mul(multiplier)?;
    (millis <= 30_u64 * 86_400_000).then_some(millis)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{Clock, SystemClock, Timestamp, parse_legacy_duration_millis};

    #[test]
    fn parses_legacy_duration() {
        assert_eq!(parse_legacy_duration_millis("30m"), Some(1_800_000));
        assert_eq!(parse_legacy_duration_millis("31d"), None);
    }

    #[test]
    fn timestamp_exposes_epoch_millis() {
        let timestamp = Timestamp::new(UNIX_EPOCH + Duration::from_millis(42));
        assert_eq!(timestamp.unix_millis(), 42);
    }

    #[test]
    fn system_clock_is_constructible() {
        assert!(SystemClock.now().elapsed().is_ok());
    }
}
