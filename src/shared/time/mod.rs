//! Shared time parsing and arithmetic helpers.
//!
//! Fundamental clock and timestamp types live in `core` so lifecycle types do
//! not depend outward on shared utilities.

pub use crate::core::types::time::{Clock, SystemClock, Timestamp};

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
