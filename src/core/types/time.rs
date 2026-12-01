//! Fundamental time primitives used by lifecycle and audit boundaries.

use std::time::{SystemTime, UNIX_EPOCH};

/// Supplies the current time without coupling business logic to the operating system.
pub trait Clock: Send + Sync {
    /// Current system time.
    fn now(&self) -> SystemTime;
}

/// Production clock backed by [`SystemTime::now`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// Immutable timestamp value used in lifecycle, audit, and expiration metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(SystemTime);

impl Timestamp {
    /// Creates a timestamp from a system time.
    #[must_use]
    pub const fn new(value: SystemTime) -> Self {
        Self(value)
    }

    /// Borrows the underlying system time.
    #[must_use]
    pub const fn system_time(self) -> SystemTime {
        self.0
    }

    /// Unix epoch milliseconds when representable. Times before the epoch are
    /// clamped to zero because persisted Kavrix metadata is epoch-relative.
    #[must_use]
    pub fn unix_millis(self) -> u64 {
        self.0.duration_since(UNIX_EPOCH).map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
    }
}

/// Unix epoch milliseconds used as an unambiguous persistence-independent instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixMillis(i64);

impl UnixMillis {
    /// Constructs from epoch milliseconds.
    #[must_use]
    pub const fn new(value: i64) -> Self {
        Self(value)
    }

    /// Epoch milliseconds.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{Clock, SystemClock, Timestamp};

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
