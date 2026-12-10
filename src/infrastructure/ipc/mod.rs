//! Local inter-process communication contracts for agent brokers.
//!
//! IPC messages are framed and bounded. Secret values never travel as command
//! line arguments; broker responses that carry secrets must use explicit
//! protected byte ownership and exact authorization context.

pub mod credential;
pub mod key;
pub mod organization;
pub mod project;
pub mod security;
pub mod storage;
pub mod tauri;
pub mod updater;

#[cfg(test)]
mod probe_tests;

use crate::infrastructure::InfrastructureError;

/// Local IPC endpoint identity. Platform-specific paths or names stay inside
/// future adapters and are validated for ownership before use.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IpcEndpoint(String);

impl IpcEndpoint {
    /// Creates a non-secret endpoint label.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Endpoint label.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Bounded broker frame metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameLimits {
    maximum_bytes: usize,
}

impl FrameLimits {
    /// Conservative default frame bound for broker control messages.
    pub const DEFAULT_MAXIMUM_BYTES: usize = 64 * 1024;

    /// Creates frame limits.
    #[must_use]
    pub fn new(maximum_bytes: usize) -> Self {
        Self { maximum_bytes }
    }

    /// Maximum encoded frame size.
    #[must_use]
    pub fn maximum_bytes(self) -> usize {
        self.maximum_bytes
    }
}

/// Direction-independent framed IPC boundary.
pub trait IpcChannel: Send + Sync {
    /// Sends one bounded encoded frame.
    ///
    /// # Errors
    /// Returns an infrastructure error when bounded frame transmission fails.
    fn send_frame(&self, frame: &[u8], limits: FrameLimits) -> Result<(), InfrastructureError>;

    /// Receives one bounded encoded frame.
    ///
    /// # Errors
    /// Returns an infrastructure error when bounded frame reception fails.
    fn receive_frame(&self, limits: FrameLimits) -> Result<Vec<u8>, InfrastructureError>;
}
