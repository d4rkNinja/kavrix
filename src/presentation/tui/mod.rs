//! Terminal UI boundary types.
//!
//! The TUI is deliberately not redesigned or implemented in Phase 1. These
//! types define the seam through which a future implementation will consume
//! application use cases.

pub mod components;
pub mod screens;
pub mod theme;

/// Lifecycle state for the future TUI host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiLifecycle {
    /// The TUI host has not been migrated and must not be presented as operational.
    NotMigrated,
}
