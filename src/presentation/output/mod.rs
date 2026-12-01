//! Command output model and re-exported machine-error envelope types.

use serde::Serialize;

pub use crate::core::errors::{ErrorBody, ErrorEnvelope};

/// Output produced by an implemented command.
#[derive(Debug, Clone, PartialEq)]
pub enum CommandOutput {
    /// No output; the child process owns the terminal or the command is intentionally quiet.
    Silent,
    /// Human-readable output, sanitized at the terminal boundary.
    Text(String),
    /// Machine-readable JSON output.
    Json(serde_json::Value),
}

/// Minimal serializable success acknowledgement for future command adapters.
#[derive(Debug, Serialize)]
pub struct Acknowledgement {
    /// Whether the operation completed successfully.
    pub ok: bool,
}
