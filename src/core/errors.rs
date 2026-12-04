//! Typed application errors and stable process-error envelopes.

use serde::Serialize;
use thiserror::Error;

use crate::core::types::CommandPath;

fn machine_message(value: &str) -> String {
    use std::fmt::Write as _;

    const MAXIMUM_CHARS: usize = 1024;
    let flattened = value.replace(['\n', '\r'], " ");
    let mut chars = flattened.chars();
    let prefix: String = chars.by_ref().take(MAXIMUM_CHARS).collect();
    let truncated = chars.next().is_some();
    let mut escaped = String::with_capacity(prefix.len());
    for character in prefix.chars() {
        let code = u32::from(character);
        if code < 0x20 || (0x7f..=0x9f).contains(&code) {
            let _ = write!(escaped, "\\u{code:04x}");
        } else {
            escaped.push(character);
        }
    }
    if truncated {
        format!("{escaped}...")
    } else {
        escaped
    }
}

/// Successful completion.
pub const EXIT_OK: u8 = 0;
/// Failure not classified into a narrower stable class.
pub const EXIT_UNCLASSIFIED_FAILURE: u8 = 1;
/// Command-line usage, parse, validation, or invocation-shape failure.
pub const EXIT_USAGE_ERROR: u8 = 2;
/// Authentication failed.
pub const EXIT_AUTHENTICATION_FAILED: u8 = 10;
/// Requested credential or protected object is missing.
pub const EXIT_CREDENTIAL_MISSING: u8 = 11;
/// Authorization denied.
pub const EXIT_AUTHORIZATION_DENIED: u8 = 12;
/// Temporary grant is missing, expired, exhausted, or invalid.
pub const EXIT_GRANT_INVALID: u8 = 13;
/// Non-secret configuration is invalid.
pub const EXIT_INVALID_CONFIGURATION: u8 = 14;
/// Datastore operation failed.
pub const EXIT_DATASTORE_FAILURE: u8 = 15;
/// Authenticity, rollback, or integrity verification failed.
pub const EXIT_SECURITY_INTEGRITY_FAILURE: u8 = 16;
/// Explicit operator confirmation is required.
pub const EXIT_CONFIRMATION_REQUIRED: u8 = 17;
/// A supervised executable failed or could not start.
pub const EXIT_EXECUTION_FAILED: u8 = 18;
/// Additive modern-surface exit code for retryable revision conflicts.
/// Legacy-compatible routes never emit this class; it extends the frozen
/// legacy vocabulary only for the additive organization/notes surface.
pub const EXIT_REVISION_CONFLICT: u8 = 19;

/// Stable machine-readable error code.
///
/// `Unimplemented` is intentionally limited to the Phase 1 foundation. It is
/// a truthful development-preview failure, never a success placeholder, and
/// implemented commands must use one of the legacy-compatible classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    /// Failure not classified into a narrower stable class.
    UnclassifiedFailure,
    /// Usage or parse failure.
    UsageError,
    /// Authentication failed.
    AuthenticationFailed,
    /// Credential or protected object is missing.
    CredentialMissing,
    /// Authorization denied.
    AuthorizationDenied,
    /// Grant invalid.
    GrantInvalid,
    /// Invalid non-secret configuration.
    InvalidConfiguration,
    /// Datastore failure.
    DatastoreFailure,
    /// Integrity failure.
    SecurityIntegrityFailure,
    /// Confirmation required.
    ConfirmationRequired,
    /// Child execution failed.
    ExecutionFailed,
    /// Registered command exists but its feature service is not implemented.
    Unimplemented,
    /// Retryable optimistic-concurrency revision conflict. Additive modern
    /// class outside the frozen legacy vocabulary; emitted only where the
    /// shared engine rejects a mutation because the object changed
    /// concurrently. Automation may retry after re-reading.
    RevisionConflict,
}

impl ErrorCode {
    /// Stable process exit code for this error class.
    #[must_use]
    pub fn exit_code(self) -> u8 {
        match self {
            Self::UnclassifiedFailure | Self::Unimplemented => EXIT_UNCLASSIFIED_FAILURE,
            Self::UsageError => EXIT_USAGE_ERROR,
            Self::AuthenticationFailed => EXIT_AUTHENTICATION_FAILED,
            Self::CredentialMissing => EXIT_CREDENTIAL_MISSING,
            Self::AuthorizationDenied => EXIT_AUTHORIZATION_DENIED,
            Self::GrantInvalid => EXIT_GRANT_INVALID,
            Self::InvalidConfiguration => EXIT_INVALID_CONFIGURATION,
            Self::DatastoreFailure => EXIT_DATASTORE_FAILURE,
            Self::SecurityIntegrityFailure => EXIT_SECURITY_INTEGRITY_FAILURE,
            Self::ConfirmationRequired => EXIT_CONFIRMATION_REQUIRED,
            Self::ExecutionFailed => EXIT_EXECUTION_FAILED,
            Self::RevisionConflict => EXIT_REVISION_CONFLICT,
        }
    }
}

/// Typed application failure. The message is operator-safe and must not
/// contain secret material.
#[derive(Debug, Error)]
#[error("{message}")]
pub struct AppError {
    code: ErrorCode,
    message: String,
    command: Option<CommandPath>,
}

impl AppError {
    /// Creates an error with an explicit stable class.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            command: None,
        }
    }

    /// Creates a usage failure.
    #[must_use]
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::UsageError, message)
    }

    /// Creates an unclassified failure.
    #[must_use]
    pub fn unclassified(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::UnclassifiedFailure, message)
    }

    /// Creates an internal boundary failure. This is not a hidden success and
    /// still exits as an unclassified failure.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::unclassified(message)
    }

    /// Creates the explicit development-preview failure used by registered
    /// commands whose business workflow is not yet implemented.
    #[must_use]
    pub fn unimplemented_command(path: &CommandPath) -> Self {
        let mut error = Self::new(
            ErrorCode::Unimplemented,
            format!(
                "Command '{}' is registered, but its feature service is not implemented in the Phase 1 foundation.",
                path.display_with_program(),
            ),
        );
        error.command = Some(path.clone());
        error
    }

    /// Stable machine-readable class.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// Stable process exit code.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        self.code.exit_code()
    }

    /// Operator-safe error message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Command path associated with this error, when dispatch reached one.
    #[must_use]
    pub fn command(&self) -> Option<&CommandPath> {
        self.command.as_ref()
    }

    /// Builds the stable JSON envelope. Messages are flattened and bounded;
    /// the final JSON writer additionally escapes DEL/C1 controls.
    #[must_use]
    pub fn envelope(&self) -> ErrorEnvelope {
        ErrorEnvelope {
            error: ErrorBody {
                code: self.code,
                exit_code: self.exit_code(),
                message: machine_message(&self.message),
            },
        }
    }
}

/// Stable machine-readable error envelope: `{error:{code,exitCode,message}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ErrorEnvelope {
    /// Error object.
    pub error: ErrorBody,
}

/// Body inside the top-level `error` key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ErrorBody {
    /// Stable machine-readable code.
    pub code: ErrorCode,
    /// Stable process exit code.
    #[serde(rename = "exitCode")]
    pub exit_code: u8,
    /// Bounded single-line operator-safe message.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::{AppError, EXIT_USAGE_ERROR, ErrorCode};
    use crate::core::types::CommandPath;

    #[test]
    fn unimplemented_is_typed_failure_exit_one() {
        let error = AppError::unimplemented_command(&CommandPath::from_segments(["add"]));
        assert_eq!(error.code(), ErrorCode::Unimplemented);
        assert_eq!(error.exit_code(), 1);
        assert!(error.message().contains("not implemented"));
    }

    #[test]
    fn envelope_has_stable_shape() {
        let error = AppError::usage("bad\ninput");
        let envelope = error.envelope();
        assert_eq!(envelope.error.exit_code, EXIT_USAGE_ERROR);
        assert!(!envelope.error.message.contains('\n'));
    }

    #[test]
    fn machine_message_escapes_del_c1_and_c0_controls() {
        let error = AppError::usage("bad\u{7f}\u{85}\u{1b}input");
        let message = error.envelope().error.message;
        assert_eq!(message, "bad\\u007f\\u0085\\u001binput");
        assert!(!message.contains('\u{7f}'));
        assert!(!message.contains('\u{85}'));
        assert!(!message.contains('\u{1b}'));
    }
}
