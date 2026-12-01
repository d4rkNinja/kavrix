//! Closed authorization decision vocabulary.

/// Stable authorization outcomes retained from the legacy contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationOutcome {
    /// Operation is allowed.
    Allow,
    /// Operator confirmation is required before continuing.
    Confirm,
    /// Operation is denied and must fail closed.
    Deny,
}

/// Stable machine-readable denial/allow reason vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationReason {
    /// No policy applies.
    NoApplicablePolicy,
    /// A policy allowed the operation.
    PolicyAllowed,
    /// A grant allowed the operation.
    GrantAllowed,
    /// Confirmation is required.
    ConfirmationRequired,
    /// A policy denied the operation.
    PolicyDenied,
    /// The command is outside an allowlist.
    CommandNotAllowed,
    /// Exact argv did not match an authorized operation.
    OperationNotAllowed,
    /// Executable hash did not match a pin.
    HashMismatch,
    /// The grant is revoked.
    Revoked,
    /// The grant is expired.
    Expired,
    /// The grant use count is exhausted.
    Exhausted,
    /// The request is malformed.
    InvalidRequest,
}
