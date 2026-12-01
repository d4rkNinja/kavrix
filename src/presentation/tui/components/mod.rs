//! TUI component interaction contracts.

/// Whether a component can mutate protected state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentAuthority {
    /// Read-only display component.
    Display,
    /// Interactive component that may request an application action through a host port.
    ActionRequesting,
}

/// Explicit confirmation phase required before sensitive activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmationPhase {
    /// No confirmation has been requested.
    NotRequested,
    /// The operator is being shown the exact consequence and must explicitly approve.
    AwaitingApproval,
    /// The operator explicitly approved this exact action instance.
    Approved,
}
