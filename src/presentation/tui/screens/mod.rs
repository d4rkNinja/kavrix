//! TUI screen vocabulary inherited from the legacy interaction model.

/// Stable screen identifiers for the future migrated TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScreenId {
    /// Orientation and session summary.
    Home,
    /// Datastore profile management.
    Profiles,
    /// Database vault management.
    Vaults,
    /// Credential browsing.
    Credentials,
    /// Session-unlock management.
    Session,
    /// Health and recovery diagnostics.
    Doctor,
    /// Recovery-kit management.
    Recovery,
    /// Scoped execution preview.
    Run,
    /// Policy management.
    Policy,
    /// Agent authorization status.
    Agent,
    /// Structured vault browser.
    Browse,
    /// Interaction help.
    Help,
    /// Component showcase used only for development validation.
    Showcase,
}
