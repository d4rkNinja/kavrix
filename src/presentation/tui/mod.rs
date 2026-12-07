//! Terminal UI boundary for the Ratatui credential manager.
//!
//! The TUI is a thin interface adapter over the shared `CredentialService`;
//! all validation, authorization, and persistence rules remain in the service.

pub mod app;
pub mod components;
pub mod dashboard;
pub mod keymap;
pub mod note_editor;
pub mod projects;
pub mod screens;
pub mod state;
pub mod theme;
pub mod transition;
pub mod usage;

use crate::core::errors::AppError;
use crate::modules::credential::service::CredentialService;

use theme::ThemeId;

/// Presentation options resolved from the `kavrix tui` flags.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TuiOptions {
    /// Resolved color theme.
    pub(crate) theme: ThemeId,
    /// Force printable ASCII borders and glyphs.
    pub(crate) ascii: bool,
    /// Whether ANSI color is permitted.
    pub(crate) color: bool,
}

/// Runs the credential manager over an already-unlocked service.
///
/// Returns `Locked` when the operator or idle timeout requested a lock so the
/// caller can lock the service and exit without printing secrets.
pub(crate) fn run(
    service: &CredentialService,
    org: &app::OrgServices,
    options: TuiOptions,
) -> Result<app::ExitReason, AppError> {
    app::run(service, org, options)
}
