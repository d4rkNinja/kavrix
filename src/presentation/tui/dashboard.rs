//! Dashboard presentation state for the Credentials and Projects workspaces.
//!
//! The aggregation itself lives in `modules::activity::analytics` and is
//! reached through `UsageService`. This module only remembers the loaded,
//! secret-free dashboard contracts, the honest load error, and the scroll
//! position: it never recounts records and never derives a metric of its own.

use ratatui::crossterm::event::{KeyCode, KeyEvent};

use crate::modules::activity::AnalyticsRequest;
use crate::modules::activity::analytics::{CredentialsDashboard, ProjectsDashboard};
use crate::modules::credential::domain::CredentialError;

use super::app::OrgServices;
use super::state::{AppState, Mode, View, Workspace};

/// The dashboard view that belongs to the active top-level workspace.
#[must_use]
pub(crate) fn default_view(state: &AppState) -> View {
    match state.workspace() {
        Workspace::Projects => View::ProjectsDashboard,
        Workspace::Credentials => View::CredentialsDashboard,
    }
}

/// A dashboard load failure kept for the surface to render verbatim.
///
/// Messages are value-free: they name the failure class and never include
/// vault content, identifiers, or secret material.
#[derive(Debug, Clone)]
pub(crate) struct DashboardError {
    /// Operator-facing, already value-free explanation.
    pub(crate) message: String,
    /// Whether the failure is a locked vault, which has a distinct remedy.
    pub(crate) locked: bool,
}

impl DashboardError {
    /// Projects one service error into an honest dashboard message.
    #[must_use]
    pub(crate) fn from_error(error: &CredentialError) -> Self {
        if matches!(error, CredentialError::Locked) {
            Self {
                message: "The vault is locked; no dashboard data can be read.".to_owned(),
                locked: true,
            }
        } else {
            Self {
                message: format!("The dashboard could not be loaded: {error}."),
                locked: false,
            }
        }
    }
}

/// Dashboard presentation state shared by both workspaces. Credential and
/// project data are kept separately so switching dashboards never shows one
/// workspace's numbers under the other's title.
#[derive(Debug, Default)]
pub(crate) struct Dashboard {
    /// Last successfully loaded credentials dashboard.
    pub(crate) credentials: Option<CredentialsDashboard>,
    /// Last successfully loaded projects dashboard.
    pub(crate) projects: Option<ProjectsDashboard>,
    /// Load failure for the active dashboard, if any.
    pub(crate) error: Option<DashboardError>,
    /// First visible document row.
    pub(crate) scroll: usize,
    /// Whether the view follows the end of the document (the `G` key).
    pub(crate) follow_end: bool,
}

impl Dashboard {
    /// Drops loaded data and any previous error before a refresh, so stale
    /// numbers are never presented as the result of the new read.
    fn reset(&mut self) {
        self.credentials = None;
        self.projects = None;
        self.error = None;
        self.scroll = 0;
        self.follow_end = false;
    }

    /// Moves the document window by `delta` rows.
    pub(crate) fn scroll_by(&mut self, delta: isize) {
        self.follow_end = false;
        self.scroll = if delta.is_negative() {
            self.scroll.saturating_sub(delta.unsigned_abs())
        } else {
            self.scroll.saturating_add(delta.unsigned_abs())
        };
    }

    /// Returns to the top of the document.
    pub(crate) fn scroll_home(&mut self) {
        self.scroll = 0;
        self.follow_end = false;
    }

    /// Follows the last page of the document.
    pub(crate) fn scroll_end(&mut self) {
        self.follow_end = true;
    }
}

/// Reloads the dashboard matching the active view through the shared
/// analytics service.
pub(crate) fn refresh(org: &OrgServices, state: &mut AppState) {
    let request = AnalyticsRequest::default();
    state.dashboard.reset();
    match state.org.view {
        View::CredentialsDashboard => match org.usage.credentials_dashboard(None, &request) {
            Ok(dashboard) => state.dashboard.credentials = Some(dashboard),
            Err(error) => state.dashboard.error = Some(DashboardError::from_error(&error)),
        },
        View::ProjectsDashboard => match org.usage.projects_dashboard(None, &request) {
            Ok(dashboard) => state.dashboard.projects = Some(dashboard),
            Err(error) => state.dashboard.error = Some(DashboardError::from_error(&error)),
        },
        _ => {}
    }
}

/// Dashboard key handling: bounded scrolling, explicit refresh, and a return
/// path to the owning workspace. Loading is never implicit on navigation.
pub(crate) fn handle_key(org: &OrgServices, state: &mut AppState, key: KeyEvent) {
    match key.code {
        KeyCode::Esc => {
            let back = if state.org.view == View::ProjectsDashboard {
                View::Projects
            } else {
                View::Credentials
            };
            super::app::switch_workspace(org, state, back);
        }
        KeyCode::Char('q') => state.quit = true,
        KeyCode::Char('L') => state.lock_requested = true,
        KeyCode::Char('?') => state.mode = Mode::Help,
        KeyCode::Char('R') => {
            refresh(org, state);
            state.set_status("Dashboard refreshed.", false);
        }
        KeyCode::Tab | KeyCode::BackTab => {
            let target = if state.org.view == View::ProjectsDashboard {
                View::CredentialsDashboard
            } else {
                View::ProjectsDashboard
            };
            super::app::switch_workspace(org, state, target);
        }
        KeyCode::Char('j') | KeyCode::Down => state.dashboard.scroll_by(1),
        KeyCode::Char('k') | KeyCode::Up => state.dashboard.scroll_by(-1),
        KeyCode::PageDown => state.dashboard.scroll_by(10),
        KeyCode::PageUp => state.dashboard.scroll_by(-10),
        KeyCode::Char('g') | KeyCode::Home => state.dashboard.scroll_home(),
        KeyCode::Char('G') | KeyCode::End => state.dashboard.scroll_end(),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{DashboardError, default_view};
    use crate::modules::credential::domain::CredentialError;
    use crate::presentation::tui::state::{AppState, View, Workspace};

    #[test]
    fn each_dashboard_belongs_to_its_workspace() {
        let mut state = AppState::new(None);
        state.org.view = View::CredentialsDashboard;
        assert_eq!(state.workspace(), Workspace::Credentials);
        assert_eq!(default_view(&state), View::CredentialsDashboard);
        assert!(state.org.view.in_credentials_workspace());

        state.org.view = View::ProjectsDashboard;
        assert_eq!(state.workspace(), Workspace::Projects);
        assert_eq!(default_view(&state), View::ProjectsDashboard);
        assert!(!state.org.view.in_credentials_workspace());
    }

    #[test]
    fn locked_error_names_the_remedy_distinctly() {
        let locked = DashboardError::from_error(&CredentialError::Locked);
        assert!(locked.locked);
        assert!(locked.message.contains("locked"));
        let other = DashboardError::from_error(&CredentialError::Storage);
        assert!(!other.locked);
        assert!(other.message.contains("could not be loaded"));
    }

    #[test]
    fn scrolling_leaves_end_follow_and_never_underflows() {
        let mut state = AppState::new(None);
        state.dashboard.scroll_end();
        assert!(state.dashboard.follow_end);
        state.dashboard.scroll_by(-3);
        assert!(!state.dashboard.follow_end);
        assert_eq!(state.dashboard.scroll, 0);
        state.dashboard.scroll_by(5);
        assert_eq!(state.dashboard.scroll, 5);
        state.dashboard.scroll_home();
        assert_eq!(state.dashboard.scroll, 0);
    }
}
