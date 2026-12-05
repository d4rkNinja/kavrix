//! Usage and execution observability view.
//!
//! Presentation-only projection of `UsageService` results. Secret-free
//! metadata is mapped into interface-owned rows so nothing here depends on
//! service-internal types or duplicates retention/filtering rules.

use ratatui::crossterm::event::{KeyCode, KeyEvent};

use crate::modules::activity::UsageListRequest;
use crate::modules::activity::model::terminal_execution_status;

use super::app::OrgServices;
use super::state::{AppState, Mode, PickerPurpose, View};

/// Number of usage rows requested per page.
const PAGE_LIMIT: usize = 100;

/// Active sub-list of the usage view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PanelTab {
    /// Execution records, newest first.
    #[default]
    Executions,
    /// Individual usage events, newest first.
    Events,
    /// Executions that have not reached a terminal status.
    Active,
}

impl PanelTab {
    fn next(self) -> Self {
        match self {
            Self::Executions => Self::Events,
            Self::Events => Self::Active,
            Self::Active => Self::Executions,
        }
    }

    fn previous(self) -> Self {
        match self {
            Self::Executions => Self::Active,
            Self::Events => Self::Executions,
            Self::Active => Self::Events,
        }
    }

    /// Human label for the tab strip.
    #[must_use]
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Executions => "Executions",
            Self::Events => "Events",
            Self::Active => "Active",
        }
    }
}

/// One execution row projected into interface-owned, non-secret text.
#[derive(Debug, Clone)]
pub(crate) struct ExecutionRow {
    pub(crate) id: String,
    pub(crate) project: String,
    pub(crate) environments: String,
    pub(crate) executable: String,
    pub(crate) status: String,
    pub(crate) requested_at: String,
    pub(crate) duration: String,
    pub(crate) exit: String,
}

/// One usage event projected into interface-owned text.
#[derive(Debug, Clone)]
pub(crate) struct EventRow {
    pub(crate) id: String,
    pub(crate) event_type: String,
    pub(crate) status: String,
    pub(crate) timestamp: String,
    pub(crate) execution: String,
    pub(crate) project: String,
}

/// Rendered detail pane content.
#[derive(Debug, Clone)]
pub(crate) struct DetailView {
    pub(crate) title: String,
    pub(crate) lines: Vec<String>,
}

/// Usage view presentation state shared by both top-level modes.
#[derive(Debug, Default)]
pub(crate) struct Panel {
    pub(crate) tab: PanelTab,
    pub(crate) executions: Vec<ExecutionRow>,
    pub(crate) active: Vec<ExecutionRow>,
    pub(crate) events: Vec<EventRow>,
    pub(crate) selected: usize,
    pub(crate) detail: Option<DetailView>,
    pub(crate) detail_scroll: usize,
    pub(crate) project_filter: Option<(String, String)>,
    pub(crate) environment_filter: Option<(String, String)>,
    pub(crate) status_filter: Option<String>,
    pub(crate) stats_line: String,
    pub(crate) next_cursor: Option<String>,
    /// View to restore when the usage view closes.
    pub(crate) return_view: View,
}

impl Panel {
    /// Rows of the active tab.
    #[must_use]
    pub(crate) fn rows(&self) -> &[ExecutionRow] {
        match self.tab {
            PanelTab::Executions => &self.executions,
            PanelTab::Active => &self.active,
            PanelTab::Events => &[],
        }
    }

    /// Number of selectable rows in the active tab.
    #[must_use]
    pub(crate) fn visible_len(&self) -> usize {
        match self.tab {
            PanelTab::Events => self.events.len(),
            PanelTab::Executions | PanelTab::Active => self.rows().len(),
        }
    }

    /// Filters rendered as one bounded line.
    #[must_use]
    pub(crate) fn filter_line(&self) -> String {
        let project = self
            .project_filter
            .as_ref()
            .map_or("<all projects>", |(_, label)| label.as_str());
        let environment = self
            .environment_filter
            .as_ref()
            .map_or("<all environments>", |(_, label)| label.as_str());
        let status = self.status_filter.as_deref().unwrap_or("<all statuses>");
        format!("project: {project} · env: {environment} · status: {status}")
    }

    fn clamp_selection(&mut self) {
        let length = self.visible_len();
        self.selected = if length == 0 {
            0
        } else {
            self.selected.min(length - 1)
        };
    }
}

/// Reloads the usage projections for the active tab and filters.
pub(crate) fn refresh(org: &OrgServices, state: &mut AppState) {
    let request = UsageListRequest {
        project_id: state
            .usage
            .project_filter
            .as_ref()
            .map(|(id, _)| id.clone()),
        environment_id: state
            .usage
            .environment_filter
            .as_ref()
            .map(|(id, _)| id.clone()),
        limit: PAGE_LIMIT,
        ..UsageListRequest::default()
    };
    match state.usage.tab {
        PanelTab::Executions | PanelTab::Active => match org.usage.list_executions(&request) {
            Ok(rows) => {
                let projected: Vec<ExecutionRow> = rows
                    .iter()
                    .map(|row| ExecutionRow {
                        id: row.id.clone(),
                        project: row.project_name.clone(),
                        environments: row.environment_names.join(", "),
                        executable: row.executable.clone(),
                        status: row.status.clone(),
                        requested_at: row.requested_at.clone(),
                        duration: row
                            .duration_ms
                            .map_or_else(String::new, |millis| format!("{millis}ms")),
                        exit: row
                            .exit_code
                            .map_or_else(String::new, |code| code.to_string()),
                    })
                    .filter(|row| {
                        state
                            .usage
                            .status_filter
                            .as_ref()
                            .is_none_or(|status| &row.status == status)
                    })
                    .collect();
                if state.usage.tab == PanelTab::Active {
                    state.usage.active = projected
                        .into_iter()
                        .filter(|row| !terminal_execution_status(&row.status))
                        .collect();
                } else {
                    state.usage.executions = projected;
                }
            }
            Err(error) => state.set_status(error.to_string(), true),
        },
        PanelTab::Events => match org.usage.list_events(&request) {
            Ok(page) => {
                state.usage.events = page
                    .events
                    .iter()
                    .map(|event| EventRow {
                        id: event.id.clone(),
                        event_type: event.event_type.clone(),
                        status: event.status.clone(),
                        timestamp: event.timestamp.clone(),
                        execution: event.execution_id.clone().unwrap_or_default(),
                        project: event.project_id.clone().unwrap_or_default(),
                    })
                    .filter(|event| {
                        state
                            .usage
                            .status_filter
                            .as_ref()
                            .is_none_or(|status| &event.status == status)
                    })
                    .collect();
                state.usage.next_cursor = page.next_cursor;
            }
            Err(error) => state.set_status(error.to_string(), true),
        },
    }
    match org.usage.statistics(None) {
        Ok(statistics) => {
            state.usage.stats_line = format!(
                "{} event(s) · {} execution(s) · statuses: {} · first {} · last {}",
                statistics.total_events,
                statistics.total_executions,
                statistics
                    .by_status
                    .iter()
                    .map(|(status, count)| format!("{status}={count}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                statistics.first_event_at.as_deref().unwrap_or("-"),
                statistics.last_event_at.as_deref().unwrap_or("-")
            );
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
    state.usage.clamp_selection();
}

/// Usage view key handling.
pub(crate) fn handle_key(org: &OrgServices, state: &mut AppState, key: KeyEvent) {
    match key.code {
        KeyCode::Char('q') => {
            if state.usage.detail.is_some() {
                state.usage.detail = None;
                state.usage.detail_scroll = 0;
            } else {
                state.quit = true;
            }
        }
        KeyCode::Char('L') => state.lock_requested = true,
        KeyCode::Char('?') => state.mode = Mode::Help,
        KeyCode::Tab => switch_tab(org, state, true),
        KeyCode::BackTab => switch_tab(org, state, false),
        KeyCode::Char('j') | KeyCode::Down => {
            let length = state.usage.visible_len();
            if state.usage.selected + 1 < length {
                state.usage.selected += 1;
            }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            state.usage.selected = state.usage.selected.saturating_sub(1);
        }
        KeyCode::Char('g') | KeyCode::Home => state.usage.selected = 0,
        KeyCode::Char('G') | KeyCode::End => {
            state.usage.selected = state.usage.visible_len().saturating_sub(1);
        }
        KeyCode::PageDown => {
            state.usage.detail_scroll = state.usage.detail_scroll.saturating_add(10);
        }
        KeyCode::PageUp => {
            state.usage.detail_scroll = state.usage.detail_scroll.saturating_sub(10);
        }
        KeyCode::Enter => open_detail(org, state),
        KeyCode::Esc => {
            if state.usage.detail.is_some() {
                state.usage.detail = None;
                state.usage.detail_scroll = 0;
            } else {
                let back = state.usage.return_view;
                super::app::switch_workspace(org, state, back);
            }
        }
        KeyCode::Char('p') => open_project_filter(org, state),
        KeyCode::Char('e') => open_environment_filter(org, state),
        KeyCode::Char('s') => open_status_filter(state),
        KeyCode::Char('c') => {
            state.usage.project_filter = None;
            state.usage.environment_filter = None;
            state.usage.status_filter = None;
            state.usage.selected = 0;
            state.usage.detail = None;
            refresh(org, state);
        }
        KeyCode::Char('R') => {
            refresh(org, state);
            state.set_status("Usage refreshed.", false);
        }
        _ => {}
    }
}

fn switch_tab(org: &OrgServices, state: &mut AppState, forward: bool) {
    state.usage.tab = if forward {
        state.usage.tab.next()
    } else {
        state.usage.tab.previous()
    };
    state.usage.selected = 0;
    state.usage.detail = None;
    state.usage.detail_scroll = 0;
    refresh(org, state);
}

#[allow(clippy::too_many_lines)] // One detail projection per tab, kept together for field parity.
fn open_detail(org: &OrgServices, state: &mut AppState) {
    match state.usage.tab {
        PanelTab::Events => {
            let Some(event) = state.usage.events.get(state.usage.selected).cloned() else {
                return;
            };
            state.usage.detail = Some(DetailView {
                title: format!("Event {}", event.id),
                lines: vec![
                    format!("Type: {}", event.event_type),
                    format!("Status: {}", event.status),
                    format!("Timestamp: {}", event.timestamp),
                    format!("Execution: {}", event.execution),
                    format!("Project: {}", event.project),
                ],
            });
            state.usage.detail_scroll = 0;
        }
        PanelTab::Executions | PanelTab::Active => {
            let Some(row) = state.usage.rows().get(state.usage.selected).cloned() else {
                return;
            };
            match org.usage.get_execution(None, &row.id) {
                Ok(details) => {
                    let mut lines = vec![
                        format!("Status: {}", details.summary.status),
                        format!(
                            "Project: {} ({})",
                            details.summary.project_name, details.summary.project_id
                        ),
                        format!(
                            "Environments: {}",
                            details.summary.environment_names.join(", ")
                        ),
                        format!("Executable: {}", details.summary.executable),
                        format!(
                            "Arguments ({}): {}",
                            details.arguments.len(),
                            if details.arguments.is_empty() {
                                "<none>".to_owned()
                            } else {
                                details.arguments.join(" ")
                            }
                        ),
                        format!("Working directory: {}", details.working_directory),
                        format!("Requested: {}", details.summary.requested_at),
                        format!(
                            "Completed: {}",
                            details.summary.completed_at.as_deref().unwrap_or("-")
                        ),
                        format!(
                            "Duration: {}",
                            details
                                .summary
                                .duration_ms
                                .map_or_else(|| "-".to_owned(), |millis| format!("{millis}ms"))
                        ),
                        format!(
                            "Exit code: {}",
                            details
                                .summary
                                .exit_code
                                .map_or_else(|| "-".to_owned(), |code| code.to_string())
                        ),
                        format!(
                            "Failure: {}",
                            details
                                .summary
                                .failure_classification
                                .as_deref()
                                .unwrap_or("-")
                        ),
                        format!(
                            "Termination: {}",
                            details.termination_reason.as_deref().unwrap_or("-")
                        ),
                        format!(
                            "Cleanup: {}",
                            details.cleanup_outcome.as_deref().unwrap_or("-")
                        ),
                        format!(
                            "Process id: {} · runner: {}",
                            details
                                .process_id
                                .map_or_else(|| "-".to_owned(), |id| id.to_string()),
                            details.runner_process_id
                        ),
                        format!(
                            "Variables authorized/delivered: {}/{}",
                            details.authorized_variable_count, details.delivered_variable_count
                        ),
                        format!(
                            "Credential references: {}",
                            details.credential_references.len()
                        ),
                        String::new(),
                        "Timeline".to_owned(),
                    ];
                    for event in &details.timeline {
                        lines.push(format!(
                            "#{:<3} {}  {:<24} {}",
                            event.sequence, event.timestamp, event.event_type, event.status
                        ));
                    }
                    state.usage.detail = Some(DetailView {
                        title: format!("Execution {}", row.id),
                        lines,
                    });
                    state.usage.detail_scroll = 0;
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
        }
    }
}

fn open_project_filter(org: &OrgServices, state: &mut AppState) {
    if state.projects.projects.is_empty() {
        super::projects::refresh(org, state);
    }
    let rows: Vec<(String, String)> = std::iter::once((String::new(), "<all projects>".to_owned()))
        .chain(
            state
                .projects
                .projects
                .iter()
                .map(|project| (project.id.clone(), project.name.clone())),
        )
        .collect();
    open_picker(
        state,
        "Usage · filter by project",
        rows,
        PickerPurpose::UsageProjectFilter,
    );
}

fn open_environment_filter(org: &OrgServices, state: &mut AppState) {
    let Some((project_id, project_name)) = state.usage.project_filter.clone() else {
        state.set_status("Select a project filter first (p).", true);
        return;
    };
    match org.environments.list(None, &project_id) {
        Ok(environments) => {
            let rows: Vec<(String, String)> =
                std::iter::once((String::new(), "<all environments>".to_owned()))
                    .chain(
                        environments
                            .into_iter()
                            .map(|environment| (environment.id, environment.name)),
                    )
                    .collect();
            open_picker(
                state,
                &format!("Usage · filter by environment in {project_name}"),
                rows,
                PickerPurpose::UsageEnvironmentFilter,
            );
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

fn open_status_filter(state: &mut AppState) {
    let rows = [
        "requested",
        "running",
        "completed",
        "failed",
        "timed-out",
        "unknown",
    ]
    .into_iter()
    .map(|status| (status.to_owned(), status.to_owned()))
    .chain(std::iter::once((
        String::new(),
        "<all statuses>".to_owned(),
    )))
    .collect();
    open_picker(
        state,
        "Usage · filter by status",
        rows,
        PickerPurpose::UsageStatusFilter,
    );
}

fn open_picker(
    state: &mut AppState,
    title: &str,
    rows: Vec<(String, String)>,
    purpose: PickerPurpose,
) {
    use super::state::{Dialog, ListPicker};
    let return_mode = if state.mode == Mode::ConfirmDialog {
        Mode::Normal
    } else {
        state.mode
    };
    state.dialog = Some(Dialog::ListPicker(ListPicker {
        title: title.to_owned(),
        rows,
        index: 0,
        purpose,
        return_mode,
    }));
    state.mode = Mode::ConfirmDialog;
}

/// Routes usage-specific picker submissions. Returns true when handled.
pub(crate) fn submit_picker(
    org: &OrgServices,
    state: &mut AppState,
    purpose: &PickerPurpose,
    value: &str,
) -> bool {
    match purpose {
        PickerPurpose::UsageProjectFilter => {
            state.usage.project_filter = if value.is_empty() {
                None
            } else {
                let label = state
                    .projects
                    .projects
                    .iter()
                    .find(|project| project.id == value)
                    .map_or_else(|| value.to_owned(), |project| project.name.clone());
                Some((value.to_owned(), label))
            };
            // Environment ids are project-scoped; a stale selection would
            // silently filter through the old project.
            state.usage.environment_filter = None;
        }
        PickerPurpose::UsageEnvironmentFilter => {
            state.usage.environment_filter = if value.is_empty() {
                None
            } else {
                let label = state
                    .usage
                    .project_filter
                    .as_ref()
                    .and_then(|(project_id, _)| {
                        org.environments
                            .list(None, project_id)
                            .ok()
                            .and_then(|environments| {
                                environments
                                    .into_iter()
                                    .find(|environment| environment.id == value)
                                    .map(|environment| environment.name)
                            })
                    })
                    .unwrap_or_else(|| value.to_owned());
                Some((value.to_owned(), label))
            };
        }
        PickerPurpose::UsageStatusFilter => {
            state.usage.status_filter = (!value.is_empty()).then(|| value.to_owned());
        }
        _ => return false,
    }
    state.usage.selected = 0;
    state.usage.detail = None;
    refresh(org, state);
    true
}

#[cfg(test)]
mod tests {
    use super::{ExecutionRow, Panel, PanelTab};

    fn row(status: &str) -> ExecutionRow {
        ExecutionRow {
            id: format!("exec_{status}"),
            project: "proj".to_owned(),
            environments: "dev".to_owned(),
            executable: "echo".to_owned(),
            status: status.to_owned(),
            requested_at: "2024-01-01T00:00:00Z".to_owned(),
            duration: String::new(),
            exit: String::new(),
        }
    }

    #[test]
    fn tab_cycling_wraps_both_directions() {
        assert_eq!(PanelTab::Executions.next(), PanelTab::Events);
        assert_eq!(PanelTab::Events.next(), PanelTab::Active);
        assert_eq!(PanelTab::Active.next(), PanelTab::Executions);
        assert_eq!(PanelTab::Executions.previous(), PanelTab::Active);
        assert_eq!(PanelTab::Active.previous(), PanelTab::Events);
    }

    #[test]
    fn selection_clamps_to_active_tab_rows() {
        let mut panel = Panel {
            executions: vec![row("completed")],
            tab: PanelTab::Executions,
            ..Panel::default()
        };
        assert_eq!(panel.visible_len(), 1);
        panel.selected = 9;
        panel.clamp_selection();
        assert_eq!(panel.selected, 0);
        panel.tab = PanelTab::Events;
        assert_eq!(panel.visible_len(), 0);
        panel.selected = 3;
        panel.clamp_selection();
        assert_eq!(panel.selected, 0);
    }

    #[test]
    fn filter_line_is_explicit_when_unset() {
        let panel = Panel::default();
        assert!(panel.filter_line().contains("<all projects>"));
        assert!(panel.filter_line().contains("<all statuses>"));
    }
}
