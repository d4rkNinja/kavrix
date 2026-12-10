//! Projects and dynamic-environment workspace workflows.
//!
//! Presentation-only: navigation state, dialog routing, and projection
//! formatting live here. Every mutation is dispatched through the shared
//! `ProjectService`, `EnvironmentService`, and `ExecutionService`; this module
//! never re-implements normalization, authorization, validation, or encrypted
//! persistence rules.

use std::collections::BTreeSet;
use std::path::PathBuf;

use ratatui::crossterm::event::{KeyCode, KeyEvent};
use zeroize::Zeroizing;

use crate::modules::credential::domain::{CredentialSort, SortDirection, TagMatch};
use crate::modules::credential::service::{CredentialReference, ListCredentialsRequest};
use crate::modules::environment::{
    DotenvConflictStrategy, EnvironmentSummary, EnvironmentVariableDetails,
    EnvironmentVariableInput, EnvironmentVariableSourceInput, EnvironmentVariableUpdate,
};
use crate::modules::execution::ManagedRunRequest;
use crate::modules::project::ProjectSummary;

use super::app::OrgServices;
use super::note_editor::NoteTextEditor;
use super::state::{
    AppState, ConfirmAction, ConfirmDialog, Dialog, ListPicker, MAX_DESCRIPTION_CHARS,
    MAX_NAME_CHARS, MAX_VALUE_CHARS, Mode, MultilineAction, MultilineDialog, PickerPurpose,
    TextAction, TextDialog, View,
};

/// Bound for one child argument, matching the execution service contract.
const MAX_ARG_CHARS: usize = 4096;
/// Bound for the timeout input line.
const MAX_TIMEOUT_CHARS: usize = 12;
/// Bound for a `.env` import source, matching the environment value bound.
const MAX_DOTENV_BYTES: u64 = 1_048_576;
/// Number of rows in the managed-run builder.
const RUN_ROWS: usize = 7;
/// Maximum environment history rows rendered at once.
const HISTORY_ROWS: usize = 8;

/// Pane holding focus in the projects workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ProjectFocus {
    /// Project list.
    #[default]
    Project,
    /// Environment tabs of the selected project.
    Environment,
    /// Variables and history of the selected environment.
    Variable,
}

impl ProjectFocus {
    /// Next pane in tab order.
    #[must_use]
    pub(crate) fn next(self) -> Self {
        match self {
            Self::Project => Self::Environment,
            Self::Environment => Self::Variable,
            Self::Variable => Self::Project,
        }
    }

    /// Previous pane in tab order.
    #[must_use]
    pub(crate) fn previous(self) -> Self {
        match self {
            Self::Project => Self::Variable,
            Self::Environment => Self::Project,
            Self::Variable => Self::Environment,
        }
    }
}

/// Variable edit in progress across staged dialogs.
#[derive(Debug, Clone)]
pub(crate) enum VariableDraft {
    /// A new variable whose name was already collected.
    New { name: String },
    /// An existing variable whose source is being replaced.
    Update { name: String },
}

impl VariableDraft {
    fn name(&self) -> &str {
        match self {
            Self::New { name } | Self::Update { name } => name,
        }
    }

    fn is_new(&self) -> bool {
        matches!(self, Self::New { .. })
    }
}

/// Captured result of one managed run. Output was already redacted by the
/// execution service; every line is control-sanitized again before render.
#[derive(Debug)]
pub(crate) struct RunOutcome {
    pub(crate) status: String,
    pub(crate) exit_code: Option<i32>,
    pub(crate) duration_ms: u64,
    pub(crate) timed_out: bool,
    pub(crate) output_limit: bool,
    pub(crate) stdout: Vec<String>,
    pub(crate) stderr: Vec<String>,
}

/// Managed-run command builder. Arguments are stored as an argv vector, never
/// as one shell string, mirroring the shell-free execution contract.
#[derive(Debug)]
pub(crate) struct RunDraft {
    pub(crate) executable: String,
    pub(crate) arguments: Vec<String>,
    pub(crate) environment_ids: BTreeSet<String>,
    pub(crate) working_directory: String,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) capture_output: bool,
    pub(crate) focus: usize,
    pub(crate) outcome: Option<RunOutcome>,
    pub(crate) outcome_scroll: usize,
}

impl RunDraft {
    /// Builds a draft seeded with the currently selected environment.
    fn new(environment_id: Option<&str>) -> Self {
        let mut environment_ids = BTreeSet::new();
        if let Some(id) = environment_id {
            environment_ids.insert(id.to_owned());
        }
        Self {
            executable: String::new(),
            arguments: Vec::new(),
            environment_ids,
            working_directory: String::new(),
            timeout_ms: Some(30_000),
            capture_output: true,
            focus: 0,
            outcome: None,
            outcome_scroll: 0,
        }
    }

    /// Number of builder rows.
    #[must_use]
    pub(crate) fn row_count() -> usize {
        RUN_ROWS
    }

    /// Human label for one builder row.
    #[must_use]
    pub(crate) fn row_label(index: usize) -> &'static str {
        match index {
            0 => "Executable",
            1 => "Add argument",
            2 => "Environments",
            3 => "Working directory",
            4 => "Timeout (seconds)",
            5 => "Capture output",
            _ => "Run",
        }
    }

    /// Renderable value for one builder row.
    #[must_use]
    pub(crate) fn row_value(&self) -> Vec<String> {
        vec![
            if self.executable.is_empty() {
                "<not set>".to_owned()
            } else {
                self.executable.clone()
            },
            if self.arguments.is_empty() {
                "<none>".to_owned()
            } else {
                self.arguments.join(" ")
            },
            if self.environment_ids.is_empty() {
                "<none selected>".to_owned()
            } else {
                self.environment_ids.len().to_string()
            },
            if self.working_directory.is_empty() {
                "<process default>".to_owned()
            } else {
                self.working_directory.clone()
            },
            self.timeout_ms.map_or_else(
                || "disabled".to_owned(),
                |milliseconds| format!("{}s", milliseconds / 1000),
            ),
            if self.capture_output {
                "yes".to_owned()
            } else {
                "no (child inherits the terminal)".to_owned()
            },
            "press Enter to run".to_owned(),
        ]
    }
}

/// Projects workspace presentation state.
#[derive(Debug, Default)]
pub(crate) struct Workspace {
    pub(crate) projects: Vec<ProjectSummary>,
    pub(crate) project_selected: usize,
    pub(crate) environments: Vec<EnvironmentSummary>,
    pub(crate) environment_selected: usize,
    pub(crate) variables: Vec<EnvironmentVariableDetails>,
    pub(crate) variable_selected: usize,
    pub(crate) history: Vec<String>,
    pub(crate) focus: ProjectFocus,
    pub(crate) filter: String,
    pub(crate) run: Option<RunDraft>,
    pub(crate) report_title: String,
    pub(crate) report_lines: Vec<String>,
    pub(crate) report_scroll: usize,
    /// Dotenv content staged between preview and strategy selection.
    pub(crate) pending_dotenv: Option<Zeroizing<Vec<u8>>>,
    /// Variable edit carried across staged source pickers.
    pub(crate) pending_variable: Option<VariableDraft>,
    /// Credential chosen before the field picker.
    pub(crate) pending_credential: Option<String>,
    /// Project name staged before the duplicate-values picker.
    pub(crate) pending_project_name: Option<String>,
}

impl Workspace {
    /// Currently highlighted project.
    #[must_use]
    pub(crate) fn selected_project(&self) -> Option<&ProjectSummary> {
        self.projects.get(self.project_selected)
    }

    /// Currently highlighted environment.
    #[must_use]
    pub(crate) fn selected_environment(&self) -> Option<&EnvironmentSummary> {
        self.environments.get(self.environment_selected)
    }

    /// Currently highlighted variable.
    #[must_use]
    pub(crate) fn selected_variable(&self) -> Option<&EnvironmentVariableDetails> {
        self.variables.get(self.variable_selected)
    }

    /// Clears any staged plaintext import buffer.
    pub(crate) fn clear_pending(&mut self) {
        self.pending_dotenv = None;
        self.pending_variable = None;
        self.pending_credential = None;
        self.pending_project_name = None;
    }
}

fn clamp(index: &mut usize, length: usize) {
    *index = if length == 0 {
        0
    } else {
        (*index).min(length - 1)
    };
}

fn step(current: usize, delta: isize, length: usize) -> usize {
    if length == 0 {
        return 0;
    }
    let next = if delta.is_negative() {
        current.saturating_sub(delta.unsigned_abs())
    } else {
        current.saturating_add(delta.unsigned_abs())
    };
    next.min(length - 1)
}

fn project(state: &AppState) -> Option<ProjectSummary> {
    state.projects.selected_project().cloned()
}

fn environment(state: &AppState) -> Option<EnvironmentSummary> {
    state.projects.selected_environment().cloned()
}

fn variable(state: &AppState) -> Option<EnvironmentVariableDetails> {
    state.projects.selected_variable().cloned()
}

/// Reloads projects, environments, and non-secret variable metadata. Direct
/// variable values are never copied into presentation state.
pub(crate) fn refresh(org: &OrgServices, state: &mut AppState) {
    let query = (!state.projects.filter.is_empty()).then(|| state.projects.filter.clone());
    match org.projects.list(None, query.as_deref()) {
        Ok(projects) => state.projects.projects = projects,
        Err(error) => {
            state.set_status(error.to_string(), true);
            return;
        }
    }
    let length = state.projects.projects.len();
    clamp(&mut state.projects.project_selected, length);
    refresh_environments(org, state);
}

fn refresh_environments(org: &OrgServices, state: &mut AppState) {
    let Some(project) = project(state) else {
        state.projects.environments.clear();
        state.projects.variables.clear();
        state.projects.history.clear();
        return;
    };
    match org.environments.list(None, &project.id) {
        Ok(environments) => state.projects.environments = environments,
        Err(error) => {
            state.set_status(error.to_string(), true);
            state.projects.environments.clear();
        }
    }
    let length = state.projects.environments.len();
    clamp(&mut state.projects.environment_selected, length);
    refresh_environment_details(org, state);
}

fn refresh_environment_details(org: &OrgServices, state: &mut AppState) {
    let Some(project) = project(state) else {
        state.projects.variables.clear();
        state.projects.history.clear();
        return;
    };
    let Some(environment) = environment(state) else {
        state.projects.variables.clear();
        state.projects.history.clear();
        state.projects.variable_selected = 0;
        return;
    };
    match org.environments.get(None, &project.id, &environment.id) {
        Ok(details) => {
            state.projects.variables = details.variables;
            state.projects.history = details.revision_history;
        }
        Err(error) => {
            state.set_status(error.to_string(), true);
            state.projects.variables.clear();
            state.projects.history.clear();
        }
    }
    let length = state.projects.variables.len();
    clamp(&mut state.projects.variable_selected, length);
}

/// Selects a project by stable id after a mutation receipt.
fn select_project(state: &mut AppState, id: &str) {
    if let Some(index) = state.projects.projects.iter().position(|row| row.id == id) {
        state.projects.project_selected = index;
    }
}

/// Selects an environment by stable id after a mutation receipt.
fn select_environment(state: &mut AppState, id: &str) {
    if let Some(index) = state
        .projects
        .environments
        .iter()
        .position(|row| row.id == id)
    {
        state.projects.environment_selected = index;
    }
}

/// Projects workspace key handling. Dialogs, reports, and the run builder are
/// modal and consume keys before navigation.
#[allow(clippy::too_many_lines)] // Flat workspace key router; each arm is one workflow.
pub(crate) fn handle_key(org: &OrgServices, state: &mut AppState, key: KeyEvent) {
    if state.projects.run.is_some() {
        handle_run_key(state, key);
        return;
    }
    if !state.projects.report_lines.is_empty() {
        handle_report_key(state, key);
        return;
    }
    match key.code {
        KeyCode::Esc | KeyCode::Char('P') => {
            state.org.view = View::Credentials;
            state.mode = Mode::Normal;
        }
        KeyCode::Char('q') => state.quit = true,
        KeyCode::Char('L') => state.lock_requested = true,
        KeyCode::Char('?') => state.mode = Mode::Help,
        KeyCode::Tab | KeyCode::Char('b') => state.projects.focus = state.projects.focus.next(),
        KeyCode::BackTab => state.projects.focus = state.projects.focus.previous(),
        KeyCode::Char('j') | KeyCode::Down => move_selection(org, state, 1),
        KeyCode::Char('k') | KeyCode::Up => move_selection(org, state, -1),
        KeyCode::Char('g') => move_to_edge(org, state, false),
        KeyCode::Char('G') => move_to_edge(org, state, true),
        KeyCode::Char(':') => super::app::open_palette(state),
        KeyCode::Char('R') => {
            refresh(org, state);
            state.set_status("Projects refreshed.", false);
        }
        KeyCode::Char('n') => start_create(state),
        KeyCode::Char('e') => start_edit(org, state),
        KeyCode::Char('m') => start_rename(state),
        KeyCode::Char('d') => start_duplicate(state),
        KeyCode::Char('D') => start_remove(state),
        KeyCode::Char('i') => {
            if state.projects.focus == ProjectFocus::Variable {
                let Some(variable) = variable(state) else {
                    state.set_status("No variable selected.", true);
                    return;
                };
                open_text(
                    state,
                    "Variable description (empty clears)",
                    false,
                    MAX_DESCRIPTION_CHARS,
                    TextAction::VariableDescription,
                    variable.description.as_deref().unwrap_or(""),
                );
            } else {
                start_import(state);
            }
        }
        KeyCode::Char('c') => start_compare(state),
        KeyCode::Char('v') => validate_environment(org, state),
        KeyCode::Char('h') => show_history(state),
        KeyCode::Char('s') => set_default_environment(org, state),
        KeyCode::Char('x') => start_run(state),
        KeyCode::Char('/') => open_text(
            state,
            "Filter projects (empty clears)",
            false,
            MAX_NAME_CHARS,
            TextAction::ProjectFilter,
            &state.projects.filter.clone(),
        ),
        KeyCode::Char('u') => {
            state.projects.filter.clear();
            state.projects.project_selected = 0;
            refresh(org, state);
        }
        _ => {}
    }
}

fn move_selection(org: &OrgServices, state: &mut AppState, delta: isize) {
    match state.projects.focus {
        ProjectFocus::Project => {
            let next = step(
                state.projects.project_selected,
                delta,
                state.projects.projects.len(),
            );
            if next != state.projects.project_selected {
                state.projects.project_selected = next;
                state.projects.environment_selected = 0;
                state.projects.variable_selected = 0;
                refresh_environments(org, state);
            }
        }
        ProjectFocus::Environment => {
            let next = step(
                state.projects.environment_selected,
                delta,
                state.projects.environments.len(),
            );
            if next != state.projects.environment_selected {
                state.projects.environment_selected = next;
                state.projects.variable_selected = 0;
                refresh_environment_details(org, state);
            }
        }
        ProjectFocus::Variable => {
            let length = state.projects.variables.len();
            state.projects.variable_selected =
                step(state.projects.variable_selected, delta, length);
        }
    }
}

fn move_to_edge(org: &OrgServices, state: &mut AppState, bottom: bool) {
    match state.projects.focus {
        ProjectFocus::Project => {
            let target = if bottom {
                state.projects.projects.len().saturating_sub(1)
            } else {
                0
            };
            if target != state.projects.project_selected {
                state.projects.project_selected = target;
                state.projects.environment_selected = 0;
                state.projects.variable_selected = 0;
                refresh_environments(org, state);
            }
        }
        ProjectFocus::Environment => {
            let target = if bottom {
                state.projects.environments.len().saturating_sub(1)
            } else {
                0
            };
            if target != state.projects.environment_selected {
                state.projects.environment_selected = target;
                state.projects.variable_selected = 0;
                refresh_environment_details(org, state);
            }
        }
        ProjectFocus::Variable => {
            state.projects.variable_selected = if bottom {
                state.projects.variables.len().saturating_sub(1)
            } else {
                0
            };
        }
    }
}

/// Report overlays are read-only; scrolling and dismissal are the only keys.
fn handle_report_key(state: &mut AppState, key: KeyEvent) {
    match key.code {
        KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
            state.projects.report_lines.clear();
            state.projects.report_title.clear();
            state.projects.report_scroll = 0;
        }
        KeyCode::Char('j') | KeyCode::Down => {
            state.projects.report_scroll = state.projects.report_scroll.saturating_add(1);
        }
        KeyCode::Char('k') | KeyCode::Up => {
            state.projects.report_scroll = state.projects.report_scroll.saturating_sub(1);
        }
        KeyCode::PageDown => {
            state.projects.report_scroll = state.projects.report_scroll.saturating_add(10);
        }
        KeyCode::PageUp => {
            state.projects.report_scroll = state.projects.report_scroll.saturating_sub(10);
        }
        KeyCode::Home => state.projects.report_scroll = 0,
        _ => {}
    }
}

fn start_create(state: &mut AppState) {
    match state.projects.focus {
        ProjectFocus::Project => open_text(
            state,
            "New project name",
            false,
            MAX_NAME_CHARS,
            TextAction::ProjectCreateName,
            "",
        ),
        ProjectFocus::Environment => {
            if project(state).is_none() {
                state.set_status("Select or create a project first.", true);
                return;
            }
            open_text(
                state,
                "New environment name",
                false,
                MAX_NAME_CHARS,
                TextAction::EnvironmentCreateName,
                "",
            );
        }
        ProjectFocus::Variable => {
            if environment(state).is_none() {
                state.set_status("Select an environment first.", true);
                return;
            }
            open_text(
                state,
                "New variable name (A-Z, 0-9, _)",
                false,
                MAX_NAME_CHARS,
                TextAction::VariableName,
                "",
            );
        }
    }
}

fn start_edit(org: &OrgServices, state: &mut AppState) {
    match state.projects.focus {
        ProjectFocus::Project => {
            let Some(project) = project(state) else {
                state.set_status("No project selected.", true);
                return;
            };
            open_text(
                state,
                "Project description (empty clears)",
                false,
                MAX_DESCRIPTION_CHARS,
                TextAction::ProjectDescription,
                project.description.as_deref().unwrap_or(""),
            );
        }
        ProjectFocus::Environment => {
            let Some(environment) = environment(state) else {
                state.set_status("No environment selected.", true);
                return;
            };
            open_text(
                state,
                "Environment description (empty clears)",
                false,
                MAX_DESCRIPTION_CHARS,
                TextAction::EnvironmentDescription,
                environment.description.as_deref().unwrap_or(""),
            );
        }
        ProjectFocus::Variable => {
            let Some(variable) = variable(state) else {
                state.set_status("No variable selected.", true);
                return;
            };
            if variable.source_kind == "direct" {
                state.projects.pending_variable = Some(VariableDraft::Update {
                    name: variable.name.clone(),
                });
                open_text(
                    state,
                    format!("New masked value for '{}'", variable.name),
                    true,
                    MAX_VALUE_CHARS,
                    TextAction::VariableValue,
                    "",
                );
            } else {
                start_reference_picker(
                    org,
                    state,
                    VariableDraft::Update {
                        name: variable.name.clone(),
                    },
                );
            }
        }
    }
}

fn start_rename(state: &mut AppState) {
    match state.projects.focus {
        ProjectFocus::Project => {
            let Some(project) = project(state) else {
                state.set_status("No project selected.", true);
                return;
            };
            open_text(
                state,
                "Project name",
                false,
                MAX_NAME_CHARS,
                TextAction::ProjectRename,
                &project.name,
            );
        }
        ProjectFocus::Environment => {
            let Some(environment) = environment(state) else {
                state.set_status("No environment selected.", true);
                return;
            };
            open_text(
                state,
                "Environment name",
                false,
                MAX_NAME_CHARS,
                TextAction::EnvironmentRename,
                &environment.name,
            );
        }
        ProjectFocus::Variable => {
            let Some(variable) = variable(state) else {
                state.set_status("No variable selected.", true);
                return;
            };
            open_text(
                state,
                "Variable name",
                false,
                MAX_NAME_CHARS,
                TextAction::VariableRename,
                &variable.name,
            );
        }
    }
}

fn start_duplicate(state: &mut AppState) {
    match state.projects.focus {
        ProjectFocus::Project => {
            let Some(project) = project(state) else {
                state.set_status("No project selected.", true);
                return;
            };
            open_text(
                state,
                "Duplicate project as",
                false,
                MAX_NAME_CHARS,
                TextAction::ProjectDuplicateName,
                &format!("{} copy", project.name),
            );
        }
        ProjectFocus::Environment => {
            let Some(environment) = environment(state) else {
                state.set_status("No environment selected.", true);
                return;
            };
            open_text(
                state,
                "Clone environment as",
                false,
                MAX_NAME_CHARS,
                TextAction::EnvironmentCloneName,
                &format!("{} copy", environment.name),
            );
        }
        ProjectFocus::Variable => state.set_status(
            "Variables are not duplicated here; add a variable with the same source instead.",
            true,
        ),
    }
}

fn start_remove(state: &mut AppState) {
    match state.projects.focus {
        ProjectFocus::Project => {
            let Some(project) = project(state) else {
                state.set_status("No project selected.", true);
                return;
            };
            open_confirm(
                state,
                "Remove project",
                vec![
                    format!("Remove project '{}'?", project.name),
                    "Only projects without execution or usage history can be removed.".to_owned(),
                ],
                ConfirmAction::RemoveProject,
            );
        }
        ProjectFocus::Environment => {
            let Some(environment) = environment(state) else {
                state.set_status("No environment selected.", true);
                return;
            };
            open_confirm(
                state,
                "Remove environment",
                vec![
                    format!("Remove environment '{}'?", environment.name),
                    "Only environments without execution or usage history can be removed."
                        .to_owned(),
                ],
                ConfirmAction::RemoveEnvironment,
            );
        }
        ProjectFocus::Variable => {
            let Some(variable) = variable(state) else {
                state.set_status("No variable selected.", true);
                return;
            };
            open_confirm(
                state,
                "Remove variable",
                vec![
                    format!("Remove variable '{}'?", variable.name),
                    "The stored value or reference is deleted with the variable.".to_owned(),
                ],
                ConfirmAction::RemoveVariable,
            );
        }
    }
}

fn start_import(state: &mut AppState) {
    if environment(state).is_none() {
        state.set_status("Select an environment before importing.", true);
        return;
    }
    open_picker(
        state,
        "Import .env source",
        vec![
            ("file".to_owned(), "Read a .env file path".to_owned()),
            ("content".to_owned(), "Paste .env content".to_owned()),
        ],
        PickerPurpose::DotenvSource,
    );
}

fn start_compare(state: &mut AppState) {
    let Some(environment) = environment(state) else {
        state.set_status("Select an environment before comparing.", true);
        return;
    };
    let rows: Vec<(String, String)> = state
        .projects
        .environments
        .iter()
        .filter(|candidate| candidate.id != environment.id)
        .map(|candidate| (candidate.id.clone(), candidate.name.clone()))
        .collect();
    if rows.is_empty() {
        state.set_status("At least two environments are required to compare.", true);
        return;
    }
    open_picker(
        state,
        format!("Compare '{}' with", environment.name),
        rows,
        PickerPurpose::CompareEnvironment,
    );
}

fn validate_environment(org: &OrgServices, state: &mut AppState) {
    let Some(project) = project(state) else {
        state.set_status("No project selected.", true);
        return;
    };
    let Some(environment) = environment(state) else {
        state.set_status("No environment selected.", true);
        return;
    };
    match org
        .environments
        .validate(None, &project.id, &environment.id, true)
    {
        Ok(report) => {
            let mut lines = Vec::new();
            if report.valid && report.issues.is_empty() {
                lines.push("Environment is valid; no issues found.".to_owned());
            } else {
                lines.push(format!(
                    "{} issue(s) reported for environment {}.",
                    report.issues.len(),
                    report.environment_id
                ));
                for issue in &report.issues {
                    lines.push(format!(
                        "[{}] {} {}{}: {}",
                        issue.severity,
                        issue.code,
                        issue.variable_name.as_deref().map_or("", |_| "· "),
                        issue.variable_name.clone().unwrap_or_default(),
                        issue.message
                    ));
                }
            }
            lines.push("Esc closes this report.".to_owned());
            state.projects.report_title = format!("Validation · {}", environment.name);
            state.projects.report_lines = lines;
            state.projects.report_scroll = 0;
            state.set_status(
                if report.valid {
                    "Environment validated.".to_owned()
                } else {
                    "Environment validation reported errors.".to_owned()
                },
                !report.valid,
            );
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

fn show_history(state: &mut AppState) {
    let Some(environment) = environment(state) else {
        state.set_status("No environment selected.", true);
        return;
    };
    if state.projects.history.is_empty() {
        state.set_status("No environment history recorded.", false);
        return;
    }
    let mut lines = state.projects.history.clone();
    lines.push("Esc closes this report.".to_owned());
    state.projects.report_title = format!("Revision history · {}", environment.name);
    state.projects.report_lines = lines;
    state.projects.report_scroll = 0;
}

fn set_default_environment(org: &OrgServices, state: &mut AppState) {
    let Some(project) = project(state) else {
        state.set_status("No project selected.", true);
        return;
    };
    let Some(environment) = environment(state) else {
        state.set_status("No environment selected.", true);
        return;
    };
    match org
        .projects
        .set_default_environment(None, &project.id, Some(&environment.id))
    {
        Ok(_) => {
            refresh_environments(org, state);
            state.set_status(
                format!("Default environment is now '{}'.", environment.name),
                false,
            );
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

fn start_run(state: &mut AppState) {
    let Some(environment) = environment(state) else {
        state.set_status("Select an environment before running.", true);
        return;
    };
    state.projects.run = Some(RunDraft::new(Some(&environment.id)));
}

/// One builder key resolved before mutating dialog state, so the run draft
/// borrow never overlaps the state mutation.
enum RunKeyAction {
    None,
    OpenExecutable,
    OpenArgument,
    OpenEnvironments,
    OpenWorkingDirectory,
    OpenTimeout,
    ToggleCapture,
    OpenConfirm,
    PopArgument,
    ClearOutcome,
}

#[allow(clippy::too_many_lines)] // Flat builder key router; each row action is explicit.
fn handle_run_key(state: &mut AppState, key: KeyEvent) {
    if key.code == KeyCode::Esc {
        state.projects.run = None;
        return;
    }
    let action = {
        let Some(run) = state.projects.run.as_mut() else {
            return;
        };
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                run.focus = (run.focus + 1) % RUN_ROWS;
                RunKeyAction::None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                run.focus = (run.focus + RUN_ROWS - 1) % RUN_ROWS;
                RunKeyAction::None
            }
            KeyCode::Enter => match run.focus {
                0 => RunKeyAction::OpenExecutable,
                1 => RunKeyAction::OpenArgument,
                2 => RunKeyAction::OpenEnvironments,
                3 => RunKeyAction::OpenWorkingDirectory,
                4 => RunKeyAction::OpenTimeout,
                5 => RunKeyAction::ToggleCapture,
                _ => RunKeyAction::OpenConfirm,
            },
            KeyCode::Char('e') => RunKeyAction::OpenExecutable,
            KeyCode::Char('a') => RunKeyAction::OpenArgument,
            KeyCode::Char('v') => RunKeyAction::OpenEnvironments,
            KeyCode::Char('w') => RunKeyAction::OpenWorkingDirectory,
            KeyCode::Char('t') => RunKeyAction::OpenTimeout,
            KeyCode::Char('o') => RunKeyAction::ToggleCapture,
            KeyCode::Char('r') => RunKeyAction::OpenConfirm,
            KeyCode::Char('x') => RunKeyAction::PopArgument,
            KeyCode::Char('c') => RunKeyAction::ClearOutcome,
            KeyCode::PageDown => {
                run.outcome_scroll = run.outcome_scroll.saturating_add(5);
                RunKeyAction::None
            }
            KeyCode::PageUp => {
                run.outcome_scroll = run.outcome_scroll.saturating_sub(5);
                RunKeyAction::None
            }
            _ => RunKeyAction::None,
        }
    };
    match action {
        RunKeyAction::None => {}
        RunKeyAction::OpenExecutable => {
            let initial = state
                .projects
                .run
                .as_ref()
                .map(|run| run.executable.clone())
                .unwrap_or_default();
            open_text(
                state,
                "Executable (absolute path or PATH name)",
                false,
                MAX_ARG_CHARS,
                TextAction::RunExecutable,
                &initial,
            );
        }
        RunKeyAction::OpenArgument => open_text(
            state,
            "Argument to append (one argv element)",
            false,
            MAX_ARG_CHARS,
            TextAction::RunArgument,
            "",
        ),
        RunKeyAction::OpenEnvironments => open_run_environment_picker(state),
        RunKeyAction::OpenWorkingDirectory => {
            let initial = state
                .projects
                .run
                .as_ref()
                .map(|run| run.working_directory.clone())
                .unwrap_or_default();
            open_text(
                state,
                "Working directory (empty uses the process directory)",
                false,
                MAX_ARG_CHARS,
                TextAction::RunWorkingDirectory,
                &initial,
            );
        }
        RunKeyAction::OpenTimeout => {
            let initial = state.projects.run.as_ref().map_or_else(String::new, |run| {
                run.timeout_ms.map_or_else(String::new, |milliseconds| {
                    (milliseconds / 1000).to_string()
                })
            });
            open_text(
                state,
                "Timeout in seconds (0 disables)",
                false,
                MAX_TIMEOUT_CHARS,
                TextAction::RunTimeout,
                &initial,
            );
        }
        RunKeyAction::ToggleCapture => {
            if let Some(run) = state.projects.run.as_mut() {
                run.capture_output = !run.capture_output;
            }
        }
        RunKeyAction::OpenConfirm => open_run_confirm(state),
        RunKeyAction::PopArgument => {
            if let Some(run) = state.projects.run.as_mut() {
                run.arguments.pop();
            }
        }
        RunKeyAction::ClearOutcome => {
            if let Some(run) = state.projects.run.as_mut() {
                run.outcome = None;
                run.outcome_scroll = 0;
            }
        }
    }
}

fn open_run_environment_picker(state: &mut AppState) {
    let Some(run) = state.projects.run.as_ref() else {
        return;
    };
    let rows: Vec<(String, String)> = state
        .projects
        .environments
        .iter()
        .map(|environment| {
            let marker = if run.environment_ids.contains(&environment.id) {
                "[x]"
            } else {
                "[ ]"
            };
            (
                environment.id.clone(),
                format!("{marker} {}", environment.name),
            )
        })
        .collect();
    if rows.is_empty() {
        state.set_status("No environments available in this project.", true);
        return;
    }
    open_picker(
        state,
        "Run environments · Enter toggles · Esc done",
        rows,
        PickerPurpose::RunEnvironment,
    );
}

fn open_run_confirm(state: &mut AppState) {
    let Some(project) = project(state) else {
        state.set_status("No project selected.", true);
        return;
    };
    let Some(run) = state.projects.run.as_ref() else {
        return;
    };
    if run.executable.trim().is_empty() {
        state.set_status("Set an executable before running.", true);
        return;
    }
    if run.environment_ids.is_empty() {
        state.set_status("Select at least one environment before running.", true);
        return;
    }
    let environment_names: Vec<String> = state
        .projects
        .environments
        .iter()
        .filter(|environment| run.environment_ids.contains(&environment.id))
        .map(|environment| environment.name.clone())
        .collect();
    let sensitive_total: usize = state
        .projects
        .environments
        .iter()
        .filter(|environment| run.environment_ids.contains(&environment.id))
        .map(|environment| environment.sensitive_count)
        .sum();
    let mut lines = vec![
        format!("Project: {}", project.name),
        format!("Environments: {}", environment_names.join(", ")),
        format!("Executable: {}", run.executable),
        format!(
            "Arguments ({}): {}",
            run.arguments.len(),
            if run.arguments.is_empty() {
                "<none>".to_owned()
            } else {
                run.arguments.join(" ")
            }
        ),
        format!(
            "Timeout: {}",
            run.timeout_ms.map_or_else(
                || "disabled".to_owned(),
                |milliseconds| format!("{}s", milliseconds / 1000)
            )
        ),
        "The child receives resolved values in its environment; this is process hygiene, not a sandbox.".to_owned(),
    ];
    if !run.capture_output {
        lines.push("Output capture is off: the child writes directly to this terminal.".to_owned());
    }
    if sensitive_total > 0 {
        lines.push(format!(
            "{sensitive_total} sensitive variable(s) resolve into the child environment; credential references enforce their reveal policy."
        ));
    }
    lines.push("Enter runs the command; Esc cancels.".to_owned());
    open_confirm(
        state,
        "Managed execution",
        lines,
        ConfirmAction::RunExecution,
    );
}

/// Executes the built command synchronously on the interface thread. The
/// child's output is captured and redacted by the service; no secret value is
/// rendered here.
fn execute_run(org: &OrgServices, state: &mut AppState) {
    let Some(project) = project(state) else {
        state.set_status("No project selected.", true);
        return;
    };
    let Some(run) = state.projects.run.as_ref() else {
        return;
    };
    if run.executable.trim().is_empty() || run.environment_ids.is_empty() {
        state.set_status(
            "Executable and at least one environment are required.",
            true,
        );
        return;
    }
    let request = ManagedRunRequest {
        vault_id: None,
        profile_id: org.key_context.profile_id.clone(),
        project: project.id,
        environments: run.environment_ids.iter().cloned().collect(),
        executable: run.executable.trim().to_owned(),
        arguments: run.arguments.clone(),
        working_directory: (!run.working_directory.trim().is_empty())
            .then(|| PathBuf::from(run.working_directory.trim())),
        run_configuration_id: None,
        conflict_strategy: None,
        confirmed: true,
        timeout_ms: run.timeout_ms,
        capture_output: run.capture_output,
        request_source: "tui".to_owned(),
        agent_id: None,
    };
    match org.execution.run_managed(request) {
        Ok(result) => {
            let outcome = RunOutcome {
                status: result.status.clone(),
                exit_code: result.exit_code,
                duration_ms: result.duration_ms,
                timed_out: result.timed_out,
                output_limit: result.output_limit,
                stdout: output_lines(result.stdout.as_ref()),
                stderr: output_lines(result.stderr.as_ref()),
            };
            if let Some(run) = state.projects.run.as_mut() {
                run.outcome = Some(outcome);
                run.outcome_scroll = 0;
            }
            state.set_status(
                format!(
                    "Execution {} finished: {}.",
                    result.execution_id, result.status
                ),
                result.exit_code.is_some_and(|code| code != 0),
            );
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

/// Converts captured bytes into sanitized display lines. The service already
/// redacted resolved secret values; control content is removed again here
/// because terminal output is hostile.
fn output_lines(bytes: Option<&Zeroizing<Vec<u8>>>) -> Vec<String> {
    let Some(bytes) = bytes else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(bytes);
    text.lines()
        .map(|line| {
            crate::presentation::terminal::sanitize_control_text(line).replace('\t', "    ")
        })
        .collect()
}

fn open_text(
    state: &mut AppState,
    title: impl Into<String>,
    masked: bool,
    bound: usize,
    action: TextAction,
    initial: &str,
) {
    let return_mode = if state.mode == Mode::ConfirmDialog {
        Mode::Normal
    } else {
        state.mode
    };
    state.dialog = Some(Dialog::Text(TextDialog {
        title: title.into(),
        buffer: Zeroizing::new(initial.to_owned()),
        masked,
        bound,
        cursor: initial.len(),
        action,
        return_mode,
    }));
    state.mode = Mode::ConfirmDialog;
}

fn open_multiline(
    state: &mut AppState,
    title: impl Into<String>,
    masked: bool,
    action: TextAction,
    initial: &str,
) {
    let return_mode = if state.mode == Mode::ConfirmDialog {
        Mode::Normal
    } else {
        state.mode
    };
    state.dialog = Some(Dialog::Multiline(MultilineDialog {
        title: title.into(),
        editor: NoteTextEditor::new(initial.to_owned()),
        masked,
        action,
        return_mode,
    }));
    state.mode = Mode::ConfirmDialog;
}

fn open_picker(
    state: &mut AppState,
    title: impl Into<String>,
    rows: Vec<(String, String)>,
    purpose: PickerPurpose,
) {
    let return_mode = if state.mode == Mode::ConfirmDialog {
        Mode::Normal
    } else {
        state.mode
    };
    state.dialog = Some(Dialog::ListPicker(ListPicker {
        title: title.into(),
        rows,
        index: 0,
        purpose,
        return_mode,
    }));
    state.mode = Mode::ConfirmDialog;
}

fn open_confirm(
    state: &mut AppState,
    title: impl Into<String>,
    lines: Vec<String>,
    action: ConfirmAction,
) {
    let return_mode = if state.mode == Mode::ConfirmDialog {
        Mode::Normal
    } else {
        state.mode
    };
    state.dialog = Some(Dialog::Confirm(ConfirmDialog {
        title: title.into(),
        lines,
        action,
        return_mode,
    }));
    state.mode = Mode::ConfirmDialog;
}

/// Clears staged buffers when a picker is cancelled.
pub(crate) fn picker_cancelled(state: &mut AppState, purpose: &PickerPurpose) {
    match purpose {
        PickerPurpose::DotenvStrategy => state.projects.pending_dotenv = None,
        PickerPurpose::CredentialReference | PickerPurpose::CredentialField => {
            state.projects.pending_credential = None;
            state.projects.pending_variable = None;
        }
        PickerPurpose::ProjectDuplicateValues => state.projects.pending_project_name = None,
        _ => {}
    }
}

/// Routes project-specific text submissions. Returns `None` when handled and
/// the untouched buffer when the action belongs to another workspace, so
/// exactly one scope owns the zeroizing buffer at a time.
// The buffer is taken by value deliberately: ownership of the zeroizing
// secret buffer transfers into this function so exactly one scope is
// responsible for dropping (and thereby zeroizing) it.
#[allow(clippy::needless_pass_by_value)]
#[allow(clippy::too_many_lines)] // Flat dialog router; each arm is one service call.
pub(crate) fn submit_text(
    org: &OrgServices,
    state: &mut AppState,
    action: TextAction,
    buffer: Zeroizing<String>,
) -> Option<Zeroizing<String>> {
    match action {
        TextAction::ProjectCreateName => {
            match org.projects.create(None, buffer.trim(), None, None, None) {
                Ok(receipt) => {
                    refresh(org, state);
                    select_project(state, &receipt.project_id);
                    refresh_environments(org, state);
                    state.set_status("Project created.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            None
        }
        TextAction::ProjectRename => {
            let project = project(state)?;
            match org.projects.rename(None, &project.id, buffer.trim()) {
                Ok(_) => {
                    refresh(org, state);
                    state.set_status("Project renamed.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            None
        }
        TextAction::ProjectDescription => {
            let project = project(state)?;
            let description = Some(buffer.trim().to_owned()).filter(|text| !text.is_empty());
            match org.projects.update(
                None,
                &project.id,
                project.revision,
                None,
                Some(description),
                None,
                None,
                None,
            ) {
                Ok(_) => {
                    refresh(org, state);
                    state.set_status("Project description updated.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            None
        }
        TextAction::ProjectDuplicateName => {
            state.projects.pending_project_name = Some(buffer.trim().to_owned());
            open_picker(
                state,
                "Duplicate project · direct values",
                vec![
                    (
                        "strip".to_owned(),
                        "Strip direct values (recommended)".to_owned(),
                    ),
                    (
                        "copy".to_owned(),
                        "Copy direct values (explicit authorization)".to_owned(),
                    ),
                ],
                PickerPurpose::ProjectDuplicateValues,
            );
            None
        }
        TextAction::ProjectFilter => {
            buffer.trim().clone_into(&mut state.projects.filter);
            state.projects.project_selected = 0;
            refresh(org, state);
            None
        }
        TextAction::EnvironmentCreateName => {
            let project = project(state)?;
            match org
                .environments
                .create(None, &project.id, buffer.trim(), None, None)
            {
                Ok(receipt) => {
                    refresh_environments(org, state);
                    select_environment(state, &receipt.environment_id);
                    refresh_environment_details(org, state);
                    state.set_status("Environment created.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            None
        }
        TextAction::EnvironmentRename => {
            let (Some(project), Some(environment)) = (project(state), environment(state)) else {
                return None;
            };
            match org.environments.update_metadata(
                None,
                &project.id,
                &environment.id,
                environment.revision,
                Some(buffer.trim()),
                None,
                None,
            ) {
                Ok(_) => {
                    refresh_environments(org, state);
                    state.set_status("Environment renamed.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            None
        }
        TextAction::EnvironmentDescription => {
            let (Some(project), Some(environment)) = (project(state), environment(state)) else {
                return None;
            };
            let description = Some(buffer.trim().to_owned()).filter(|text| !text.is_empty());
            match org.environments.update_metadata(
                None,
                &project.id,
                &environment.id,
                environment.revision,
                None,
                Some(description),
                None,
            ) {
                Ok(_) => {
                    refresh_environments(org, state);
                    state.set_status("Environment description updated.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            None
        }
        TextAction::EnvironmentCloneName => {
            let (Some(project), Some(environment)) = (project(state), environment(state)) else {
                return None;
            };
            match org.environments.clone_environment(
                None,
                &project.id,
                &environment.id,
                buffer.trim(),
            ) {
                Ok(receipt) => {
                    refresh_environments(org, state);
                    select_environment(state, &receipt.environment_id);
                    refresh_environment_details(org, state);
                    state.set_status("Environment cloned.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            None
        }
        TextAction::DotenvPath => {
            match read_dotenv_file(buffer.trim()) {
                Ok(bytes) => begin_import(org, state, bytes),
                Err(error) => state.set_status(error, true),
            }
            None
        }
        TextAction::DotenvContent => {
            begin_import(org, state, buffer.as_bytes().to_vec());
            None
        }
        TextAction::VariableName => {
            state.projects.pending_variable = Some(VariableDraft::New {
                name: buffer.trim().to_owned(),
            });
            open_picker(
                state,
                "Variable value source",
                vec![
                    (
                        "direct".to_owned(),
                        "Direct value (stored encrypted)".to_owned(),
                    ),
                    (
                        "reference".to_owned(),
                        "Credential field reference".to_owned(),
                    ),
                ],
                PickerPurpose::VariableSource,
            );
            None
        }
        TextAction::VariableRename => {
            let (Some(project), Some(environment), Some(variable)) =
                (project(state), environment(state), variable(state))
            else {
                return None;
            };
            match org.environments.update_variable(
                None,
                &project.id,
                &environment.id,
                &variable.name,
                EnvironmentVariableUpdate {
                    rename: Some(buffer.trim().to_owned()),
                    ..EnvironmentVariableUpdate::default()
                },
            ) {
                Ok(_) => {
                    refresh_environment_details(org, state);
                    state.set_status("Variable renamed.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            None
        }
        TextAction::VariableValue => {
            let draft = state.projects.pending_variable.take()?;
            let (Some(project), Some(environment)) = (project(state), environment(state)) else {
                return None;
            };
            let source = EnvironmentVariableSourceInput::Direct { value: buffer };
            let result = if draft.is_new() {
                org.environments.add_variable(
                    None,
                    &project.id,
                    &environment.id,
                    EnvironmentVariableInput {
                        name: draft.name().to_owned(),
                        source,
                        sensitive: true,
                        description: None,
                        required: false,
                    },
                )
            } else {
                org.environments.update_variable(
                    None,
                    &project.id,
                    &environment.id,
                    draft.name(),
                    EnvironmentVariableUpdate {
                        source: Some(source),
                        sensitive: Some(true),
                        ..EnvironmentVariableUpdate::default()
                    },
                )
            };
            match result {
                Ok(_) => {
                    refresh_environment_details(org, state);
                    state.set_status("Variable value stored (masked).", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            None
        }
        TextAction::VariableDescription => {
            let (Some(project), Some(environment), Some(variable)) =
                (project(state), environment(state), variable(state))
            else {
                return None;
            };
            let description = Some(buffer.trim().to_owned()).filter(|text| !text.is_empty());
            match org.environments.update_variable(
                None,
                &project.id,
                &environment.id,
                &variable.name,
                EnvironmentVariableUpdate {
                    description: Some(description),
                    ..EnvironmentVariableUpdate::default()
                },
            ) {
                Ok(_) => {
                    refresh_environment_details(org, state);
                    state.set_status("Variable description updated.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            None
        }
        TextAction::RunExecutable => {
            if let Some(run) = state.projects.run.as_mut() {
                buffer.trim().clone_into(&mut run.executable);
            }
            None
        }
        TextAction::RunArgument => {
            if let Some(run) = state.projects.run.as_mut()
                && !buffer.trim().is_empty()
            {
                run.arguments.push(buffer.trim().to_owned());
            }
            None
        }
        TextAction::RunWorkingDirectory => {
            if let Some(run) = state.projects.run.as_mut() {
                buffer.trim().clone_into(&mut run.working_directory);
            }
            None
        }
        TextAction::RunTimeout => {
            let seconds = buffer.trim().parse::<u64>().unwrap_or(0);
            if let Some(run) = state.projects.run.as_mut() {
                run.timeout_ms = (seconds > 0).then_some(seconds.saturating_mul(1000));
            }
            None
        }
        _ => Some(buffer),
    }
}

fn read_dotenv_file(path: &str) -> Result<Vec<u8>, String> {
    if path.is_empty() {
        return Err("A .env file path is required.".to_owned());
    }
    let metadata =
        std::fs::metadata(path).map_err(|error| format!("Cannot read {path}: {error}"))?;
    if metadata.len() > MAX_DOTENV_BYTES {
        return Err(".env file exceeds the 1 MiB import bound.".to_owned());
    }
    std::fs::read(path).map_err(|error| format!("Cannot read {path}: {error}"))
}

fn begin_import(org: &OrgServices, state: &mut AppState, bytes: Vec<u8>) {
    if bytes.is_empty() {
        state.set_status("No .env content to import.", true);
        return;
    }
    if bytes.len() as u64 > MAX_DOTENV_BYTES {
        state.set_status(".env content exceeds the 1 MiB import bound.", true);
        return;
    }
    let (Some(project), Some(environment)) = (project(state), environment(state)) else {
        state.set_status("Select a project and environment before importing.", true);
        return;
    };
    match org
        .environments
        .preview_dotenv_import(None, &project.id, &environment.id, &bytes)
    {
        Ok(preview) => {
            let mut lines = Vec::new();
            if !preview.valid {
                for error in &preview.errors {
                    lines.push(format!("error: {error}"));
                }
                "Import preview · invalid".clone_into(&mut state.projects.report_title);
                state.projects.report_lines = lines;
                state.projects.report_scroll = 0;
                state.set_status("Import preview has errors; nothing was applied.", true);
                return;
            }
            let conflicts = preview
                .variables
                .iter()
                .filter(|variable| variable.conflict)
                .count();
            lines.push(format!(
                "{} variable(s) parsed; {} conflict(s) with the current environment.",
                preview.variables.len(),
                conflicts
            ));
            for variable in &preview.variables {
                lines.push(format!("  {}  {}", variable.name, variable.action));
            }
            lines.push("Choose a conflict strategy to apply the import.".to_owned());
            "Import preview".clone_into(&mut state.projects.report_title);
            state.projects.report_lines = lines;
            state.projects.report_scroll = 0;
            state.projects.pending_dotenv = Some(Zeroizing::new(bytes));
            open_picker(
                state,
                "Import conflict strategy",
                vec![
                    (
                        "reject".to_owned(),
                        "Reject on conflict (no partial import)".to_owned(),
                    ),
                    (
                        "skip".to_owned(),
                        "Keep existing values (skip conflicts)".to_owned(),
                    ),
                    ("replace".to_owned(), "Overwrite existing values".to_owned()),
                ],
                PickerPurpose::DotenvStrategy,
            );
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

/// Routes project-specific picker submissions. Returns true when handled.
#[allow(clippy::too_many_lines)] // Flat picker router; each arm is one service call.
pub(crate) fn submit_picker(
    org: &OrgServices,
    state: &mut AppState,
    purpose: &PickerPurpose,
    value: &str,
) -> bool {
    match purpose {
        PickerPurpose::DotenvSource => {
            if value == "file" {
                open_text(
                    state,
                    ".env file path",
                    false,
                    MAX_ARG_CHARS,
                    TextAction::DotenvPath,
                    "",
                );
            } else {
                open_multiline(
                    state,
                    ".env content · Ctrl-S applies · Esc cancels",
                    true,
                    TextAction::DotenvContent,
                    "",
                );
            }
            true
        }
        PickerPurpose::DotenvStrategy => {
            let strategy = match value {
                "skip" => DotenvConflictStrategy::Skip,
                "replace" => DotenvConflictStrategy::Replace,
                _ => DotenvConflictStrategy::Reject,
            };
            let Some(bytes) = state.projects.pending_dotenv.take() else {
                state.set_status("No staged .env content; import cancelled.", true);
                return true;
            };
            let (Some(project), Some(environment)) = (project(state), environment(state)) else {
                return true;
            };
            match org.environments.import_dotenv(
                None,
                &project.id,
                &environment.id,
                &bytes,
                strategy,
            ) {
                Ok(receipt) => {
                    refresh_environments(org, state);
                    "Import applied".clone_into(&mut state.projects.report_title);
                    state.projects.report_lines = vec![
                        format!("Added: {}", receipt.added),
                        format!("Updated: {}", receipt.updated),
                        format!("Skipped: {}", receipt.skipped),
                        format!(
                            "Environment revision: {}",
                            receipt.mutation.environment_revision
                        ),
                        "Esc closes this report.".to_owned(),
                    ];
                    state.projects.report_scroll = 0;
                    state.set_status("Import applied.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            true
        }
        PickerPurpose::CompareEnvironment => {
            let (Some(project), Some(left)) = (project(state), environment(state)) else {
                return true;
            };
            match org.environments.compare(None, &project.id, &left.id, value) {
                Ok(comparison) => {
                    let right_name = state
                        .projects
                        .environments
                        .iter()
                        .find(|environment| environment.id == value)
                        .map_or_else(|| value.to_owned(), |environment| environment.name.clone());
                    let mut lines = vec![
                        format!("Left: {} ({})", left.name, comparison.left_environment_id),
                        format!("Right: {right_name} ({})", comparison.right_environment_id),
                        format!("Differences: {}", comparison.differences),
                        format!("Generated: {}", comparison.generated_at),
                    ];
                    for entry in &comparison.entries {
                        lines.push(format!(
                            "  {:<32} {}{}{}",
                            entry.variable_name,
                            entry.state,
                            if entry.value_changed {
                                " · value changed"
                            } else {
                                ""
                            },
                            if entry.sensitivity_changed {
                                " · sensitivity changed"
                            } else {
                                ""
                            }
                        ));
                    }
                    lines.push("Esc closes this report.".to_owned());
                    "Environment comparison".clone_into(&mut state.projects.report_title);
                    state.projects.report_lines = lines;
                    state.projects.report_scroll = 0;
                    state.set_status("Comparison complete.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            true
        }
        PickerPurpose::VariableSource => {
            if value == "direct" {
                open_text(
                    state,
                    "Variable value (masked)",
                    true,
                    MAX_VALUE_CHARS,
                    TextAction::VariableValue,
                    "",
                );
            } else if let Some(draft) = state.projects.pending_variable.clone() {
                start_reference_picker(org, state, draft);
            }
            true
        }
        PickerPurpose::CredentialReference => {
            state.projects.pending_credential = Some(value.to_owned());
            let reference = CredentialReference::Id(value.to_owned());
            match org
                .projects
                .credential_service()
                .get_credential_details(None, &reference)
            {
                Ok(details) => {
                    let rows: Vec<(String, String)> = details
                        .fields
                        .iter()
                        .map(|field| {
                            (
                                field.key.as_str().to_owned(),
                                format!(
                                    "{} ({}){}",
                                    field.label,
                                    field.key.as_str(),
                                    if field.sensitive { " · sensitive" } else { "" }
                                ),
                            )
                        })
                        .collect();
                    if rows.is_empty() {
                        state.set_status("The credential has no fields.", true);
                        return true;
                    }
                    open_picker(
                        state,
                        "Credential field reference",
                        rows,
                        PickerPurpose::CredentialField,
                    );
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            true
        }
        PickerPurpose::CredentialField => {
            let (Some(credential), Some(draft)) = (
                state.projects.pending_credential.clone(),
                state.projects.pending_variable.clone(),
            ) else {
                return true;
            };
            let (Some(project), Some(environment)) = (project(state), environment(state)) else {
                return true;
            };
            let source = EnvironmentVariableSourceInput::CredentialReference {
                credential_id: credential,
                field_key: value.to_owned(),
            };
            let result = if draft.is_new() {
                org.environments.add_variable(
                    None,
                    &project.id,
                    &environment.id,
                    EnvironmentVariableInput {
                        name: draft.name().to_owned(),
                        source,
                        sensitive: false,
                        description: None,
                        required: false,
                    },
                )
            } else {
                org.environments.update_variable(
                    None,
                    &project.id,
                    &environment.id,
                    draft.name(),
                    EnvironmentVariableUpdate {
                        source: Some(source),
                        ..EnvironmentVariableUpdate::default()
                    },
                )
            };
            state.projects.pending_credential = None;
            match result {
                Ok(_) => {
                    refresh_environment_details(org, state);
                    state.set_status("Variable reference updated.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            true
        }
        PickerPurpose::ProjectDuplicateValues => {
            let Some(name) = state.projects.pending_project_name.take() else {
                return true;
            };
            let Some(project) = project(state) else {
                return true;
            };
            let copy_values = value == "copy";
            match org
                .projects
                .duplicate(None, &project.id, &name, copy_values, copy_values)
            {
                Ok(receipt) => {
                    refresh(org, state);
                    select_project(state, &receipt.project_id);
                    refresh_environments(org, state);
                    state.set_status("Project duplicated.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            true
        }
        PickerPurpose::RunEnvironment => {
            if let Some(run) = state.projects.run.as_mut()
                && !run.environment_ids.remove(value)
            {
                run.environment_ids.insert(value.to_owned());
            }
            open_run_environment_picker(state);
            true
        }
        _ => false,
    }
}

fn start_reference_picker(org: &OrgServices, state: &mut AppState, draft: VariableDraft) {
    let request = ListCredentialsRequest {
        vault_id: None,
        case_sensitive: false,
        query: None,

        tags: Vec::new(),
        tag_match: TagMatch::Any,
        without_tags: false,
        folder: None,
        unfiled: false,
        include_descendants: true,
        include_removed: false,
        sort: CredentialSort::Name,
        direction: SortDirection::Ascending,
        offset: 0,
        limit: 100,
    };
    match org.projects.credential_service().list_credentials(&request) {
        Ok(page) => {
            let rows: Vec<(String, String)> = page
                .items
                .iter()
                .map(|credential| (credential.id.as_str().to_owned(), credential.name.clone()))
                .collect();
            if rows.is_empty() {
                state.set_status("No credentials are available to reference.", true);
                return;
            }
            state.projects.pending_variable = Some(draft);
            open_picker(
                state,
                "Credential to reference",
                rows,
                PickerPurpose::CredentialReference,
            );
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

/// Routes project-specific confirmations. Returns true when handled.
pub(crate) fn confirm(org: &OrgServices, state: &mut AppState, action: ConfirmAction) -> bool {
    match action {
        ConfirmAction::RemoveProject => {
            let Some(project) = project(state) else {
                return true;
            };
            match org.projects.remove(None, &project.id, &project.name) {
                Ok(_) => {
                    refresh(org, state);
                    state.set_status("Project removed.", false);
                }
                Err(error) => state.set_status(
                    format!(
                        "{error} (projects referenced by execution or usage history cannot be removed)"
                    ),
                    true,
                ),
            }
            true
        }
        ConfirmAction::RemoveEnvironment => {
            let (Some(project), Some(environment)) = (project(state), environment(state)) else {
                return true;
            };
            match org.environments.remove(
                None,
                &project.id,
                &environment.id,
                &environment.name,
            ) {
                Ok(_) => {
                    refresh_environments(org, state);
                    state.set_status("Environment removed.", false);
                }
                Err(error) => state.set_status(
                    format!(
                        "{error} (environments referenced by execution or usage history cannot be removed)"
                    ),
                    true,
                ),
            }
            true
        }
        ConfirmAction::RemoveVariable => {
            let (Some(project), Some(environment), Some(variable)) =
                (project(state), environment(state), variable(state))
            else {
                return true;
            };
            match org.environments.remove_variable(
                None,
                &project.id,
                &environment.id,
                &variable.name,
                Some(&variable.name),
            ) {
                Ok(_) => {
                    refresh_environment_details(org, state);
                    state.set_status("Variable removed.", false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
            true
        }
        ConfirmAction::RunExecution => {
            execute_run(org, state);
            true
        }
        _ => false,
    }
}

/// Handles one key event for a multiline dialog document.
pub(crate) fn multiline_key(dialog: &mut MultilineDialog, key: KeyEvent) -> MultilineAction {
    use ratatui::crossterm::event::KeyModifiers;
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Esc => MultilineAction::Cancel,
        KeyCode::Char('s' | 'S') | KeyCode::Enter if ctrl => MultilineAction::Submit,
        KeyCode::Enter => {
            dialog.editor.insert_newline();
            MultilineAction::Continue
        }
        KeyCode::Tab => {
            dialog.editor.insert_tab();
            MultilineAction::Continue
        }
        KeyCode::Backspace => {
            dialog.editor.backspace();
            MultilineAction::Continue
        }
        KeyCode::Delete => {
            dialog.editor.delete_forward();
            MultilineAction::Continue
        }
        KeyCode::Left => {
            dialog.editor.move_left(false);
            MultilineAction::Continue
        }
        KeyCode::Right => {
            dialog.editor.move_right(false);
            MultilineAction::Continue
        }
        KeyCode::Up => {
            dialog.editor.move_vertical(false, false);
            MultilineAction::Continue
        }
        KeyCode::Down => {
            dialog.editor.move_vertical(true, false);
            MultilineAction::Continue
        }
        KeyCode::Home => {
            dialog.editor.move_home(false);
            MultilineAction::Continue
        }
        KeyCode::End => {
            dialog.editor.move_end(false);
            MultilineAction::Continue
        }
        KeyCode::Char(character) if !ctrl => {
            dialog.editor.insert_char(character);
            MultilineAction::Continue
        }
        _ => MultilineAction::Continue,
    }
}

/// Trims a report to a window around a scroll offset for fixed-height panes.
#[must_use]
pub(crate) fn report_window(lines: &[String], scroll: usize, height: usize) -> Vec<String> {
    if height == 0 {
        return Vec::new();
    }
    lines.iter().skip(scroll).take(height).cloned().collect()
}

/// Number of history rows the details pane can show.
#[must_use]
pub(crate) fn history_rows() -> usize {
    HISTORY_ROWS
}

#[cfg(test)]
mod tests {
    use super::{ProjectFocus, RunDraft, VariableDraft, clamp, step};

    #[test]
    fn focus_cycles_both_directions() {
        let mut focus = ProjectFocus::Project;
        for expected in [
            ProjectFocus::Environment,
            ProjectFocus::Variable,
            ProjectFocus::Project,
        ] {
            focus = focus.next();
            assert_eq!(focus, expected);
        }
        assert_eq!(ProjectFocus::Project.previous(), ProjectFocus::Variable);
        assert_eq!(ProjectFocus::Variable.previous(), ProjectFocus::Environment);
        assert_eq!(ProjectFocus::Environment.previous(), ProjectFocus::Project);
    }

    #[test]
    fn selection_stepping_clamps_at_bounds() {
        assert_eq!(step(0, 1, 3), 1);
        assert_eq!(step(2, 1, 3), 2);
        assert_eq!(step(0, -1, 3), 0);
        assert_eq!(step(0, 1, 0), 0);
        let mut index = 5;
        clamp(&mut index, 2);
        assert_eq!(index, 1);
        clamp(&mut index, 0);
        assert_eq!(index, 0);
    }

    #[test]
    fn run_draft_keeps_argv_elements_separate() {
        let mut run = RunDraft::new(Some("env_1"));
        run.arguments.push("two words".to_owned());
        run.arguments.push("--flag".to_owned());
        assert_eq!(run.arguments.len(), 2);
        assert_eq!(run.arguments[0], "two words");
        assert!(run.environment_ids.contains("env_1"));
        assert_eq!(RunDraft::row_label(0), "Executable");
        assert_eq!(run.row_value()[1], "two words --flag");
    }

    #[test]
    fn variable_draft_tracks_new_versus_update() {
        let new = VariableDraft::New {
            name: "TOKEN".to_owned(),
        };
        assert!(new.is_new());
        assert_eq!(new.name(), "TOKEN");
        let update = VariableDraft::Update {
            name: "TOKEN".to_owned(),
        };
        assert!(!update.is_new());
    }
}
