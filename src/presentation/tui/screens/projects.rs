//! Projects workspace rendering: project list, environment tabs, variable
//! metadata, history, reports, and the managed-run builder.
//!
//! Every value rendered here is non-secret metadata or an already-redacted
//! captured line; direct variable values are never present in presentation
//! state, so they cannot be rendered even by mistake.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph, Wrap};

use super::super::components::{cell, centered, pad, pane_block, window_start};
use super::super::projects::{ProjectFocus, RunDraft, history_rows, report_window};
use super::super::state::AppState;
use super::super::theme::Theme;

/// Minimum width for the three-column layout.
const WIDE: u16 = 110;
/// Rows reserved for the selected-variable metadata block.
const DETAIL_ROWS: u16 = 6;

fn selection_style(theme: Theme, selected: bool) -> Style {
    if selected {
        theme.selection()
    } else {
        theme.body()
    }
}

/// Renders the projects workspace, adapting to narrow terminals by stacking
/// panes vertically instead of squeezing columns.
pub(super) fn render(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    if area.width >= WIDE {
        let panes = Layout::horizontal([
            Constraint::Percentage(26),
            Constraint::Percentage(24),
            Constraint::Percentage(50),
        ])
        .split(area);
        render_project_list(frame, state, theme, panes[0]);
        render_environment_list(frame, state, theme, panes[1]);
        render_environment_details(frame, state, theme, panes[2]);
    } else {
        let rows = Layout::vertical([
            Constraint::Percentage(28),
            Constraint::Percentage(28),
            Constraint::Percentage(44),
        ])
        .split(area);
        render_project_list(frame, state, theme, rows[0]);
        render_environment_list(frame, state, theme, rows[1]);
        render_environment_details(frame, state, theme, rows[2]);
    }
}

fn render_project_list(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let workspace = &state.projects;
    let focused = workspace.focus == ProjectFocus::Project;
    let title = if workspace.filter.is_empty() {
        " Projects ".to_owned()
    } else {
        format!(" Projects · /{} ", workspace.filter)
    };
    let block = pane_block(&title, theme, focused);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if workspace.projects.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "No projects. Press 'n' to create one.",
                theme.hint(),
            ))),
            inner,
        );
        return;
    }
    let height = usize::from(inner.height);
    let start = window_start(workspace.projects.len(), workspace.project_selected, height);
    let lines: Vec<Line> = workspace
        .projects
        .iter()
        .enumerate()
        .skip(start)
        .take(height)
        .map(|(index, project)| {
            let selected = index == workspace.project_selected;
            Line::from(vec![
                Span::styled(
                    if selected {
                        theme.glyphs().selected
                    } else {
                        theme.glyphs().idle
                    },
                    theme.title(),
                ),
                Span::styled(cell(&project.name), selection_style(theme, selected)),
                Span::styled(
                    format!(
                        "  {} env · {} var",
                        project.environment_count, project.variable_count
                    ),
                    theme.hint(),
                ),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_environment_list(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let workspace = &state.projects;
    let focused = workspace.focus == ProjectFocus::Environment;
    let project_name = workspace
        .selected_project()
        .map_or("<none>", |project| project.name.as_str());
    let block = pane_block(
        &format!(" Environments · {} ", cell(project_name)),
        theme,
        focused,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if workspace.environments.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "No environments. Press 'n' to create one.",
                theme.hint(),
            ))),
            inner,
        );
        return;
    }
    let height = usize::from(inner.height);
    let start = window_start(
        workspace.environments.len(),
        workspace.environment_selected,
        height,
    );
    let lines: Vec<Line> = workspace
        .environments
        .iter()
        .enumerate()
        .skip(start)
        .take(height)
        .map(|(index, environment)| {
            let selected = index == workspace.environment_selected;
            let mut spans = vec![
                Span::styled(
                    if selected {
                        theme.glyphs().selected
                    } else {
                        theme.glyphs().idle
                    },
                    theme.title(),
                ),
                Span::styled(cell(&environment.name), selection_style(theme, selected)),
            ];
            if environment.is_default {
                spans.push(Span::styled(" *default", theme.title()));
            }
            spans.push(Span::styled(
                format!(
                    "  {} var · {} sens",
                    environment.variable_count, environment.sensitive_count
                ),
                theme.hint(),
            ));
            Line::from(spans)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_environment_details(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let workspace = &state.projects;
    let focused = workspace.focus == ProjectFocus::Variable;
    let title = workspace.selected_environment().map_or_else(
        || " Variables ".to_owned(),
        |environment| {
            format!(
                " Variables · {} · rev {} ",
                environment.name, environment.revision
            )
        },
    );
    let block = pane_block(&title, theme, focused);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if !workspace.report_lines.is_empty() {
        let height = usize::from(inner.height).saturating_sub(1);
        let mut lines = vec![Line::from(Span::styled(
            cell(&workspace.report_title),
            theme.title(),
        ))];
        lines.extend(
            report_window(&workspace.report_lines, workspace.report_scroll, height)
                .iter()
                .map(|line| Line::from(cell(line))),
        );
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        return;
    }

    let history_height = u16::try_from(history_rows())
        .unwrap_or(u16::MAX)
        .min(inner.height / 3);
    let sections = Layout::vertical([
        Constraint::Min(3),
        Constraint::Length(DETAIL_ROWS.min(inner.height)),
        Constraint::Length(history_height),
    ])
    .split(inner);

    render_variable_list(frame, state, theme, sections[0]);
    render_variable_detail(frame, state, theme, sections[1]);
    render_history(frame, state, theme, sections[2]);
}

fn render_variable_list(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let workspace = &state.projects;
    if workspace.variables.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "No variables. Press 'n' to add one.",
                theme.hint(),
            ))),
            area,
        );
        return;
    }
    let height = usize::from(area.height);
    let start = window_start(
        workspace.variables.len(),
        workspace.variable_selected,
        height,
    );
    let lines: Vec<Line> = workspace
        .variables
        .iter()
        .enumerate()
        .skip(start)
        .take(height)
        .map(|(index, variable)| {
            let selected = index == workspace.variable_selected;
            let source = if variable.source_kind == "direct" {
                "direct".to_owned()
            } else {
                format!(
                    "ref {}/{}",
                    variable.credential_id.as_deref().unwrap_or("-"),
                    variable.field_key.as_deref().unwrap_or("-")
                )
            };
            Line::from(vec![
                Span::styled(
                    if selected {
                        theme.glyphs().selected
                    } else {
                        theme.glyphs().idle
                    },
                    theme.title(),
                ),
                Span::styled(cell(&variable.name), selection_style(theme, selected)),
                Span::styled(
                    format!(
                        "  {source}{}{}{}",
                        if variable.sensitive {
                            " · sensitive"
                        } else {
                            ""
                        },
                        if variable.required {
                            " · required"
                        } else {
                            ""
                        },
                        if variable.empty { " · empty" } else { "" }
                    ),
                    theme.hint(),
                ),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_variable_detail(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let Some(variable) = state.projects.selected_variable() else {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "Select a variable to inspect its non-secret metadata.",
                theme.hint(),
            ))),
            area,
        );
        return;
    };
    let lines = vec![
        Line::from(vec![
            Span::styled("id      ", theme.hint()),
            Span::raw(cell(&variable.id)),
        ]),
        Line::from(vec![
            Span::styled("source  ", theme.hint()),
            Span::raw(cell(&variable.source_kind)),
            Span::raw(match (&variable.credential_id, &variable.field_key) {
                (Some(credential), Some(field)) => format!(" · {credential} · {field}"),
                _ => String::new(),
            }),
        ]),
        Line::from(vec![
            Span::styled("flags   ", theme.hint()),
            Span::raw(format!(
                "{}{}{} · rev {}",
                if variable.sensitive { "sensitive " } else { "" },
                if variable.required { "required " } else { "" },
                if variable.empty { "empty" } else { "set" },
                variable.revision
            )),
        ]),
        Line::from(vec![
            Span::styled("desc    ", theme.hint()),
            Span::raw(cell(variable.description.as_deref().unwrap_or("-"))),
        ]),
        Line::from(vec![
            Span::styled("updated ", theme.hint()),
            Span::raw(cell(&variable.updated_at)),
        ]),
    ];
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_history(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    if area.height == 0 || state.projects.history.is_empty() {
        return;
    }
    let height = usize::from(area.height);
    let mut lines = vec![Line::from(Span::styled(
        "History (h expands)",
        theme.title(),
    ))];
    lines.extend(
        state
            .projects
            .history
            .iter()
            .rev()
            .take(height.saturating_sub(1))
            .map(|entry| Line::from(Span::styled(cell(entry), theme.hint()))),
    );
    frame.render_widget(Paragraph::new(lines), area);
}

/// Renders the managed-run builder and its captured, already-redacted output.
#[allow(clippy::too_many_lines)] // One flat builder surface; rows and output share a window.
pub(super) fn render_run(frame: &mut Frame, state: &AppState, theme: Theme, run: &RunDraft) {
    let outcome_rows = run
        .outcome
        .as_ref()
        .map_or(0, |outcome| outcome.stdout.len() + outcome.stderr.len() + 6);
    let height = u16::try_from(RunDraft::row_count() + run.arguments.len() + outcome_rows + 8)
        .unwrap_or(u16::MAX)
        .min(frame.area().height.saturating_sub(2));
    let area = centered(frame.area(), 78, height);
    frame.render_widget(Clear, area);
    let project = state
        .projects
        .selected_project()
        .map_or("<none>", |project| project.name.as_str());
    let block = pane_block(&format!(" Run · {project} "), theme, true);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let values = run.row_value();
    let mut lines = Vec::new();
    for (index, value) in values.iter().enumerate() {
        let focused = index == run.focus;
        lines.push(Line::from(vec![
            Span::styled(
                if focused {
                    theme.glyphs().selected
                } else {
                    theme.glyphs().idle
                },
                theme.title(),
            ),
            Span::styled(
                pad(RunDraft::row_label(index), 20),
                selection_style(theme, focused),
            ),
            Span::styled(cell(value), theme.body()),
        ]));
    }
    let environment_names: Vec<String> = state
        .projects
        .environments
        .iter()
        .filter(|environment| run.environment_ids.contains(&environment.id))
        .map(|environment| environment.name.clone())
        .collect();
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "argv: [{}]  envs: {}",
            run.arguments
                .iter()
                .map(|argument| format!("\"{}\"", cell(argument)))
                .collect::<Vec<_>>()
                .join(", "),
            environment_names.join(", ")
        ),
        theme.hint(),
    )));
    if let Some(outcome) = &run.outcome {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "outcome: {} · exit {} · {}ms{}{}",
                outcome.status,
                outcome
                    .exit_code
                    .map_or_else(|| "-".to_owned(), |code| code.to_string()),
                outcome.duration_ms,
                if outcome.timed_out {
                    " · timed out"
                } else {
                    ""
                },
                if outcome.output_limit {
                    " · output limit"
                } else {
                    ""
                }
            ),
            theme.title(),
        )));
        let mut output: Vec<String> = Vec::new();
        if !outcome.stdout.is_empty() {
            output.push("stdout:".to_owned());
            output.extend(outcome.stdout.iter().cloned());
        }
        if !outcome.stderr.is_empty() {
            output.push("stderr:".to_owned());
            output.extend(outcome.stderr.iter().cloned());
        }
        let window = report_window(&output, run.outcome_scroll, 12);
        lines.extend(
            window
                .iter()
                .map(|line| Line::from(Span::styled(cell(line), theme.body()))),
        );
        lines.push(Line::from(Span::styled(
            "PageUp/PageDown scroll · c clear output",
            theme.hint(),
        )));
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}
