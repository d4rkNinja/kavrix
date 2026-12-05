//! Usage and execution observability rendering. Rows are already non-secret
//! metadata projections; the timeline never contains captured output.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};

use super::super::components::{cell, pad, pane_block, window_start};
use super::super::projects::report_window;
use super::super::state::AppState;
use super::super::theme::Theme;
use super::super::usage::PanelTab;

/// Renders the shared usage view: list on the left, selected detail or
/// aggregate statistics on the right.
pub(super) fn render(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    // Below 100 columns the side-by-side split leaves neither pane usable, so
    // the list stacks above the detail instead.
    if area.width >= 100 {
        let panes = Layout::horizontal([Constraint::Percentage(48), Constraint::Percentage(52)])
            .split(area);
        render_list(frame, state, theme, panes[0]);
        render_detail(frame, state, theme, panes[1]);
    } else {
        let rows =
            Layout::vertical([Constraint::Percentage(55), Constraint::Percentage(45)]).split(area);
        render_list(frame, state, theme, rows[0]);
        render_detail(frame, state, theme, rows[1]);
    }
}

#[allow(clippy::too_many_lines)] // One flat renderer for the three tab row shapes.
fn render_list(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let usage = &state.usage;
    let block = pane_block(&format!(" Usage · {} ", usage.tab.label()), theme, true);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let active_style = theme.selection();
    let dim = theme.hint();
    let mut tabs = Vec::new();
    for (index, tab) in [PanelTab::Executions, PanelTab::Events, PanelTab::Active]
        .into_iter()
        .enumerate()
    {
        if index > 0 {
            tabs.push(Span::styled("  ", dim));
        }
        let label = format!(" {} ", tab.label());
        tabs.push(Span::styled(
            if tab == usage.tab {
                format!("[{label}]")
            } else {
                label
            },
            if tab == usage.tab { active_style } else { dim },
        ));
    }
    let mut lines = vec![
        Line::from(tabs),
        Line::from(Span::styled(usage.filter_line(), dim)),
        Line::from(Span::styled(
            theme.glyphs().rule.repeat(usize::from(inner.width)),
            dim,
        )),
    ];

    let height = usize::from(inner.height).saturating_sub(lines.len());
    match usage.tab {
        PanelTab::Events => {
            if usage.events.is_empty() {
                lines.push(Line::from(Span::styled("No usage events.", dim)));
            } else {
                let start = window_start(usage.events.len(), usage.selected, height);
                for (index, event) in usage.events.iter().enumerate().skip(start).take(height) {
                    let selected = index == usage.selected;
                    lines.push(Line::from(vec![
                        Span::styled(
                            if selected {
                                theme.glyphs().selected
                            } else {
                                theme.glyphs().idle
                            },
                            theme.title(),
                        ),
                        Span::styled(
                            pad(&cell(&event.event_type), 24),
                            if selected { active_style } else { theme.body() },
                        ),
                        Span::styled(pad(&cell(&event.status), 10), dim),
                        Span::styled(cell(&event.timestamp), dim),
                    ]));
                }
            }
        }
        PanelTab::Executions | PanelTab::Active => {
            let rows = usage.rows();
            if rows.is_empty() {
                lines.push(Line::from(Span::styled(
                    if usage.tab == PanelTab::Active {
                        "No active (non-terminal) executions."
                    } else {
                        "No executions recorded."
                    },
                    dim,
                )));
            } else {
                let start = window_start(rows.len(), usage.selected, height);
                for (index, row) in rows.iter().enumerate().skip(start).take(height) {
                    let selected = index == usage.selected;
                    lines.push(Line::from(vec![
                        Span::styled(
                            if selected {
                                theme.glyphs().selected
                            } else {
                                theme.glyphs().idle
                            },
                            theme.title(),
                        ),
                        Span::styled(
                            pad(&cell(&row.status), 10),
                            if selected { active_style } else { theme.body() },
                        ),
                        Span::styled(pad(&cell(&row.project), 16), dim),
                        Span::styled(cell(&row.executable), dim),
                    ]));
                    if selected {
                        lines.push(Line::from(Span::styled(
                            format!(
                                "    {} · env {} · requested {} · {}{}",
                                cell(&row.id),
                                cell(&row.environments),
                                cell(&row.requested_at),
                                if row.duration.is_empty() {
                                    String::new()
                                } else {
                                    format!("{} ", row.duration)
                                },
                                if row.exit.is_empty() {
                                    String::new()
                                } else {
                                    format!("exit {}", row.exit)
                                }
                            ),
                            dim,
                        )));
                    }
                }
            }
        }
    }
    if usage.next_cursor.is_some() {
        lines.push(Line::from(Span::styled(
            "More rows exist; narrow the filters to page through them.",
            dim,
        )));
    }
    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_detail(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let usage = &state.usage;
    let block = pane_block(
        usage
            .detail
            .as_ref()
            .map_or(" Detail ", |detail| detail.title.as_str()),
        theme,
        false,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if let Some(detail) = &usage.detail {
        let height = usize::from(inner.height);
        let lines: Vec<Line> = report_window(&detail.lines, usage.detail_scroll, height)
            .iter()
            .map(|line| Line::from(cell(line)))
            .collect();
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        return;
    }

    let mut lines = vec![
        Line::from(Span::styled("Usage statistics", theme.title())),
        Line::from(""),
        Line::from(cell(&usage.stats_line)),
        Line::from(""),
    ];
    if usage.tab == PanelTab::Active {
        lines.push(Line::from(Span::styled(
            "Active executions are truthful non-terminal records left by a running or crashed run.",
            theme.hint(),
        )));
        lines.push(Line::from(Span::styled(
            "Termination is not offered: the engine exposes no safe authorized termination path for this interface.",
            theme.danger_style(),
        )));
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        "Enter opens the selected record · p/e/s filter · c clear · R refresh · 4 or Esc leaves this view.",
        theme.hint(),
    )));
    lines.push(Line::from(Span::styled(
        "Usage metadata is secret-free: no captured output, variable values, or credentials are stored here.",
        theme.hint(),
    )));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}
