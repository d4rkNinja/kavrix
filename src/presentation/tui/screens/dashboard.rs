//! Credentials and Projects dashboard rendering.
//!
//! Every number here comes from the shared analytics contracts in
//! `modules::activity::analytics`; this module only formats them. Charts are
//! terminal-native text, degrade to ASCII in the accessibility mode, and every
//! state also carries a word or marker so it never depends on color alone.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::modules::activity::analytics::{
    ActiveExecutionRow, AgentUsageRow, AnalyticsRange, AnalyticsSeries, AnalyticsTotals,
    CategoryCount, CredentialActivityRow, CredentialUsageRow, CredentialsDashboard, DurationStats,
    EnvironmentUsageRow, ExecutionRow, HealthFinding, OutcomeCount, ProjectFinding,
    ProjectUsageRow, ProjectsDashboard, RetentionSummary, UsageForecast,
};

use super::super::components::{cell, display_width, pad, pane_block, truncate};
use super::super::state::AppState;
use super::super::theme::Theme;

/// Renders the Credentials dashboard.
pub(super) fn render_credentials(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let block = pane_block(" Dashboard ", theme, true);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let Some(dashboard) = state.dashboard.credentials.as_ref() else {
        render_unavailable(frame, state, theme, inner, "Credentials");
        return;
    };
    let lines = credentials_lines(dashboard, theme, usize::from(inner.width));
    render_document(frame, state, inner, lines);
}

/// Renders the Projects dashboard.
pub(super) fn render_projects(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let block = pane_block(" Dashboard ", theme, true);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let Some(dashboard) = state.dashboard.projects.as_ref() else {
        render_unavailable(frame, state, theme, inner, "Projects");
        return;
    };
    let lines = projects_lines(dashboard, theme, usize::from(inner.width));
    render_document(frame, state, inner, lines);
}

/// Honest placeholder for a dashboard that has not loaded. A locked vault is
/// named as such, and every failure offers the same retry key.
fn render_unavailable(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect, label: &str) {
    let mut lines = vec![
        Line::from(Span::styled(
            cell(&format!("{label} dashboard")),
            theme.title(),
        )),
        Line::from(""),
    ];
    match &state.dashboard.error {
        Some(error) => {
            let marker = if error.locked { "LOCKED" } else { "ERROR" };
            lines.push(Line::from(Span::styled(
                format!("! {marker}: {}", cell(&error.message)),
                theme.danger_style(),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("Press R to retry.", theme.hint())));
        }
        None => lines.push(Line::from(Span::styled(
            "No dashboard data has been loaded yet. Press R to load it.",
            theme.hint(),
        ))),
    }
    frame.render_widget(Paragraph::new(lines), area);
}

/// Draws the document window, clamped to the available content.
fn render_document(frame: &mut Frame, state: &AppState, area: Rect, lines: Vec<Line<'static>>) {
    let height = usize::from(area.height);
    let start = if state.dashboard.follow_end {
        lines.len().saturating_sub(height)
    } else {
        state
            .dashboard
            .scroll
            .min(lines.len().saturating_sub(height))
    };
    let visible: Vec<Line<'static>> = lines.into_iter().skip(start).collect();
    frame.render_widget(Paragraph::new(visible), area);
}

/// Title plus the dashboard's own range and generation timestamp.
fn heading(
    title: &str,
    range: &AnalyticsRange,
    generated_at: &str,
    theme: Theme,
) -> Vec<Line<'static>> {
    vec![
        Line::from(Span::styled(cell(title), theme.title())),
        Line::from(Span::styled(
            format!(
                "{} to {} · bucket {} · generated {}",
                cell(&range.since),
                cell(&range.until),
                cell(&range.bucket),
                cell(generated_at)
            ),
            theme.hint(),
        )),
        Line::from(""),
    ]
}

fn section(title: &str, theme: Theme) -> Line<'static> {
    Line::from(Span::styled(cell(title), theme.heading()))
}

/// Adds a blank separator and a section heading.
fn push_section(lines: &mut Vec<Line<'static>>, title: &str, theme: Theme) {
    lines.push(Line::from(""));
    lines.push(section(title, theme));
}

fn empty_line(text: &str, theme: Theme) -> Line<'static> {
    Line::from(Span::styled(cell(text), theme.hint()))
}

/// One compact `label value` metric line, truncated to the pane width.
fn metric_line(entries: &[(&str, String)], theme: Theme, width: usize) -> Line<'static> {
    let text = entries
        .iter()
        .map(|(label, value)| format!("{label} {value}"))
        .collect::<Vec<_>>()
        .join(" · ");
    Line::from(Span::styled(truncate(&text, width), theme.body()))
}

/// Joins as many fields as fit, dropping trailing columns instead of cutting
/// a column in half. This is the width-aware degradation used by every table.
fn row_fields(fields: &[String], width: usize) -> String {
    let mut row = String::new();
    for field in fields.iter().filter(|field| !field.is_empty()) {
        let candidate = if row.is_empty() {
            field.clone()
        } else {
            format!("{row} · {field}")
        };
        if !row.is_empty() && display_width(&candidate) > width {
            break;
        }
        row = truncate(&candidate, width);
    }
    row
}

/// Sparkline of one series. Unicode block glyphs are used only outside the
/// ASCII accessibility mode, where every glyph stays printable ASCII.
fn sparkline(values: &[u64], width: usize, ascii: bool) -> String {
    const UNICODE: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    const ASCII: [char; 8] = ['.', ':', '-', '=', '+', '*', '#', '%'];
    if values.is_empty() || width == 0 {
        return String::new();
    }
    let glyphs = if ascii { ASCII } else { UNICODE };
    let max = values.iter().copied().max().unwrap_or(0);
    let chunk = values.len().div_ceil(width).max(1);
    let mut out = String::new();
    for group in values.chunks(chunk) {
        if out.chars().count() >= width {
            break;
        }
        let value = group.iter().copied().max().unwrap_or(0);
        let index = if max == 0 {
            0
        } else {
            usize::try_from(u128::from(value) * 7 / u128::from(max)).unwrap_or(0)
        };
        out.push(glyphs[index]);
    }
    out
}

/// Filled text bar scaled to `max`, always exactly `width` cells.
fn text_bar(value: u64, max: u64, width: usize, ascii: bool) -> String {
    if width == 0 {
        return String::new();
    }
    let width_u128 = u128::try_from(width).unwrap_or(u128::MAX);
    let filled = if max == 0 {
        0
    } else {
        usize::try_from(u128::from(value) * width_u128 / u128::from(max))
            .unwrap_or(0)
            .min(width)
    };
    let glyph = if ascii { '#' } else { '█' };
    let mut out = String::new();
    out.extend(std::iter::repeat_n(glyph, filled));
    out.extend(std::iter::repeat_n(' ', width - filled));
    out
}

/// Compact, exact duration label without floating-point rounding.
fn duration_label(ms: u64) -> String {
    if ms >= 60_000 {
        format!("{}m{}s", ms / 60_000, (ms % 60_000) / 1000)
    } else if ms >= 1_000 {
        format!("{}s", ms / 1_000)
    } else {
        format!("{ms}ms")
    }
}

fn totals_empty(totals: AnalyticsTotals) -> bool {
    totals.events == 0
        && totals.executions == 0
        && totals.deliveries == 0
        && totals.denied == 0
        && totals.duration_ms == 0
        && totals.references == 0
}

fn series_section(
    lines: &mut Vec<Line<'static>>,
    series: &AnalyticsSeries,
    values: &[u64],
    theme: Theme,
    width: usize,
) {
    push_section(lines, "Activity series", theme);
    if totals_empty(series.totals) {
        lines.push(empty_line("No recorded activity in this period.", theme));
        return;
    }
    let chart_width = width.saturating_sub(4).clamp(8, 120);
    lines.push(Line::from(Span::styled(
        sparkline(values, chart_width, theme.ascii),
        theme.title(),
    )));
    let peak = series.peak_start.as_deref().map_or_else(
        || series.peak.to_string(),
        |start| format!("{} at {}", series.peak, cell(start)),
    );
    lines.push(Line::from(Span::styled(
        format!(
            "{} buckets · peak {} · average {:.1}",
            series.buckets.len(),
            peak,
            series.average
        ),
        theme.hint(),
    )));
}

fn distribution_section(
    lines: &mut Vec<Line<'static>>,
    title: &str,
    entries: &[CategoryCount],
    theme: Theme,
    width: usize,
) {
    push_section(lines, title, theme);
    if entries.is_empty() {
        lines.push(empty_line("No operations recorded.", theme));
        return;
    }
    let max = entries.iter().map(|entry| entry.count).max().unwrap_or(0);
    let label_width = width.saturating_sub(16).clamp(8, 20);
    let bar_width = width.saturating_sub(label_width + 10).clamp(4, 28);
    for entry in entries {
        lines.push(Line::from(vec![
            Span::styled(pad(&cell(&entry.label), label_width), theme.body()),
            Span::styled(" ", theme.hint()),
            Span::styled(
                text_bar(entry.count, max, bar_width, theme.ascii),
                theme.title(),
            ),
            Span::styled(format!(" {}", entry.count), theme.hint()),
        ]));
    }
}

fn retention_line(lines: &mut Vec<Line<'static>>, retention: &RetentionSummary, theme: Theme) {
    push_section(lines, "Retention", theme);
    lines.push(Line::from(Span::styled(
        format!(
            "usage events {} / {} · executions {} / {}",
            retention.retained_events,
            retention.max_events,
            retention.retained_executions,
            retention.max_executions
        ),
        theme.hint(),
    )));
}

#[allow(clippy::too_many_lines)] // One document assembled from ordered sections.
fn credentials_lines(
    dashboard: &CredentialsDashboard,
    theme: Theme,
    width: usize,
) -> Vec<Line<'static>> {
    let mut lines = heading(
        "Credentials",
        &dashboard.range,
        &dashboard.generated_at,
        theme,
    );
    let overview = &dashboard.overview;
    lines.push(metric_line(
        &[
            ("credentials", overview.total_credentials.to_string()),
            ("references", overview.recorded_references.to_string()),
            ("referenced", overview.credentials_referenced.to_string()),
            ("denied", overview.denied_executions.to_string()),
            ("attention", overview.attention.to_string()),
            ("project-linked", overview.project_referenced.to_string()),
        ],
        theme,
        width,
    ));
    if let Some(last) = &overview.last_recorded_at {
        lines.push(Line::from(Span::styled(
            format!("last recorded {}", cell(last)),
            theme.hint(),
        )));
    }

    let values = dashboard
        .series
        .buckets
        .iter()
        .map(|bucket| bucket.references)
        .collect::<Vec<_>>();
    series_section(&mut lines, &dashboard.series, &values, theme, width);
    distribution_section(
        &mut lines,
        "Operation distribution",
        &dashboard.distribution,
        theme,
        width,
    );
    credential_ranking_section(&mut lines, &dashboard.ranking, theme, width);
    health_section(&mut lines, &dashboard.health, theme, width);
    recent_credentials_section(&mut lines, &dashboard.recent, theme, width);
    retention_line(&mut lines, &dashboard.retention, theme);
    lines
}

fn credential_ranking_section(
    lines: &mut Vec<Line<'static>>,
    ranking: &[CredentialUsageRow],
    theme: Theme,
    width: usize,
) {
    push_section(lines, "Most accessed credentials", theme);
    if ranking.is_empty() {
        lines.push(empty_line(
            "No credential references recorded in this period.",
            theme,
        ));
        return;
    }
    let max = ranking.iter().map(|row| row.references).max().unwrap_or(0);
    let name_width = width.saturating_sub(28).clamp(10, 36);
    let bar_width = width.saturating_sub(name_width + 20).clamp(3, 16);
    for row in ranking.iter().take(10) {
        lines.push(Line::from(vec![
            Span::styled("- ", theme.hint()),
            Span::styled(pad(&cell(&row.name), name_width), theme.body()),
            Span::styled(" ", theme.hint()),
            Span::styled(
                text_bar(row.references, max, bar_width, theme.ascii),
                theme.title(),
            ),
            Span::styled(
                format!(" {} refs · {} proj", row.references, row.projects),
                theme.hint(),
            ),
        ]));
    }
}

fn health_section(
    lines: &mut Vec<Line<'static>>,
    findings: &[HealthFinding],
    theme: Theme,
    width: usize,
) {
    push_section(lines, "Health and attention", theme);
    if findings.is_empty() {
        lines.push(empty_line("No health findings.", theme));
        return;
    }
    let name_width = width.saturating_sub(20).clamp(10, 30);
    for finding in findings.iter().take(12) {
        lines.push(Line::from(vec![
            Span::styled("! ", theme.danger_style()),
            Span::styled(pad(&cell(&finding.name), name_width), theme.body()),
            Span::styled(format!(" [{}] ", cell(&finding.kind)), theme.title()),
            Span::styled(
                truncate(
                    &cell(&finding.detail),
                    width.saturating_sub(name_width + 12),
                ),
                theme.hint(),
            ),
        ]));
    }
    if findings.len() > 12 {
        lines.push(empty_line(
            &format!("{} more finding(s) are retained.", findings.len() - 12),
            theme,
        ));
    }
}

fn recent_credentials_section(
    lines: &mut Vec<Line<'static>>,
    recent: &[CredentialActivityRow],
    theme: Theme,
    width: usize,
) {
    push_section(lines, "Recent activity", theme);
    if recent.is_empty() {
        lines.push(empty_line("No credential activity recorded.", theme));
        return;
    }
    for row in recent.iter().take(12) {
        let denied = row.result == "denied";
        let fields = [
            cell(&row.timestamp),
            row.credential_name
                .as_deref()
                .map_or_else(|| "-".to_owned(), cell),
            cell(&row.operation),
            cell(&row.source),
            cell(&row.result),
        ];
        lines.push(Line::from(vec![
            Span::styled(
                if denied { "! " } else { "  " },
                if denied {
                    theme.danger_style()
                } else {
                    theme.hint()
                },
            ),
            Span::styled(
                row_fields(&fields, width.saturating_sub(2)),
                if denied {
                    theme.danger_style()
                } else {
                    theme.hint()
                },
            ),
        ]));
    }
}

#[allow(clippy::too_many_lines)] // One document assembled from ordered sections.
fn projects_lines(dashboard: &ProjectsDashboard, theme: Theme, width: usize) -> Vec<Line<'static>> {
    let mut lines = heading("Projects", &dashboard.range, &dashboard.generated_at, theme);
    let overview = &dashboard.overview;
    lines.push(metric_line(
        &[
            ("projects", overview.total_projects.to_string()),
            ("environments", overview.total_environments.to_string()),
            ("executions", overview.executions.to_string()),
            ("deliveries", overview.deliveries.to_string()),
            ("denied", overview.denied.to_string()),
            ("references", overview.references.to_string()),
            ("active", overview.active_executions.to_string()),
            ("attention", overview.attention.to_string()),
        ],
        theme,
        width,
    ));
    if let Some(last) = &overview.last_recorded_at {
        lines.push(Line::from(Span::styled(
            format!("last recorded {}", cell(last)),
            theme.hint(),
        )));
    }

    let values = dashboard
        .series
        .buckets
        .iter()
        .map(|bucket| bucket.executions)
        .collect::<Vec<_>>();
    series_section(&mut lines, &dashboard.series, &values, theme, width);
    outcomes_section(&mut lines, &dashboard.outcomes, theme, width);
    project_rows_section(&mut lines, &dashboard.projects, theme, width);
    environment_rows_section(&mut lines, &dashboard.environments, theme, width);
    agent_rows_section(&mut lines, &dashboard.agents, theme, width);
    duration_section(&mut lines, &dashboard.duration, theme, width);
    forecast_section(&mut lines, &dashboard.forecast, theme);
    active_execution_lines(&mut lines, &dashboard.active, theme, width);
    attention_section(&mut lines, &dashboard.attention, theme, width);
    recent_executions_section(&mut lines, &dashboard.recent, theme, width);
    retention_line(&mut lines, &dashboard.retention, theme);
    lines
}

fn outcomes_section(
    lines: &mut Vec<Line<'static>>,
    outcomes: &[OutcomeCount],
    theme: Theme,
    width: usize,
) {
    push_section(lines, "Outcomes", theme);
    if outcomes.is_empty() {
        lines.push(empty_line("No execution outcomes recorded.", theme));
        return;
    }
    let max = outcomes.iter().map(|entry| entry.count).max().unwrap_or(0);
    let label_width = width.saturating_sub(16).clamp(8, 18);
    let bar_width = width.saturating_sub(label_width + 10).clamp(3, 24);
    for outcome in outcomes {
        lines.push(Line::from(vec![
            Span::styled(pad(&cell(&outcome.label), label_width), theme.body()),
            Span::styled(" ", theme.hint()),
            Span::styled(
                text_bar(outcome.count, max, bar_width, theme.ascii),
                theme.title(),
            ),
            Span::styled(
                format!(
                    " {}{}",
                    outcome.count,
                    if outcome.active { " active" } else { "" }
                ),
                theme.hint(),
            ),
        ]));
    }
}

fn project_rows_section(
    lines: &mut Vec<Line<'static>>,
    projects: &[ProjectUsageRow],
    theme: Theme,
    width: usize,
) {
    push_section(lines, "Project usage", theme);
    if projects.is_empty() {
        lines.push(empty_line(
            "No project executions recorded in this period.",
            theme,
        ));
        return;
    }
    for row in projects.iter().take(10) {
        let fields = [
            cell(&row.name),
            format!("{} exec", row.executions),
            format!("{} deliv", row.deliveries),
            format!("{} denied", row.denied),
            duration_label(row.duration_ms),
            row.last_recorded_at
                .as_deref()
                .map_or_else(String::new, |last| format!("last {}", cell(last))),
        ];
        lines.push(Line::from(vec![
            Span::styled("- ", theme.hint()),
            Span::styled(row_fields(&fields, width.saturating_sub(2)), theme.body()),
        ]));
    }
}

fn environment_rows_section(
    lines: &mut Vec<Line<'static>>,
    environments: &[EnvironmentUsageRow],
    theme: Theme,
    width: usize,
) {
    push_section(lines, "Environment usage", theme);
    if environments.is_empty() {
        lines.push(empty_line("No environment executions recorded.", theme));
        return;
    }
    for row in environments.iter().take(10) {
        let fields = [
            format!(
                "{}/{}",
                cell(&row.project_name),
                cell(&row.environment_name)
            ),
            format!("{} exec", row.executions),
            format!("{} vars", row.configured_variables),
            format!("{} refs", row.credential_references),
            if row.missing {
                "missing configuration".to_owned()
            } else {
                String::new()
            },
        ];
        lines.push(Line::from(vec![
            Span::styled(
                if row.missing { "! " } else { "- " },
                if row.missing {
                    theme.danger_style()
                } else {
                    theme.hint()
                },
            ),
            Span::styled(
                row_fields(&fields, width.saturating_sub(2)),
                if row.missing {
                    theme.danger_style()
                } else {
                    theme.body()
                },
            ),
        ]));
    }
}

fn agent_rows_section(
    lines: &mut Vec<Line<'static>>,
    agents: &[AgentUsageRow],
    theme: Theme,
    width: usize,
) {
    push_section(lines, "Agent usage", theme);
    if agents.is_empty() {
        lines.push(empty_line("No agent-attributed executions.", theme));
        return;
    }
    for row in agents.iter().take(10) {
        let identity = if row.source == "recorded" {
            row.agent_id
                .as_deref()
                .map_or_else(|| cell(&row.label), cell)
        } else {
            format!("{} (identity unknown)", cell(&row.label))
        };
        let fields = [
            identity,
            format!("{} exec", row.executions),
            format!("{} deliv", row.deliveries),
            format!("{} denied", row.denied),
            row.last_recorded_at
                .as_deref()
                .map_or_else(String::new, |last| format!("last {}", cell(last))),
        ];
        lines.push(Line::from(Span::styled(
            row_fields(&fields, width),
            theme.hint(),
        )));
    }
}

fn duration_section(
    lines: &mut Vec<Line<'static>>,
    duration: &DurationStats,
    theme: Theme,
    width: usize,
) {
    push_section(lines, "Execution duration", theme);
    if duration.recorded == 0 {
        lines.push(empty_line("No execution durations recorded.", theme));
        return;
    }
    let label = |value: Option<u64>| value.map_or_else(|| "-".to_owned(), duration_label);
    lines.push(metric_line(
        &[
            ("recorded", duration.recorded.to_string()),
            ("median", label(duration.median_ms)),
            ("average", label(duration.average_ms)),
            ("p95", label(duration.p95_ms)),
            ("longest", label(duration.longest_ms)),
        ],
        theme,
        width,
    ));
    let max = duration
        .buckets
        .iter()
        .map(|bucket| bucket.count)
        .max()
        .unwrap_or(0);
    let bar_width = width.saturating_sub(14).clamp(3, 20);
    for bucket in &duration.buckets {
        lines.push(Line::from(vec![
            Span::styled(pad(&cell(&bucket.label), 8), theme.body()),
            Span::styled(" ", theme.hint()),
            Span::styled(
                text_bar(bucket.count, max, bar_width, theme.ascii),
                theme.title(),
            ),
            Span::styled(format!(" {}", bucket.count), theme.hint()),
        ]));
    }
}

fn forecast_section(lines: &mut Vec<Line<'static>>, forecast: &UsageForecast, theme: Theme) {
    push_section(lines, "Forecast", theme);
    let metric = cell(&forecast.metric);
    if !forecast.enabled {
        lines.push(empty_line(
            &format!(
                "{metric}: unavailable - {}.",
                forecast.reason.as_deref().unwrap_or("no reason recorded")
            ),
            theme,
        ));
        return;
    }
    lines.push(Line::from(Span::styled(
        format!(
            "{metric}: projected {} (likely {}-{}) · observed {} · {:.0}% of period elapsed",
            forecast.projected_total,
            forecast.likely_low,
            forecast.likely_high,
            forecast.observed,
            forecast.elapsed_fraction * 100.0
        ),
        theme.body(),
    )));
    if let Some(threshold) = forecast.threshold {
        let crossing = forecast.threshold_crossing.as_ref().map_or_else(
            || "not crossed in this period".to_owned(),
            |crossing| {
                format!(
                    "{} at {}",
                    if crossing.projected {
                        "projected"
                    } else {
                        "crossed"
                    },
                    cell(&crossing.timestamp)
                )
            },
        );
        lines.push(Line::from(Span::styled(
            format!("threshold {threshold}: {crossing}"),
            theme.hint(),
        )));
    }
}

/// Active managed executions. A stale record only states its age and identity:
/// its recorded status is deliberately not shown, because an old record is not
/// evidence that the process is still alive.
fn active_execution_lines(
    lines: &mut Vec<Line<'static>>,
    active: &[ActiveExecutionRow],
    theme: Theme,
    width: usize,
) {
    push_section(lines, "Active managed executions", theme);
    if active.is_empty() {
        lines.push(empty_line("No non-terminal execution records.", theme));
        return;
    }
    for row in active {
        let environments = if row.environment_names.is_empty() {
            "-".to_owned()
        } else {
            row.environment_names.join(", ")
        };
        let pid = row
            .process_id
            .map_or_else(|| "pid -".to_owned(), |pid| format!("pid {pid}"));
        if row.stale {
            let fields = [
                cell(&row.project_name),
                format!("age {}", duration_label(row.age_ms)),
                environments,
                format!("exec {}", cell(&row.execution_id)),
                pid,
            ];
            lines.push(Line::from(vec![
                Span::styled("! STALE ", theme.danger_style()),
                Span::styled(row_fields(&fields, width.saturating_sub(10)), theme.hint()),
            ]));
        } else {
            let fields = [
                cell(&row.project_name),
                cell(&row.status),
                format!("age {}", duration_label(row.age_ms)),
                environments,
                format!("exec {}", cell(&row.execution_id)),
                pid,
            ];
            lines.push(Line::from(vec![
                Span::styled("- ", theme.hint()),
                Span::styled(row_fields(&fields, width.saturating_sub(2)), theme.body()),
            ]));
        }
    }
    lines.push(Line::from(Span::styled(
        "Stale records are older than the staleness bound and are not proof of a live process.",
        theme.hint(),
    )));
}

fn attention_section(
    lines: &mut Vec<Line<'static>>,
    findings: &[ProjectFinding],
    theme: Theme,
    width: usize,
) {
    push_section(lines, "Attention", theme);
    if findings.is_empty() {
        lines.push(empty_line("No project attention findings.", theme));
        return;
    }
    for finding in findings.iter().take(12) {
        let fields = [
            format!("[{}]", cell(&finding.kind)),
            cell(&finding.project_name),
            cell(&finding.detail),
        ];
        lines.push(Line::from(vec![
            Span::styled("! ", theme.danger_style()),
            Span::styled(row_fields(&fields, width.saturating_sub(2)), theme.hint()),
        ]));
    }
}

fn recent_executions_section(
    lines: &mut Vec<Line<'static>>,
    recent: &[ExecutionRow],
    theme: Theme,
    width: usize,
) {
    push_section(lines, "Recent executions", theme);
    if recent.is_empty() {
        lines.push(empty_line("No executions recorded in this period.", theme));
        return;
    }
    for row in recent.iter().take(12) {
        let attention = matches!(row.status.as_str(), "denied" | "failed" | "timed-out");
        let fields = [
            cell(&row.requested_at),
            cell(&row.status),
            cell(&row.project_name),
            row.duration_ms.map_or_else(String::new, duration_label),
            row.agent_id.as_deref().map_or_else(String::new, cell),
            cell(&row.executable),
        ];
        lines.push(Line::from(vec![
            Span::styled(
                if attention { "! " } else { "  " },
                if attention {
                    theme.danger_style()
                } else {
                    theme.hint()
                },
            ),
            Span::styled(
                row_fields(&fields, width.saturating_sub(2)),
                if attention {
                    theme.danger_style()
                } else {
                    theme.hint()
                },
            ),
        ]));
    }
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::{active_execution_lines, credentials_lines};
    use crate::modules::activity::analytics::{
        ActiveExecutionRow, ActivityHeatmap, AnalyticsRange, AnalyticsSeries, AnalyticsTotals,
        CategoryCount, CredentialsDashboard, CredentialsOverview, RetentionSummary, SeriesBucket,
    };
    use crate::modules::credential::domain::CredentialError;
    use crate::presentation::tui::components::display_width;
    use crate::presentation::tui::dashboard::DashboardError;
    use crate::presentation::tui::state::{AppState, View};
    use crate::presentation::tui::theme::{Theme, ThemeId};

    fn range() -> AnalyticsRange {
        AnalyticsRange {
            since: "2026-01-01T00:00:00.000Z".to_owned(),
            until: "2026-01-08T00:00:00.000Z".to_owned(),
            bucket: "day".to_owned(),
        }
    }

    fn bucket(references: u64) -> SeriesBucket {
        SeriesBucket {
            start: "2026-01-01T00:00:00.000Z".to_owned(),
            label: "Jan 1".to_owned(),
            events: references,
            executions: references,
            deliveries: 0,
            denied: 0,
            duration_ms: 0,
            references,
            reveals: 0,
            copies: 0,
        }
    }

    fn series(buckets: Vec<SeriesBucket>) -> AnalyticsSeries {
        let peak = buckets
            .iter()
            .map(|bucket| bucket.references)
            .max()
            .unwrap_or(0);
        let totals = AnalyticsTotals {
            events: peak,
            executions: peak,
            deliveries: 0,
            denied: 0,
            duration_ms: 0,
            references: peak,
        };
        AnalyticsSeries {
            buckets,
            totals,
            previous: None,
            average: 0.0,
            peak,
            peak_start: None,
        }
    }

    fn credentials_dashboard(buckets: Vec<SeriesBucket>) -> CredentialsDashboard {
        let activity = buckets.len() as u64;
        CredentialsDashboard {
            generated_at: "2026-01-08T00:00:00.000Z".to_owned(),
            range: range(),
            overview: CredentialsOverview {
                total_credentials: 0,
                recorded_references: 0,
                credentials_referenced: 0,
                denied_executions: 0,
                attention: 0,
                project_referenced: 0,
                last_recorded_at: None,
                total_secure_notes: 0,
                no_recorded_usage: 0,
                expiring_soon: 0,
                rotation_overdue: 0,
                recorded_denied_attempts: 0,
            },
            series: series(buckets),
            distribution: Vec::new(),
            ranking: Vec::new(),
            health: Vec::new(),
            heatmap: ActivityHeatmap {
                cells: Vec::new(),
                max: 0,
            },
            recent: Vec::new(),
            retention: RetentionSummary {
                retained_events: activity,
                max_events: 2_000,
                retained_executions: 0,
                max_executions: 500,
            },
            coverage: crate::modules::activity::analytics::CoverageSummary {
                retained_events: activity,
                max_events: 2_000,
                retained_executions: 0,
                max_executions: 500,
                earliest_event_at: None,
                earliest_execution_at: None,
                executions_at_cap: false,
                events_at_cap: false,
                window_start_covered: true,
                window_end_covered: true,
            },
            distributions: Vec::new(),
            sources: Vec::new(),
            lifecycle: crate::modules::activity::analytics::LifecycleSeries {
                buckets: Vec::new(),
                include_deleted_history: true,
                snapshot_bounded: true,
            },
            expiry: crate::modules::activity::analytics::ExpiryBuckets {
                expired: 0,
                within_7_days: 0,
                within_30_days: 0,
                within_90_days: 0,
                later: 0,
                no_expiry: 0,
                total: 0,
            },
            rotation: crate::modules::activity::analytics::RotationSummary {
                overdue: 0,
                due_soon: 0,
                current: 0,
                no_interval: 0,
                total: 0,
                interval_based: false,
            },
            health_distribution: Vec::new(),
            top_credential_ids: Vec::new(),
        }
    }

    fn rows(state: &AppState, ascii: bool) -> Vec<String> {
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).expect("terminal");
        let theme = Theme::resolve(ThemeId::Gold, ascii, true);
        terminal
            .draw(|frame| super::super::render(frame, state, theme))
            .expect("draw");
        let buffer = terminal.backend().buffer();
        let area = *buffer.area();
        (area.top()..area.bottom())
            .map(|y| {
                let mut row = String::new();
                let mut x = area.left();
                while x < area.right() {
                    let symbol = buffer[(x, y)].symbol();
                    row.push_str(symbol);
                    x += u16::try_from(display_width(symbol).max(1)).unwrap();
                }
                row.trim_end().to_owned()
            })
            .collect()
    }

    fn line_text(line: &ratatui::text::Line) -> String {
        line.spans
            .iter()
            .map(|span| span.content.as_ref())
            .collect()
    }

    #[test]
    fn empty_history_renders_honest_empty_sections() {
        let mut state = AppState::new(Some("vault_1".to_owned()));
        state.org.view = View::CredentialsDashboard;
        state.dashboard.credentials = Some(credentials_dashboard(Vec::new()));
        let text = rows(&state, false).join(
            "
",
        );
        assert!(text.contains("Credentials"));
        assert!(text.contains("No recorded activity in this period."));
        assert!(text.contains("No credential references recorded in this period."));
        assert!(text.contains("usage events 0 / 2000"));
        assert!(!text.contains("projected"));
    }

    #[test]
    fn locked_dashboard_renders_the_error_and_retry() {
        let mut state = AppState::new(None);
        state.org.view = View::CredentialsDashboard;
        state.dashboard.error = Some(DashboardError::from_error(&CredentialError::Locked));
        let text = rows(&state, false).join(
            "
",
        );
        assert!(text.contains("LOCKED"));
        assert!(text.contains("Press R to retry."));
    }

    #[test]
    fn stale_active_executions_are_never_shown_as_running() {
        let theme = Theme::resolve(ThemeId::Gold, false, false);
        let mut lines = Vec::new();
        active_execution_lines(
            &mut lines,
            &[ActiveExecutionRow {
                execution_id: "exec_1".to_owned(),
                project_id: "proj_1".to_owned(),
                project_name: "Checkout".to_owned(),
                environment_names: vec!["Development".to_owned()],
                executable: "node".to_owned(),
                status: "running".to_owned(),
                process_id: Some(10),
                runner_process_id: 11,
                agent_id: None,
                requested_at: "2026-01-01T00:00:00.000Z".to_owned(),
                started_at: Some("2026-01-01T00:00:00.000Z".to_owned()),
                age_ms: 7_200_000,
                stale: true,
            }],
            theme,
            80,
        );
        let text = lines.iter().map(line_text).collect::<Vec<_>>().join(
            "
",
        );
        assert!(text.contains("STALE"));
        assert!(text.contains("Checkout"));
        assert!(!text.contains("running"));
        assert!(text.contains("not proof of a live process"));
    }

    #[test]
    fn ascii_mode_keeps_every_dashboard_glyph_printable_ascii() {
        let mut state = AppState::new(None);
        state.org.view = View::CredentialsDashboard;
        let mut dashboard = credentials_dashboard(vec![bucket(1), bucket(3), bucket(2)]);
        dashboard.distribution = vec![CategoryCount {
            id: "injection".to_owned(),
            label: "Injection".to_owned(),
            count: 4,
        }];
        state.dashboard.credentials = Some(dashboard);
        for row in rows(&state, true) {
            assert!(
                row.is_ascii(),
                "ASCII mode emitted a non-ASCII dashboard glyph: {row:?}"
            );
        }
    }

    #[test]
    fn credential_document_lists_every_contract_section() {
        let theme = Theme::resolve(ThemeId::Gold, true, true);
        let mut dashboard = credentials_dashboard(vec![bucket(2)]);
        dashboard.distribution = vec![CategoryCount {
            id: "injection".to_owned(),
            label: "Injection".to_owned(),
            count: 2,
        }];
        let text = credentials_lines(&dashboard, theme, 100)
            .iter()
            .map(line_text)
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        for section in [
            "Activity series",
            "Operation distribution",
            "Most accessed credentials",
            "Health and attention",
            "Recent activity",
            "Retention",
        ] {
            assert!(text.contains(section), "missing section {section}");
        }
    }
}
