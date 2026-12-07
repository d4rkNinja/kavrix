//! Master-detail credential manager screen rendering.
//!
//! All rendered content is sanitized; field values are rendered only as
//! `FieldValueState` markers and never as plaintext. The only surface that can
//! display an explicitly authorized revealed value is the reveal overlay.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, Wrap};

use crate::modules::credential::domain::{CredentialField, FieldValueState};

use super::components::{
    ascii_fallback, border_set, cell, centered, display_width, pad, render_confirm_dialog,
    render_keymap, render_palette, render_picker, render_text_dialog, truncate, window_start,
};
use super::keymap::{CREDENTIALS_NAV, NavBinding, PROJECTS_NAV, SHARED_NAV, help_groups};
use super::state::{
    AppState, CreateFlow, Dialog, Mode, MultilineDialog, PAGE_SIZE, Pane, View, Workspace,
    filter_palette, palette_entries, value_state_text,
};
use super::theme::Theme;

mod dashboard;
mod projects;
mod security;
mod tags;
mod usage;

const MIN_WIDTH: u16 = 56;
const MIN_HEIGHT: u16 = 12;

/// Renders the whole application frame for the current state.
pub(crate) fn render(frame: &mut Frame, state: &AppState, theme: Theme) {
    let area = frame.area();
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        frame.render_widget(
            Paragraph::new(format!(
                "Terminal too small ({}x{}); need at least {MIN_WIDTH}x{MIN_HEIGHT}.",
                area.width, area.height
            )),
            area,
        );
        return;
    }

    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(5),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .split(area);

    render_navigation(frame, state, theme, rows[0]);

    if state.org.view == View::CredentialsDashboard {
        dashboard::render_credentials(frame, state, theme, rows[1]);
    } else if state.org.view == View::ProjectsDashboard {
        dashboard::render_projects(frame, state, theme, rows[1]);
    } else if state.org.view == View::Projects {
        projects::render(frame, state, theme, rows[1]);
    } else if state.org.view == View::Usage {
        usage::render(frame, state, theme, rows[1]);
    } else if state.org.view == View::Security {
        security::render(frame, state, theme, rows[1]);
    } else if state.org.view == View::Tags {
        tags::render(frame, state, theme, rows[1]);
    } else if state.org.view == View::Credentials {
        // Minimum-terminal adaptation (80x24): below 100 columns a
        // side-by-side detail pane leaves neither surface usable, so the
        // list and the details table share the region by mode instead of
        // being squeezed together. No key hint is ever truncated to fit.
        if rows[1].width < 100 {
            if state.mode == Mode::Details && state.details.is_some() {
                render_details(frame, state, theme, rows[1]);
            } else {
                render_list(frame, state, theme, rows[1]);
            }
        } else if rows[1].width >= 140 {
            let panes = Layout::horizontal([
                Constraint::Percentage(22),
                Constraint::Percentage(30),
                Constraint::Percentage(48),
            ])
            .split(rows[1]);
            render_tree(frame, state, theme, panes[0]);
            render_list(frame, state, theme, panes[1]);
            render_details(frame, state, theme, panes[2]);
        } else {
            let panes =
                Layout::horizontal([Constraint::Percentage(38), Constraint::Percentage(62)])
                    .split(rows[1]);
            render_list(frame, state, theme, panes[0]);
            render_details(frame, state, theme, panes[1]);
        }
    } else {
        // The remaining view is the secure-notes workspace.
        let panes = Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(60)])
            .split(rows[1]);
        render_note_list(frame, state, theme, panes[0]);
        render_note_details(frame, state, theme, panes[1]);
    }

    // A workspace transition masks content only: status, key hints, and
    // overlays stay readable while the wipe finishes.
    if let Some(transition) = state.transition.as_ref() {
        super::transition::render(frame, rows[1], transition, theme);
    }

    // Status above the hint line: errors are read before the key map.
    render_status(frame, state, theme, rows[2]);
    render_keymap(
        frame,
        theme,
        rows[3],
        fit_keymap_hint(state, usize::from(rows[3].width)),
    );

    render_overlays(frame, state, theme);

    // Single rendering-level ASCII guard: every surface above (including
    // overlays and future strings) is already composed into the buffer, so
    // `--ascii` cannot regress by adding a new widget or literal.
    if theme.ascii {
        ascii_fallback(frame.buffer_mut());
    }
}

/// One navigation row: the two workspace tabs, the active workspace's
/// destinations, and the shared management pages. All labels and keys come
/// from the same descriptors used by global key handling and help, so there is
/// one location per concept and no second mode/context row to keep in sync.
fn render_navigation(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let width = usize::from(area.width);
    let tier = if width >= 140 {
        2
    } else {
        usize::from(width >= 110)
    };
    let mut line = NavLine::new(tier);
    push_workspace_tabs(&mut line, state.workspace(), tier, theme);
    match state.workspace() {
        Workspace::Credentials => push_credentials_destinations(&mut line, state, tier, theme),
        Workspace::Projects => push_project_destinations(&mut line, state, tier, theme),
    }
    push_shared_destinations(&mut line, state, tier, theme);
    render_header_line(frame, area, line.spans);
}

/// Navigation row under construction. The separator is part of the width
/// tier: the narrow tier relies on the two-cell selection prefixes alone.
struct NavLine {
    spans: Vec<Span<'static>>,
    separator: &'static str,
}

impl NavLine {
    fn new(tier: usize) -> Self {
        Self {
            spans: Vec::new(),
            separator: match tier {
                0 => "",
                1 => " ",
                _ => "  ",
            },
        }
    }

    fn push(&mut self, span: Span<'static>) {
        if !self.spans.is_empty() && !self.separator.is_empty() {
            self.spans.push(Span::raw(self.separator));
        }
        self.spans.push(span);
    }
}

fn push_workspace_tabs(line: &mut NavLine, workspace: Workspace, tier: usize, theme: Theme) {
    for (active, label) in [
        (workspace == Workspace::Credentials, "Credentials"),
        (workspace == Workspace::Projects, "Projects"),
    ] {
        let (label, prefix) = if tier == 0 {
            (
                if label == "Credentials" {
                    "Cred"
                } else {
                    "Proj"
                },
                if active { "> " } else { "  " },
            )
        } else {
            (label, if active { "> [ " } else { "  [ " })
        };
        line.push(Span::styled(
            format!("{prefix}{label}{}", if tier == 0 { "" } else { " ]" }),
            theme.indicator(active),
        ));
    }
}

fn push_credentials_destinations(line: &mut NavLine, state: &AppState, tier: usize, theme: Theme) {
    let home = state.home_view();
    let all_active = home == View::Credentials
        && state.org.pane != Pane::Tree
        && state.org.folder_filter.is_none()
        && !state.org.unfiled_only
        && state.org.tag_filter.is_empty();
    let folders_active = home == View::Credentials
        && state.org.pane == Pane::Tree
        && state.org.tag_filter.is_empty();
    for binding in CREDENTIALS_NAV {
        let active = match binding.action {
            super::state::TuiAction::OpenDashboard => home == View::CredentialsDashboard,
            super::state::TuiAction::SwitchToCredentialsMode => all_active,
            super::state::TuiAction::SwitchToNotesMode => home == View::Notes,
            super::state::TuiAction::SwitchToFolders => folders_active,
            super::state::TuiAction::SwitchToTags => home == View::Tags,
            _ => false,
        };
        line.push(nav_span(binding, active, tier, theme));
    }
}

fn push_project_destinations(line: &mut NavLine, state: &AppState, tier: usize, theme: Theme) {
    let home = state.home_view();
    let projects_active =
        home == View::Projects && state.mode != Mode::Search && state.projects.filter.is_empty();
    let search_active =
        home == View::Projects && (state.mode == Mode::Search || !state.projects.filter.is_empty());
    for binding in PROJECTS_NAV {
        let active = match binding.action {
            super::state::TuiAction::OpenDashboard => home == View::ProjectsDashboard,
            _ => projects_active,
        };
        line.push(nav_span(binding, active, tier, theme));
    }
    line.push(Span::styled(
        format!(
            "{}/ {}",
            if search_active { "> " } else { "  " },
            if tier == 0 { "Find" } else { "Search" }
        ),
        theme.indicator(search_active),
    ));
}

fn push_shared_destinations(line: &mut NavLine, state: &AppState, tier: usize, theme: Theme) {
    for binding in SHARED_NAV {
        let active = match binding.action {
            super::state::TuiAction::OpenUsageView => state.org.view == View::Usage,
            super::state::TuiAction::OpenSecurityView => state.org.view == View::Security,
            _ => false,
        };
        line.push(nav_span(binding, active, tier, theme));
    }
}

fn nav_span(binding: &NavBinding, active: bool, tier: usize, theme: Theme) -> Span<'static> {
    let label = match tier {
        2 => binding.label,
        1 => binding.compact_label,
        _ => binding.narrow_label,
    };
    Span::styled(
        format!(
            "{}{} {label}",
            if active { "> " } else { "  " },
            binding.key
        ),
        theme.indicator(active),
    )
}

/// Renders the navigation row, truncating whole trailing segments only when
/// the terminal is narrower than the documented 80-column minimum.
fn render_header_line(frame: &mut Frame, area: Rect, left: Vec<Span<'static>>) {
    let width = usize::from(area.width);
    let mut spans = Vec::new();
    let mut used = 0usize;
    for span in left {
        if used >= width {
            break;
        }
        let piece = truncate(span.content.as_ref(), width - used);
        used += display_width(&piece);
        spans.push(Span::styled(piece, span.style));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn focus_prefix(focused: bool) -> &'static str {
    if focused { "> " } else { "  " }
}

fn render_list(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let listing = if state.total == 0 {
        "0".to_owned()
    } else if state.credentials.is_empty() {
        format!("0 of {}", state.total)
    } else {
        let start = state.offset + 1;
        let end = state.offset + state.credentials.len();
        format!("{start}-{end} of {}", state.total)
    };
    let page = if state.total > PAGE_SIZE {
        format!(
            " · page {}/{}",
            state.offset / PAGE_SIZE + 1,
            state.total.div_ceil(PAGE_SIZE)
        )
    } else {
        String::new()
    };
    let title = if state.mode == Mode::Search {
        format!(" Credentials · /{} ", state.query)
    } else if state.query.is_empty() {
        format!(" Credentials · {listing}{page} ")
    } else {
        format!(" Credentials · filter: {} · {listing}{page} ", state.query)
    };
    let focused = state.mode == Mode::Normal && state.org.pane == Pane::List;
    let title = format!("{}{}", focus_prefix(focused), title.trim_start());
    let block = Block::default()
        .title(cell(&truncate(
            &title,
            usize::from(area.width.saturating_sub(2)),
        )))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(theme.border(focused));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if state.credentials.is_empty() {
        let message = if state.query.is_empty() {
            "No credentials. Press 'n' to create one."
        } else {
            "No credentials match the search."
        };
        frame.render_widget(Paragraph::new(Span::styled(message, theme.hint())), inner);
        return;
    }

    let visible = usize::from(inner.height).max(1);
    let start = window_start(state.credentials.len(), state.selected, visible);
    let rows = state
        .credentials
        .iter()
        .enumerate()
        .skip(start)
        .take(visible)
        .map(|(index, item)| {
            let marker = if item.deleted_at.is_some() {
                " (removed)"
            } else {
                ""
            };
            let text = format!("{}{}", item.name, marker);
            let style = if index == state.selected {
                theme.selection()
            } else {
                theme.body()
            };
            Row::new(vec![
                Cell::from(cell(&text)),
                Cell::from(cell(state.template_display(item.template_id.as_str()))),
            ])
            .style(style)
        });
    frame.render_widget(
        Table::new(rows, [Constraint::Min(10), Constraint::Length(18)]),
        inner,
    );
}

fn render_details(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let focused = state.mode == Mode::Details;
    let block = Block::default()
        .title(cell(&format!("{}Details ", focus_prefix(focused))))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(theme.border(focused));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(details) = &state.details else {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "Select a credential and press Enter.",
                theme.hint(),
            )),
            inner,
        );
        return;
    };

    let header = Layout::vertical([Constraint::Length(5), Constraint::Min(3)]).split(inner);
    let width = usize::from(inner.width);
    let description = details.description.as_deref().unwrap_or("-");
    let meta = vec![
        Line::from(truncate(
            &format!(
                "Name: {}   Template: {}",
                cell(&details.name),
                cell(details.template_id.as_str())
            ),
            width,
        )),
        Line::from(truncate(
            &format!("Description: {}", cell(description)),
            width,
        )),
        Line::from(truncate(
            &format!(
                "Created: {}   Updated: {}",
                cell(&details.created_at),
                cell(&details.updated_at)
            ),
            width,
        )),
        Line::from(truncate(
            &format!(
                "Tags: {}",
                if details.tags.is_empty() {
                    "-".to_owned()
                } else {
                    cell(&details.tags.join(", "))
                }
            ),
            width,
        )),
        Line::from(""),
    ];
    frame.render_widget(Paragraph::new(meta), header[0]);

    let visible = usize::from(header[1].height.saturating_sub(1)).max(1);
    let start = window_start(details.fields.len(), state.field_index, visible);
    let rows = details
        .fields
        .iter()
        .enumerate()
        .skip(start)
        .take(visible)
        .map(|(index, field)| field_table_row(field, focused && index == state.field_index, theme));
    frame.render_widget(
        Table::new(
            rows,
            [
                Constraint::Length(12),
                Constraint::Min(8),
                Constraint::Length(10),
                Constraint::Min(20),
            ],
        )
        .header(Row::new(vec!["key", "label", "type", "value"]).style(theme.hint())),
        header[1],
    );
}

/// One details-table row. Only a required field that is actually missing or
/// empty gets a warning marker; sensitivity and defaults stay metadata.
fn field_table_row(field: &CredentialField, selected: bool, theme: Theme) -> Row<'static> {
    let style = if selected {
        theme.selection()
    } else {
        theme.body()
    };
    let value = value_state_text(&field.value_state);
    let warning = field.required
        && matches!(
            field.value_state,
            FieldValueState::Missing | FieldValueState::Empty
        );
    let value_cell = if warning {
        Cell::from(format!("{value} · required")).style(theme.danger_style())
    } else {
        Cell::from(value)
    };
    Row::new(vec![
        Cell::from(cell(field.key.as_str())),
        Cell::from(cell(&field.label)),
        Cell::from(field.field_type.legacy_wire_name().to_owned()),
        value_cell,
    ])
    .style(style)
}

fn render_help(frame: &mut Frame, state: &AppState, theme: Theme) {
    let groups = help_groups(state);
    let mut lines: Vec<Line<'static>> = Vec::new();
    for (index, group) in groups.iter().enumerate() {
        if index > 0 {
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(group.title, theme.title())));
        for row in &group.rows {
            lines.push(Line::from(vec![
                Span::styled(pad(&row.keys, 14), theme.heading()),
                Span::styled(row.label, theme.body()),
            ]));
        }
    }
    let width = lines
        .iter()
        .map(|line| {
            line.spans
                .iter()
                .map(|span| display_width(span.content.as_ref()))
                .sum::<usize>()
        })
        .max()
        .unwrap_or(40)
        .saturating_add(4)
        .clamp(48, 78);
    let height = u16::try_from(lines.len() + 3)
        .unwrap_or(u16::MAX)
        .min(frame.area().height.saturating_sub(2));
    let area = centered(frame.area(), u16::try_from(width).unwrap_or(78), height);
    frame.render_widget(Clear, area);
    let block = Block::default()
        .title(" Help ")
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(theme.border(true));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    // The close hint is pinned: help may be taller than the minimum 80x24
    // terminal, and clipping the only way out behind scrolling is a trap.
    let sections = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(inner);
    let max_scroll = lines.len().saturating_sub(usize::from(sections[0].height));
    state.help_scroll_max.set(max_scroll);
    let start = state.help_scroll.get().min(max_scroll);
    state.help_scroll.set(start);
    let visible: Vec<Line<'static>> = lines
        .into_iter()
        .skip(start)
        .take(usize::from(sections[0].height))
        .collect();
    frame.render_widget(
        Paragraph::new(visible).wrap(Wrap { trim: false }),
        sections[0],
    );
    let footer = if max_scroll == 0 {
        "Esc close".to_owned()
    } else {
        format!("Esc close · j/k scroll · {}/{}", start + 1, max_scroll + 1)
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(footer, theme.hint()))),
        sections[1],
    );
}

fn render_status(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    // Session identity lives at the right edge of the status row: it stays
    // visible at every width without competing with the navigation row for
    // space, and the left side is reserved for the transient message.
    let width = usize::from(area.width);
    let vault = truncate(state.vault_id.as_deref().unwrap_or("default"), 16);
    let session = if state.locked {
        format!("vault {vault} · locked · L lock")
    } else {
        format!("vault {vault} · L lock")
    };
    let session_style = if state.locked {
        theme.danger_style()
    } else {
        theme.hint()
    };
    let session_width = display_width(&session);
    let left_budget = width.saturating_sub(session_width + 1);
    let mut spans = Vec::new();
    if !state.status.is_empty() && left_budget > 0 {
        let (text, style) = if state.status_is_error {
            (format!("! {}", state.status), theme.danger_style())
        } else {
            (state.status.clone(), theme.success_style())
        };
        spans.push(Span::styled(truncate(&text, left_budget), style));
    }
    let used: usize = spans
        .iter()
        .map(|span| display_width(span.content.as_ref()))
        .sum();
    spans.push(Span::raw(
        " ".repeat(width.saturating_sub(used + session_width)),
    ));
    spans.push(Span::styled(session, session_style));
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_overlays(frame: &mut Frame, state: &AppState, theme: Theme) {
    // The run builder is a workspace overlay rather than a `Mode`: it stays
    // visible behind its own text/confirm dialogs so the command under
    // construction never disappears while an input dialog is open.
    if let Some(run) = &state.projects.run {
        projects::render_run(frame, state, theme, run);
    }
    match state.mode {
        Mode::ConfirmDialog => match &state.dialog {
            Some(Dialog::Multiline(dialog)) => render_multiline_dialog(frame, theme, dialog),
            Some(Dialog::Text(dialog)) => render_text_dialog(frame, theme, dialog),
            Some(Dialog::Confirm(dialog)) => {
                render_confirm_dialog(frame, theme, &dialog.title, &dialog.lines);
            }
            Some(Dialog::ListPicker(picker)) => {
                let rows: Vec<String> =
                    picker.rows.iter().map(|(_, label)| label.clone()).collect();
                render_picker(frame, theme, &picker.title, &rows, picker.index);
            }
            Some(Dialog::NoteEditor(editor)) => {
                render_note_editor(frame, theme, editor);
            }
            Some(Dialog::TypePicker(picker)) => {
                let rows: Vec<String> =
                    crate::modules::credential::domain::CredentialFieldType::ALL
                        .iter()
                        .map(|kind| kind.legacy_wire_name().to_owned())
                        .collect();
                render_picker(frame, theme, "Field type", &rows, picker.index);
            }
            None => {}
        },
        Mode::Create => {
            if let Some(create) = &state.create {
                match create {
                    CreateFlow::PickTemplate { index, templates } => {
                        let rows: Vec<String> = templates
                            .iter()
                            .map(|template| {
                                format!("{} — {}", template.display_name, template.description)
                            })
                            .collect();
                        render_picker(frame, theme, "New credential · template", &rows, *index);
                    }
                    CreateFlow::FillForm(form) => render_create_form(frame, theme, form),
                }
            }
        }
        Mode::RevealView => {
            if let Some(reveal) = &state.reveal {
                render_reveal(frame, theme, reveal);
            }
        }
        Mode::Palette => {
            if let Some(palette) = &state.palette {
                let entries = palette_entries(state);
                let filtered = filter_palette(&entries, &palette.query);
                render_palette(frame, theme, &filtered, palette);
            }
        }
        Mode::Help => render_help(frame, state, theme),
        _ => {}
    }
}

/// Renders the generic multiline dialog. Masked documents render one mask
/// glyph per character so content never reaches the terminal buffer.
fn render_multiline_dialog(frame: &mut Frame, theme: Theme, dialog: &MultilineDialog) {
    let area = centered(
        frame.area(),
        frame.area().width.saturating_sub(8).min(80),
        frame.area().height.saturating_sub(4).min(24),
    );
    frame.render_widget(Clear, area);
    let block = Block::default()
        .title(cell(&dialog.title))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(theme.border(true));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let rows = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).split(inner);
    // Same viewport model as the note editor: soft-wrap, keep the cursor
    // visible, and render only the visible window so a long pasted `.env`
    // never edits blind below the fold.
    let content_area = rows[0];
    dialog.editor.note_wrap_width(content_area.width);
    let visual_rows =
        super::note_editor::compute_visual_rows(dialog.editor.content(), content_area.width);
    dialog
        .editor
        .ensure_cursor_visible(&visual_rows, content_area.height);
    let scroll = dialog.editor.scroll_row();
    let height = usize::from(content_area.height);
    let mut lines: Vec<Line> = visual_rows
        .iter()
        .skip(scroll)
        .take(height)
        .map(|row| {
            let text = dialog.editor.row_text(row);
            if dialog.masked {
                Line::from("*".repeat(text.chars().count()))
            } else {
                Line::from(cell(text))
            }
        })
        .collect();
    if lines.is_empty() {
        lines.push(Line::from(""));
    }
    frame.render_widget(Paragraph::new(lines), content_area);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "Ctrl+S / Ctrl+Enter apply · Enter newline · Esc cancel",
            theme.hint(),
        ))),
        rows[1],
    );
}

fn render_create_form(frame: &mut Frame, theme: Theme, form: &super::state::CreateForm) {
    let height = u16::try_from(form.entries.len().saturating_add(7)).unwrap_or(u16::MAX);
    let area = centered(
        frame.area(),
        70,
        height.min(frame.area().height.saturating_sub(2)),
    );
    frame.render_widget(Clear, area);
    let block = Block::default()
        .title(truncate(
            &format!(" New {} ", cell(&form.template.display_name)),
            usize::from(area.width.saturating_sub(2)),
        ))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(theme.border(true));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = Vec::with_capacity(form.entries.len() + 5);
    let name_style = if form.focus == super::state::CreateForm::NAME_ROW {
        theme.selection()
    } else {
        theme.body()
    };
    lines.push(Line::from(Span::styled(
        format!("Name*      : {}", cell(&form.name)),
        name_style,
    )));
    for (index, entry) in form.entries.iter().enumerate() {
        let required = if entry.required { "*" } else { " " };
        let shown = super::state::display_buffer(&entry.buffer, entry.sensitive);
        let style = if form.focus == index {
            theme.selection()
        } else {
            theme.body()
        };
        lines.push(Line::from(Span::styled(
            format!(
                "{}{}: {}",
                pad(&cell(&entry.label), 10),
                required,
                cell(&shown)
            ),
            style,
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Tab/↓ next · Shift-Tab/↑ prev · Enter submit (on last row) · Esc cancel",
        theme.hint(),
    )));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_reveal(frame: &mut Frame, theme: Theme, reveal: &super::state::RevealState) {
    let body = reveal.body.expose_secret();
    let body_lines: Vec<&str> = body.lines().collect();
    let wanted = u16::try_from(body_lines.len().saturating_add(5)).unwrap_or(u16::MAX);
    let area = centered(
        frame.area(),
        70,
        wanted.min(frame.area().height.saturating_sub(2)),
    );
    frame.render_widget(Clear, area);
    let block = Block::default()
        .title(truncate(
            &format!(" Revealed: {} ", cell(&reveal.title)),
            usize::from(area.width.saturating_sub(2)),
        ))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.danger));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let visible = usize::from(inner.height.saturating_sub(2)).max(1);
    reveal
        .visible
        .set(u16::try_from(visible).unwrap_or(u16::MAX));
    let start = usize::from(reveal.scroll).min(body_lines.len().saturating_sub(visible));
    let end = (start + visible).min(body_lines.len());
    let mut lines: Vec<Line> = body_lines[start..end]
        .iter()
        .map(|line| Line::from(cell(line)))
        .collect();
    lines.push(Line::from(""));
    let range = if body_lines.len() > visible {
        format!("Lines {}-{} of {} · ", start + 1, end, body_lines.len())
    } else {
        String::new()
    };
    lines.push(Line::from(Span::styled(
        format!("{range}Visible on screen. Esc clears · c copy · j/k scroll."),
        theme.danger_style(),
    )));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

/// Picks the richest hint that fits `width`, falling back to the compact
/// variant so a key token is never cut in half by the terminal edge.
fn fit_keymap_hint(state: &AppState, width: usize) -> &'static str {
    let full = keymap_hint(state);
    if display_width(full) <= width {
        return full;
    }
    let compact = compact_keymap_hint(state);
    if display_width(compact) <= width {
        return compact;
    }
    minimal_keymap_hint(state)
}

/// Last-resort hint for terminals narrower than the compact key map.
fn minimal_keymap_hint(state: &AppState) -> &'static str {
    match state.mode {
        Mode::Palette => "Up/Down · Enter · Esc",
        Mode::Search => "Enter apply · Esc clear",
        Mode::RevealView => "Esc clear · c copy",
        Mode::Help => "Esc close",
        Mode::ConfirmDialog => "y confirm · Esc cancel",
        _ => "? help · Esc back · q quit",
    }
}

fn keymap_hint(state: &AppState) -> &'static str {
    if state.projects.run.is_some() {
        return "j/k row · Enter edit · a arg · v envs · t timeout · o capture · r run · x pop arg · Esc close";
    }
    if matches!(
        state.org.view,
        View::CredentialsDashboard | View::ProjectsDashboard
    ) && state.mode == Mode::Normal
    {
        return "j/k scroll · g/G ends · Tab other dashboard · R refresh · 7 dashboard · Esc back · q quit · ? help";
    }
    if state.org.view == View::Projects && state.mode == Mode::Normal {
        return "Tab pane · j/k move · n new · e edit · m rename · d dup · D del · i import · c compare · v validate · h history · s default · x run · / filter · 4 usage · P back";
    }
    if state.org.view == View::Usage && state.mode == Mode::Normal {
        return "Tab list · j/k move · Enter detail · p/e/s filters · c clear · R refresh · 4 back · Esc back";
    }
    if state.org.view == View::Security && state.mode == Mode::Normal {
        return "j/k scroll · R refresh · v verify integrity · V verify key · c passphrase · p copy key · s share key · : palette · Esc back · q quit · ? help";
    }
    if state.org.view == View::Credentials
        && state.org.pane == Pane::Tree
        && state.mode == Mode::Normal
    {
        return "j/k move · l/h expand · Enter filter · F folder · E descr · B move · X del · n new · : palette · ? help";
    }
    if state.org.view == View::Notes && state.mode == Mode::Normal {
        return "Tab pane · j/k move · n new · e edit · r reveal · c copy · p pin · D del · N back · ? help";
    }
    if state.org.view == View::Tags && state.mode == Mode::Normal {
        return "j/k move · g/G ends · Enter filter · n new · m rename · D remove · a match · T filter · Esc back · ? help";
    }
    match state.mode {
        Mode::Normal => {
            "j/k move · g/G first/last · Enter details · Tab focus · / search · : palette · n new · m rename · d dup · D del · [/] pages · R refresh · L lock · q quit · ? help"
        }
        Mode::Details => {
            "j/k fields · g/G first/last · e edit · x clear · a add · l relabel · r reveal · c copy · m rename · i descr · : palette · [/] pages · Esc back"
        }
        Mode::Search => "type to filter · Enter apply · Esc clear",
        Mode::Create => "Enter select/submit · Tab next · Esc cancel",
        Mode::ConfirmDialog => match state.dialog {
            Some(Dialog::Confirm(_)) => "y confirm · Esc cancel",
            Some(Dialog::Text(_)) => "type value · Enter submit · Esc cancel",
            Some(Dialog::Multiline(_)) => "Ctrl+S apply · Enter newline · Esc cancel",
            Some(Dialog::NoteEditor(_)) => "Ctrl+S save · Ctrl+P preview · Esc cancel",
            Some(Dialog::ListPicker(_) | Dialog::TypePicker(_)) => {
                "j/k move · Enter select · Esc cancel"
            }
            None => "Esc cancel",
        },
        Mode::RevealView => "Esc clear · c copy",
        Mode::Palette => "type to filter · Up/Down move · Enter run · Esc close",
        Mode::Help => "Esc close",
    }
}

fn compact_keymap_hint(state: &AppState) -> &'static str {
    if state.projects.run.is_some() {
        return "j/k row · Enter edit · a arg · r run · Esc close";
    }
    if matches!(
        state.org.view,
        View::CredentialsDashboard | View::ProjectsDashboard
    ) && state.mode == Mode::Normal
    {
        return "j/k scroll · Tab switch · R refresh · Esc back · q quit";
    }
    if state.org.view == View::Projects && state.mode == Mode::Normal {
        return "Tab pane · j/k move · n new · e edit · x run · / filter · P back";
    }
    if state.org.view == View::Usage && state.mode == Mode::Normal {
        return "j/k move · Enter detail · p/e/s filter · R refresh · Esc back";
    }
    if state.org.view == View::Security && state.mode == Mode::Normal {
        return "j/k scroll · R refresh · v/V verify · c/p/s key ops · : palette · Esc back";
    }
    if state.org.view == View::Credentials
        && state.org.pane == Pane::Tree
        && state.mode == Mode::Normal
    {
        return "j/k move · l/h expand · Enter filter · F/E/B/X folder · : palette";
    }
    if state.org.view == View::Notes && state.mode == Mode::Normal {
        return "Tab pane · j/k move · n new · e edit · r reveal · D del · N back";
    }
    if state.org.view == View::Tags && state.mode == Mode::Normal {
        return "j/k move · Enter filter · n new · m rename · D remove · Esc back";
    }
    match state.mode {
        Mode::Normal => {
            "j/k move · g/G ends · Enter · / search · : palette · D del · q quit · ? help"
        }
        Mode::Details => "j/k fields · e edit · x clear · r reveal · c copy · : palette · Esc back",
        Mode::Search => "type to filter · Enter apply · Esc clear",
        Mode::Create => "Enter select/submit · Esc cancel",
        Mode::ConfirmDialog => match state.dialog {
            Some(Dialog::Confirm(_)) => "y confirm · Esc cancel",
            Some(Dialog::Text(_)) => "Enter submit · Esc cancel",
            _ => "Enter select · Esc cancel",
        },
        Mode::RevealView => "Esc clear · c copy",
        Mode::Palette => "type to filter · Up/Down move · Enter run · Esc close",
        Mode::Help => "Esc close",
    }
}

/// Renders the folder tree sidebar with expand/collapse markers.
fn render_tree(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let focused = state.mode == Mode::Normal && state.org.pane == Pane::Tree;
    let filter = if state.org.unfiled_only {
        " · unfiled".to_owned()
    } else if let Some((_, label)) = &state.org.folder_filter {
        format!(" · filter: {label}")
    } else {
        String::new()
    };
    let title = format!(" Folders{filter} ");
    let block = Block::default()
        .title(cell(&truncate(
            &format!("{}{}", focus_prefix(focused), title.trim_start()),
            usize::from(area.width.saturating_sub(2)),
        )))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(theme.border(focused));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if state.org.tree_rows.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "No folders yet. Use the palette (:) to create one.",
                theme.hint(),
            )),
            inner,
        );
        return;
    }
    let glyphs = theme.glyphs();
    let width = usize::from(inner.width);
    let height = usize::from(inner.height);
    let start = window_start(state.org.tree_rows.len(), state.org.tree_selected, height);
    let lines: Vec<Line> = state
        .org
        .tree_rows
        .iter()
        .enumerate()
        .skip(start)
        .take(height)
        .map(|(index, row)| {
            let marker = if row.has_children {
                if row.expanded {
                    glyphs.expanded
                } else {
                    glyphs.collapsed
                }
            } else {
                glyphs.idle
            };
            let indent = "  ".repeat(row.depth.min(8));
            let text = format!("{indent}{marker}{} ({})", row.name, row.credential_count);
            let style = if index == state.org.tree_selected && focused {
                theme.selection()
            } else if index == state.org.tree_selected {
                theme.heading()
            } else {
                Style::default()
            };
            Line::from(Span::styled(cell(&truncate(&text, width)), style))
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}

/// Renders the secure-note list pane.
fn render_note_list(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let focused = state.mode == Mode::Normal && state.org.pane != Pane::Details;
    let filter = state
        .org
        .note_credential_filter
        .as_ref()
        .map_or(String::new(), |(_, name)| format!(" · credential: {name}"));
    let title = format!(" Secure notes{filter} ");
    let block = Block::default()
        .title(cell(&truncate(
            &format!("{}{}", focus_prefix(focused), title.trim_start()),
            usize::from(area.width.saturating_sub(2)),
        )))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(theme.border(focused));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if state.org.notes.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "No secure notes. Use the palette (:) to create one.",
                theme.hint(),
            )),
            inner,
        );
        return;
    }
    let glyphs = theme.glyphs();
    let width = usize::from(inner.width);
    let height = usize::from(inner.height);
    let start = window_start(state.org.notes.len(), state.org.note_selected, height);
    let lines: Vec<Line> = state
        .org
        .notes
        .iter()
        .enumerate()
        .skip(start)
        .take(height)
        .map(|(index, note)| {
            let pin = if note.pinned { glyphs.pin } else { "" };
            let sensitive = if note.sensitivity == "sensitive" {
                glyphs.sensitive
            } else {
                ""
            };
            let attached = if note.credential_id.is_some() {
                glyphs.linked
            } else {
                ""
            };
            let text = format!("{pin}{sensitive}{attached}{}", note.title);
            let style = if index == state.org.note_selected {
                theme.selection()
            } else {
                theme.body()
            };
            Line::from(vec![
                Span::styled(
                    if index == state.org.note_selected {
                        glyphs.selected
                    } else {
                        glyphs.idle
                    },
                    theme.title(),
                ),
                Span::styled(cell(&truncate(&text, width.saturating_sub(2))), style),
            ])
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}

/// Renders note metadata in the details pane; content is never rendered
/// here — only the reveal overlay may show plaintext.
fn render_note_details(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let focused = state.org.view == View::Notes && state.org.pane == Pane::Details;
    let block = Block::default()
        .title(cell(&format!("{}Note details ", focus_prefix(focused))))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(theme.border(focused));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let Some(note) = state.org.selected_note() else {
        frame.render_widget(
            Paragraph::new(Span::styled("No note selected.", theme.hint())),
            inner,
        );
        return;
    };
    let width = usize::from(inner.width);
    let mut lines = vec![
        Line::from(Span::styled(
            cell(&truncate(&format!("Title: {}", note.title), width)),
            theme.heading(),
        )),
        Line::from(cell(&truncate(&format!("Format: {}", note.format), width))),
        Line::from(cell(&truncate(
            &format!("Sensitivity: {}", note.sensitivity),
            width,
        ))),
        Line::from(cell(&format!(
            "Pinned: {}",
            if note.pinned { "yes" } else { "no" }
        ))),
        Line::from(cell(&format!("Revision: {}", note.revision))),
        Line::from(cell(&truncate(
            &format!(
                "Credential: {}",
                note.credential_id.as_deref().unwrap_or("standalone")
            ),
            width,
        ))),
        Line::from(cell(&truncate(
            &format!(
                "Tags: {}",
                if note.tags.is_empty() {
                    "none".to_owned()
                } else {
                    note.tags.join(", ")
                }
            ),
            width,
        ))),
        Line::from(""),
        Line::from(Span::styled(
            "Content is masked. Press 'r' for authorized reveal, 'e' to edit, 'c' to copy.",
            theme.hint(),
        )),
    ];
    lines.truncate(inner.height as usize);
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

/// Renders the multiline note editor overlay. Content shown here was either
/// typed locally or explicitly authorized for editing. The editor soft-wraps
/// at grapheme boundaries, positions the real terminal cursor, and highlights
/// the active selection. A Markdown preview mode renders the same buffer as
/// conservative styled terminal text — presentation only, no execution, no
/// resource loading, no external parser.
fn render_note_editor(frame: &mut Frame, theme: Theme, editor: &super::state::NoteEditor) {
    let full = frame.area();
    let area = centered(
        full,
        full.width.saturating_sub(6).max(30),
        full.height.saturating_sub(4).max(8),
    );
    frame.render_widget(Clear, area);
    let dirty = if editor.has_unsaved_changes() {
        format!(" {}", theme.glyphs().dirty)
    } else {
        String::new()
    };
    let mode = if editor.is_preview() {
        "preview"
    } else {
        "edit"
    };
    let title = format!(
        " {}{} · {} · {} ",
        editor.title,
        dirty,
        editor.format().wire(),
        mode
    );
    let block = Block::default()
        .title(cell(&truncate(
            &title,
            usize::from(area.width.saturating_sub(2)),
        )))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(theme.border(true));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 2 {
        return;
    }
    let regions = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(inner);
    let content_area = regions[0];
    let hint_area = regions[1];

    if editor.is_preview() {
        render_markdown_preview(frame, theme, editor, content_area);
    } else {
        render_editor_surface(frame, theme, editor, content_area);
    }

    let hint = if editor.discard_armed() {
        Line::from(Span::styled(
            "Unsaved changes — press Esc again to discard; any other key keeps editing.",
            theme.danger_style(),
        ))
    } else if editor.is_preview() {
        Line::from(Span::styled(
            "Ctrl+P back to edit · j/k/PgUp/PgDn scroll · Ctrl+S save · Esc cancel",
            theme.hint(),
        ))
    } else {
        let (line, column) = editor.editor.logical_cursor_position();
        Line::from(vec![
            Span::styled(
                "Ctrl+S save · Esc cancel · Ctrl+Z/Y undo/redo · Ctrl+T format · Ctrl+P preview",
                theme.hint(),
            ),
            Span::styled(
                format!("  Ln {}, Col {}", line + 1, column + 1),
                theme.title(),
            ),
        ])
    };
    frame.render_widget(Paragraph::new(hint), hint_area);
}

/// Renders the editable surface: soft-wrapped rows with selection highlight
/// and the real terminal cursor at the grapheme-accurate position.
fn render_editor_surface(
    frame: &mut Frame,
    theme: Theme,
    editor: &super::state::NoteEditor,
    area: Rect,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let wrap_width = area.width;
    editor.editor.note_wrap_width(wrap_width);
    let rows = super::note_editor::compute_visual_rows(editor.editor.content(), wrap_width);
    editor.editor.ensure_cursor_visible(&rows, area.height);
    let scroll = editor.editor.scroll_row();
    let height = usize::from(area.height);
    let selection = editor.editor.selection_range();
    let selection_style = Style::default().add_modifier(Modifier::REVERSED);
    let base_style = theme.body();

    let mut lines: Vec<Line> = Vec::with_capacity(height);
    for row in rows.iter().skip(scroll).take(height) {
        let row_text = editor.editor.row_text(row);
        let mut spans: Vec<Span> = Vec::new();
        for (relative, grapheme) in
            unicode_segmentation::UnicodeSegmentation::grapheme_indices(row_text, true)
        {
            let absolute = row.start + relative;
            let grapheme_end = absolute + grapheme.len();
            let selected = selection
                .is_some_and(|(sel_start, sel_end)| absolute < sel_end && grapheme_end > sel_start);
            spans.push(Span::styled(
                super::note_editor::display_grapheme(grapheme),
                if selected {
                    selection_style
                } else {
                    base_style
                },
            ));
        }
        // A selection covering the row's trailing newline is shown as a
        // reversed blank cell so the line break itself is visibly selected.
        // Only the final visual row of a logical line ends at the newline
        // byte; continuation rows end at an ordinary wrap point.
        let ends_at_newline = editor.editor.content().as_bytes().get(row.end) == Some(&b'\n');
        if ends_at_newline
            && selection
                .is_some_and(|(sel_start, sel_end)| row.end >= sel_start && row.end < sel_end)
        {
            spans.push(Span::styled(" ", selection_style));
        }
        lines.push(Line::from(spans));
    }
    frame.render_widget(Paragraph::new(lines), area);

    let position = editor.editor.visual_position(&rows);
    if position.row >= scroll && position.row < scroll + height {
        let column = position
            .column
            .min(usize::from(area.width.saturating_sub(1)));
        let x = area
            .x
            .saturating_add(u16::try_from(column).unwrap_or(area.width));
        let y = area
            .y
            .saturating_add(u16::try_from(position.row - scroll).unwrap_or(area.height));
        if x < area.x + area.width && y < area.y + area.height {
            frame.set_cursor_position((x, y));
        }
    }
}

/// Conservative hand-rolled terminal Markdown renderer. Supports ATX
/// headings, fenced code blocks, inline code spans, bold/italic emphasis,
/// unordered/ordered list indentation, and blockquotes. Everything else —
/// including links, images, HTML, and any control syntax — renders as plain
/// inert text. No external crate, no execution, no network or file access:
/// the output is styled terminal text of the already-visible buffer only.
fn render_markdown_preview(
    frame: &mut Frame,
    theme: Theme,
    editor: &super::state::NoteEditor,
    area: Rect,
) {
    use crate::presentation::terminal::sanitize_control_text;

    if area.width == 0 || area.height == 0 {
        return;
    }
    // sanitize_control_text escapes control bytes (tab/CR included) so the
    // preview can never emit terminal-active sequences even for content that
    // predates the editor's input sanitization. The copy is zeroized on drop.
    let sanitized = zeroize::Zeroizing::new(sanitize_control_text(editor.editor.content()));
    let logical = markdown_lines(&sanitized, theme);

    let width = usize::from(area.width);
    let height = usize::from(area.height);
    // Count hard-wrapped rows for the clamp first, then collect only the
    // viewport window: large notes never allocate rows for the whole
    // document. Spans borrow the sanitized buffer — no further copies.
    let total_rows: usize = logical
        .iter()
        .map(|line| line.width().div_ceil(width).max(1))
        .sum();
    editor.clamp_preview_scroll(total_rows, height);
    let scroll = editor.preview_scroll();
    let mut row_index = 0usize;
    let mut visible: Vec<Line> = Vec::new();
    'lines: for line in &logical {
        let mut column = 0usize;
        let mut current: Vec<Span> = Vec::new();
        for grapheme in line.styled_graphemes(Style::default()) {
            let glyph_width = super::note_editor::grapheme_display_width(grapheme.symbol);
            if column > 0 && column + glyph_width > width {
                if row_index >= scroll {
                    visible.push(Line::from(std::mem::take(&mut current)));
                    if visible.len() >= height {
                        break 'lines;
                    }
                } else {
                    current.clear();
                }
                row_index += 1;
                column = 0;
            }
            current.push(Span::styled(grapheme.symbol, grapheme.style));
            column += glyph_width;
        }
        if row_index >= scroll {
            visible.push(Line::from(std::mem::take(&mut current)));
            if visible.len() >= height {
                break 'lines;
            }
        }
        row_index += 1;
    }
    frame.render_widget(Paragraph::new(visible), area);
}

/// Builds styled logical lines for the Markdown preview.
fn markdown_lines(source: &str, theme: Theme) -> Vec<Line<'_>> {
    let base = theme.body();
    let code_style = theme.title();
    let glyphs = theme.glyphs();
    let mut lines = Vec::new();
    let mut in_fence = false;
    for raw in source.lines() {
        if raw.trim_start().starts_with("```") || raw.trim_start().starts_with("~~~") {
            in_fence = !in_fence;
            lines.push(Line::from(Span::styled(raw, theme.hint())));
            continue;
        }
        if in_fence {
            lines.push(Line::from(Span::styled(raw, code_style)));
            continue;
        }
        let trimmed = raw.trim_start();
        let indent = &raw[..raw.len() - trimmed.len()];
        if let Some(level) = heading_level(trimmed) {
            let content = trimmed[level..].trim_start();
            let mut spans = vec![Span::styled(indent, base)];
            spans.extend(parse_inline(content, theme.title(), theme));
            lines.push(Line::from(spans));
            continue;
        }
        if let Some((marker, content)) = list_marker(trimmed) {
            let mut spans = vec![
                Span::styled(indent, base),
                Span::styled(marker, theme.title()),
                Span::styled(" ", base),
            ];
            spans.extend(parse_inline(content, base, theme));
            lines.push(Line::from(spans));
            continue;
        }
        if let Some(content) = trimmed.strip_prefix("> ") {
            let mut spans = vec![
                Span::styled(indent, base),
                Span::styled(glyphs.quote, theme.hint()),
            ];
            spans.extend(parse_inline(
                content,
                theme.hint().add_modifier(Modifier::ITALIC),
                theme,
            ));
            lines.push(Line::from(spans));
            continue;
        }
        lines.push(Line::from(parse_inline(raw, base, theme)));
    }
    lines
}

/// ATX heading level (1-6) when the line opens with `#`…`######` plus space.
fn heading_level(trimmed: &str) -> Option<usize> {
    let hashes = trimmed.bytes().take_while(|byte| *byte == b'#').count();
    if (1..=6).contains(&hashes) && trimmed[hashes..].starts_with(' ') {
        Some(hashes)
    } else {
        None
    }
}

/// List marker slice (`-`, `*`, `+`, or `1.`-style) with the remaining content.
fn list_marker(trimmed: &str) -> Option<(&str, &str)> {
    for marker in ["- ", "* ", "+ "] {
        if trimmed.starts_with(marker) {
            return Some((&trimmed[..1], &trimmed[2..]));
        }
    }
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 && trimmed[digits..].starts_with(". ") {
        return Some((&trimmed[..=digits], &trimmed[digits + 2..]));
    }
    None
}

/// Inline emphasis/code parsing. Non-nesting, conservative: unmatched
/// markers render literally. Code spans win over emphasis inside them.
fn parse_inline(text: &str, base: Style, theme: Theme) -> Vec<Span<'_>> {
    let code_style = theme.title();
    let mut spans = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let Some(tick) = rest.find('`') else {
            spans.extend(parse_emphasis(rest, base));
            break;
        };
        if tick > 0 {
            spans.extend(parse_emphasis(&rest[..tick], base));
        }
        rest = &rest[tick + 1..];
        if let Some(close) = rest.find('`') {
            spans.push(Span::styled(&rest[..close], code_style));
            rest = &rest[close + 1..];
        } else {
            spans.push(Span::styled("`", base));
            spans.extend(parse_emphasis(rest, base));
            break;
        }
    }
    spans
}

/// Bold (`**`) and italic (`*`) emphasis within one non-code segment.
fn parse_emphasis(text: &str, base: Style) -> Vec<Span<'_>> {
    let mut spans = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(open) = rest.find("**") {
            if open > 0 {
                spans.extend(parse_italic(&rest[..open], base));
            }
            let after = &rest[open + 2..];
            if let Some(close) = after.find("**") {
                spans.push(Span::styled(
                    &after[..close],
                    base.add_modifier(Modifier::BOLD),
                ));
                rest = &after[close + 2..];
                continue;
            }
            spans.push(Span::styled("**", base));
            rest = after;
            continue;
        }
        spans.extend(parse_italic(rest, base));
        break;
    }
    spans
}

/// Single-star italic emphasis; double-star sequences are left for the bold
/// pass and render literally here when unmatched.
fn parse_italic(text: &str, base: Style) -> Vec<Span<'_>> {
    let mut spans = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let Some(open) = rest.find('*') else {
            spans.push(Span::styled(rest, base));
            break;
        };
        if rest[open..].starts_with("**") {
            if open > 0 {
                spans.push(Span::styled(&rest[..open], base));
            }
            spans.push(Span::styled("**", base));
            rest = &rest[open + 2..];
            continue;
        }
        if open > 0 {
            spans.push(Span::styled(&rest[..open], base));
        }
        let after = &rest[open + 1..];
        match after.find('*') {
            Some(close) if close > 0 => {
                spans.push(Span::styled(
                    &after[..close],
                    base.add_modifier(Modifier::ITALIC),
                ));
                rest = &after[close + 1..];
            }
            _ => {
                spans.push(Span::styled("*", base));
                rest = after;
            }
        }
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::{compact_keymap_hint, fit_keymap_hint, keymap_hint};
    use crate::presentation::tui::components::display_width;
    use crate::presentation::tui::state::AppState;

    #[test]
    fn hints_degrade_to_compact_without_cutting_keys() {
        let state = AppState::new(None);
        let full = keymap_hint(&state);
        let compact = compact_keymap_hint(&state);
        assert_eq!(fit_keymap_hint(&state, 200), full);
        assert_eq!(fit_keymap_hint(&state, 80), compact);
        assert!(
            display_width(compact) <= 80,
            "compact hint must fit the 80x24 minimum, got {} cells",
            display_width(compact)
        );
    }
}
