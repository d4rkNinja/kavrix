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

use super::components::{
    border_set, cell, centered, render_confirm_dialog, render_keymap, render_palette,
    render_picker, render_text_dialog,
};
use super::state::{
    AppState, CreateFlow, Dialog, Mode, PAGE_SIZE, filter_palette, palette_entries,
    value_state_text,
};
use super::theme::Theme;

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

    render_toolbar(frame, state, theme, rows[0]);

    let panes =
        Layout::horizontal([Constraint::Percentage(38), Constraint::Percentage(62)]).split(rows[1]);
    render_list(frame, state, theme, panes[0]);
    render_details(frame, state, theme, panes[1]);

    render_keymap(frame, theme, rows[2], keymap_hint(state.mode));
    render_status(frame, state, theme, rows[3]);

    render_overlays(frame, state, theme);
}

fn render_toolbar(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let vault = state.vault_id.as_deref().unwrap_or("default");
    let lock = if state.locked { "locked" } else { "unlocked" };
    let listing = if state.total == 0 {
        "0 credentials".to_owned()
    } else if state.credentials.is_empty() {
        format!("0 of {} credentials", state.total)
    } else {
        let start = state.offset + 1;
        let end = state.offset + state.credentials.len();
        let page = state.offset / PAGE_SIZE + 1;
        let pages = state.total.div_ceil(PAGE_SIZE);
        format!(
            "{start}-{end} of {} credentials · page {page}/{pages}",
            state.total
        )
    };
    let title = format!(" Kavrix · vault {vault} · {lock} · {listing} ");
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            cell(&title),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ))),
        area,
    );
}

fn render_list(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let title = if state.mode == Mode::Search {
        format!(" Credentials · /{} ", state.query)
    } else if state.query.is_empty() {
        " Credentials ".to_owned()
    } else {
        format!(" Credentials · filter: {} ", state.query)
    };
    let focused = state.mode == Mode::Normal;
    let block = Block::default()
        .title(cell(&title))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(if focused { theme.accent } else { theme.dim }));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if state.credentials.is_empty() {
        let message = if state.query.is_empty() {
            "No credentials. Press 'n' to create one."
        } else {
            "No credentials match the search."
        };
        frame.render_widget(
            Paragraph::new(Span::styled(message, Style::default().fg(theme.dim))),
            inner,
        );
        return;
    }

    let rows = state.credentials.iter().enumerate().map(|(index, item)| {
        let marker = if item.deleted_at.is_some() {
            " (removed)"
        } else {
            ""
        };
        let text = format!("{}{}", item.name, marker);
        let style = if index == state.selected {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.text)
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
        .title(" Details ")
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(if focused { theme.accent } else { theme.dim }));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(details) = &state.details else {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "Select a credential and press Enter.",
                Style::default().fg(theme.dim),
            )),
            inner,
        );
        return;
    };

    let header = Layout::vertical([Constraint::Length(5), Constraint::Min(3)]).split(inner);
    let description = details.description.as_deref().unwrap_or("-");
    let meta = vec![
        Line::from(format!(
            "Name: {}   Template: {} v{}",
            cell(&details.name),
            cell(details.template_id.as_str()),
            details.template_version
        )),
        Line::from(format!("Description: {}", cell(description))),
        Line::from(format!(
            "Created: {}   Updated: {}   Revision: {}",
            cell(&details.created_at),
            cell(&details.updated_at),
            details.revision
        )),
        Line::from(format!(
            "Tags: {}",
            if details.tags.is_empty() {
                "-".to_owned()
            } else {
                cell(&details.tags.join(", "))
            }
        )),
        Line::from(""),
    ];
    frame.render_widget(Paragraph::new(meta), header[0]);

    let rows = details.fields.iter().enumerate().map(|(index, field)| {
        let sensitive = if field.sensitive { "yes" } else { "no" };
        let required = if field.required { "*" } else { "" };
        let style = if focused && index == state.field_index {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.text)
        };
        Row::new(vec![
            Cell::from(cell(field.key.as_str())),
            Cell::from(cell(&format!("{}{required}", field.label))),
            Cell::from(field.field_type.legacy_wire_name().to_owned()),
            Cell::from(sensitive.to_owned()),
            Cell::from(value_state_text(&field.value_state)),
        ])
        .style(style)
    });
    frame.render_widget(
        Table::new(
            rows,
            [
                Constraint::Length(14),
                Constraint::Min(10),
                Constraint::Length(14),
                Constraint::Length(6),
                Constraint::Length(22),
            ],
        )
        .header(
            Row::new(vec!["key", "label", "type", "sens", "value"])
                .style(Style::default().fg(theme.dim)),
        ),
        header[1],
    );
}

fn render_status(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let style = if state.status_is_error {
        Style::default().fg(theme.danger)
    } else {
        Style::default().fg(theme.dim)
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(&state.status, style))),
        area,
    );
}

fn render_overlays(frame: &mut Frame, state: &AppState, theme: Theme) {
    match state.mode {
        Mode::ConfirmDialog => match &state.dialog {
            Some(Dialog::Text(dialog)) => render_text_dialog(frame, theme, dialog),
            Some(Dialog::Confirm(dialog)) => {
                render_confirm_dialog(frame, theme, &dialog.title, &dialog.lines);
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
        Mode::Help => render_help(frame, theme),
        _ => {}
    }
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
        .title(format!(" New {} ", cell(&form.template.display_name)))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.accent));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = Vec::with_capacity(form.entries.len() + 5);
    let name_style = if form.focus == super::state::CreateForm::NAME_ROW {
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.text)
    };
    lines.push(Line::from(Span::styled(
        format!("Name*      : {}", cell(&form.name)),
        name_style,
    )));
    for (index, entry) in form.entries.iter().enumerate() {
        let required = if entry.required { "*" } else { " " };
        let shown = super::state::display_buffer(&entry.buffer, entry.sensitive);
        let style = if form.focus == index {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.text)
        };
        lines.push(Line::from(Span::styled(
            format!("{:<10}{}: {}", cell(&entry.label), required, cell(&shown)),
            style,
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Tab/↓ next · Shift-Tab/↑ prev · Enter submit (on last row) · Esc cancel",
        Style::default().fg(theme.dim),
    )));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_reveal(frame: &mut Frame, theme: Theme, reveal: &super::state::RevealState) {
    let body = reveal.body.expose_secret();
    let line_count = body.lines().count().saturating_add(5);
    let height = u16::try_from(line_count.min(30)).unwrap_or(u16::MAX);
    let area = centered(
        frame.area(),
        70,
        height.min(frame.area().height.saturating_sub(2)),
    );
    frame.render_widget(Clear, area);
    let block = Block::default()
        .title(format!(" Revealed: {} ", cell(&reveal.title)))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.danger));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let mut lines: Vec<Line> = body.lines().map(|line| Line::from(cell(line))).collect();
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "This value is visible on screen. Esc clears it · c copy to clipboard.",
        Style::default().fg(theme.danger),
    )));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_help(frame: &mut Frame, theme: Theme) {
    const KEYS: &[&str] = &[
        "j / ↓        next credential or field",
        "k / ↑        previous credential or field",
        "Enter        open details / focus fields",
        "Esc          back to list / close overlay",
        "/            search credentials",
        ":            command palette (filtered actions)",
        "[ / ]        previous / next page (PgUp/PgDn)",
        "n            new credential (template picker + form)",
        "m            rename credential",
        "i            edit credential description",
        "e            edit selected field value (masked)",
        "x            clear selected field value",
        "a            add custom field",
        "l            relabel custom field (template labels immutable)",
        "r            reveal selected field (explicit confirm)",
        "c            copy selected field to clipboard",
        "d            duplicate credential (explicit authorization)",
        "D / Delete   remove credential (type-the-name confirm)",
        "R            refresh list",
        "L            lock and exit",
        "q            quit",
        "?            this help",
    ];
    let height = u16::try_from(KEYS.len() + 4).unwrap_or(u16::MAX);
    let area = centered(
        frame.area(),
        68,
        height.min(frame.area().height.saturating_sub(2)),
    );
    frame.render_widget(Clear, area);
    let block = Block::default()
        .title(" Help ")
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.accent));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let mut lines: Vec<Line> = KEYS
        .iter()
        .map(|line| Line::from((*line).to_owned()))
        .collect();
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Esc close",
        Style::default().fg(theme.dim),
    )));
    frame.render_widget(Paragraph::new(lines), inner);
}

fn keymap_hint(mode: Mode) -> &'static str {
    match mode {
        Mode::Normal => {
            "j/k move · Enter details · / search · : palette · n new · m rename · d dup · D del · [/] pages · R refresh · L lock · q quit · ? help"
        }
        Mode::Details => {
            "j/k fields · e edit · x clear · a add · l relabel · r reveal · c copy · m rename · i descr · : palette · [/] pages · Esc back"
        }
        Mode::Search => "type to filter · Enter apply · Esc clear",
        Mode::Create => "Enter select/submit · Tab next · Esc cancel",
        Mode::ConfirmDialog => "Enter confirm · Esc cancel",
        Mode::RevealView => "Esc clear · c copy",
        Mode::Palette => "type to filter · ↑/↓ move · Enter run · Esc close",
        Mode::Help => "Esc close",
    }
}
