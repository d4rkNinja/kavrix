//! Reusable TUI components. All content is control-sanitized before render.

use ratatui::Frame;
use ratatui::layout::{Constraint, Flex, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};

use super::state::{PaletteEntry, PaletteState, TextDialog, display_buffer};
use super::theme::Theme;

/// Border glyph set honoring the ASCII accessibility mode.
pub(crate) fn border_set(theme: Theme) -> ratatui::symbols::border::Set {
    if theme.ascii {
        ratatui::symbols::border::PLAIN
    } else {
        ratatui::symbols::border::ROUNDED
    }
}

/// Centers a fixed-size overlay rectangle inside `area`.
pub(crate) fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let vertical = Layout::vertical([Constraint::Length(height)])
        .flex(Flex::Center)
        .areas::<1>(area)[0];
    Layout::horizontal([Constraint::Length(width.min(area.width.saturating_sub(2)))])
        .flex(Flex::Center)
        .areas::<1>(vertical)[0]
}

/// Sanitizes untrusted text for a single-line cell.
pub(crate) fn cell(value: &str) -> String {
    crate::presentation::terminal::sanitize_control_text(value).replace(['\n', '\r'], " ")
}

/// Renders a single-line text input dialog with optional masking.
pub(crate) fn render_text_dialog(frame: &mut Frame, theme: Theme, dialog: &TextDialog) {
    let area = centered(
        frame.area(),
        frame.area().width.saturating_sub(10).min(70),
        5,
    );
    frame.render_widget(Clear, area);
    let block = Block::default()
        .title(cell(&dialog.title))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.accent));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let rows = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(inner);
    let shown = display_buffer(&dialog.buffer, dialog.masked);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("> ", Style::default().fg(theme.accent)),
            Span::raw(cell(&shown)),
            Span::styled("_", Style::default().fg(theme.dim)),
        ])),
        rows[0],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "Enter submit · Esc cancel",
            Style::default().fg(theme.dim),
        ))),
        rows[1],
    );
}

/// Renders an explicit approve/cancel confirmation dialog.
pub(crate) fn render_confirm_dialog(
    frame: &mut Frame,
    theme: Theme,
    title: &str,
    lines: &[String],
) {
    let height = u16::try_from(lines.len().saturating_add(4)).unwrap_or(u16::MAX);
    let area = centered(
        frame.area(),
        64,
        height.min(frame.area().height.saturating_sub(2)),
    );
    frame.render_widget(Clear, area);
    let block = Block::default()
        .title(cell(title))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.danger));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let body: Vec<Line> = lines
        .iter()
        .map(|line| Line::from(cell(line)))
        .chain(std::iter::once(Line::from(Span::styled(
            "Enter confirm · Esc cancel",
            Style::default().fg(theme.danger),
        ))))
        .collect();
    frame.render_widget(Paragraph::new(body).wrap(Wrap { trim: true }), inner);
}

/// Renders a generic scrollable picker overlay; returns nothing but draws rows.
pub(crate) fn render_picker(
    frame: &mut Frame,
    theme: Theme,
    title: &str,
    rows: &[String],
    index: usize,
) {
    let height = u16::try_from(rows.len().saturating_add(4)).unwrap_or(u16::MAX);
    let area = centered(
        frame.area(),
        56,
        height.min(frame.area().height.saturating_sub(2)),
    );
    frame.render_widget(Clear, area);
    let block = Block::default()
        .title(cell(title))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.accent));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let mut lines = Vec::with_capacity(rows.len() + 1);
    for (row, text) in rows.iter().enumerate() {
        let style = if row == index {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.text)
        };
        let marker = if row == index { "> " } else { "  " };
        lines.push(Line::from(Span::styled(
            format!("{marker}{}", cell(text)),
            style,
        )));
    }
    lines.push(Line::from(Span::styled(
        "Enter select · Esc cancel",
        Style::default().fg(theme.dim),
    )));
    frame.render_widget(Paragraph::new(lines), inner);
}

/// Renders the bottom keymap hint bar for the current mode.
pub(crate) fn render_keymap(frame: &mut Frame, theme: Theme, area: Rect, hint: &str) {
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            cell(hint),
            Style::default().fg(theme.dim),
        ))),
        area,
    );
}

/// Renders the command-palette overlay: a bounded, control-free filter line
/// above the static action rows that match it. Row titles are trusted static
/// strings and never embed credential data; the operator's filter echo is
/// still sanitized like every other rendered surface.
pub(crate) fn render_palette(
    frame: &mut Frame,
    theme: Theme,
    entries: &[&PaletteEntry],
    palette: &PaletteState,
) {
    let height = u16::try_from(entries.len().max(1).saturating_add(6)).unwrap_or(u16::MAX);
    let area = centered(
        frame.area(),
        64,
        height.min(frame.area().height.saturating_sub(2)),
    );
    frame.render_widget(Clear, area);
    let block = Block::default()
        .title(" Command palette ")
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.accent));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let rows = Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).split(inner);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("> ", Style::default().fg(theme.accent)),
            Span::raw(cell(&palette.query)),
            Span::styled("_", Style::default().fg(theme.dim)),
        ])),
        rows[0],
    );

    let mut lines = Vec::with_capacity(entries.len() + 2);
    if entries.is_empty() {
        lines.push(Line::from(Span::styled(
            "No matching actions.",
            Style::default().fg(theme.dim),
        )));
    } else {
        let index = palette.index.min(entries.len().saturating_sub(1));
        for (row, entry) in entries.iter().enumerate() {
            let style = if row == index {
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.text)
            };
            let marker = if row == index { "> " } else { "  " };
            lines.push(Line::from(Span::styled(
                format!("{marker}{} [{}]", cell(entry.title), cell(entry.key_hint)),
                style,
            )));
        }
    }
    lines.push(Line::from(Span::styled(
        "↑/↓ move · Enter run · Esc close",
        Style::default().fg(theme.dim),
    )));
    frame.render_widget(Paragraph::new(lines), rows[1]);
}
