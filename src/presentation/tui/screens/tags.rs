//! Tag inventory rendering. Rows are non-secret tag metadata only; tag
//! values themselves are never part of this projection.

use ratatui::Frame;
use ratatui::layout::{Constraint, Rect};
use ratatui::text::Span;
use ratatui::widgets::{Cell, Paragraph, Row, Table};

use super::super::components::{cell, pane_block, window_start};
use super::super::state::AppState;
use super::super::theme::Theme;

/// Renders the reusable tag inventory with the active filter marker.
pub(super) fn render(frame: &mut Frame, state: &AppState, theme: Theme, area: Rect) {
    let block = pane_block(&format!(" Tags · {} ", state.org.tags.len()), theme, true);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }
    if state.org.tags.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "No tags. Press 'n' to create one.",
                theme.hint(),
            )),
            inner,
        );
        return;
    }
    let height = usize::from(inner.height).saturating_sub(1).max(1);
    let start = window_start(state.org.tags.len(), state.org.tag_selected, height);
    let glyphs = theme.glyphs();
    let rows = state
        .org
        .tags
        .iter()
        .enumerate()
        .skip(start)
        .take(height)
        .map(|(index, tag)| {
            let selected = index == state.org.tag_selected;
            let filtered = state.org.tag_filter.iter().any(|name| name == &tag.name);
            Row::new(vec![
                Cell::from(cell(&format!(
                    "{}{}{}",
                    if selected {
                        glyphs.selected
                    } else {
                        glyphs.idle
                    },
                    if filtered { "*" } else { " " },
                    tag.name
                ))),
                Cell::from(cell(&tag.usage_count.to_string())),
                Cell::from(cell(&tag.note_usage_count.to_string())),
            ])
            .style(if selected {
                theme.selection()
            } else {
                theme.body()
            })
        });
    frame.render_widget(
        Table::new(
            rows,
            [
                Constraint::Min(12),
                Constraint::Length(11),
                Constraint::Length(5),
            ],
        )
        .header(Row::new(vec!["tag", "credentials", "notes"]).style(theme.hint())),
        inner,
    );
}
