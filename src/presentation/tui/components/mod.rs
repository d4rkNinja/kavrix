//! Reusable TUI components. All content is control-sanitized before render.

use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Flex, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use unicode_segmentation::UnicodeSegmentation;

use super::note_editor::grapheme_display_width;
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

/// Terminal cell width of `value`, measured per grapheme so CJK and emoji
/// user data never breaks pane alignment.
pub(crate) fn display_width(value: &str) -> usize {
    value.graphemes(true).map(grapheme_display_width).sum()
}

/// Truncates `value` to at most `width` terminal cells, appending `...` only
/// when it actually fits. Wide graphemes are never split.
pub(crate) fn truncate(value: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    if display_width(value) <= width {
        return value.to_owned();
    }
    let ellipsis = width > 3;
    let budget = if ellipsis { width - 3 } else { width };
    let mut out = String::new();
    let mut used = 0;
    for grapheme in value.graphemes(true) {
        let glyph_width = grapheme_display_width(grapheme);
        if used + glyph_width > budget {
            break;
        }
        out.push_str(grapheme);
        used += glyph_width;
    }
    if ellipsis {
        out.push_str("...");
    }
    out
}

/// First visible row of a fixed-height window that keeps `selected` in view.
pub(crate) fn window_start(total: usize, selected: usize, height: usize) -> usize {
    if height == 0 || total <= height {
        return 0;
    }
    selected
        .saturating_sub(height / 2)
        .min(total.saturating_sub(height))
}

/// Standard bordered pane with a sanitized title and focus-aware border.
pub(crate) fn pane_block<'a>(title: &str, theme: Theme, focused: bool) -> Block<'a> {
    let marker = if focused { "> " } else { "  " };
    Block::default()
        .title(cell(&format!("{marker}{}", title.trim_start())))
        .border_set(border_set(theme))
        .borders(Borders::ALL)
        .border_style(theme.border(focused))
}

/// Pads or truncates `value` to exactly `width` terminal cells. Used by table-
/// like rows that align columns by hand: byte-based `{:<n}` padding breaks as
/// soon as user data contains wide graphemes.
pub(crate) fn pad(value: &str, width: usize) -> String {
    let mut out = truncate(value, width);
    let used = display_width(&out);
    out.extend(std::iter::repeat_n(' ', width.saturating_sub(used)));
    out
}

/// Printable-ASCII spelling for one decorative Unicode punctuation character.
///
/// Only typographic chrome is listed: separators, dashes, ellipses, quotes,
/// arrows, box drawing, and geometric markers. Everything else - CJK, emoji,
/// accented letters, combining marks - is user-authored content and passes
/// through untouched.
fn ascii_spelling(character: char) -> Option<&'static str> {
    Some(match character {
        '·' | '•' | '—' | '–' | '‒' | '−' | '‐' | '‑' | '─' | '━' | '┄' | '┅' | '┈' | '┉' | '╌'
        | '╍' | '═' => "-",
        '●' | '○' | '◦' | '◉' => "*",
        '‣' | '▸' | '▹' | '▾' | '▿' | '▶' | '►' | '▷' | '»' | '›' => ">",
        '◂' | '◀' | '◄' | '«' | '‹' => "<",
        '…' => "...",
        '‘' | '’' | '‚' | '‛' => "'",
        '“' | '”' | '„' | '‟' => "\"",
        '→' | '➜' | '➔' => "->",
        '←' => "<-",
        '↑' => "k",
        '↓' => "j",
        '↔' => "<->",
        '│' | '┃' | '┆' | '┇' | '╎' | '╏' | '║' | '▌' | '▍' | '▎' | '▏' | '█' => {
            "|"
        }
        '┌' | '┐' | '└' | '┘' | '├' | '┤' | '┬' | '┴' | '┼' | '╭' | '╮' | '╰' | '╯' | '╔' | '╗'
        | '╚' | '╝' | '╠' | '╣' | '╦' | '╩' | '╬' => "+",
        '✓' | '✔' => "v",
        '✗' | '✘' => "x",
        '\u{a0}' | '\u{2007}' | '\u{202f}' => " ",
        _ => return None,
    })
}

/// Applies the printable-ASCII fallback to an already-rendered frame buffer.
///
/// This is the single rendering-level guard for `--ascii`: running on the
/// composed buffer covers every widget, overlay, border, title, and future
/// chrome string without touching each call site. User content is preserved
/// because only the decorative characters listed in [`ascii_spelling`] are
/// transliterated; wide CJK/emoji graphemes keep their cells untouched.
///
/// A multi-cell spelling (`…` -> `...`) is written only across following cells
/// that are blank, so the fallback can never overwrite text or shift the
/// layout; when there is no room the first character of the spelling is used.
pub(crate) fn ascii_fallback(buffer: &mut Buffer) {
    let area = *buffer.area();
    for y in area.top()..area.bottom() {
        for x in area.left()..area.right() {
            let symbol = {
                let Some(cell) = buffer.cell((x, y)) else {
                    continue;
                };
                if cell.skip || cell.symbol().is_ascii() {
                    continue;
                }
                cell.symbol().to_owned()
            };
            let mut spelling = String::with_capacity(symbol.len());
            let mut mapped = false;
            for character in symbol.chars() {
                match ascii_spelling(character) {
                    Some(replacement) => {
                        spelling.push_str(replacement);
                        mapped = true;
                    }
                    None => spelling.push(character),
                }
            }
            if !mapped {
                continue;
            }
            let width = display_width(&spelling);
            if width == 1 {
                if let Some(cell) = buffer.cell_mut((x, y)) {
                    cell.set_symbol(&spelling);
                }
                continue;
            }
            // Only pure-ASCII expansions are distributed: a wide non-ASCII
            // character in the spelling must never be split across cells.
            let extra = width.saturating_sub(1);
            let extra = u16::try_from(extra).unwrap_or(u16::MAX);
            let fits = spelling.is_ascii()
                && x.saturating_add(extra) < area.right()
                && (1..=extra).all(|offset| {
                    buffer
                        .cell((x + offset, y))
                        .is_some_and(|cell| cell.symbol() == " " && !cell.skip)
                });
            if !fits {
                let narrow = spelling.chars().next().unwrap_or('?');
                if let Some(cell) = buffer.cell_mut((x, y)) {
                    cell.set_char(narrow);
                }
                continue;
            }
            let style = buffer.cell((x, y)).map(ratatui::buffer::Cell::style);
            for (offset, character) in spelling.chars().enumerate() {
                let offset = u16::try_from(offset).unwrap_or(u16::MAX);
                if let Some(cell) = buffer.cell_mut((x + offset, y)) {
                    cell.set_char(character);
                    if let Some(style) = style {
                        cell.set_style(style);
                    }
                }
            }
        }
    }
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
        .border_style(theme.border(true));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let rows = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(inner);
    let shown = display_buffer(&dialog.buffer, dialog.masked);
    let cursor_chars = dialog.buffer[..dialog.cursor.min(dialog.buffer.len())]
        .chars()
        .count();
    let mut before = String::new();
    let mut after = String::new();
    for (index, character) in shown.chars().enumerate() {
        if index < cursor_chars {
            before.push(character);
        } else {
            after.push(character);
        }
    }
    // Horizontal window: keep the insertion point visible in long inputs by
    // dropping leading graphemes instead of letting the cursor leave the box.
    let budget = usize::from(inner.width).saturating_sub(3);
    while display_width(&before) > budget {
        let Some(first) = before.graphemes(true).next() else {
            break;
        };
        let cut = first.len();
        before.replace_range(..cut, "");
    }
    let remaining = budget.saturating_sub(display_width(&before) + 1);
    let after = truncate(&after, remaining);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("> ", theme.title()),
            Span::raw(cell(&before)),
            Span::styled("_", theme.hint()),
            Span::raw(cell(&after)),
        ])),
        rows[0],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "Enter submit · Esc cancel",
            theme.hint(),
        ))),
        rows[1],
    );
}

/// Renders an explicit approve/cancel confirmation dialog. Approval is `y`
/// inside this dialog only; `Enter` is deliberately not accepted.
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
            "y confirm · Esc cancel",
            theme.danger_style(),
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
        .border_style(theme.border(true));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let glyphs = theme.glyphs();
    let visible = usize::from(inner.height.saturating_sub(1));
    let start = window_start(rows.len(), index, visible);
    let mut lines = Vec::with_capacity(visible.min(rows.len()) + 1);
    for (row, text) in rows.iter().enumerate().skip(start).take(visible) {
        let selected = row == index;
        let style = if selected {
            theme.selection()
        } else {
            theme.body()
        };
        let marker = if selected {
            glyphs.selected
        } else {
            glyphs.idle
        };
        lines.push(Line::from(Span::styled(
            format!("{marker}{}", cell(text)),
            style,
        )));
    }
    lines.push(Line::from(Span::styled(
        "j/k move · Enter select · Esc cancel",
        theme.hint(),
    )));
    frame.render_widget(Paragraph::new(lines), inner);
}

/// Renders the bottom keymap hint bar for the current mode. ASCII mode is
/// handled by the frame-level fallback, so the hint is rendered verbatim.
pub(crate) fn render_keymap(frame: &mut Frame, theme: Theme, area: Rect, hint: &str) {
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(cell(hint), theme.hint()))),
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
        .border_style(theme.border(true));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let rows = Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).split(inner);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("> ", theme.title()),
            Span::raw(cell(&palette.query)),
            Span::styled("_", theme.hint()),
        ])),
        rows[0],
    );

    let glyphs = theme.glyphs();
    let visible = usize::from(rows[1].height.saturating_sub(1));
    let mut lines = Vec::with_capacity(visible.min(entries.len()) + 2);
    if entries.is_empty() {
        lines.push(Line::from(Span::styled(
            "No matching actions.",
            theme.hint(),
        )));
    } else {
        let index = palette.index.min(entries.len().saturating_sub(1));
        let start = window_start(entries.len(), index, visible);
        for (row, entry) in entries.iter().enumerate().skip(start).take(visible) {
            let selected = row == index;
            let style = if selected {
                theme.selection()
            } else {
                theme.body()
            };
            let marker = if selected {
                glyphs.selected
            } else {
                glyphs.idle
            };
            lines.push(Line::from(Span::styled(
                format!("{marker}{} [{}]", cell(entry.title), cell(entry.key_hint)),
                style,
            )));
        }
    }
    lines.push(Line::from(Span::styled(
        "Up/Down move · Enter run · Esc close",
        theme.hint(),
    )));
    frame.render_widget(Paragraph::new(lines), rows[1]);
}

#[cfg(test)]
mod tests {
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;
    use ratatui::style::Style;

    use super::{ascii_fallback, display_width, pad, truncate};

    /// Builds a buffer from fixed-width rows, padding each row with spaces.
    fn buffer(rows: &[&str]) -> Buffer {
        let width = rows.iter().map(|row| display_width(row)).max().unwrap_or(0);
        let width = u16::try_from(width).unwrap();
        let height = u16::try_from(rows.len()).unwrap();
        let mut buffer = Buffer::empty(Rect::new(0, 0, width, height));
        for (y, row) in rows.iter().enumerate() {
            let y = u16::try_from(y).unwrap();
            buffer.set_string(0, y, row, Style::default());
        }
        buffer
    }

    /// Reassembles one buffer row, skipping the continuation cells of wide
    /// graphemes.
    fn row(buffer: &Buffer, y: u16) -> String {
        let area = buffer.area();
        let mut text = String::new();
        let mut x = area.left();
        while x < area.right() {
            let symbol = buffer[(x, y)].symbol();
            text.push_str(symbol);
            x += u16::try_from(display_width(symbol).max(1)).unwrap();
        }
        text.trim_end().to_owned()
    }

    #[test]
    fn ascii_fallback_transliterates_chrome_punctuation() {
        let mut buffer = buffer(&[
            "a · b",
            "left — right",
            "more…",
            "…next",
            "日本語 🚀",
            "plain ascii",
        ]);
        ascii_fallback(&mut buffer);
        assert_eq!(row(&buffer, 0), "a - b");
        assert_eq!(row(&buffer, 1), "left - right");
        // A trailing ellipsis expands into the blank tail of the row.
        assert_eq!(row(&buffer, 2), "more...");
        // No blank cells follow: the narrow spelling keeps the row shape.
        assert_eq!(row(&buffer, 3), ".next");
        // User-authored wide content is never mangled.
        assert_eq!(row(&buffer, 4), "日本語 🚀");
        assert_eq!(row(&buffer, 5), "plain ascii");
    }

    #[test]
    fn ascii_fallback_is_idempotent() {
        let mut buffer = buffer(&["j/k move · Enter select"]);
        ascii_fallback(&mut buffer);
        assert_eq!(row(&buffer, 0), "j/k move - Enter select");
        // A second pass has nothing left to map.
        ascii_fallback(&mut buffer);
        assert_eq!(row(&buffer, 0), "j/k move - Enter select");
    }

    #[test]
    fn display_width_counts_wide_graphemes_as_two_cells() {
        assert_eq!(display_width("abc"), 3);
        assert_eq!(display_width("日本"), 4);
        assert_eq!(display_width("a日b"), 4);
        assert_eq!(display_width(""), 0);
    }

    #[test]
    fn truncate_never_splits_a_wide_grapheme() {
        // Budget 7 cells: "日本" (4) + "..." (3) fits, the third CJK glyph
        // would need 2 more cells and must be dropped whole.
        assert_eq!(truncate("日本語テスト", 7), "日本...");
        assert_eq!(truncate("abcdef", 7), "abcdef");
        assert_eq!(truncate("abcdef", 6), "abcdef");
        assert_eq!(truncate("abcdef", 5), "ab...");
        assert_eq!(truncate("abcdef", 0), "");
        // Too narrow for an ellipsis: hard cut at the cell budget.
        assert_eq!(truncate("日本", 2), "日");
        assert_eq!(truncate("abc", 2), "ab");
    }

    #[test]
    fn pad_aligns_wide_graphemes_by_cells() {
        assert_eq!(pad("abc", 5), "abc  ");
        assert_eq!(pad("日本", 5), "日本 ");
        assert_eq!(display_width(&pad("日本語", 5)), 5);
        assert_eq!(pad("", 3), "   ");
    }

    #[test]
    fn window_keeps_selection_visible() {
        assert_eq!(super::window_start(5, 0, 10), 0);
        assert_eq!(super::window_start(20, 10, 5), 8);
        assert_eq!(super::window_start(20, 19, 5), 15);
        assert_eq!(super::window_start(20, 0, 5), 0);
        assert_eq!(super::window_start(20, 10, 0), 0);
    }
}
