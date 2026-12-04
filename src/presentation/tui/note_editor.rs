//! Grapheme-safe multiline editor state for secure notes.
//!
//! This is presentation state only. Persistence, validation, authorization,
//! and the canonical note format remain owned by `NoteService`; this type only
//! edits the plaintext buffer after the service has authorized disclosure.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::VecDeque;

use ratatui::text::Span;
use unicode_segmentation::UnicodeSegmentation;
use zeroize::Zeroizing;

use crate::modules::note::MAX_NOTE_BYTES;

/// Maximum number of undo units retained.
pub(crate) const UNDO_LIMIT: usize = 100;
/// Additional memory bound across retained undo units. This prevents the
/// 100-entry bound from becoming a 100 MiB plaintext-copy bound at the note
/// size limit.
pub(crate) const UNDO_BYTE_LIMIT: usize = 4 * 1024 * 1024;

/// Outcome of an attempted edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EditResult {
    /// The document changed.
    Applied,
    /// The request was a no-op.
    Noop,
    /// The complete edit would exceed the engine's note-byte bound. The edit
    /// is rejected atomically rather than partially applied.
    ExceedsBound,
}

/// One visual row produced by soft wrapping. Byte offsets are absolute in the
/// document and never include the logical newline byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VisualRow {
    /// Zero-based logical line index.
    pub(crate) line_index: usize,
    /// Absolute byte offset of the first grapheme in this visual row.
    pub(crate) start: usize,
    /// Absolute byte offset one past the last grapheme in this visual row.
    pub(crate) end: usize,
    /// Zero-based wrapped-row index within the logical line.
    pub(crate) row_in_line: usize,
}

/// Cursor position in soft-wrapped visual coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VisualPosition {
    /// Zero-based global visual row.
    pub(crate) row: usize,
    /// Zero-based terminal-cell column within that row.
    pub(crate) column: usize,
}

struct UndoEntry {
    start: usize,
    deleted: Zeroizing<String>,
    inserted: Zeroizing<String>,
    cursor_before: usize,
    cursor_after: usize,
    selection_before: Option<usize>,
    selection_after: Option<usize>,
    coalescible: bool,
}

impl UndoEntry {
    fn byte_len(&self) -> usize {
        self.deleted.len() + self.inserted.len()
    }
}

/// The terminal symbol used for one editor grapheme. Tabs are expanded for
/// display only; control characters get a single replacement glyph so hostile
/// or legacy control bytes never reach the terminal as active bytes.
pub(crate) fn display_grapheme(grapheme: &str) -> Cow<'_, str> {
    if grapheme == "\t" {
        return Cow::Borrowed("    ");
    }
    if grapheme.chars().any(char::is_control) {
        return Cow::Borrowed("�");
    }
    if Span::raw(grapheme).width() == 0 {
        return Cow::Borrowed("�");
    }
    Cow::Borrowed(grapheme)
}

/// Width of one grapheme exactly as it is rendered by `display_grapheme`.
pub(crate) fn grapheme_display_width(grapheme: &str) -> usize {
    if grapheme == "\t" {
        return 4;
    }
    if grapheme.chars().any(char::is_control) {
        return 1;
    }
    Span::raw(grapheme).width().max(1)
}

fn text_display_width(text: &str) -> usize {
    text.graphemes(true).map(grapheme_display_width).sum()
}

fn logical_lines(text: &str) -> Vec<(usize, usize)> {
    let mut lines = Vec::new();
    let mut start = 0;
    for (index, character) in text.char_indices() {
        if character == '\n' {
            lines.push((start, index));
            start = index + 1;
        }
    }
    lines.push((start, text.len()));
    lines
}

fn next_grapheme_boundary(text: &str, offset: usize) -> usize {
    if offset >= text.len() {
        return text.len();
    }
    let mut boundaries = text[offset..].grapheme_indices(true);
    boundaries.next();
    boundaries
        .next()
        .map_or(text.len(), |(relative, _)| offset + relative)
}

fn previous_grapheme_boundary(text: &str, offset: usize) -> usize {
    if offset == 0 {
        return 0;
    }
    text[..offset]
        .grapheme_indices(true)
        .next_back()
        .map_or(0, |(index, _)| index)
}

fn snap_to_grapheme_boundary(text: &str, offset: usize) -> usize {
    if offset >= text.len() {
        return text.len();
    }
    if offset == 0 {
        return 0;
    }
    for (index, _) in text.grapheme_indices(true) {
        if index == offset {
            return offset;
        }
        if index > offset {
            return index;
        }
    }
    text.len()
}

/// Sanitizes bracketed-paste content for the note editor. CRLF and CR line
/// endings normalize to LF; LF and tab are retained because the note contract
/// permits them; every other control character is stripped before it can reach
/// either the document or the terminal.
#[must_use]
pub(crate) fn sanitize_note_paste(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut characters = input.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '\r' => {
                if characters.peek() == Some(&'\n') {
                    characters.next();
                }
                output.push('\n');
            }
            '\n' | '\t' => output.push(character),
            control if control.is_control() => {}
            printable => output.push(printable),
        }
    }
    output
}

/// Computes soft-wrap rows for the document at the given terminal-cell width.
/// Wrapping is hard wrapping at grapheme boundaries: a row break happens only
/// between grapheme clusters and each row is at most `wrap_width` cells wide.
/// Wide graphemes (CJK/emoji, width 2) are never split; when they do not fit
/// in the remaining cells the break happens before them.
#[must_use]
pub(crate) fn compute_visual_rows(text: &str, wrap_width: u16) -> Vec<VisualRow> {
    let wrap_width = usize::from(wrap_width.max(1));
    let mut rows = Vec::new();
    for (line_index, (line_start, line_end)) in logical_lines(text).into_iter().enumerate() {
        if line_start == line_end {
            rows.push(VisualRow {
                line_index,
                start: line_start,
                end: line_end,
                row_in_line: 0,
            });
            continue;
        }
        let line = &text[line_start..line_end];
        let mut row_start = line_start;
        let mut row_in_line = 0;
        let mut column = 0usize;
        for (relative, grapheme) in line.grapheme_indices(true) {
            let absolute = line_start + relative;
            let width = grapheme_display_width(grapheme);
            if column > 0 && column + width > wrap_width {
                rows.push(VisualRow {
                    line_index,
                    start: row_start,
                    end: absolute,
                    row_in_line,
                });
                row_in_line += 1;
                row_start = absolute;
                column = 0;
            }
            column += width;
        }
        rows.push(VisualRow {
            line_index,
            start: row_start,
            end: line_end,
            row_in_line,
        });
    }
    rows
}

/// Grapheme-safe, multiline, soft-wrapping note text editor state. The text
/// and all undo fragments use zeroizing strings; `Debug` is intentionally not
/// implemented because even accidental structural output must not become a
/// plaintext disclosure channel.
pub(crate) struct NoteTextEditor {
    text: Zeroizing<String>,
    cursor: usize,
    selection_anchor: Option<usize>,
    goal_column: Option<usize>,
    // Presentational scroll position. Interior mutability keeps frame
    // rendering read-only over `AppState`; the value carries no secret data.
    scroll_row: Cell<usize>,
    // Last viewport width the render path wrapped at. Vertical movement uses
    // it to move by visual (soft-wrapped) rows; zero means the editor was
    // never rendered and movement falls back to logical lines.
    wrap_width: Cell<u16>,
    undo: VecDeque<UndoEntry>,
    redo: VecDeque<UndoEntry>,
    undo_bytes: usize,
    redo_bytes: usize,
    coalesce_insert: bool,
}

impl NoteTextEditor {
    /// Creates an editor over already-authorized plaintext. The cursor starts
    /// at the end of the buffer.
    #[must_use]
    pub(crate) fn new(content: String) -> Self {
        let cursor = content.len();
        Self {
            text: Zeroizing::new(content),
            cursor,
            selection_anchor: None,
            goal_column: None,
            scroll_row: Cell::new(0),
            wrap_width: Cell::new(0),
            undo: VecDeque::new(),
            redo: VecDeque::new(),
            undo_bytes: 0,
            redo_bytes: 0,
            coalesce_insert: false,
        }
    }

    /// Borrows the document for rendering or transfer to the owning service.
    pub(crate) fn content(&self) -> &str {
        &self.text
    }

    /// Current cursor byte offset. Tests use this to assert boundary safety;
    /// rendering uses visual coordinates instead.
    #[cfg(test)]
    pub(crate) fn cursor_byte(&self) -> usize {
        self.cursor
    }

    /// Ordered selection byte range, if non-empty.
    pub(crate) fn selection_range(&self) -> Option<(usize, usize)> {
        let anchor = self.selection_anchor?;
        match anchor.cmp(&self.cursor) {
            std::cmp::Ordering::Equal => None,
            std::cmp::Ordering::Less => Some((anchor, self.cursor)),
            std::cmp::Ordering::Greater => Some((self.cursor, anchor)),
        }
    }

    /// Conservative unsaved-content detection. It is exact for ordinary edit
    /// and undo-to-baseline flows and intentionally false-positive-safe when
    /// a sequence happens to retype identical content.
    pub(crate) fn has_unsaved_changes(&self) -> bool {
        !self.undo.is_empty()
    }

    /// Number of retained undo units (test diagnostics only).
    #[cfg(test)]
    pub(crate) fn undo_len(&self) -> usize {
        self.undo.len()
    }

    /// Insert one Unicode scalar at the cursor. Control scalars are not valid
    /// typed input; Enter/Tab are routed through their explicit methods.
    pub(crate) fn insert_char(&mut self, character: char) -> EditResult {
        if character.is_control() {
            return EditResult::Noop;
        }
        let mut text = String::new();
        text.push(character);
        self.insert_text_internal(&text, true)
    }

    /// Inserts a line feed as one undo unit.
    pub(crate) fn insert_newline(&mut self) -> EditResult {
        self.insert_text_internal("\n", false)
    }

    /// Inserts a tab as one undo unit. Rendering expands it to four cells but
    /// the stored note remains a real tab, as permitted by the note contract.
    pub(crate) fn insert_tab(&mut self) -> EditResult {
        self.insert_text_internal("\t", false)
    }

    /// Inserts already-sanitized pasted text as exactly one undo unit.
    pub(crate) fn insert_paste(&mut self, text: &str) -> EditResult {
        self.insert_text_internal(text, false)
    }

    fn insert_text_internal(&mut self, inserted: &str, coalesce: bool) -> EditResult {
        if inserted.is_empty() {
            return EditResult::Noop;
        }
        let (start, end) = self.selection_range().unwrap_or((self.cursor, self.cursor));
        let final_len = self
            .text
            .len()
            .saturating_sub(end - start)
            .saturating_add(inserted.len());
        if final_len > MAX_NOTE_BYTES {
            return EditResult::ExceedsBound;
        }

        let cursor_before = self.cursor;
        let selection_before = self.selection_anchor;
        let deleted = Zeroizing::new(self.text[start..end].to_owned());
        self.text.replace_range(start..end, inserted);
        let cursor_after = snap_to_grapheme_boundary(&self.text, start + inserted.len());
        self.cursor = cursor_after;
        self.selection_anchor = None;
        self.goal_column = None;

        self.redo.clear();
        self.redo_bytes = 0;

        let can_coalesce = coalesce
            && deleted.is_empty()
            && self.coalesce_insert
            && self.undo.back().is_some_and(|entry| {
                entry.coalescible
                    && entry.deleted.is_empty()
                    && entry.start + entry.inserted.len() == start
            });
        if can_coalesce {
            if let Some(entry) = self.undo.back_mut() {
                entry.inserted.push_str(inserted);
                entry.cursor_after = cursor_after;
                entry.selection_after = None;
                self.undo_bytes = self.undo_bytes.saturating_add(inserted.len());
                self.enforce_undo_bounds();
            }
        } else {
            let entry = UndoEntry {
                start,
                deleted,
                inserted: Zeroizing::new(inserted.to_owned()),
                cursor_before,
                cursor_after,
                selection_before,
                selection_after: None,
                coalescible: coalesce,
            };
            self.undo_bytes = self.undo_bytes.saturating_add(entry.byte_len());
            self.undo.push_back(entry);
            self.enforce_undo_bounds();
        }
        self.coalesce_insert = coalesce;
        EditResult::Applied
    }

    /// Backspace: delete the selection or one grapheme backwards.
    pub(crate) fn backspace(&mut self) -> EditResult {
        if let Some((start, end)) = self.selection_range() {
            return self.delete_range(start, end);
        }
        if self.cursor == 0 {
            return EditResult::Noop;
        }
        let start = previous_grapheme_boundary(&self.text, self.cursor);
        self.delete_range(start, self.cursor)
    }

    /// Delete: delete the selection or one grapheme forwards.
    pub(crate) fn delete_forward(&mut self) -> EditResult {
        if let Some((start, end)) = self.selection_range() {
            return self.delete_range(start, end);
        }
        if self.cursor >= self.text.len() {
            return EditResult::Noop;
        }
        let end = next_grapheme_boundary(&self.text, self.cursor);
        self.delete_range(self.cursor, end)
    }

    fn delete_range(&mut self, start: usize, end: usize) -> EditResult {
        if start == end {
            return EditResult::Noop;
        }
        let cursor_before = self.cursor;
        let selection_before = self.selection_anchor;
        let deleted = Zeroizing::new(self.text[start..end].to_owned());
        self.text.replace_range(start..end, "");
        self.cursor = snap_to_grapheme_boundary(&self.text, start);
        self.selection_anchor = None;
        self.goal_column = None;
        self.redo.clear();
        self.redo_bytes = 0;
        let entry = UndoEntry {
            start,
            deleted,
            inserted: Zeroizing::new(String::new()),
            cursor_before,
            cursor_after: self.cursor,
            selection_before,
            selection_after: None,
            coalescible: false,
        };
        self.undo_bytes = self.undo_bytes.saturating_add(entry.byte_len());
        self.undo.push_back(entry);
        self.enforce_undo_bounds();
        self.coalesce_insert = false;
        EditResult::Applied
    }

    fn enforce_undo_bounds(&mut self) {
        while self.undo.len() > UNDO_LIMIT
            || (self.undo_bytes > UNDO_BYTE_LIMIT && self.undo.len() > 1)
        {
            if let Some(entry) = self.undo.pop_front() {
                self.undo_bytes = self.undo_bytes.saturating_sub(entry.byte_len());
            }
        }
    }

    /// Undo the newest retained unit.
    pub(crate) fn undo(&mut self) -> bool {
        let Some(entry) = self.undo.pop_back() else {
            return false;
        };
        self.undo_bytes = self.undo_bytes.saturating_sub(entry.byte_len());
        let end = entry.start + entry.inserted.len();
        self.text.replace_range(entry.start..end, &entry.deleted);
        self.cursor = snap_to_grapheme_boundary(&self.text, entry.cursor_before);
        self.selection_anchor = entry.selection_before;
        self.goal_column = None;
        self.coalesce_insert = false;
        self.redo_bytes = self.redo_bytes.saturating_add(entry.byte_len());
        self.redo.push_back(entry);
        true
    }

    /// Redo the newest undone unit.
    pub(crate) fn redo(&mut self) -> bool {
        let Some(entry) = self.redo.pop_back() else {
            return false;
        };
        self.redo_bytes = self.redo_bytes.saturating_sub(entry.byte_len());
        let end = entry.start + entry.deleted.len();
        self.text.replace_range(entry.start..end, &entry.inserted);
        self.cursor = snap_to_grapheme_boundary(&self.text, entry.cursor_after);
        self.selection_anchor = entry.selection_after;
        self.goal_column = None;
        self.coalesce_insert = false;
        self.undo_bytes = self.undo_bytes.saturating_add(entry.byte_len());
        self.undo.push_back(entry);
        self.enforce_undo_bounds();
        true
    }

    fn move_to(&mut self, cursor: usize, extend_selection: bool, preserve_goal: bool) {
        if extend_selection {
            if self.selection_anchor.is_none() {
                self.selection_anchor = Some(self.cursor);
            }
        } else {
            self.selection_anchor = None;
        }
        self.cursor = snap_to_grapheme_boundary(&self.text, cursor);
        if !preserve_goal {
            self.goal_column = None;
        }
        self.coalesce_insert = false;
    }

    /// Move left by one grapheme. Without Shift, an existing selection first
    /// collapses to its left edge, matching conventional text-editor motion.
    pub(crate) fn move_left(&mut self, extend_selection: bool) {
        if !extend_selection && let Some((start, _)) = self.selection_range() {
            self.move_to(start, false, false);
            return;
        }
        let target = previous_grapheme_boundary(&self.text, self.cursor);
        self.move_to(target, extend_selection, false);
    }

    /// Move right by one grapheme. Without Shift, an existing selection first
    /// collapses to its right edge.
    pub(crate) fn move_right(&mut self, extend_selection: bool) {
        if !extend_selection && let Some((_, end)) = self.selection_range() {
            self.move_to(end, false, false);
            return;
        }
        let target = next_grapheme_boundary(&self.text, self.cursor);
        self.move_to(target, extend_selection, false);
    }

    fn line_index_and_bounds(&self) -> (usize, usize, usize) {
        let lines = logical_lines(&self.text);
        for (index, (start, end)) in lines.iter().enumerate() {
            // The newline byte itself (at offset `end` for non-final lines)
            // counts as the end position of its own line; the first position
            // after it is the next line's start.
            if self.cursor >= *start && self.cursor <= *end {
                return (index, *start, *end);
            }
        }
        let last = lines.len() - 1;
        (last, lines[last].0, lines[last].1)
    }

    /// Logical line and terminal-cell column for status display.
    pub(crate) fn logical_cursor_position(&self) -> (usize, usize) {
        let (line_index, start, _) = self.line_index_and_bounds();
        let column = text_display_width(&self.text[start..self.cursor.min(self.text.len())]);
        (line_index, column)
    }

    /// Move vertically while preserving the visual goal column across
    /// repeated Up/Down movement. When the render viewport width is known
    /// (the editor was rendered at least once) movement follows soft-wrapped
    /// visual rows — the primary strategy of this editor — so a long wrapped
    /// line is stepped through row by row instead of being skipped wholesale.
    /// Before the first render (width unknown) it falls back to logical
    /// lines, which coincide with visual rows for unwrapped content.
    pub(crate) fn move_vertical(&mut self, downward: bool, extend_selection: bool) {
        let width = self.wrap_width.get();
        if width == 0 {
            self.move_vertical_logical(downward, extend_selection);
            return;
        }
        let rows = compute_visual_rows(&self.text, width);
        let position = self.visual_position(&rows);
        let goal = self.goal_column.unwrap_or(position.column);
        self.goal_column = Some(goal);
        let target_index = if downward {
            (position.row + 1).min(rows.len().saturating_sub(1))
        } else {
            position.row.saturating_sub(1)
        };
        let Some(row) = rows.get(target_index) else {
            return;
        };
        let row_text = &self.text[row.start..row.end];
        let target = byte_for_visual_column(row_text, row.start, goal);
        self.move_to(target, extend_selection, true);
    }

    fn move_vertical_logical(&mut self, downward: bool, extend_selection: bool) {
        let (line_index, line_start, _) = self.line_index_and_bounds();
        let current_column = text_display_width(&self.text[line_start..self.cursor]);
        let goal = self.goal_column.unwrap_or(current_column);
        self.goal_column = Some(goal);
        let lines = logical_lines(&self.text);
        let target_index = if downward {
            (line_index + 1).min(lines.len() - 1)
        } else {
            line_index.saturating_sub(1)
        };
        let (target_start, target_end) = lines[target_index];
        let target =
            byte_for_visual_column(&self.text[target_start..target_end], target_start, goal);
        self.move_to(target, extend_selection, true);
    }

    /// Records the viewport width the render path is wrapping at. Called from
    /// the render path through interior mutability; carries no secret data.
    pub(crate) fn note_wrap_width(&self, width: u16) {
        self.wrap_width.set(width);
    }

    /// Move to the start of the current logical line.
    pub(crate) fn move_home(&mut self, extend_selection: bool) {
        let (_, start, _) = self.line_index_and_bounds();
        self.move_to(start, extend_selection, false);
    }

    /// Move to the end of the current logical line (before its newline byte).
    pub(crate) fn move_end(&mut self, extend_selection: bool) {
        let (_, _, end) = self.line_index_and_bounds();
        self.move_to(end, extend_selection, false);
    }

    /// Move to the start of the document.
    pub(crate) fn move_document_start(&mut self, extend_selection: bool) {
        self.move_to(0, extend_selection, false);
    }

    /// Move to the end of the document.
    pub(crate) fn move_document_end(&mut self, extend_selection: bool) {
        self.move_to(self.text.len(), extend_selection, false);
    }

    /// Move to the next Unicode word start, or document end.
    pub(crate) fn move_word_right(&mut self, extend_selection: bool) {
        let target = self
            .text
            .unicode_word_indices()
            .find(|(index, _)| *index > self.cursor)
            .map_or(self.text.len(), |(index, _)| index);
        self.move_to(target, extend_selection, false);
    }

    /// Move to the current/previous Unicode word start.
    pub(crate) fn move_word_left(&mut self, extend_selection: bool) {
        let target = self
            .text
            .unicode_word_indices()
            .rfind(|(index, _)| *index < self.cursor)
            .map_or(0, |(index, _)| index);
        self.move_to(target, extend_selection, false);
    }

    /// Cursor position in soft-wrapped visual coordinates within `rows`
    /// (computed with `compute_visual_rows` for the active width).
    pub(crate) fn visual_position(&self, rows: &[VisualRow]) -> VisualPosition {
        // A continuation-row start wins over the previous row's end at a wrap
        // boundary, so the cursor never lands one cell past the right edge.
        for (row_index, row) in rows.iter().enumerate() {
            if row.start == self.cursor && row.row_in_line > 0 {
                return VisualPosition {
                    row: row_index,
                    column: 0,
                };
            }
        }
        for (row_index, row) in rows.iter().enumerate() {
            if self.cursor >= row.start && self.cursor <= row.end {
                let column = text_display_width(&self.text[row.start..self.cursor]);
                return VisualPosition {
                    row: row_index,
                    column,
                };
            }
        }
        let row = rows.len().saturating_sub(1);
        VisualPosition { row, column: 0 }
    }

    /// Text for one visual row.
    pub(crate) fn row_text<'a>(&'a self, row: &VisualRow) -> &'a str {
        &self.text[row.start..row.end]
    }

    /// Adjust vertical scroll (interior-mutability presentation state) so the
    /// cursor stays inside a viewport of `height` rows for the given rows.
    pub(crate) fn ensure_cursor_visible(&self, rows: &[VisualRow], height: u16) {
        let height = usize::from(height.max(1));
        let position = self.visual_position(rows);
        let mut scroll = self.scroll_row.get();
        if position.row < scroll {
            scroll = position.row;
        } else if position.row >= scroll + height {
            scroll = position.row + 1 - height;
        }
        let max_scroll = rows.len().saturating_sub(height);
        self.scroll_row.set(scroll.min(max_scroll));
    }

    /// Current visual scroll row.
    pub(crate) fn scroll_row(&self) -> usize {
        self.scroll_row.get()
    }
}

fn byte_for_visual_column(line: &str, line_start: usize, goal_column: usize) -> usize {
    let mut column = 0usize;
    for (relative, grapheme) in line.grapheme_indices(true) {
        let width = grapheme_display_width(grapheme);
        if goal_column <= column + width / 2 {
            return line_start + relative;
        }
        column += width;
    }
    line_start + line.len()
}

#[cfg(test)]
mod tests {
    use super::{
        EditResult, NoteTextEditor, UNDO_LIMIT, compute_visual_rows, grapheme_display_width,
        sanitize_note_paste,
    };

    fn editor(text: &str) -> NoteTextEditor {
        NoteTextEditor::new(text.to_owned())
    }

    fn insert_text(editor: &mut NoteTextEditor, text: &str) {
        for character in text.chars() {
            assert_eq!(editor.insert_char(character), EditResult::Applied);
        }
    }

    #[test]
    fn grapheme_left_right_never_splits_emoji_or_combining_clusters() {
        let mut editor = editor("a👨‍👩‍👧‍👦e\u{0301}z");
        editor.move_document_start(false);
        editor.move_right(false);
        assert_eq!(editor.cursor_byte(), 1);
        editor.move_right(false);
        assert_eq!(editor.cursor_byte(), 1 + "👨‍👩‍👧‍👦".len());
        editor.move_right(false);
        assert_eq!(editor.cursor_byte(), 1 + "👨‍👩‍👧‍👦".len() + "e\u{0301}".len());
        editor.move_left(false);
        assert_eq!(editor.cursor_byte(), 1 + "👨‍👩‍👧‍👦".len());
    }

    #[test]
    fn insertion_and_deletion_work_mid_buffer() {
        let mut editor = editor("ac");
        editor.move_document_start(false);
        editor.move_right(false);
        insert_text(&mut editor, "b");
        assert_eq!(editor.content(), "abc");
        editor.backspace();
        assert_eq!(editor.content(), "ac");
        editor.delete_forward();
        assert_eq!(editor.content(), "a");
    }

    #[test]
    fn newline_editing_is_multiline() {
        let mut editor = editor("");
        insert_text(&mut editor, "one");
        editor.insert_newline();
        insert_text(&mut editor, "two");
        assert_eq!(editor.content(), "one\ntwo");
        editor.move_home(false);
        assert_eq!(editor.logical_cursor_position().0, 1);
        editor.move_vertical(false, false);
        assert_eq!(editor.logical_cursor_position().0, 0);
    }

    #[test]
    fn home_end_and_document_movement_are_line_aware() {
        let mut editor = editor("alpha\nbeta");
        editor.move_document_start(false);
        editor.move_end(false);
        assert_eq!(editor.cursor_byte(), 5);
        editor.move_home(false);
        assert_eq!(editor.cursor_byte(), 0);
        editor.move_document_end(false);
        assert_eq!(editor.cursor_byte(), "alpha\nbeta".len());
        editor.move_document_start(false);
        assert_eq!(editor.cursor_byte(), 0);
    }

    #[test]
    fn vertical_movement_preserves_goal_column() {
        let mut editor = editor("abcdef\nx\nabcdef");
        editor.move_document_start(false);
        for _ in 0..5 {
            editor.move_right(false);
        }
        editor.move_vertical(true, false);
        // The short middle line clamps to its end, but the goal column is remembered.
        assert_eq!(editor.logical_cursor_position().0, 1);
        assert_eq!(editor.logical_cursor_position().1, 1);
        editor.move_vertical(true, false);
        assert_eq!(editor.logical_cursor_position().0, 2);
        assert_eq!(editor.logical_cursor_position().1, 5);
    }

    #[test]
    fn vertical_movement_follows_visual_rows_when_width_known() {
        // One logical line of 12 cells wraps into 3 visual rows at width 4.
        let mut editor = editor("abcdefghijkl");
        editor.note_wrap_width(4);
        editor.move_document_start(false);
        editor.move_vertical(true, false);
        // Visual row 1 starts at byte 4, not at the next logical line.
        assert_eq!(editor.cursor_byte(), 4);
        editor.move_vertical(true, false);
        assert_eq!(editor.cursor_byte(), 8);
        editor.move_vertical(true, false);
        // Clamped at the last visual row; goal column 0 keeps the row start.
        assert_eq!(editor.cursor_byte(), 8);
        editor.move_vertical(false, false);
        assert_eq!(editor.cursor_byte(), 4);
    }

    #[test]
    fn vertical_movement_preserves_goal_column_across_wide_graphemes() {
        let mut editor = editor("ab\u{4e2d}d\nxy");
        editor.note_wrap_width(80);
        editor.move_document_start(false);
        // Goal column after 'a','b' is column 2; the wide grapheme occupies
        // columns 2-3, so column 2 maps onto the wide grapheme start.
        editor.move_right(false);
        editor.move_right(false);
        editor.move_vertical(true, false);
        assert_eq!(editor.logical_cursor_position().0, 1);
    }

    #[test]
    fn word_movement_uses_unicode_word_boundaries() {
        let mut editor = editor("alpha, beta gamma");
        editor.move_document_start(false);
        editor.move_word_right(false);
        let (_, first_column) = editor.logical_cursor_position();
        assert_eq!(first_column, 7);
        editor.move_word_right(false);
        let (_, second_column) = editor.logical_cursor_position();
        assert_eq!(second_column, 12);
        editor.move_word_left(false);
        let (_, back_column) = editor.logical_cursor_position();
        assert_eq!(back_column, 7);
    }

    #[test]
    fn shift_selection_replaces_and_deletes_range() {
        let mut editor = editor("abcdef");
        editor.move_document_start(false);
        for _ in 0..3 {
            editor.move_right(true);
        }
        assert_eq!(editor.selection_range(), Some((0, 3)));
        insert_text(&mut editor, "X");
        assert_eq!(editor.content(), "Xdef");
        assert_eq!(editor.selection_range(), None);

        editor.move_document_start(false);
        editor.move_right(true);
        editor.backspace();
        assert_eq!(editor.content(), "def");
    }

    #[test]
    fn non_shift_arrow_collapses_selection_first() {
        let mut editor = editor("abcdef");
        editor.move_document_start(false);
        for _ in 0..3 {
            editor.move_right(true);
        }
        editor.move_right(false);
        assert_eq!(editor.cursor_byte(), 3);
        editor.move_left(true);
        assert_eq!(editor.selection_range(), Some((2, 3)));
    }

    #[test]
    fn undo_redo_round_trips_edits() {
        let mut editor = editor("");
        insert_text(&mut editor, "abc");
        assert_eq!(editor.undo_len(), 1);
        editor.insert_newline();
        insert_text(&mut editor, "d");
        assert!(editor.undo());
        assert_eq!(editor.content(), "abc\n");
        assert!(editor.redo());
        assert_eq!(editor.content(), "abc\nd");
        while editor.undo() {}
        assert_eq!(editor.content(), "");
        assert!(!editor.has_unsaved_changes());
    }

    #[test]
    fn undo_stack_is_bounded() {
        let mut editor = editor("");
        for index in 0..(UNDO_LIMIT + 20) {
            editor.insert_paste(&format!("x{index}\n"));
        }
        assert!(editor.undo_len() <= UNDO_LIMIT);
    }

    #[test]
    fn paste_is_one_undo_unit_and_control_sanitized() {
        let mut editor = editor("");
        let sanitized = sanitize_note_paste("a\u{1b}\r\nb\u{7}\tc");
        assert_eq!(sanitized, "a\nb\tc");
        assert_eq!(editor.insert_paste(&sanitized), EditResult::Applied);
        assert_eq!(editor.content(), "a\nb\tc");
        assert_eq!(editor.undo_len(), 1);
        assert!(editor.undo());
        assert_eq!(editor.content(), "");
    }

    #[test]
    fn bound_rejects_oversized_edit_atomically() {
        let mut editor = editor(&"x".repeat(crate::modules::note::MAX_NOTE_BYTES));
        let before = editor.content().len();
        assert_eq!(editor.insert_char('y'), EditResult::ExceedsBound);
        assert_eq!(editor.content().len(), before);
    }

    #[test]
    fn wrapping_uses_grapheme_display_cells() {
        assert_eq!(grapheme_display_width("a"), 1);
        assert_eq!(grapheme_display_width("\u{4e2d}"), 2);
        assert_eq!(grapheme_display_width("👨‍👩‍👧‍👦"), 2);
        assert_eq!(grapheme_display_width("\t"), 4);
        let rows = compute_visual_rows("abde\nxy", 3);
        assert_eq!(rows.len(), 3);
        assert_eq!((rows[0].start, rows[0].end), (0, 3));
        assert_eq!(rows[1].line_index, 0);
        assert_eq!(rows[2].line_index, 1);
    }

    #[test]
    fn wrap_breaks_before_wide_grapheme_that_does_not_fit() {
        // Width 3: "a" (1 cell) + CJK (2 cells) fit exactly; the second wide
        // grapheme must move to a continuation row rather than split.
        let rows = compute_visual_rows("a\u{4e2d}\u{4e2d}", 3);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].end - rows[0].start, "a\u{4e2d}".len());
        assert_eq!(rows[1].row_in_line, 1);
        assert_eq!(rows[1].end - rows[1].start, "\u{4e2d}".len());
    }

    #[test]
    fn scrolling_follows_cursor_after_soft_wrap() {
        let mut editor = editor("abcdefghij\nsecond");
        let rows = compute_visual_rows(editor.content(), 4);
        editor.move_document_start(false);
        editor.ensure_cursor_visible(&rows, 2);
        assert_eq!(editor.scroll_row(), 0);
        editor.move_document_end(false);
        editor.ensure_cursor_visible(&rows, 2);
        let position = editor.visual_position(&rows);
        assert!(position.row >= editor.scroll_row());
        assert!(position.row < editor.scroll_row() + 2);
        assert!(editor.scroll_row() > 0);
    }

    #[test]
    fn unicode_backspace_deletes_whole_cluster() {
        let mut editor = editor("e\u{0301}👨‍👩‍👧‍👦");
        editor.backspace();
        assert_eq!(editor.content(), "e\u{0301}");
        editor.backspace();
        assert_eq!(editor.content(), "");
    }

    #[test]
    fn pasted_crlf_normalizes_to_lf() {
        assert_eq!(sanitize_note_paste("a\r\nb\rc"), "a\nb\nc");
    }

    #[test]
    fn selection_survives_undo_of_replacement() {
        let mut editor = editor("abcdef");
        editor.move_document_start(false);
        for _ in 0..3 {
            editor.move_right(true);
        }
        insert_text(&mut editor, "X");
        assert_eq!(editor.content(), "Xdef");
        assert!(editor.undo());
        assert_eq!(editor.content(), "abcdef");
        assert_eq!(editor.selection_range(), Some((0, 3)));
    }
}
