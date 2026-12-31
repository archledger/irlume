// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Zero-dependency single-line cursor-aware text input widget and cursor state.
//!
//! Supports char-boundary-safe editing, `Left`/`Right`/`Home`/`End`,
//! `Ctrl+Left`/`Ctrl+Right` word jumps, `Backspace`/`Delete`, `Ctrl+A`/`Ctrl+E`,
//! `Ctrl+W`/`Ctrl+U`, mouse click-to-place cursor, horizontal scrolling when
//! content exceeds the visible field width, control-character sanitization,
//! bracketed paste, and masked password display.

use ratatui::crossterm::event::{KeyCode, KeyModifiers};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use zeroize::Zeroize;

/// Default maximum byte length accepted by an inline text input.
pub(in crate::tui) const DEFAULT_MAX_BYTES: usize = 1024;

/// Cursor and horizontal scroll state for an editable UTF-8 `String`.
///
/// Kept separable from the backing `String` so existing TUI modal fields
/// (`self.input`, `self.more_actions`, `self.palette`) keep their exact data
/// types while gaining full cursor editing, horizontal scroll, and mouse click
/// placement.
///
/// Defaults to tracking the end of the string (`at_end = true`) so callers or
/// tests that populate a backing `String` directly start with the caret at the
/// end rather than at column 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) struct TextCursor {
    pos: usize,
    scroll_cols: usize,
    at_end: bool,
}

impl Default for TextCursor {
    fn default() -> Self {
        Self {
            pos: 0,
            scroll_cols: 0,
            at_end: true,
        }
    }
}

/// Outcome of handling one key event on a text field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum EditOutcome {
    /// Key was not a text-editing key (caller handles Enter, Esc, Up/Down, etc.).
    Unhandled,
    /// Cursor or scroll position changed, text content unchanged.
    Moved,
    /// Text content changed.
    Changed,
    /// Input could not accept another character because `max_bytes` was reached.
    LimitReached,
}

/// Rendered single-line window of a text field, ready for Ratatui output and
/// mouse click-to-place mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::tui) struct RenderedTextInput {
    /// Styled spans showing the visible slice and inline caret `▏`.
    pub line: Line<'static>,
    /// Leading display columns clipped off the left edge of the visible field.
    pub scroll_cols: usize,
    /// Caret column offset relative to the start of the visible field.
    pub caret_col: usize,
}

/// Display width in terminal cells for one Unicode scalar value using Ratatui's
/// own width calculation (zero extra crate dependencies).
fn char_display_width(ch: char) -> usize {
    let mut buf = [0u8; 4];
    let s: &str = ch.encode_utf8(&mut buf);
    Span::raw(s).width()
}

/// True when `ch` is unsafe to insert into a single-line terminal input:
/// C0/C1 control characters (including CR, LF, Tab, ESC), Unicode line and
/// paragraph separators, and invisible bidirectional override/isolate controls.
pub(in crate::tui) fn is_disallowed_input_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{2028}'
                | '\u{2029}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Clamp an arbitrary byte offset to a valid UTF-8 char boundary within `text`.
fn clamp_char_boundary(text: &str, pos: usize) -> usize {
    let mut clamped = pos.min(text.len());
    while clamped > 0 && !text.is_char_boundary(clamped) {
        clamped -= 1;
    }
    clamped
}

/// True for word characters used by `Ctrl+Left`, `Ctrl+Right`, and `Ctrl+W`.
fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_' || ch == '-'
}

/// Byte offset of the start of the previous word strictly before `pos`.
fn prev_word_boundary(text: &str, pos: usize) -> usize {
    let prefix = &text[..clamp_char_boundary(text, pos)];
    let mut iter = prefix.char_indices().rev().peekable();
    // Skip whitespace / separators immediately left of the cursor.
    while let Some(&(_, ch)) = iter.peek() {
        if is_word_char(ch) {
            break;
        }
        iter.next();
    }
    // Skip word characters back to the start of the word.
    let mut start = 0;
    for (idx, ch) in iter {
        if !is_word_char(ch) {
            start = idx + ch.len_utf8();
            break;
        }
    }
    start
}

/// Byte offset of the end of the next word strictly after `pos`.
fn next_word_boundary(text: &str, pos: usize) -> usize {
    let base = clamp_char_boundary(text, pos);
    let suffix = &text[base..];
    let mut iter = suffix.char_indices().peekable();
    // Skip non-word characters first, then consume the word.
    while let Some(&(_, ch)) = iter.peek() {
        if is_word_char(ch) {
            break;
        }
        iter.next();
    }
    for (idx, ch) in iter {
        if !is_word_char(ch) {
            return base + idx;
        }
    }
    text.len()
}

impl TextCursor {
    /// Cursor positioned at the end of `text`.
    pub(in crate::tui) fn end_of(text: &str) -> Self {
        Self {
            pos: text.len(),
            scroll_cols: 0,
            at_end: true,
        }
    }

    /// Resolve the valid UTF-8 byte offset within `text`.
    pub(in crate::tui) fn byte_pos(self, text: &str) -> usize {
        if self.at_end {
            text.len()
        } else {
            clamp_char_boundary(text, self.pos)
        }
    }

    /// Set the cursor to `byte_pos` (clamped to a char boundary).
    pub(in crate::tui) fn set_pos(&mut self, text: &str, byte_pos: usize) {
        let clamped = clamp_char_boundary(text, byte_pos);
        self.pos = clamped;
        self.at_end = clamped == text.len();
    }

    /// Reset to the end of `text` with horizontal scroll cleared.
    pub(in crate::tui) fn reset_end(&mut self, text: &str) {
        self.pos = text.len();
        self.scroll_cols = 0;
        self.at_end = true;
    }

    /// Handle one keyboard event against `text`, enforcing `max_bytes`.
    pub(in crate::tui) fn handle_key(
        &mut self,
        text: &mut String,
        code: KeyCode,
        modifiers: KeyModifiers,
        max_bytes: usize,
    ) -> EditOutcome {
        let ctrl = modifiers.contains(KeyModifiers::CONTROL);
        let alt = modifiers.contains(KeyModifiers::ALT);
        let pos = self.byte_pos(text);

        if ctrl && !alt {
            return match code {
                KeyCode::Left => {
                    let target = prev_word_boundary(text, pos);
                    self.set_pos(text, target);
                    EditOutcome::Moved
                }
                KeyCode::Right => {
                    let target = next_word_boundary(text, pos);
                    self.set_pos(text, target);
                    EditOutcome::Moved
                }
                KeyCode::Char('a' | 'A') => {
                    self.set_pos(text, 0);
                    EditOutcome::Moved
                }
                KeyCode::Char('e' | 'E') => {
                    self.set_pos(text, text.len());
                    EditOutcome::Moved
                }
                KeyCode::Char('w' | 'W') => {
                    if pos == 0 {
                        return EditOutcome::Moved;
                    }
                    let start = prev_word_boundary(text, pos);
                    text.drain(start..pos);
                    self.set_pos(text, start);
                    EditOutcome::Changed
                }
                KeyCode::Char('u' | 'U') => {
                    if pos == 0 {
                        return EditOutcome::Moved;
                    }
                    text.drain(..pos);
                    self.set_pos(text, 0);
                    EditOutcome::Changed
                }
                KeyCode::Backspace => {
                    if pos == 0 {
                        return EditOutcome::Moved;
                    }
                    let start = prev_word_boundary(text, pos);
                    text.drain(start..pos);
                    self.set_pos(text, start);
                    EditOutcome::Changed
                }
                _ => EditOutcome::Unhandled,
            };
        }

        if alt {
            return EditOutcome::Unhandled;
        }

        match code {
            KeyCode::Left => {
                if let Some((prev, _)) = text[..pos].char_indices().next_back() {
                    self.set_pos(text, prev);
                } else {
                    self.set_pos(text, 0);
                }
                EditOutcome::Moved
            }
            KeyCode::Right => {
                if let Some(ch) = text[pos..].chars().next() {
                    self.set_pos(text, pos + ch.len_utf8());
                } else {
                    self.set_pos(text, text.len());
                }
                EditOutcome::Moved
            }
            KeyCode::Home => {
                self.set_pos(text, 0);
                EditOutcome::Moved
            }
            KeyCode::End => {
                self.set_pos(text, text.len());
                EditOutcome::Moved
            }
            KeyCode::Backspace => {
                if let Some((prev, _)) = text[..pos].char_indices().next_back() {
                    text.drain(prev..pos);
                    self.set_pos(text, prev);
                    EditOutcome::Changed
                } else {
                    EditOutcome::Moved
                }
            }
            KeyCode::Delete => {
                if let Some(ch) = text[pos..].chars().next() {
                    text.drain(pos..pos + ch.len_utf8());
                    self.set_pos(text, pos);
                    EditOutcome::Changed
                } else {
                    EditOutcome::Moved
                }
            }
            KeyCode::Char(ch) => {
                if is_disallowed_input_char(ch) {
                    return EditOutcome::Unhandled;
                }
                if text.len().saturating_add(ch.len_utf8()) > max_bytes {
                    return EditOutcome::LimitReached;
                }
                text.insert(pos, ch);
                self.set_pos(text, pos + ch.len_utf8());
                EditOutcome::Changed
            }
            _ => EditOutcome::Unhandled,
        }
    }

    /// Insert bracketed-pasted text at the cursor, stripping control and
    /// bidirectional-override characters and respecting `max_bytes`.
    pub(in crate::tui) fn paste(
        &mut self,
        text: &mut String,
        pasted: &str,
        max_bytes: usize,
    ) -> bool {
        let mut pos = self.byte_pos(text);
        let mut inserted = false;
        let mut buf = String::new();
        let mut remaining = max_bytes.saturating_sub(text.len());
        for ch in pasted.chars() {
            if is_disallowed_input_char(ch) {
                continue;
            }
            let len = ch.len_utf8();
            if len > remaining {
                break;
            }
            buf.push(ch);
            remaining -= len;
        }
        if !buf.is_empty() {
            text.insert_str(pos, &buf);
            pos += buf.len();
            self.set_pos(text, pos);
            inserted = true;
        }
        buf.zeroize();
        inserted
    }

    /// Place the cursor from a mouse click at `rel_col` columns inside the
    /// rendered field, given the `scroll_cols` used to render that frame.
    /// Accounts for the 1-cell `▏` caret rendered at the current cursor column.
    #[cfg(test)]
    pub(in crate::tui) fn click_to_place(
        &mut self,
        text: &str,
        masked: bool,
        scroll_cols: usize,
        rel_col: usize,
    ) {
        let caret_abs_col: usize = text[..self.byte_pos(text)]
            .chars()
            .map(|ch| if masked { 1 } else { char_display_width(ch) })
            .sum();
        let caret_view_col = caret_abs_col.saturating_sub(scroll_cols);
        self.click_to_place_with_caret(text, masked, scroll_cols, Some(caret_view_col), rel_col);
    }

    /// Place the cursor from a mouse click at `rel_col` columns inside the
    /// rendered field, using the exact `painted_caret_col` drawn on that frame
    /// (`None` when the frame painted no caret, e.g. a committed or idle filter bar).
    pub(in crate::tui) fn click_to_place_with_caret(
        &mut self,
        text: &str,
        masked: bool,
        scroll_cols: usize,
        painted_caret_col: Option<usize>,
        rel_col: usize,
    ) {
        let adjusted_rel = match painted_caret_col {
            Some(caret_view_col) if rel_col > caret_view_col => rel_col.saturating_sub(1),
            _ => rel_col,
        };
        let target_col = scroll_cols.saturating_add(adjusted_rel);
        let mut col = 0usize;
        let mut chosen = text.len();
        for (idx, ch) in text.char_indices() {
            let w = if masked { 1 } else { char_display_width(ch) };
            // Clicking the left half of a character places the caret before it;
            // clicking past its midpoint places it after.
            if target_col <= col.saturating_add(w / 2) {
                chosen = idx;
                break;
            }
            col = col.saturating_add(w);
        }
        self.set_pos(text, chosen);
        self.scroll_cols = scroll_cols;
    }

    /// Render `text` into a single horizontal-scrolling line fitting inside
    /// `visible_width` cells, including the `▏` caret.
    ///
    /// Updates `self.scroll_cols` so the caret always stays inside the viewport.
    pub(in crate::tui) fn render_line(
        &mut self,
        text: &str,
        masked: bool,
        visible_width: usize,
        text_style: Style,
        caret_style: Style,
    ) -> RenderedTextInput {
        let pos = self.byte_pos(text);
        let effective_w = visible_width.max(1);

        // Compute display column of the caret and build per-char display cells.
        let mut display_chars: Vec<(char, usize, bool)> = Vec::new();
        let mut caret_abs_col = 0usize;
        let mut total_cols = 0usize;
        for (idx, ch) in text.char_indices() {
            let shown = if masked { '•' } else { ch };
            let w = if masked { 1 } else { char_display_width(shown) };
            let before_caret = idx < pos;
            if before_caret {
                caret_abs_col = caret_abs_col.saturating_add(w);
            }
            total_cols = total_cols.saturating_add(w);
            display_chars.push((shown, w, before_caret));
        }

        // Reserve 1 column for the caret glyph `▏` so the caret is always visible.
        let max_caret_window = effective_w.saturating_sub(1);
        let mut scroll = self.scroll_cols;
        if caret_abs_col < scroll {
            scroll = caret_abs_col;
        } else if caret_abs_col > scroll.saturating_add(max_caret_window) {
            scroll = caret_abs_col.saturating_sub(max_caret_window);
        }
        // Pull scroll back when text shrinks so the field does not look empty.
        let max_scroll = total_cols.saturating_sub(max_caret_window);
        scroll = scroll.min(max_scroll);
        self.scroll_cols = scroll;

        let mut before = String::new();
        let mut after = String::new();
        let mut col = 0usize;
        let mut emitted = 0usize;
        let mut caret_emitted = false;
        let mut caret_col = 0usize;

        for (shown, w, before_caret) in display_chars {
            if !before_caret && !caret_emitted {
                caret_col = emitted;
                emitted = emitted.saturating_add(1);
                caret_emitted = true;
            }
            let char_end = col.saturating_add(w);
            if char_end <= scroll {
                col = char_end;
                continue;
            }
            if col < scroll {
                // Wide character partially clipped by the left scroll edge:
                // emit a single filler space so alignment stays exact.
                if emitted < effective_w {
                    if before_caret {
                        before.push(' ');
                    } else {
                        after.push(' ');
                    }
                    emitted = emitted.saturating_add(1);
                }
                col = char_end;
                continue;
            }
            let budget = if caret_emitted {
                effective_w
            } else {
                effective_w.saturating_sub(1)
            };
            if emitted.saturating_add(w) > budget {
                break;
            }
            if before_caret {
                before.push(shown);
            } else {
                after.push(shown);
            }
            emitted = emitted.saturating_add(w);
            col = char_end;
        }
        if !caret_emitted {
            caret_col = emitted;
        }

        let mut spans = Vec::with_capacity(3);
        if !before.is_empty() {
            spans.push(Span::styled(before, text_style));
        }
        spans.push(Span::styled("▏", caret_style.add_modifier(Modifier::BOLD)));
        if !after.is_empty() {
            spans.push(Span::styled(after, text_style));
        }

        RenderedTextInput {
            line: Line::from(spans),
            scroll_cols: scroll,
            caret_col,
        }
    }
}

/// Self-contained inline text input widget owning both its buffer and cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::tui) struct TextInput {
    value: String,
    cursor: TextCursor,
    max_bytes: usize,
    masked: bool,
}

impl Default for TextInput {
    fn default() -> Self {
        Self::new()
    }
}

impl TextInput {
    /// Empty unmasked text input with [`DEFAULT_MAX_BYTES`] capacity.
    pub(in crate::tui) fn new() -> Self {
        Self {
            value: String::new(),
            cursor: TextCursor::default(),
            max_bytes: DEFAULT_MAX_BYTES,
            masked: false,
        }
    }

    /// Construct with initial text and cursor placed at the end.
    #[cfg(test)]
    pub(in crate::tui) fn with_value(value: impl Into<String>) -> Self {
        let value = value.into();
        let cursor = TextCursor::end_of(&value);
        Self {
            value,
            cursor,
            max_bytes: DEFAULT_MAX_BYTES,
            masked: false,
        }
    }

    /// Current text slice.
    pub(in crate::tui) fn value(&self) -> &str {
        &self.value
    }

    /// True when the input buffer is empty.
    pub(in crate::tui) fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    /// Current cursor byte offset.
    #[cfg(test)]
    pub(in crate::tui) fn cursor_pos(&self) -> usize {
        self.cursor.byte_pos(&self.value)
    }

    /// Clear text (zeroizing memory) and reset cursor.
    pub(in crate::tui) fn clear(&mut self) {
        self.value.zeroize();
        self.cursor.reset_end(&self.value);
    }

    /// Handle one keyboard event.
    pub(in crate::tui) fn handle_key(
        &mut self,
        code: KeyCode,
        modifiers: KeyModifiers,
    ) -> EditOutcome {
        self.cursor
            .handle_key(&mut self.value, code, modifiers, self.max_bytes)
    }

    /// Insert bracketed-pasted text at the cursor.
    pub(in crate::tui) fn paste(&mut self, pasted: &str) -> bool {
        self.cursor.paste(&mut self.value, pasted, self.max_bytes)
    }

    /// Place cursor from a mouse click relative to the input field's left edge.
    #[cfg(test)]
    pub(in crate::tui) fn click_to_place(&mut self, scroll_cols: usize, rel_col: usize) {
        self.cursor
            .click_to_place(&self.value, self.masked, scroll_cols, rel_col);
    }

    /// Place cursor from a mouse click using whether the frame actually painted a caret.
    pub(in crate::tui) fn click_to_place_with_caret(
        &mut self,
        scroll_cols: usize,
        painted_caret_col: Option<usize>,
        rel_col: usize,
    ) {
        self.cursor.click_to_place_with_caret(
            &self.value,
            self.masked,
            scroll_cols,
            painted_caret_col,
            rel_col,
        );
    }

    /// Render the visible horizontal-scrolling line for `visible_width` columns
    /// using an external `Cell<usize>` for scroll tracking during `&self` draw.
    pub(in crate::tui) fn render_line_with_scroll_cell(
        &self,
        scroll_cell: &std::cell::Cell<usize>,
        visible_width: usize,
        text_style: Style,
        caret_style: Style,
    ) -> RenderedTextInput {
        let mut cursor = self.cursor;
        cursor.scroll_cols = scroll_cell.get();
        let rendered = cursor.render_line(
            &self.value,
            self.masked,
            visible_width,
            text_style,
            caret_style,
        );
        scroll_cell.set(rendered.scroll_cols);
        rendered
    }

    /// Render the visible horizontal-scrolling line for `visible_width` columns.
    #[cfg(test)]
    pub(in crate::tui) fn render_line(
        &mut self,
        visible_width: usize,
        text_style: Style,
        caret_style: Style,
    ) -> RenderedTextInput {
        self.cursor.render_line(
            &self.value,
            self.masked,
            visible_width,
            text_style,
            caret_style,
        )
    }
}
