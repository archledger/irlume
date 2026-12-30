// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Shared scrollable 2-column hanging-indent master-detail inspector pane.
//!
//! Renders structured key/value pairs without ragged column-0 wraps, 6-segment
//! visual pose-coverage heatbars, per-camera latency sparklines, and clickable
//! action rows inside wide split viewports (`>= 110..120` columns). Supports
//! mouse-wheel scrolling, keyboard scrolling, and a draggable vertical
//! scrollbar whenever content exceeds the pane height.

use super::super::*;
use ratatui::widgets::{Scrollbar, ScrollbarOrientation, ScrollbarState, Sparkline};

/// One semantic item inside an `InspectorPane`.
pub(in crate::tui) enum InspectorItem {
    /// Bold accent section header.
    Section(String),
    /// Two-column hanging-indent key/value row. Value wraps cleanly under the
    /// value column rather than wrapping back to column 0.
    Kv {
        label: String,
        value: String,
        value_style: Style,
    },
    /// 6-segment visual pose-coverage heatbar (`Yaw  ░▒██▓░  4/6`).
    Heatbar { label: String, bins: [usize; 6] },
    /// Per-camera latency sparkline backed by `ratatui::widgets::Sparkline`.
    Sparkline {
        label: String,
        samples: Vec<u64>,
        summary: String,
    },
    /// Wrapped prose line with hanging indent, optional clickable action key,
    /// and optional `required` marker for completeness tracking.
    Text {
        line: Line<'static>,
        indent: usize,
        action: Option<KeyCode>,
        required: bool,
    },
    /// Interactive tactile button inside the inspector (e.g. `[y] Copy Command`).
    Button {
        key: &'static str,
        label: String,
        variant: widgets::ButtonVariant,
        click: Click,
    },
    /// Single empty separator row.
    Blank,
}

/// Flattened single-row visual entry produced during inspector layout.
enum FlattenedRow {
    Text {
        line: Line<'static>,
        action: Option<KeyCode>,
        item_index: usize,
    },
    Button {
        key: &'static str,
        label: String,
        variant: widgets::ButtonVariant,
        click: Click,
        item_index: usize,
    },
    Sparkline {
        samples: Vec<u64>,
        style: Style,
    },
}

/// Configuration for rendering an `InspectorPane`.
pub(in crate::tui) struct InspectorSpec {
    pub items: Vec<InspectorItem>,
    pub label_width: usize,
    pub show_overflow_ellipsis: bool,
}

impl InspectorSpec {
    pub(in crate::tui) fn new(items: Vec<InspectorItem>) -> Self {
        Self {
            items,
            label_width: 11,
            show_overflow_ellipsis: true,
        }
    }

    pub(in crate::tui) fn with_label_width(mut self, width: usize) -> Self {
        self.label_width = width;
        self
    }
}

/// Render a 6-segment visual pose-coverage heatbar (`░▒██▓░  4/6`) that stays
/// crisp in color mode, `--high-contrast`, and `NO_COLOR=1`.
pub(in crate::tui) fn pose_heatbar_spans(bins: &[usize; 6]) -> Vec<Span<'static>> {
    let theme = th();
    let max_bin = bins.iter().copied().max().unwrap_or(0);
    let covered = bins.iter().filter(|&&c| c > 0).count();
    let mut spans = Vec::with_capacity(8);
    for &count in bins {
        let (glyph, color) = if count == 0 {
            ("░", theme.muted)
        } else if count == max_bin {
            ("█", theme.ok)
        } else if count * 2 <= max_bin {
            ("▒", theme.warn)
        } else {
            ("▓", theme.accent)
        };
        let style = if theme.depth == theme::ColorDepth::Monochrome {
            Style::default()
        } else {
            Style::new().fg(color)
        };
        spans.push(Span::styled(glyph, style));
    }
    let ratio_style = if covered >= 4 {
        Style::new().fg(theme.ok)
    } else if covered >= 2 {
        Style::new().fg(theme.warn)
    } else {
        theme.muted_style()
    };
    spans.push(Span::styled(format!("  {covered}/6"), ratio_style));
    spans
}

/// Build a complete indented pose-coverage heatbar line (`  Yaw    ░▒██▓░  4/6`).
pub(in crate::tui) fn pose_heatbar_line(
    label: &str,
    label_width: usize,
    bins: &[usize; 6],
) -> Line<'static> {
    let theme = th();
    let mut spans = vec![Span::styled(
        format!("  {label:<label_width$} "),
        theme.muted_style(),
    )];
    spans.extend(pose_heatbar_spans(bins));
    Line::from(spans)
}

/// Word-wrap `text` into chunks fitting within `max_width` terminal columns,
/// breaking overly long tokens safely without dropping characters.
fn wrap_words(text: &str, max_width: usize) -> Vec<String> {
    let max_w = max_width.max(1);
    let mut out = Vec::new();
    for raw_line in text.split('\n') {
        let mut cur = String::new();
        let mut cur_w = 0usize;
        for word in raw_line.split_whitespace() {
            let ww = Line::raw(word).width();
            if cur.is_empty() {
                if ww <= max_w {
                    cur.push_str(word);
                    cur_w = ww;
                } else {
                    for chunk in split_long_word(word, max_w) {
                        out.push(chunk);
                    }
                }
            } else if cur_w + 1 + ww <= max_w {
                cur.push(' ');
                cur.push_str(word);
                cur_w += 1 + ww;
            } else {
                out.push(std::mem::take(&mut cur));
                if ww <= max_w {
                    cur.push_str(word);
                    cur_w = ww;
                } else {
                    cur_w = 0;
                    for chunk in split_long_word(word, max_w) {
                        out.push(chunk);
                    }
                }
            }
        }
        if !cur.is_empty() || raw_line.trim().is_empty() {
            out.push(cur);
        }
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

fn split_long_word(word: &str, max_w: usize) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut buf = String::new();
    let mut w = 0usize;
    for ch in word.chars() {
        let mut s = [0u8; 4];
        let cw = Span::raw(&*ch.encode_utf8(&mut s)).width().max(1);
        if !buf.is_empty() && w + cw > max_w {
            chunks.push(std::mem::take(&mut buf));
            w = 0;
        }
        buf.push(ch);
        w += cw;
    }
    if !buf.is_empty() {
        chunks.push(buf);
    }
    chunks
}

/// Format a two-column hanging-indent KV item into wrapped display lines.
pub(in crate::tui) fn format_kv_hanging(
    label: &str,
    value: &str,
    label_width: usize,
    total_width: usize,
    label_style: Style,
    value_style: Style,
) -> Vec<Line<'static>> {
    if total_width == 0 {
        return Vec::new();
    }
    let indent = 2usize;
    let gap = 2usize;
    let effective_label_w = label_width.max(label.chars().count().min(14));
    // Fall back to stacked label + indented value only on very tight panes.
    if total_width < indent + effective_label_w + gap + 8 {
        let mut out = vec![Line::from(Span::styled(
            format!("  {}", fit_columns(label, total_width.saturating_sub(2))),
            label_style,
        ))];
        let val_w = total_width.saturating_sub(4).max(1);
        for chunk in wrap_words(value, val_w) {
            out.push(Line::from(vec![
                Span::raw("    "),
                Span::styled(chunk, value_style),
            ]));
        }
        return out;
    }

    let label_col = format!(
        "{:<width$}",
        fit_columns(label, effective_label_w),
        width = effective_label_w
    );
    let prefix_w = indent + effective_label_w + gap;
    let val_w = total_width.saturating_sub(prefix_w).max(1);
    let wrapped = wrap_words(value, val_w);
    let pad = " ".repeat(prefix_w);
    let mut lines = Vec::with_capacity(wrapped.len().max(1));
    for (idx, chunk) in wrapped.into_iter().enumerate() {
        if idx == 0 {
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(label_col.clone(), label_style),
                Span::raw("  "),
                Span::styled(chunk, value_style),
            ]));
        } else {
            lines.push(Line::from(vec![
                Span::raw(pad.clone()),
                Span::styled(chunk, value_style),
            ]));
        }
    }
    lines
}

/// Word-wrap a multi-span styled `Line` while preserving each span's exact
/// style and applying a hanging indent on wrapped continuation rows.
pub(in crate::tui) fn wrap_styled_line(
    line: &Line<'static>,
    indent: usize,
    width: usize,
) -> Vec<Line<'static>> {
    let safe_w = width.max(1);
    if line.width() <= safe_w {
        return vec![line.clone()];
    }
    let lead = " ".repeat(indent);
    let cont_w = safe_w.saturating_sub(indent).max(1);

    let mut tokens: Vec<(String, Style, bool)> = Vec::new();
    let mut seen_non_ws = false;
    for span in &line.spans {
        let style = line.style.patch(span.style);
        let mut cur = String::new();
        let mut cur_ws: Option<bool> = None;
        for ch in span.content.chars() {
            let is_ws = ch.is_whitespace();
            if !seen_non_ws && is_ws {
                continue;
            }
            seen_non_ws = true;
            if cur_ws != Some(is_ws) {
                if !cur.is_empty() {
                    tokens.push((std::mem::take(&mut cur), style, cur_ws.unwrap_or(false)));
                }
                cur_ws = Some(is_ws);
            }
            cur.push(ch);
        }
        if !cur.is_empty() {
            tokens.push((cur, style, cur_ws.unwrap_or(false)));
        }
    }
    if tokens.is_empty() {
        return vec![Line::raw(lead)];
    }

    let mut out: Vec<Line<'static>> = Vec::new();
    let mut cur_spans: Vec<Span<'static>> = vec![Span::raw(lead.clone())];
    let mut cur_w: usize = 0;

    let flush_row =
        |out: &mut Vec<Line<'static>>, cur_spans: &mut Vec<Span<'static>>, cur_w: &mut usize| {
            while cur_spans.len() > 1
                && cur_spans
                    .last()
                    .is_some_and(|s| s.content.chars().all(char::is_whitespace))
            {
                cur_spans.pop();
            }
            if *cur_w > 0 {
                out.push(Line::from(std::mem::take(cur_spans)));
                cur_spans.push(Span::raw(lead.clone()));
                *cur_w = 0;
            }
        };

    for (tok, style, is_ws) in tokens {
        if is_ws {
            if cur_w == 0 {
                continue;
            }
            let space_w = Span::raw(&tok).width();
            if cur_w + space_w <= cont_w {
                cur_spans.push(Span::styled(tok, style));
                cur_w += space_w;
            } else {
                flush_row(&mut out, &mut cur_spans, &mut cur_w);
            }
            continue;
        }
        let tok_w = Span::raw(&tok).width();
        if cur_w + tok_w <= cont_w {
            cur_spans.push(Span::styled(tok, style));
            cur_w += tok_w;
            continue;
        }
        if cur_w > 0 && tok_w <= cont_w {
            flush_row(&mut out, &mut cur_spans, &mut cur_w);
            cur_spans.push(Span::styled(tok, style));
            cur_w += tok_w;
            continue;
        }
        if cur_w > 0 {
            flush_row(&mut out, &mut cur_spans, &mut cur_w);
        }
        let mut piece = String::new();
        let mut piece_w = 0usize;
        for ch in tok.chars() {
            let mut s = [0u8; 4];
            let cw = Span::raw(&*ch.encode_utf8(&mut s)).width();
            if piece_w + cw > cont_w && !piece.is_empty() {
                cur_spans.push(Span::styled(std::mem::take(&mut piece), style));
                cur_w += piece_w;
                flush_row(&mut out, &mut cur_spans, &mut cur_w);
                piece_w = 0;
            }
            piece.push(ch);
            piece_w += cw;
        }
        if !piece.is_empty() {
            cur_spans.push(Span::styled(piece, style));
            cur_w += piece_w;
        }
    }
    if cur_w > 0 || out.is_empty() {
        flush_row(&mut out, &mut cur_spans, &mut cur_w);
    }
    out
}

fn flatten_items(items: &[InspectorItem], label_width: usize, width: usize) -> Vec<FlattenedRow> {
    let theme = th();
    let label_style = theme.muted_style();
    let mut rows = Vec::new();
    let safe_w = width.max(1);

    for (item_index, item) in items.iter().enumerate() {
        match item {
            InspectorItem::Section(title) => {
                rows.push(FlattenedRow::Text {
                    line: clip_line(section(title), safe_w),
                    action: None,
                    item_index,
                });
            }
            InspectorItem::Kv {
                label,
                value,
                value_style,
            } => {
                for line in
                    format_kv_hanging(label, value, label_width, safe_w, label_style, *value_style)
                {
                    rows.push(FlattenedRow::Text {
                        line,
                        action: None,
                        item_index,
                    });
                }
            }
            InspectorItem::Heatbar { label, bins } => {
                let effective_label_w = label_width.max(label.chars().count().min(10));
                rows.push(FlattenedRow::Text {
                    line: clip_line(pose_heatbar_line(label, effective_label_w, bins), safe_w),
                    action: None,
                    item_index,
                });
            }
            InspectorItem::Sparkline {
                label,
                samples,
                summary,
            } => {
                let header = format_kv_hanging(
                    label,
                    summary,
                    label_width,
                    safe_w,
                    label_style,
                    Style::new().fg(theme.accent),
                );
                for line in header {
                    rows.push(FlattenedRow::Text {
                        line,
                        action: None,
                        item_index,
                    });
                }
                if !samples.is_empty() {
                    let spark_style = if theme.depth == theme::ColorDepth::Monochrome {
                        Style::default()
                    } else {
                        Style::new().fg(theme.accent)
                    };
                    rows.push(FlattenedRow::Sparkline {
                        samples: samples.clone(),
                        style: spark_style,
                    });
                }
            }
            InspectorItem::Text {
                line,
                indent,
                action,
                ..
            } => {
                for wrapped in wrap_styled_line(line, *indent, safe_w) {
                    rows.push(FlattenedRow::Text {
                        line: wrapped,
                        action: *action,
                        item_index,
                    });
                }
            }
            InspectorItem::Button {
                key,
                label,
                variant,
                click,
            } => {
                rows.push(FlattenedRow::Button {
                    key,
                    label: label.clone(),
                    variant: *variant,
                    click: *click,
                    item_index,
                });
            }
            InspectorItem::Blank => {
                rows.push(FlattenedRow::Text {
                    line: Line::raw(""),
                    action: None,
                    item_index,
                });
            }
        }
    }
    rows
}

impl App {
    /// Draw a scrollable right-hand master-detail `InspectorPane` behind a
    /// live-draggable vertical split divider.
    ///
    /// Returns `true` when every action item and every `required` item in
    /// `spec.items` was drawn completely within the visible slice (matching
    /// ADR-0030's cut-row invariant for Diagnostics).
    pub(in crate::tui) fn draw_inspector_pane(
        &self,
        f: &mut Frame,
        area: Rect,
        spec: InspectorSpec,
    ) -> bool {
        let block = Block::new()
            .borders(ratatui::widgets::Borders::LEFT)
            .border_style(self.split_divider_style(area));
        let inner = block.inner(area);
        f.render_widget(block, area);
        self.inspector_pane_rect.set((self.screen, area));
        if inner.width == 0 || inner.height == 0 {
            self.inspector_view.set((self.screen, area, 0, 0));
            return false;
        }

        // First layout at full inner width; if overflowing and wide enough for a
        // 1-column blank gutter + 1-column scrollbar, re-layout 2 columns
        // narrower so text never touches the scrollbar thumb.
        let mut rows = flatten_items(&spec.items, spec.label_width, usize::from(inner.width));
        let needs_scroll = rows.len() > usize::from(inner.height);
        let has_bar = needs_scroll && inner.width >= 5;
        let text_w = if has_bar {
            inner.width.saturating_sub(2)
        } else {
            inner.width
        };
        if has_bar {
            rows = flatten_items(&spec.items, spec.label_width, usize::from(text_w));
        }

        let total_rows = rows.len();
        let view_h = usize::from(inner.height);
        let max_scroll = total_rows.saturating_sub(view_h).min(usize::from(u16::MAX)) as u16;
        let scroll = self.inspector_scroll.min(max_scroll);
        self.inspector_view
            .set((self.screen, area, scroll, max_scroll));

        let more_below = usize::from(scroll) + view_h < total_rows;
        let visible_h = if more_below && spec.show_overflow_ellipsis && inner.height > 1 {
            let room = inner.height.saturating_sub(1);
            f.render_widget(
                Paragraph::new(Span::styled("  …", th().muted_style())),
                Rect::new(inner.x, inner.y.saturating_add(room), text_w, 1),
            );
            room
        } else {
            inner.height
        };

        // Track item completeness so multi-line wrapped action/required items
        // only activate or count as complete when EVERY row of that item fits
        // in the visible slice.
        let mut total_per_item = vec![0usize; spec.items.len()];
        let mut drawn_per_item = vec![0usize; spec.items.len()];
        for row in &rows {
            if let FlattenedRow::Text { item_index, .. } | FlattenedRow::Button { item_index, .. } =
                row
            {
                if let Some(slot) = total_per_item.get_mut(*item_index) {
                    *slot += 1;
                }
            }
        }
        let start = usize::from(scroll);
        let end = (start + usize::from(visible_h)).min(total_rows);
        for row in &rows[start..end] {
            if let FlattenedRow::Text { item_index, .. } | FlattenedRow::Button { item_index, .. } =
                row
            {
                if let Some(slot) = drawn_per_item.get_mut(*item_index) {
                    *slot += 1;
                }
            }
        }

        let focused_key = self
            .focused_action()
            .and_then(|(key, _)| footer_keycode(key));
        let overlay_open = self.any_overlay_open();

        // Compute merged hit rect per multi-line action item so a wrapped
        // action registers ONE clickable target instead of one per line.
        let mut action_spans: Vec<(usize, KeyCode, u16, u16)> = Vec::new();
        for (offset, row) in rows[start..end].iter().enumerate() {
            let y = inner.y.saturating_add(offset as u16);
            if let FlattenedRow::Text {
                action: Some(key),
                item_index,
                ..
            } = row
            {
                let is_whole = drawn_per_item.get(*item_index) == total_per_item.get(*item_index);
                if is_whole {
                    if let Some(last) = action_spans.last_mut().filter(|e| e.0 == *item_index) {
                        last.3 = last.3.saturating_add(1);
                    } else {
                        action_spans.push((*item_index, *key, y, 1));
                    }
                }
            }
        }
        for (_, key, y, h) in &action_spans {
            self.hit(Rect::new(inner.x, *y, text_w, *h), Click::Key(*key));
        }

        for (offset, row) in rows[start..end].iter().enumerate() {
            let y = inner.y.saturating_add(offset as u16);
            let rect = Rect::new(inner.x, y, text_w, 1);
            match row {
                FlattenedRow::Text {
                    line,
                    action,
                    item_index,
                } => {
                    let action_rect = action_spans
                        .iter()
                        .find(|(idx, _, _, _)| idx == item_index)
                        .map(|(_, _, ay, ah)| Rect::new(inner.x, *ay, text_w, *ah));
                    let styled = if action.is_some() && *action == focused_key {
                        line.clone().style(selected_style())
                    } else if action_rect.is_some_and(|r| !overlay_open && self.is_hovered(r)) {
                        line.clone().style(hover_style())
                    } else {
                        line.clone()
                    };
                    f.render_widget(Paragraph::new(styled), rect);
                }
                FlattenedRow::Button {
                    key,
                    label,
                    variant,
                    click,
                    ..
                } => {
                    let btn_x = inner.x.saturating_add(2);
                    let avail_w = text_w.saturating_sub(2);
                    if avail_w > 0 {
                        let btn = if key.is_empty() {
                            widgets::ActionButton::custom(label.clone(), *variant, *click)
                        } else {
                            widgets::ActionButton::keyed(key, label.clone(), *variant, *click)
                        };
                        let (_, raw_w) = widgets::action_bar::button_spans(
                            &btn,
                            false,
                            false,
                            usize::from(avail_w),
                        );
                        let hit_w = u16::try_from(raw_w).unwrap_or(u16::MAX).min(avail_w);
                        let btn_rect = Rect::new(btn_x, y, hit_w, 1);
                        let hovered =
                            !overlay_open && !btn_rect.is_empty() && self.is_hovered(btn_rect);
                        let focused = matches!(click, Click::Key(k) if Some(*k) == focused_key);
                        let (spans, _) = widgets::action_bar::button_spans(
                            &btn,
                            hovered,
                            focused,
                            usize::from(avail_w),
                        );
                        f.render_widget(Paragraph::new(Line::from(spans)), btn_rect);
                        if !btn_rect.is_empty() {
                            self.hit(btn_rect, *click);
                        }
                    }
                }
                FlattenedRow::Sparkline { samples, style } => {
                    let spark_x = inner.x.saturating_add(2);
                    let spark_w = text_w.saturating_sub(2);
                    if spark_w > 0 {
                        let spark_rect = Rect::new(spark_x, y, spark_w, 1);
                        let tail_start = samples.len().saturating_sub(usize::from(spark_w));
                        f.render_widget(
                            Sparkline::default()
                                .data(&samples[tail_start..])
                                .style(*style),
                            spark_rect,
                        );
                    }
                }
            }
        }

        if has_bar && max_scroll > 0 && visible_h > 0 {
            let track = Rect::new(inner.right().saturating_sub(1), inner.y, 1, visible_h);
            let mut sb_state = ScrollbarState::new(usize::from(max_scroll).saturating_add(1))
                .position(usize::from(scroll));
            let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .track_symbol(Some("│"))
                .thumb_symbol("█")
                .thumb_style(Style::new().fg(th().accent))
                .track_style(th().muted_style());
            f.render_stateful_widget(bar, track, &mut sb_state);
            self.register_drag(
                track,
                DragTarget::PageScrollbar {
                    kind: ScrollbarKind::Inspector,
                    track,
                    max: usize::from(max_scroll),
                },
            );
            let h = track.height;
            for row in 0..h {
                let target = if h <= 1 {
                    0
                } else {
                    ((u32::from(row) * u32::from(max_scroll)) / u32::from(h - 1)) as u16
                };
                self.hit(
                    Rect::new(track.x, track.y.saturating_add(row), 1, 1),
                    Click::ScrollInspector(target),
                );
            }
        }

        // Check whether every action or required item fit completely.
        let mut complete = true;
        for (idx, item) in spec.items.iter().enumerate() {
            if let InspectorItem::Text {
                action, required, ..
            } = item
            {
                if (action.is_some() || *required)
                    && drawn_per_item.get(idx) != total_per_item.get(idx)
                {
                    complete = false;
                    break;
                }
            }
        }
        complete
    }

    /// Shrink the left half of a wide master-detail split by 1 column to leave
    /// a clean breathing gutter before the vertical split divider `│`.
    pub(in crate::tui) fn split_left_with_gutter(left: Rect, has_right: bool) -> Rect {
        if has_right && left.width > 12 {
            Rect::new(left.x, left.y, left.width.saturating_sub(1), left.height)
        } else {
            left
        }
    }
}
