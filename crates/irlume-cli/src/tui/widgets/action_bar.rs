// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Reusable wrapping tactile action toolbar widget (`Primary`, `Secondary`, and
//! `Destructive` variants) with exact per-button `Rect` hit targets, hover and
//! `F6` focus highlights, and clean `NO_COLOR`/`--high-contrast` fallback.

#![forbid(unsafe_code)]

use super::super::*;

/// Visual emphasis for an interactive button in an [`ActionButton`] bar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum ButtonVariant {
    Primary,
    Secondary,
    Destructive,
}

/// One interactive button in a tactile action toolbar.
#[derive(Clone, Debug)]
pub(in crate::tui) struct ActionButton {
    pub(in crate::tui) key: &'static str,
    pub(in crate::tui) label: String,
    pub(in crate::tui) variant: ButtonVariant,
    pub(in crate::tui) enabled: bool,
    pub(in crate::tui) click: Click,
}

impl ActionButton {
    /// Construct a primary action button bound to a screen shortcut key.
    pub(in crate::tui) fn primary(key: &'static str, label: impl Into<String>) -> Self {
        Self::new(key, label, ButtonVariant::Primary)
    }

    /// Construct a secondary action button bound to a screen shortcut key.
    pub(in crate::tui) fn secondary(key: &'static str, label: impl Into<String>) -> Self {
        Self::new(key, label, ButtonVariant::Secondary)
    }

    /// Construct a destructive action button bound to a screen shortcut key.
    pub(in crate::tui) fn destructive(key: &'static str, label: impl Into<String>) -> Self {
        Self::new(key, label, ButtonVariant::Destructive)
    }

    /// Construct an action button with an explicit [`Click`] action (no key hint).
    pub(in crate::tui) fn custom(
        label: impl Into<String>,
        variant: ButtonVariant,
        click: Click,
    ) -> Self {
        Self {
            key: "",
            label: label.into(),
            variant,
            enabled: true,
            click,
        }
    }

    /// Construct a keyed action button with an explicit [`Click`] payload.
    pub(in crate::tui) fn keyed(
        key: &'static str,
        label: impl Into<String>,
        variant: ButtonVariant,
        click: Click,
    ) -> Self {
        Self {
            key,
            label: label.into(),
            variant,
            enabled: true,
            click,
        }
    }

    fn new(key: &'static str, label: impl Into<String>, variant: ButtonVariant) -> Self {
        let click = footer_keycode(key)
            .map(Click::Key)
            .unwrap_or(Click::Key(KeyCode::Null));
        Self {
            key,
            label: label.into(),
            variant,
            enabled: true,
            click,
        }
    }

    /// Override the click payload dispatched when the button is clicked.
    pub(in crate::tui) fn with_click(mut self, click: Click) -> Self {
        self.click = click;
        self
    }

    /// Mark the button enabled (`true`) or disabled/non-interactive (`false`).
    #[cfg(test)]
    pub(in crate::tui) fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

/// Build the rendered spans and exact column width for one tactile button,
/// clipping cleanly if a narrow viewport cannot fit the full label.
pub(in crate::tui) fn button_spans(
    btn: &ActionButton,
    hovered: bool,
    focused: bool,
    max_width: usize,
) -> (Vec<Span<'static>>, usize) {
    button_spans_on_surface(btn, hovered, focused, max_width, false)
}

/// Build the rendered spans and exact column width for one tactile button,
/// adjusting elevated secondary fill when rendered inside an elevated card.
pub(in crate::tui) fn button_spans_on_surface(
    btn: &ActionButton,
    hovered: bool,
    focused: bool,
    max_width: usize,
    on_elevated_card: bool,
) -> (Vec<Span<'static>>, usize) {
    if max_width == 0 {
        return (Vec::new(), 0);
    }
    let theme = th();
    let elevated = theme.uses_surface_elevation();
    let hover_active = hovered && btn.enabled;
    let focus_active = focused && btn.enabled;

    if btn.key.is_empty() {
        let raw = if elevated {
            format!(" {} ", btn.label)
        } else {
            format!("[ {} ]", btn.label)
        };
        let text = if Line::raw(&raw).width() > max_width {
            if elevated && max_width >= 4 {
                format!(" {} ", clip_columns(&btn.label, max_width - 2))
            } else if !elevated && max_width >= 6 {
                format!("[ {} ]", clip_columns(&btn.label, max_width - 4))
            } else {
                clip_columns(&raw, max_width)
            }
        } else {
            raw
        };
        let style = if !btn.enabled {
            theme.btn_disabled_style()
        } else if focus_active {
            theme.selected_style()
        } else {
            match btn.variant {
                ButtonVariant::Primary => theme.btn_primary_style(hover_active),
                ButtonVariant::Secondary => {
                    if elevated {
                        if on_elevated_card {
                            theme.btn_secondary_on_card_key_style(hover_active)
                        } else {
                            theme.btn_secondary_key_style(hover_active)
                        }
                    } else if hover_active {
                        theme.button_hover_style()
                    } else {
                        Style::new().fg(theme.accent).add_modifier(Modifier::BOLD)
                    }
                }
                ButtonVariant::Destructive => theme.btn_destructive_style(hover_active),
            }
        };
        let w = Line::raw(&text).width();
        return (vec![Span::styled(text, style)], w);
    }

    let key_part = format!("[{}]", btn.key);
    let key_w = Line::raw(&key_part).width();
    let pad_lr = usize::from(elevated) * 2;
    let overhead = pad_lr + key_w + 1;
    let label_budget = max_width.saturating_sub(overhead);
    let fitted_label = if Line::raw(btn.label.as_str()).width() > label_budget {
        if label_budget > 0 {
            clip_columns(&btn.label, label_budget)
        } else {
            String::new()
        }
    } else {
        btn.label.clone()
    };

    if !btn.enabled {
        let text = if elevated {
            if fitted_label.is_empty() {
                format!(" {key_part} ")
            } else {
                format!(" {key_part} {fitted_label} ")
            }
        } else if fitted_label.is_empty() {
            key_part
        } else {
            format!("{key_part} {fitted_label}")
        };
        let clipped = clip_columns(&text, max_width);
        let w = Line::raw(&clipped).width();
        return (vec![Span::styled(clipped, theme.btn_disabled_style())], w);
    }

    if focus_active {
        let text = if elevated {
            if fitted_label.is_empty() {
                format!(" {key_part} ")
            } else {
                format!(" {key_part} {fitted_label} ")
            }
        } else if fitted_label.is_empty() {
            key_part
        } else {
            format!("{key_part} {fitted_label}")
        };
        let clipped = clip_columns(&text, max_width);
        let w = Line::raw(&clipped).width();
        return (vec![Span::styled(clipped, theme.selected_style())], w);
    }

    match btn.variant {
        ButtonVariant::Primary => {
            let text = if elevated {
                if fitted_label.is_empty() {
                    format!(" {key_part} ")
                } else {
                    format!(" {key_part} {fitted_label} ")
                }
            } else if fitted_label.is_empty() {
                key_part
            } else {
                format!("{key_part} {fitted_label}")
            };
            let clipped = clip_columns(&text, max_width);
            let w = Line::raw(&clipped).width();
            (
                vec![Span::styled(clipped, theme.btn_primary_style(hover_active))],
                w,
            )
        }
        ButtonVariant::Destructive => {
            let text = if elevated {
                if fitted_label.is_empty() {
                    format!(" {key_part} ")
                } else {
                    format!(" {key_part} {fitted_label} ")
                }
            } else if fitted_label.is_empty() {
                key_part
            } else {
                format!("{key_part} {fitted_label}")
            };
            let clipped = clip_columns(&text, max_width);
            let w = Line::raw(&clipped).width();
            (
                vec![Span::styled(
                    clipped,
                    theme.btn_destructive_style(hover_active),
                )],
                w,
            )
        }
        ButtonVariant::Secondary => {
            let key_style = if on_elevated_card {
                theme.btn_secondary_on_card_key_style(hover_active)
            } else {
                theme.btn_secondary_key_style(hover_active)
            };
            let body_style = if on_elevated_card {
                theme.btn_secondary_on_card_style(hover_active)
            } else {
                theme.btn_secondary_style(hover_active)
            };
            let mut spans = Vec::with_capacity(3);
            if key_w + pad_lr <= max_width {
                if elevated {
                    spans.push(Span::styled(" ", body_style));
                }
                spans.push(Span::styled(key_part, key_style));
                if !fitted_label.is_empty() {
                    let tail = if elevated {
                        format!(" {fitted_label} ")
                    } else {
                        format!(" {fitted_label}")
                    };
                    spans.push(Span::styled(tail, body_style));
                } else if elevated {
                    spans.push(Span::styled(" ", body_style));
                }
            } else {
                spans.push(Span::styled(clip_columns(&key_part, max_width), key_style));
            }
            let w: usize = spans.iter().map(Span::width).sum();
            (spans, w)
        }
    }
}

fn more_cue_button() -> ActionButton {
    ActionButton::secondary("F2", "More").with_click(Click::Key(KeyCode::F(2)))
}

fn button_gap() -> usize {
    if th().uses_surface_elevation() {
        1
    } else {
        2
    }
}

/// Measure how many wrapped rows `buttons` require at `width` columns with a
/// leading left `indent`.
pub(in crate::tui) fn measure_action_bar_rows(
    buttons: &[ActionButton],
    width: u16,
    indent: u16,
    show_more_cue: bool,
) -> usize {
    let avail = usize::from(width.saturating_sub(indent));
    if avail == 0 || (buttons.is_empty() && !show_more_cue) {
        return 0;
    }
    let gap = button_gap();
    let mut rows = 1usize;
    let mut used = 0usize;
    let extra = show_more_cue.then(more_cue_button);
    for btn in buttons.iter().chain(extra.iter()) {
        let (_, w) = button_spans(btn, false, false, avail);
        if w == 0 {
            continue;
        }
        if used > 0 && used + gap + w > avail {
            rows += 1;
            used = w;
        } else if used > 0 {
            used += gap + w;
        } else {
            used = w;
        }
    }
    rows
}

impl App {
    /// Render a wrapping horizontal tactile [`ActionButton`] bar directly into
    /// `area`, registering exact per-button hitboxes and hover/F6 highlights.
    /// Returns the number of terminal rows consumed.
    pub(in crate::tui) fn draw_action_bar(
        &self,
        f: &mut Frame,
        area: Rect,
        buttons: &[ActionButton],
        indent: u16,
        show_more_cue: bool,
    ) -> u16 {
        self.draw_action_bar_inner(f, area, buttons, indent, show_more_cue, false)
    }

    /// Render a wrapping horizontal tactile [`ActionButton`] bar inside an
    /// elevated card (`bg_elevated`), lifting secondary buttons onto `bg_hover`.
    pub(in crate::tui) fn draw_action_bar_on_card(
        &self,
        f: &mut Frame,
        area: Rect,
        buttons: &[ActionButton],
        indent: u16,
        show_more_cue: bool,
    ) -> u16 {
        self.draw_action_bar_inner(f, area, buttons, indent, show_more_cue, true)
    }

    fn draw_action_bar_inner(
        &self,
        f: &mut Frame,
        area: Rect,
        buttons: &[ActionButton],
        indent: u16,
        show_more_cue: bool,
        on_elevated_card: bool,
    ) -> u16 {
        if area.width == 0 || area.height == 0 || (buttons.is_empty() && !show_more_cue) {
            return 0;
        }
        let avail = usize::from(area.width.saturating_sub(indent));
        if avail == 0 {
            return 0;
        }
        let gap = button_gap();
        let overlay_open = self.any_overlay_open();
        let focused_key = self
            .focused_action()
            .and_then(|(key, _)| footer_keycode(key));
        let extra = show_more_cue.then(more_cue_button);

        // Pre-wrap buttons into rows so each row renders in one pass with exact
        // hover detection against the final `Rect`.
        let mut wrapped_rows: Vec<Vec<&ActionButton>> = vec![Vec::new()];
        let mut used = 0usize;
        for btn in buttons.iter().chain(extra.iter()) {
            let (_, w) = button_spans_on_surface(btn, false, false, avail, on_elevated_card);
            if w == 0 {
                continue;
            }
            if used > 0 && used + gap + w > avail {
                wrapped_rows.push(vec![btn]);
                used = w;
            } else {
                if used > 0 {
                    used += gap;
                }
                used += w;
                if let Some(last) = wrapped_rows.last_mut() {
                    last.push(btn);
                }
            }
        }

        let mut rows_drawn = 0u16;
        for (row_idx, row_btns) in wrapped_rows.into_iter().enumerate() {
            let y = area.y.saturating_add(row_idx as u16);
            if y >= area.bottom() {
                break;
            }
            let mut spans: Vec<Span<'static>> = Vec::new();
            if indent > 0 {
                spans.push(Span::raw(" ".repeat(usize::from(indent))));
            }
            let mut x = area.x.saturating_add(indent);
            for (idx, btn) in row_btns.into_iter().enumerate() {
                if idx > 0 {
                    spans.push(Span::raw(" ".repeat(gap)));
                    x = x.saturating_add(gap as u16);
                }
                let rem = usize::from(area.right().saturating_sub(x));
                if rem == 0 {
                    break;
                }
                let (_, preview_w) =
                    button_spans_on_surface(btn, false, false, rem, on_elevated_card);
                let w_u16 = u16::try_from(preview_w).unwrap_or(u16::MAX).min(rem as u16);
                let btn_rect = Rect::new(x, y, w_u16, 1);
                let hovered = !overlay_open && !btn_rect.is_empty() && self.is_hovered(btn_rect);
                let focused = matches!(btn.click, Click::Key(k) if Some(k) == focused_key);
                let (btn_spans, actual_w) =
                    button_spans_on_surface(btn, hovered, focused, rem, on_elevated_card);
                spans.extend(btn_spans);
                let hit_w = u16::try_from(actual_w)
                    .unwrap_or(u16::MAX)
                    .min(area.right().saturating_sub(x));
                if btn.enabled && hit_w > 0 {
                    self.hit(Rect::new(x, y, hit_w, 1), btn.click);
                }
                x = x.saturating_add(hit_w);
            }
            f.render_widget(
                Paragraph::new(clip_line(Line::from(spans), usize::from(area.width))),
                Rect::new(area.x, y, area.width, 1),
            );
            rows_drawn = rows_drawn.saturating_add(1);
        }
        rows_drawn
    }

    /// Append a wrapping tactile [`ActionButton`] bar into a scrolling page
    /// paragraph (`lines` + column-scoped `targets`), preserving F6 focus
    /// reveal, pointer hover highlights, and exact per-button hitboxes.
    pub(in crate::tui) fn push_action_bar_lines(
        &self,
        lines: &mut Vec<Line<'static>>,
        targets: &mut Vec<PageTarget>,
        buttons: &[ActionButton],
        width: u16,
        indent: usize,
        show_more_cue: bool,
    ) {
        let total_w = usize::from(width);
        let avail = total_w.saturating_sub(indent);
        if avail == 0 || (buttons.is_empty() && !show_more_cue) {
            return;
        }
        let gap = button_gap();
        let extra = show_more_cue.then(more_cue_button);
        let lead = " ".repeat(indent);
        let mut row_spans: Vec<Span<'static>> = Vec::new();
        let mut row_targets: Vec<PageTarget> = Vec::new();
        let mut col = indent;

        let flush = |lines: &mut Vec<Line<'static>>,
                     targets: &mut Vec<PageTarget>,
                     row_spans: &mut Vec<Span<'static>>,
                     row_targets: &mut Vec<PageTarget>| {
            if !row_spans.is_empty() {
                lines.push(Line::from(std::mem::take(row_spans)));
                targets.append(row_targets);
            }
        };

        for btn in buttons.iter().chain(extra.iter()) {
            let (spans, w) = button_spans(btn, false, false, avail);
            if w == 0 {
                continue;
            }
            let needed = if row_spans.is_empty() { w } else { gap + w };
            if !row_spans.is_empty() && col + needed > total_w {
                flush(lines, targets, &mut row_spans, &mut row_targets);
                col = indent;
            }
            if row_spans.is_empty() {
                if indent > 0 {
                    row_spans.push(Span::raw(lead.clone()));
                }
                col = indent;
            } else {
                row_spans.push(Span::raw(" ".repeat(gap)));
                col += gap;
            }
            let start = col;
            let end = col + w;
            row_spans.extend(spans);
            if btn.enabled && end <= total_w {
                row_targets.push(PageTarget {
                    line: lines.len(),
                    columns: Some((
                        u16::try_from(start).unwrap_or(u16::MAX),
                        u16::try_from(end).unwrap_or(u16::MAX),
                    )),
                    click: btn.click,
                });
            }
            col = end;
        }
        flush(lines, targets, &mut row_spans, &mut row_targets);
    }
}
