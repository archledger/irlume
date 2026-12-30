// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Single-layer elevated status cards, semantic status badges, proportional
//! segmented health bars, and qualitative capture readiness gauges.
//!
//! Visual discipline:
//! - Full rounded borders or elevated fills (`bg_elevated`), never colored
//!   left-edge stripes on cards and never nested box-in-box containers.
//! - Zero numeric biometric scores or thresholds (ADR-0030 §5).
//! - Zero `Modifier::DIM` in `--high-contrast`, and zero color SGR escapes
//!   under `NO_COLOR=1`.

#![forbid(unsafe_code)]

use super::super::*;

/// Semantic tone for an elevated card or leading status badge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum CardTone {
    Neutral,
    Accent,
    Ok,
    Warn,
    Err,
}

impl CardTone {
    /// Leading status glyph for this tone.
    pub(in crate::tui) fn glyph(self) -> &'static str {
        match self {
            Self::Ok | Self::Accent => "●",
            Self::Warn => "⚠",
            Self::Err => "✕",
            Self::Neutral => "◐",
        }
    }

    /// Foreground color for this tone in the active theme.
    pub(in crate::tui) fn color(self, theme: theme::Theme) -> Color {
        match self {
            Self::Neutral => theme.muted,
            Self::Accent => theme.accent,
            Self::Ok => theme.ok,
            Self::Warn => theme.warn,
            Self::Err => theme.err,
        }
    }
}

/// Build a single-layer status card block (no colored left stripe, no nested
/// box-in-box). Uses `bg_elevated`/`bg_hover`/`bg_selected` fills when surface
/// elevation is supported and degrades cleanly to crisp borders on `Ansi16`,
/// `TERM=linux`, `NO_COLOR=1`, and `--high-contrast`.
pub(in crate::tui) fn status_card_block(
    title: Option<&str>,
    tone: CardTone,
    hovered: bool,
    selected: bool,
) -> Block<'static> {
    let theme = th();
    let border_style = if theme.high_contrast {
        if selected || hovered || !matches!(tone, CardTone::Neutral) {
            Style::new().add_modifier(Modifier::BOLD)
        } else {
            Style::new()
        }
    } else if selected || hovered {
        theme.active_border_style()
    } else {
        match tone {
            CardTone::Neutral => theme.inactive_border_style(),
            other => Style::new().fg(other.color(theme)),
        }
    };
    let mut blk = Block::bordered()
        .border_type(theme.border_type())
        .border_style(border_style);
    if let Some(title) = title {
        let title_style = if theme.high_contrast {
            Style::new().add_modifier(Modifier::BOLD)
        } else if selected || hovered {
            Style::new().fg(theme.accent).add_modifier(Modifier::BOLD)
        } else {
            match tone {
                CardTone::Neutral => Style::new().add_modifier(Modifier::BOLD),
                other => Style::new()
                    .fg(other.color(theme))
                    .add_modifier(Modifier::BOLD),
            }
        };
        blk = blk.title(Line::from(Span::styled(format!(" {title} "), title_style)));
    }
    if theme.uses_surface_elevation() {
        let bg = if selected {
            theme.bg_selected
        } else if hovered {
            theme.bg_hover
        } else {
            theme.bg_elevated
        };
        blk = blk.style(theme.surface_style(bg));
    }
    blk
}

/// Leading semantic status badge span (`● Ready`, `⚠ Setup Needed`, `✕ Action Needed`,
/// `◐ Checking`). Never emits `Modifier::DIM` in `--high-contrast` or on `TERM=linux`.
pub(in crate::tui) fn status_badge_span(tone: CardTone, label: &str) -> Span<'static> {
    let theme = th();
    let text = format!("{} {label}", tone.glyph());
    let style = if theme.depth == theme::ColorDepth::Monochrome || theme.high_contrast {
        Style::new().add_modifier(Modifier::BOLD)
    } else {
        Style::new()
            .fg(tone.color(theme))
            .add_modifier(Modifier::BOLD)
    };
    Span::styled(text, style)
}

/// Compute proportional integer cell widths for 4 buckets (`ok`, `warn`,
/// `fail`, `unknown`) summing to `<= width`, ensuring every non-zero bucket
/// receives at least 1 cell whenever `width` can accommodate all non-zero
/// buckets so a single failure or warning is never visually erased.
pub(in crate::tui) fn proportional_segments(counts: [usize; 4], width: usize) -> [usize; 4] {
    let total: usize = counts.iter().sum();
    if total == 0 || width == 0 {
        return [0; 4];
    }
    let mut widths = [0usize; 4];
    let mut used = 0usize;
    // Guarantee at least 1 cell per non-zero bucket when width allows.
    for (idx, &count) in counts.iter().enumerate() {
        if count > 0 && used < width {
            widths[idx] = 1;
            used += 1;
        }
    }
    let remaining = width.saturating_sub(used);
    if remaining == 0 {
        return widths;
    }
    let mut extras = [0usize; 4];
    let mut remainders = [(0usize, 0usize); 4];
    let mut extra_used = 0usize;
    for (idx, &count) in counts.iter().enumerate() {
        let num = count.saturating_mul(remaining);
        let share = num / total;
        extras[idx] = share;
        remainders[idx] = (num % total, idx);
        extra_used += share;
    }
    let mut leftover = remaining.saturating_sub(extra_used);
    remainders.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for &(rem, idx) in &remainders {
        if leftover == 0 || rem == 0 {
            break;
        }
        if counts[idx] > 0 {
            extras[idx] += 1;
            leftover -= 1;
        }
    }
    for idx in 0..4 {
        widths[idx] += extras[idx];
    }
    widths
}

/// Build a proportional segmented health summary bar from real check counts
/// (`ok`, `warn`, `fail`, `unknown`). Uses distinct patterns per category
/// (`█`, `▓`, `✕`, `░`, or ASCII `#`, `=`, `x`, `.` on `TERM=linux`) in both
/// color and monochrome/high-contrast modes so adjacent buckets stay
/// distinguishable even without color separation.
pub(in crate::tui) fn segmented_health_bar_line(
    ok: usize,
    warn: usize,
    fail: usize,
    unknown: usize,
    width: usize,
) -> Line<'static> {
    if width == 0 {
        return Line::raw("");
    }
    let theme = th();
    let total = ok + warn + fail + unknown;
    if total == 0 {
        let empty = if theme.linux_console { "-" } else { "─" };
        return Line::from(Span::styled(empty.repeat(width), theme.muted_style()));
    }
    let segs = proportional_segments([ok, warn, fail, unknown], width);
    let plain = theme.depth == theme::ColorDepth::Monochrome || theme.high_contrast;
    let glyphs = if theme.linux_console {
        ["#", "=", "x", "."]
    } else {
        ["█", "▓", "✕", "░"]
    };
    let specs: [(usize, &str, Color); 4] = [
        (segs[0], glyphs[0], theme.ok),
        (segs[1], glyphs[1], theme.warn),
        (segs[2], glyphs[2], theme.err),
        (segs[3], glyphs[3], theme.muted),
    ];
    let mut spans = Vec::with_capacity(4);
    for (len, glyph, color) in specs {
        if len == 0 {
            continue;
        }
        let style = if plain {
            Style::new()
        } else {
            Style::new().fg(color)
        };
        spans.push(Span::styled(glyph.repeat(len), style));
    }
    Line::from(spans)
}

/// Build a qualitative progress bar (e.g. scan capture readiness against the
/// 10-scan capture target) without numeric biometric scores or thresholds.
pub(in crate::tui) fn qualitative_gauge_spans(
    filled_count: usize,
    target_count: usize,
    bar_width: usize,
    status_label: &str,
    tone: CardTone,
) -> Vec<Span<'static>> {
    let theme = th();
    let w = bar_width.max(4);
    let filled = if target_count == 0 {
        0
    } else {
        (filled_count.min(target_count).saturating_mul(w) / target_count).min(w)
    };
    let empty = w.saturating_sub(filled);
    let plain = theme.depth == theme::ColorDepth::Monochrome || theme.high_contrast;
    let fill_style = if plain {
        Style::new().add_modifier(Modifier::BOLD)
    } else {
        Style::new()
            .fg(tone.color(theme))
            .add_modifier(Modifier::BOLD)
    };
    let empty_style = theme.muted_style();
    let (fill_glyph, empty_glyph) = if theme.linux_console {
        ("=", "-")
    } else {
        ("━", "─")
    };
    let mut spans = Vec::with_capacity(3);
    if filled > 0 {
        spans.push(Span::styled(fill_glyph.repeat(filled), fill_style));
    }
    if empty > 0 {
        spans.push(Span::styled(empty_glyph.repeat(empty), empty_style));
    }
    if !status_label.is_empty() {
        spans.push(Span::styled(format!("  {status_label}"), fill_style));
    }
    spans
}
