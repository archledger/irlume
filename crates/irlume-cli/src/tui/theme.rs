// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Adaptive TUI theme system, polarity detection, and WCAG AA semantic palettes.
//!
//! Resolves terminal color depth (`TrueColor`, `Ansi256`, `Ansi16`, `Monochrome`)
//! and light/dark polarity via a bounded DA1-fenced OSC 11 probe at startup with
//! `$COLORFGBG` fallback. Strictly honors `NO_COLOR` (zero ANSI color SGR codes)
//! and `--high-contrast` / `high_contrast = true` (bold/underline without hue,
//! ADR-0030 §6).

use ratatui::layout::{Offset, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{BorderType, Shadow};
use ratatui::Frame;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Detected terminal background polarity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ThemePolarity {
    Dark,
    Light,
    AnsiFallback,
}

/// Detected terminal color capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ColorDepth {
    TrueColor,
    Ansi256,
    Ansi16,
    Monochrome,
}

/// Resolved semantic colors and elevation surfaces for TUI rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Theme {
    pub(super) polarity: ThemePolarity,
    pub(super) depth: ColorDepth,
    pub(super) high_contrast: bool,
    /// True on bare Linux virtual consoles (`TERM=linux` / `linux-*`), where
    /// `Modifier::DIM` renders as low-contrast `#555555` on black and stock
    /// console fonts lack rounded corners and geometric Unicode marks.
    pub(super) linux_console: bool,
    pub(super) fg_primary: Color,
    pub(super) accent: Color,
    pub(super) blue: Color,
    pub(super) ok: Color,
    pub(super) err: Color,
    pub(super) warn: Color,
    pub(super) muted: Color,
    pub(super) bg_elevated: Color,
    pub(super) bg_selected: Color,
    pub(super) bg_hover: Color,
    pub(super) bg_scrim: Color,
    pub(super) bg_shadow: Color,
    pub(super) border_muted: Color,
    pub(super) chip: Style,
}

/// Convert an sRGB `Color::Rgb` or xterm-256 `Color::Indexed(16..=255)` to an
/// `(r, g, b)` triple for WCAG 2.1 relative-luminance calculations.
pub(super) fn theme_color_to_rgb(color: Color) -> Option<(u8, u8, u8)> {
    match color {
        Color::Rgb(r, g, b) => Some((r, g, b)),
        Color::Indexed(idx) if idx >= 16 => Some(xterm256_index_to_rgb(idx)),
        _ => None,
    }
}

fn xterm256_index_to_rgb(idx: u8) -> (u8, u8, u8) {
    if idx < 232 {
        const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
        let n = idx - 16;
        let r = LEVELS[(n / 36) as usize];
        let g = LEVELS[((n / 6) % 6) as usize];
        let b = LEVELS[(n % 6) as usize];
        (r, g, b)
    } else {
        let v = 8 + (idx - 232) * 10;
        (v, v, v)
    }
}

/// WCAG 2.2 relative luminance for an sRGB triple (`0.0` black to `1.0` white).
pub(super) fn relative_luminance((r, g, b): (u8, u8, u8)) -> f64 {
    let linear = |channel: u8| {
        let s = f64::from(channel) / 255.0;
        if s <= 0.04045 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
}

/// WCAG 2.2 contrast ratio between two sRGB triples (`1.0` to `21.0`).
pub(super) fn wcag_contrast_rgb(a: (u8, u8, u8), b: (u8, u8, u8)) -> f64 {
    let (l1, l2) = (relative_luminance(a), relative_luminance(b));
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

/// Adapt a foreground color so it reaches at least `min_ratio` WCAG contrast
/// against every background in `surfaces` (preserving hue as closely as
/// possible by scaling toward black for light themes or white for dark themes).
fn adapt_color_for_surfaces(
    color: Color,
    depth: ColorDepth,
    surfaces: &[(u8, u8, u8)],
    min_ratio: f64,
    darken: bool,
) -> Color {
    let meets_all = |rgb: (u8, u8, u8)| {
        surfaces
            .iter()
            .all(|&bg| wcag_contrast_rgb(rgb, bg) >= min_ratio)
    };
    match (depth, color) {
        (ColorDepth::TrueColor, Color::Rgb(r, g, b)) => {
            if meets_all((r, g, b)) {
                return color;
            }
            for step in 1..=64u16 {
                let cand = if darken {
                    let keep = 64 - step;
                    (
                        ((u16::from(r) * keep) / 64) as u8,
                        ((u16::from(g) * keep) / 64) as u8,
                        ((u16::from(b) * keep) / 64) as u8,
                    )
                } else {
                    (
                        (u16::from(r) + ((255 - u16::from(r)) * step) / 64) as u8,
                        (u16::from(g) + ((255 - u16::from(g)) * step) / 64) as u8,
                        (u16::from(b) + ((255 - u16::from(b)) * step) / 64) as u8,
                    )
                };
                if meets_all(cand) {
                    return Color::Rgb(cand.0, cand.1, cand.2);
                }
            }
            if darken {
                Color::Rgb(0, 0, 0)
            } else {
                Color::Rgb(255, 255, 255)
            }
        }
        (ColorDepth::Ansi256, Color::Indexed(idx)) if idx >= 16 => {
            let orig = xterm256_index_to_rgb(idx);
            if meets_all(orig) {
                return color;
            }
            let mut best: Option<(u32, u8)> = None;
            for cand_idx in 16..=255u8 {
                let cand = xterm256_index_to_rgb(cand_idx);
                if !meets_all(cand) {
                    continue;
                }
                let dr = i32::from(cand.0) - i32::from(orig.0);
                let dg = i32::from(cand.1) - i32::from(orig.1);
                let db = i32::from(cand.2) - i32::from(orig.2);
                let dist = (dr * dr + dg * dg + db * db) as u32;
                if best.is_none_or(|(best_dist, _)| dist < best_dist) {
                    best = Some((dist, cand_idx));
                }
            }
            match best {
                Some((_, best_idx)) => Color::Indexed(best_idx),
                None if darken => Color::Indexed(16),
                None => Color::Indexed(231),
            }
        }
        _ => color,
    }
}

impl Theme {
    /// Resolve a palette for the given polarity, color depth, and contrast mode.
    #[cfg(test)]
    pub(super) fn resolve(polarity: ThemePolarity, depth: ColorDepth, high_contrast: bool) -> Self {
        Self::resolve_with_bg(polarity, depth, high_contrast, None)
    }

    /// Resolve a palette while adapting semantic foreground tokens to meet
    /// WCAG AA contrast against an optional OSC 11 measured terminal background
    /// RGB (and against `#C0C0C0` silver terminals on Light).
    #[cfg(test)]
    pub(super) fn resolve_with_bg(
        polarity: ThemePolarity,
        depth: ColorDepth,
        high_contrast: bool,
        measured_bg: Option<(u8, u8, u8)>,
    ) -> Self {
        Self::resolve_with_options(polarity, depth, high_contrast, measured_bg, false)
    }

    /// Resolve a palette for a bare Linux virtual console (`TERM=linux`),
    /// keeping normal intensity (zero `Modifier::DIM` / `Color::DarkGray`) and
    /// readable VGA colors (`>= 4.5:1` on black) while honoring `NO_COLOR` and
    /// `--high-contrast`.
    #[cfg(test)]
    pub(super) fn resolve_linux_console(depth: ColorDepth, high_contrast: bool) -> Self {
        Self::resolve_with_options(
            ThemePolarity::AnsiFallback,
            depth,
            high_contrast,
            None,
            true,
        )
    }

    pub(super) fn resolve_with_options(
        polarity: ThemePolarity,
        depth: ColorDepth,
        high_contrast: bool,
        measured_bg: Option<(u8, u8, u8)>,
        linux_console: bool,
    ) -> Self {
        let chip = if linux_console {
            // Normal-intensity REVERSED renders `#000000` over `#AAAAAA` (9.04:1)
            // on Linux VGA console, avoiding SGR 1;7's `#555555` over `#AAAAAA` (3.21:1).
            Style::new().add_modifier(Modifier::REVERSED)
        } else {
            Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        };
        if depth == ColorDepth::Monochrome || high_contrast {
            return Self {
                polarity,
                depth,
                high_contrast,
                linux_console,
                fg_primary: Color::Reset,
                accent: Color::Reset,
                blue: Color::Reset,
                ok: Color::Reset,
                err: Color::Reset,
                warn: Color::Reset,
                muted: Color::Reset,
                bg_elevated: Color::Reset,
                bg_selected: Color::Reset,
                bg_hover: Color::Reset,
                bg_scrim: Color::Reset,
                bg_shadow: Color::Reset,
                border_muted: Color::Reset,
                chip,
            };
        }
        if linux_console {
            // Linux kernel VGA `tty` maps SGR 2 (`DIM`) to `#555555` (2.82:1
            // on black), non-bold Yellow to brown `#AA5500` (4.01:1), Red to
            // `#AA0000` (2.72:1), and Blue to `#0000AA` (1.58:1). Use normal
            // intensity plus bright VGA accents that all exceed 4.5:1 on black.
            return Self {
                polarity: ThemePolarity::AnsiFallback,
                depth: ColorDepth::Ansi16,
                high_contrast: false,
                linux_console: true,
                fg_primary: Color::Reset,
                accent: Color::Cyan,
                blue: Color::Cyan,
                ok: Color::Green,
                err: Color::LightRed,
                warn: Color::LightYellow,
                muted: Color::Reset,
                bg_elevated: Color::Reset,
                bg_selected: Color::Reset,
                bg_hover: Color::Reset,
                bg_scrim: Color::Reset,
                bg_shadow: Color::Reset,
                border_muted: Color::Reset,
                chip,
            };
        }
        // When an OSC 11 background RGB is measured, verify the chosen surface
        // family can reach WCAG AA (`>= 4.5:1`) against that base; if not
        // (for example, `#777777..#7F7F7F` or `#FF00FF` passed with Dark),
        // switch the whole surface family to the higher-contrast polarity.
        let polarity = match (polarity, measured_bg) {
            (ThemePolarity::Dark, Some(bg)) if wcag_contrast_rgb((255, 255, 255), bg) < 4.5 => {
                classify_rgb_polarity(bg)
            }
            (ThemePolarity::Light, Some(bg)) if wcag_contrast_rgb((0, 0, 0), bg) < 4.5 => {
                classify_rgb_polarity(bg)
            }
            _ => polarity,
        };
        let mut theme = match (depth, polarity) {
            (ColorDepth::TrueColor, ThemePolarity::Dark) => Self {
                polarity,
                depth,
                high_contrast: false,
                linux_console: false,
                // Breeze Dark-aligned WCAG AA foregrounds on dark surfaces.
                fg_primary: Color::Rgb(239, 240, 241), // #EFF0F1
                accent: Color::Rgb(61, 174, 233),      // #3DAEE9
                blue: Color::Rgb(96, 165, 250),        // #60A5FA
                ok: Color::Rgb(52, 211, 153),          // #34D399
                err: Color::Rgb(252, 165, 165),        // #FCA5A5
                warn: Color::Rgb(251, 191, 36),        // #FBBF24
                muted: Color::Rgb(148, 163, 184),      // #94A3B8
                bg_elevated: Color::Rgb(42, 46, 50),   // #2A2E32
                bg_selected: Color::Rgb(36, 59, 74),   // #243B4A
                bg_hover: Color::Rgb(49, 54, 59),      // #31363B
                bg_scrim: Color::Rgb(24, 27, 30),      // #181B1E
                bg_shadow: Color::Rgb(15, 17, 19),     // #0F1113
                border_muted: Color::Rgb(124, 136, 150), // #7C8896
                chip,
            },
            (ColorDepth::TrueColor, ThemePolarity::Light) => Self {
                polarity,
                depth,
                high_contrast: false,
                linux_console: false,
                // Breeze Light-aligned WCAG AA foregrounds calibrated for both
                // bright Breeze Light (#EFF0F1) and silver (#C0C0C0) terminals.
                fg_primary: Color::Rgb(35, 38, 41),     // #232629
                accent: Color::Rgb(6, 76, 120),         // #064C78
                blue: Color::Rgb(20, 58, 158),          // #143A9E
                ok: Color::Rgb(11, 86, 39),             // #0B5627
                err: Color::Rgb(153, 27, 27),           // #991B1B
                warn: Color::Rgb(120, 53, 15),          // #78350F
                muted: Color::Rgb(63, 72, 80),          // #3F4850
                bg_elevated: Color::Rgb(255, 255, 255), // #FFFFFF
                bg_selected: Color::Rgb(215, 236, 250), // #D7ECFA
                bg_hover: Color::Rgb(227, 231, 234),    // #E3E7EA
                bg_scrim: Color::Rgb(220, 224, 228),    // #DCE0E4
                bg_shadow: Color::Rgb(189, 195, 200),   // #BDC3C8
                border_muted: Color::Rgb(82, 92, 102),  // #525C66
                chip,
            },
            (ColorDepth::Ansi256, ThemePolarity::Dark) => Self {
                polarity,
                depth,
                high_contrast: false,
                linux_console: false,
                fg_primary: Color::Indexed(255),
                accent: Color::Indexed(75),
                blue: Color::Indexed(75),
                ok: Color::Indexed(78),
                err: Color::Indexed(210),
                warn: Color::Indexed(221),
                muted: Color::Indexed(249),
                bg_elevated: Color::Indexed(236),
                bg_selected: Color::Indexed(237),
                bg_hover: Color::Indexed(237),
                bg_scrim: Color::Indexed(234),
                bg_shadow: Color::Indexed(233),
                border_muted: Color::Indexed(245),
                chip,
            },
            (ColorDepth::Ansi256, ThemePolarity::Light) => Self {
                polarity,
                depth,
                high_contrast: false,
                linux_console: false,
                fg_primary: Color::Indexed(235),
                accent: Color::Indexed(19),
                blue: Color::Indexed(20),
                ok: Color::Indexed(22),
                err: Color::Indexed(88),
                warn: Color::Indexed(52),
                muted: Color::Indexed(238),
                bg_elevated: Color::Indexed(231),
                bg_selected: Color::Indexed(195),
                bg_hover: Color::Indexed(254),
                bg_scrim: Color::Indexed(253),
                bg_shadow: Color::Indexed(250),
                border_muted: Color::Indexed(240),
                chip,
            },
            // Ansi16 or unknown terminal polarity: keep terminal default
            // backgrounds so text stays readable on both light and dark themes.
            _ => Self {
                polarity,
                depth,
                high_contrast: false,
                linux_console: false,
                fg_primary: Color::Reset,
                accent: Color::Cyan,
                blue: Color::Blue,
                ok: Color::Green,
                err: Color::Red,
                warn: Color::Yellow,
                muted: Color::Reset,
                bg_elevated: Color::Reset,
                bg_selected: Color::Reset,
                bg_hover: Color::Reset,
                bg_scrim: Color::Reset,
                bg_shadow: Color::Reset,
                border_muted: Color::Reset,
                chip,
            },
        };

        if theme.uses_surface_elevation() {
            let darken = polarity == ThemePolarity::Light;
            let mut surfaces = Vec::with_capacity(5);
            for c in [theme.bg_elevated, theme.bg_selected, theme.bg_hover] {
                if let Some(rgb) = theme_color_to_rgb(c) {
                    surfaces.push(rgb);
                }
            }
            if let Some(bg) = measured_bg {
                surfaces.push(bg);
            } else if polarity == ThemePolarity::Light {
                // Without a measured OSC 11 RGB (for example COLORFGBG=0;7),
                // guarantee WCAG AA contrast across both Breeze Light and
                // standard silver (#C0C0C0) terminals.
                surfaces.push((0xEF, 0xF0, 0xF1));
                surfaces.push((0xC0, 0xC0, 0xC0));
            }
            theme.fg_primary =
                adapt_color_for_surfaces(theme.fg_primary, depth, &surfaces, 4.5, darken);
            theme.accent = adapt_color_for_surfaces(theme.accent, depth, &surfaces, 4.5, darken);
            theme.blue = adapt_color_for_surfaces(theme.blue, depth, &surfaces, 4.5, darken);
            theme.ok = adapt_color_for_surfaces(theme.ok, depth, &surfaces, 4.5, darken);
            theme.err = adapt_color_for_surfaces(theme.err, depth, &surfaces, 4.5, darken);
            theme.warn = adapt_color_for_surfaces(theme.warn, depth, &surfaces, 4.5, darken);
            theme.muted = adapt_color_for_surfaces(theme.muted, depth, &surfaces, 4.5, darken);
            theme.border_muted =
                adapt_color_for_surfaces(theme.border_muted, depth, &surfaces, 3.0, darken);
        }
        theme
    }

    /// True when the terminal has both a known light/dark polarity and enough
    /// color depth to paint layered surface fills safely without guessing.
    pub(super) fn uses_surface_elevation(self) -> bool {
        !self.high_contrast
            && matches!(self.depth, ColorDepth::TrueColor | ColorDepth::Ansi256)
            && matches!(self.polarity, ThemePolarity::Dark | ThemePolarity::Light)
    }

    /// Focused control/button style: reversed + bold (+ underline in high contrast),
    /// keeping normal intensity on `TERM=linux` so VGA `SGR 1;7` never drops to 3.21:1.
    pub(super) fn selected_style(self) -> Style {
        if self.linux_console {
            if self.high_contrast {
                Style::new().add_modifier(Modifier::REVERSED | Modifier::UNDERLINED)
            } else {
                Style::new().add_modifier(Modifier::REVERSED)
            }
        } else if self.high_contrast {
            Style::new().add_modifier(Modifier::BOLD | Modifier::REVERSED | Modifier::UNDERLINED)
        } else {
            Style::new().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        }
    }

    /// Cohesive list row selection style: calm tinted surface with explicit
    /// primary foreground on TrueColor/256 terminals with known polarity, and
    /// unambiguous BOLD | REVERSED on monochrome, 16-color, high-contrast, or
    /// unknown-polarity terminals.
    pub(super) fn list_selection_style(self) -> Style {
        if self.uses_surface_elevation() {
            Style::new()
                .fg(self.fg_primary)
                .bg(self.bg_selected)
                .add_modifier(Modifier::BOLD)
        } else {
            self.selected_style()
        }
    }

    /// Pointer hover style for rows, links, and inline switches.
    pub(super) fn hover_style(self) -> Style {
        if self.uses_surface_elevation() {
            Style::new()
                .bg(self.bg_hover)
                .fg(self.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new()
                .fg(self.accent)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
        }
    }

    /// Pointer hover style for chips and dialog buttons.
    pub(super) fn button_hover_style(self) -> Style {
        if self.linux_console {
            Style::new().add_modifier(Modifier::REVERSED | Modifier::UNDERLINED)
        } else {
            Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD | Modifier::UNDERLINED)
        }
    }

    /// Box border style: CP437/plain box drawing (`┌─┐│└┘`) on `TERM=linux`
    /// where stock console fonts lack rounded corners, and `Rounded` elsewhere.
    pub(super) fn border_type(self) -> BorderType {
        if self.linux_console {
            BorderType::Plain
        } else {
            BorderType::Rounded
        }
    }

    /// Border style for active cards and dialogs.
    pub(super) fn active_border_style(self) -> Style {
        if self.high_contrast {
            Style::new().add_modifier(Modifier::BOLD)
        } else {
            Style::new().fg(self.accent)
        }
    }

    /// Border style for secondary/inactive chrome (sidebar, footer).
    pub(super) fn inactive_border_style(self) -> Style {
        if self.uses_surface_elevation() {
            Style::new().fg(self.border_muted)
        } else if self.high_contrast || self.linux_console {
            Style::new()
        } else {
            Style::new().dim()
        }
    }

    /// Secondary/muted prose style: uses `fg(self.muted)` on elevated surfaces,
    /// plain un-dimmed text in `--high-contrast` and on `TERM=linux` (never
    /// `Modifier::DIM`), and `Modifier::DIM` on other 16-color / monochrome terminals.
    pub(super) fn muted_style(self) -> Style {
        if self.uses_surface_elevation() {
            Style::new().fg(self.muted)
        } else if self.high_contrast || self.linux_console {
            Style::new()
        } else {
            Style::new().dim()
        }
    }

    /// Active segmented control / sub-tab pill style.
    pub(super) fn pill_active_style(self) -> Style {
        if self.uses_surface_elevation() {
            Style::new()
                .bg(self.bg_selected)
                .fg(self.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            self.selected_style()
        }
    }

    /// Inactive segmented control / sub-tab pill style.
    pub(super) fn pill_inactive_style(self) -> Style {
        if self.uses_surface_elevation() {
            Style::new().fg(self.muted)
        } else if self.high_contrast || self.linux_console {
            Style::new()
        } else {
            Style::new().dim()
        }
    }

    /// Warning banner surface style (NixOS read-only symlink, daemon restart needed).
    pub(super) fn banner_warn_style(self) -> Style {
        if self.uses_surface_elevation() {
            Style::new()
                .bg(self.bg_elevated)
                .fg(self.warn)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().fg(self.warn).add_modifier(Modifier::BOLD)
        }
    }

    /// Calm elevated chrome pill style for top-bar badges (`irlume`, mode
    /// selector, Exit) and footer keycaps. Uses `bg_elevated` + `accent` on
    /// TrueColor/Ansi256 terminals with known polarity, preserving high-visibility
    /// `REVERSED | BOLD` on `Ansi16`, `Monochrome`, and `--high-contrast`.
    pub(super) fn chrome_pill_style(self) -> Style {
        if self.uses_surface_elevation() {
            Style::new()
                .bg(self.bg_elevated)
                .fg(self.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            self.chip
        }
    }

    /// Active chrome pill style (e.g. selected Simple/Advanced mode segment).
    pub(super) fn chrome_pill_active_style(self) -> Style {
        if self.uses_surface_elevation() {
            Style::new()
                .bg(self.bg_selected)
                .fg(self.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            self.chip
        }
    }

    /// Hovered chrome pill style.
    pub(super) fn chrome_pill_hover_style(self) -> Style {
        if self.uses_surface_elevation() {
            Style::new()
                .bg(self.bg_hover)
                .fg(self.accent)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
        } else {
            self.button_hover_style()
        }
    }

    /// Explicit surface fill pairing `bg` with `fg_primary` on elevated themes
    /// so text never inherits an incompatible terminal-default foreground (for
    /// example white default ink on a light modal over a mid-gray background).
    pub(super) fn surface_style(self, bg: Color) -> Style {
        if self.uses_surface_elevation() {
            Style::new().fg(self.fg_primary).bg(bg)
        } else {
            Style::new()
        }
    }

    /// Single-layer elevated card background fill with explicit primary ink.
    pub(super) fn card_surface_style(self) -> Style {
        self.surface_style(self.bg_elevated)
    }

    /// Primary call-to-action button style (WCAG AA >= 4.5:1 across dark/light).
    pub(super) fn btn_primary_style(self, hovered: bool) -> Style {
        let mut style = match (self.depth, self.polarity, self.high_contrast) {
            (ColorDepth::TrueColor, ThemePolarity::Dark, false) => Style::new()
                .fg(Color::Rgb(24, 27, 30))
                .bg(Color::Rgb(61, 174, 233))
                .add_modifier(Modifier::BOLD),
            (ColorDepth::TrueColor, ThemePolarity::Light, false) => Style::new()
                .fg(Color::Rgb(255, 255, 255))
                .bg(Color::Rgb(11, 105, 163))
                .add_modifier(Modifier::BOLD),
            (ColorDepth::Ansi256, ThemePolarity::Dark, false) => Style::new()
                .fg(Color::Indexed(234))
                .bg(self.accent)
                .add_modifier(Modifier::BOLD),
            (ColorDepth::Ansi256, ThemePolarity::Light, false) => Style::new()
                .fg(Color::Indexed(231))
                .bg(self.accent)
                .add_modifier(Modifier::BOLD),
            _ if hovered => self.button_hover_style(),
            _ if self.depth == ColorDepth::Monochrome => {
                Style::new().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
            }
            _ => Style::new()
                .fg(self.accent)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        };
        if hovered {
            style = style.add_modifier(Modifier::UNDERLINED);
        }
        style
    }

    /// Secondary tactile button surface and label style.
    pub(super) fn btn_secondary_style(self, hovered: bool) -> Style {
        if self.uses_surface_elevation() {
            let bg = if hovered {
                self.bg_hover
            } else {
                self.bg_elevated
            };
            let mut style = Style::new().fg(self.fg_primary).bg(bg);
            if hovered {
                style = style.add_modifier(Modifier::BOLD | Modifier::UNDERLINED);
            }
            style
        } else if hovered {
            self.hover_style()
        } else if self.high_contrast {
            Style::new().add_modifier(Modifier::BOLD)
        } else {
            Style::new()
        }
    }

    /// Secondary tactile button keycap accent style.
    pub(super) fn btn_secondary_key_style(self, hovered: bool) -> Style {
        if self.uses_surface_elevation() {
            let bg = if hovered {
                self.bg_hover
            } else {
                self.bg_elevated
            };
            let mut style = Style::new()
                .bg(bg)
                .fg(self.accent)
                .add_modifier(Modifier::BOLD);
            if hovered {
                style = style.add_modifier(Modifier::UNDERLINED);
            }
            style
        } else if hovered {
            self.hover_style()
        } else {
            Style::new().fg(self.accent).add_modifier(Modifier::BOLD)
        }
    }

    /// Secondary tactile button surface style when placed inside an elevated
    /// card (`bg_elevated`), stepping up to `bg_hover` at rest and `bg_selected`
    /// on hover so the button stays visually distinct from the card fill.
    pub(super) fn btn_secondary_on_card_style(self, hovered: bool) -> Style {
        if self.uses_surface_elevation() {
            let bg = if hovered {
                self.bg_selected
            } else {
                self.bg_hover
            };
            let mut style = Style::new().fg(self.fg_primary).bg(bg);
            if hovered {
                style = style.add_modifier(Modifier::BOLD | Modifier::UNDERLINED);
            }
            style
        } else {
            self.btn_secondary_style(hovered)
        }
    }

    /// Secondary tactile button keycap accent style when placed inside an
    /// elevated card (`bg_elevated`).
    pub(super) fn btn_secondary_on_card_key_style(self, hovered: bool) -> Style {
        if self.uses_surface_elevation() {
            let bg = if hovered {
                self.bg_selected
            } else {
                self.bg_hover
            };
            let mut style = Style::new()
                .bg(bg)
                .fg(self.accent)
                .add_modifier(Modifier::BOLD);
            if hovered {
                style = style.add_modifier(Modifier::UNDERLINED);
            }
            style
        } else {
            self.btn_secondary_key_style(hovered)
        }
    }

    /// Destructive action button style (WCAG AA >= 4.5:1 across dark/light).
    pub(super) fn btn_destructive_style(self, hovered: bool) -> Style {
        let mut style = match (self.depth, self.polarity, self.high_contrast) {
            (ColorDepth::TrueColor, ThemePolarity::Dark, false) => Style::new()
                .fg(Color::Rgb(252, 165, 165))
                .bg(Color::Rgb(69, 26, 26))
                .add_modifier(Modifier::BOLD),
            (ColorDepth::TrueColor, ThemePolarity::Light, false) => Style::new()
                .fg(Color::Rgb(198, 40, 40))
                .bg(Color::Rgb(253, 232, 232))
                .add_modifier(Modifier::BOLD),
            (ColorDepth::Ansi256, ThemePolarity::Dark, false) => Style::new()
                .fg(Color::Indexed(210))
                .bg(Color::Indexed(52))
                .add_modifier(Modifier::BOLD),
            (ColorDepth::Ansi256, ThemePolarity::Light, false) => Style::new()
                .fg(Color::Indexed(124))
                .bg(Color::Indexed(224))
                .add_modifier(Modifier::BOLD),
            _ if hovered => Style::new()
                .fg(self.err)
                .add_modifier(Modifier::BOLD | Modifier::REVERSED),
            _ => Style::new().fg(self.err).add_modifier(Modifier::BOLD),
        };
        if hovered {
            style = style.add_modifier(Modifier::UNDERLINED);
        }
        style
    }

    /// Non-interactive disabled button style (never emits `Modifier::DIM` in `--high-contrast`).
    pub(super) fn btn_disabled_style(self) -> Style {
        self.muted_style()
    }

    /// Overlay drop shadow for elevated modals. Emits zero color SGR codes on
    /// `NO_COLOR`, `Ansi16`, `AnsiFallback`, and `--high-contrast` (and omits
    /// `Modifier::DIM` in `--high-contrast` and on `TERM=linux`).
    pub(super) fn modal_shadow(self) -> Shadow {
        let style = if self.uses_surface_elevation() {
            Style::new()
                .bg(self.bg_shadow)
                .fg(self.muted)
                .add_modifier(Modifier::DIM)
        } else if self.high_contrast || self.linux_console {
            Style::new()
        } else {
            Style::new().add_modifier(Modifier::DIM)
        };
        Shadow::overlay().style(style).offset(Offset::new(2, 1))
    }
}

static RUNTIME_THEME: OnceLock<Theme> = OnceLock::new();

#[cfg(test)]
std::thread_local! {
    static TEST_THEME: std::cell::Cell<Option<Theme>> = const { std::cell::Cell::new(None) };
}

/// True for bare Linux virtual consoles (`TERM=linux` or `TERM=linux-*`).
pub(super) fn is_linux_console(term: Option<&str>) -> bool {
    term.is_some_and(|t| {
        let lower = t.to_ascii_lowercase();
        lower == "linux" || lower.starts_with("linux-")
    })
}

/// Detect terminal color depth from `NO_COLOR`, `COLORTERM`, and `TERM`.
pub(super) fn detect_color_depth(
    no_color: bool,
    colorterm: Option<&str>,
    term: Option<&str>,
) -> ColorDepth {
    if no_color {
        return ColorDepth::Monochrome;
    }
    if let Some(term) = term {
        if term.eq_ignore_ascii_case("dumb") {
            return ColorDepth::Monochrome;
        }
    }
    if is_linux_console(term) {
        return ColorDepth::Ansi16;
    }
    if let Some(ct) = colorterm {
        let lower = ct.to_ascii_lowercase();
        if lower.contains("truecolor") || lower.contains("24bit") {
            return ColorDepth::TrueColor;
        }
    }
    if let Some(term) = term {
        let lower = term.to_ascii_lowercase();
        if lower.contains("truecolor") || lower.contains("24bit") || lower.contains("direct") {
            return ColorDepth::TrueColor;
        }
        if lower.contains("256color") {
            return ColorDepth::Ansi256;
        }
    }
    ColorDepth::Ansi16
}

/// True when any standard SSH session variable is present and non-empty.
pub(super) fn is_ssh_session(
    ssh_connection: Option<&std::ffi::OsStr>,
    ssh_tty: Option<&std::ffi::OsStr>,
    ssh_client: Option<&std::ffi::OsStr>,
) -> bool {
    [ssh_connection, ssh_tty, ssh_client]
        .into_iter()
        .any(|v| v.is_some_and(|s| !s.is_empty()))
}

/// True when running inside a terminal multiplexer (`TMUX` or GNU `screen`
/// via `STY`) where bare OSC 11 background queries are swallowed or stall.
pub(super) fn is_multiplexer_session(
    tmux: Option<&std::ffi::OsStr>,
    sty: Option<&std::ffi::OsStr>,
) -> bool {
    [tmux, sty]
        .into_iter()
        .any(|v| v.is_some_and(|s| !s.is_empty()))
}

/// Whether the current terminal environment permits a startup DA1-fenced OSC 11
/// background query. Strictly false under `NO_COLOR`, `--high-contrast`,
/// non-TTY streams, SSH sessions, multiplexers (`TMUX`/`STY`), 16-color/
/// monochrome terminals, or `TERM=dumb`/`linux`/`vt*`.
pub(super) fn should_probe_osc11(
    no_color: bool,
    high_contrast: bool,
    term: Option<&str>,
    depth: ColorDepth,
    is_tty: bool,
    is_ssh: bool,
    in_multiplexer: bool,
) -> bool {
    if no_color || high_contrast || !is_tty || is_ssh || in_multiplexer {
        return false;
    }
    if !matches!(depth, ColorDepth::TrueColor | ColorDepth::Ansi256) {
        return false;
    }
    let Some(term) = term.filter(|t| !t.is_empty()) else {
        return false;
    };
    let lower = term.to_ascii_lowercase();
    !(lower == "dumb" || lower == "linux" || lower.starts_with("vt"))
}

/// Parse an OSC 11 reply (`\x1b]11;rgb:RRRR/GGGG/BBBB(\x07|\x1b\\)`) into 8-bit RGB.
/// Requires an explicit BEL (`0x07`) or ST (`\x1b\\`) terminator so truncated
/// replies never parse accidentally.
pub(super) fn parse_osc11_rgb(response: &[u8]) -> Option<(u8, u8, u8)> {
    const PREFIX: &[u8] = b"\x1b]11;rgb:";
    let start = response
        .windows(PREFIX.len())
        .position(|window| window == PREFIX)?
        + PREFIX.len();
    let tail = &response[start..];
    let end = tail.iter().position(|&b| b == 0x07 || b == 0x1b)?;
    if tail[end] == 0x1b && tail.get(end + 1) != Some(&b'\\') {
        return None;
    }
    let payload = std::str::from_utf8(&tail[..end]).ok()?;
    let mut parts = payload.split('/');
    let r = parse_osc11_channel(parts.next()?)?;
    let g = parse_osc11_channel(parts.next()?)?;
    let b = parse_osc11_channel(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((r, g, b))
}

fn parse_osc11_channel(hex: &str) -> Option<u8> {
    if hex.is_empty() || hex.len() > 4 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let value = u16::from_str_radix(hex, 16).ok()?;
    Some(match hex.len() {
        1 => (value as u8).saturating_mul(17),
        2 => value as u8,
        3 => (value >> 4) as u8,
        4 => (value >> 8) as u8,
        _ => return None,
    })
}

/// Classify an RGB background color as light or dark using WCAG 2.2 linear
/// relative luminance by comparing contrast to black vs white directly
/// (crossover at `L = sqrt(0.0525) - 0.05 ~= 0.17912878`, guaranteeing
/// `>= 4.58:1` achievable contrast on every sRGB color).
pub(super) fn classify_rgb_polarity(rgb: (u8, u8, u8)) -> ThemePolarity {
    if wcag_contrast_rgb(rgb, (0, 0, 0)) >= wcag_contrast_rgb(rgb, (255, 255, 255)) {
        ThemePolarity::Light
    } else {
        ThemePolarity::Dark
    }
}

/// Classify an OSC 11 reply as light or dark using WCAG 2.2 linear luminance.
#[cfg(test)]
pub(super) fn parse_osc11_polarity(response: &[u8]) -> Option<ThemePolarity> {
    parse_osc11_rgb(response).map(classify_rgb_polarity)
}

/// Fallback polarity detection from `$COLORFGBG` (e.g. `15;0` dark, `0;15` light).
pub(super) fn parse_colorfgbg(value: &str) -> Option<ThemePolarity> {
    let bg = value
        .rsplit(';')
        .find(|part| !part.is_empty())?
        .trim()
        .parse::<u16>()
        .ok()?;
    match bg {
        0..=6 | 8 => Some(ThemePolarity::Dark),
        7 | 9..=15 => Some(ThemePolarity::Light),
        _ => None,
    }
}

/// True once the buffered response includes a valid DA1 terminator
/// (`\x1b[?` followed strictly by `0-9` / `;` parameter bytes and `c`).
pub(super) fn response_has_da1_end(buf: &[u8]) -> bool {
    const DA1_START: &[u8] = b"\x1b[?";
    let mut idx = 0;
    while idx + DA1_START.len() < buf.len() {
        let Some(rel) = buf[idx..]
            .windows(DA1_START.len())
            .position(|w| w == DA1_START)
        else {
            return false;
        };
        let mut cursor = idx + rel + DA1_START.len();
        while cursor < buf.len() && matches!(buf[cursor], b'0'..=b'9' | b';') {
            cursor += 1;
        }
        if buf.get(cursor) == Some(&b'c') {
            return true;
        }
        idx = idx + rel + DA1_START.len();
    }
    false
}

/// Initial wait ceiling for a startup DA1-fenced OSC 11 query. Warm local
/// terminals answer the DA1 fence within a few milliseconds and exit early;
/// 350 ms absorbs cold terminal startup latency (such as newly launched
/// Konsole under desktop load) so late OSC replies do not leak into crossterm.
const OSC11_PROBE_TIMEOUT: Duration = Duration::from_millis(350);

/// Additional grace once the terminal has already started answering with an
/// escape sequence (`0x1b`) before the DA1 fence completes, so a chunked
/// reply is drained whole rather than sliced in half onto stdin.
const OSC11_INFLIGHT_GRACE: Duration = Duration::from_millis(150);

/// Cap on bytes buffered from the startup OSC 11 + DA1 query.
const OSC11_MAX_RESPONSE_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Osc11Poll {
    Data(usize),
    Timeout,
    Interrupted,
    Stop,
}

fn read_osc11_response_with<FNow, FPoll>(
    initial_timeout: Duration,
    inflight_grace: Duration,
    mut now: FNow,
    mut poll_read: FPoll,
) -> Vec<u8>
where
    FNow: FnMut() -> Instant,
    FPoll: FnMut(Duration, &mut [u8]) -> Osc11Poll,
{
    let mut phase_start = now();
    let mut phase_budget = initial_timeout;
    let mut grace_applied = false;
    let mut buf = Vec::with_capacity(128);
    let mut chunk = [0u8; 64];
    while buf.len() < OSC11_MAX_RESPONSE_BYTES {
        let current = now();
        let remaining = phase_budget.saturating_sub(current.saturating_duration_since(phase_start));
        if remaining.is_zero() {
            if !grace_applied && !inflight_grace.is_zero() && buf.contains(&0x1b) {
                grace_applied = true;
                phase_start = current;
                phase_budget = inflight_grace;
                continue;
            }
            break;
        }
        match poll_read(remaining, &mut chunk) {
            Osc11Poll::Data(0) | Osc11Poll::Stop => break,
            Osc11Poll::Interrupted => continue,
            Osc11Poll::Timeout => {
                if !grace_applied && !inflight_grace.is_zero() && buf.contains(&0x1b) {
                    grace_applied = true;
                    phase_start = now();
                    phase_budget = inflight_grace;
                    continue;
                }
                break;
            }
            Osc11Poll::Data(n) => {
                let take = n.min(chunk.len()).min(OSC11_MAX_RESPONSE_BYTES - buf.len());
                buf.extend_from_slice(&chunk[..take]);
                if response_has_da1_end(&buf) {
                    break;
                }
            }
        }
    }
    buf
}

/// Probe terminal background RGB via a DA1-fenced OSC 11 query with a bounded
/// local ceiling and in-flight escape completion grace. Never compiled into
/// unit tests.
#[cfg(not(test))]
fn probe_osc11_bg(timeout: Duration) -> Option<(u8, u8, u8)> {
    use std::io::{IsTerminal, Read, Write};
    use std::os::fd::AsRawFd;

    let mut stdout = std::io::stdout();
    let mut stdin = std::io::stdin();
    if !stdin.is_terminal() || !stdout.is_terminal() {
        return None;
    }
    if stdout.write_all(b"\x1b]11;?\x07\x1b[c").is_err() || stdout.flush().is_err() {
        return None;
    }
    let fd = stdin.as_raw_fd();
    let buf = read_osc11_response_with(
        timeout,
        OSC11_INFLIGHT_GRACE,
        Instant::now,
        |remaining, chunk| {
            let timeout_ms = remaining
                .as_nanos()
                .div_ceil(1_000_000)
                .min(i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid stack-allocated `pollfd` for the open
            // standard input descriptor and `nfds` is 1.
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if rc < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    return Osc11Poll::Interrupted;
                }
                return Osc11Poll::Stop;
            }
            if rc == 0 {
                return Osc11Poll::Timeout;
            }
            if (pfd.revents & libc::POLLIN) == 0 {
                return Osc11Poll::Stop;
            }
            match stdin.read(chunk) {
                Ok(n) => Osc11Poll::Data(n),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => Osc11Poll::Interrupted,
                Err(_) => Osc11Poll::Stop,
            }
        },
    );
    parse_osc11_rgb(&buf)
}

fn detect_from_env(high_contrast: bool, probed_bg: Option<(u8, u8, u8)>) -> Theme {
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let colorterm = std::env::var("COLORTERM").ok();
    let term = std::env::var("TERM").ok();
    let linux_console = is_linux_console(term.as_deref());
    let depth = detect_color_depth(no_color, colorterm.as_deref(), term.as_deref());
    let probed_polarity = probed_bg.map(classify_rgb_polarity);
    let polarity = if depth == ColorDepth::Monochrome || high_contrast || linux_console {
        ThemePolarity::AnsiFallback
    } else {
        probed_polarity
            .or_else(|| {
                std::env::var("COLORFGBG")
                    .ok()
                    .and_then(|value| parse_colorfgbg(&value))
            })
            .unwrap_or(ThemePolarity::AnsiFallback)
    };
    Theme::resolve_with_options(polarity, depth, high_contrast, probed_bg, linux_console)
}

/// Initialize the process-wide TUI theme once at startup (after raw mode is
/// enabled so the DA1-fenced OSC 11 reply is not echoed to the terminal).
pub(super) fn init_runtime_theme(high_contrast: bool) {
    let _ = RUNTIME_THEME.get_or_init(|| {
        #[cfg(not(test))]
        let probed_bg = {
            use std::io::IsTerminal;
            let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
            let colorterm = std::env::var("COLORTERM").ok();
            let term = std::env::var("TERM").ok();
            let depth = detect_color_depth(no_color, colorterm.as_deref(), term.as_deref());
            let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
            let is_ssh = is_ssh_session(
                std::env::var_os("SSH_CONNECTION").as_deref(),
                std::env::var_os("SSH_TTY").as_deref(),
                std::env::var_os("SSH_CLIENT").as_deref(),
            );
            let in_mux = is_multiplexer_session(
                std::env::var_os("TMUX").as_deref(),
                std::env::var_os("STY").as_deref(),
            );
            if should_probe_osc11(
                no_color,
                high_contrast,
                term.as_deref(),
                depth,
                is_tty,
                is_ssh,
                in_mux,
            ) {
                probe_osc11_bg(OSC11_PROBE_TIMEOUT)
            } else {
                None
            }
        };
        #[cfg(test)]
        let probed_bg = None;
        detect_from_env(high_contrast, probed_bg)
    });
}

/// Active TUI theme.
pub(super) fn th() -> Theme {
    #[cfg(test)]
    {
        if let Some(theme) = TEST_THEME.with(std::cell::Cell::get) {
            return theme;
        }
        // Keep unit tests deterministic across CI and non-interactive shells
        // (which often set TERM=dumb) and responsive to per-test NO_COLOR
        // overrides without freezing OnceLock across tests.
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        Theme::resolve(
            ThemePolarity::AnsiFallback,
            if no_color {
                ColorDepth::Monochrome
            } else {
                ColorDepth::Ansi16
            },
            false,
        )
    }
    #[cfg(not(test))]
    {
        *RUNTIME_THEME.get_or_init(|| detect_from_env(false, None))
    }
}

/// Run `f` with a deterministic theme override on the current test thread.
#[cfg(test)]
pub(super) fn with_test_theme<T>(theme: Theme, f: impl FnOnce() -> T) -> T {
    struct Reset(Option<Theme>);
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_THEME.with(|slot| slot.set(self.0));
        }
    }
    let prev = TEST_THEME.with(|slot| slot.replace(Some(theme)));
    let _guard = Reset(prev);
    f()
}

/// Dim rendered cells outside an open modal so the dialog separates cleanly.
/// On TrueColor/256-color terminals with known polarity, applies a calm scrim
/// (`bg_scrim` + `muted`) so bright background text never bleeds into modal
/// borders; on `NO_COLOR` and `Ansi16`, uses `Modifier::DIM` only with
/// `Color::Reset` (zero color SGR codes); in `--high-contrast`, strips
/// `BOLD | REVERSED` without emitting `Modifier::DIM`.
pub(super) fn dim_backdrop(f: &mut Frame, modal: Rect) {
    let theme = th();
    let scrim = theme.uses_surface_elevation();
    let area = f.area();
    let buf = f.buffer_mut();
    for y in area.top()..area.bottom() {
        for x in area.left()..area.right() {
            if x >= modal.left() && x < modal.right() && y >= modal.top() && y < modal.bottom() {
                continue;
            }
            let cell = &mut buf[(x, y)];
            if !theme.high_contrast && !theme.linux_console {
                cell.modifier.insert(Modifier::DIM);
            }
            cell.modifier.remove(Modifier::BOLD | Modifier::REVERSED);
            if scrim {
                cell.set_bg(theme.bg_scrim);
                cell.set_fg(theme.muted);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc11_parser_handles_16bit_8bit_and_terminators() {
        // Breeze Dark (#232629) terminated by BEL + DA1.
        let dark = b"\x1b]11;rgb:2323/2626/2929\x07\x1b[?62;c";
        assert_eq!(parse_osc11_rgb(dark), Some((0x23, 0x26, 0x29)));
        assert_eq!(parse_osc11_polarity(dark), Some(ThemePolarity::Dark));
        assert!(response_has_da1_end(dark));

        // Breeze Light (#EFF0F1) terminated by ST (`\x1b\\`).
        let light = b"\x1b]11;rgb:efef/f0f0/f1f1\x1b\\\x1b[?64;1;2c";
        assert_eq!(parse_osc11_rgb(light), Some((0xef, 0xf0, 0xf1)));
        assert_eq!(parse_osc11_polarity(light), Some(ThemePolarity::Light));
        assert!(response_has_da1_end(light));

        // 2-digit and 1-digit channels normalize cleanly.
        assert_eq!(
            parse_osc11_rgb(b"\x1b]11;rgb:ff/ff/ff\x07"),
            Some((0xff, 0xff, 0xff))
        );
        assert_eq!(
            parse_osc11_rgb(b"\x1b]11;rgb:0/0/0\x07"),
            Some((0x00, 0x00, 0x00))
        );

        // Truncated OSC 11 without BEL or ST must be rejected cleanly.
        assert_eq!(parse_osc11_rgb(b"\x1b]11;rgb:2323/2626/2929"), None);
        assert_eq!(parse_osc11_rgb(b"\x1b]11;rgb:2323/2626/2929\x1b"), None);
        assert_eq!(
            parse_osc11_rgb(b"\x1b]11;rgb:2323/2626/2929\x1b[?62;c"),
            None
        );

        // DA1-only reply (terminal ignored OSC 11) returns None cleanly.
        assert_eq!(parse_osc11_polarity(b"\x1b[?62;1;2c"), None);
        assert!(response_has_da1_end(b"\x1b[?62;1;2c"));
        assert!(response_has_da1_end(b"\x1b[?c"));
        assert!(!response_has_da1_end(b"\x1b]11;rgb:0000/0000/0000\x07"));
        // Non-CSI parameter bytes between `\x1b[?` and `c` must not match DA1.
        assert!(!response_has_da1_end(b"\x1b[?62;x;c"));
        assert!(!response_has_da1_end(b"\x1b[?abc"));
        // A later valid DA1 sequence after a malformed prefix still matches.
        assert!(response_has_da1_end(b"\x1b[?62;x\x1b[?64;1c"));
    }

    #[test]
    fn colorfgbg_and_probe_guards_are_conservative() {
        use std::ffi::OsStr;

        assert_eq!(parse_colorfgbg("15;0"), Some(ThemePolarity::Dark));
        assert_eq!(parse_colorfgbg("0;15"), Some(ThemePolarity::Light));
        assert_eq!(parse_colorfgbg("15;default;0"), Some(ThemePolarity::Dark));
        assert_eq!(parse_colorfgbg("invalid"), None);

        assert!(!is_ssh_session(None, None, None));
        assert!(!is_ssh_session(Some(OsStr::new("")), None, None));
        assert!(is_ssh_session(
            Some(OsStr::new("10.0.0.1 12345 10.0.0.2 22")),
            None,
            None
        ));
        assert!(is_ssh_session(None, Some(OsStr::new("/dev/pts/1")), None));
        assert!(is_ssh_session(
            None,
            None,
            Some(OsStr::new("10.0.0.1 12345 22"))
        ));

        assert!(!is_multiplexer_session(None, None));
        assert!(!is_multiplexer_session(Some(OsStr::new("")), None));
        assert!(is_multiplexer_session(
            Some(OsStr::new("/tmp/tmux-1000/default,1,0")),
            None
        ));
        assert!(is_multiplexer_session(
            None,
            Some(OsStr::new("1234.pts-0.host"))
        ));

        let tc = ColorDepth::TrueColor;
        let a256 = ColorDepth::Ansi256;
        assert!(!should_probe_osc11(
            true,
            false,
            Some("xterm-256color"),
            tc,
            true,
            false,
            false
        ));
        assert!(!should_probe_osc11(
            false,
            true,
            Some("xterm-256color"),
            tc,
            true,
            false,
            false
        ));
        assert!(!should_probe_osc11(
            false,
            false,
            Some("dumb"),
            tc,
            true,
            false,
            false
        ));
        assert!(!should_probe_osc11(
            false,
            false,
            Some("linux"),
            tc,
            true,
            false,
            false
        ));
        assert!(!should_probe_osc11(
            false,
            false,
            Some("vt100"),
            tc,
            true,
            false,
            false
        ));
        assert!(!should_probe_osc11(
            false,
            false,
            Some("xterm-256color"),
            tc,
            false,
            false,
            false
        ));
        // SSH sessions, multiplexers (TMUX/STY), and 16-color terminals never emit OSC 11.
        assert!(!should_probe_osc11(
            false,
            false,
            Some("xterm-256color"),
            tc,
            true,
            true,
            false
        ));
        assert!(!should_probe_osc11(
            false,
            false,
            Some("xterm-256color"),
            tc,
            true,
            false,
            true
        ));
        assert!(!should_probe_osc11(
            false,
            false,
            Some("xterm"),
            ColorDepth::Ansi16,
            true,
            false,
            false
        ));
        assert!(should_probe_osc11(
            false,
            false,
            Some("xterm-256color"),
            a256,
            true,
            false,
            false
        ));
        assert!(should_probe_osc11(
            false,
            false,
            Some("xterm-256color"),
            tc,
            true,
            false,
            false
        ));
    }

    fn color_to_rgb(color: Color) -> (u8, u8, u8) {
        match color {
            Color::Rgb(r, g, b) => (r, g, b),
            Color::Indexed(idx) if idx >= 16 => {
                if idx < 232 {
                    const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
                    let n = usize::from(idx - 16);
                    (LEVELS[n / 36], LEVELS[(n / 6) % 6], LEVELS[n % 6])
                } else {
                    let v = 8 + (idx - 232) * 10;
                    (v, v, v)
                }
            }
            other => panic!("expected Rgb or Indexed(16..=255), got {other:?}"),
        }
    }

    fn wcag_contrast(a: (u8, u8, u8), b: (u8, u8, u8)) -> f64 {
        let linear = |channel: u8| {
            let s = f64::from(channel) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        let lum = |(r, g, b)| 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b);
        let (l1, l2) = (lum(a), lum(b));
        let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn elevated_palettes_meet_wcag_aa_contrast_across_all_surfaces() {
        let cases = [
            (
                "TrueColor Dark",
                Theme::resolve(ThemePolarity::Dark, ColorDepth::TrueColor, false),
                (0x23, 0x26, 0x29),
                (0xEF, 0xF0, 0xF1),
            ),
            (
                "TrueColor Light",
                Theme::resolve(ThemePolarity::Light, ColorDepth::TrueColor, false),
                (0xEF, 0xF0, 0xF1),
                (0x23, 0x26, 0x29),
            ),
            (
                "Ansi256 Dark",
                Theme::resolve(ThemePolarity::Dark, ColorDepth::Ansi256, false),
                (0x23, 0x26, 0x29),
                (0xEF, 0xF0, 0xF1),
            ),
            (
                "Ansi256 Light",
                Theme::resolve(ThemePolarity::Light, ColorDepth::Ansi256, false),
                (0xEF, 0xF0, 0xF1),
                (0x23, 0x26, 0x29),
            ),
        ];

        for (label, theme, base, default_text) in cases {
            let surfaces = [
                ("base", base),
                ("bg_elevated", color_to_rgb(theme.bg_elevated)),
                ("bg_selected", color_to_rgb(theme.bg_selected)),
                ("bg_hover", color_to_rgb(theme.bg_hover)),
            ];
            let foregrounds = [
                ("text", default_text),
                ("accent", color_to_rgb(theme.accent)),
                ("blue", color_to_rgb(theme.blue)),
                ("ok", color_to_rgb(theme.ok)),
                ("warn", color_to_rgb(theme.warn)),
                ("err", color_to_rgb(theme.err)),
                ("muted", color_to_rgb(theme.muted)),
            ];
            for (fg_name, fg) in foregrounds {
                for (bg_name, bg) in surfaces {
                    let ratio = wcag_contrast(fg, bg);
                    assert!(
                        ratio >= 4.5,
                        "{label}: {fg_name} {fg:?} on {bg_name} {bg:?} contrast {ratio:.2}:1 < 4.5:1"
                    );
                }
            }
            let border_ratio = wcag_contrast(color_to_rgb(theme.border_muted), base);
            assert!(
                border_ratio >= 3.0,
                "{label}: border_muted on base contrast {border_ratio:.2}:1 < 3.0:1"
            );

            for (btn_name, style) in [
                ("btn_primary", theme.btn_primary_style(false)),
                ("btn_destructive", theme.btn_destructive_style(false)),
                ("chrome_pill", theme.chrome_pill_style()),
                ("chrome_pill_active", theme.chrome_pill_active_style()),
                ("btn_secondary_key", theme.btn_secondary_key_style(false)),
                (
                    "btn_secondary_key_hover",
                    theme.btn_secondary_key_style(true),
                ),
                (
                    "btn_secondary_on_card_key",
                    theme.btn_secondary_on_card_key_style(false),
                ),
                (
                    "btn_secondary_on_card_key_hover",
                    theme.btn_secondary_on_card_key_style(true),
                ),
            ] {
                let fg = style.fg.map(color_to_rgb).unwrap_or(default_text);
                let bg = style.bg.map(color_to_rgb).unwrap_or(base);
                let ratio = wcag_contrast(fg, bg);
                assert!(
                    ratio >= 4.5,
                    "{label}: {btn_name} {fg:?} on {bg:?} contrast {ratio:.2}:1 < 4.5:1"
                );
            }
            for (btn_name, style) in [
                ("btn_secondary", theme.btn_secondary_style(false)),
                ("btn_secondary_hover", theme.btn_secondary_style(true)),
                (
                    "btn_secondary_on_card",
                    theme.btn_secondary_on_card_style(false),
                ),
                (
                    "btn_secondary_on_card_hover",
                    theme.btn_secondary_on_card_style(true),
                ),
            ] {
                let bg = style.bg.map(color_to_rgb).unwrap_or(base);
                let ratio = wcag_contrast(default_text, bg);
                assert!(
                    ratio >= 4.5,
                    "{label}: {btn_name} default_text on {bg:?} contrast {ratio:.2}:1 < 4.5:1"
                );
            }
        }
    }

    #[test]
    fn monochrome_and_high_contrast_emit_zero_hue_colors() {
        for theme in [
            Theme::resolve(ThemePolarity::Dark, ColorDepth::Monochrome, false),
            Theme::resolve(ThemePolarity::Light, ColorDepth::Monochrome, false),
            Theme::resolve(ThemePolarity::Dark, ColorDepth::TrueColor, true),
            Theme::resolve(ThemePolarity::Light, ColorDepth::TrueColor, true),
        ] {
            assert_eq!(theme.fg_primary, Color::Reset);
            assert_eq!(theme.accent, Color::Reset);
            assert_eq!(theme.ok, Color::Reset);
            assert_eq!(theme.warn, Color::Reset);
            assert_eq!(theme.err, Color::Reset);
            assert_eq!(theme.bg_elevated, Color::Reset);
            assert_eq!(theme.bg_selected, Color::Reset);
            assert_eq!(theme.bg_scrim, Color::Reset);
            assert_eq!(theme.bg_shadow, Color::Reset);
            assert!(!theme.uses_surface_elevation());
        }
    }

    #[test]
    fn light_palettes_meet_wcag_aa_contrast_on_silver_and_probed_light_backgrounds() {
        // Unprobed Light (e.g. COLORFGBG=0;7) must meet WCAG AA on BOTH Breeze Light
        // (#EFF0F1) and standard silver (#C0C0C0) terminals.
        for (label, depth) in [
            ("TrueColor", ColorDepth::TrueColor),
            ("Ansi256", ColorDepth::Ansi256),
        ] {
            let unprobed = Theme::resolve(ThemePolarity::Light, depth, false);
            for (bg_name, bg) in [
                ("Breeze Light #EFF0F1", (0xEF, 0xF0, 0xF1)),
                ("Silver #C0C0C0", (0xC0, 0xC0, 0xC0)),
            ] {
                for (fg_name, fg) in [
                    ("accent", color_to_rgb(unprobed.accent)),
                    ("blue", color_to_rgb(unprobed.blue)),
                    ("ok", color_to_rgb(unprobed.ok)),
                    ("warn", color_to_rgb(unprobed.warn)),
                    ("err", color_to_rgb(unprobed.err)),
                    ("muted", color_to_rgb(unprobed.muted)),
                ] {
                    let ratio = wcag_contrast(fg, bg);
                    assert!(
                        ratio >= 4.5,
                        "unprobed {label} Light: {fg_name} {fg:?} on {bg_name} {bg:?} contrast {ratio:.2}:1 < 4.5:1"
                    );
                }
                let border_ratio = wcag_contrast(color_to_rgb(unprobed.border_muted), bg);
                assert!(
                    border_ratio >= 3.0,
                    "unprobed {label} Light: border_muted on {bg_name} contrast {border_ratio:.2}:1 < 3.0:1"
                );
            }

            // Measured OSC 11 light backgrounds down to the light/dark threshold (#808080)
            // adapt foregrounds to keep >= 4.5:1 (and border >= 3.0:1) across both the
            // measured base and all elevated surfaces.
            for (bg_name, probed_bg) in [
                ("#EFF0F1", (0xEF, 0xF0, 0xF1)),
                ("#C0C0C0", (0xC0, 0xC0, 0xC0)),
                ("#A0A0A0", (0xA0, 0xA0, 0xA0)),
                ("#808080", (0x80, 0x80, 0x80)),
            ] {
                assert_eq!(classify_rgb_polarity(probed_bg), ThemePolarity::Light);
                let theme =
                    Theme::resolve_with_bg(ThemePolarity::Light, depth, false, Some(probed_bg));
                let surfaces = [
                    ("probed_base", probed_bg),
                    ("bg_elevated", color_to_rgb(theme.bg_elevated)),
                    ("bg_selected", color_to_rgb(theme.bg_selected)),
                    ("bg_hover", color_to_rgb(theme.bg_hover)),
                ];
                for (fg_name, fg) in [
                    ("accent", color_to_rgb(theme.accent)),
                    ("blue", color_to_rgb(theme.blue)),
                    ("ok", color_to_rgb(theme.ok)),
                    ("warn", color_to_rgb(theme.warn)),
                    ("err", color_to_rgb(theme.err)),
                    ("muted", color_to_rgb(theme.muted)),
                ] {
                    for (surf_name, bg) in surfaces {
                        let ratio = wcag_contrast(fg, bg);
                        assert!(
                            ratio >= 4.5,
                            "{label} Light ({bg_name}): {fg_name} {fg:?} on {surf_name} {bg:?} contrast {ratio:.2}:1 < 4.5:1"
                        );
                    }
                }
                let border_ratio = wcag_contrast(color_to_rgb(theme.border_muted), probed_bg);
                assert!(
                    border_ratio >= 3.0,
                    "{label} Light ({bg_name}): border_muted contrast {border_ratio:.2}:1 < 3.0:1"
                );
            }
        }

        // High-contrast and Monochrome still emit zero hue colors even when OSC 11 returns #C0C0C0.
        let hc = Theme::resolve_with_bg(
            ThemePolarity::Light,
            ColorDepth::TrueColor,
            true,
            Some((0xC0, 0xC0, 0xC0)),
        );
        assert_eq!(hc.accent, Color::Reset);
        assert_eq!(hc.muted, Color::Reset);
        assert!(!hc.uses_surface_elevation());

        let mono = Theme::resolve_with_bg(
            ThemePolarity::Light,
            ColorDepth::Monochrome,
            false,
            Some((0xC0, 0xC0, 0xC0)),
        );
        assert_eq!(mono.accent, Color::Reset);
        assert!(!mono.uses_surface_elevation());
    }

    #[test]
    fn measured_bg_sweep_meets_wcag_aa_across_all_256_grays_and_saturated_colors() {
        // Every neutral gray 0..=255 (including #777777..#7F7F7F where encoded
        // brightness 128 previously failed all 6 inks) and saturated inputs
        // like #FF00FF must achieve >= 4.5:1 for all 6 semantic text roles and
        // >= 3.0:1 for border_muted in both TrueColor and Ansi256.
        let mut inputs: Vec<(String, (u8, u8, u8))> = (0u8..=255)
            .map(|g| (format!("#{g:02X}{g:02X}{g:02X}"), (g, g, g)))
            .collect();
        inputs.extend([
            ("#FF00FF".to_string(), (0xFF, 0x00, 0xFF)),
            ("#00FF00".to_string(), (0x00, 0xFF, 0x00)),
            ("#FFFF00".to_string(), (0xFF, 0xFF, 0x00)),
            ("#00FFFF".to_string(), (0x00, 0xFF, 0xFF)),
            ("#FF0000".to_string(), (0xFF, 0x00, 0x00)),
            ("#0000FF".to_string(), (0x00, 0x00, 0xFF)),
            ("#FF8000".to_string(), (0xFF, 0x80, 0x00)),
            ("#8000FF".to_string(), (0x80, 0x00, 0xFF)),
            ("#232629".to_string(), (0x23, 0x26, 0x29)),
            ("#EFF0F1".to_string(), (0xEF, 0xF0, 0xF1)),
        ]);

        // Linear luminance places #777777, #7F7F7F, and #FF00FF on the Light
        // branch where black beats white by WCAG 2.2 contrast.
        assert_eq!(
            classify_rgb_polarity((0x75, 0x75, 0x75)),
            ThemePolarity::Dark
        );
        assert_eq!(
            classify_rgb_polarity((0x77, 0x77, 0x77)),
            ThemePolarity::Light
        );
        assert_eq!(
            classify_rgb_polarity((0x7F, 0x7F, 0x7F)),
            ThemePolarity::Light
        );
        assert_eq!(
            classify_rgb_polarity((0xFF, 0x00, 0xFF)),
            ThemePolarity::Light
        );

        for (depth_label, depth) in [
            ("TrueColor", ColorDepth::TrueColor),
            ("Ansi256", ColorDepth::Ansi256),
        ] {
            for (bg_name, bg) in &inputs {
                let polarity = classify_rgb_polarity(*bg);
                let theme = Theme::resolve_with_bg(polarity, depth, false, Some(*bg));
                let surfaces = [
                    ("base", *bg),
                    ("bg_elevated", color_to_rgb(theme.bg_elevated)),
                    ("bg_selected", color_to_rgb(theme.bg_selected)),
                    ("bg_hover", color_to_rgb(theme.bg_hover)),
                ];
                for (fg_name, fg) in [
                    ("fg_primary", color_to_rgb(theme.fg_primary)),
                    ("accent", color_to_rgb(theme.accent)),
                    ("blue", color_to_rgb(theme.blue)),
                    ("ok", color_to_rgb(theme.ok)),
                    ("warn", color_to_rgb(theme.warn)),
                    ("err", color_to_rgb(theme.err)),
                    ("muted", color_to_rgb(theme.muted)),
                ] {
                    for (surf_name, surf) in surfaces {
                        let ratio = wcag_contrast(fg, surf);
                        assert!(
                            ratio >= 4.5,
                            "{depth_label} {bg_name} ({polarity:?}): {fg_name} {fg:?} on {surf_name} {surf:?} contrast {ratio:.4}:1 < 4.5:1"
                        );
                    }
                }
                // Explicit fg/bg style pairs for elevated/selected surfaces must
                // never omit fg (which would cause white-on-white on mid-gray
                // terminals like #777777 that classify as Light).
                for (style_name, style) in [
                    ("list_selection_style", theme.list_selection_style()),
                    ("card_surface_style", theme.card_surface_style()),
                    (
                        "btn_secondary_style(rest)",
                        theme.btn_secondary_style(false),
                    ),
                    (
                        "btn_secondary_style(hover)",
                        theme.btn_secondary_style(true),
                    ),
                    (
                        "btn_secondary_on_card_style(rest)",
                        theme.btn_secondary_on_card_style(false),
                    ),
                    (
                        "btn_secondary_on_card_style(hover)",
                        theme.btn_secondary_on_card_style(true),
                    ),
                ] {
                    let fg = style.fg.unwrap_or_else(|| {
                        panic!("{depth_label} {bg_name}: {style_name} must set explicit fg")
                    });
                    let bg = style.bg.unwrap_or_else(|| {
                        panic!("{depth_label} {bg_name}: {style_name} must set explicit bg")
                    });
                    assert_ne!(fg, Color::Reset, "{depth_label} {bg_name}: {style_name} fg");
                    let ratio = wcag_contrast(color_to_rgb(fg), color_to_rgb(bg));
                    assert!(
                        ratio >= 4.5,
                        "{depth_label} {bg_name}: {style_name} fg {fg:?} on bg {bg:?} contrast {ratio:.4}:1 < 4.5:1"
                    );
                }
                let border = color_to_rgb(theme.border_muted);
                for (surf_name, surf) in surfaces {
                    let ratio = wcag_contrast(border, surf);
                    assert!(
                        ratio >= 3.0,
                        "{depth_label} {bg_name} ({polarity:?}): border_muted {border:?} on {surf_name} {surf:?} contrast {ratio:.4}:1 < 3.0:1"
                    );
                }
            }

            // Even if a caller passes a mismatched polarity hint (Dark for #7F7F7F
            // or #FF00FF), resolve_with_bg switches the surface family so >= 4.5:1 holds.
            for bg in [(0x7F, 0x7F, 0x7F), (0xFF, 0x00, 0xFF)] {
                let recovered = Theme::resolve_with_bg(ThemePolarity::Dark, depth, false, Some(bg));
                assert_eq!(recovered.polarity, ThemePolarity::Light);
                for fg in [
                    recovered.accent,
                    recovered.blue,
                    recovered.ok,
                    recovered.warn,
                    recovered.err,
                    recovered.muted,
                ] {
                    assert!(wcag_contrast(color_to_rgb(fg), bg) >= 4.5);
                }
            }
        }
    }

    #[test]
    fn linux_console_theme_avoids_dim_and_low_contrast_vga_hues() {
        assert!(is_linux_console(Some("linux")));
        assert!(is_linux_console(Some("LINUX")));
        assert!(is_linux_console(Some("linux-16color")));
        assert!(!is_linux_console(Some("xterm-256color")));
        assert_eq!(
            detect_color_depth(false, Some("truecolor"), Some("linux")),
            ColorDepth::Ansi16
        );
        assert_eq!(
            detect_color_depth(true, Some("truecolor"), Some("linux")),
            ColorDepth::Monochrome
        );

        let console = Theme::resolve_linux_console(ColorDepth::Ansi16, false);
        assert!(console.linux_console);
        assert_eq!(console.border_type(), BorderType::Plain);
        assert!(!console.muted_style().add_modifier.contains(Modifier::DIM));
        assert!(!console
            .inactive_border_style()
            .add_modifier
            .contains(Modifier::DIM));
        assert!(!console
            .pill_inactive_style()
            .add_modifier
            .contains(Modifier::DIM));
        assert_ne!(console.muted, Color::DarkGray);
        assert_eq!(console.warn, Color::LightYellow);
        assert_eq!(console.err, Color::LightRed);
        assert_ne!(console.blue, Color::Blue);

        // NO_COLOR on TERM=linux still emits zero color SGR while keeping console-safe borders.
        let mono_console = Theme::resolve_linux_console(ColorDepth::Monochrome, false);
        assert!(mono_console.linux_console);
        assert_eq!(mono_console.border_type(), BorderType::Plain);
        assert_eq!(mono_console.accent, Color::Reset);
        assert_eq!(mono_console.warn, Color::Reset);
        assert!(!mono_console
            .muted_style()
            .add_modifier
            .contains(Modifier::DIM));
    }

    #[test]
    fn osc11_probe_absorbs_cold_terminal_reply_and_inflight_chunk_without_leaking() {
        use std::cell::Cell;

        assert!(
            OSC11_PROBE_TIMEOUT >= Duration::from_millis(300),
            "startup OSC 11 ceiling must cover cold terminal launch latency"
        );

        // 1. Cold-starting terminal answering at 180 ms (previously missed the 100 ms cutoff).
        let base = Instant::now();
        let clock = Cell::new(base);
        let mut step = 0usize;
        let reply = b"\x1b]11;rgb:2323/2626/2727\x1b\\\x1b[?62;1;4c";
        let buf = read_osc11_response_with(
            OSC11_PROBE_TIMEOUT,
            OSC11_INFLIGHT_GRACE,
            || clock.get(),
            |remaining, chunk| {
                step += 1;
                assert!(remaining >= Duration::from_millis(180));
                clock.set(clock.get() + Duration::from_millis(180));
                chunk[..reply.len()].copy_from_slice(reply);
                Osc11Poll::Data(reply.len())
            },
        );
        assert_eq!(step, 1, "DA1 terminator must exit immediately");
        assert_eq!(parse_osc11_rgb(&buf), Some((0x23, 0x26, 0x27)));
        assert!(response_has_da1_end(&buf));

        // 2. Chunked reply starting at 330 ms and finishing DA1 at 420 ms gets in-flight grace.
        let clock = Cell::new(base);
        let mut calls = 0usize;
        let part1 = b"\x1b]11;rgb:2323/";
        let part2 = b"2626/2727\x1b\\\x1b[?62;c";
        let buf = read_osc11_response_with(
            OSC11_PROBE_TIMEOUT,
            OSC11_INFLIGHT_GRACE,
            || clock.get(),
            |_remaining, chunk| {
                calls += 1;
                match calls {
                    1 => {
                        clock.set(clock.get() + Duration::from_millis(330));
                        chunk[..part1.len()].copy_from_slice(part1);
                        Osc11Poll::Data(part1.len())
                    }
                    2 => {
                        // Initial 350 ms window elapses before chunk 2 arrives.
                        clock.set(clock.get() + Duration::from_millis(20));
                        Osc11Poll::Timeout
                    }
                    3 => {
                        // Second chunk arrives 70 ms into the 150 ms in-flight grace.
                        clock.set(clock.get() + Duration::from_millis(70));
                        chunk[..part2.len()].copy_from_slice(part2);
                        Osc11Poll::Data(part2.len())
                    }
                    _ => panic!("unexpected extra poll after DA1 completion"),
                }
            },
        );
        assert_eq!(calls, 3);
        assert_eq!(parse_osc11_rgb(&buf), Some((0x23, 0x26, 0x27)));
        assert!(response_has_da1_end(&buf));
    }

    #[test]
    fn osc11_probe_stops_at_initial_timeout_when_silent_or_plain_text() {
        use std::cell::Cell;

        let base = Instant::now();
        // Silent terminal (no bytes) stops at the initial deadline without extra grace.
        let clock = Cell::new(base);
        let mut calls = 0usize;
        let buf = read_osc11_response_with(
            OSC11_PROBE_TIMEOUT,
            OSC11_INFLIGHT_GRACE,
            || clock.get(),
            |remaining, _chunk| {
                calls += 1;
                clock.set(clock.get() + remaining);
                Osc11Poll::Timeout
            },
        );
        assert_eq!(calls, 1);
        assert!(buf.is_empty());
        assert_eq!(clock.get().duration_since(base), OSC11_PROBE_TIMEOUT);

        // Plain user type-ahead without ESC does not trigger the in-flight escape grace.
        let clock = Cell::new(base);
        let mut calls = 0usize;
        let buf = read_osc11_response_with(
            OSC11_PROBE_TIMEOUT,
            OSC11_INFLIGHT_GRACE,
            || clock.get(),
            |remaining, chunk| {
                calls += 1;
                if calls == 1 {
                    clock.set(clock.get() + Duration::from_millis(50));
                    chunk[0] = b'j';
                    Osc11Poll::Data(1)
                } else {
                    clock.set(clock.get() + remaining);
                    Osc11Poll::Timeout
                }
            },
        );
        assert_eq!(calls, 2);
        assert_eq!(buf, b"j");
        assert_eq!(clock.get().duration_since(base), OSC11_PROBE_TIMEOUT);

        // EOF or poll error (`Osc11Poll::Stop`) exits immediately without grace even mid-escape.
        let clock = Cell::new(base);
        let mut calls = 0usize;
        let partial = b"\x1b]11;rgb:";
        let buf = read_osc11_response_with(
            OSC11_PROBE_TIMEOUT,
            OSC11_INFLIGHT_GRACE,
            || clock.get(),
            |_remaining, chunk| {
                calls += 1;
                if calls == 1 {
                    clock.set(clock.get() + Duration::from_millis(20));
                    chunk[..partial.len()].copy_from_slice(partial);
                    Osc11Poll::Data(partial.len())
                } else {
                    Osc11Poll::Stop
                }
            },
        );
        assert_eq!(calls, 2);
        assert_eq!(buf, partial);
        assert_eq!(clock.get().duration_since(base), Duration::from_millis(20));

        // Zero-byte EOF (`Osc11Poll::Data(0)`) exits immediately without grace.
        let clock = Cell::new(base);
        let mut calls = 0usize;
        let buf = read_osc11_response_with(
            OSC11_PROBE_TIMEOUT,
            OSC11_INFLIGHT_GRACE,
            || clock.get(),
            |_remaining, chunk| {
                calls += 1;
                if calls == 1 {
                    chunk[..partial.len()].copy_from_slice(partial);
                    Osc11Poll::Data(partial.len())
                } else {
                    Osc11Poll::Data(0)
                }
            },
        );
        assert_eq!(calls, 2);
        assert_eq!(buf, partial);

        // Zero initial timeout exits immediately without polling.
        let clock = Cell::new(base);
        let buf = read_osc11_response_with(
            Duration::ZERO,
            OSC11_INFLIGHT_GRACE,
            || clock.get(),
            |_remaining, _chunk| panic!("zero timeout must not poll"),
        );
        assert!(buf.is_empty());
    }

    #[test]
    fn osc11_probe_recomputes_budget_on_eintr_caps_grace_once_and_clamps_bytes() {
        use std::cell::Cell;

        let base = Instant::now();

        // 1. Repeated EINTR shrinks `remaining` against the phase budget and never stretches it.
        let clock = Cell::new(base);
        let mut seen_remaining = Vec::new();
        let buf = read_osc11_response_with(
            Duration::from_millis(350),
            Duration::from_millis(150),
            || clock.get(),
            |remaining, _chunk| {
                seen_remaining.push(remaining);
                clock.set(clock.get() + Duration::from_millis(100));
                Osc11Poll::Interrupted
            },
        );
        assert!(buf.is_empty());
        assert_eq!(
            seen_remaining,
            vec![
                Duration::from_millis(350),
                Duration::from_millis(250),
                Duration::from_millis(150),
                Duration::from_millis(50),
            ]
        );

        // 2. Stalled partial escape uses the 150 ms grace at most once (including via remaining==0).
        let clock = Cell::new(base);
        let mut calls = 0usize;
        let partial = b"\x1b]11;rgb:2323/";
        let buf = read_osc11_response_with(
            Duration::from_millis(350),
            Duration::from_millis(150),
            || clock.get(),
            |remaining, chunk| {
                calls += 1;
                if calls == 1 {
                    // Arrive right at the initial 350 ms mark so the next loop hits remaining.is_zero().
                    clock.set(clock.get() + remaining);
                    chunk[..partial.len()].copy_from_slice(partial);
                    Osc11Poll::Data(partial.len())
                } else {
                    assert_eq!(remaining, Duration::from_millis(150));
                    clock.set(clock.get() + remaining);
                    Osc11Poll::Timeout
                }
            },
        );
        assert_eq!(calls, 2);
        assert_eq!(buf, partial);
        assert_eq!(clock.get().duration_since(base), Duration::from_millis(500));

        // 3. Oversized Data(n) clamps safely to chunk.len() and stops at OSC11_MAX_RESPONSE_BYTES.
        let clock = Cell::new(base);
        let mut calls = 0usize;
        let buf = read_osc11_response_with(
            Duration::from_millis(350),
            Duration::from_millis(150),
            || clock.get(),
            |_remaining, chunk| {
                calls += 1;
                chunk.fill(b'x');
                Osc11Poll::Data(chunk.len() + 32)
            },
        );
        assert_eq!(calls, 4);
        assert_eq!(buf.len(), OSC11_MAX_RESPONSE_BYTES);
    }
}
