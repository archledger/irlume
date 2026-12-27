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
use ratatui::widgets::Shadow;
use ratatui::Frame;
use std::sync::OnceLock;
#[cfg(not(test))]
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

impl Theme {
    /// Resolve a palette for the given polarity, color depth, and contrast mode.
    pub(super) fn resolve(polarity: ThemePolarity, depth: ColorDepth, high_contrast: bool) -> Self {
        let chip = Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD);
        if depth == ColorDepth::Monochrome || high_contrast {
            return Self {
                polarity,
                depth,
                high_contrast,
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
        match (depth, polarity) {
            (ColorDepth::TrueColor, ThemePolarity::Dark) => Self {
                polarity,
                depth,
                high_contrast: false,
                // Breeze Dark-aligned WCAG AA foregrounds on dark surfaces.
                accent: Color::Rgb(61, 174, 233),        // #3DAEE9
                blue: Color::Rgb(96, 165, 250),          // #60A5FA
                ok: Color::Rgb(52, 211, 153),            // #34D399
                err: Color::Rgb(252, 165, 165),          // #FCA5A5
                warn: Color::Rgb(251, 191, 36),          // #FBBF24
                muted: Color::Rgb(148, 163, 184),        // #94A3B8
                bg_elevated: Color::Rgb(42, 46, 50),     // #2A2E32
                bg_selected: Color::Rgb(36, 59, 74),     // #243B4A
                bg_hover: Color::Rgb(49, 54, 59),        // #31363B
                bg_scrim: Color::Rgb(24, 27, 30),        // #181B1E
                bg_shadow: Color::Rgb(15, 17, 19),       // #0F1113
                border_muted: Color::Rgb(124, 136, 150), // #7C8896
                chip,
            },
            (ColorDepth::TrueColor, ThemePolarity::Light) => Self {
                polarity,
                depth,
                high_contrast: false,
                // Breeze Light-aligned WCAG AA foregrounds on light surfaces.
                accent: Color::Rgb(11, 105, 163),        // #0B69A3
                blue: Color::Rgb(29, 78, 216),           // #1D4ED8
                ok: Color::Rgb(18, 110, 52),             // #126E34
                err: Color::Rgb(198, 40, 40),            // #C62828
                warn: Color::Rgb(154, 71, 7),            // #9A4707
                muted: Color::Rgb(92, 102, 112),         // #5C6670
                bg_elevated: Color::Rgb(255, 255, 255),  // #FFFFFF
                bg_selected: Color::Rgb(215, 236, 250),  // #D7ECFA
                bg_hover: Color::Rgb(227, 231, 234),     // #E3E7EA
                bg_scrim: Color::Rgb(220, 224, 228),     // #DCE0E4
                bg_shadow: Color::Rgb(189, 195, 200),    // #BDC3C8
                border_muted: Color::Rgb(104, 115, 126), // #68737E
                chip,
            },
            (ColorDepth::Ansi256, ThemePolarity::Dark) => Self {
                polarity,
                depth,
                high_contrast: false,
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
                accent: Color::Indexed(25),
                blue: Color::Indexed(26),
                ok: Color::Indexed(22),
                err: Color::Indexed(124),
                warn: Color::Indexed(94),
                muted: Color::Indexed(240),
                bg_elevated: Color::Indexed(231),
                bg_selected: Color::Indexed(195),
                bg_hover: Color::Indexed(254),
                bg_scrim: Color::Indexed(253),
                bg_shadow: Color::Indexed(250),
                border_muted: Color::Indexed(243),
                chip,
            },
            // Ansi16 or unknown terminal polarity: keep terminal default
            // backgrounds so text stays readable on both light and dark themes.
            _ => Self {
                polarity,
                depth,
                high_contrast: false,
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
        }
    }

    /// True when the terminal has both a known light/dark polarity and enough
    /// color depth to paint layered surface fills safely without guessing.
    pub(super) fn uses_surface_elevation(self) -> bool {
        !self.high_contrast
            && matches!(self.depth, ColorDepth::TrueColor | ColorDepth::Ansi256)
            && matches!(self.polarity, ThemePolarity::Dark | ThemePolarity::Light)
    }

    /// Focused control/button style: reversed + bold (+ underline in high contrast).
    pub(super) fn selected_style(self) -> Style {
        if self.high_contrast {
            Style::new().add_modifier(Modifier::BOLD | Modifier::REVERSED | Modifier::UNDERLINED)
        } else {
            Style::new().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        }
    }

    /// Cohesive list row selection style: calm tinted surface on TrueColor/256
    /// terminals with known polarity, and unambiguous BOLD | REVERSED on
    /// monochrome, 16-color, high-contrast, or unknown-polarity terminals.
    pub(super) fn list_selection_style(self) -> Style {
        if self.uses_surface_elevation() {
            Style::new()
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
        Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD | Modifier::UNDERLINED)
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
        } else if self.high_contrast {
            Style::new()
        } else {
            Style::new().dim()
        }
    }

    /// Secondary/muted prose style: uses `fg(self.muted)` on elevated surfaces,
    /// plain un-dimmed text in `--high-contrast` (never `Modifier::DIM`), and
    /// `Modifier::DIM` on legacy 16-color / monochrome terminals.
    pub(super) fn muted_style(self) -> Style {
        if self.uses_surface_elevation() {
            Style::new().fg(self.muted)
        } else if self.high_contrast {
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
        } else if self.high_contrast {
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

    /// Single-layer elevated card background fill.
    pub(super) fn card_surface_style(self) -> Style {
        if self.uses_surface_elevation() {
            Style::new().bg(self.bg_elevated)
        } else {
            Style::new()
        }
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
            let mut style = Style::new().bg(bg);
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
            let mut style = Style::new().bg(bg);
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
    /// `Modifier::DIM` in `--high-contrast`).
    pub(super) fn modal_shadow(self) -> Shadow {
        let style = if self.uses_surface_elevation() {
            Style::new()
                .bg(self.bg_shadow)
                .fg(self.muted)
                .add_modifier(Modifier::DIM)
        } else if self.high_contrast {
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

/// Classify an OSC 11 reply as light or dark using ITU-R BT.709 luminance.
pub(super) fn parse_osc11_polarity(response: &[u8]) -> Option<ThemePolarity> {
    let (r, g, b) = parse_osc11_rgb(response)?;
    let luminance = 2126 * u32::from(r) + 7152 * u32::from(g) + 722 * u32::from(b);
    Some(if luminance >= 128 * 10_000 {
        ThemePolarity::Light
    } else {
        ThemePolarity::Dark
    })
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

/// Probe terminal background polarity via a DA1-fenced OSC 11 query with a
/// 100 ms local ceiling. Never compiled into unit tests.
#[cfg(not(test))]
fn probe_osc11_polarity(timeout: Duration) -> Option<ThemePolarity> {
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
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::with_capacity(128);
    let mut chunk = [0u8; 64];
    while buf.len() < 256 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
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
                continue;
            }
            break;
        }
        if rc == 0 || (pfd.revents & libc::POLLIN) == 0 {
            break;
        }
        match stdin.read(&mut chunk) {
            Ok(0) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
            Ok(n) => {
                let take = n.min(256 - buf.len());
                buf.extend_from_slice(&chunk[..take]);
                if response_has_da1_end(&buf) {
                    break;
                }
            }
        }
    }
    parse_osc11_polarity(&buf)
}

fn detect_from_env(high_contrast: bool, probed: Option<ThemePolarity>) -> Theme {
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let colorterm = std::env::var("COLORTERM").ok();
    let term = std::env::var("TERM").ok();
    let depth = detect_color_depth(no_color, colorterm.as_deref(), term.as_deref());
    let polarity = if depth == ColorDepth::Monochrome || high_contrast {
        ThemePolarity::AnsiFallback
    } else {
        probed
            .or_else(|| {
                std::env::var("COLORFGBG")
                    .ok()
                    .and_then(|value| parse_colorfgbg(&value))
            })
            .unwrap_or(ThemePolarity::AnsiFallback)
    };
    Theme::resolve(polarity, depth, high_contrast)
}

/// Initialize the process-wide TUI theme once at startup (after raw mode is
/// enabled so the DA1-fenced OSC 11 reply is not echoed to the terminal).
pub(super) fn init_runtime_theme(high_contrast: bool) {
    let _ = RUNTIME_THEME.get_or_init(|| {
        #[cfg(not(test))]
        let probed = {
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
                probe_osc11_polarity(Duration::from_millis(100))
            } else {
                None
            }
        };
        #[cfg(test)]
        let probed = None;
        detect_from_env(high_contrast, probed)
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
            if !theme.high_contrast {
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
}
