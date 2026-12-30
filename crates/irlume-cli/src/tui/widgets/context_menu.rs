// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Elevated right-click / `Shift+F10` context popover for TUI screens
//! (Faces, Cameras, Diagnostics, Login & Apps) and gated OSC 52 clipboard copy.
//!
//! Every mutating, root, or camera-opening item routes through the screen's
//! existing confirmation or input modal (`ConfirmAct` / `Pending`), never
//! executing a mutation directly from the menu.

use crate::tui::diagnostics::DiagnosticFixId;
#[cfg(not(test))]
use std::io::{IsTerminal, Write};

/// Maximum UTF-8 byte length allowed for an OSC 52 clipboard sequence.
const MAX_OSC52_BYTES: usize = 512;

/// One action triggered from a page context menu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::tui) enum PageContextAction {
    /// Dispatch an ordinary screen key through the screen's existing handler
    /// (which opens the confirmation or input modal for any mutation/camera op).
    TriggerKey(char),
    /// Open or expand details (`Enter`), which never mutates.
    OpenDetails,
    /// Open or collapse details for a specific Diagnostics check, bound to the
    /// check label and repair identity observed when the menu opened.
    OpenDiagnosticDetails {
        label: String,
        fix_id: DiagnosticFixId,
    },
    /// Run the repair for a specific Diagnostics check, bound to the check
    /// label and repair identity observed when the menu opened so a background
    /// refresh cannot redirect the menu onto a different check.
    FixDiagnosticCheck {
        label: String,
        fix_id: DiagnosticFixId,
    },
    /// Open a confirmation dialog before engaging the camera to add scans,
    /// bound to the `profile_generation` observed when the menu opened.
    ConfirmImproveProfile {
        profile: String,
        generation: Option<[u8; 16]>,
    },
    /// Open a confirmation dialog before engaging the camera for RGB recognition test.
    ConfirmTestRecognition,
    /// Copy a read-only CLI command via gated OSC 52, with Activity + toast fallback.
    CopyCliCommand(String),
}

/// One selectable row in [`PageContextMenu`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::tui) struct PageContextMenuItem {
    pub label: String,
    pub shortcut_hint: Option<&'static str>,
    pub action: PageContextAction,
}

impl PageContextMenuItem {
    pub(in crate::tui) fn key(label: impl Into<String>, hint: &'static str, ch: char) -> Self {
        Self {
            label: label.into(),
            shortcut_hint: Some(hint),
            action: PageContextAction::TriggerKey(ch),
        }
    }

    pub(in crate::tui) fn details(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            shortcut_hint: Some("Enter"),
            action: PageContextAction::OpenDetails,
        }
    }

    pub(in crate::tui) fn diagnostic_details(
        label: impl Into<String>,
        check_label: String,
        fix_id: DiagnosticFixId,
    ) -> Self {
        Self {
            label: label.into(),
            shortcut_hint: Some("Enter"),
            action: PageContextAction::OpenDiagnosticDetails {
                label: check_label,
                fix_id,
            },
        }
    }

    pub(in crate::tui) fn diagnostic_fix(check_label: String, fix_id: DiagnosticFixId) -> Self {
        Self {
            label: "Fix Selected Issue…".into(),
            shortcut_hint: Some("f"),
            action: PageContextAction::FixDiagnosticCheck {
                label: check_label,
                fix_id,
            },
        }
    }

    pub(in crate::tui) fn confirm_improve(profile: String, generation: Option<[u8; 16]>) -> Self {
        Self {
            label: "Improve Recognition (add scans)…".into(),
            shortcut_hint: Some("a"),
            action: PageContextAction::ConfirmImproveProfile {
                profile,
                generation,
            },
        }
    }

    pub(in crate::tui) fn confirm_test_rgb() -> Self {
        Self {
            label: "Test Recognition (RGB)…".into(),
            shortcut_hint: Some("i"),
            action: PageContextAction::ConfirmTestRecognition,
        }
    }

    pub(in crate::tui) fn copy_cli(command: impl Into<String>) -> Self {
        Self {
            label: "Copy CLI command".into(),
            shortcut_hint: None,
            action: PageContextAction::CopyCliCommand(command.into()),
        }
    }
}

/// Floating elevated popover anchored near a right-clicked row or keyboard
/// `Shift+F10` target on Faces, Cameras, Diagnostics, or Login & Apps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::tui) struct PageContextMenu {
    pub title: String,
    pub anchor_x: u16,
    pub anchor_y: u16,
    pub selected: usize,
    pub items: Vec<PageContextMenuItem>,
}

impl PageContextMenu {
    /// Return the Diagnostics check identity `(check_label, fix_id)` bound to
    /// this context menu, if it was opened for a Diagnostics check row.
    pub(in crate::tui) fn diagnostic_binding(&self) -> Option<(&str, &DiagnosticFixId)> {
        self.items.iter().find_map(|item| match &item.action {
            PageContextAction::OpenDiagnosticDetails { label, fix_id }
            | PageContextAction::FixDiagnosticCheck { label, fix_id } => {
                Some((label.as_str(), fix_id))
            }
            _ => None,
        })
    }
}

/// Gate OSC 52 clipboard emission on terminal capability and non-multiplexed
/// local TTY safety: skip `dumb`, Linux VT (`linux`), `vt*`, `TMUX`, and `STY`.
pub(in crate::tui) fn osc52_supported_env(
    term: Option<&str>,
    tmux: Option<&str>,
    sty: Option<&str>,
) -> bool {
    if tmux.is_some_and(|v| !v.is_empty()) || sty.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    crate::tui::terminal_modes_allowed_env(term)
}

/// Format an OSC 52 sequence copying `text` to the system clipboard, returning
/// `None` if `text` contains control characters or exceeds [`MAX_OSC52_BYTES`].
pub(in crate::tui) fn format_osc52_sequence(text: &str) -> Option<String> {
    if text.is_empty() || text.len() > MAX_OSC52_BYTES || text.chars().any(char::is_control) {
        return None;
    }
    let encoded = crate::tui::views::settings_controls::encode_base64(text.as_bytes());
    Some(format!("\x1b]52;c;{encoded}\x07"))
}

/// Result of a gated OSC 52 clipboard copy attempt so originating sheets can
/// surface inline status without relying on toasts hidden behind the sheet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum CopyOutcome {
    /// OSC 52 sequence was written to the terminal (clipboard contents cannot be verified).
    SentToClipboard,
    /// OSC 52 was unavailable; safe text was echoed into Session Activity as fallback.
    FallbackLogged,
    /// OSC 52 was unavailable and raw text was intentionally not echoed.
    Unavailable,
}

/// Attempt to copy `text` via OSC 52 if the current terminal environment and
/// interactive TTY support it cleanly. Returns the emitted OSC 52 sequence on
/// success (so test harnesses can record it without duplicating formatting),
/// or `None` when callers should fall back to Activity/toast output.
pub(in crate::tui) fn copy_via_osc52(text: &str) -> Option<String> {
    let term = std::env::var("TERM").ok();
    let tmux = std::env::var("TMUX").ok();
    let sty = std::env::var("STY").ok();
    if !osc52_supported_env(term.as_deref(), tmux.as_deref(), sty.as_deref()) {
        return None;
    }
    let seq = format_osc52_sequence(text)?;
    #[cfg(not(test))]
    {
        if !std::io::stdout().is_terminal() {
            return None;
        }
        let mut out = std::io::stdout();
        (out.write_all(seq.as_bytes()).is_ok() && out.flush().is_ok()).then_some(seq)
    }
    #[cfg(test)]
    {
        Some(seq)
    }
}
