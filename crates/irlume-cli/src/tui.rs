// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! `irlume tui`: keyboard-driven setup/management over the `irlumed` socket.
//!
//! Layout & feel follow a system-settings app: stable, grouped navigation; a
//! focused Overview that names the next useful action; contextual activity
//! history; and a compact action footer. Enrollment uses text cues and a
//! pixel-free framing guide with a 3-2-1 countdown and auto-capture. Camera
//! work stays in the daemon.

mod actions;
mod activity;
mod attempts;
pub(crate) mod dates;
mod diagnostics;
mod framing_viewfinder;
mod freshness;
mod input;
mod launch;
mod observations;
mod polling;
mod render;
#[cfg(test)]
pub(crate) mod sheets;
#[cfg(not(test))]
mod sheets;
mod theme;
mod ui_prefs;
mod views;
mod widgets;
mod workers;
use attempts::AttemptsReply;
use diagnostics::*;
use freshness::{Freshness, RefreshCycle, Source, Worker};
use observations::*;
use render::*;
use sheets::{
    AuthTestSheet, CameraDiagSheet, DoctorFilter, DoctorSheet, LogLevelFilter, LogsDrawer,
    SupportReportSheet,
};
use theme::{dim_backdrop, th};
use widgets::{PageContextAction, PageContextMenu, PageContextMenuItem, TextCursor, TextInput};
use workers::*;

use crate::backend_control::{BackendObservation, LiteRtEligibility, TierLine};
use irlume_common::backend::{Backend, SelectionError};
use irlume_common::backend_platform::Tier;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Clear, List, ListItem, ListState, Paragraph, Scrollbar,
    ScrollbarOrientation, ScrollbarState, Wrap,
};
use ratatui::Frame;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use irlume_common::{FramingPosition, PositionReport, ProfileSummary, Request, Response};

/// Reverse the terminal's own foreground/background for a visible focus cue.
fn selected_style() -> Style {
    th().selected_style()
}

/// Cohesive row selection style for lists (tinted elevation surface on
/// TrueColor/256-color terminals with known polarity, BOLD | REVERSED on
/// monochrome/16-color/high-contrast).
fn list_selection_style() -> Style {
    th().list_selection_style()
}

/// Terminal-native pointer hover highlight for rows, links, and switches.
fn hover_style() -> Style {
    th().hover_style()
}

/// Terminal-native pointer hover highlight for buttons and chips.
fn button_hover_style() -> Style {
    th().button_hover_style()
}

/// Fixed 0-9 jump shortcut for each navigable section (ADR-0030 §1.3).
fn section_digit(screen: usize) -> Option<char> {
    match screen {
        SC_WELCOME => Some('1'),
        SC_PROFILES => Some('2'),
        SC_KEYRING => Some('3'),
        SC_RECOVERY => Some('4'),
        SC_PAM => Some('5'),
        SC_REPAIR => Some('6'),
        SC_CAMERAS => Some('7'),
        SC_SETTINGS => Some('8'),
        SC_FINGERPRINT => Some('9'),
        SC_CAMERA_CONTROLS => Some('0'),
        _ => None,
    }
}

/// Distinguish secondary cancel/close/toggle buttons from the primary confirm/open action.
fn dialog_button_style(index: usize, count: usize) -> Style {
    if count > 1 && index + 1 < count {
        Style::new().fg(th().accent)
    } else {
        selected_style()
    }
}

const MIN_WINDOW_COLS: u16 = 80;
const MIN_WINDOW_ROWS: u16 = 24;

const WEBCAM_ONLY_NOTICE: &str = "\
Webcam-only face unlock is easier to fool than infrared face unlock.\n\
It works only on supported lock screens after you sign in.\n\
It cannot sign you in, approve sudo or app prompts, or open the password wallet.\n\
You can still use your password.";

fn window_fits(area: Rect) -> bool {
    area.width >= MIN_WINDOW_COLS && area.height >= MIN_WINDOW_ROWS
}

const SPIN: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const SCREENS: [&str; 10] = [
    "Overview",
    "Diagnostics",
    "Cameras",
    "Faces",
    "Password Wallet",
    "Recovery",
    "Fingerprint",
    "Login & Apps",
    "Preferences",
    "Camera Controls",
];
// Screen indices (keep in sync with SCREENS).
const SC_WELCOME: usize = 0;
const SC_REPAIR: usize = 1;
const SC_CAMERAS: usize = 2;
const SC_PROFILES: usize = 3;
const SC_KEYRING: usize = 4;
const SC_RECOVERY: usize = 5;
const SC_FINGERPRINT: usize = 6;
const SC_PAM: usize = 7;
const SC_SETTINGS: usize = 8;
const SC_CAMERA_CONTROLS: usize = 9;
/// User-facing navigation order. Group headings in the sidebar use this same
/// order, so Tab never walks a different information architecture than the eye.
const NAV_ORDER: [usize; 10] = [
    SC_WELCOME,
    SC_PROFILES,
    SC_FINGERPRINT,
    SC_KEYRING,
    SC_RECOVERY,
    SC_PAM,
    SC_REPAIR,
    SC_CAMERAS,
    SC_CAMERA_CONTROLS,
    SC_SETTINGS,
];
const ACT_H: usize = 5; // visible rows in the expanded Activity panel
const ACTIVITY_COLLAPSED_ROWS: u16 = 3;
const ACTIVITY_EXPANDED_ROWS: u16 = 7;
/// Below this body width the sidebar would starve the content, so the layout
/// collapses to full-width content and the header carries the step position
/// (login greeters / TTYs / SSH at 80 columns).
const SIDEBAR_MIN_COLS: u16 = 90;
/// A click on the same cell within this many ms of the last one is the
/// second click of a double click.
const DOUBLE_CLICK_MS: u64 = 500;
/// Duration a non-blocking status toast stays visible before auto-expiring.
const TOAST_DURATION_MS: u64 = 3500;
/// Maximum number of non-blocking toasts stacked inside the main pane corner.
const MAX_VISIBLE_TOASTS: usize = 3;

/// Visual severity for a floating status toast card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ToastKind {
    Info,
    Warn,
    Error,
}

/// Coalescing category for replacement-style status toasts so opposite state
/// transitions (such as toggling Simple vs Advanced mode) never stack together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ToastTag {
    ViewMode,
    SplitLayout,
}

/// One queued non-blocking notification rendered inside the main pane corner.
#[derive(Clone, Debug)]
pub(super) struct Toast {
    pub(super) id: u64,
    pub(super) message: String,
    pub(super) created_at: Instant,
    pub(super) kind: ToastKind,
    pub(super) tag: Option<ToastTag>,
}

/// Single authoritative top-layer overlay resolution shared by rendering,
/// keyboard dispatch, mouse clicks, wheel scrolling, and bracketed paste.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TopLayer {
    Error,
    Input,
    Confirm,
    SessionMerge,
    EnrollMerge,
    Sections,
    Help,
    LiveOverlay,
    MoreActions,
    Palette,
    ContextMenu,
    PageContextMenu,
    DoctorSheet,
    CameraDiagSheet,
    SupportReportSheet,
    LogsDrawer,
    AuthTestSheet,
    ActivityHistory,
    Page,
}

/// Anchored scrollbar thumb drag state recorded on mouse-down so grabbing any
/// cell of a painted thumb preserves the viewport without jumping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ScrollbarDragAnchor {
    pub(super) grab_row: u16,
    pub(super) start_pos: usize,
    pub(super) thumb_start_rel: usize,
    pub(super) thumb_len: usize,
    pub(super) max: usize,
}

const MAX_PROFILES: usize = irlume_core::storage::MAX_PROFILES;
const MAX_SCANS_PER_PROFILE: usize = irlume_core::storage::MAX_SCANS_PER_PROFILE;
const ENROLL_SCANS: usize = irlume_core::storage::DEFAULT_ENROLL_SCANS;
/// Scans captured per improve-recognition round (add to an existing profile).
const ADD_SCANS: usize = irlume_core::storage::IMPROVE_SCANS;
/// Maximum entries kept in each direction of the `Alt+Left`/`Alt+Right`
/// navigation history stack.
const NAV_HISTORY_MAX: usize = 32;
const GOOD_STREAK: u32 = 3;
/// Consecutive framing-guide misses (10s budget each) before enrollment gives
/// up and says the camera never answered. Three misses is ~30s of a daemon
/// that answers nothing; the #187 wedge sat for minutes behind the old 120s
/// budget while a stale cue read as a verdict (#309).
const GUIDE_MISS_LIMIT: u32 = 3;
/// Full auto-refresh cadence in ms (fingerprint probe + diagnostics; spawns
/// subprocesses, so it runs on the slow timer).
const HEAVY_REFRESH_MS: u64 = 10_000;
/// Light auto-refresh cadence in ms (daemon ping + camera nodes; sub-millisecond).
const LIGHT_REFRESH_MS: u64 = 2500;
/// How often the Overview re-reads the attempt record while it is shown and
/// idle: an attempt at the lock screen does not advance the daemon's state
/// revision, so nothing else would bring it in.
const ATTEMPTS_REFRESH_SECS: u64 = 15;
/// Reply budget for `LastAttempts`: the daemon may wait up to 2 s for its
/// record writer before it reads, beyond the 1.5 s status-poll budget.
const ATTEMPTS_BUDGET_SECS: u64 = 4;
/// Non-blocking post-suspend daemon reconnect budget (10 s total, probed
/// off-thread every 250 ms) covering irlumed's model load before socket bind.
const RECONNECT_TIMEOUT_MS: u64 = 10_000;
const RECONNECT_POLL_MS: u64 = 250;
/// Active-only event-loop tick timing: ~66 ms while animating/loading/dragging,
/// relaxed 150 ms under reduced motion, and 250 ms when idle so CPU stays low.
const TICK_ACTIVE_MS: u64 = 66;
const TICK_REDUCE_MOTION_MS: u64 = 150;
const TICK_IDLE_MS: u64 = 250;
const CAPTURED_SCAN_LOG_PREFIX: &str = "captured scan ";
/// One line of the sidebar rail. `sidebar_rows` builds the list, `draw_sidebar`
/// renders it, and `on_click` maps a clicked inner row back to its `Nav(screen)`
/// so a click always lands on the row the eye sees.
#[derive(Clone, Copy, PartialEq)]
enum SidebarRow {
    Group(&'static str),
    Nav(usize),
    Blank,
}

/// A clickable content region, recorded during render and consulted by
/// `on_click`. `Key` replays a keypress from a footer chip or button.
#[derive(Clone, Copy, Debug)]
enum Click {
    Key(KeyCode),
    DialogKey(KeyCode),
    ActionRow(usize),
    SectionRow(usize),
    Hub(usize),
    /// Select a row in the current screen's list. The screen is intentionally
    /// resolved when the click is handled: targets are cleared and rebuilt on
    /// every frame, so this cannot address a stale list after navigation.
    Select(usize),
    /// Toggle masked passphrase visibility inside an active secret prompt.
    ToggleInputReveal,
    /// Dismiss one floating non-blocking toast card by its monotonic id.
    DismissToast(u64),
    /// Jump the active page scroll position via its rendered scrollbar track.
    ScrollPage(u16),
    /// Jump the active modal scroll position via its rendered scrollbar track.
    ScrollDialog(u16),
    /// Switch between Simple (`false`) and Advanced (`true`) view modes.
    SetMode(bool),
    /// Switch active category sub-tab on Camera Controls.
    CameraTab(CameraControlsTab),
    /// Switch active category sub-tab on Settings/Preferences.
    SettingsTab(SettingsControlsTab),
    /// Select a setting row on Camera Controls or Settings.
    SettingSelect(usize),
    /// Toggle or cycle a registry setting value via its inline control.
    SettingToggle(irlume_common::settings::SettingKey),
    /// Set a registry setting to an explicit canonical segment value.
    SettingSet(irlume_common::settings::SettingKey, &'static str),
    /// Trigger on-demand read-only RGB V4L2 controls snapshot inspection.
    InspectV4l2,
    /// Click the inline `Restart irlumed` banner button.
    RestartDaemonBanner,
    /// Open the reset defaults confirmation modal for a settings section.
    ResetSection(irlume_common::settings::SettingSection),
    /// Execute a Command Palette row (`Ctrl+K`).
    PaletteRow(usize),
    /// Execute a Right-Click Context Menu action item (settings rows).
    ContextMenuItem(usize),
    /// Execute a Page Right-Click / `Shift+F10` Context Menu item.
    PageContextMenuItem(usize),
    /// Jump the `F2` More actions list scroll offset via its scrollbar track.
    ScrollMoreActions(usize),
    /// Jump the full-height Session history scroll offset via its scrollbar track.
    ScrollActivityHistory(usize),
    /// Jump the Camera Controls list scroll offset via its scrollbar track.
    ScrollCameraControls(usize),
    /// Click inside an inline text field to place the cursor at the clicked column.
    TextField {
        kind: TextFieldKind,
        origin_x: u16,
        scroll_cols: usize,
        painted_caret_col: Option<usize>,
    },
    /// Clear and close the active inline `/` / `Ctrl+F` filter bar.
    ClearFilter,
    /// Jump the wide master-detail Inspector pane scroll offset via its scrollbar track.
    ScrollInspector(u16),
    /// Close the active non-destructive in-TUI sheet or palette via its `[×]` button.
    CloseSheet,
    /// Select a filter chip inside `DoctorSheet`.
    DoctorFilter(DoctorFilter),
    /// Select a row inside `DoctorSheet`.
    DoctorRow(usize),
    /// Jump the `DoctorSheet` scroll offset via its scrollbar track.
    ScrollDoctorSheet(usize),
    /// Jump the `DoctorSheet` detail pane scroll offset via its scrollbar track.
    ScrollDoctorDetail(u16),
    /// Jump the `CameraDiagSheet` scroll offset via its scrollbar track.
    ScrollCameraDiagSheet(u16),
    /// Jump the `SupportReportSheet` preview scroll offset via its scrollbar track.
    ScrollSupportReportSheet(u16),
    /// Copy the saved report path from `SupportReportSheet` via OSC 52.
    SupportReportCopyPath,
    /// Select a severity filter pill inside `LogsDrawer`.
    LogsLevel(LogLevelFilter),
    /// Select a log line inside `LogsDrawer`.
    LogsRow(usize),
    /// Toggle live follow/pause inside `LogsDrawer`.
    LogsToggleFollow,
    /// Toggle between general auth logs and local helper logs inside `LogsDrawer`.
    LogsToggleSource,
    /// Trigger confirmed `sudo irlume logs` handoff from `LogsDrawer` on permission denied.
    LogsSudoHandoff,
    /// Jump the `LogsDrawer` scroll offset via its scrollbar track.
    ScrollLogsDrawer(usize),
    /// Jump the `Ctrl+K` Command Palette scroll offset via its scrollbar track.
    ScrollCommandPalette(usize),
    /// Switch active severity category filter pill on Diagnostics (`SC_REPAIR`).
    DiagnosticsTab(DiagnosticsTab),
    /// Trigger the inline `[ Fix ]` badge for diagnostic check `idx`.
    FixCheck(usize),
    /// Select a row in the Login & Apps PAM integration matrix.
    PamRow(usize),
    /// Toggle the collapsible uninstalled PAM services disclosure row.
    TogglePamUninstalled,
}

/// Identifies which inline text input field owns a click-to-place target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TextFieldKind {
    ModalInput,
    MoreActions,
    Palette,
    FilterBar,
    LogsFilter,
}

/// Identifies which scrollable region a scrollbar drag controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ScrollbarKind {
    Page,
    Dialog,
    MoreActions,
    ActivityHistory,
    CameraControls,
    CamerasList,
    FacesList,
    Inspector,
    DoctorSheet,
    DoctorDetail,
    CameraDiagSheet,
    SupportReportSheet,
    LogsDrawer,
    CommandPalette,
}

/// Active left-button drag target for scrollbars and master-detail split dividers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DragTarget {
    PageScrollbar {
        kind: ScrollbarKind,
        track: Rect,
        max: usize,
    },
    ModalScrollbar {
        kind: ScrollbarKind,
        track: Rect,
        max: usize,
    },
    SplitDivider {
        container: Rect,
        default_pct: u8,
    },
}

/// Row hitbox for right-click context menu targeting on Faces, Cameras,
/// Diagnostics, and Login & Apps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PageRowHit {
    FaceRow(usize),
    CameraPair(usize),
    DiagnosticCheck(usize),
    LoginService,
}

/// Active inline `/` / `Ctrl+F` list filter state on filterable screens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::tui) struct FilterBarState {
    pub(in crate::tui) screen: usize,
    pub(in crate::tui) editing: bool,
    pub(in crate::tui) input: TextInput,
}

/// Gate interactive terminal mode escapes (mouse capture, bracketed paste,
/// focus events, Kitty keyboard) so `dumb`, Linux VT (`linux`), and `vt*`
/// terminals never receive unsupported escape sequences.
pub(super) fn terminal_modes_allowed_env(term: Option<&str>) -> bool {
    let Some(t) = term else {
        return false;
    };
    let lower = t.to_ascii_lowercase();
    !(lower.is_empty() || lower == "dumb" || lower == "linux" || lower.starts_with("vt"))
}

/// Environment eligibility check for Kitty keyboard enhancement, run BEFORE
/// probing `supports_keyboard_enhancement()` so `dumb`/`linux`/`vt*` and
/// multiplexers (`TMUX`/`STY`) are never probed.
pub(super) fn kitty_keyboard_env_eligible(
    term: Option<&str>,
    tmux: Option<&str>,
    sty: Option<&str>,
) -> bool {
    if tmux.is_some_and(|v| !v.is_empty()) || sty.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    terminal_modes_allowed_env(term)
}

/// Gate Kitty keyboard enhancement (`DISAMBIGUATE_ESCAPE_CODES`) behind
/// terminal support plus TTY/multiplexer/VT safety checks.
#[cfg(test)]
pub(super) fn kitty_keyboard_allowed_env(
    term: Option<&str>,
    tmux: Option<&str>,
    sty: Option<&str>,
    supported: bool,
) -> bool {
    supported && kitty_keyboard_env_eligible(term, tmux, sty)
}

/// RAII guard for interactive terminal protocol modes (mouse capture,
/// bracketed paste, focus change notifications, and guarded Kitty keyboard
/// enhancement). Tracks each mode individually so teardown only disables modes
/// that were actually enabled.
pub(super) struct TerminalModes {
    active: bool,
    modes_allowed: bool,
    bracketed_paste: bool,
    focus_change: bool,
    mouse_capture: bool,
    kitty_keyboard: bool,
}

impl TerminalModes {
    pub(super) fn enter(mouse_capture: bool) -> Self {
        let mut modes = Self {
            active: false,
            modes_allowed: false,
            bracketed_paste: false,
            focus_change: false,
            mouse_capture: false,
            kitty_keyboard: false,
        };
        modes.resume(mouse_capture);
        modes
    }

    pub(super) fn resume(&mut self, mouse_capture: bool) {
        if self.active {
            return;
        }
        let term = std::env::var("TERM").ok();
        let interactive_tty = {
            use std::io::IsTerminal;
            std::io::stdout().is_terminal() && std::io::stdin().is_terminal()
        };
        let allowed = interactive_tty && terminal_modes_allowed_env(term.as_deref());
        self.modes_allowed = allowed;
        if allowed {
            let mut out = std::io::stdout();
            if ratatui::crossterm::execute!(out, ratatui::crossterm::event::EnableBracketedPaste)
                .is_ok()
            {
                self.bracketed_paste = true;
            }
            if ratatui::crossterm::execute!(out, ratatui::crossterm::event::EnableFocusChange)
                .is_ok()
            {
                self.focus_change = true;
            }
            if mouse_capture
                && ratatui::crossterm::execute!(out, ratatui::crossterm::event::EnableMouseCapture)
                    .is_ok()
            {
                self.mouse_capture = true;
            }
            let tmux = std::env::var("TMUX").ok();
            let sty = std::env::var("STY").ok();
            if kitty_keyboard_env_eligible(term.as_deref(), tmux.as_deref(), sty.as_deref())
                && ratatui::crossterm::terminal::supports_keyboard_enhancement().unwrap_or(false)
                && ratatui::crossterm::execute!(
                    out,
                    ratatui::crossterm::event::PushKeyboardEnhancementFlags(
                        ratatui::crossterm::event::KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES,
                    )
                )
                .is_ok()
            {
                self.kitty_keyboard = true;
            }
        }
        self.active = true;
    }

    /// Synchronize terminal mouse capture with `want_capture` through this
    /// guard so runtime `[M]` toggles stay tracked for `leave()` / `Drop` and
    /// never emit mouse escapes on disallowed terminals (`dumb`/`linux`/`vt*`).
    pub(super) fn sync_mouse_capture(&mut self, want_capture: bool) {
        let mut out = std::io::stdout();
        self.sync_mouse_capture_to(&mut out, want_capture);
    }

    pub(super) fn sync_mouse_capture_to(
        &mut self,
        out: &mut impl std::io::Write,
        want_capture: bool,
    ) {
        if !self.active || !self.modes_allowed || self.mouse_capture == want_capture {
            return;
        }
        if want_capture {
            if ratatui::crossterm::execute!(out, ratatui::crossterm::event::EnableMouseCapture)
                .is_ok()
            {
                self.mouse_capture = true;
            }
        } else {
            let _ =
                ratatui::crossterm::execute!(out, ratatui::crossterm::event::DisableMouseCapture);
            self.mouse_capture = false;
        }
    }

    pub(super) fn leave(&mut self) {
        let mut out = std::io::stdout();
        self.leave_to(&mut out);
    }

    pub(super) fn leave_to(&mut self, out: &mut impl std::io::Write) {
        if !self.active {
            return;
        }
        if self.kitty_keyboard {
            let _ = ratatui::crossterm::execute!(
                out,
                ratatui::crossterm::event::PopKeyboardEnhancementFlags
            );
            self.kitty_keyboard = false;
        }
        if self.focus_change {
            let _ =
                ratatui::crossterm::execute!(out, ratatui::crossterm::event::DisableFocusChange);
            self.focus_change = false;
        }
        if self.mouse_capture {
            let _ =
                ratatui::crossterm::execute!(out, ratatui::crossterm::event::DisableMouseCapture);
            self.mouse_capture = false;
        }
        if self.bracketed_paste {
            let _ =
                ratatui::crossterm::execute!(out, ratatui::crossterm::event::DisableBracketedPaste);
            self.bracketed_paste = false;
        }
        self.modes_allowed = false;
        self.active = false;
    }
}

impl Drop for TerminalModes {
    fn drop(&mut self) {
        self.leave();
    }
}

/// Category filter sub-tabs on the Camera Controls screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum CameraControlsTab {
    #[default]
    All,
    RgbLighting,
    IrWashout,
    HardwarePolicy,
}

impl CameraControlsTab {
    pub(super) const ALL: [Self; 4] = [
        Self::All,
        Self::RgbLighting,
        Self::IrWashout,
        Self::HardwarePolicy,
    ];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::RgbLighting => "RGB Lighting",
            Self::IrWashout => "IR & Washout",
            Self::HardwarePolicy => "Hardware Policy",
        }
    }

    pub(super) fn next(self) -> Self {
        match self {
            Self::All => Self::RgbLighting,
            Self::RgbLighting => Self::IrWashout,
            Self::IrWashout => Self::HardwarePolicy,
            Self::HardwarePolicy => Self::All,
        }
    }

    pub(super) fn matches(self, cat: irlume_common::settings::SettingCategory) -> bool {
        use irlume_common::settings::SettingCategory;
        match self {
            Self::All => matches!(
                cat,
                SettingCategory::CameraRgb
                    | SettingCategory::CameraIr
                    | SettingCategory::CameraHardware
            ),
            Self::RgbLighting => cat == SettingCategory::CameraRgb,
            Self::IrWashout => cat == SettingCategory::CameraIr,
            Self::HardwarePolicy => cat == SettingCategory::CameraHardware,
        }
    }
}

/// Category filter sub-tabs on the Settings (Preferences) screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum SettingsControlsTab {
    #[default]
    All,
    GeneralSecurity,
    PerformanceCache,
}

impl SettingsControlsTab {
    pub(super) const ALL: [Self; 3] = [Self::All, Self::GeneralSecurity, Self::PerformanceCache];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::GeneralSecurity => "General & Security",
            Self::PerformanceCache => "Performance & Cache",
        }
    }

    pub(super) fn next(self) -> Self {
        match self {
            Self::All => Self::GeneralSecurity,
            Self::GeneralSecurity => Self::PerformanceCache,
            Self::PerformanceCache => Self::All,
        }
    }

    pub(super) fn matches(self, cat: irlume_common::settings::SettingCategory) -> bool {
        use irlume_common::settings::SettingCategory;
        match self {
            Self::All => matches!(
                cat,
                SettingCategory::GeneralSecurity | SettingCategory::PerformanceCache
            ),
            Self::GeneralSecurity => cat == SettingCategory::GeneralSecurity,
            Self::PerformanceCache => cat == SettingCategory::PerformanceCache,
        }
    }
}

/// Category filter pills on the Diagnostics (`SC_REPAIR`) screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum DiagnosticsTab {
    #[default]
    All,
    Failed,
    Advisory,
    Unknown,
    Passed,
}

impl DiagnosticsTab {
    pub(super) const ALL: [Self; 5] = [
        Self::All,
        Self::Failed,
        Self::Advisory,
        Self::Unknown,
        Self::Passed,
    ];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Failed => "Failed",
            Self::Advisory => "Advisory",
            Self::Unknown => "Unknown",
            Self::Passed => "Passed",
        }
    }

    pub(super) fn next(self) -> Self {
        match self {
            Self::All => Self::Failed,
            Self::Failed => Self::Advisory,
            Self::Advisory => Self::Unknown,
            Self::Unknown => Self::Passed,
            Self::Passed => Self::All,
        }
    }

    fn matches(self, sev: Sev) -> bool {
        match self {
            Self::All => true,
            Self::Failed => sev == Sev::Fail,
            Self::Advisory => sev == Sev::Warn,
            Self::Unknown => sev == Sev::Unknown,
            Self::Passed => sev == Sev::Ok,
        }
    }
}

/// Target for `irlume config reset` mutations invoked from the TUI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConfigResetTarget {
    Key(irlume_common::settings::SettingKey),
    Section(irlume_common::settings::SettingSection),
    /// Reset every key across both Camera Controls and Preferences in one atomic CLI call (`--all`).
    All,
}

/// Result from the off-thread settings observation worker.
pub(super) struct SettingsPollOutcome {
    pub(super) generation: u64,
    pub(super) snapshot: irlume_common::SettingsSnapshot,
    pub(super) origin: irlume_common::client::SettingsOrigin,
    pub(super) read_only: Option<String>,
    pub(super) observed_at: Instant,
}

/// Generation-tagged reply from the on-demand read-only V4L2 inspect worker.
pub(super) type V4l2InspectReply = (
    u64,
    Result<Vec<irlume_common::RgbControlDiagnostic>, String>,
);

/// In-flight on-demand V4L2 inspect worker handle. Dropping this handle (on
/// invalidation, confirmed quit, or App drop) signals the worker's
/// cancellable daemon request to abort cleanly.
pub(super) struct V4l2InspectLoad {
    pub(super) rx: mpsc::Receiver<V4l2InspectReply>,
    pub(super) cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl V4l2InspectLoad {
    pub(super) fn try_recv(&self) -> Option<Result<V4l2InspectReply, ()>> {
        match self.rx.try_recv() {
            Ok(value) => Some(Ok(value)),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(())),
        }
    }

    #[cfg(test)]
    pub(super) fn from_rx(rx: mpsc::Receiver<V4l2InspectReply>) -> Self {
        Self {
            rx,
            cancel: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }
}

impl Drop for V4l2InspectLoad {
    fn drop(&mut self) {
        self.cancel
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// On-demand read-only live RGB V4L2 controls snapshot state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum V4l2InspectState {
    #[default]
    Idle,
    Probing,
    Loaded {
        controls: Vec<irlume_common::RgbControlDiagnostic>,
        checked_at: Instant,
    },
    Empty(String),
    Error(String),
}

/// State of the `Ctrl+K` Command Palette shadow modal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct CommandPaletteState {
    pub(super) query: String,
    pub(super) selected: usize,
    pub(super) selected_action: Option<PaletteAction>,
    pub(super) vanished_notice: Option<String>,
}

/// Action executed when a `Ctrl+K` Command Palette entry is chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PaletteAction {
    GotoScreen(usize),
    JumpSetting(irlume_common::settings::SettingKey),
    CustomGraceMs,
    InspectV4l2,
    ResetSection(irlume_common::settings::SettingSection),
    ResetAllSettings,
    IrPreflight,
    RestartDaemon,
    OpenDoctorSheet,
    OpenCameraDiagSheet,
    OpenSupportReportSheet,
    OpenLogsDrawer,
    OpenAuthTestSheet,
    ResetSplitRatio,
    RefreshStatus,
}

/// Floating right-click context menu over a setting row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ContextMenuState {
    pub(super) key: irlume_common::settings::SettingKey,
    pub(super) anchor_x: u16,
    pub(super) anchor_y: u16,
    pub(super) selected: usize,
}

/// A click target on one line of a page paragraph (ADR-0030 §1.4).
#[derive(Clone, Copy)]
struct PageTarget {
    /// The line's index in the paragraph.
    line: usize,
    /// The cells `start..end` of the line the target covers, for a row
    /// that carries several actions; `None` covers the whole line and
    /// every row it wraps to.
    columns: Option<(u16, u16)>,
    /// What a click there does.
    click: Click,
}

impl PageTarget {
    /// A whole line: a list row, or an action alone on its row.
    fn whole(line: usize, click: Click) -> Self {
        Self {
            line,
            columns: None,
            click,
        }
    }
}

/// One row of the Faces list (ADR-0030 §2): a profile, then its scans
/// grouped by the camera that captured them. The primary camera's group is
/// collapsed until opened; an added camera's group (ADR-0024) reports
/// counts, not scan names, so it is one row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    Profile(usize),
    /// The profile's scans on the primary camera, as a group.
    PrimaryCamera(usize),
    /// One primary scan, shown while its group is expanded.
    Scan(usize, usize),
    /// A camera group and its entry for one profile: listed under that
    /// profile, or after every profile when none has the entry's name.
    AddedCamera(usize, usize),
}

/// What a Faces row is, by name rather than position, so a reload keeps
/// the selection on the same thing, and never on another kind of row that
/// happens to share a name.
#[derive(Clone, Debug, PartialEq, Eq)]
enum FaceRowId {
    Profile(String),
    PrimaryCamera(String),
    Scan { profile: String, scan: String },
    AddedCamera { group: String, profile: String },
}

enum Pending {
    ActionField(actions::Invocation),
    EnrollName,
    RenameProfile(String),
    RenameScan(String, String),
    /// Custom millisecond entry (`0..=60000`, blank resets to per-service defaults)
    /// for `grace_ms` (`R2-PARITY-023`).
    GraceMs,
    /// Target profile selection when adding a secondary camera pair on an account
    /// with 2+ profiles (`R2-PARITY-034`).
    SecondaryCameraProfile {
        pair_name: String,
        choice: irlume_common::live_camera::EnrollmentCameraChoice,
        status_note: String,
    },
    // Masked password/passphrase entry, handled in-TUI (sent to the root daemon
    // over the socket; no sudo, no screen teardown). The first entry is held in
    // a Zeroizing<String> across the double-entry confirm so it is wiped from
    // memory on drop, not left in swappable heap.
    KeyringPw(Option<zeroize::Zeroizing<String>>),
    RecoveryPw(Option<zeroize::Zeroizing<String>>),
    RecoveryRestorePw,
    // Uninstall challenge: the user must type the exact word to remove irlume,
    // so it can never be triggered by an accidental keypress.
    UninstallConfirm,
}

impl Pending {
    /// Password entries render masked.
    fn masked(&self) -> bool {
        matches!(
            self,
            Pending::KeyringPw(_) | Pending::RecoveryPw(_) | Pending::RecoveryRestorePw
        )
    }
}

/// Interactive flow that needs a cooked terminal; the TUI tears down the
/// alt-screen, runs it via the existing CLI handler (no-echo prompts), then
/// re-enters. Mirrors linhello's suspend pattern.
/// Flows that genuinely need the cooked terminal: an interactive root tool
/// (sudo) or fprintd's own prompts. Daemon password ops are handled in-TUI
/// instead (masked entry → socket), so they're not here.
#[derive(Clone)]
enum Suspend {
    MoreAction(actions::Invocation),
    TraceRecord,
    FingerprintAdd,
    LoginStatus,
    LoginEnable,
    RestartDaemon,
    /// Restart `irlumed` without altering its systemd enablement state (used
    /// by the Camera Controls / Settings restart banner and Command Palette).
    RestartDaemonOnly,
    RestartFprintd,
    SelinuxLoad,
    /// Switch the active camera pair; root op (writes /etc), so it suspends to
    /// `sudo irlume set-cameras <rgb> <ir>`.
    SetCameras(String, String, irlume_common::live_camera::CameraSelection),
    /// Set up the IR emitter; root op, suspends to `sudo irlume ir-setup`.
    IrSetup,
    /// Measure whether the camera can stream RGB and IR at once and persist
    /// the verdict (capture policy changes with it). The daemon root-gates the
    /// write, and the measurement holds the camera and fires the emitter for
    /// up to a minute, so like the other privileged one-shots it suspends to
    /// `sudo irlume camera-tune`.
    CameraTune,
    /// View the face-auth journal (`sudo irlume logs`); the daemon's lines live
    /// in the system journal, so it runs under sudo to guarantee they show.
    Logs,
    /// Full teardown: un-wire PAM, stop the daemon, wipe data. Root op, so it
    /// suspends to `sudo irlume uninstall --yes` (the TUI already double-
    /// confirmed, so --yes skips the CLI's own prompts).
    Uninstall,
    /// Install Bitwarden's biometric-unlock polkit action; root op, suspends
    /// to `sudo irlume bitwarden setup --apply` (non-interactive, flavor-aware).
    BitwardenSetup,
    /// Opt-in wiring extras and unwiring; each suspends to the matching
    /// `sudo irlume login …` invocation (same shape as LoginEnable).
    LoginEnableSudo,
    LoginEnablePolkit,
    LoginDisable,
    /// Re-apply wiring a distro PAM regeneration stripped (Repair fix).
    LoginReconcile,
    /// Flip daemon debug logging; the bool is the direction to switch TO.
    LogsDebug(bool),
    /// fprintd verify runs as the user with its own prompts (like Add).
    FingerprintVerify,
    FingerprintEnable,
    FingerprintDisable,
    /// Wipe enrolled fingers; TUI y/n-confirmed first, root op.
    FingerprintReset,
    /// Origin-aware updater; runs unprivileged (it invokes sudo itself for
    /// the package-manager step when one is needed).
    Update,
    /// `irlume diag` in the cooked terminal: TPM seal + PCR-drift summary.
    /// Unprivileged (sudo adds envelope detail; the summary is useful alone).
    Diag,
    /// `irlume doctor` as root (`sudo irlume doctor --user <user>`): its TPM
    /// checks come from irlumed's root-only requests, which a doctor run as
    /// the user reads as `unknown`. The CLI parity of `sudo irlume doctor`.
    DoctorAsRoot,
    /// Refresh the systemd-pcrlock policy after a firmware/Secure Boot change
    /// so a Tier-2 seal keeps validating. Idempotent (re-predicts the current
    /// PCRs); a system operation, so it is root-gated and clearly labeled.
    PcrlockMakePolicy,
    /// Toggle the opt-in biopolicy operation-class gate (the bool is the target
    /// state). Root op; the daemon reads it live, no restart.
    Biopolicy(bool),
    PrivilegedConsent(bool),
    FaceSensorPolicy(bool),
    BackendSwitch(Backend),
    /// IR liveness self-test via `sudo irlume selftest liveness` (the daemon
    /// root-gates it; the raw measurements are a spoof-tuning oracle).
    SelfTestLiveness,
    /// Save one validated setting via `sudo irlume config set <key> <value> [--yes]`.
    ConfigSet {
        key: irlume_common::settings::SettingKey,
        value: String,
        needs_yes: bool,
    },
    /// Reset a single setting key or section via `sudo irlume config reset ... [--yes]`.
    ConfigReset {
        target: ConfigResetTarget,
        needs_yes: bool,
    },
    /// Enroll a verified secondary camera pair via `irlume enroll --add-camera [--name <profile>] --camera-choice`.
    EnrollAddCamera {
        choice: irlume_common::live_camera::EnrollmentCameraChoice,
        profile: Option<String>,
    },
}

/// What a y/n confirm modal executes on `[y]`: a daemon request (async, the
/// original shape) or a suspend-to-terminal action (root ops like un-wiring
/// PAM). A dedicated enum so a confirm can only name an action with a handler.
enum ConfirmAct {
    Daemon(Request),
    Sus(Suspend),
    CameraQualification,
    InspectV4l2,
    /// Confirmed camera-opening scan improvement for an existing face profile,
    /// bound to the `profile_generation` observed when the menu opened.
    ImproveProfile {
        profile: String,
        generation: Option<[u8; 16]>,
    },
    /// Confirmed RGB face recognition test from a context menu.
    TestRecognition,
    /// Confirmed in-TUI camera diagnostics sheet (`Request::CameraDiagnostics`).
    CameraDiagnostics,
    /// Confirmed in-TUI read-only support report creation (`SupportReportSheet`).
    SupportReport,
    /// Confirmed in-TUI tier-aware authentication test (`AuthTestSheet`).
    AuthTest,
    /// Confirm leaving the TUI while a daemon task or guided enrollment is active.
    Quit,
}

/// A y/n confirm with a SPECIFIC verb on the affirmative (GNOME HIG: "Label
/// the affirmative button with a specific imperative verb… clearer than a
/// generic label"): question, verb, action.
type Confirm = (String, &'static str, ConfirmAct);

/// Severity of a Repair-tab diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sev {
    Ok,
    Warn,
    Fail,
    Unknown,
}

/// What can be done about a failing/■warning check.
#[derive(Clone)]
enum Fix {
    /// Nothing actionable (informational / hardware).
    None,
    /// Show the user an exact command to run.
    Manual(String),
    /// Needs root: suspend the TUI and run via sudo (`apply_fix` → Suspend).
    Root(RootFix),
    /// Fixable in the TUI itself: navigate to the screen that owns the flow
    /// and open it (`apply_fix` routes through the same key handlers the
    /// screen's own button uses, so every gate still applies).
    Goto(GotoFix),
    Action(&'static actions::Action),
}

/// In-TUI fix destinations. Each pairs a screen with the key that opens the
/// fixing flow there, so a Diagnostics row can hand the user to the exact
/// prompt instead of describing it in prose.
#[derive(Clone, Copy)]
enum GotoFix {
    /// Faces screen, \[e]: start enrollment.
    Enroll,
    /// Recovery screen, \[s]: set the recovery passphrase.
    RecoveryPass,
    RecoveryRestore,
    KeyringReseal,
    /// Password Wallet screen, \[a\]: (re-)arm the keyring seal.
    KeyringArm,
}

impl GotoFix {
    /// The screen that owns the fix, the key its own flow answers to there,
    /// and what it does, in the words the fix's action row and Activity use.
    fn route(self) -> (usize, KeyCode, &'static str) {
        match self {
            GotoFix::Enroll => (SC_PROFILES, KeyCode::Char('e'), "enroll a face"),
            GotoFix::RecoveryRestore => {
                (SC_RECOVERY, KeyCode::Char('t'), "restore the template key")
            }
            GotoFix::KeyringReseal => (SC_KEYRING, KeyCode::Char('b'), "reseal the wallet"),
            GotoFix::RecoveryPass => (
                SC_RECOVERY,
                KeyCode::Char('s'),
                "set the recovery passphrase",
            ),
            GotoFix::KeyringArm => (SC_KEYRING, KeyCode::Char('a'), "arm the keyring seal"),
        }
    }
}

/// Device path and camera identity fingerprint for the daemon's configured pair,
/// so hotplug swaps reusing the same `/dev/video*` paths still invalidate an
/// open configured-pair confirmation modal.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ConfiguredPairIdentity {
    rgb_dev: Option<String>,
    ir_dev: Option<String>,
    camera_choice: Option<CameraChoice>,
    split_camera_choice: Option<SplitCameraChoice>,
    pair_identity: Option<String>,
    pair_handle: Option<String>,
    pair_descriptor: Option<String>,
    pair_name: Option<String>,
}

/// Snapshot of the daemon's configured camera pair captured when opening a
/// configured-pair confirmation modal so background Health, LiveStatus, or
/// ListCameras refreshes cannot silently retarget the confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ConfiguredPairConfirmation {
    target: ConfiguredPairIdentity,
    scope_label: String,
}

/// The root-op fixes `apply_fix` knows how to run. A dedicated enum (not a
/// string id) so a check row can only name a fix that has a handler.
#[derive(Clone, Copy)]
enum RootFix {
    /// `sudo irlume login reconcile`: re-apply wiring a distro PAM
    /// regeneration stripped (marker says wired, active greeter is not).
    LoginReconcile,
    RestartDaemon,
    RestartFprintd,
    LoginEnable,
    FingerprintAdd,
    SelinuxLoad,
    /// `sudo irlume logs debug off`: disable persistent daemon debug logging.
    DisableDebugLogs,
}

impl RootFix {
    /// What the fix does, for its action row; the confirmation `apply_fix`
    /// opens names the exact command.
    fn label(self) -> &'static str {
        match self {
            RootFix::LoginReconcile => "re-apply the login wiring",
            RootFix::RestartDaemon => "start or restart the daemon",
            RootFix::RestartFprintd => "restart the fingerprint service",
            RootFix::LoginEnable => "wire login for your method",
            RootFix::FingerprintAdd => "enroll a finger",
            RootFix::SelinuxLoad => "load the SELinux policy",
            RootFix::DisableDebugLogs => "turn off daemon debug logging",
        }
    }
}

/// A parked enrollment intent: what to resume after the daemon fix brings
/// irlumed up (see `daemon_gate`).
#[derive(Clone)]
enum ResumeEnroll {
    /// `begin_enroll`: re-open the new-profile name prompt.
    New,
    /// Add one scan to this existing profile.
    Add(String),
    /// New-profile enroll with this already-typed name.
    Named(String),
}

/// Tracks an explicit Diagnostics repair until fresh observations settle (`R2-TUI-UX-002`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RepairRecheck {
    pub(super) label: String,
    pub(super) light_completions: u64,
    pub(super) machine_completions: u64,
    pub(super) profiles_completions: u64,
}

/// One Repair-tab diagnostic row.
#[derive(Clone)]
struct Check {
    label: String,
    sev: Sev,
    detail: String,
    fix: Fix,
}

/// Non-camera state that steers `compute_visible`, named so call sites read
/// without counting positional bools. Defaults are all-false.
#[derive(Clone, Copy, Default)]
struct VisibilityInputs {
    /// A fingerprint reader is present.
    fp_present: bool,
    /// `[v]` advanced view is on.
    advanced: bool,
}

/// Where an async op's result should land (besides the Activity log).
#[derive(Clone, Copy, PartialEq)]
enum OpTag {
    Generic,
    Identify,
}

/// Fingerprint snapshot for the Fingerprint screen.
#[derive(Default, Clone)]
struct FpInfo {
    available: bool,
    device: Option<String>,
    enrolled: Vec<String>,
    method: String,
}

/// Daemon self-report (`Request::Health`): camera tier + loaded models.
#[derive(Clone)]
struct HealthInfo {
    tier: String,
    rgb_dev: Option<String>,
    ir_dev: Option<String>,
    mesh: bool,
    adapter: bool,
    rgb_pad: Option<irlume_common::PadModelStatus>,
    ir_pad: Option<irlume_common::PadModelStatus>,
    version: String,
    /// The daemon's real AppArmor confinement label ("irlumed (enforce)",
    /// "unconfined", ...), or None when AppArmor is off or the daemon predates
    /// the field. Authoritative: the on-disk profile can exist while the daemon
    /// runs unconfined (a failed apparmor_parser load).
    apparmor: Option<String>,
    /// Daemon-latched experimental split camera pair state (ADR-0032 amendment
    /// 2026-10-13): `Some(true)` = enabled, `Some(false)` = disabled, `None` =
    /// older daemon. Share-safe read-only status for the Cameras view.
    split_trust: Option<bool>,
    /// Host-local prepacked ONNX model cache status (ADR-0047).
    /// `None` when the daemon predates this field or runs `Backend::LiteRt`.
    model_cache: Option<irlume_common::ModelCacheStatus>,
    /// Live runtime debug-tracing state reported by `Response::Health`.
    /// `None` when the daemon predates this field.
    debug_logging_active: Option<bool>,
}

/// Template-encryption + recovery status (`RecoveryStatus`).
#[derive(Clone, Copy, Default)]
struct RecoveryInfo {
    encrypted: bool,
    recovery_set: bool,
    tpm_present: bool,
    /// Whether the key that opens an encrypted store still exists. Encrypted
    /// with no key means the enrollment cannot be opened by anything, which
    /// `encrypted` alone cannot say.
    key_present: bool,
}

/// Messages streamed from the guided-enroll worker to the UI.
#[derive(Debug)]
enum WMsg {
    Cue {
        report: PositionReport,
        sampled_at: Instant,
    },
    Viewfinder {
        position: Option<FramingPosition>,
        sampled_at: Instant,
    },
    CaptureStarted,
    LegacyScanRequested,
    CaptureFraming {
        position: Option<FramingPosition>,
        sampled_mono_ms: u64,
    },
    /// A framing-guide poll got no answer (timeout / connection error). NOT a
    /// biometric observation: the UI must stop showing the last cue as if it
    /// were current (#309).
    Stall(String),
    Count(u8),
    Captured(usize, usize),
    Done {
        /// Scans whose IR burst the room mostly lit; above zero the UI says
        /// dark-room login is unverified (#312).
        ambient_lit: usize,
    },
    Err(String),
    Unknown(String),
    /// Scan 1 of a "new profile" enroll matched an existing identity, so the
    /// daemon merged it into `profile` instead. The worker ends here and hands
    /// off to the UI, which confirms with the user before adding the rest.
    /// `added_scans` are the scan(s) already appended (undo target on decline).
    SessionMerge(SessionMerge),
    Authorizing,
    MergePrompt {
        profile: String,
        /// Ambient-lit count of the scan(s) the merge already added, so the
        /// continuation's completion note covers them too (#312).
        ambient_lit: Option<usize>,
        /// Scans the daemon will still accept for this profile in the LOADED
        /// recognizer's space (#290 made the limit per recognizer). `None`
        /// when the daemon did not say, which is any daemon older than 0.9.0.
        room: Option<usize>,
        added_scans: Vec<String>,
    },
}

/// A pending "this face is already enrolled as X; add these scans to it?"
/// confirmation, raised when scan 1 of a new-profile enroll merged. `remaining`
/// is how many more scans to capture on confirm (capped at the 30-scan budget).
struct MergeConfirm {
    generation: Option<[u8; 16]>,
    profile: String,
    added_scans: Vec<String>,
    remaining: usize,
    /// Ambient-lit count of the already-added scan(s), seeded into the
    /// continuation's total (#312).
    ambient_lit: usize,
}

#[derive(Debug)]
struct SessionMerge {
    profile: String,
    remaining: usize,
    answer: mpsc::Sender<bool>,
}

struct ViewfinderSample {
    position: Option<FramingPosition>,
    sampled_at: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum EnrollmentPhase {
    #[default]
    Framing,
    Authorizing,
    Capturing,
    LegacyScan,
}

struct EnrollmentResultView {
    profile: String,
    captured: usize,
    total: usize,
    message: &'static str,
}

struct EnrollUi {
    generation: Option<[u8; 16]>,
    session_merge: Option<SessionMerge>,
    rx: mpsc::Receiver<WMsg>,
    stop: Arc<AtomicBool>,
    profile: String,
    last: Option<(PositionReport, Instant)>,
    viewfinder: Option<ViewfinderSample>,
    phase: EnrollmentPhase,
    capture_started_at: Option<Instant>,
    saw_capture_framing: bool,
    /// Active `(rgb_dev, ir_dev)` observed from daemon `Health` when enrollment
    /// opened (or refreshed while `Source::Health` stayed usable), so RGB-only
    /// hosts and pair-matched qualification state stay authoritative if `Health`
    /// expires while light polling is paused during enrollment.
    camera_pair_at_start: Option<(Option<String>, Option<String>)>,
    capture_framing: Option<(FramingPosition, u64)>,
    count: Option<u8>,
    /// The framing guide stopped answering (timeout or connection error), with
    /// the transport error. Rendered INSTEAD of the last cue: a stale
    /// "No face detected" reads as a biometric verdict and sends the user
    /// into lighting adjustments against a hung capture (#309).
    stalled: Option<String>,
    captured: usize,
    target: usize,
    /// Scans already on the profile from this enroll session before the worker
    /// started (e.g. the one scan a merge added), so the on-screen "scan X/Y"
    /// stays continuous across the merge-confirm continuation instead of
    /// restarting at 0.
    base: usize,
    /// Ambient-lit count of scans added BEFORE this worker started (the
    /// merged scan(s)), folded into the completion note's total (#312).
    ambient_base: usize,
    /// True when adding scans to an existing profile (`[a] improve`), so
    /// `draw_enroll` can show missing pose/lighting condition tips.
    improve: bool,
}

impl EnrollUi {
    fn result_view(&self, message: &'static str) -> EnrollmentResultView {
        EnrollmentResultView {
            profile: self.profile.clone(),
            captured: self.captured + self.base,
            total: self.target + self.base,
            message,
        }
    }
}

struct Op {
    label: String,
    tag: OpTag,
    rx: mpsc::Receiver<(bool, String)>,
}

/// Camera roles gathered off the event thread and bound to a passive inventory epoch.
#[derive(Default)]
struct CameraListing {
    pairs: Option<Vec<irlume_common::CameraPairInfo>>,
}

impl CameraListing {
    fn gather() -> Self {
        Self {
            pairs: match crate::daemon_poll(&Request::ListCameras) {
                Ok(Response::Cameras(pairs)) => Some(pairs),
                _ => None,
            },
        }
    }
}

/// A capture-schedule observation, bound to the pair it was measured on
/// so a later configuration change cannot present it as another pair's.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CaptureObservation {
    rgb: String,
    ir: String,
    text: String,
    runtime_context: Option<String>,
    qualification_context: Option<String>,
    /// `Some(true)` when enrollment will run the one-time capture-qualification
    /// check (`Unmeasured`/`Inconclusive`), `Some(false)` when enrollment skips
    /// it (`Measured`, `NoIrPair`, `NoCamera`, `ContextChanged`,
    /// `RuntimeDegraded`), and `None` when stored state is unknown/unreadable.
    needs_calibration: Option<bool>,
}

fn format_capture_qualification(response: Response) -> Option<CaptureObservation> {
    let Response::CaptureModeStatus {
        mode,
        source,
        qualification_state,
        qualification_reason,
        runtime_degradation,
        runtime_context,
        qualification_context,
        rgb,
        ir,
    } = response
    else {
        return None;
    };
    let report = crate::doctor::capture_mode_report_from_status(
        &mode,
        &source,
        &qualification_state,
        qualification_reason,
        runtime_degradation,
    );
    let needs_calibration = match &report {
        crate::doctor::CaptureModeReport::Unmeasured
        | crate::doctor::CaptureModeReport::Inconclusive(_) => Some(true),
        crate::doctor::CaptureModeReport::Measured(_, _)
        | crate::doctor::CaptureModeReport::NoIrPair
        | crate::doctor::CaptureModeReport::NoCamera
        | crate::doctor::CaptureModeReport::ContextChanged(_)
        | crate::doctor::CaptureModeReport::RuntimeDegraded(_) => Some(false),
        crate::doctor::CaptureModeReport::Unreadable(_)
        | crate::doctor::CaptureModeReport::QueryUnavailable(_)
        | crate::doctor::CaptureModeReport::Overridden(_) => None,
    };
    let (_, text) = crate::doctor::capture_mode_report_line(&report);
    let runtime_context = runtime_context
        .map(|value| printable(&value))
        .filter(|value| !value.trim().is_empty());
    let qualification_context = qualification_context
        .filter(|value| !value.is_null())
        .map(|value| printable(&value.to_string()))
        .filter(|value| !value.trim().is_empty());
    Some(CaptureObservation {
        rgb,
        ir: ir.unwrap_or_default(),
        text,
        runtime_context,
        qualification_context,
        needs_calibration,
    })
}

fn gather_capture_qualification() -> Option<CaptureObservation> {
    crate::daemon_poll(&Request::CaptureModeStatus)
        .ok()
        .and_then(format_capture_qualification)
}

fn receive_finished<T>(receiver: &Option<mpsc::Receiver<T>>) -> Option<Result<T, ()>> {
    match receiver.as_ref()?.try_recv() {
        Ok(value) => Some(Ok(value)),
        Err(mpsc::TryRecvError::Empty) => None,
        Err(mpsc::TryRecvError::Disconnected) => Some(Err(())),
    }
}

struct BackendSnapshot {
    observation: BackendObservation,
    litert: LiteRtEligibility,
}

#[derive(Default)]
struct BackendPreferences {
    snapshot: Option<(Instant, BackendSnapshot)>,
    load: Option<mpsc::Receiver<(Instant, BackendSnapshot)>>,
    cycle: RefreshCycle,
    /// The same tier `irlume auth backend status` prints, as last read, and
    /// when that read started. Read on its own clock ([`Self::TIER_INTERVAL`])
    /// and in its own worker, so a slow system manager never holds back the
    /// eligibility and observation reads.
    tier: Option<(Instant, Option<TierLine>)>,
    tier_load: Option<mpsc::Receiver<(Instant, Option<TierLine>)>>,
    #[cfg(test)]
    observe: Option<Arc<dyn Fn() -> BackendSnapshot + Send + Sync>>,
    #[cfg(test)]
    observe_tier: Option<Arc<dyn Fn() -> Option<TierLine> + Send + Sync>>,
}

impl BackendPreferences {
    const INTERVAL: Duration = Duration::from_secs(5);
    const MAX_AGE: Duration = Duration::from_secs(10);
    /// The tier runs the status admission, about a hundred `busctl` calls,
    /// so it is read when the page is entered and at most this often after.
    const TIER_INTERVAL: Duration = Duration::from_secs(60);
    /// How long a tier stays drawn after its read started: past the
    /// interval, so it stays drawn while the next read runs, and not past
    /// a missed read.
    const TIER_MAX_AGE: Duration = Duration::from_secs(2 * 60);
    const ADMIN_HELP: &str = "Admin: run irlume auth backend for explicit set commands.";
    const STATUS_HELP: &str = "Inspect with: irlume auth backend status.";

    fn refresh(&mut self, now: Instant, invalidate: bool) {
        if invalidate {
            self.snapshot = None;
            self.cycle.invalidate();
        }
        if !self.cycle.begin() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        #[cfg(test)]
        let observe = self.observe.clone();
        std::thread::spawn(move || {
            let read = || BackendSnapshot {
                litert: crate::backend_control::read_litert_eligibility(),
                observation: crate::backend_control::read_backend_observation(),
            };
            #[cfg(test)]
            let snapshot = observe.map_or_else(read, |mock| mock());
            #[cfg(not(test))]
            let snapshot = read();
            let _ = tx.send((now, snapshot));
        });
        self.load = Some(rx);
    }

    /// Read the tier in its own worker: always when `entered` (the page was
    /// just entered), otherwise only once [`Self::TIER_INTERVAL`] has passed
    /// since the last read started. One read at a time. On entry a tier
    /// older than the interval is dropped rather than shown.
    fn refresh_tier(&mut self, now: Instant, entered: bool) {
        let fresh = |at: Instant| now.saturating_duration_since(at) < Self::TIER_INTERVAL;
        if entered && !self.tier.as_ref().is_some_and(|(at, _)| fresh(*at)) {
            self.tier = None;
        }
        if self.tier_load.is_some()
            || (!entered && self.tier.as_ref().is_some_and(|(at, _)| fresh(*at)))
        {
            return;
        }
        let (tx, rx) = mpsc::channel();
        #[cfg(test)]
        let observe = self.observe_tier.clone();
        std::thread::spawn(move || {
            let read = crate::backend_control::read_litert_tier;
            #[cfg(test)]
            let tier = observe.map_or_else(read, |mock| mock());
            #[cfg(not(test))]
            let tier = read();
            let _ = tx.send((now, tier));
        });
        self.tier_load = Some(rx);
    }

    /// The tier to draw: one read that started less than
    /// [`Self::TIER_MAX_AGE`] before `now`, also while the next read runs.
    /// An older one is not current.
    fn tier(&self, now: Instant) -> Option<&TierLine> {
        self.tier
            .as_ref()
            .filter(|(at, _)| now.saturating_duration_since(*at) < Self::TIER_MAX_AGE)
            .and_then(|(_, tier)| tier.as_ref())
    }

    fn poll(&mut self, now: Instant) {
        if let Some(result) = receive_finished(&self.tier_load) {
            self.tier_load = None;
            // A worker that died leaves no tier, and the next read is due
            // at the interval from now.
            self.tier = Some(result.unwrap_or((now, None)));
        }
        if let Some(result) = receive_finished(&self.load) {
            self.load = None;
            if !self.cycle.finish(now)
                || result
                    .as_ref()
                    .is_ok_and(|(checked, _)| Self::expired(now, *checked))
            {
                self.snapshot = None;
                self.refresh(now, false);
            } else {
                self.snapshot = result.ok();
            }
        }
    }

    fn expired(now: Instant, checked: Instant) -> bool {
        now.saturating_duration_since(checked) >= Self::MAX_AGE
    }

    fn current(&self, now: Instant) -> Result<&BackendSnapshot, &'static str> {
        match &self.snapshot {
            Some((checked, snapshot)) if !Self::expired(now, *checked) => Ok(snapshot),
            Some(_) => Err("stale observation"),
            None if self.load.is_some() || self.cycle.completed.is_none() => Err("checking"),
            None => Err("unavailable"),
        }
    }

    /// The age of the observation [`Self::current`] accepts, else `None`.
    fn current_age(&self, now: Instant) -> Option<Duration> {
        self.current(now).ok()?;
        self.snapshot
            .as_ref()
            .map(|(checked, _)| now.saturating_duration_since(*checked))
    }

    /// The F4 line, worded as the other sources' observation ages.
    fn describe(&self, now: Instant) -> String {
        match (&self.snapshot, self.current_age(now)) {
            (_, Some(age)) => format!("checked {}s ago", age.as_secs()),
            (Some((checked, _)), None) => format!(
                "unavailable; last successful check {}s ago{}",
                now.saturating_duration_since(*checked).as_secs(),
                if self.load.is_some() {
                    "; updating"
                } else {
                    ""
                }
            ),
            (None, None) if self.load.is_some() || self.cycle.completed.is_none() => {
                "checking…".into()
            }
            (None, None) => "unavailable; not observed".into(),
        }
    }

    fn target(&self, now: Instant) -> Result<Backend, &'static str> {
        let Ok(snapshot) = self.current(now) else {
            return Err("Backend status is not current. Refresh Preferences or use the admin CLI.");
        };
        let status = &snapshot.observation;
        match &status.configured {
            Ok(selected) if status.selection_stable => match selected.backend {
                Backend::LiteRt => Ok(Backend::Hybrid),
                Backend::Hybrid => match snapshot.litert {
                    LiteRtEligibility::Unsupported => Err("LiteRT is unsupported on this install."),
                    LiteRtEligibility::MissingPayload => Err("The optional LiteRT payload is missing."),
                    LiteRtEligibility::Unconfirmed => Err("LiteRT eligibility is unconfirmed. Use the admin CLI preflight."),
                    LiteRtEligibility::NeedsPreflight if status.active == Some(*selected) => {
                        Ok(Backend::LiteRt)
                    }
                    LiteRtEligibility::NeedsPreflight => Err("Active Hybrid is unconfirmed. Check status with a matching CLI and daemon."),
                },
            },
            _ if snapshot.litert == LiteRtEligibility::Unsupported => Err(Self::STATUS_HELP),
            _ => Err(Self::ADMIN_HELP),
        }
    }
}

fn backend_name(backend: Backend) -> &'static str {
    match backend {
        Backend::Hybrid => "Hybrid",
        Backend::LiteRt => "LiteRT",
    }
}

#[cfg(test)]
type MockSudoStatus =
    Box<dyn Fn(&std::process::Command) -> std::io::Result<std::process::ExitStatus>>;

fn live_kind_label(kind: irlume_common::live::LiveOperationKind) -> &'static str {
    use irlume_common::live::LiveOperationKind as K;
    match kind {
        K::Authentication => "authentication",
        K::WalletAuthentication => "wallet authentication",
        K::Enrollment => "enrollment",
        K::Framing => "framing guide",
        K::Identification => "recognition test",
        K::CameraEnumeration => "camera inspection",
        K::CameraSetup => "camera setup",
        K::CaptureQualification => "capture qualification",
        K::CameraDiagnostics => "camera diagnostics",
        K::ProfileRead => "reading profiles",
        K::ProfileUpdate => "updating profiles",
        K::SensorReadiness => "sensor readiness",
        K::WalletRead => "reading wallet status",
        K::WalletUpdate => "updating wallet",
        K::RecoveryUpdate => "updating recovery",
        K::Compatibility => "compatibility work",
        K::Status => "status",
        K::Unknown => "unknown work",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CameraEpoch {
    supervisor: String,
    revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CameraChoice {
    supervisor: String,
    candidate: irlume_common::live_camera::CameraCandidate,
    rgb: String,
    ir: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SplitCameraChoice {
    supervisor: String,
    rgb_candidate: irlume_common::live_camera::CameraCandidate,
    ir_candidate: irlume_common::live_camera::CameraCandidate,
    rgb: String,
    ir: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MatchedCameraPair {
    Single(CameraChoice),
    Split(SplitCameraChoice),
}

/// TUI state. `Option` fields act as modal overlays; when several are
/// `Some`, `on_key` consumes input in this order (first match wins):
/// `error` (reading keys scroll; other keys dismiss) > `more_actions` (search/navigation) > `enroll` (Esc only) > `op` (q/Esc only) >
/// `input` (text entry) > `confirm` (y/n) > `enroll_merge` (y/n) > normal
/// screen keys. `suspend` is not a key state: the main loop takes it after
/// each key/tick, leaves the TUI, and runs the command. PageUp/PageDown
/// scroll the Activity panel in every state except text entry.
struct App {
    backend: BackendPreferences,
    #[cfg(test)]
    mock_sudo_status: Option<MockSudoStatus>,
    user: String,
    freshness: Freshness,
    clock_override: Option<Instant>,
    /// Unix seconds standing in for the wall clock, which the Overview's
    /// attempt line and the Faces recognition-test line read; tests pin it,
    /// and with it the zone (to UTC) for every local date the TUI prints,
    /// the Faces capture dates included.
    wall_override: Option<u64>,
    usable_sources: [bool; 14],
    show_live: bool,
    live: Option<irlume_common::live::LiveStatusSnapshot>,
    live_load: Option<mpsc::Receiver<Result<irlume_common::live::LiveStatusSnapshot, String>>>,
    live_epoch: Option<(irlume_common::diagnostics::OperationId, u64)>,
    capture_blocked: bool,
    unbound_health_fault: bool,
    camera_epoch: Option<CameraEpoch>,
    classified_epoch: Option<CameraEpoch>,
    camera_confirmation: Option<CameraChoice>,
    selected_camera_choice: Option<Option<CameraChoice>>,
    selected_profile_identity: Option<Option<FaceRowId>>,
    /// Profiles whose primary camera group is expanded on Faces, by name.
    /// Collapsed by default; opening one changes nothing but the view.
    faces_expanded: std::collections::BTreeSet<String>,
    /// The expansion `clear_source(Profiles)` put aside with the selection,
    /// and the account it was for: the next listing of that account opens
    /// the same profiles again.
    faces_expanded_parked: Option<(String, std::collections::BTreeSet<String>)>,
    qualification_load: Option<mpsc::Receiver<Option<CaptureObservation>>>,
    identify_checked_at: Option<Instant>,
    screen: usize,
    sel: usize,
    /// Bound by the single-instance guard; `None` when the guard is off.
    /// Polled each event-loop tick for handoff navigation from a later
    /// `irlume tui` launch.
    handoff_listener: Option<std::os::unix::net::UnixListener>,
    /// At most one deferred second-instance `goto:<page>` destination queued
    /// while an active foreground camera sheet, prompt, or confirmation owns
    /// the UI. Applied automatically once the UI becomes idle.
    pending_handoff: Option<usize>,
    /// A pending deep-link destination (`--page` or a handoff): (screen the
    /// TUI started on, requested screen). Applied by `recompute_visible`
    /// once the requested screen is actually visible; ANY user input
    /// cancels it. Capability-gated screens therefore never yank the user.
    launch_destination: Option<(usize, usize)>,
    profiles: Vec<ProfileSummary>,
    camera_groups: Vec<irlume_common::CameraGroupSummary>,
    camera_store_error: Option<String>,
    /// The primary enrollment's camera binding (ADR-0029), for the role
    /// labels on Cameras; `None` from an older daemon or before binding.
    primary_camera: Option<irlume_common::PrimaryCameraBinding>,
    /// Whether the loaded enrollment carries per-user IR center/edge ratio
    /// calibration (`Response::Enrollment.ir_ratio_calibrated`). `None` until
    /// an enrollment reply lands.
    ir_ratio_calibrated: Option<bool>,
    /// Whether the legacy eyes-open requirement is still active on this
    /// account (`Response::Enrollment.require_eyes_open`), blocking face auth.
    require_eyes_open: bool,
    /// The Cameras details panel is open for the selected pair.
    cam_details: bool,
    /// A keyring re-check was asked for while one was in flight.
    keyring_refresh_queued: bool,
    /// The generation the in-flight keyring request was started with.
    keyring_running_generation: u64,
    keyring_armed: Option<bool>,
    /// Seal-tier label from envelope metadata (e.g. "pcrlock NV 0x… (Tier 2)");
    /// `None` when not armed or the daemon predates the request.
    keyring_policy: Option<String>,
    /// Whether the bound PCRs drifted since sealing (`KeyringInfo`).
    keyring_drift: Option<bool>,
    /// Explicit live diagnostic observation; ordinary polling never refreshes it.
    keyring_checked_at: Option<std::time::Instant>,
    keyring_load: Option<mpsc::Receiver<(u64, Result<Response, String>)>>,
    keyring_generation: u64,
    /// What kind of secret is armed (`KeyringInfo`); `None` from an older
    /// daemon. Shown in the sealed line; it also selects the upgrade notice
    /// and the re-arm hint.
    keyring_kind: Option<irlume_common::KeyringSecretKind>,
    /// What the daemon answered for this account's attempt record
    /// (`LastAttempts`, ADR-0030 §5), led with on Overview. `None` until an
    /// answer for the current account and generation lands.
    attempts: Option<AttemptsReply>,
    /// An in-flight `LastAttempts`, tagged with the account and the
    /// `Worker::Attempts` generation it was asked for, so a reply for
    /// another account or from before an invalidation is never installed.
    attempts_load: Option<mpsc::Receiver<(String, u64, AttemptsReply)>>,
    nodes: Vec<(String, irlume_camera::Role)>,
    /// Cached camera pairs, refreshed on the slow timer so the Cameras tab and
    /// move_sel don't re-probe the hardware on every keystroke and frame.
    /// The camera pairs as the DAEMON enumerated them (#187): the TUI never
    /// opens a video node itself, so this arrives via ListCameras and each
    /// entry carries the privacy state the daemon read while it had the
    /// device.
    pairs: Vec<irlume_common::CameraPairInfo>,
    /// Whether the daemon has ever ANSWERED ListCameras. An empty `pairs`
    /// with this false means "not asked yet, refused, or an older daemon",
    /// which must not be drawn as "no cameras found" (#187): that claim
    /// contradicted the active-pair line right under it on a daemon that
    /// predates the request.
    pairs_known: bool,
    /// Current capture schedule from the daemon (`CaptureModeStatus`), for
    /// the Cameras info block — e.g. "sequential (source: measured; …)".
    /// `None` = not fetched / daemon refused: drawn as unknown, never blank.
    capture_mode: Option<CaptureObservation>,
    /// The camera inventory epoch the installed enrollment reply's
    /// `connected_handle`s were correlated under (ADR-0030 §4/§6): the
    /// daemon correlates at reply time, so handles from one inventory are
    /// never compared with a listing from another.
    roles_epoch: Option<CameraEpoch>,
    camera_load: Option<mpsc::Receiver<CameraListing>>,
    /// Set when Diagnostics (`SC_REPAIR`) requested a camera listing while
    /// `Source::Live` inventory was unavailable or a prior listing was still in
    /// flight; consumed once `cameras_refresh_due` dispatches the listing.
    camera_refresh_requested: bool,
    activity: activity::Activity,
    input: Option<(String, String, Pending)>,
    confirm: Option<Confirm>,
    /// True while mouse capture is released so the terminal's own selection
    /// works (the `[M]` toggle); wheel scroll is unavailable meanwhile.
    mouse_select: bool,
    #[cfg(test)]
    mouse_output: Vec<u8>,
    /// Last observed mouse pointer cell for ANSI-native hover highlights.
    /// Cleared on keyboard input or when mouse capture is released.
    pointer: Option<(u16, u16)>,
    /// Last click inside the More actions (`F2`) list for double-click open.
    action_click: Option<(usize, Instant)>,
    /// Bounds of the active top overlay/modal for backdrop-click handling.
    overlay_rect: std::cell::Cell<Option<Rect>>,
    /// Shown inside safety-locked modals when a user clicks the dimmed backdrop.
    dialog_lock_hint: bool,
    /// Temporarily reveals masked secret text in `self.input`; reset on close.
    input_reveal: bool,
    /// Floating non-blocking status toast stack (up to `MAX_VISIBLE_TOASTS`).
    toasts: std::collections::VecDeque<Toast>,
    /// Deferred Simple Mode completion toast held while an overlay (such as F4) blocks toasts.
    pending_toast: Option<(String, ToastKind)>,
    /// Monotonic count of Activity log entries written on this App instance.
    log_seq: u64,
    /// Monotonic count of status toasts raised on this App instance.
    toast_seq: u64,
    /// Clickable content regions recorded each frame by `draw`, consulted by
    /// `on_click`. Interior mutability because `draw` takes `&self`.
    click_targets: std::cell::RefCell<Vec<(Rect, Click)>>,
    /// Input must match a fully drawn window, including after a resize.
    window_area: std::cell::Cell<Option<Rect>>,
    /// Last rendered dialog bounds and scroll limit; controls stay outside the body.
    dialog_view: std::cell::Cell<(Rect, u16)>,
    dialog_scroll: std::cell::Cell<u16>,
    /// Screen, paragraph bounds, scroll offset and maximum, rebuilt during render.
    page_view: std::cell::Cell<(usize, Rect, u16, u16)>,
    /// The [?] full-keymap overlay (tier two of the disclosure ladder).
    show_help: bool,
    more_actions: Option<(String, usize)>,
    /// The compact section chooser uses the same visible navigation order.
    sections: Option<usize>,
    /// Screen and focused action's key; stale focus never carries to a new
    /// page, and an action that leaves the walk takes the focus with it.
    action_focus: Option<(usize, &'static str)>,
    /// Reveal a newly focused action once, leaving subsequent wheel scroll free.
    action_reveal: std::cell::Cell<bool>,
    /// Selected row of the Welcome hub (Enter jumps to its screen).
    hub_sel: usize,
    op: Option<Op>,
    enroll: Option<EnrollUi>,
    enrollment_result: Option<EnrollmentResultView>,
    /// A pending merge confirmation (scan 1 matched an existing profile).
    enroll_merge: Option<MergeConfirm>,
    fp: FpInfo,
    recovery: Option<RecoveryInfo>,
    suspend: Option<Suspend>,
    /// Enrollment intent parked while the daemon fix runs; resumed (once) as
    /// soon as the daemon answers after the suspended sudo step.
    resume_enroll: Option<ResumeEnroll>,
    resume_enroll_generation: Option<[u8; 16]>,
    /// A resumed new enrollment waiting for the restarted daemon's profile
    /// load, with the store generation recorded when it was parked.
    resume_new_enroll_on_load: Option<Option<[u8; 16]>>,
    /// This session's last recognition test result, (recognized, words),
    /// shown under the Faces list.
    identify_result: Option<(bool, String)>,
    /// Last IR liveness self-test result, shown on the Repair screen.
    /// Repair-tab diagnostics + selection.
    repair: Vec<Check>,
    /// Active post-repair `"Checking again"` state (`R2-TUI-UX-002`).
    repair_recheck: Option<RepairRecheck>,
    /// Check label awaiting confirmation from Diagnostics `apply_fix`.
    pending_repair_label: Option<String>,
    /// Check label preserved across a suspended repair command so
    /// `refresh_after_suspend` unconditionally re-arms `"Checking again"`
    /// even if a pre-repair worker completed before the command ran.
    suspended_repair_label: Option<String>,
    /// Configured camera pair captured when a configured-pair confirmation
    /// modal opens; invalidated if background Health changes the active pair.
    configured_pair_confirmation: Option<ConfiguredPairConfirmation>,
    repair_sel: usize,
    repair_tab: DiagnosticsTab,
    /// The selected Diagnostics check is open in place (ADR-0030 §1.7):
    /// its full diagnosis and its fix under the row. Enter, a second click
    /// and Esc change it; it follows the selection, like the Cameras panel.
    repair_expanded: bool,
    /// Selected row index in the Login & Apps PAM integration matrix.
    pam_sel: usize,
    /// Bring the selected Login & Apps row into view on the next frame, once.
    pam_reveal: std::cell::Cell<bool>,
    /// Whether the collapsible uninstalled PAM surfaces section is expanded.
    pam_show_uninstalled: bool,
    /// Bring the selected Diagnostics check into view on the next frame,
    /// once. Set when the selection or the expansion changes, so the wheel
    /// stays free to read the page in between.
    repair_reveal: std::cell::Cell<bool>,
    /// The last click on a Diagnostics row: its cell, when, and the check
    /// it selected or toggled. Selecting moves the open check, so a repeat
    /// click on that cell stays on that check (ADR-0030 §1.1).
    repair_click: Option<(u16, u16, Instant, usize)>,
    /// Cameras-tab pair selection.
    cam_sel: usize,
    /// Cached Bitwarden observation. `heavy_known` distinguishes an unobserved
    /// install from an observed absence. Periodic NSS lookups stay on the worker;
    /// explicit setup actions still revalidate before changing anything.
    heavy: Option<crate::bitwarden::TuiState>,
    heavy_known: bool,
    heavy_load: Option<mpsc::Receiver<std::io::Result<Option<crate::bitwarden::TuiState>>>>,
    heavy_at: std::time::Instant,
    /// A prominent, dismissible error banner (e.g. "camera busy") so failures
    /// are never silently buried in the Activity log.
    error: Option<String>,
    /// Live daemon reachability (a real Ping, refreshed each tick), not a
    /// hardcoded socket-path check.
    daemon_up: bool,
    /// The four-way classification behind `daemon_up`; see `LightState::reach`.
    daemon_reach: crate::commands::DaemonReach,
    /// `daemon_reach` as the last light poll saw it. The live snapshot also
    /// moves `daemon_reach`, but only the light poll records the Wallet and
    /// Recovery reads, so a failed read is the running daemon's answer only
    /// when this poll saw it running.
    light_reach: crate::commands::DaemonReach,
    /// True only when the last light Ping proved daemon absence
    /// (`NotFound` / `ConnectionRefused`), distinguishing confirmed absence
    /// from Ping timeouts or other unreachable errors.
    daemon_absent_confirmed: bool,
    /// Last ListProfiles store error (corrupt enrollment / missing template key);
    /// distinguishes "file broken" from "no profiles" on the Repair tab.
    enroll_error: Option<String>,
    /// Typed non-store ListProfiles failure (authorization, starting, busy,
    /// transport, unsupported) kept distinct from store corruption (`R2-PARITY-004`).
    enroll_query_failure: Option<crate::doctor::DaemonQueryFailure>,
    /// Daemon self-report (Request::Health): its camera tier and loaded models:
    /// ground truth for the Repair rows (static path probes lie when the daemon
    /// runs with its own env, e.g. a packaged install).
    health: Option<HealthInfo>,
    preferences: Option<irlume_common::PreferencesState>,
    /// Timestamp when `preferences` was last observed from `light_load`.
    preferences_observed_at: Option<Instant>,
    /// Live `SettingsSnapshot` observed via `observe_settings()` (daemon IPC with local fallback).
    settings_snapshot: Option<irlume_common::SettingsSnapshot>,
    /// Where `settings_snapshot` came from (`Daemon`, `LocalOlderDaemon`, `LocalDaemonUnavailable`).
    settings_origin: Option<irlume_common::client::SettingsOrigin>,
    /// Timestamp when `settings_snapshot` was last observed from `SettingsOrigin::Daemon`.
    settings_observed_at: Option<Instant>,
    /// Non-None when `settings.conf` is a declarative/read-only symlink (e.g. NixOS).
    settings_read_only: Option<String>,
    /// In-flight background settings observation load.
    settings_load: Option<mpsc::Receiver<SettingsPollOutcome>>,
    /// Session-local flag raised when a `RestartRequired` or `RestartRecommended` setting is mutated.
    restart_needed: bool,
    /// Active category filter sub-tab on Camera Controls.
    cam_ctrl_tab: CameraControlsTab,
    /// Selected row index on Camera Controls.
    cam_ctrl_sel: usize,
    /// Scroll offset for Camera Controls list rendering.
    cam_ctrl_scroll: std::cell::Cell<usize>,
    /// Visible row capacity of the Camera Controls list on the last draw pass.
    cam_ctrl_page_h: std::cell::Cell<usize>,
    /// Narrow-viewport inline detail expansion toggle on Camera Controls (`Enter`).
    cam_ctrl_details_expanded: bool,
    /// Active category filter sub-tab on Settings (Preferences).
    settings_tab: SettingsControlsTab,
    /// Selected setting index on Settings (Preferences).
    settings_sel: usize,
    /// Reveal the newly selected Settings row once on keyboard navigation.
    settings_reveal: std::cell::Cell<bool>,
    /// Last rendered Preferences body `(width, height)` for resize reveal.
    settings_last_area: std::cell::Cell<(u16, u16)>,
    /// True when the selected Preferences row's primary line (label + pill) was
    /// visible on the last drawn frame.
    settings_selected_primary_visible: std::cell::Cell<bool>,
    /// Stable row anchor across zero-match filter edits on Preferences / Camera Controls.
    settings_filter_anchor: Option<views::settings_controls::SettingRowId>,
    /// Narrow-viewport inline detail expansion toggle on Settings (`Enter`).
    settings_details_expanded: bool,
    /// On-demand read-only live RGB V4L2 controls snapshot state.
    v4l2_inspect: V4l2InspectState,
    /// Monotonic generation token for V4L2 inspect results (incremented on
    /// daemon invalidation, camera hotplug epoch change, or capture-block flip).
    v4l2_inspect_gen: u64,
    /// In-flight on-demand V4L2 RGB controls snapshot worker.
    v4l2_inspect_load: Option<V4l2InspectLoad>,
    /// Active `Ctrl+K` Command Palette shadow modal state.
    palette: Option<CommandPaletteState>,
    /// Active floating right-click context menu over a setting row.
    context_menu: Option<ContextMenuState>,
    /// Active floating right-click / `Shift+F10` context menu on Faces,
    /// Cameras, Diagnostics, or Login & Apps.
    page_context_menu: Option<PageContextMenu>,
    /// Rendered setting-row hitboxes for right-click context menu targeting.
    setting_row_hits: std::cell::RefCell<Vec<(Rect, irlume_common::settings::SettingKey, usize)>>,
    /// Rendered row hitboxes for right-click context menus on non-settings pages.
    page_row_hits: std::cell::RefCell<Vec<(Rect, PageRowHit)>>,
    /// Back and forward navigation history stacks (`Alt+Left` / `Alt+Right`, bounded).
    nav_back: Vec<usize>,
    nav_forward: Vec<usize>,
    /// Terminal window focus state from `Event::FocusGained` / `Event::FocusLost`.
    window_focused: bool,
    /// Non-blocking post-suspend daemon reconnect state (replaces blocking sleep).
    reconnect_deadline: Option<Instant>,
    reconnect_next_probe: Option<Instant>,
    reconnect_load: Option<mpsc::Receiver<bool>>,
    /// Persisted wide master-detail split ratio percentage (`35..=70`), `None` = default.
    split_ratio_pct: Option<u8>,
    /// Last click on a split divider for double-click reset to default.
    split_divider_click: Option<(u16, u16, Instant)>,
    /// Active left-button drag gesture (scrollbar or split divider).
    active_drag: Option<DragTarget>,
    /// Grab anchor for an active scrollbar thumb drag.
    active_drag_anchor: Option<ScrollbarDragAnchor>,
    /// True once an active `SplitDivider` drag actually moved the split ratio.
    split_drag_moved: bool,
    /// Interactive drag tracks recorded each frame (scrollbars + split dividers).
    drag_regions: std::cell::RefCell<Vec<(Rect, DragTarget)>>,
    /// Painted vertical scrollbar thumb intervals `(track, thumb_start_rel, thumb_len)`
    /// captured from the rendered frame buffer each draw pass.
    drag_thumbs: std::cell::RefCell<Vec<(Rect, usize, usize)>>,
    /// Scrollable modal layer that currently owns `dialog_scroll`.
    dialog_scroll_layer: std::cell::Cell<Option<TopLayer>>,
    /// Preserved reading offset for the Help overlay across suspended blocking modals.
    help_scroll: std::cell::Cell<u16>,
    /// Cursor and horizontal scroll state for modal text entry (`self.input`).
    input_cursor: std::cell::Cell<TextCursor>,
    /// Cursor and horizontal scroll state for `F2` More actions search.
    more_actions_cursor: std::cell::Cell<TextCursor>,
    /// Current scroll offset and visible page height of `F2` More actions list.
    more_actions_scroll: std::cell::Cell<usize>,
    more_actions_page_h: std::cell::Cell<usize>,
    /// Description preview scroll offset, max scroll, and painted rect for `F2` More actions.
    more_actions_desc_scroll: std::cell::Cell<u16>,
    more_actions_desc_max: std::cell::Cell<u16>,
    more_actions_desc_rect: std::cell::Cell<Rect>,
    /// Separate Cameras summary vs details mode/selection scroll state.
    cam_page_mode: std::cell::Cell<(bool, usize)>,
    cam_summary_scroll: std::cell::Cell<u16>,
    /// Read-only scroll offset and viewport `(rect, max_scroll)` for unpaired camera candidates.
    cam_candidate_scroll: std::cell::Cell<usize>,
    cam_candidate_view: std::cell::Cell<(Rect, usize)>,
    /// Cursor and horizontal scroll state for `Ctrl+K` Command Palette search.
    palette_cursor: std::cell::Cell<TextCursor>,
    /// Current scroll offset and visible page height of `Ctrl+K` Command Palette.
    palette_scroll: std::cell::Cell<usize>,
    palette_page_h: std::cell::Cell<usize>,
    /// MRU recently executed Command Palette actions (up to 4).
    palette_recent: Vec<PaletteAction>,
    /// Wide master-detail right-hand InspectorPane scroll offset & last rendered bounds.
    inspector_scroll: u16,
    inspector_view: std::cell::Cell<(usize, Rect, u16, u16)>,
    /// Full right-hand inspector pane bounds (including any fixed subpanel such
    /// as the V4L2 panel on Camera Controls) so wheel events never fall through
    /// to move the left list selection.
    inspector_pane_rect: std::cell::Cell<(usize, Rect)>,
    /// Off-thread read-only PAM plan preview for wide Login & Apps Inspector.
    pam_plan: Option<crate::pamwire::PamPlanPreview>,
    pam_plan_load: Option<mpsc::Receiver<crate::pamwire::PamPlanPreview>>,
    /// Cached once at startup so rendering never reads `/etc/os-release` per frame.
    is_nixos: bool,
    /// Active Wave 3 in-TUI elevated sheets & drawers.
    doctor_sheet: Option<DoctorSheet>,
    /// Detached background passive-doctor collector when `DoctorSheet` is
    /// dismissed while still loading, preventing overlapping doctor sweeps.
    doctor_sheet_bg: Option<(
        String,
        mpsc::Receiver<Vec<sheets::doctor_sheet::DoctorCheckRow>>,
    )>,
    camera_diag_sheet: Option<CameraDiagSheet>,
    support_report_sheet: Option<SupportReportSheet>,
    /// Detached background support-report receiver when the user hides the
    /// sheet while generation is still running, so completion still logs & toasts
    /// and re-opening reattaches instead of dropping it.
    support_report_bg: Option<(
        Instant,
        mpsc::Receiver<Result<sheets::support_report_sheet::SupportReportOutcome, String>>,
    )>,
    logs_drawer: Option<LogsDrawer>,
    auth_test_sheet: Option<AuthTestSheet>,
    /// Test-only deterministic override for `DoctorSheet` collection so unit
    /// tests never probe host systemd/filesystems.
    #[cfg(test)]
    doctor_sheet_runner: Option<fn(String) -> Vec<sheets::doctor_sheet::DoctorCheckRow>>,
    /// Inline `/` / `Ctrl+F` filter bar active on filterable screens.
    filter_bar: Option<FilterBarState>,
    /// Horizontal scroll column offset for the inline filter bar.
    filter_bar_scroll: std::cell::Cell<usize>,
    #[cfg(test)]
    clipboard_output: Vec<u8>,
    /// Activity panel scroll offset (lines up from the bottom; 0 = follow newest).
    act_scroll: usize,
    /// Whether the activity history is expanded. The default is a one-line
    /// recent-status strip so content keeps the vertical space.
    activity_open: bool,
    /// Full-height, session-only history; opening it performs no I/O.
    activity_history_open: bool,
    /// Disable repeating motion while preserving static status/progress.
    /// Set by `IRLUME_REDUCE_MOTION` for terminals or users that prefer it.
    reduce_motion: bool,
    /// Hardware-adaptive: the subset of screen indices to show (Tab walks these).
    /// e.g. a fingerprint-only desktop hides the camera/face screens entirely.
    visible: Vec<usize>,
    /// `[v]` / header pill advanced view: when false (Simple Mode), shows the
    /// 4 everyday destinations (`Overview`, `Faces`, `Login & Apps`, `Health & Help`,
    /// plus `Fingerprint` if present); when true, shows the full 8-page cockpit.
    advanced: bool,
    /// True when Advanced Mode was temporarily enabled for this session by a
    /// `--page`/`goto:` deep link or a Diagnostics fix without changing the
    /// user's saved `mode = "simple"` preference.
    advanced_session_override: bool,
    /// User dismissed the Overview Day-1 guided setup checklist.
    checklist_dismissed: bool,
    /// Saved `high_contrast` value from `tui.toml`, preserved when writing prefs.
    high_contrast_pref: bool,
    /// Optional path to per-user UI preferences (`tui.toml`); `None` in tests
    /// and under `sudo` without `IRLUME_TUI_CONFIG`.
    ui_prefs_path: Option<std::path::PathBuf>,
    /// Detected face-hardware capabilities (drives `visible` + the recommendation).
    caps: irlume_camera::Caps,
    reported_caps: irlume_camera::Caps,
    known_uvc_paths: Vec<String>,
    /// A fingerprint reader is present.
    fp_present: bool,
    fp_known: bool,
    /// An in-flight background ListProfiles, drained by `poll()`. The listing
    /// decrypts every profile under the TPM template key: ~350ms on the
    /// reference Zenbook, MEASURED 10.8s on a ThinkPad X13 Yoga Gen 4 whose
    /// TPM workqueue was hogging. Run synchronously it froze the UI for that
    /// long at startup and on every Profiles entry, and the short poll budget
    /// then read the still-working daemon as down; on its own thread it gets
    /// a real budget and the UI keeps drawing.
    profiles_load: Option<std::sync::mpsc::Receiver<ProfilesOutcome>>,
    /// True after at least one successful ListProfiles response has landed.
    /// An empty list is VALID OBSERVED STATE, not "never loaded": deriving
    /// "unloaded" from emptiness made every light poll on an unenrolled
    /// machine start another TPM-backed listing, and each one occupies the
    /// daemon worker, which a login then waits behind.
    profiles_loaded: bool,
    profile_generation: Option<[u8; 16]>,
    input_profile_generation: Option<[u8; 16]>,
    /// The last landed machine snapshot; see [`Probes`]. Draw and run_checks
    /// only ever READ it, so both stay off every external interface.
    probes: Probes,
    /// An in-flight background probe sweep, drained by `poll()`.
    probes_load: Option<std::sync::mpsc::Receiver<Probes>>,
    /// At least one sweep has landed. Until then `probes` holds defaults,
    /// and copying defaults over the capabilities from a light poll hides
    /// real hardware; recompute_checks gates its copies on this.
    probes_landed: bool,
    /// An in-flight background light poll (daemon reads), drained by `poll()`.
    light_load: Option<std::sync::mpsc::Receiver<LightState>>,
    /// PAM-screen state, computed with the diagnostics (10s tier + screen
    /// entry), never in draw: rendering used to re-read every PAM service
    /// file and probe the LSM per FRAME.
    pam_cache: PamCache,
    /// Per-surface fingerprint coverage (#155), the same table `fingerprint
    /// status` prints; refreshed with the diagnostics when a reader exists.
    fp_coverage: Vec<(&'static str, &'static str, bool)>,
    spin: usize,
    quit: bool,
}

/// Run the interactive `irlume tui` terminal application.
///
/// # Errors
///
/// Returns an `std::io::Error` if command-line launch arguments are invalid,
/// stdout/stdin is not an interactive terminal, terminal initialization or
/// raw-mode setup fails, or drawing/event polling encounters an I/O failure.
pub fn run(args: &[String]) -> std::io::Result<()> {
    use std::io::IsTerminal;
    // Argument errors come first so `irlume tui --page bogus` prints usage
    // (and exits 2) even where the TUI could never draw. Drop the leading
    // "tui" subcommand word the dispatcher passed along.
    let tui_args: &[String] = if args.first().is_some_and(|a| a == "tui") {
        args.get(1..).unwrap_or(&[])
    } else {
        args
    };
    let launch = launch::parse_launch(tui_args).map_err(|usage| {
        eprintln!("{usage}");
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "usage")
    })?;
    // Single-instance guard BEFORE the TTY check: handing off to the
    // running TUI needs no terminal of its own (a script or a launcher can
    // navigate it), while a failed acquisition before the TTY error just
    // releases the kernel-held lock with the process. The guard is keyed by
    // the TARGET ACCOUNT the TUI manages, so `irlume tui --user bob` never
    // hands bob's page to alice's running window.
    let target_user = crate::user_arg(args);
    let guard = match launch::acquire_guard(&target_user, launch.page, launch.new_instance) {
        launch::GuardOutcome::Acquired(guard) => Some(guard),
        launch::GuardOutcome::HandedOff(message) => {
            println!("{message}");
            return Ok(());
        }
        launch::GuardOutcome::ProceedWithoutLock(message) => {
            eprintln!("irlume: {message}");
            None
        }
        launch::GuardOutcome::Disabled => None,
    };
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
        return Err(std::io::Error::other(
            "irlume tui needs an interactive terminal (TTY). Run it directly in a terminal.",
        ));
    }
    let handoff_listener = match guard.as_ref() {
        Some(guard) => Some(guard.listener().try_clone()?),
        None => None,
    };
    // Keep `guard` alive for the entire TUI session so `flock` stays held and
    // `Guard::drop` unlinks the pathname socket cleanly on exit.
    let _guard = guard;
    let mut terminal = ratatui::init();
    let mut app = App::new(crate::user_arg(args));
    app.handoff_listener = handoff_listener;
    theme::init_runtime_theme(launch.high_contrast || app.high_contrast_pref);
    let mut modes = TerminalModes::enter(!app.mouse_select);
    if let Some(page) = launch.page {
        // An explicit `--page` targeting an Advanced-only destination (e.g.
        // from KDE System Settings) activates Advanced Mode for this session
        // without overwriting the user's saved Simple Mode preference.
        if App::is_advanced_only_screen(page) && !app.advanced {
            app.enable_session_advanced();
        }
        // Applied by recompute_visible once prerequisites settle and the screen
        // is visible (a capability-gated page waits instead of flashing and
        // snapping away), and cancelled by intentional user input.
        let start = app.screen;
        app.launch_destination = Some((start, page));
        app.recompute_visible();
    }
    app.log('·', format!("irlume: managing '{}' (live)", app.user));
    app.refresh();
    let res = app.main_loop(&mut terminal, &mut modes);
    modes.leave();
    ratatui::restore();
    res
}

impl App {
    /// `user` is resolved by the caller through `crate::user_arg`, NOT from
    /// $USER here.
    ///
    /// Under `sudo irlume tui` the environment says USER=root and LOGNAME=root
    /// while SUDO_USER holds the person who actually ran it, and this screen
    /// tells users to run it with sudo to see root-only settings. Reading $USER
    /// therefore pointed every one of this file's requests at the account
    /// `root`: an empty dashboard for a fully configured user, and worse, `[a]`
    /// sealing the typed login password and `[e]` enrolling a face under the
    /// wrong account. `user_arg` is the single rule the rest of the CLI already
    /// follows, and it also honours an explicit `--user`.
    fn new(user: String) -> Self {
        // Hardware-adaptive screens: only show what the device can actually
        // do, so a fingerprint-only box never offers face/camera setup steps.
        //
        // Asked of the DAEMON, never probed here (#187 review): probing
        // classifies every node, which opens it, and App::new runs before
        // any other daemon contact, so it could open a node mid-capture. A
        // daemon that does not answer leaves capabilities unknown, and
        // unknown must not hide the camera screens on a machine that has
        // cameras, so the optimistic default stands until the first light
        // poll replaces it with the daemon's answer.
        let caps = irlume_camera::Caps {
            ir_pair: true,
            rgb: true,
        };
        // Keep optional screens discoverable until the background observations
        // land; construction must not wait for daemon, NSS, or fprintd replies.
        let fp_present = true;
        let ui_prefs_path = ui_prefs::resolve_path();
        let prefs = ui_prefs_path
            .as_deref()
            .map(ui_prefs::load)
            .unwrap_or_default();
        let visible = Self::compute_visible(
            &caps,
            VisibilityInputs {
                fp_present,
                advanced: prefs.advanced,
            },
            &[],
        );
        let screen = visible.first().copied().unwrap_or(0);
        Self {
            user,
            freshness: Freshness::default(),
            clock_override: None,
            wall_override: None,
            usable_sources: [false; 14],
            show_live: false,
            live: None,
            live_load: None,
            live_epoch: None,
            capture_blocked: false,
            unbound_health_fault: false,
            camera_epoch: None,
            classified_epoch: None,
            camera_confirmation: None,
            selected_camera_choice: None,
            selected_profile_identity: None,
            faces_expanded: Default::default(),
            faces_expanded_parked: None,
            qualification_load: None,
            identify_checked_at: None,
            screen,
            sel: 0,
            handoff_listener: None,
            pending_handoff: None,
            launch_destination: None,
            profiles: Vec::new(),
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
            ir_ratio_calibrated: None,
            require_eyes_open: false,
            cam_details: false,
            keyring_refresh_queued: false,
            keyring_running_generation: 0,
            keyring_armed: None,
            keyring_policy: None,
            keyring_drift: None,
            keyring_checked_at: None,
            keyring_load: None,
            keyring_generation: 0,
            keyring_kind: None,
            attempts: None,
            attempts_load: None,
            // EMPTY at construction (#187 review caught this one): App::new
            // ran before any daemon contact, so probing here opened every
            // node while the daemon might be mid-authentication. The light
            // poll fills both in from the daemon within the first tick.
            nodes: Vec::new(),
            pairs: Vec::new(),
            pairs_known: false,
            capture_mode: None,
            roles_epoch: None,
            camera_load: None,
            camera_refresh_requested: false,
            activity: activity::Activity::default(),
            input: None,
            confirm: None,
            mouse_select: false,
            #[cfg(test)]
            mouse_output: Vec::new(),
            pointer: None,
            action_click: None,
            overlay_rect: std::cell::Cell::new(None),
            dialog_lock_hint: false,
            input_reveal: false,
            toasts: std::collections::VecDeque::new(),
            pending_toast: None,
            log_seq: 0,
            toast_seq: 0,
            click_targets: std::cell::RefCell::new(Vec::new()),
            window_area: std::cell::Cell::new(None),
            dialog_view: std::cell::Cell::new((Rect::default(), 0)),
            dialog_scroll: std::cell::Cell::new(0),
            page_view: std::cell::Cell::new((usize::MAX, Rect::default(), 0, 0)),
            show_help: false,
            more_actions: None,
            sections: None,
            action_focus: None,
            action_reveal: std::cell::Cell::new(false),
            hub_sel: 0,
            op: None,
            enroll: None,
            enrollment_result: None,
            enroll_merge: None,
            fp: FpInfo::default(),
            recovery: None,
            suspend: None,
            resume_enroll: None,
            resume_enroll_generation: None,
            resume_new_enroll_on_load: None,
            identify_result: None,
            repair: Vec::new(),
            repair_recheck: None,
            pending_repair_label: None,
            suspended_repair_label: None,
            configured_pair_confirmation: None,
            repair_sel: 0,
            repair_tab: DiagnosticsTab::All,
            repair_expanded: false,
            pam_sel: 0,
            pam_reveal: std::cell::Cell::new(false),
            pam_show_uninstalled: false,
            repair_reveal: std::cell::Cell::new(false),
            repair_click: None,
            cam_sel: 0,
            heavy: None,
            heavy_known: false,
            heavy_load: None,
            heavy_at: std::time::Instant::now(),
            error: None,
            daemon_up: false,
            daemon_reach: crate::commands::DaemonReach::Down,
            light_reach: crate::commands::DaemonReach::Down,
            daemon_absent_confirmed: false,
            enroll_error: None,
            enroll_query_failure: None,
            health: None,
            preferences: None,
            preferences_observed_at: None,
            settings_snapshot: None,
            settings_origin: None,
            settings_observed_at: None,
            settings_read_only: None,
            settings_load: None,
            restart_needed: false,
            cam_ctrl_tab: CameraControlsTab::All,
            cam_ctrl_sel: 0,
            cam_ctrl_scroll: std::cell::Cell::new(0),
            cam_ctrl_page_h: std::cell::Cell::new(1),
            cam_ctrl_details_expanded: false,
            settings_tab: SettingsControlsTab::All,
            settings_sel: 0,
            settings_reveal: std::cell::Cell::new(false),
            settings_last_area: std::cell::Cell::new((0, 0)),
            settings_selected_primary_visible: std::cell::Cell::new(false),
            settings_filter_anchor: None,
            settings_details_expanded: false,
            v4l2_inspect: V4l2InspectState::Idle,
            v4l2_inspect_gen: 0,
            v4l2_inspect_load: None,
            palette: None,
            context_menu: None,
            page_context_menu: None,
            setting_row_hits: std::cell::RefCell::new(Vec::new()),
            page_row_hits: std::cell::RefCell::new(Vec::new()),
            nav_back: Vec::new(),
            nav_forward: Vec::new(),
            window_focused: true,
            reconnect_deadline: None,
            reconnect_next_probe: None,
            reconnect_load: None,
            split_ratio_pct: prefs.split_ratio_pct,
            split_divider_click: None,
            active_drag: None,
            active_drag_anchor: None,
            split_drag_moved: false,
            drag_regions: std::cell::RefCell::new(Vec::new()),
            drag_thumbs: std::cell::RefCell::new(Vec::new()),
            dialog_scroll_layer: std::cell::Cell::new(None),
            help_scroll: std::cell::Cell::new(0),
            input_cursor: std::cell::Cell::new(TextCursor::default()),
            more_actions_cursor: std::cell::Cell::new(TextCursor::default()),
            more_actions_scroll: std::cell::Cell::new(0),
            more_actions_page_h: std::cell::Cell::new(8),
            more_actions_desc_scroll: std::cell::Cell::new(0),
            more_actions_desc_max: std::cell::Cell::new(0),
            more_actions_desc_rect: std::cell::Cell::new(Rect::default()),
            cam_page_mode: std::cell::Cell::new((false, 0)),
            cam_summary_scroll: std::cell::Cell::new(0),
            cam_candidate_scroll: std::cell::Cell::new(0),
            cam_candidate_view: std::cell::Cell::new((Rect::default(), 0)),
            palette_cursor: std::cell::Cell::new(TextCursor::default()),
            palette_scroll: std::cell::Cell::new(0),
            palette_page_h: std::cell::Cell::new(10),
            palette_recent: Vec::new(),
            inspector_scroll: 0,
            inspector_view: std::cell::Cell::new((usize::MAX, Rect::default(), 0, 0)),
            inspector_pane_rect: std::cell::Cell::new((usize::MAX, Rect::default())),
            pam_plan: None,
            pam_plan_load: None,
            is_nixos: crate::nixos::host_is_nixos(),
            doctor_sheet: None,
            doctor_sheet_bg: None,
            camera_diag_sheet: None,
            support_report_sheet: None,
            support_report_bg: None,
            logs_drawer: None,
            auth_test_sheet: None,
            #[cfg(test)]
            doctor_sheet_runner: None,
            filter_bar: None,
            filter_bar_scroll: std::cell::Cell::new(0),
            #[cfg(test)]
            clipboard_output: Vec::new(),
            backend: BackendPreferences::default(),
            #[cfg(test)]
            mock_sudo_status: None,
            act_scroll: 0,
            activity_open: false,
            activity_history_open: false,
            reduce_motion: std::env::var_os("IRLUME_REDUCE_MOTION")
                .is_some_and(|v| !v.is_empty() && v != "0"),
            visible,
            reported_caps: caps,
            known_uvc_paths: Vec::new(),
            caps,
            fp_present,
            fp_known: false,
            advanced: prefs.advanced,
            advanced_session_override: false,
            checklist_dismissed: prefs.checklist_dismissed,
            high_contrast_pref: prefs.high_contrast,
            ui_prefs_path,
            profiles_load: None,
            profiles_loaded: false,
            profile_generation: None,
            input_profile_generation: None,
            probes: Probes::default(),
            probes_load: None,
            probes_landed: false,
            light_load: None,
            pam_cache: PamCache::default(),
            fp_coverage: Vec::new(),
            spin: 0,
            quit: false,
        }
    }

    /// User-facing destinations in the same stable order as the sidebar.
    /// Hardware-inapplicable views stay absent, while Diagnostics remains in
    /// place as its checks change so fixing a problem never makes the current
    /// destination disappear underneath the user. Overview owns completion and
    /// next-step guidance.
    fn compute_visible(
        caps: &irlume_camera::Caps,
        state: VisibilityInputs,
        _checks: &[Check],
    ) -> Vec<usize> {
        let VisibilityInputs {
            fp_present,
            advanced,
        } = state;
        NAV_ORDER
            .into_iter()
            .filter(|&i| match i {
                // Essential face path requires a camera.
                SC_PROFILES => caps.rgb,
                // Everyday Simple Mode keeps 4 calm destinations (+ Fingerprint
                // if present). Wallet, Recovery, Cameras, and Preferences live
                // in Advanced Mode (with Wallet & Recovery essentials surfaced
                // inline on Simple Login & Apps, and KCM `--page` / Fix routing
                // automatically opening Advanced Mode for the session).
                SC_KEYRING => advanced && (caps.ir_pair || fp_present),
                SC_RECOVERY => advanced && caps.rgb,
                SC_CAMERAS => advanced && caps.rgb,
                SC_CAMERA_CONTROLS => advanced && caps.rgb,
                SC_SETTINGS => advanced,
                // Diagnostics / Health & Help is stable navigation.
                SC_REPAIR => true,
                // Fingerprint screen only if a reader exists.
                SC_FINGERPRINT => fp_present,
                // Overview / Login & Apps: always.
                _ => true,
            })
            .collect()
    }

    /// Re-derive tab visibility from live state; keeps the current screen when
    /// it survives, else snaps to the nearest visible step.
    fn recompute_visible(&mut self) {
        let chosen_screen = self
            .sections
            .and_then(|index| self.visible.get(index))
            .copied();
        // The hub lists the VISIBLE screens, so this is where its list can
        // shrink ([v] leaves advanced view, a probe lands, the daemon goes
        // away). `move_sel` wraps modulo the current length, so a stale index
        // fixes itself on the next arrow, but until then no row is highlighted
        // and Enter silently opens nothing: an advertised key doing nothing,
        // which is the shape this pass keeps finding.
        let navigation_caps = irlume_camera::Caps {
            rgb: self.caps.rgb || self.reported_caps.rgb,
            ir_pair: self.caps.ir_pair || self.reported_caps.ir_pair,
        };
        self.visible = Self::compute_visible(
            &navigation_caps,
            VisibilityInputs {
                fp_present: self.fp_present,
                advanced: self.advanced,
            },
            &self.repair,
        );
        // Account maintenance without an attached camera (`R2-PARITY-013`):
        // existing face enrollments or encrypted recovery state stay reachable
        // for inspection, deletion, or key restore even when the camera is
        // unplugged or absent.
        let has_face_maintenance = !self.profiles.is_empty()
            || !self.camera_groups.is_empty()
            || self.enroll.is_some()
            || self.enrollment_result.is_some();
        if (has_face_maintenance || (self.screen == SC_PROFILES && !self.profiles_loaded))
            && !self.visible.contains(&SC_PROFILES)
        {
            let insert_at = self
                .visible
                .iter()
                .position(|screen| *screen == SC_WELCOME)
                .map_or(0, |pos| pos + 1);
            self.visible.insert(insert_at, SC_PROFILES);
        }
        let has_recovery_maintenance =
            self.recovery.is_some_and(|r| r.encrypted || r.recovery_set) || has_face_maintenance;
        if self.advanced
            && (self.keyring_armed == Some(true)
                || (self.screen == SC_KEYRING && self.keyring_armed.is_none()))
            && !self.visible.contains(&SC_KEYRING)
        {
            let insert_at = self
                .visible
                .iter()
                .position(|screen| {
                    matches!(
                        *screen,
                        SC_RECOVERY
                            | SC_PAM
                            | SC_REPAIR
                            | SC_CAMERAS
                            | SC_CAMERA_CONTROLS
                            | SC_SETTINGS
                    )
                })
                .unwrap_or(self.visible.len());
            self.visible.insert(insert_at, SC_KEYRING);
        }
        if self.advanced
            && (has_recovery_maintenance || (self.screen == SC_RECOVERY && self.recovery.is_none()))
            && !self.visible.contains(&SC_RECOVERY)
        {
            let insert_at = self
                .visible
                .iter()
                .position(|screen| {
                    matches!(
                        *screen,
                        SC_PAM | SC_REPAIR | SC_CAMERAS | SC_CAMERA_CONTROLS | SC_SETTINGS
                    )
                })
                .unwrap_or(self.visible.len());
            self.visible.insert(insert_at, SC_RECOVERY);
        }
        if ((self.advanced && self.current_inventory().is_some()) || self.screen == SC_CAMERAS)
            && !self.visible.contains(&SC_CAMERAS)
        {
            let insert_at = self
                .visible
                .iter()
                .position(|screen| matches!(*screen, SC_CAMERA_CONTROLS | SC_SETTINGS))
                .unwrap_or(self.visible.len());
            self.visible.insert(insert_at, SC_CAMERAS);
        }
        if ((self.advanced && self.current_inventory().is_some())
            || self.screen == SC_CAMERA_CONTROLS
            || self
                .launch_destination
                .is_some_and(|(_, dest)| dest == SC_CAMERA_CONTROLS))
            && !self.visible.contains(&SC_CAMERA_CONTROLS)
        {
            let insert_at = self
                .visible
                .iter()
                .position(|screen| *screen == SC_SETTINGS)
                .unwrap_or(self.visible.len());
            self.visible.insert(insert_at, SC_CAMERA_CONTROLS);
        }
        if self.visible.is_empty() {
            self.sections = None;
        } else if let Some(selected) = &mut self.sections {
            *selected = chosen_screen
                .and_then(|screen| self.visible.iter().position(|&visible| visible == screen))
                .unwrap_or((*selected).min(self.visible.len() - 1));
        }
        if !self.visible.contains(&self.screen) {
            let lost = self.screen;
            self.screen = if self.visible.contains(&SC_WELCOME) {
                SC_WELCOME
            } else {
                self.visible.first().copied().unwrap_or(0)
            };
            // Explain hardware-driven unavailability when a screen vanishes while
            // active, instead of silently snapping onto an unrelated page (`R2-VM-VIS-002`).
            if lost != SC_WELCOME && (self.advanced || !Self::is_advanced_only_screen(lost)) {
                let reason = self.hidden_section_reason(lost);
                let repair_title = self.screen_title(SC_REPAIR);
                let msg = format!(
                    "{} is unavailable: {reason}. Open {repair_title} (6) for details.",
                    self.screen_title(lost)
                );
                self.log('·', &msg);
                self.show_toast_kind(msg, ToastKind::Warn);
            }
        }
        // Clamp the hub selection into the list it now has.
        let rows = self.hub_rows().len();
        if rows > 0 && self.hub_sel >= rows {
            self.hub_sel = rows - 1;
        }
        // A launch deep link waits until its hardware/capability observations
        // have settled, lands once visible, or explains why the requested
        // section is unavailable instead of silently snapping to another page.
        if let Some((start, dest)) = self.launch_destination {
            if self.screen == start && self.launch_prereqs_observed(dest) {
                if self.visible.contains(&dest) {
                    self.launch_destination = None;
                    self.enter_screen(dest);
                } else if self.launch_prereqs_settled_unavailable(dest) {
                    self.launch_destination = None;
                    let reason = self.hidden_section_reason(dest);
                    let repair_title = self.screen_title(SC_REPAIR);
                    let msg = format!(
                        "{} is unavailable: {reason}. Open {repair_title} (6) for details.",
                        self.screen_title(dest)
                    );
                    self.log('·', &msg);
                    self.show_toast_kind(msg, ToastKind::Warn);
                }
            }
        }
        self.reconcile_palette_selection();
    }

    /// True once the initial hardware/capability observations gating `dest`
    /// have landed (so `App::new`'s optimistic defaults cannot cause a
    /// transient jump to a missing hardware screen before observations settle).
    fn launch_prereqs_observed(&self, dest: usize) -> bool {
        let camera_observed = {
            let health = self.freshness.observation(Source::Health);
            let live = self.freshness.observation(Source::Live);
            (health.last_success.is_some() || health.last_request_failed())
                && (live.last_success.is_some() || live.last_request_failed())
        };
        let profiles_observed = {
            let profiles = self.freshness.observation(Source::Profiles);
            self.profiles_loaded
                || profiles.last_success.is_some()
                || profiles.last_request_failed()
        };
        let fp_observed = {
            let fp = self.freshness.observation(Source::FingerprintReader);
            let machine = self.freshness.observation(Source::Machine);
            self.fp_known
                || fp.last_success.is_some()
                || fp.last_request_failed()
                || machine.last_request_failed()
        };
        match dest {
            SC_PROFILES | SC_RECOVERY => {
                let confirmed_camera = camera_observed
                    && (self.caps.rgb
                        || self.caps.ir_pair
                        || self.reported_caps.rgb
                        || self.reported_caps.ir_pair);
                confirmed_camera || (camera_observed && (profiles_observed || !self.daemon_up))
            }
            SC_FINGERPRINT => fp_observed,
            SC_KEYRING => {
                let confirmed_ir =
                    camera_observed && (self.caps.ir_pair || self.reported_caps.ir_pair);
                let confirmed_fp = fp_observed && self.fp_present;
                confirmed_ir || confirmed_fp || (camera_observed && fp_observed)
            }
            _ => true,
        }
    }

    /// True when the startup workers that could satisfy `dest` have actually
    /// completed a real poll cycle and confirmed `dest` is unavailable.
    fn launch_prereqs_settled_unavailable(&self, dest: usize) -> bool {
        let camera_settled = self.light_load.is_none()
            && self.live_load.is_none()
            && !self.freshness.cycle(Worker::Light).pending()
            && !self.freshness.cycle(Worker::Live).pending()
            && self.freshness.cycle(Worker::Light).completed.is_some()
            && self.freshness.cycle(Worker::Live).completed.is_some();
        let profiles_settled = self.profiles_load.is_none()
            && !self.freshness.cycle(Worker::Profiles).pending()
            && (self.freshness.cycle(Worker::Profiles).completed.is_some() || !self.daemon_up);
        let fp_settled = self.probes_load.is_none()
            && !self.freshness.cycle(Worker::Machine).pending()
            && self.freshness.cycle(Worker::Machine).completed.is_some();
        match dest {
            SC_PROFILES | SC_RECOVERY => camera_settled && profiles_settled,
            SC_FINGERPRINT => fp_settled,
            SC_KEYRING => camera_settled && fp_settled,
            _ => false,
        }
    }

    /// Enrollment as the chrome may claim it. `None` until ListProfiles has
    /// ever answered (`profiles_loaded`): an unanswered question must not
    /// render as "not enrolled", the same rule the Profiles empty state and
    /// the Done badge already follow.
    fn enrolled_known(&self) -> Option<bool> {
        if !self.profiles.is_empty() {
            Some(true)
        } else if self.profiles_loaded {
            Some(false)
        } else {
            None
        }
    }

    /// Login wiring as the chrome may claim it. `Probes` holds `login_wired:
    /// false` until the first sweep lands, and the hint, the Done body and the
    /// Done footer must not read that default as "not wired" (#187's rule:
    /// a default is not an observation).
    fn login_wired_known(&self) -> Option<bool> {
        self.probes_landed.then_some(self.probes.login_wired)
    }

    /// Capability-aware recommended unlock method (item: "suggest the best one").
    fn recommended(&self) -> &'static str {
        if self.face_camera_presence().is_none() && !self.source_usable(Source::FingerprintReader) {
            return "Hardware availability unknown; password remains available";
        }
        match (
            self.caps.ir_pair,
            self.observed_webcam_only(),
            self.fp_present && self.source_usable(Source::FingerprintReader),
        ) {
            // "in the dark", never "dark mode": IR needs no visible light,
            // but "dark mode" reads as a UI theme.
            (true, _, _) => "Face (IR) · secure: login, sudo, lock screen, in the dark",
            (false, true, true) => {
                "Fingerprint (secure), or Face (RGB) for supported lock screens only"
            }
            (false, true, false) => "Face (RGB) · convenience: supported lock screens only",
            (false, false, true) => "Fingerprint",
            (false, false, false) => {
                "Password remains available; biometric availability unconfirmed"
            }
        }
    }

    fn log(&mut self, g: char, m: impl Into<String>) {
        let now = self.now();
        self.activity.push_at_instant(g, m.into(), now);
        self.log_seq = self.log_seq.wrapping_add(1);
        // If the user has scrolled up to read history, hold their view in place
        // as new lines arrive (instead of yanking them to the bottom).
        if self.act_scroll > 0 {
            self.act_scroll += 1;
        }
        self.act_scroll = self.act_scroll.min(self.act_max());
    }

    /// Record a failure: log it AND raise the dismissible error banner so the
    /// user sees WHY something failed (not just a scrolled-off Activity line).
    fn set_error(&mut self, msg: impl Into<String>) {
        let m = msg.into();
        self.log('✗', m.clone());
        self.error = Some(m);
    }

    /// The Faces rows (ADR-0030 §2): each profile, its primary camera
    /// group and, while that is expanded, its scans; then each added camera
    /// it has scans on. Added-camera entries whose profile is no longer
    /// listed (a rename or a delete left them) follow every profile, so they
    /// can still be seen and removed.
    fn rows(&self) -> Vec<Row> {
        let owner = |profile: &str| self.profiles.iter().position(|p| p.name == profile);
        let added = || {
            self.camera_groups
                .iter()
                .enumerate()
                .flat_map(|(gi, group)| {
                    group
                        .profiles
                        .iter()
                        .enumerate()
                        .map(move |(gpi, entry)| (gi, gpi, entry.profile.as_str()))
                })
        };
        let mut rows = Vec::new();
        for (pi, profile) in self.profiles.iter().enumerate() {
            rows.push(Row::Profile(pi));
            rows.push(Row::PrimaryCamera(pi));
            if self.faces_expanded.contains(&profile.name) {
                rows.extend((0..profile.scans.len()).map(|si| Row::Scan(pi, si)));
            }
            rows.extend(
                added()
                    .filter(|(_, _, name)| owner(name) == Some(pi))
                    .map(|(gi, gpi, _)| Row::AddedCamera(gi, gpi)),
            );
        }
        rows.extend(
            added()
                .filter(|(_, _, name)| owner(name).is_none())
                .map(|(gi, gpi, _)| Row::AddedCamera(gi, gpi)),
        );
        rows
    }

    fn face_row_id(&self, row: Row) -> FaceRowId {
        match row {
            Row::Profile(pi) => FaceRowId::Profile(self.profiles[pi].name.clone()),
            Row::PrimaryCamera(pi) => FaceRowId::PrimaryCamera(self.profiles[pi].name.clone()),
            Row::Scan(pi, si) => FaceRowId::Scan {
                profile: self.profiles[pi].name.clone(),
                scan: self.profiles[pi].scans[si].clone(),
            },
            Row::AddedCamera(gi, gpi) => FaceRowId::AddedCamera {
                group: self.camera_groups[gi].id.clone(),
                profile: self.camera_groups[gi].profiles[gpi].profile.clone(),
            },
        }
    }

    fn selected_profile_row(&self) -> Option<FaceRowId> {
        self.rows().get(self.sel).map(|row| self.face_row_id(*row))
    }

    fn next_profile_name(&self) -> String {
        for n in 1..=MAX_PROFILES {
            let c = format!("Face Profile {n}");
            if !self.profiles.iter().any(|p| p.name == c) {
                return c;
            }
        }
        format!("Face Profile {}", self.profiles.len() + 1)
    }

    /// Show a non-blocking status toast that auto-expires after `TOAST_DURATION_MS`.
    pub(super) fn show_toast(&mut self, msg: impl Into<String>, is_error: bool) {
        self.show_toast_kind(
            msg,
            if is_error {
                ToastKind::Error
            } else {
                ToastKind::Info
            },
        );
    }

    /// Push a typed toast onto the bounded non-blocking notification stack.
    pub(super) fn show_toast_kind(&mut self, msg: impl Into<String>, kind: ToastKind) {
        self.push_toast_inner(None, msg, kind);
    }

    /// Push a coalescing toast that replaces any prior unexpired toast with the
    /// same `tag` while preserving all unrelated warnings and notices.
    pub(super) fn show_tagged_toast(
        &mut self,
        tag: ToastTag,
        msg: impl Into<String>,
        kind: ToastKind,
    ) {
        self.push_toast_inner(Some(tag), msg, kind);
    }

    fn push_toast_inner(&mut self, tag: Option<ToastTag>, msg: impl Into<String>, kind: ToastKind) {
        self.prune_expired_toasts();
        if let Some(t) = tag {
            self.toasts.retain(|toast| toast.tag != Some(t));
        }
        self.toast_seq = self.toast_seq.wrapping_add(1);
        self.toasts.push_back(Toast {
            id: self.toast_seq,
            message: msg.into(),
            created_at: self.now(),
            kind,
            tag,
        });
        while self.toasts.len() > MAX_VISIBLE_TOASTS {
            self.toasts.pop_front();
        }
    }

    /// Drop toasts whose display window has elapsed.
    pub(super) fn prune_expired_toasts(&mut self) {
        let now = self.now();
        let ttl = Duration::from_millis(TOAST_DURATION_MS);
        self.toasts
            .retain(|toast| now.saturating_duration_since(toast.created_at) < ttl);
    }

    /// Dismiss one toast card by its monotonic id.
    pub(super) fn dismiss_toast(&mut self, id: u64) {
        self.toasts.retain(|toast| toast.id != id);
    }

    /// Currently unexpired toasts in oldest-to-newest order (at most `MAX_VISIBLE_TOASTS`).
    pub(super) fn visible_toasts(&self) -> Vec<&Toast> {
        let now = self.now();
        let ttl = Duration::from_millis(TOAST_DURATION_MS);
        self.toasts
            .iter()
            .filter(|toast| now.saturating_duration_since(toast.created_at) < ttl)
            .collect()
    }

    /// When Simple Mode hides the idle Activity strip, surface user-triggered
    /// `log()` feedback via a non-blocking toast so guarded or informational
    /// actions never appear silent. If an overlay (such as F4 details) blocks
    /// toasts right now and no error modal is already showing, defer the toast
    /// until the overlay closes.
    pub(super) fn surface_hidden_activity_feedback(
        &mut self,
        prev_log_seq: u64,
        prev_toast_seq: u64,
    ) {
        if self.log_seq == prev_log_seq
            || self.toast_seq != prev_toast_seq
            || self.show_activity_strip()
        {
            return;
        }
        let Some((glyph, msg)) = self.activity.last().cloned() else {
            return;
        };
        let kind = match glyph {
            '✗' => ToastKind::Error,
            '!' | '⚠' => ToastKind::Warn,
            _ => ToastKind::Info,
        };
        if self.any_overlay_open() {
            if self.error.is_none() {
                self.pending_toast = Some((msg, kind));
            }
            return;
        }
        self.show_toast_kind(msg, kind);
    }

    /// Display any deferred Simple Mode toast once blocking overlays close.
    pub(super) fn flush_pending_toast(&mut self) {
        if self.show_activity_strip() {
            self.pending_toast = None;
            return;
        }
        if self.any_overlay_open() {
            return;
        }
        if let Some((msg, kind)) = self.pending_toast.take() {
            self.show_toast_kind(msg, kind);
        }
    }

    /// Return the newest visible toast message if one has not expired.
    #[cfg(test)]
    pub(super) fn active_toast(&self) -> Option<(&str, bool)> {
        let toast = self.visible_toasts().into_iter().last()?;
        Some((toast.message.as_str(), toast.kind == ToastKind::Error))
    }

    /// True when the mouse pointer currently rests inside `rect`.
    pub(super) fn is_hovered(&self, rect: Rect) -> bool {
        self.pointer
            .is_some_and(|(col, row)| rect.contains((col, row).into()))
    }

    /// Resolve the single topmost visible layer that owns painting, hit maps,
    /// keyboard, pointer, wheel, and paste events. Blocking modals strictly
    /// outrank every read-only or navigation overlay so a confirmation can
    /// never be painted over or have its targets replaced.
    pub(super) fn top_layer(&self) -> TopLayer {
        if self.error.is_some() {
            TopLayer::Error
        } else if self.input.is_some() {
            TopLayer::Input
        } else if self.confirm.is_some() {
            TopLayer::Confirm
        } else if self
            .enroll
            .as_ref()
            .is_some_and(|e| e.session_merge.is_some())
        {
            TopLayer::SessionMerge
        } else if self.enroll_merge.is_some() {
            TopLayer::EnrollMerge
        } else if self.sections.is_some() {
            TopLayer::Sections
        } else if self.show_help {
            TopLayer::Help
        } else if self.live_overlay_visible() {
            TopLayer::LiveOverlay
        } else if self.more_actions.is_some() {
            TopLayer::MoreActions
        } else if self.palette.is_some() {
            TopLayer::Palette
        } else if self.context_menu.is_some() {
            TopLayer::ContextMenu
        } else if self.page_context_menu.is_some() {
            TopLayer::PageContextMenu
        } else if self.doctor_sheet.is_some() {
            TopLayer::DoctorSheet
        } else if self.camera_diag_sheet.is_some() {
            TopLayer::CameraDiagSheet
        } else if self.support_report_sheet.is_some() {
            TopLayer::SupportReportSheet
        } else if self.logs_drawer.is_some() {
            TopLayer::LogsDrawer
        } else if self.auth_test_sheet.is_some() {
            TopLayer::AuthTestSheet
        } else if self.activity_history_open {
            TopLayer::ActivityHistory
        } else {
            TopLayer::Page
        }
    }

    /// Synchronize `dialog_scroll` when switching between scrollable modal
    /// layers, preserving Help's reading position while a blocking dialog
    /// (such as a quit confirmation) temporarily sits above it.
    pub(super) fn sync_dialog_scroll_layer(&self, layer: TopLayer) {
        let prev = self.dialog_scroll_layer.get();
        if prev == Some(layer) {
            return;
        }
        if prev == Some(TopLayer::Help) && self.show_help {
            self.help_scroll.set(self.dialog_scroll.get());
        }
        let next = if layer == TopLayer::Help {
            self.help_scroll.get()
        } else {
            0
        };
        self.dialog_scroll.set(next);
        self.dialog_scroll_layer.set(Some(layer));
    }

    /// Clear modal scroll ownership once no scrollable modal layer is active.
    pub(super) fn clear_dialog_scroll_layer(&self) {
        let prev = self.dialog_scroll_layer.get();
        if prev == Some(TopLayer::Help) && self.show_help {
            self.help_scroll.set(self.dialog_scroll.get());
        } else if !self.show_help {
            self.help_scroll.set(0);
        }
        self.dialog_scroll.set(0);
        self.dialog_scroll_layer.set(None);
    }

    /// Cleanly cancel any in-flight drag gesture and clear pending double-click
    /// trackers (called on mouse-capture release, focus loss, resize, and
    /// screen/overlay transitions).
    pub(super) fn cancel_active_drag(&mut self) {
        self.active_drag = None;
        self.active_drag_anchor = None;
        self.split_drag_moved = false;
        self.split_divider_click = None;
        self.repair_click = None;
        self.action_click = None;
    }

    /// Persist a split-layout change to `tui.toml`, surfacing a non-blocking
    /// notice on I/O failure while keeping the session layout intact.
    pub(super) fn persist_split_layout(&mut self, success_toast: Option<&str>) {
        if let Err(err) = self.persist_ui_prefs() {
            self.log(
                '⚠',
                format!("Layout changed for this session. Could not save preferences: {err}"),
            );
            self.show_tagged_toast(
                ToastTag::SplitLayout,
                "Layout changed for this session. Could not save preferences.",
                ToastKind::Warn,
            );
        } else if let Some(msg) = success_toast {
            self.show_tagged_toast(ToastTag::SplitLayout, msg, ToastKind::Info);
        }
    }

    /// Safety-locked dialogs that must never dismiss on a stray backdrop click
    /// (ADR-0030: confirmations, text entry, errors, enrollment merge prompts).
    pub(super) fn blocking_modal_open(&self) -> bool {
        self.error.is_some()
            || self.input.is_some()
            || self.confirm.is_some()
            || self.enroll_merge.is_some()
            || self
                .enroll
                .as_ref()
                .is_some_and(|e| e.session_merge.is_some())
    }

    /// True when any Wave 3 in-TUI elevated sheet or drawer is open.
    pub(super) fn active_sheet_open(&self) -> bool {
        self.doctor_sheet.is_some()
            || self.camera_diag_sheet.is_some()
            || self.support_report_sheet.is_some()
            || self.logs_drawer.is_some()
            || self.auth_test_sheet.is_some()
    }

    /// True when an in-TUI camera diagnostic or authentication test sheet is
    /// actively running a daemon/camera session.
    pub(super) fn running_daemon_sheet_open(&self) -> bool {
        self.camera_diag_sheet
            .as_ref()
            .is_some_and(CameraDiagSheet::is_running)
            || self
                .auth_test_sheet
                .as_ref()
                .is_some_and(AuthTestSheet::is_running)
    }

    /// True when a read-only support report is actively writing either inside
    /// an open `SupportReportSheet` or detached in `self.support_report_bg`.
    pub(super) fn support_report_running(&self) -> bool {
        self.support_report_bg.is_some()
            || self.support_report_sheet.as_ref().is_some_and(|s| {
                matches!(
                    s.state,
                    sheets::support_report_sheet::SupportReportState::Generating { .. }
                ) || s.rx.is_some()
            })
    }

    /// True when an active foreground camera sheet, daemon task, enrollment,
    /// typed prompt, confirmation, or error modal owns the UI and a
    /// second-instance handoff navigation must be deferred until idle.
    pub(super) fn handoff_navigation_deferred(&self) -> bool {
        self.blocking_modal_open()
            || self.camera_diag_sheet.is_some()
            || self.auth_test_sheet.is_some()
            || self.enroll.is_some()
            || self.daemon_task_running()
    }

    /// Close any open Wave 3 sheet/drawer, cancelling and reaping any worker
    /// process cleanly and preserving any in-flight passive doctor or
    /// support-report generation in its background receiver.
    pub(super) fn close_active_sheets(&mut self) {
        self.dismiss_doctor_sheet();
        self.camera_diag_sheet = None;
        self.dismiss_support_report_sheet();
        self.close_logs_drawer();
        self.auth_test_sheet = None;
    }

    /// Non-destructive read-only or navigation overlays that support both
    /// explicit `[×]` close buttons and safe outside-backdrop click dismissal.
    /// Excludes actively running camera/auth sheets so stray outside clicks
    /// never silently abort active camera work.
    pub(super) fn dismissible_overlay_open(&self) -> bool {
        !self.blocking_modal_open()
            && !self.running_daemon_sheet_open()
            && (self.show_help
                || self.more_actions.is_some()
                || self.sections.is_some()
                || self.palette.is_some()
                || self.context_menu.is_some()
                || self.page_context_menu.is_some()
                || self.active_sheet_open()
                || self.live_overlay_visible())
    }

    /// True for screens hidden from the 4-destination Simple sidebar and shown
    /// in Advanced Mode (still directly reachable via `--page`, `goto:`, or Fix).
    pub(super) fn is_advanced_only_screen(screen: usize) -> bool {
        matches!(
            screen,
            SC_KEYRING | SC_RECOVERY | SC_CAMERAS | SC_CAMERA_CONTROLS | SC_SETTINGS
        )
    }

    /// Human-facing screen title for the current mode (`Health & Help` in Simple
    /// Mode vs `Diagnostics` in Advanced Mode).
    pub(super) fn screen_title(&self, screen: usize) -> &'static str {
        if screen == SC_REPAIR && !self.advanced {
            "Health & Help"
        } else {
            SCREENS[screen]
        }
    }

    /// True when an explicit foreground daemon operation (`self.op`),
    /// on-demand camera diagnostics V4L2 inspect (`self.v4l2_inspect_load`),
    /// `CameraDiagSheet`, or `AuthTestSheet` is currently running.
    pub(super) fn daemon_task_running(&self) -> bool {
        self.op.is_some()
            || self.v4l2_inspect_load.is_some()
            || self
                .camera_diag_sheet
                .as_ref()
                .is_some_and(CameraDiagSheet::is_running)
            || self
                .auth_test_sheet
                .as_ref()
                .is_some_and(AuthTestSheet::is_running)
    }

    /// Whether the bottom Activity strip should occupy frame rows right now.
    /// Simple Mode hides the idle strip to keep the page uncluttered, while
    /// surfacing it immediately whenever a task/enrollment runs or the user
    /// explicitly opens/scrolls Activity.
    pub(super) fn show_activity_strip(&self) -> bool {
        self.advanced
            || self.activity_open
            || self.daemon_task_running()
            || self.enroll.is_some()
            || self.enrollment_result.is_some()
            || self.act_scroll > 0
    }

    /// Switch between Simple (`false`) and Advanced (`true`) modes, optionally
    /// persisting the user's choice to `tui.toml`.
    pub(super) fn set_advanced(&mut self, advanced: bool, persist: bool) {
        self.advanced = advanced;
        let save_err = if persist {
            self.advanced_session_override = false;
            self.persist_ui_prefs().err()
        } else {
            None
        };
        let leaving_adv_screen = !self.advanced && Self::is_advanced_only_screen(self.screen);
        if leaving_adv_screen {
            self.screen = SC_WELCOME;
        }
        self.recompute_visible();
        if leaving_adv_screen {
            self.enter_screen(SC_WELCOME);
        }
        if let Some(err) = save_err {
            let mode_label = if self.advanced {
                "Advanced mode"
            } else {
                "Simple mode"
            };
            self.log(
                '⚠',
                format!("{mode_label} enabled (session only; could not save preferences: {err})"),
            );
            self.show_tagged_toast(
                ToastTag::ViewMode,
                format!("{mode_label} (session only; could not save preferences)"),
                ToastKind::Error,
            );
        } else {
            let msg = if self.advanced {
                format!(
                    "Advanced mode enabled (all {} sections shown; v to simplify)",
                    self.visible.len()
                )
            } else {
                format!(
                    "Simple mode enabled ({} calm sections; v for advanced tools)",
                    self.visible.len()
                )
            };
            self.log('·', msg);
            self.show_tagged_toast(
                ToastTag::ViewMode,
                if self.advanced {
                    "Advanced mode enabled (press v for Simple)"
                } else {
                    "Simple mode enabled (press v for Advanced)"
                },
                ToastKind::Info,
            );
        }
    }

    /// Temporarily enable Advanced Mode for this session (e.g. from a KCM
    /// `--page`/`goto:` launch or a Diagnostics fix) without overwriting a
    /// saved `mode = "simple"` preference on disk.
    pub(super) fn enable_session_advanced(&mut self) {
        if !self.advanced {
            self.advanced = true;
            self.advanced_session_override = true;
            self.recompute_visible();
        }
    }

    /// Dismiss the Overview guided setup checklist and persist the choice.
    pub(super) fn dismiss_checklist(&mut self) {
        self.checklist_dismissed = true;
        if let Err(err) = self.persist_ui_prefs() {
            self.log(
                '⚠',
                format!("Setup checklist hidden (session only; could not save preferences: {err})"),
            );
            self.show_toast(
                "Setup checklist hidden (session only; could not save preferences)",
                true,
            );
        } else {
            self.show_toast("Setup checklist hidden", false);
        }
    }

    /// Save UI-only display preferences when a user config path is active.
    pub(super) fn persist_ui_prefs(&self) -> std::io::Result<()> {
        let Some(path) = self.ui_prefs_path.as_deref() else {
            return Ok(());
        };
        let saved_advanced = if self.advanced_session_override {
            false
        } else {
            self.advanced
        };
        ui_prefs::save(
            path,
            ui_prefs::UiPrefs {
                advanced: saved_advanced,
                checklist_dismissed: self.checklist_dismissed,
                high_contrast: self.high_contrast_pref,
                split_ratio_pct: self.split_ratio_pct,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    include!("tui/observation_tests.rs");
    use super::*;
    include!("tui/visual_tests.rs");
    include!("tui/live_tests.rs");
    include!("tui/reader_claim_tests.rs");
    include!("tui/coexistence_tests.rs");
    include!("tui/bitwarden_action_tests.rs");
    include!("tui/camera_layout_tests.rs");
    include!("tui/enrollment_cancel_tests.rs");
    include!("tui/webcam_disclosure_tests.rs");
    /// Serializes tests that mutate process-global environment (IRLUME_SOCKET,
    /// PATH) so they can't race each other under the parallel test runner.
    /// One binary-wide lock: main.rs and commands.rs tests use the same one,
    /// so env mutations can never race across test modules.
    use crate::testenv::ENV_LOCK;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use std::sync::atomic::AtomicUsize;

    include!("tui/harness_tests.rs");
    include!("tui/navigation_mouse_tests.rs");
    include!("tui/confirmation_routing_tests.rs");
    include!("tui/faces_cameras_tests.rs");
    include!("tui/enrollment_tests.rs");
    include!("tui/overview_polling_tests.rs");
    include!("tui/wallet_recovery_tests.rs");
    include!("tui/diagnostics_tests.rs");
    include!("tui/activity_window_tests.rs");
    include!("tui/preferences_backend_tests.rs");
    include!("tui/ux_polish_tests.rs");
    include!("tui/mouse_ergonomics_tests.rs");
    include!("tui/simple_advanced_tests.rs");
    include!("tui/wave1_tests.rs");
    include!("tui/wave2_tests.rs");
    include!("tui/wave3_tests.rs");
    include!("tui/camera_controls_tests.rs");
    include!("tui/batch_c6_tests.rs");
    include!("tui/r2_pr3_tests.rs");
}
