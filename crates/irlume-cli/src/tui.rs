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
mod framing_viewfinder;
mod freshness;
mod launch;
mod polling;
use attempts::AttemptsReply;
use freshness::{Freshness, RefreshCycle, Source, Worker};

use crate::backend_control::{BackendObservation, LiteRtEligibility, TierLine};
use irlume_common::backend::{Backend, SelectionError};
use irlume_common::backend_platform::Tier;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use irlume_common::{FramingPosition, PositionReport, ProfileSummary, Request, Response};

/// Semantic foregrounds use the user's ANSI palette on both light and dark
/// terminals. Leave backgrounds at their terminal defaults; fixed RGB pastels
/// cannot assume the background is dark. Glyphs and words also carry state.
struct Theme {
    accent: Color,
    blue: Color,
    ok: Color,
    err: Color,
    warn: Color,
    chip: Style,
}

fn th() -> &'static Theme {
    static T: std::sync::OnceLock<Theme> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let monochrome = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let color = |value| if monochrome { Color::Reset } else { value };
        Theme {
            accent: color(Color::Cyan),
            blue: color(Color::Blue),
            ok: color(Color::Green),
            err: color(Color::Red),
            warn: color(Color::Yellow),
            chip: Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD),
        }
    })
}

/// Reverse the terminal's own foreground/background for a visible focus cue.
fn selected_style() -> Style {
    Style::new().add_modifier(Modifier::BOLD | Modifier::REVERSED)
}

/// Fixed 1-9 jump shortcut for each navigable section (ADR-0030 §1.3).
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
        _ => None,
    }
}

/// Dim rendered cells outside an open modal so the dialog separates visually
/// without hardcoding a background color (keeps `Color::Reset` on light and
/// dark terminals alike).
fn dim_backdrop(f: &mut Frame, modal: Rect) {
    let area = f.area();
    let buf = f.buffer_mut();
    for y in area.top()..area.bottom() {
        for x in area.left()..area.right() {
            if x >= modal.left() && x < modal.right() && y >= modal.top() && y < modal.bottom() {
                continue;
            }
            let cell = &mut buf[(x, y)];
            cell.modifier.insert(Modifier::DIM);
            cell.modifier.remove(Modifier::BOLD | Modifier::REVERSED);
        }
    }
}

/// Distinguish secondary cancel/close buttons from primary confirm/open actions.
fn dialog_button_style(index: usize, count: usize) -> Style {
    if count > 1 && index == 0 {
        Style::new().fg(th().accent)
    } else {
        selected_style()
    }
}

/// A setting state always has a readable word and glyph, including NO_COLOR.
fn setting_badge(state: Option<bool>) -> Span<'static> {
    let (label, color) = match state {
        Some(true) => ("● ON", th().ok),
        Some(false) => ("○ OFF", Color::Reset),
        None => ("◐ UNKNOWN", th().warn),
    };
    Span::styled(label, Style::new().fg(color).add_modifier(Modifier::BOLD))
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
    "Setup Status",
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
const SC_DONE: usize = 9;
/// User-facing navigation order. Group headings in the sidebar use this same
/// order, so Tab never walks a different information architecture than the eye.
const NAV_ORDER: [usize; 9] = [
    SC_WELCOME,
    SC_PROFILES,
    SC_FINGERPRINT,
    SC_KEYRING,
    SC_RECOVERY,
    SC_PAM,
    SC_REPAIR,
    SC_CAMERAS,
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

const MAX_PROFILES: usize = irlume_core::storage::MAX_PROFILES;
const ENROLL_SCANS: usize = irlume_core::storage::DEFAULT_ENROLL_SCANS;
/// Scans captured per improve-recognition round (add to an existing profile).
const ADD_SCANS: usize = irlume_core::storage::IMPROVE_SCANS;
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
/// Post-suspend daemon wait: up to `DAEMON_WAIT_TRIES` polls spaced
/// `DAEMON_WAIT_POLL_MS` ms apart (10 s total), covering irlumed's ONNX model
/// load before it binds its socket.
const DAEMON_WAIT_TRIES: u32 = 40;
const DAEMON_WAIT_POLL_MS: u64 = 250;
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
#[derive(Clone, Copy)]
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
    /// The full `irlume doctor` text readout in the cooked terminal: the
    /// complete authoritative dump (incl. the info-only lines the Repair
    /// checklist omits). It shows the account name.
    Doctor,
    /// `irlume doctor` as root (`sudo irlume doctor --user <user>`): its TPM
    /// checks come from irlumed's root-only requests, which a doctor run as
    /// the user reads as `unknown`. The CLI parity of `sudo irlume doctor`.
    DoctorAsRoot,
    /// Create the ordinary share-safe support report in the current directory.
    /// This route is deliberately read-only: no probe and no trace flags.
    SupportReport,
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
}

/// What a y/n confirm modal executes on `[y]`: a daemon request (async, the
/// original shape) or a suspend-to-terminal action (root ops like un-wiring
/// PAM). A dedicated enum so a confirm can only name an action with a handler.
enum ConfirmAct {
    Daemon(Request),
    Sus(Suspend),
    CameraQualification,
}

/// A y/n confirm with a SPECIFIC verb on the affirmative (GNOME HIG: "Label
/// the affirmative button with a specific imperative verb… clearer than a
/// generic label"): question, verb, action.
type Confirm = (String, &'static str, ConfirmAct);

/// Severity of a Repair-tab diagnostic.
#[derive(Clone, Copy, PartialEq)]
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
}

fn gather_capture_qualification() -> Option<CaptureObservation> {
    let Ok(Response::CaptureModeStatus {
        mode,
        source,
        qualification_state,
        qualification_reason,
        runtime_degradation,
        rgb,
        ir,
        ..
    }) = crate::daemon_poll(&Request::CaptureModeStatus)
    else {
        return None;
    };
    let mut text = format!("{mode} (source: {source}); qualification: {qualification_state}");
    if let Some(reason) = qualification_reason {
        text.push_str(&format!(" ({reason})"));
    }
    if let Some(reason) = runtime_degradation {
        text.push_str(&format!("; degraded: {reason}"));
    }
    Some(CaptureObservation {
        rgb,
        ir: ir.unwrap_or_default(),
        text,
    })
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

#[derive(Clone)]
struct CameraChoice {
    supervisor: String,
    candidate: irlume_common::live_camera::CameraCandidate,
    rgb: String,
    ir: String,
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
    activity: activity::Activity,
    input: Option<(String, String, Pending)>,
    confirm: Option<Confirm>,
    /// True while mouse capture is released so the terminal's own selection
    /// works (the `[M]` toggle); wheel scroll is unavailable meanwhile.
    mouse_select: bool,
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
    repair_sel: usize,
    /// The selected Diagnostics check is open in place (ADR-0030 §1.7):
    /// its full diagnosis and its fix under the row. Enter, a second click
    /// and Esc change it; it follows the selection, like the Cameras panel.
    repair_expanded: bool,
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
    /// Last ListProfiles error (corrupt enrollment / missing template key);
    /// distinguishes "file broken" from "no profiles" on the Repair tab.
    enroll_error: Option<String>,
    /// Daemon self-report (Request::Health): its camera tier and loaded models:
    /// ground truth for the Repair rows (static path probes lie when the daemon
    /// runs with its own env, e.g. a packaged install).
    health: Option<HealthInfo>,
    preferences: Option<irlume_common::PreferencesState>,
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
    /// `[v]` advanced view: also show the diagnostic/tuning screens
    /// (Cameras, Settings, and Repair even when healthy).
    advanced: bool,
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

/// What one background `ListProfiles` produced (see `App::profiles_load`).
enum ProfilesOutcome {
    Loaded {
        backend_generation: Option<[u8; 16]>,
        profiles: Vec<ProfileSummary>,
        camera_groups: Vec<irlume_common::CameraGroupSummary>,
        camera_store_error: Option<String>,
        primary_camera: Option<irlume_common::PrimaryCameraBinding>,
    },
    /// The daemon answered with an error (corrupt enrollment, missing
    /// template key): real state, shown on Repair like the sync path did.
    DaemonError(String),
    /// The request itself failed (daemon down mid-load, timeout). Not state:
    /// the previous list stays and the next refresh retries.
    Transport(String),
}

/// Everything the PAM screen renders, gathered off the draw path.
#[derive(Default, Clone)]
struct PamCache {
    /// `(label, present, wired)` per service, as `login status` reports.
    rows: Vec<(String, bool, bool)>,
    /// `/sys/fs/selinux` existed at refresh time (Fedora-family).
    selinux_present: bool,
    /// SELinux module state when present (`None` = needs root to tell).
    selinux: Option<bool>,
    /// AppArmor enabled this boot (Debian/Ubuntu-family).
    apparmor_enabled: bool,
    /// An irlume AppArmor profile is installed on disk.
    apparmor_profiled: bool,
    /// Wired greeters whose released password nothing turns into an open
    /// wallet (#200's advisory, the same walk `login status` prints).
    handoffs: Vec<crate::pamwire::HandoffWarning>,
}

/// Every observation of the MACHINE the diagnostics and screens read,
/// gathered on a background thread. The sweep behind this struct spawns
/// fprintd-list two to three times, busctl three times, walks $PATH for
/// semodule, runs `ls -Z`, and touches V4L2 and sysfs; on a ThinkPad with a
/// slow TPM keeping the daemon busy, running it inline put every keypress
/// behind ~8.8s of it (measured), because each slow iteration made the next
/// sweep due immediately. The UI thread only ever READS the last snapshot;
/// tests construct one directly, which also makes the Repair checklist
/// deterministic under test for the first time.
#[derive(Default, Clone)]
struct Probes {
    runtime_checks: Vec<Check>,
    fprintd_wired: bool,
    foreign_pam: Vec<&'static str>,
    caps: irlume_camera::Caps,
    /// Whether `caps` came from an actual device probe. False means the
    /// daemon was up and the probe was skipped to avoid opening nodes it may
    /// be streaming (#187); the caller must then take capabilities from the
    /// daemon's Health rather than believing this all-false default.
    caps_probed: bool,
    /// None is an unavailable observation, not a missing reader.
    fp_present: Option<bool>,
    fp_enrollment_observed: bool,
    fp: FpInfo,
    pam_cache: PamCache,
    fp_coverage: Vec<(&'static str, &'static str, bool)>,
    /// A reader listing reported a claim error; the owning session may be active.
    reader_stuck: bool,
    /// SELinux is enforcing this boot.
    selinux_enforcing: bool,
    /// The daemon socket carries the irlume SELinux label.
    selinux_socket_labeled: bool,
    /// Face or fingerprint login is wired into at least one login surface,
    /// read from each stack's authentication mode as `login status` reads
    /// it: a greeter holding only irlume's reseal lines is not wired.
    login_wired: bool,
    /// Face rules excluding keyring/reseal; None means wiring is unobserved.
    face_login_wired: Option<bool>,
    /// irlume's module is in at least one login surface's stack, reseal
    /// lines alone included. Those lines reach the daemon at login too, so
    /// the SELinux row goes by this rather than by `login_wired`.
    login_module_present: bool,
    /// The fingerprint keyring-unlock line is present in every service the
    /// active login manager consults.
    fp_keyring_wired: bool,
    /// A TPM device exists.
    tpm_present: bool,
    /// A distro PAM regeneration dropped the wiring (self-heal pending).
    reconcile_needed: bool,
    /// A vendor PAM file changed under an irlume override nobody edited; the
    /// next reconcile rebuilds it.
    override_refresh_due: bool,
    /// A confirmed locked/missing default keyring (`None` = no confirmed problem).
    keyring_problem: Option<crate::secrets::LoginKeyringProblem>,
    /// Secure Boot: (firmware supports it, currently enabled, setup mode).
    secureboot: (bool, bool, bool),
    /// Firmware boot mode label (UEFI/legacy), from efivars.
    boot_mode: String,
    /// This release's pending keyring-token upgrade notice, if it is
    /// listed ([`crate::upgrade_notice`]).
    token_upgrade_notice: Option<&'static crate::upgrade_notice::TokenUpgradeNotice>,
}

impl Probes {
    fn runtime_fallback_checks() -> Vec<Check> {
        let mut v = Vec::new();
        let mk = |label: &str, sev, detail: String, fix| Check {
            label: label.into(),
            sev,
            detail,
            fix,
        };
        let ort = std::env::var("ORT_DYLIB_PATH")
            .ok()
            .filter(|p| std::path::Path::new(p).exists())
            .is_some()
            || ORT_FALLBACK_PATHS
                .iter()
                .any(|p| std::path::Path::new(p).exists());
        v.push(ort_fallback_check(ort));
        v.push(tflite_fallback_check(
            std::env::var(irlume_vision::tflite::TFLITE_LIB_ENV)
                .ok()
                .as_deref(),
            |p| p.exists(),
        ));

        // Resolve models the way the daemon does (env → /usr/share/irlume/models
        // → repo cwd), NOT just cwd-relative; a packaged install keeps them in
        // /usr/share and the TUI is rarely launched from the repo.
        let m1 = crate::commands::resolve_model("glintr100.onnx", "IRLUME_MODEL").is_some();
        let m2 =
            crate::commands::resolve_model("face_detection_yunet_2023mar.onnx", "IRLUME_DET_MODEL")
                .is_some();
        v.push(mk(
            "Models",
            if m1 && m2 { Sev::Ok } else { Sev::Fail },
            if m1 && m2 {
                "YuNet + AuraFace present".into()
            } else {
                "not found (daemon down; local probe)".into()
            },
            if m1 && m2 {
                Fix::None
            } else {
                Fix::Manual(
                    "install the irlume package (models ship in /usr/share/irlume/models)".into(),
                )
            },
        ));
        v
    }

    fn foreign_pam_modules() -> Vec<&'static str> {
        let contents: Vec<_> = ["/etc/pam.d/common-auth", "/etc/pam.d/system-auth"]
            .iter()
            .filter_map(|path| std::fs::read_to_string(path).ok())
            .collect();
        ["howdy", "linhello"]
            .into_iter()
            .filter(|needle| {
                contents.iter().any(|text| {
                    text.lines()
                        .any(|line| crate::pamwire::directive(line).contains(needle))
                })
            })
            .collect()
    }

    /// The full sweep, verbatim from the code that used to run inline. Runs
    /// on a worker thread; everything here may block on D-Bus activation, a
    /// subprocess, or a device open without costing the UI a frame.
    fn gather(user: &str) -> Self {
        use irlume_common::secureboot;
        // No camera probe (#187): capabilities() classifies every node,
        // which opens it. Capabilities come from the daemon's Health.
        let caps = irlume_camera::Caps {
            ir_pair: false,
            rgb: false,
        };
        let fp_observed = irlume_fingerprint::available_until(
            std::time::Instant::now() + Duration::from_millis(1500),
        );
        let fp_present = fp_observed == Some(true);
        let listed = if fp_present {
            Some(irlume_fingerprint::list_fingers(user))
        } else {
            None
        };
        let fp_enrollment_observed =
            matches!(&listed, Some(irlume_fingerprint::ListOutcome::Fingers(_)))
                || fp_observed == Some(false);
        let fp = FpInfo {
            available: fp_present,
            device: fp_present.then(irlume_fingerprint::device_name).flatten(),
            enrolled: match listed {
                Some(irlume_fingerprint::ListOutcome::Fingers(fingers)) => fingers,
                _ => Vec::new(),
            },
            method: irlume_core::policy::method().as_str().to_string(),
        };
        let pam_cache = PamCache {
            rows: crate::pamwire::status_report(),
            selinux_present: std::path::Path::new("/sys/fs/selinux").exists(),
            selinux: crate::pamwire::selinux_state(),
            apparmor_enabled: std::fs::read_to_string("/sys/module/apparmor/parameters/enabled")
                .map(|s| s.trim() == "Y")
                .unwrap_or(false),
            apparmor_profiled: std::path::Path::new("/etc/apparmor.d/usr.bin.irlumed").exists()
                || std::path::Path::new("/etc/apparmor.d/usr.local.bin.irlumed").exists(),
            handoffs: crate::pamwire::keyring_handoff_warnings(),
        };
        Probes {
            runtime_checks: Self::runtime_fallback_checks(),
            fprintd_wired: crate::fingerprint::pam_fprintd_wired_pub(
                &crate::fingerprint::PamSearchPath::live(),
            ),
            foreign_pam: Self::foreign_pam_modules(),
            caps,
            caps_probed: false,
            fp_present: fp_observed,
            fp_enrollment_observed,
            reader_stuck: fp_present && irlume_fingerprint::reader_stuck(user),
            fp,
            fp_coverage: if fp_present {
                crate::fingerprint::fprintd_coverage_live()
            } else {
                Vec::new()
            },
            pam_cache,
            selinux_enforcing: std::fs::read_to_string("/sys/fs/selinux/enforce")
                .map(|s| s.trim() == "1")
                .unwrap_or(false),
            selinux_socket_labeled: std::process::Command::new("ls")
                .args(["-Z", "/run/irlume.sock"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).contains("irlume_runtime_t"))
                .unwrap_or(false),
            login_wired: crate::pamwire::login_wired_by_mode(),
            face_login_wired: crate::pamwire::face_login_wired_by_mode(),
            login_module_present: crate::pamwire::login_wired(),
            fp_keyring_wired: crate::pamwire::fp_keyring_wired(),
            tpm_present: crate::tpm_device().is_some(),
            reconcile_needed: crate::pamwire::reconcile_needed(),
            override_refresh_due: crate::pamwire::override_refresh_due(),
            keyring_problem: crate::secrets::login_keyring_problem(),
            secureboot: (
                secureboot::secure_boot_present(),
                secureboot::is_secure_boot_enabled(),
                secureboot::is_setup_mode(),
            ),
            boot_mode: secureboot::detect_boot_mode().as_str().to_string(),
            token_upgrade_notice: crate::upgrade_notice::host_token_upgrade_notice(),
        }
    }
}

/// The cheap live poll's results (daemon socket reads + camera enumeration),
/// also gathered off the UI thread: when the daemon is busy, even the SHORT
/// poll budget is 1.5s per request, and paying that between keystrokes is
/// what made the whole TUI feel wedged whenever the daemon was.
struct LightState {
    observed_at: [Option<Instant>; 4],
    daemon_up: bool,
    /// The classified Ping outcome behind `daemon_up`. Kept alongside the
    /// bool because Repair needs four answers where the gating logic needs
    /// one: "starting" must not be offered a restart (it kills a daemon
    /// seconds from ready) and EACCES must not read as "not reachable".
    reach: crate::commands::DaemonReach,
    health: Option<HealthInfo>,
    preferences: Option<irlume_common::PreferencesState>,
    keyring_armed: Option<bool>,
    keyring_policy: Option<String>,
    keyring_kind: Option<irlume_common::KeyringSecretKind>,
    recovery: Option<RecoveryInfo>,
}

impl LightState {
    /// Verbatim the reads `refresh_light` used to make inline, EXCEPT that
    /// it no longer enumerates cameras at all: the daemon answers Health for
    /// capabilities and ListCameras for the picker (#187).
    fn gather(user: &str, _prev_armed: Option<bool>) -> Self {
        // The raw client call, not `daemon_poll`: classification needs the
        // errno kind and daemon_poll flattens errors to String.
        let reach =
            crate::commands::classify_reach(irlume_common::client::request_poll(&Request::Ping));
        let daemon_up = reach == crate::commands::DaemonReach::Running;
        // Classifying a node OPENS it. While the daemon is reachable it may
        // be streaming those same nodes, and a second opener is EBUSY on
        // strict UVC modules (#187). Gating on "is the daemon up" was not
        // enough: a Ping that TIMES OUT reads as down, and a timing-out Ping
        // is exactly what a daemon busy with the camera produces, so the
        // fallback fired precisely when it was most dangerous. Capabilities
        // come from Health, the picker's listing from ListCameras, and both
        // are serialized against captures on the daemon's side.
        let mut out = LightState {
            observed_at: [None; 4],
            daemon_up,
            reach,
            health: None,
            preferences: None,
            keyring_armed: None,
            keyring_policy: None,
            keyring_kind: None,
            recovery: None,
        };
        if daemon_up || reach == crate::commands::DaemonReach::Starting {
            out.preferences = crate::preferences::daemon_state();
            out.observed_at[1] = out.preferences.map(|_| Instant::now());
        }
        if !daemon_up {
            return out;
        }
        out.health = match crate::daemon_poll(&Request::Health) {
            Ok(Response::Health {
                tier,
                rgb_dev,
                ir_dev,
                mesh,
                adapter,
                rgb_pad,
                ir_pad,
                version,
                apparmor,
                // The experimental split opt-in is status's and doctor's to
                // report (ADR-0032, amendment 2026-10-13).
                split_trust: _,
            }) => Some(HealthInfo {
                tier,
                rgb_dev,
                ir_dev,
                mesh,
                adapter,
                rgb_pad,
                ir_pad,
                version,
                apparmor,
            }),
            _ => None, // older daemon / daemon down → Repair falls back to local probes
        };
        out.observed_at[0] = out.health.as_ref().map(|_| Instant::now());
        // Routine status reads envelope metadata only. An older daemon falls
        // back to the armed bit, never to implicit live PCR diagnosis.
        match crate::daemon_poll(&Request::KeyringMetadata {
            user: user.to_string(),
        }) {
            Ok(Response::KeyringInfo {
                armed,
                policy,
                kind,
                ..
            }) => {
                out.keyring_armed = Some(armed);
                out.keyring_policy = policy;
                out.keyring_kind = kind;
            }
            _ => {
                out.keyring_armed = match crate::daemon_poll(&Request::HasSealedPassword {
                    user: user.to_string(),
                }) {
                    Ok(Response::HasPassword(b)) => Some(b),
                    _ => None,
                };
            }
        }
        out.observed_at[2] = out.keyring_armed.map(|_| Instant::now());
        if let Ok(Response::RecoveryStatus {
            encrypted,
            recovery_set,
            tpm_present,
            key_present,
        }) = crate::daemon_poll(&Request::RecoveryStatus {
            user: user.to_string(),
        }) {
            out.observed_at[3] = Some(Instant::now());
            out.recovery = Some(RecoveryInfo {
                encrypted,
                key_present,
                recovery_set,
                tpm_present,
            });
        }
        out
    }
}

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
    let mut terminal = ratatui::init();
    let _ = ratatui::crossterm::execute!(
        std::io::stdout(),
        ratatui::crossterm::event::EnableMouseCapture
    );
    let mut app = App::new(crate::user_arg(args));
    if let Some(page) = launch.page {
        // Applied by recompute_visible once the screen is visible (a
        // capability- or advanced-gated page waits instead of being
        // snapped away), and cancelled by any user input.
        let start = app.screen;
        app.launch_destination = Some((start, page));
    }
    if let Some(guard) = guard {
        app.handoff_listener = Some(guard.listener().try_clone()?);
        // The guard must outlive the terminal session: its flock IS the
        // single-instance property, so it is intentionally never dropped
        // (the kernel releases both the flock and the abstract socket when
        // the process exits).
        std::mem::forget(guard);
    }
    app.log('·', format!("irlume: managing '{}' (live)", app.user));
    app.refresh();
    let res = app.main_loop(&mut terminal);
    let _ = ratatui::crossterm::execute!(
        std::io::stdout(),
        ratatui::crossterm::event::DisableMouseCapture
    );
    ratatui::restore();
    res
}

impl App {
    fn now(&self) -> Instant {
        self.clock_override.unwrap_or_else(Instant::now)
    }

    fn source_usable(&self, source: Source) -> bool {
        self.freshness.usable(source, self.now())
    }

    fn source_status(&self, source: Source) -> String {
        self.freshness
            .observation(source)
            .describe(self.now(), source.max_age(), false)
    }

    #[cfg(test)]
    fn mark_fixture_observations_fresh(&mut self, now: Instant) {
        for source in Source::ALL {
            self.freshness.observation_mut(source).record(true, now);
        }
    }

    fn clear_source(&mut self, source: Source) {
        match source {
            Source::Live => self.live = None,
            Source::Health => self.health = None,
            Source::Preferences => self.preferences = None,
            Source::Wallet => {
                self.keyring_armed = None;
                self.keyring_policy = None;
                self.keyring_kind = None;
            }
            Source::Recovery => self.recovery = None,
            Source::Profiles => {
                if (self.profiles_loaded || !self.profiles.is_empty())
                    && self.selected_profile_identity.is_none()
                {
                    self.selected_profile_identity = Some(self.selected_profile_row());
                }
                // Nothing stays expanded while nothing is listed; the next
                // listing of this account restores it by name.
                let expanded = std::mem::take(&mut self.faces_expanded);
                if self.faces_expanded_parked.is_none() {
                    self.faces_expanded_parked = Some((self.user.clone(), expanded));
                }
                self.profiles.clear();
                self.profiles_loaded = false;
                // The role labels on Cameras derive from these: an
                // enrollment that became unreadable must not keep labelling
                // pairs from the last good load (ADR-0029).
                self.primary_camera = None;
                self.camera_groups.clear();
                self.camera_store_error = None;
            }
            Source::Cameras => {
                if (self.pairs_known || !self.pairs.is_empty())
                    && self.selected_camera_choice.is_none()
                {
                    self.selected_camera_choice = Some(
                        self.pairs
                            .get(self.cam_sel)
                            .and_then(|pair| self.camera_choice(&pair.rgb, &pair.ir)),
                    );
                }
                self.pairs.clear();
                self.pairs_known = false;
                self.cam_sel = 0;
            }
            Source::CameraPrivacy => {} // the renderer gates this mutable inspection field
            Source::Qualification => {} // retained only as explicitly historical text
            Source::Machine => {
                self.probes_landed = false;
                self.pam_cache = PamCache::default();
            }
            Source::FingerprintReader => {
                self.fp_known = false;
            }
            Source::Fingerprint => {
                self.fp.enrolled.clear();
            }
            Source::Apps => {
                self.heavy = None;
                self.heavy_known = false;
            }
            Source::Attempts => self.attempts = None,
        }
    }

    fn invalidate_source(&mut self, source: Source) {
        self.freshness.observation_mut(source).invalidate();
        self.clear_source(source);
    }

    fn invalidate_daemon_observations(&mut self) {
        for source in [
            Source::Health,
            Source::Preferences,
            Source::Wallet,
            Source::Recovery,
            Source::Profiles,
            Source::Qualification,
            Source::Attempts,
        ] {
            self.invalidate_source(source);
        }
        for worker in [
            Worker::Light,
            Worker::Profiles,
            Worker::Qualification,
            Worker::Attempts,
        ] {
            self.freshness.cycle_mut(worker).invalidate();
        }
        self.invalidate_keyring_diagnostic();
    }

    fn current_inventory(&self) -> Option<&irlume_common::live_camera::CameraInventorySnapshot> {
        use irlume_common::live_camera::CameraInventoryState;
        self.live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
            .map(|live| &live.cameras)
            .filter(|inventory| inventory.state == CameraInventoryState::Current)
    }

    fn face_camera_presence(&self) -> Option<bool> {
        let health = self
            .health
            .as_ref()
            .filter(|_| self.source_usable(Source::Health))?;
        let rgb = health.rgb_dev.as_deref()?;
        let inventory = self.current_inventory()?;
        if inventory
            .candidates
            .iter()
            .any(|candidate| candidate.endpoint_paths.iter().any(|path| path == rgb))
        {
            Some(true)
        } else if self.known_uvc_paths.iter().any(|path| path == rgb) {
            Some(false)
        } else {
            // The passive inventory covers UVC. A platform/libcamera backend
            // absent from it is unobserved, not proven disconnected.
            None
        }
    }

    /// Display only. An unconfirmed IR endpoint does not establish an RGB-only tier.
    fn observed_webcam_only(&self) -> bool {
        self.daemon_up
            && self
                .health
                .as_ref()
                .is_some_and(|h| h.tier == "convenience" && h.ir_dev.is_none())
            && self.face_camera_presence() == Some(true)
            && matches!(
                self.preference_state().face_sensor_policy.resolve(),
                Ok(irlume_common::config::FaceSensorPolicy::Dual)
            )
    }

    /// Display only. A cached tier or capability bit is not a live pair.
    fn observed_ir_pair(&self) -> bool {
        self.daemon_up
            && self.source_usable(Source::Health)
            && self.health.as_ref().is_some_and(|health| {
                health.tier == "secure"
                    && health
                        .rgb_dev
                        .as_deref()
                        .zip(health.ir_dev.as_deref())
                        .is_some_and(|(rgb, ir)| rgb != ir && self.camera_choice(rgb, ir).is_some())
            })
            && matches!(
                self.preference_state().face_sensor_policy.resolve(),
                Ok(irlume_common::config::FaceSensorPolicy::Dual)
            )
    }

    // Read the observations at render time, not when a review opens. Losing
    // evidence changes only the copy; the existing action and keys stay put.
    fn webcam_setup_copy<'a>(&self, applies: bool, body: &'a str) -> std::borrow::Cow<'a, str> {
        if applies && self.observed_webcam_only() {
            format!("{WEBCAM_ONLY_NOTICE}\n\n{body}").into()
        } else {
            body.into()
        }
    }

    fn update_camera_availability(&mut self) {
        let rgb = self.face_camera_presence() == Some(true);
        let ir_pair = rgb
            && self.health.as_ref().is_some_and(|health| {
                health.tier == "secure"
                    && health
                        .rgb_dev
                        .as_deref()
                        .zip(health.ir_dev.as_deref())
                        .is_some_and(|(rgb, ir)| self.camera_choice(rgb, ir).is_some())
            });
        self.caps = irlume_camera::Caps { rgb, ir_pair };
    }

    fn refresh_qualification(&mut self) {
        if self.qualification_load.is_some() {
            return;
        }
        self.freshness.cycle_mut(Worker::Qualification).begin();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(gather_capture_qualification());
        });
        self.qualification_load = Some(rx);
    }

    /// The selected account's role for a listed pair (ADR-0029). The
    /// enrollment is "known" once a profile listing arrived: before that,
    /// or from a daemon without the binding field, no role is claimed.
    fn camera_role(&self, pair: &irlume_common::CameraPairInfo) -> CameraRole {
        // Known once the daemon described the enrollment: a binding, groups,
        // or a successfully observed empty enrollment (first-run account).
        // A loaded enrollment with neither (older daemon, or an unbound
        // legacy profile) stays unknown rather than claiming "not enrolled".
        // A binding with neither side set is an unbound legacy primary,
        // not evidence about any camera; and while the secondary store is
        // unreadable, a pair that matches nothing may be an enrolled group
        // the daemon could not summarize. Both keep the verdict unknown.
        // Groups alone establish nothing about an unmatched pair: with an
        // unbound (all-None) primary the authentication path accepts any
        // pair, so only a bound primary or an observed empty enrollment
        // lets an unmatched pair be called unenrolled. Group matches are
        // labelled regardless.
        let bound_primary = self
            .primary_camera
            .as_ref()
            .is_some_and(|binding| binding.rgb.is_some() || binding.ir.is_some());
        let known = self.camera_store_error.is_none()
            && (bound_primary || (self.profiles_loaded && self.profiles.is_empty()));
        // Handles correlate only within one inventory: after a docking
        // event the reply's handles belong to the previous inventory, and a
        // camera that was absent then is not "not enrolled" now — its role
        // is unknown until the queued reply lands.
        if pair.handle.is_some() && self.roles_epoch != self.camera_epoch {
            return CameraRole::Unknown;
        }
        camera_role_for(
            RoleCandidate {
                identity: pair.identity.as_deref(),
                id: pair.id.as_deref(),
                serial_present: pair.serial_present,
                handle: pair.handle.as_deref(),
            },
            self.primary_camera.as_ref(),
            &self.camera_groups,
            known,
        )
    }

    /// Whether the enrollment matched to `role` holds no template the
    /// daemon's loaded recognizer can use (#288): the primary's profiles by
    /// `scans_by_recognizer[live_recognizer]`, a group's by its compatible
    /// candidate counts. Absent facts (an older daemon) are not zero.
    fn no_usable_scans_for(&self, role: CameraRole) -> bool {
        match role {
            CameraRole::Primary => {
                !self.profiles.is_empty()
                    && self.profiles.iter().all(|profile| {
                        profile.live_recognizer.as_deref().is_some_and(|live| {
                            profile.scans_by_recognizer.get(live).copied().unwrap_or(0) == 0
                        })
                    })
            }
            CameraRole::Secondary(index) => {
                self.camera_groups.get(index - 1).is_some_and(|group| {
                    !group.profiles.is_empty()
                        && group.profiles.iter().all(|profile| {
                            profile.compatible_rgb_candidates == 0
                                && profile.compatible_ir_pairs == 0
                        })
                })
            }
            CameraRole::Unenrolled | CameraRole::Unknown => false,
        }
    }

    /// The details panel for one listed pair (ADR-0029): identity, nodes,
    /// connection, enrollment facts and privacy — everything the row used
    /// to carry, plus what the enrollment knows about this camera.
    fn camera_details_lines(
        &self,
        p: &irlume_common::CameraPairInfo,
        configured: bool,
    ) -> Vec<Line<'static>> {
        let role = self.camera_role(p);
        let role_text = match role {
            CameraRole::Secondary(index) => format!("Added camera #{index}"),
            // Unknown for one of three reasons the details can name.
            CameraRole::Unknown
                if p.identity.is_none() && p.serial_present && p.handle.is_none() =>
            {
                "role unknown (serial shown to root only; a newer daemon resolves this)".into()
            }
            CameraRole::Unknown if p.id.is_none() => "role unknown (no USB identity)".into(),
            CameraRole::Unknown => "role unknown (enrollment not observed yet)".into(),
            other => other.label().to_string(),
        };
        let mut lines = vec![section(&format!("{} — {role_text}", camera_row_name(p)))];
        // The full binding identity when the daemon sends it; the legacy
        // vid:pid alone from an older daemon, whose serial state is then
        // unknown rather than "none".
        let identity = match (
            p.identity.as_deref().map(printable),
            p.id.as_deref().map(printable),
        ) {
            (Some(identity), _) if p.serial_present => {
                Span::raw(format!("{identity} · serial present"))
            }
            (Some(identity), _) => Span::styled(
                format!(
                    "{identity} · no serial: another unit of this model could not be told apart"
                ),
                Style::new().fg(th().warn),
            ),
            // No identity: the daemon withholds the serial from a non-root
            // peer (serial_present still tells whether one exists), or it
            // predates the field.
            (None, Some(id)) if p.serial_present => Span::styled(
                format!("{id} · serial present (shown to root only)"),
                Style::new().dim(),
            ),
            (None, Some(id)) => Span::styled(
                format!("{id} · no serial reported (none, or an older daemon)"),
                Style::new().dim(),
            ),
            (None, None) => {
                Span::styled("no USB descriptor readable".to_string(), Style::new().dim())
            }
        };
        lines.push(state_row("identity", 12, identity));
        lines.push(state_row(
            "nodes",
            12,
            Span::raw(format!("{} (RGB) + {} (IR)", p.rgb, p.ir)),
        ));
        lines.push(state_row(
            "connection",
            12,
            Span::raw(format!(
                "{}{}",
                if p.fixed { "built-in" } else { "external USB" },
                if configured {
                    " · the daemon's configured pair"
                } else {
                    ""
                }
            )),
        ));
        let enrolled = match role {
            CameraRole::Primary => Span::raw(format!(
                "primary enrollment · {} profile(s)",
                self.profiles.len()
            )),
            CameraRole::Secondary(index) => {
                let group = &self.camera_groups[index - 1];
                let scans: usize = group.profiles.iter().map(|profile| profile.scans).sum();
                Span::raw(format!(
                    "added camera · {} profile(s), {scans} scan(s) · store generation {}{}",
                    group.profiles.len(),
                    group.generation,
                    if group.stale {
                        " · inactive: the primary enrollment changed"
                    } else {
                        ""
                    }
                ))
            }
            // `irlume enroll --add-camera` adds the daemon's configured pair
            // to an existing enrollment, for the one profile it names when
            // there are several, so the advice depends on all three.
            CameraRole::Unenrolled => {
                let add = format!(
                    "`irlume enroll --add-camera{}`",
                    if self.profiles.len() > 1 {
                        " --name <profile>"
                    } else {
                        ""
                    }
                );
                Span::styled(
                    if self.profiles_loaded && self.profiles.is_empty() {
                        "not enrolled for this account · enroll a face on Faces first".to_string()
                    } else if configured {
                        format!("not enrolled for this account · add it with {add}")
                    } else {
                        format!(
                            "not enrolled for this account · make it the daemon's camera, then add it with {add}"
                        )
                    },
                    Style::new().dim(),
                )
            }
            CameraRole::Unknown => Span::styled("unknown".to_string(), Style::new().dim()),
        };
        lines.push(state_row("enrolled", 12, enrolled));
        let privacy = if p.privacy && self.source_usable(Source::CameraPrivacy) {
            Span::styled(
                "shutter or switch ON".to_string(),
                Style::new().fg(th().err),
            )
        } else if !self.source_usable(Source::CameraPrivacy) {
            Span::styled("unobserved".to_string(), Style::new().fg(th().warn))
        } else {
            Span::styled("open".to_string(), Style::new().fg(th().ok))
        };
        lines.push(state_row("privacy", 12, privacy));
        lines
    }

    fn camera_choice(&self, rgb: &str, ir: &str) -> Option<CameraChoice> {
        let inventory = self.current_inventory()?;
        let candidate = inventory.candidates.iter().find(|candidate| {
            candidate.endpoint_paths.iter().any(|path| path == rgb)
                && candidate.endpoint_paths.iter().any(|path| path == ir)
        })?;
        Some(CameraChoice {
            supervisor: inventory.supervisor_id.clone()?,
            candidate: candidate.clone(),
            rgb: rgb.into(),
            ir: ir.into(),
        })
    }

    fn camera_choice_current(&self, choice: &CameraChoice) -> bool {
        self.camera_choice(&choice.rgb, &choice.ir)
            .is_some_and(|current| {
                current.supervisor == choice.supervisor && current.candidate == choice.candidate
            })
    }

    fn check_camera_confirmation(&mut self) {
        if self
            .camera_confirmation
            .as_ref()
            .is_some_and(|choice| !self.camera_choice_current(choice))
        {
            self.camera_confirmation = None;
            if matches!(
                self.confirm,
                Some((_, _, ConfirmAct::Sus(Suspend::SetCameras(..))))
            ) {
                self.confirm = None;
                self.set_error("Camera connection changed or its current inventory is unavailable. Select the camera again before switching.");
            }
        }
    }

    fn apply_live_snapshot(
        &mut self,
        snapshot: irlume_common::live::LiveStatusSnapshot,
        now: Instant,
    ) {
        let epoch = (snapshot.daemon_instance, snapshot.state_revision);
        let first_snapshot = self.live_epoch.is_none();
        if self
            .live_epoch
            .as_ref()
            .is_some_and(|prior| prior != &epoch)
        {
            self.invalidate_daemon_observations();
        }
        self.live_epoch = Some(epoch);
        self.daemon_up = matches!(
            snapshot.stage,
            irlume_common::live::LiveStage::Ready | irlume_common::live::LiveStage::Rebuilding
        );
        self.daemon_reach = if self.daemon_up {
            crate::commands::DaemonReach::Running
        } else {
            crate::commands::DaemonReach::Starting
        };
        let camera_epoch = if snapshot.cameras.state
            == irlume_common::live_camera::CameraInventoryState::Current
        {
            snapshot
                .cameras
                .supervisor_id
                .clone()
                .map(|supervisor| CameraEpoch {
                    supervisor,
                    revision: snapshot.cameras.revision,
                })
        } else {
            None
        };
        if self.camera_epoch != camera_epoch {
            self.invalidate_source(Source::Cameras);
            self.invalidate_source(Source::CameraPrivacy);
            self.invalidate_source(Source::Qualification);
            // Node paths are reused across hotplug, so an observation from
            // the previous inventory cannot be this hardware's.
            self.capture_mode = None;
            // The daemon correlates roles at reply time (ADR-0030 §4/§6):
            // a new inventory needs a new enrollment reply for its handles,
            // and until it lands the installed handles are not this
            // inventory's (`roles_epoch` keeps camera_role from using them).
            self.freshness.cycle_mut(Worker::Profiles).invalidate();
            self.freshness.cycle_mut(Worker::Cameras).invalidate();
            self.freshness.cycle_mut(Worker::Qualification).invalidate();
            // Whether each recorded camera is attached is decided when the
            // daemon serves the record (ADR-0030 §5), so a record from the
            // previous inventory may place a camera where it no longer is.
            // The first snapshot observes the inventory rather than a change
            // to it: the record asked for beside it at startup was served
            // against the same cameras. A read that got no answer (a daemon
            // that has only now come up) is still asked again.
            if !first_snapshot
                || self
                    .freshness
                    .observation(Source::Attempts)
                    .last_request_failed()
            {
                self.invalidate_source(Source::Attempts);
                self.freshness.cycle_mut(Worker::Attempts).invalidate();
            }
            self.classified_epoch = None;
            self.camera_epoch = camera_epoch;
        }
        if snapshot.cameras.state == irlume_common::live_camera::CameraInventoryState::Current {
            // Retain only the two configured endpoints needed to distinguish a
            // previously observed UVC removal from an unmonitored backend.
            if let Some(health) = &self.health {
                let configured: Vec<_> =
                    health.rgb_dev.iter().chain(health.ir_dev.iter()).collect();
                self.known_uvc_paths
                    .retain(|path| configured.contains(&path));
                for path in configured {
                    if snapshot
                        .cameras
                        .candidates
                        .iter()
                        .any(|candidate| candidate.endpoint_paths.contains(path))
                        && !self.known_uvc_paths.contains(path)
                    {
                        self.known_uvc_paths.push(path.clone());
                    }
                }
            }
        }
        self.live = Some(snapshot);
        self.freshness
            .observation_mut(Source::Live)
            .record(true, now);
        self.check_camera_confirmation();
        self.update_camera_availability();
        self.run_checks();
        self.recompute_visible();
    }

    fn refresh_live(&mut self) {
        if self.live_load.is_some() {
            return;
        }
        self.freshness.cycle_mut(Worker::Live).begin();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let result = match crate::daemon_poll(&Request::LiveStatus) {
                Ok(Response::LiveStatus(snapshot)) => Ok(*snapshot),
                Ok(_) => Err("live status is unavailable from this daemon".into()),
                Err(_) => Err("live status is unavailable".into()),
            };
            let _ = tx.send(result);
        });
        self.live_load = Some(rx);
    }

    fn live_summary(&self) -> String {
        use irlume_common::live::LiveStage;
        let Some(live) = self
            .live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
        else {
            return "Daemon activity unavailable".into();
        };
        let stage = match live.stage {
            LiveStage::Starting => "starting",
            LiveStage::Ready => "ready",
            LiveStage::Rebuilding => "rebuilding",
            LiveStage::Stopping => "stopping",
            LiveStage::Unknown => "state unknown",
        };
        if !live.tracking_available {
            return format!("Daemon {stage}; activity unavailable");
        }
        let waiting: u128 = live
            .waiting
            .iter()
            .map(|entry| u128::from(entry.count))
            .sum();
        if let Some(worker) = &live.worker {
            format!(
                "Daemon {stage}: {} · {}s{} · {waiting} waiting · {} background",
                live_kind_label(worker.kind),
                worker.elapsed_ms / 1000,
                if worker.cancellation_requested {
                    "; stop requested"
                } else {
                    ""
                },
                live.background.len()
            )
        } else if !live.background.is_empty() {
            let work = &live.background[0];
            format!(
                "Daemon {stage}: background {} · {}s{} · {} other background · {waiting} waiting",
                live_kind_label(work.kind),
                work.elapsed_ms / 1000,
                if work.cancellation_requested {
                    "; stop requested"
                } else {
                    ""
                },
                live.background.len() - 1
            )
        } else if live.stage == LiveStage::Ready && waiting == 0 {
            "Daemon ready · worker idle (Irlume only)".into()
        } else {
            format!("Daemon {stage} · {waiting} waiting")
        }
    }

    fn live_details(&self) -> String {
        let mut lines = vec![self.live_summary(), self.source_status(Source::Live),
            "This observes Irlume's worker and known automatic tasks, not every application or physical camera power.".into()];
        if let Some(live) = self
            .live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
        {
            if live.tracking_available {
                for waiting in &live.waiting {
                    lines.push(format!(
                        "Waiting: {} × {}",
                        waiting.count,
                        live_kind_label(waiting.kind)
                    ));
                }
            }
            if live.tracking_available {
                for work in &live.background {
                    lines.push(format!(
                        "Background: {} · {}s{}",
                        live_kind_label(work.kind),
                        work.elapsed_ms / 1000,
                        if work.cancellation_requested {
                            "; stop requested"
                        } else {
                            ""
                        }
                    ));
                }
            }
            lines.push(String::new());
            lines.push(match self.current_inventory() {
                Some(inventory) => format!(
                    "UVC inventory: {} connected candidate(s); roles require inspection",
                    inventory.candidates.len()
                ),
                None => "UVC inventory unavailable; no absence or idle state is inferred".into(),
            });
            if let Some(inventory) = self.current_inventory() {
                for camera in &inventory.candidates {
                    lines.push(format!("  {}", camera.endpoint_paths.join(" + ")));
                }
            }
        }
        lines.push("\nSource observations".into());
        for (source, label) in [
            (Source::Health, "Engine configuration"),
            (Source::Preferences, "Preferences"),
            (Source::Wallet, "Wallet metadata"),
            (Source::Recovery, "Recovery"),
            (Source::Profiles, "Faces"),
            (Source::Cameras, "Camera role inspection"),
            (Source::CameraPrivacy, "Camera privacy inspection"),
            (Source::Qualification, "Historical qualification"),
            (Source::Machine, "Machine setup"),
            (Source::FingerprintReader, "Fingerprint reader"),
            (Source::Fingerprint, "Fingerprint enrollment"),
            (Source::Apps, "Applications"),
            (Source::Attempts, "Last attempt"),
        ] {
            lines.push(format!("{label}: {}", self.source_status(source)));
            // The seal's policy in full, NV index included, under the age
            // of the read it came from: the Wallet page names only its tier
            // (ADR-0030 §1.10, §2). Daemon text, so control characters are
            // blanked: a line break would forge a line in this list.
            if let (Source::Wallet, Some(policy)) = (source, self.keyring_policy.as_deref()) {
                lines.push(format!("Wallet seal policy: {}", printable(policy)));
            }
            if matches!(source, Source::Preferences) {
                lines.push(format!(
                    "Backend status: {}",
                    self.backend.describe(self.now())
                ));
            }
        }
        lines.push("\nSession action history is separate (L). PCR and recognition results are explicit historical checks, not live guarantees.".into());
        lines.join("\n")
    }

    /// The daemon's state in one word for the page caption: what the
    /// bottom bar used to carry as "F4 Daemon …".
    fn daemon_state_label(&self) -> &'static str {
        if !self.source_usable(Source::Live) || self.live.is_none() {
            "unavailable"
        } else if self
            .live
            .as_ref()
            .is_some_and(|live| !live.tracking_available)
        {
            "activity unknown"
        } else if self
            .live
            .as_ref()
            .is_some_and(|live| live.worker.is_some() || !live.background.is_empty())
        {
            "working"
        } else if self
            .live
            .as_ref()
            .is_some_and(|live| live.stage == irlume_common::live::LiveStage::Ready)
        {
            "ready"
        } else {
            "changing state"
        }
    }

    fn page_observation(&self) -> String {
        let sources: &[Source] = match self.screen {
            SC_PROFILES => &[Source::Profiles],
            SC_CAMERAS => &[Source::Live, Source::Cameras, Source::CameraPrivacy],
            SC_RECOVERY => &[Source::Recovery],
            SC_KEYRING => &[Source::Wallet, Source::Machine],
            SC_FINGERPRINT => &[Source::FingerprintReader, Source::Fingerprint],
            SC_SETTINGS => &[Source::Preferences],
            SC_PAM => &[Source::Machine, Source::Apps],
            SC_REPAIR => &[Source::Health, Source::Machine, Source::Profiles],
            SC_WELCOME if self.shows_attempts() => &[
                Source::Health,
                Source::Profiles,
                Source::Machine,
                Source::Attempts,
            ],
            _ => &[Source::Health, Source::Profiles, Source::Machine],
        };
        // One freshness indicator (ADR-0030 §1.9): the daemon's state and
        // the observation age share this caption; the bottom line is the
        // Activity log alone.
        let daemon = self.daemon_state_label();
        let now = self.now();
        // The backend section keeps its own clock (`BackendPreferences::MAX_AGE`).
        let backend_age = (self.screen == SC_SETTINGS).then(|| self.backend.current_age(now));
        if sources.iter().any(|source| !self.source_usable(*source))
            || backend_age.is_some_and(|age| age.is_none())
        {
            format!(" daemon {daemon} · some observations unavailable · F4 details ")
        } else {
            let age = sources
                .iter()
                .filter_map(|source| self.freshness.observation(*source).last_success)
                .map(|at| now.saturating_duration_since(at))
                .chain(backend_age.flatten())
                .max()
                .map_or(0, |age| age.as_secs());
            format!(" daemon {daemon} · observations ≤{age}s old · F4 details ")
        }
    }

    fn background_idle(&self) -> bool {
        self.op.is_none()
            && self.enroll.is_none()
            && self.input.is_none()
            && self.confirm.is_none()
            && self.enroll_merge.is_none()
            && self.suspend.is_none()
    }

    fn profiles_refresh_due(&self, now: Instant, daemon_idle: bool) -> bool {
        self.background_idle()
            && daemon_idle
            && (self.freshness.cycle(Worker::Profiles).pending()
                || (matches!(
                    self.screen,
                    SC_WELCOME | SC_PROFILES | SC_REPAIR | SC_DONE | SC_CAMERAS
                ) && self
                    .freshness
                    .cycle(Worker::Profiles)
                    .due(now, Duration::from_secs(30))))
    }

    /// The record does not advance the daemon's state revision, so an
    /// attempt made at the lock screen while the TUI is open reaches the
    /// Overview only by asking again: every 15 s while it is shown and idle.
    fn attempts_refresh_due(&self, now: Instant) -> bool {
        self.background_idle()
            && self.screen == SC_WELCOME
            && self.attempts_load.is_none()
            && self
                .freshness
                .cycle(Worker::Attempts)
                .due(now, Duration::from_secs(ATTEMPTS_REFRESH_SECS))
    }

    fn cameras_refresh_due(&self, daemon_idle: bool) -> bool {
        daemon_idle
            && self.background_idle()
            && self.screen == SC_CAMERAS
            && self.current_inventory().is_some()
            && self.camera_epoch.is_some()
            && (self.classified_epoch != self.camera_epoch
                || self.freshness.cycle(Worker::Cameras).pending())
            && self.camera_load.is_none()
    }

    fn refresh_due(&mut self, now: Instant) {
        if self.screen == SC_SETTINGS && self.backend.cycle.due(now, BackendPreferences::INTERVAL) {
            self.backend.refresh(now, false);
        }
        if self.screen == SC_SETTINGS {
            self.backend.refresh_tier(now, false);
        }
        if self
            .freshness
            .cycle(Worker::Live)
            .due(now, Duration::from_secs(1))
        {
            self.refresh_live();
        }
        if !self.background_idle() {
            return;
        }
        if self
            .freshness
            .cycle(Worker::Light)
            .due(now, Duration::from_millis(LIGHT_REFRESH_MS))
        {
            self.refresh_light();
        }
        if self
            .freshness
            .cycle(Worker::Machine)
            .due(now, Duration::from_millis(HEAVY_REFRESH_MS))
        {
            self.request_probes();
        }
        if self.freshness.cycle(Worker::Apps).due(now, Self::HEAVY_TTL) {
            self.refresh_heavy();
        }
        if self.attempts_refresh_due(now) {
            self.refresh_attempts();
        }
        let daemon_idle = self
            .live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
            .is_some_and(|live| {
                live.stage == irlume_common::live::LiveStage::Ready
                    && live.tracking_available
                    && live.worker.is_none()
                    && live.background.is_empty()
                    && live.waiting.is_empty()
            });
        if self.profiles_refresh_due(now, daemon_idle) {
            self.refresh_profiles();
        }
        if self.cameras_refresh_due(daemon_idle) {
            self.refresh_camera_listing();
        }
    }

    fn expire_observations(&mut self, now: Instant) {
        let mut changed = false;
        for source in Source::ALL {
            let usable = self.freshness.usable(source, now);
            changed |= self.usable_sources[source as usize] != usable;
            self.usable_sources[source as usize] = usable;
            if !usable {
                self.clear_source(source);
            }
        }
        self.check_camera_confirmation();
        self.update_camera_availability();
        if changed {
            self.run_checks();
            self.recompute_visible();
        }
    }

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
        let visible = Self::compute_visible(
            &caps,
            VisibilityInputs {
                fp_present,
                ..VisibilityInputs::default()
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
            launch_destination: None,
            profiles: Vec::new(),
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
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
            activity: activity::Activity::default(),
            input: None,
            confirm: None,
            mouse_select: false,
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
            repair_sel: 0,
            repair_expanded: false,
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
            enroll_error: None,
            health: None,
            preferences: None,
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
            advanced: false,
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
    /// destination disappear underneath the user. The legacy Setup Status view
    /// is rendered by tests for compatibility but no longer lives in navigation;
    /// Overview owns completion and next-step guidance.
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
                SC_PROFILES | SC_RECOVERY => caps.rgb,
                // Diagnostics/tuning: advanced view only.
                SC_CAMERAS => advanced && caps.rgb,
                // Settings holds user preferences (biopolicy, consent),
                // not diagnostics, so it is always
                // reachable; hiding config behind "advanced" both buries it and
                // creates dead-end pointers (a Repair fix references Settings).
                SC_SETTINGS => true,
                // Diagnostics is stable navigation; its badge carries live state.
                SC_REPAIR => true,
                // Keyring unlock: an IR camera (face releases the credential) OR a
                // fingerprint reader (ADR-0003: a fingerprint login unseals it too).
                SC_KEYRING => caps.ir_pair || fp_present,
                // Fingerprint screen only if a reader exists.
                SC_FINGERPRINT => fp_present,
                // Overview / Login & Apps / Preferences: always.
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
        if (self.screen == SC_CAMERAS || self.current_inventory().is_some())
            && !self.visible.contains(&SC_CAMERAS)
        {
            let insert_at = self
                .visible
                .iter()
                .position(|screen| *screen == SC_SETTINGS)
                .unwrap_or(self.visible.len());
            self.visible.insert(insert_at, SC_CAMERAS);
        }
        if self.visible.is_empty() {
            self.sections = None;
        } else if let Some(selected) = &mut self.sections {
            *selected = chosen_screen
                .and_then(|screen| self.visible.iter().position(|&visible| visible == screen))
                .unwrap_or((*selected).min(self.visible.len() - 1));
        }
        if !self.visible.contains(&self.screen) {
            let cur = self.screen;
            self.screen = self
                .visible
                .iter()
                .copied()
                .min_by_key(|&s| s.abs_diff(cur))
                .unwrap_or(0);
        }
        // Clamp the hub selection into the list it now has.
        let rows = self.hub_rows().len();
        if rows > 0 && self.hub_sel >= rows {
            self.hub_sel = rows - 1;
        }
        // A launch deep link lands as soon as its screen is visible and the
        // user has not navigated anywhere in the meantime.
        if let Some((start, dest)) = self.launch_destination {
            if self.screen == start && self.visible.contains(&dest) {
                self.launch_destination = None;
                self.enter_screen(dest);
            }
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
        self.activity.push(g, m.into());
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

    /// Request a CHEAP live poll (daemon state + camera nodes) on the worker;
    /// `poll()` lands it. Even the short poll budget is 1.5s PER REQUEST when
    /// the daemon is busy behind a slow TPM operation, and paying that
    /// between keystrokes is what made the whole TUI feel wedged whenever the
    /// daemon was. SILENT (no Activity spam).
    fn refresh_light(&mut self) {
        if self.light_load.is_some() {
            return;
        }
        self.freshness.cycle_mut(Worker::Light).begin();
        let (tx, rx) = mpsc::channel();
        let user = self.user.clone();
        let prev_armed = self.keyring_armed;
        std::thread::spawn(move || {
            let _ = tx.send(LightState::gather(&user, prev_armed));
        });
        self.light_load = Some(rx);
    }

    /// Refresh the Cameras picker from the DAEMON.
    ///
    /// `ListCameras` is camera-class on the daemon side, so the arbiter
    /// serializes it against captures exactly like an enrollment: the
    /// enumeration still opens nodes, but only ever on the one thread that
    /// owns them (#187). A refusal (the camera is busy with other work) or
    /// any transport error makes role inspection unavailable. Passive inventory
    /// remains the authority for attachment, independently of classification.
    fn refresh_camera_listing(&mut self) {
        if self.current_inventory().is_none() {
            return;
        }
        if self.camera_load.is_some() {
            return;
        }
        self.classified_epoch = self.camera_epoch.clone();
        self.freshness.cycle_mut(Worker::Cameras).begin();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(CameraListing::gather());
        });
        self.camera_load = Some(rx);
    }

    /// Engine/configuration capabilities as reported by the daemon. Current
    /// presence is checked independently against passive inventory; this alone
    /// is not evidence of an open device or usable capture.
    fn caps_from_health(h: &HealthInfo) -> irlume_camera::Caps {
        irlume_camera::Caps {
            ir_pair: h.tier == "secure",
            rgb: h.rgb_dev.is_some() || h.tier == "secure",
        }
    }

    /// Land a background light poll: the daemon reads plus the selection
    /// clamps the inline version used to apply.
    fn apply_light(&mut self, l: LightState) {
        let became_up = !self.daemon_up && l.daemon_up;
        for (index, source) in [
            Source::Health,
            Source::Preferences,
            Source::Wallet,
            Source::Recovery,
        ]
        .into_iter()
        .enumerate()
        {
            self.freshness.observation_mut(source).record(
                l.observed_at[index].is_some(),
                l.observed_at[index].unwrap_or_else(Instant::now),
            );
            if l.observed_at[index].is_none() {
                self.clear_source(source);
            }
        }

        if (self.daemon_up && !l.daemon_up)
            || (self.keyring_armed.is_some()
                && (self.keyring_armed != l.keyring_armed
                    || self.keyring_policy != l.keyring_policy
                    || self.keyring_kind != l.keyring_kind))
        {
            self.invalidate_keyring_diagnostic();
        }
        self.daemon_up = l.daemon_up;
        self.daemon_reach = l.reach;
        self.light_reach = l.reach;
        // Daemon down/unresponsive: show the down state; the local probes
        // still land via the heavy sweep so Repair can diagnose.
        self.health = l.health;
        self.preferences = l.preferences;
        // The daemon is the authority on cameras while it is reachable.
        if let Some(h) = self.health.as_ref() {
            self.reported_caps = Self::caps_from_health(h);
        }
        if l.daemon_up {
            self.keyring_armed = l.keyring_armed;
            self.keyring_policy = l.keyring_policy;
            self.keyring_kind = l.keyring_kind;
            self.recovery = l.recovery;
        }
        // The daemon just became reachable and no list was ever loaded (the
        // startup attempt may have raced a still-booting daemon): fetch it
        // now instead of waiting for a tab visit.
        if became_up && !self.source_usable(Source::Profiles) && self.enroll_error.is_none() {
            self.refresh_profiles();
        }
        // A status reply cannot select a different profile or camera. List
        // publication preserves stable identities and deliberately allows an
        // unselected sentinel after the previous target disappeared.
    }

    /// Request the FULL machine sweep (fingerprint via fprintd, the PAM and
    /// coverage walks, LSM and TPM probes) on the worker; `poll()` lands it
    /// and recomputes the checks. See [`Probes`] for why this must never run
    /// on the UI thread.
    fn request_probes(&mut self) {
        if self.probes_load.is_some() {
            return;
        }
        self.freshness.cycle_mut(Worker::Machine).begin();
        let (tx, rx) = mpsc::channel();
        let user = self.user.clone();
        std::thread::spawn(move || {
            let _ = tx.send(Probes::gather(&user));
        });
        self.probes_load = Some(rx);
    }

    /// Start a BACKGROUND enrollment-list load; `poll()` lands the result.
    /// This is the ONE slow read: ListProfiles triggers a TPM unseal of the
    /// template key to decrypt the profiles, ~350ms on the reference Zenbook
    /// and a MEASURED 10.8s on a ThinkPad X13 Yoga Gen 4 (its TPM workqueue
    /// hogging; dmesg said so). Run inline it froze the UI for the whole
    /// unseal, and the 1.5s poll budget then abandoned the reply entirely, so
    /// that machine never saw its profiles at all. The worker gets a budget
    /// sized to the slowest TPM observed, and the UI keeps drawing. Called
    /// only where a change can have happened: at startup, after a TUI
    /// mutation, and when entering the Profiles tab.
    fn refresh_profiles(&mut self) {
        // No daemon_up gate: at startup the async light poll has not landed
        // yet, so the flag still reads false and gating on it meant the
        // profile list never loaded until the user visited the Profiles tab
        // (seen live: an enrolled machine's Repair row claiming "no face
        // enrolled"). A down daemon just costs the worker a fast connect
        // error, reported as a Transport outcome.
        if self.profiles_load.is_some() {
            return;
        }
        self.freshness.cycle_mut(Worker::Profiles).begin();
        let (tx, rx) = mpsc::channel();
        let user = self.user.clone();
        std::thread::spawn(move || {
            let outcome = match irlume_common::client::request_with_timeout(
                &Request::ListProfiles {
                    user,
                    structured_errors: false,
                    handles: true,
                    report_backend_generation: true,
                },
                std::time::Duration::from_secs(60),
            ) {
                Ok(Response::Enrollment {
                    backend_generation,
                    profiles,
                    camera_groups,
                    camera_store_error,
                    primary_camera,
                    ..
                }) => ProfilesOutcome::Loaded {
                    backend_generation,
                    profiles,
                    camera_groups,
                    camera_store_error,
                    primary_camera,
                },
                // A corrupt/unreadable enrollment (or a missing template key
                // for an encrypted file) surfaces as an Error, not empty;
                // don't silently show "no face enrolled"; capture it so
                // Repair can flag+fix it.
                Ok(Response::Error(e)) => ProfilesOutcome::DaemonError(e),
                Ok(_) => ProfilesOutcome::Transport("unexpected daemon reply".into()),
                Err(e) => ProfilesOutcome::Transport(e.to_string()),
            };
            let _ = tx.send(outcome);
        });
        self.profiles_load = Some(rx);
    }

    /// Re-derive hardware caps + fingerprint + the PAM/coverage caches + the
    /// Repair checklist from the CURRENT state (daemon reads + self.profiles).
    /// Split out so both refresh paths run it AFTER their state reads, and
    /// run_checks never sees stale profiles (a startup ordering bug showed a
    /// spurious "no enrollment" warn; the async profile load closes the same
    /// hole by reporting "loading" instead of "none" while in flight).
    fn recompute_checks(&mut self) {
        // Copy the landed snapshot into the fields draw reads (hardware caps
        // so a hot-plugged camera or reader reveals its tabs, the fingerprint
        // trio, the PAM screen's cache, the coverage table), then rebuild the
        // checklist. Everything here is in-memory: the machine was observed
        // by `Probes::gather` on the worker. Before the FIRST sweep lands the
        // snapshot holds defaults, and defaults are not observations: copying
        // them would erase the capabilities from Health and hide the
        // camera screens until the sweep arrives.
        if self.probes_landed {
            // Only adopt probed capabilities. When the daemon was up the
            // sweep skipped the device probe (#187), and its all-false
            // default is not an observation: `caps_from_health` already set
            // the authoritative value, and copying the default over it would
            // hide the camera screens on a machine that has cameras.
            if self.probes.caps_probed {
                self.caps = self.probes.caps;
            }
            if let Some(present) = self.probes.fp_present {
                self.fp_present = present;
                self.fp_known = true;
                self.fp = self.probes.fp.clone();
                self.fp_coverage = self.probes.fp_coverage.clone();
            }
            self.pam_cache = self.probes.pam_cache.clone();
        }
        self.run_checks();
        // Visibility is state-driven (Repair appears when something fails);
        // re-derive it from the fresh diagnostics.
        self.recompute_visible();
    }

    /// Diagnostics without the slow profile poll: fast daemon reads + hardware
    /// caps + fingerprint + the Repair checks (with the CACHED profile list).
    /// Tab switches use this so moving between tabs never pays the ListProfiles
    /// TPM-unseal cost.
    fn refresh_diagnostics(&mut self) {
        self.refresh_light();
        self.request_probes();
    }

    /// Full refresh incl. the slow profile poll: startup, after mutations, and
    /// suspend-return. Order matters: refresh_light sets `daemon_up` (which
    /// refresh_profiles needs), profiles load, THEN recompute_checks runs so
    /// run_checks sees the fresh profile list (not the stale/empty one).
    /// Full refresh: request daemon state, enrollment state, and the complete
    /// machine snapshot. Invalidate old observations and discard pre-mutation
    /// worker replies; replacements arrive through `poll()` without blocking input.
    fn refresh(&mut self) {
        self.invalidate_daemon_observations();
        for source in [
            Source::Machine,
            Source::FingerprintReader,
            Source::Fingerprint,
            Source::Apps,
        ] {
            self.invalidate_source(source);
        }
        self.freshness.cycle_mut(Worker::Machine).invalidate();
        self.freshness.cycle_mut(Worker::Apps).invalidate();
        self.refresh_live();
        self.refresh_light();
        self.refresh_profiles();
        self.request_probes();
        self.refresh_heavy();
        self.refresh_attempts();
    }

    /// Ask for the account's attempt record (ADR-0030 §5) on its own
    /// receiver. Not part of the light poll and not on `daemon_poll`'s short
    /// budget: the daemon may hold the read up to 2 s behind its record
    /// writer, so a busy moment would read as "not answering".
    fn refresh_attempts(&mut self) {
        if self.attempts_load.is_some() {
            return;
        }
        let cycle = self.freshness.cycle_mut(Worker::Attempts);
        cycle.begin();
        let generation = cycle.generation();
        let user = self.user.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let reply = irlume_common::client::request_with_timeout(
                &Request::LastAttempts { user: user.clone() },
                Duration::from_secs(ATTEMPTS_BUDGET_SECS),
            );
            let _ = tx.send((user, generation, AttemptsReply::decode(reply)));
        });
        self.attempts_load = Some(rx);
    }

    fn invalidate_keyring_diagnostic(&mut self) {
        self.keyring_drift = None;
        self.keyring_checked_at = None;
        self.keyring_generation = self.keyring_generation.wrapping_add(1);
    }

    /// Explicit diagnostic only. The daemon keeps live PCR reads serialized
    /// with authentication; this independent receiver cannot delay light status.
    fn refresh_keyring_diagnostic(&mut self) {
        if self.keyring_load.is_some() {
            // An in-flight reply of an older generation will be discarded:
            // run again when it lands rather than dropping the request the
            // person just made. A reply of the current generation is this
            // request's answer already; a second identical measurement on
            // the serialized TPM queue would be waste.
            if self.keyring_running_generation != self.keyring_generation {
                self.keyring_refresh_queued = true;
            }
            return;
        }
        let (tx, rx) = mpsc::channel();
        let user = self.user.clone();
        let generation = self.keyring_generation;
        self.keyring_running_generation = generation;
        std::thread::spawn(move || {
            let reply = crate::daemon_poll(&Request::KeyringInfo { user });
            let _ = tx.send((generation, reply));
        });
        self.keyring_load = Some(rx);
    }

    /// Build the Repair-tab diagnostics from current state + quick local probes.
    fn run_checks(&mut self) {
        let mut v = Vec::new();
        let mk = |label: &str, sev, detail: String, fix| Check {
            label: label.into(),
            sev,
            detail,
            fix,
        };

        // refresh_light already pinged with the SHORT poll budget and both
        // refresh paths run it first; asking again here with daemon_request's
        // 120s budget meant every heavy tick blocked the UI for the whole
        // arbiter queue whenever the daemon was busy (measured: ~9s per tab
        // press on a ThinkPad while a TPM-bound ListProfiles was in flight).
        {
            use crate::commands::DaemonReach as R;
            // Four answers, not two. "Starting" got told "not reachable" about
            // a socket that had just answered, and its [f] restarted a daemon
            // seconds from ready, reopening the same window. EACCES is the
            // socket refusing THIS user (mode is 0666, so in practice a
            // SELinux denial), which a restart does not change either.
            let (sev, detail, fix) = match self.daemon_reach {
                R::Running => (Sev::Ok, "running, socket reachable".into(), Fix::None),
                R::Starting => (
                    Sev::Warn,
                    "starting (loading models); re-check in a few seconds".into(),
                    Fix::None,
                ),
                R::AccessDenied => (
                    Sev::Fail,
                    format!(
                        "running, but this user may not connect (EACCES on {})",
                        irlume_common::client::socket_path().display()
                    ),
                    Fix::Action(&actions::SELINUX_STATUS),
                ),
                // Name the socket the ping actually used: with IRLUME_SOCKET
                // set, "/run/irlume.sock" described a path nobody probed.
                R::Down => (
                    Sev::Fail,
                    format!(
                        "not reachable on {}",
                        irlume_common::client::socket_path().display()
                    ),
                    Fix::Root(RootFix::RestartDaemon),
                ),
            };
            let (sev, detail, fix) = if let Some(live) = self
                .live
                .as_ref()
                .filter(|_| self.source_usable(Source::Live))
            {
                let sev = if live.stage == irlume_common::live::LiveStage::Ready
                    && live.tracking_available
                {
                    Sev::Ok
                } else if live.stage == irlume_common::live::LiveStage::Unknown
                    || !live.tracking_available
                {
                    Sev::Unknown
                } else {
                    Sev::Warn
                };
                (sev, self.live_summary(), Fix::None)
            } else if !self.source_usable(Source::Health) && self.daemon_reach == R::Running {
                (
                    Sev::Unknown,
                    "daemon observations unavailable; last reachability result was running".into(),
                    Fix::None,
                )
            } else {
                (
                    sev,
                    format!("{detail}; current worker status unavailable"),
                    fix,
                )
            };
            v.push(mk("Daemon (irlumed)", sev, detail, fix));
        }

        if !self.source_usable(Source::Machine) {
            v.push(mk(
                "Setup observations",
                Sev::Unknown,
                self.source_status(Source::Machine),
                Fix::None,
            ));
            self.repair = v;
            self.repair_sel = self.repair_sel.min(self.repair.len().saturating_sub(1));
            return;
        }

        // ONNX Runtime + Models: the daemon is the ground truth: if it answers
        // Health it loaded both at startup (it exits otherwise). Static path
        // probes are only a fallback while the daemon is down; they can't know
        // the daemon's env (ORT_DYLIB_PATH / IRLUME_*_MODEL of a packaged unit).
        if let Some(h) = self.health.clone() {
            v.push(mk(
                "ONNX Runtime",
                Sev::Ok,
                "loaded (reported by the daemon)".into(),
                Fix::None,
            ));
            v.push(mk(
                "Models",
                Sev::Ok,
                format!(
                    "YuNet + AuraFace loaded{}{}",
                    if h.adapter { " + IR adapter" } else { "" },
                    if h.mesh { " + FaceMesh" } else { "" }
                ),
                Fix::None,
            ));
            let status_name = |status: Option<irlume_common::PadModelStatus>| match status {
                Some(irlume_common::PadModelStatus::Loaded) => "loaded",
                Some(irlume_common::PadModelStatus::Disabled) => "disabled",
                Some(irlume_common::PadModelStatus::Missing) => "missing",
                Some(irlume_common::PadModelStatus::LoadFailed) => "load failed",
                None => "unknown",
            };
            let rgb_ready = matches!(h.rgb_pad, Some(irlume_common::PadModelStatus::Loaded));
            let ir_ready = matches!(h.ir_pad, Some(irlume_common::PadModelStatus::Loaded));
            let (pad_ready, pad_note, pad_fix) = match h.tier.as_str() {
                "secure" if h.rgb_pad.is_none() || h.ir_pad.is_none() => (
                    false,
                    "; PAD availability is unknown",
                    Fix::Manual(
                        "upgrade or restart irlumed to obtain PAD health status".into(),
                    ),
                ),
                "secure" => match (rgb_ready, ir_ready) {
                    (true, true) => (true, "", Fix::None),
                    (false, true) => (
                        false,
                        "; RGB and RGB+IR authentication paths are password-only",
                        Fix::Manual(
                            "enable the shipped PAD controls and check their model paths, or reinstall the package"
                                .into(),
                        ),
                    ),
                    (true, false) => (
                        false,
                        "; IR and RGB+IR authentication paths are password-only",
                        Fix::Manual(
                            "enable the shipped PAD controls and check their model paths, or reinstall the package"
                                .into(),
                        ),
                    ),
                    (false, false) => (
                        false,
                        "; all face authentication paths are password-only",
                        Fix::Manual(
                            "enable the shipped PAD controls and check their model paths, or reinstall the package"
                                .into(),
                        ),
                    ),
                },
                "convenience" if h.rgb_pad.is_none() => (
                    false,
                    "; PAD availability is unknown",
                    Fix::Manual(
                        "upgrade or restart irlumed to obtain PAD health status".into(),
                    ),
                ),
                "convenience" if rgb_ready => (true, "", Fix::None),
                "convenience" => (
                    false,
                    "; RGB authentication paths are password-only",
                    Fix::Manual(
                        "enable the shipped PAD controls and check their model paths, or reinstall the package"
                            .into(),
                    ),
                ),
                _ => (true, "", Fix::None),
            };
            let pad_detail = format!(
                "RGB {} + IR {}{pad_note}",
                status_name(h.rgb_pad),
                status_name(h.ir_pad),
            );
            v.push(mk(
                "PAD",
                if pad_ready { Sev::Ok } else { Sev::Warn },
                pad_detail,
                pad_fix,
            ));
            // The mesh ships as a .tflite (#295) and the packaged unit points
            // IRLUME_MESH_MODEL at it, so a running daemon reporting the mesh
            // is the ground truth that the TFLite runtime loaded, the same way
            // Health answers for ONNX. A daemon running WITHOUT the mesh loses
            // BlazeFace rescue alignment; authentication uses the primary
            // detector's five landmarks and remains available.
            v.push(mk(
                "TFLite runtime",
                if h.mesh { Sev::Ok } else { Sev::Warn },
                if h.mesh {
                    "loaded (the daemon reports FaceMesh, which ships as a .tflite)".into()
                } else {
                    "FaceMesh is not loaded: BlazeFace rescue alignment is unavailable".into()
                },
                if h.mesh {
                    Fix::None
                } else {
                    Fix::Manual(
                        "check IRLUME_MESH_MODEL in the irlumed unit, or reinstall the package"
                            .into(),
                    )
                },
            ));
            // Camera row from the daemon's validated tier (never the raw fallback).
            let priv_on = self.current_inventory().is_some()
                && self.source_usable(Source::CameraPrivacy)
                && self.pairs.iter().any(|p| p.privacy);
            let (csev, cdetail, cfix) = match h.tier.as_str() {
                _ if self.face_camera_presence() == Some(false) => (Sev::Warn,
                    "configured UVC camera disconnected; last engine configuration is historical".into(), Fix::None),
                _ if self.face_camera_presence().is_none() => (Sev::Unknown,
                    "current camera presence unconfirmed; engine configuration is not an attachment observation".into(), Fix::None),
                _ if priv_on => (
                    Sev::Warn,
                    "camera present, but a privacy switch is ON".to_string(),
                    Fix::Manual("turn off the camera privacy switch".into()),
                ),
                "secure" => (
                    Sev::Ok,
                    format!(
                        "UVC endpoints present ({} + {}); engine configured secure",
                        h.rgb_dev.as_deref().unwrap_or("?"),
                        h.ir_dev.as_deref().unwrap_or("?")
                    ),
                    Fix::None,
                ),
                "convenience" => (
                    Sev::Warn,
                    format!(
                        "RGB-only ({}), convenience tier: face unlocks the screen only, never sudo/login",
                        h.rgb_dev.as_deref().unwrap_or("?")
                    ),
                    Fix::None,
                ),
                _ => (
                    Sev::Warn,
                    "camera role unclassified; no physical absence is inferred".to_string(),
                    Fix::None,
                ),
            };
            v.push(mk("Cameras", csev, cdetail, cfix));
            // Emitter fix only makes sense when an IR node exists.
            if h.ir_dev.is_some() {
                // No row at all. This check has never measured the emitter: it
                // was unconditionally a warning whenever an IR node existed,
                // which cried wolf on every working machine and pointed its fix
                // button at a write to the camera. Turning it into an OK just
                // moved the false claim to the other side, telling someone with
                // a genuinely dark feed that everything is fine.
                //
                // Repair states verdicts it can support. Emitter setup is not a
                // verdict, it is an action, and it lives on the Cameras screen
                // where it is offered without a diagnosis attached.
            }
        } else {
            v.extend(self.probes.runtime_checks.clone());

            let rgb = self
                .nodes
                .iter()
                .any(|(_, r)| matches!(r, irlume_camera::Role::Rgb));
            let ir = self
                .nodes
                .iter()
                .any(|(_, r)| matches!(r, irlume_camera::Role::Ir));
            let priv_on = self.current_inventory().is_some()
                && self.source_usable(Source::CameraPrivacy)
                && self.pairs.iter().any(|p| p.privacy);
            let (csev, cdetail, cfix) = if self.nodes.is_empty() {
                // No observation is not proof of missing cameras. In particular,
                // restarting cannot fix a still-loading or inaccessible daemon.
                use crate::commands::DaemonReach as R;
                match self.daemon_reach {
                    R::Starting => (Sev::Warn, "camera status pending while models load; wait or re-check".into(), Fix::None),
                    R::AccessDenied => (Sev::Warn, "camera status unknown: this account cannot access the daemon; inspect the access-policy diagnosis".into(), Fix::None),
                    R::Running => (Sev::Warn, "camera status not reported by the daemon; re-check or inspect Full Diagnostics".into(), Fix::None),
                    R::Down => (Sev::Warn, "cannot check the cameras while the daemon is down; use Fix Selected Issue to start it".into(), Fix::Root(RootFix::RestartDaemon)),
                }
            } else if !rgb && !ir {
                (
                    Sev::Warn,
                    "camera role unclassified; no physical absence is inferred".to_string(),
                    Fix::None,
                )
            } else if !ir {
                (
                    Sev::Warn,
                    "RGB-only, convenience tier: face unlocks the screen only".to_string(),
                    Fix::None,
                )
            } else if priv_on {
                (
                    Sev::Warn,
                    "RGB+IR present, but a privacy switch is ON".to_string(),
                    Fix::Manual("turn off the camera privacy switch".into()),
                )
            } else {
                (Sev::Ok, "RGB + IR nodes present".to_string(), Fix::None)
            };
            v.push(mk("Cameras", csev, cdetail, cfix));
            if ir {
                // No row at all. This check has never measured the emitter: it
                // was unconditionally a warning whenever an IR node existed,
                // which cried wolf on every working machine and pointed its fix
                // button at a write to the camera. Turning it into an OK just
                // moved the false claim to the other side, telling someone with
                // a genuinely dark feed that everything is fine.
                //
                // Repair states verdicts it can support. Emitter setup is not a
                // verdict, it is an action, and it lives on the Cameras screen
                // where it is offered without a diagnosis attached.
            }
        }

        if self.probes.selinux_enforcing {
            let labeled = self.probes.selinux_socket_labeled;
            // Only a FAILURE once a greeter carries irlume's lines (the
            // greeter actually needs it then, its reseal lines too).
            // Pre-wiring it's informational: `login enable --apply` loads the
            // module itself, so don't alarm a fresh install.
            let wired = self.probes.login_module_present;
            v.push(mk(
                "SELinux policy",
                if labeled {
                    Sev::Ok
                } else if wired {
                    Sev::Fail
                } else {
                    Sev::Warn
                },
                if labeled {
                    "irlume module loaded (socket labeled)".into()
                } else if wired {
                    "module not loaded: greeter can't reach the daemon".into()
                } else {
                    "loads automatically when you connect Login & Apps".into()
                },
                if labeled {
                    Fix::None
                } else {
                    Fix::Root(RootFix::SelinuxLoad)
                },
            ));
        }

        let enrolled = !self.profiles.is_empty();
        if let Some(err) = &self.enroll_error {
            // File present but unreadable; never silently read as "not enrolled".
            v.push(mk("Enrollment", Sev::Fail,
                format!("enrollment unreadable: {err}"),
                Fix::Manual("restore the backup, or re-enroll on the Faces page; if encrypted, the template key may be missing".into())));
        } else if self.profiles_load.is_some() && self.profiles.is_empty() {
            // The list is still loading in the background (a slow TPM makes
            // this take seconds): "no face enrolled" would be a claim about
            // state nobody has observed yet.
            v.push(mk(
                "Enrollment",
                Sev::Unknown,
                "loading profiles…".into(),
                Fix::None,
            ));
        } else if !self.profiles_loaded {
            // No ListProfiles has ever landed (the daemon was down before the
            // first answer). "no face enrolled yet" here sent users with a
            // working encrypted enrollment to [e], overwriting good data; an
            // unanswered question renders as unknown, never as a negative.
            v.push(mk(
                "Enrollment",
                Sev::Unknown,
                "unknown (profile list not read yet)".into(),
                Fix::None,
            ));
        } else {
            v.push(mk(
                "Enrollment",
                if enrolled { Sev::Ok } else { Sev::Warn },
                if enrolled {
                    format!("{} profile(s) enrolled", self.profiles.len())
                } else {
                    "no face enrolled yet".into()
                },
                if enrolled {
                    Fix::None
                } else {
                    Fix::Goto(GotoFix::Enroll)
                },
            ));
        }

        // ---- Checks distilled from live cross-distro debugging (2026-07-01):
        // every failure mode below cost a human diagnosis session once; Repair
        // detects and resolves them now.

        // Stale daemon build: the installed daemon predates this CLI (bit us on
        // Fedora: an old daemon silently missing new behavior).
        if let Some(h) = &self.health {
            if !h.version.is_empty() && h.version != env!("CARGO_PKG_VERSION") {
                v.push(mk(
                    "Daemon build",
                    Sev::Warn,
                    format!(
                        "daemon v{} ≠ CLI v{}; reinstall/restart the daemon",
                        h.version,
                        env!("CARGO_PKG_VERSION")
                    ),
                    Fix::Root(RootFix::RestartDaemon),
                ));
            }
        }
        // A positive claim error is independent of the enrollment list. The
        // same error can prevent listing, so retain both observations.
        if self.fp.available && self.source_usable(Source::FingerprintReader) {
            if self.probes.reader_stuck {
                v.push(mk(
                    "Fingerprint reader",
                    Sev::Fail,
                    "reader reported a claim error; another fingerprint session may be using it"
                        .into(),
                    Fix::Root(RootFix::RestartFprintd),
                ));
            }
            if !self.source_usable(Source::Fingerprint) {
                v.push(mk(
                    "Fingerprint enrollment",
                    Sev::Unknown,
                    "reader observed; enrollment list unavailable".into(),
                    Fix::None,
                ));
            } else if !self.probes.reader_stuck {
                v.push(mk(
                    "Fingerprint reader",
                    Sev::Ok,
                    format!("{} finger(s) enrolled", self.fp.enrolled.len()),
                    Fix::None,
                ));
            }
        }
        // Method ↔ PAM-wiring coherence: competing biometric stacks intercept
        // each other's prompts; a chosen method that isn't wired does nothing.
        // Matched on the DIRECTIVE part (everything before the first '#', all
        // libpam tokenizes), via the same shared semantics as the wiring: a
        // module named only in a trailing comment is not wired, and reading it
        // as wired would suppress this exact Fail diagnostic. `pam_has` stays
        // a substring scan because its callers hunt LEFTOVERS of other tools
        // wherever they appear on an active line; the fprintd check below
        // instead asks "does an auth RULE run this module", the same parsed
        // question the enable gate asks, so a session line or an argument
        // naming the file cannot suppress the not-wired Fail.
        let fprintd_wired = self.probes.fprintd_wired;
        match self.fp.method.as_str() {
            "fingerprint" if !self.source_usable(Source::Fingerprint) => {
                v.push(mk(
                    "Method wiring",
                    Sev::Unknown,
                    "fingerprint enrollment is unobserved".into(),
                    Fix::None,
                ));
            }
            "fingerprint" => {
                if !fprintd_wired {
                    v.push(mk(
                        "Method wiring",
                        Sev::Fail,
                        "method is fingerprint but pam_fprintd is not wired".into(),
                        Fix::Action(&actions::FINGERPRINT_ONLY),
                    ));
                } else if self.fp.enrolled.is_empty() {
                    v.push(mk(
                        "Method wiring",
                        Sev::Fail,
                        "method is fingerprint but no finger is enrolled".into(),
                        Fix::Root(RootFix::FingerprintAdd),
                    ));
                } else {
                    v.push(mk(
                        "Method wiring",
                        Sev::Ok,
                        "fingerprint drives; face stands down".into(),
                        Fix::None,
                    ));
                }
                // Fingerprint keyring unlock (ADR-0003): on a fingerprint box a
                // login leaves the wallet locked unless the keyring is armed
                // (TPM-seal the password) AND the greeter carries the `keyring`
                // line. Surface it so the user isn't left typing the keyring
                // password after every fingerprint login.
                if fprintd_wired && !self.fp.enrolled.is_empty() && self.probes.tpm_present {
                    // DM-aware: the keyring line must be in EVERY login service
                    // the active DM uses (GDM: gdm-password AND gdm-fingerprint).
                    let wired = self.probes.fp_keyring_wired;
                    // None = the daemon never answered; neither "arm it" nor
                    // "all good" is supportable, so no row at all (the Daemon
                    // row above already carries the failure).
                    if self.keyring_armed == Some(false) {
                        v.push(mk(
                            "FP keyring unlock",
                            Sev::Warn,
                            "wallet won't auto-unlock on fingerprint login; arm the keyring".into(),
                            Fix::Goto(GotoFix::KeyringArm),
                        ));
                    } else if self.keyring_armed == Some(true) && !wired {
                        v.push(mk(
                            "FP keyring unlock",
                            Sev::Warn,
                            "keyring armed but the login stack lacks the unlock line".into(),
                            Fix::Root(RootFix::LoginEnable),
                        ));
                    } else if self.keyring_armed == Some(true) {
                        v.push(mk(
                            "FP keyring unlock",
                            Sev::Ok,
                            "a fingerprint login unseals the wallet (no keyring prompt)".into(),
                            Fix::None,
                        ));
                    }
                }
            }
            // Explicit coexistence needs both enrollments and face rules, not
            // just a keyring landing marker. Auto does not require adding face
            // enrollment to a fingerprint-only machine.
            "both" | "auto"
                if fprintd_wired && self.fp.available && (enrolled || self.fp.method == "both") =>
            {
                let face_camera = self.face_camera_presence();
                let (sev, detail, fix) = if !self.source_usable(Source::FingerprintReader)
                    || !self.source_usable(Source::Fingerprint)
                    || !self.source_usable(Source::Profiles)
                    || !self.profiles_loaded
                    || self.enroll_error.is_some()
                {
                    (
                        Sev::Unknown,
                        "face or fingerprint enrollment is unavailable",
                        Fix::None,
                    )
                } else if face_camera.is_none() {
                    (
                        Sev::Unknown,
                        "face camera availability is unobserved",
                        Fix::None,
                    )
                } else if face_camera == Some(false) {
                    (
                        Sev::Warn,
                        "face camera is disconnected; fingerprint remains separate",
                        Fix::None,
                    )
                } else if self.probes.face_login_wired.is_none() {
                    (Sev::Unknown, "face login wiring is unavailable", Fix::None)
                } else if self.probes.face_login_wired == Some(false) {
                    (
                        Sev::Warn,
                        "face authentication is not wired for login or unlock",
                        Fix::Root(RootFix::LoginEnable),
                    )
                } else if !enrolled {
                    (
                        Sev::Warn,
                        "no face is enrolled for this account",
                        Fix::Goto(GotoFix::Enroll),
                    )
                } else if self.fp.enrolled.is_empty() {
                    (
                        Sev::Warn,
                        "no finger is enrolled for this account",
                        Fix::Root(RootFix::FingerprintAdd),
                    )
                } else {
                    (Sev::Ok, "face + fingerprint wiring and enrollment observed; login surfaces may differ", Fix::None)
                };
                v.push(mk("Method wiring", sev, detail.into(), fix));
            }
            // An EXPLICIT face-only method with a reader still wired: not harmful
            // (the fingerprint just works too), but it contradicts the chosen
            // method, so point at the two ways to resolve it. A vendor
            // pam_fprintd line with NO reader fails instantly and PAM moves on,
            // so the `self.fp.available` guard keeps this off reader-less boxes.
            _ if fprintd_wired && enrolled && self.fp.available => {
                v.push(mk(
                    "Method wiring",
                    Sev::Warn,
                    "method is face-only but a fingerprint reader is also wired; both will unlock"
                        .into(),
                    Fix::Manual(
                        "on the Fingerprint page, enable fingerprint login, or remove fingerprint from login".into(),
                    ),
                ));
            }
            _ => {}
        }
        // Wiring drift: login WAS enabled (marker) but the active greeter's
        // stack lost the module (authselect/pam-auth-update regenerated the
        // PAM files). Face silently falls back to password until re-applied.
        if self.probes.reconcile_needed {
            v.push(mk(
                "Login connection",
                Sev::Fail,
                "a distro PAM regeneration dropped the face-auth wiring; logins fall back to password".into(),
                Fix::Root(RootFix::LoginReconcile),
            ));
        } else if self.probes.override_refresh_due {
            // The wiring works; a vendor update has not reached irlume's copy
            // of that file yet. The reconcile timer does it within 30 minutes.
            v.push(mk(
                "Vendor PAM update",
                Sev::Warn,
                "a vendor PAM file changed; the next reconcile rebuilds irlume's copy of it".into(),
                Fix::Root(RootFix::LoginReconcile),
            ));
        }
        // Foreign face-auth modules left over from another tool hijack the same
        // PAM slots (a leftover module intercepted the greeter in live testing).
        for foreign in ["howdy", "linhello"] {
            if self.probes.foreign_pam.contains(&foreign) {
                v.push(mk("Other face auth", Sev::Warn,
                    format!("another face-auth module ({foreign}) is wired; it will conflict with irlume"),
                    Fix::Manual(format!("remove the {foreign} lines from /etc/pam.d (or uninstall it)"))));
            }
        }
        // RGB-only anti-spoof tuning: the moiré cue varies per camera (glasses
        // reflecting the screen can spike it on a live face).
        if self
            .health
            .as_ref()
            .is_some_and(|h| h.tier == "convenience")
        {
            v.push(mk("RGB anti-spoof", Sev::Ok,
                "moiré screen-detector active; if real faces read 'screen pattern', tune IRLUME_RGB_MOIRE_MAX on the unit".into(),
                Fix::None));
        }
        // AppArmor: prefer the daemon's SELF-REPORTED confinement (Health.apparmor
        // read from its /proc/self/attr). The on-disk profile file existing does
        // NOT prove the daemon is confined: apparmor_parser can fail to load it
        // (a swallowed install error) and leave irlumed unconfined while the file
        // is still present. Only fall back to the file heuristic for an older
        // daemon that doesn't report the field.
        let aa = self.health.as_ref().and_then(|h| h.apparmor.as_deref());
        let aa_reload =
            "reinstall the package, or: sudo apparmor_parser -r /etc/apparmor.d/usr.bin.irlumed";
        match aa {
            Some(label) if label.contains("unconfined") => v.push(mk(
                "AppArmor",
                Sev::Warn,
                "daemon running UNCONFINED; the profile is installed but not loaded".into(),
                Fix::Manual(aa_reload.into()),
            )),
            Some(label) if label.contains("(complain)") => v.push(mk(
                "AppArmor",
                Sev::Warn,
                format!("profile loaded in COMPLAIN mode, not enforcing ({label})"),
                Fix::Manual("enforce it: sudo aa-enforce /etc/apparmor.d/usr.bin.irlumed".into()),
            )),
            Some(label) => v.push(mk(
                "AppArmor",
                Sev::Ok,
                format!("daemon confined ({label})"),
                Fix::None,
            )),
            None => {
                // Older daemon (no field). Fall back to the file heuristic, but
                // only when AppArmor is actually live this boot.
                let enabled = std::fs::read_to_string("/sys/module/apparmor/parameters/enabled")
                    .map(|s| s.trim() == "Y")
                    .unwrap_or(false);
                if enabled {
                    let profiled = std::path::Path::new("/etc/apparmor.d/usr.bin.irlumed").exists();
                    v.push(mk(
                        "AppArmor",
                        if profiled { Sev::Ok } else { Sev::Warn },
                        if profiled {
                            "irlume profile installed (update the daemon to confirm it is loaded)"
                                .into()
                        } else {
                            "daemon unconfined; the AppArmor hardening profile is not loaded".into()
                        },
                        if profiled {
                            Fix::None
                        } else {
                            Fix::Manual(aa_reload.into())
                        },
                    ));
                }
            }
        }

        // A running Secret Service can have a locked default wallet or none
        // at all. Show the same reason/advice as doctor for an armed account.
        // An unavailable bus/provider does not establish either problem.
        if self.keyring_armed == Some(true) {
            if let Some(problem) = self.probes.keyring_problem {
                v.push(mk(
                    "Login keyring",
                    Sev::Warn,
                    problem.description().into(),
                    Fix::Manual(problem.advice().into()),
                ));
            }
        }
        // A token armed before this build learned the notice gets it here
        // and on the wallet page, not only right after an arm.
        if let Some(notice) = self.token_upgrade_notice() {
            v.push(mk(
                "Keyring upgrade",
                Sev::Warn,
                format!(
                    "the armed GNOME keyring token does not carry over an upgrade to {}",
                    notice.next_release
                ),
                Fix::Manual(notice.advice(&self.user)),
            ));
        }

        // Drift is an explicit historical observation. Metadata cannot detect
        // external resealing with the same policy/kind, so never present the
        // old result as a guarantee about the current wallet state.
        if self.keyring_drift == Some(true) {
            let age = self
                .keyring_checked_at
                .map(|at| format!(" ({}s ago)", at.elapsed().as_secs()))
                .unwrap_or_default();
            v.push(mk(
                "Keyring seal",
                Sev::Warn,
                format!("PCRs drifted since sealing at last explicit check{age}; re-check before repairing"),
                Fix::Goto(GotoFix::KeyringReseal),
            ));
        }

        // (Historical: a third-party model enabled but with a CHECKSUM
        // MISMATCH used to be reported here PER ENTRY: a joined string
        // smeared one model's failure across every enabled stage (#285
        // review). The third-party lane was removed by ADR-0015; no such
        // row is emitted today.)

        // Keyring seal: the wallet-unlock feature is core, and "not armed" was
        // only visible on the Password Wallet screen — Diagnostics is where a
        // user goes to find out what is missing. Fixable in-TUI (arm flow).
        if self.daemon_up && self.keyring_armed == Some(false) {
            v.push(mk(
                "Keyring seal",
                Sev::Warn,
                "face login will not unlock your password wallet (not armed)".into(),
                Fix::Goto(GotoFix::KeyringArm),
            ));
        }
        if let Some(r) = self.recovery {
            if r.encrypted && !r.key_present {
                v.push(mk(
                    "Recovery backstop",
                    Sev::Fail,
                    if r.recovery_set {
                        "template key is MISSING; restore it using the existing recovery passphrase"
                            .into()
                    } else {
                        "template key is MISSING and no recovery is set; re-enrollment is required"
                            .into()
                    },
                    if r.recovery_set {
                        Fix::Goto(GotoFix::RecoveryRestore)
                    } else {
                        Fix::Goto(GotoFix::Enroll)
                    },
                ));
            } else if r.encrypted && !r.recovery_set {
                v.push(mk(
                    "Recovery backstop",
                    Sev::Warn,
                    "templates encrypted but no recovery passphrase".into(),
                    Fix::Goto(GotoFix::RecoveryPass),
                ));
            } else {
                v.push(mk(
                    "Recovery backstop",
                    Sev::Ok,
                    if r.encrypted {
                        "encrypted + recovery set".into()
                    } else if r.tpm_present {
                        "templates not encrypted yet (TPM available; encrypts at enroll)".into()
                    } else {
                        "templates not encrypted (no TPM on this device)".into()
                    },
                    Fix::None,
                ));
            }
        }

        // TPM presence: without one, templates are root-only plaintext (not
        // encrypted at rest) and keyring auto-unlock can't be armed at all.
        // Face login + sudo still work; this only bounds at-rest hardening and
        // the wallet-on-login convenience. Info, not a failure.
        let tpm = self
            .recovery
            .map(|r| r.tpm_present)
            .unwrap_or(self.probes.tpm_present);
        if self.recovery.is_none() && !self.probes_landed {
            v.push(mk("TPM", Sev::Unknown, "not checked yet".into(), Fix::None));
        } else if !tpm {
            v.push(mk("TPM", Sev::Warn,
                "no TPM: templates stored root-only plaintext; keyring auto-unlock unavailable (face login/sudo still work)".into(),
                Fix::Manual("optional: enable the firmware TPM (fTPM/PTT) in BIOS, then re-enroll to encrypt at rest".into())));
        } else {
            // Secure Boot binds the TPM seal to the boot state (PCR-7). Off ⇒ the
            // seal still works but isn't tamper-bound to a trusted boot chain.
            let (sb_present, sb_enabled, _) = self.probes.secureboot;
            if sb_present && !sb_enabled {
                v.push(mk("Secure Boot", Sev::Warn,
                    "Secure Boot is OFF; TPM seals still work but aren't bound to a trusted boot chain (weaker tamper resistance)".into(),
                    Fix::Manual("optional: enable Secure Boot in firmware for boot-state-bound sealing".into())));
            }
        }

        self.repair = v;
        if self.repair_sel >= self.repair.len().max(1) {
            self.repair_sel = self.repair.len().saturating_sub(1);
        }
    }

    /// Apply the selected Repair check's fix: daemon fixes run in-place; root
    /// fixes suspend to a sudo prompt; manual fixes echo the command to Activity.
    fn apply_fix(&mut self, idx: usize) {
        let fix = match self.repair.get(idx) {
            Some(c) => c.fix.clone(),
            // Empty list, or a selection left behind by a list that shrank. The
            // footer advertises [f], so pressing it has to answer: a silent
            // return reads as a broken key.
            None => {
                self.log('·', "no check is selected to fix");
                return;
            }
        };
        match fix {
            Fix::None => self.log(
                '·',
                if self.repair[idx].sev == Sev::Ok {
                    "nothing to fix on this row"
                } else if self.repair[idx].sev == Sev::Unknown {
                    "this check has not completed; wait or re-check"
                } else {
                    "no automatic repair; review the selected check's details and Full Diagnostics"
                },
            ),
            Fix::Action(action) => self.prepare_action(actions::Invocation {
                action,
                values: Vec::new(),
            }),
            Fix::Manual(cmd) => self.log('·', format!("manual fix → {cmd}")),
            // Navigate-and-open: the destination screen's own key handler runs
            // (with all of its gating), so the fix is the same flow the user
            // would have driven by hand — one key earlier.
            Fix::Goto(g) => {
                let (screen, key, what) = g.route();
                self.log('→', format!("opening {what}…"));
                self.enter_screen(screen);
                self.on_key(key);
            }
            // Emitter setup writes the persisted UVC control, a root op now.
            // A root fix runs as root: it is confirmed like every other
            // root operation (ADR-0030 §1.1), whether reached by [f] or by
            // Enter on the F6-focused chip, and the dialog names the command.
            Fix::Root(root) => {
                let (command, suspend) = match root {
                    RootFix::RestartDaemon => (
                        "sudo sh -c 'systemctl enable irlumed; systemctl restart irlumed' (enables the service and restarts it, so a running but outdated daemon is replaced)",
                        Suspend::RestartDaemon,
                    ),
                    RootFix::RestartFprintd => (
                        "sudo sh -c 'systemctl restart fprintd || pkill fprintd' (interrupts fingerprint sessions; stops the process if the unit will not restart)",
                        Suspend::RestartFprintd,
                    ),
                    RootFix::LoginEnable => (
                        "sudo irlume login enable --apply (wires the login stack for your method)",
                        Suspend::LoginEnable,
                    ),
                    RootFix::FingerprintAdd => {
                        ("enroll a finger (interactive)", Suspend::FingerprintAdd)
                    }
                    RootFix::LoginReconcile => (
                        "sudo irlume login reconcile (re-applies the face-auth PAM wiring)",
                        Suspend::LoginReconcile,
                    ),
                    RootFix::SelinuxLoad => ("sudo irlume selinux load", Suspend::SelinuxLoad),
                };
                self.confirm = Some((
                    format!("Run this fix? {command}. You'll be asked for your password."),
                    "Fix",
                    ConfirmAct::Sus(suspend),
                ));
            }
        }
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

    /// Run a daemon request on a worker thread, mapping its response to
    /// (ok, message) with `map`. Result is logged + routed by `tag` in `poll`.
    fn start_async(
        &mut self,
        label: impl Into<String>,
        tag: OpTag,
        req: Request,
        map: impl FnOnce(Response) -> (bool, String) + Send + 'static,
    ) {
        let req = match self.profile_generation {
            Some(generation) => req.bind_profile_generation(generation),
            None => req,
        };
        self.start_async_observed(label, tag, req, map);
    }

    fn start_async_observed(
        &mut self,
        label: impl Into<String>,
        tag: OpTag,
        req: Request,
        map: impl FnOnce(Response) -> (bool, String) + Send + 'static,
    ) {
        self.start_async_result(label, tag, req, move |result| {
            result.map_or_else(|error| (false, error), map)
        });
    }

    /// [`Self::start_async_observed`] for work whose message must also cover
    /// a request that failed before any reply reached it.
    fn start_async_result(
        &mut self,
        label: impl Into<String>,
        tag: OpTag,
        req: Request,
        map: impl FnOnce(Result<Response, String>) -> (bool, String) + Send + 'static,
    ) {
        let label = label.into();
        self.log('→', format!("daemon: {label}\n{}", request_effect(&req)));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(map(crate::daemon_request_observed(&req)));
        });
        self.op = Some(Op { label, tag, rx });
    }

    /// `start_async` for work that is more than one request→map: the whole
    /// closure runs on the worker thread. Exists for the token arm (#250),
    /// where a `TokenSealed` reply must be followed by the keyring re-key,
    /// which needs the password and user the plain fn-pointer mapper cannot
    /// capture.
    fn start_async_task(
        &mut self,
        label: impl Into<String>,
        tag: OpTag,
        task: Box<dyn FnOnce() -> (bool, String) + Send>,
    ) {
        let label = label.into();
        self.log('→', format!("daemon: {label}"));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(task());
        });
        self.op = Some(Op { label, tag, rx });
    }

    /// Start guided enrollment (new profile) or add-scan (`add` = existing name).
    fn start_enroll(&mut self, add: Option<String>) {
        let resume = match &add {
            Some(name) => ResumeEnroll::Add(name.clone()),
            None => ResumeEnroll::New,
        };
        if !self.daemon_gate(resume) {
            return;
        }
        let (profile, target) = match &add {
            Some(name) => (name.clone(), ADD_SCANS),
            None => (self.next_profile_name(), ENROLL_SCANS),
        };
        let user = self.user.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (st, pn, addc) = (stop.clone(), profile.clone(), add.clone());
        let generation = self.profile_generation;
        let viewfinder = !self.reduce_motion;
        std::thread::spawn(move || {
            enroll_worker_scoped(user, pn, addc, target, st, tx, generation, viewfinder)
        });
        self.log(
            '→',
            format!("guided enroll → '{profile}' ({target} scan(s))"),
        );
        self.enroll = Some(EnrollUi {
            generation,
            session_merge: None,
            rx,
            stop,
            profile,
            last: None,
            viewfinder: None,
            phase: EnrollmentPhase::default(),
            capture_framing: None,
            count: None,
            stalled: None,
            captured: 0,
            target,
            base: 0,
            ambient_base: 0,
        });
        self.enrollment_result = None;
    }

    /// User confirmed the merge: keep the scan already added and, if the profile
    /// still has room and more scans were requested, capture the rest via
    /// AddScan targeting the resolved profile (never a new merge).
    fn confirm_enroll_merge(&mut self, mc: MergeConfirm) {
        if mc.generation != self.profile_generation {
            self.stale_saved_merge();
            return;
        }
        self.log(
            '·',
            format!("adding these scans to '{}' (already your face)", mc.profile),
        );
        if mc.remaining == 0 {
            self.log('✓', format!("scan added to '{}'", mc.profile));
            self.refresh();
            return;
        }
        let user = self.user.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (st, pn) = (stop.clone(), mc.profile.clone());
        let add = Some(mc.profile.clone());
        let base = mc.added_scans.len(); // the merged scan(s), for a continuous count
        let ambient_base = mc.ambient_lit;
        let generation = mc.generation;
        let viewfinder = !self.reduce_motion;
        std::thread::spawn(move || {
            enroll_worker_scoped(user, pn, add, mc.remaining, st, tx, generation, viewfinder)
        });
        self.enroll = Some(EnrollUi {
            generation,
            session_merge: None,
            rx,
            stop,
            profile: mc.profile,
            last: None,
            viewfinder: None,
            phase: EnrollmentPhase::default(),
            capture_framing: None,
            count: None,
            stalled: None,
            captured: 0,
            target: mc.remaining,
            base,
            ambient_base,
        });
        self.enrollment_result = None;
    }

    /// User declined the merge: remove the scan(s) scan 1 already added, so the
    /// cancel leaves the existing profile exactly as it was.
    fn cancel_enroll_merge(&mut self, mc: MergeConfirm) {
        if mc.generation != self.profile_generation {
            self.stale_saved_merge();
            return;
        }
        self.log(
            '·',
            format!(
                "cancelled; removing the scan added to '{}' (a face can only own one profile)",
                mc.profile
            ),
        );
        // The split-protocol merge added exactly one scan (scan 1 was Enroll
        // scans:1). Undo it async so a slow/wedged daemon can't hitch the UI,
        // and so a delete failure surfaces instead of being silently ignored
        // (which would leave the scan on the profile).
        // The scan was saved before the user declined its continuation, so an
        // undo that fails for any reason must say what to check: a daemon
        // refusal, and a request that never reached the daemon.
        const UNDO_UNCONFIRMED: &str =
            ". The undo was not confirmed. Check Faces on the original backend before trying to remove the scan.";
        let undo = |outcome: Result<Response, String>| {
            let (ok, message) = outcome.map_or_else(|error| (false, error), map_confirm);
            if ok {
                (ok, message)
            } else {
                (false, format!("{message}{UNDO_UNCONFIRMED}"))
            }
        };
        if let Some(scan) = mc.added_scans.into_iter().next() {
            let req = Request::DeleteScan {
                user: self.user.clone(),
                profile: mc.profile,
                scan,
            };
            let req = match mc.generation {
                Some(generation) => req.bind_profile_generation(generation),
                None => req,
            };
            self.start_async_result("(undo merge)", OpTag::Generic, req, undo);
        } else {
            self.refresh();
        }
    }

    fn stale_saved_merge(&mut self) {
        self.set_error("The face store changed. No continuation or undo was sent. The scan was already saved on the original backend. To undo it, return to that backend, refresh Faces, and remove the saved scan there.");
    }

    /// How long the cached Bitwarden state may be reused before the poll
    /// takes it again. Long enough that a redraw storm costs nothing, short
    /// enough that a change made outside the TUI shows up while the user is
    /// still looking at the screen.
    const HEAVY_TTL: std::time::Duration = std::time::Duration::from_secs(3);

    /// Re-read the state the draw path caches. Called on the poll's TTL, and
    /// immediately after any step that can change it.
    fn refresh_heavy(&mut self) {
        self.refresh_heavy_with(crate::bitwarden::tui_observation);
    }

    fn refresh_heavy_with(
        &mut self,
        gather: impl FnOnce() -> std::io::Result<Option<crate::bitwarden::TuiState>> + Send + 'static,
    ) {
        if self.heavy_load.is_some() {
            return;
        }
        self.freshness.cycle_mut(Worker::Apps).begin();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(gather());
        });
        self.heavy_load = Some(rx);
    }

    fn poll(&mut self) {
        let now = self.now();
        self.backend.poll(now);
        self.poll_live_apps_and_cameras(now);
        if let Some(result) = receive_finished(&self.qualification_load) {
            self.qualification_load = None;
            if self.freshness.cycle_mut(Worker::Qualification).finish(now) {
                let value = result.ok().flatten();
                self.freshness
                    .observation_mut(Source::Qualification)
                    .record(value.is_some(), now);
                if let Some(value) = value {
                    self.capture_mode = Some(value);
                }
            }
        }
        if let Some(result) = receive_finished(&self.light_load) {
            self.light_load = None;
            if self.freshness.cycle_mut(Worker::Light).finish(now) {
                match result {
                    Ok(light) => self.apply_light(light),
                    Err(()) => {
                        for source in [
                            Source::Health,
                            Source::Preferences,
                            Source::Wallet,
                            Source::Recovery,
                        ] {
                            self.freshness.observation_mut(source).record(false, now);
                            self.clear_source(source);
                        }
                        self.log('!', "status refresh ended without a result; current status is unavailable. Refresh to retry.");
                    }
                }
                self.run_checks();
                self.recompute_visible();
            }
        }
        if let Some(result) = receive_finished(&self.probes_load) {
            self.probes_load = None;
            if self.freshness.cycle_mut(Worker::Machine).finish(now) {
                self.freshness
                    .observation_mut(Source::Machine)
                    .record(result.is_ok(), now);
                match result {
                    Ok(probes) => {
                        self.freshness
                            .observation_mut(Source::FingerprintReader)
                            .record(probes.fp_present.is_some(), now);
                        self.freshness
                            .observation_mut(Source::Fingerprint)
                            .record(probes.fp_enrollment_observed, now);
                        self.probes = probes;
                        self.probes_landed = true;
                        self.recompute_checks();
                    }
                    Err(()) => {
                        for source in [
                            Source::Machine,
                            Source::FingerprintReader,
                            Source::Fingerprint,
                        ] {
                            self.freshness.observation_mut(source).record(false, now);
                            self.clear_source(source);
                        }
                        self.log('!', "diagnostics refresh ended without a result; current checks are unavailable. Refresh to retry.");
                    }
                }
            }
        }
        if let Some(result) = receive_finished(&self.keyring_load) {
            self.keyring_load = None;
            let queued = std::mem::take(&mut self.keyring_refresh_queued);
            match result {
                Ok((generation, reply)) if generation == self.keyring_generation => {
                    self.keyring_drift = match reply {
                        Ok(Response::KeyringInfo { drifted, .. }) => drifted,
                        _ => None,
                    };
                    self.keyring_checked_at = Some(now);
                    self.run_checks();
                    self.recompute_visible();
                }
                Err(()) => {
                    self.keyring_drift = None;
                    self.log('!', "wallet check ended without a result; current PCR state is unavailable. Check again to retry.");
                }
                _ => {}
            }
            if queued {
                self.refresh_keyring_diagnostic();
            }
        }
        if let Some(result) = receive_finished(&self.attempts_load) {
            self.attempts_load = None;
            let current = self.freshness.cycle_mut(Worker::Attempts).finish(now);
            let generation = self.freshness.cycle(Worker::Attempts).generation();
            match result {
                Ok((user, asked, reply)) if current && asked == generation && user == self.user => {
                    let answered = reply != AttemptsReply::Unavailable;
                    self.freshness
                        .observation_mut(Source::Attempts)
                        .record(answered, now);
                    if answered {
                        self.attempts = Some(reply);
                    } else {
                        self.clear_source(Source::Attempts);
                    }
                }
                // Asked for another account or before an invalidation: never
                // installed (ADR-0030 §6). `finish` already queued the
                // replacement for an invalidated request; this queues it for
                // an account change.
                Ok(_) => {
                    if current {
                        self.freshness.cycle_mut(Worker::Attempts).invalidate();
                    }
                }
                Err(()) => {
                    if current {
                        self.freshness
                            .observation_mut(Source::Attempts)
                            .record(false, now);
                        self.clear_source(Source::Attempts);
                        self.log('!', "last-attempt check ended without a result; the attempt record is unavailable. Refresh to retry.");
                    }
                }
            }
        }
        if let Some(result) = receive_finished(&self.profiles_load) {
            self.profiles_load = None;
            if self.freshness.cycle_mut(Worker::Profiles).finish(now) {
                let outcome = result.unwrap_or_else(|()| ProfilesOutcome::Transport("profile refresh ended without a result; current profiles are unavailable. Refresh to retry.".into()));
                self.freshness
                    .observation_mut(Source::Profiles)
                    .record(matches!(&outcome, ProfilesOutcome::Loaded { .. }), now);
                match outcome {
                    ProfilesOutcome::Loaded {
                        backend_generation,
                        profiles,
                        camera_groups,
                        camera_store_error,
                        primary_camera,
                    } => {
                        // Compared against the generation held before this reply,
                        // not only while a listing is loaded: a backend switch
                        // restarts the daemon, which clears the listing and parks
                        // the selected row, and the next listing is another
                        // store's. A stock host is the all-zero generation.
                        let changed_generation = self.profile_generation.unwrap_or([0; 16])
                            != backend_generation.unwrap_or([0; 16]);
                        self.profile_generation = backend_generation;
                        if changed_generation {
                            self.selected_profile_identity = None;
                            self.faces_expanded.clear();
                            self.faces_expanded_parked = None;
                        }
                        let selected = self.selected_profile_identity.take().or_else(|| {
                            (self.profiles_loaded || !self.profiles.is_empty()).then(|| {
                                if changed_generation {
                                    None
                                } else {
                                    self.selected_profile_row()
                                }
                            })
                        });
                        // Another store's listing: a row index left in place would
                        // act on whatever row now sits there.
                        let selection_cleared =
                            changed_generation || matches!(selected, Some(None));
                        let selected = selected.flatten();
                        self.profiles = profiles;
                        self.camera_groups = camera_groups;
                        self.camera_store_error = camera_store_error;
                        self.primary_camera = primary_camera;
                        // What was open stays open, by profile name, and
                        // only for the account it was opened on.
                        if let Some((user, expanded)) = self.faces_expanded_parked.take() {
                            if user == self.user {
                                self.faces_expanded.extend(expanded);
                            }
                        }
                        let profiles = &self.profiles;
                        self.faces_expanded
                            .retain(|name| profiles.iter().any(|profile| profile.name == *name));
                        // A reply that outlived an inventory change was
                        // discarded above, so this one was correlated
                        // under the current epoch.
                        self.roles_epoch = self.camera_epoch.clone();
                        if let Some(selected) = selected {
                            self.sel = self.rows().iter().position(|row| self.face_row_id(*row) == selected).unwrap_or_else(|| {
                                self.log('·', match selected {
                                    FaceRowId::AddedCamera { .. } => "the selected added camera is no longer listed; select a row before acting",
                                    _ => "the selected profile or scan was removed or renamed; select a row before acting",
                                });
                                self.rows().len()
                            });
                        }
                        if selection_cleared {
                            self.sel = self.rows().len();
                        }
                        self.enroll_error = None;
                        self.profiles_loaded = true;
                        if let Some(parked) = self.resume_new_enroll_on_load.take() {
                            // Parked before any store was observed, the intent
                            // names no store; otherwise it must be the same one.
                            if self.screen != SC_PROFILES
                                || self.dialog_open()
                                || self.activity_history_open
                                || self.more_actions.is_some()
                                || self.sections.is_some()
                                || self.op.is_some()
                                || self.enroll.is_some()
                            {
                                // What the user opened in the gap wins; the
                                // paused enrollment is dropped, not deferred.
                                self.log('·', "paused enrollment not resumed: another page or action is open; begin enrollment again from Faces");
                            } else if parked.is_none() || parked == self.profile_generation {
                                self.begin_enroll();
                            } else {
                                self.set_error("The face store changed while enrollment was paused. Refresh Faces and begin enrollment again.");
                            }
                        }
                    }
                    ProfilesOutcome::DaemonError(error) => {
                        self.clear_source(Source::Profiles);
                        self.enroll_error = Some(error);
                        if self.resume_new_enroll_on_load.take().is_some() {
                            self.log('·', "paused enrollment not resumed: the face list did not load; begin enrollment again from Faces");
                        }
                    }
                    ProfilesOutcome::Transport(error) => {
                        self.clear_source(Source::Profiles);
                        self.enroll_error = None;
                        self.log('·', format!("profile list not refreshed: {error}"));
                        if self.resume_new_enroll_on_load.take().is_some() {
                            self.log('·', "paused enrollment not resumed: the face list did not load; begin enrollment again from Faces");
                        }
                    }
                }
                self.recompute_checks();
            }
        }
        if let Some(op) = &self.op {
            let tag = op.tag;
            let result = match op.rx.try_recv() {
                Ok(result) => Some(result),
                Err(mpsc::TryRecvError::Disconnected) => {
                    let msg = format!("The {} task ended without a result. Its outcome is unknown; refresh status before retrying.", op.label);
                    self.op = None;
                    if matches!(tag, OpTag::Identify) {
                        self.identify_result = Some((false, msg.clone()));
                        self.identify_checked_at = Some(now);
                    }
                    self.set_error(msg);
                    None
                }
                Err(mpsc::TryRecvError::Empty) => None,
            };
            if let Some((ok, msg)) = result {
                if ok {
                    self.log('✓', msg.clone());
                } else if !matches!(tag, OpTag::Identify) {
                    self.set_error(msg.clone());
                } else {
                    self.log('·', msg.clone());
                }
                if matches!(tag, OpTag::Identify) {
                    self.identify_result = Some((ok, msg));
                    self.identify_checked_at = Some(now);
                }
                self.op = None;
                self.refresh();
            }
        }
        if let Some(e) = &self.enroll {
            let target = e.target;
            let generation = e.generation;
            let continuing_saved_merge = e.base != 0;
            let mut msgs = Vec::new();
            let disconnected = loop {
                match e.rx.try_recv() {
                    Ok(m) => msgs.push(m),
                    Err(mpsc::TryRecvError::Empty) => break false,
                    Err(mpsc::TryRecvError::Disconnected) => break true,
                }
            };
            let mut finished = false;
            let mut merge: Option<MergeConfirm> = None;
            for m in msgs {
                match m {
                    WMsg::SessionMerge(prompt) => {
                        if let Some(e) = &mut self.enroll {
                            e.profile = prompt.profile.clone();
                            e.session_merge = Some(prompt);
                            e.count = None;
                            e.viewfinder = None;
                            e.capture_framing = None;
                        }
                    }
                    WMsg::Authorizing => {
                        self.log('·', "approve the system authentication dialog if prompted");
                        if let Some(e) = &mut self.enroll {
                            e.phase = EnrollmentPhase::Authorizing;
                            e.count = None;
                            e.viewfinder = None;
                            e.capture_framing = None;
                            e.last = None;
                            e.stalled = None;
                        }
                    }
                    WMsg::CaptureStarted => {
                        if let Some(e) = &mut self.enroll {
                            e.phase = EnrollmentPhase::Capturing;
                            e.count = None;
                            e.capture_framing = None;
                        }
                    }
                    WMsg::LegacyScanRequested => {
                        if let Some(e) = &mut self.enroll {
                            e.phase = EnrollmentPhase::LegacyScan;
                            e.last = None;
                            e.count = None;
                            e.viewfinder = None;
                            e.capture_framing = None;
                        }
                    }
                    WMsg::CaptureFraming {
                        position,
                        sampled_mono_ms,
                    } => {
                        if let Some(e) = self.enroll.as_mut().filter(|e| {
                            e.phase == EnrollmentPhase::Capturing && e.session_merge.is_none()
                        }) {
                            e.capture_framing = position
                                .filter(|position| position.in_bounds())
                                .filter(|_| {
                                    irlume_common::enrollment_monotonic_ms().is_some_and(|now| {
                                        irlume_common::enrollment_framing_is_fresh(
                                            sampled_mono_ms,
                                            now,
                                        )
                                    })
                                })
                                .map(|position| (position, sampled_mono_ms));
                        }
                    }
                    WMsg::Cue {
                        mut report,
                        sampled_at,
                    } => {
                        if let Some(e) = &mut self.enroll {
                            e.phase = EnrollmentPhase::Framing;
                            e.capture_framing = None;
                            let position = report
                                .viewfinder
                                .take()
                                .filter(|p| report.face && p.in_bounds());
                            e.last = Some((report, sampled_at));
                            e.viewfinder = Some(ViewfinderSample {
                                position,
                                sampled_at,
                            });
                            e.count = None;
                            e.stalled = None;
                        }
                    }
                    WMsg::Viewfinder {
                        position,
                        sampled_at,
                    } => {
                        if let Some(e) = self
                            .enroll
                            .as_mut()
                            .filter(|e| e.phase == EnrollmentPhase::Framing && e.count.is_some())
                        {
                            e.viewfinder = Some(ViewfinderSample {
                                position: position.filter(|p| p.in_bounds()),
                                sampled_at,
                            });
                        }
                    }
                    WMsg::Stall(err) => {
                        if let Some(e) = &mut self.enroll {
                            e.phase = EnrollmentPhase::Framing;
                            e.stalled = Some(err);
                            e.count = None;
                            e.last = None;
                            e.viewfinder = None;
                            e.capture_framing = None;
                        }
                    }
                    WMsg::Count(c) => {
                        if let Some(e) = &mut self.enroll {
                            e.count = Some(c);
                        }
                    }
                    WMsg::Captured(n, t) => {
                        let base = self.enroll.as_ref().map(|e| e.base).unwrap_or(0);
                        if let Some(e) = &mut self.enroll {
                            e.captured = n;
                            e.target = t;
                            e.phase = EnrollmentPhase::Capturing;
                            e.count = None;
                            e.viewfinder = None;
                        }
                        self.log(
                            '✓',
                            format!("{CAPTURED_SCAN_LOG_PREFIX}{}/{}", n + base, t + base),
                        );
                    }
                    WMsg::Done { ambient_lit } => {
                        self.enrollment_result = self
                            .enroll
                            .as_ref()
                            .map(|e| e.result_view("Enrollment complete"));
                        // Before the completion: the collapsed Activity strip
                        // shows the newest entry, which stays the completion
                        // or the ambient-light warning below.
                        self.log(
                            '·',
                            "If face sign-in stops working, the Overview shows why.",
                        );
                        self.log('✓', "enrollment complete");
                        let ambient_lit =
                            ambient_lit + self.enroll.as_ref().map(|e| e.ambient_base).unwrap_or(0);
                        if ambient_lit > 0 {
                            self.log(
                                '!',
                                format!(
                                    "{ambient_lit} scan(s) were lit mainly by the room, not \
                                     provably by the IR emitter; dark-room login is unverified. \
                                     Check it with the lights off: irlume identify"
                                ),
                            );
                        }
                        finished = true;
                    }
                    WMsg::Err(e) => {
                        self.enrollment_result = self
                            .enroll
                            .as_ref()
                            .map(|e| e.result_view("Enrollment failed"));
                        let e = e.strip_prefix("hardware: ").unwrap_or(&e);
                        if continuing_saved_merge {
                            self.set_error(format!("Enrollment failed: {e}. Check Faces on the original backend for the scan saved before this continuation."));
                        } else {
                            self.set_error(format!("Enrollment failed: {e}"));
                        }
                        finished = true;
                    }
                    WMsg::Unknown(e) => {
                        self.enrollment_result = self
                            .enroll
                            .as_ref()
                            .map(|e| e.result_view("Enrollment outcome unknown"));
                        if continuing_saved_merge {
                            self.set_error(format!("{e}. Check Faces on the original backend for the scan saved before this continuation."));
                        } else {
                            self.set_error(e);
                        }
                        finished = true;
                    }
                    WMsg::MergePrompt {
                        profile,
                        room,
                        added_scans,
                        ambient_lit,
                    } => {
                        // The rest of the requested scans, capped at the room
                        // the DAEMON reports for the loaded recognizer. It was
                        // computed here from the profile's total scan count,
                        // which is wrong since the limit became per-recognizer
                        // (#290): a profile holding two models' templates
                        // under-counted and the UI refused scans the daemon
                        // would have accepted.
                        //
                        // A daemon older than 0.9.0 does not report room at
                        // all. Treating that silence as zero offered no
                        // continuation scans and silently under-enrolled, the
                        // very failure #290 exists to prevent, in the window
                        // every upgrade passes through between the package
                        // swap and the daemon restart. Unknown means ask for
                        // what the user wanted and let the daemon refuse what
                        // it will; it is the authority either way.
                        let rest = target.saturating_sub(1);
                        let remaining = match room {
                            Some(room) => rest.min(room),
                            None => rest,
                        };
                        merge = Some(MergeConfirm {
                            generation,
                            profile,
                            added_scans,
                            remaining,
                            ambient_lit: ambient_lit.unwrap_or(0),
                        });
                        finished = true; // the worker has ended; the modal takes over
                    }
                }
            }
            if disconnected && !finished {
                if let Some(enrollment) = &self.enroll {
                    enrollment.stop.store(true, Ordering::Relaxed);
                    self.enrollment_result =
                        Some(enrollment.result_view("Enrollment outcome unknown"));
                }
                self.set_error("The enrollment task ended without a result. Its outcome is unknown; refreshing saved profiles before you retry.");
                finished = true;
            }
            if finished {
                self.enroll = None;
                self.enroll_merge = merge;
                self.refresh();
            }
        }
        self.expire_observations(now);
    }

    fn main_loop(&mut self, terminal: &mut ratatui::DefaultTerminal) -> std::io::Result<()> {
        while !self.quit {
            terminal.draw(|f| self.draw_window(f))?;
            if event::poll(Duration::from_millis(100))? {
                let input = event::read()?;
                // Re-read dimensions at input time: a shrink between drawing
                // and pressing Enter must not approve a hidden confirmation.
                let size = terminal.size()?;
                self.on_window_event(input, Rect::new(0, 0, size.width, size.height));
            }
            // Serve any pending single-instance handoff (navigate-only).
            self.drain_handoff();
            self.spin = (self.spin + 1) % SPIN.len();
            self.poll();
            self.refresh_due(self.now());
            // Interactive flows that need a cooked terminal: tear down, run, re-enter.
            if let Some(s) = self.suspend.take() {
                let backend_switch = matches!(s, Suspend::BackendSwitch(_));
                let _ = ratatui::crossterm::execute!(
                    std::io::stdout(),
                    ratatui::crossterm::event::DisableMouseCapture
                );
                ratatui::restore();
                // Cooked terminal here: Ctrl-C raises SIGINT to the whole
                // foreground group, and the TUI parent has the default (fatal)
                // disposition. Install a no-op HANDLER around every suspended
                // flow so the TUI survives an abort during the in-process arms
                // too (fingerprint prompt, update, doctor, login status), not
                // just the sudo_step ones. A caught signal is reset to the
                // default across exec, so a child (sudo, dnf, the prompt) still
                // gets SIGINT and is cancelled; only the parent is shielded.
                extern "C" fn noop_sigint(_: libc::c_int) {}
                // Cast through a fn pointer then a data pointer: a direct
                // fn-item-to-integer cast trips clippy::fn_to_numeric_cast_any.
                let handler =
                    noop_sigint as extern "C" fn(libc::c_int) as *const () as libc::sighandler_t;
                #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
                let old_int = unsafe { libc::signal(libc::SIGINT, handler) };
                self.run_suspended(s);
                #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
                unsafe {
                    libc::signal(libc::SIGINT, old_int);
                }
                *terminal = ratatui::init();
                if !self.mouse_select {
                    let _ = ratatui::crossterm::execute!(
                        std::io::stdout(),
                        ratatui::crossterm::event::EnableMouseCapture
                    );
                }
                terminal.clear()?;
                self.refresh_after_suspend(backend_switch);
                if backend_switch {
                    continue;
                }
                // irlumed binds its socket only after loading the ONNX models;
                // give a just-started daemon a bounded moment before judging.
                if self.resume_enroll.is_some() && !self.daemon_up {
                    for _ in 0..DAEMON_WAIT_TRIES {
                        std::thread::sleep(Duration::from_millis(DAEMON_WAIT_POLL_MS));
                        if matches!(crate::daemon_poll(&Request::Ping), Ok(Response::Pong)) {
                            self.daemon_up = true;
                            break;
                        }
                    }
                }
                self.resume_parked_enrollment();
            }
        }
        if let Some(e) = &self.enroll {
            e.stop.store(true, Ordering::Relaxed);
        }
        Ok(())
    }

    /// A parked enrollment resumes exactly once: only if the daemon now
    /// answers (the fix worked); otherwise drop it; the error banner from
    /// the failed sudo step explains what happened.
    fn resume_parked_enrollment(&mut self) {
        if let Some(r) = self.resume_enroll.take() {
            if self.daemon_up {
                if matches!(r, ResumeEnroll::New) {
                    // The name prompt binds the store the restarted daemon
                    // lists, so it opens when that profile load lands (#1450).
                    self.resume_new_enroll_on_load = Some(self.resume_enroll_generation.take());
                    self.screen = SC_PROFILES;
                    self.log('✓', "daemon is up; waiting for the face list");
                } else if self.resume_enroll_generation.take() == self.profile_generation {
                    self.screen = SC_PROFILES;
                    self.log('✓', "daemon is up; continuing enrollment");
                    match r {
                        ResumeEnroll::New => self.begin_enroll(),
                        ResumeEnroll::Add(p) => self.start_enroll(Some(p)),
                        ResumeEnroll::Named(n) => self.start_enroll_named(n),
                    }
                } else {
                    self.set_error("The face store changed while enrollment was paused. Refresh Faces and begin enrollment again.");
                }
            }
        }
    }

    /// Terminal boundary: keep hidden controls inactive until this exact size
    /// has been drawn. Internal page handlers retain their ordinary behavior.
    fn on_window_event(&mut self, input: Event, area: Rect) {
        // Any user input cancels a pending launch deep link: from here on,
        // the user owns the navigation.
        self.launch_destination = None;
        use ratatui::crossterm::event::{KeyModifiers, MouseButton, MouseEventKind};
        if !window_fits(area) || self.window_area.get() != Some(area) {
            self.click_targets.borrow_mut().clear();
            if let Event::Key(key) = input {
                if key.kind == KeyEventKind::Press && !key.modifiers.contains(KeyModifiers::CONTROL)
                {
                    match key.code {
                        KeyCode::Char('q') => {
                            if let Some(enrollment) = &self.enroll {
                                enrollment.stop.store(true, Ordering::Relaxed);
                            }
                            self.quit = true;
                        }
                        KeyCode::Esc => {
                            if let Some(enrollment) = &self.enroll {
                                enrollment.stop.store(true, Ordering::Relaxed);
                            }
                        }
                        _ => {}
                    }
                }
            }
            return;
        }
        match input {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                // Ctrl-C must not alias to the page's ordinary c action.
                if !(key.modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(key.code, KeyCode::Char(_)))
                {
                    self.on_key(key.code);
                }
            }
            Event::Mouse(mouse) => match mouse.kind {
                MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => self.on_scroll(
                    mouse.column,
                    mouse.row,
                    area,
                    if mouse.kind == MouseEventKind::ScrollUp {
                        -1
                    } else {
                        1
                    },
                ),
                MouseEventKind::Down(MouseButton::Left) => {
                    self.on_click(mouse.column, mouse.row, area);
                }
                _ => {}
            },
            _ => {}
        }
    }

    /// Flip mouse capture so the terminal's native selection (highlight +
    /// copy) works while released. State survives suspend/resume.
    fn toggle_mouse(&mut self) {
        self.mouse_select = !self.mouse_select;
        let mut out = std::io::stdout();
        if self.mouse_select {
            let _ =
                ratatui::crossterm::execute!(out, ratatui::crossterm::event::DisableMouseCapture);
            self.log(
                '·',
                "mouse released: highlight + copy with your terminal as usual; [M] restores wheel scroll",
            );
        } else {
            let _ =
                ratatui::crossterm::execute!(out, ratatui::crossterm::event::EnableMouseCapture);
            self.log('·', "mouse captured: the wheel scrolls the TUI again");
        }
    }

    /// Absolute path to the running binary, for re-invoking ourselves as root
    /// instead of whatever `irlume` PATH resolves to (a running TUI must not
    /// shell out to a different, older installed build for its privileged half).
    /// Falls back to the PATH name `irlume` when the path can't be resolved, or
    /// when an in-session `update` replaced the binary and `/proc/self/exe` now
    /// points at the unlinked inode (a "(deleted)" path that would fail to exec).
    fn self_exe() -> String {
        std::env::current_exe()
            .ok()
            .filter(|p| p.exists())
            .and_then(|p| p.to_str().map(String::from))
            .filter(|s| !s.ends_with(" (deleted)"))
            .unwrap_or_else(|| "irlume".to_string())
    }

    /// The command a privileged step runs: `sudo <args>` normally, but `<args>`
    /// alone when the TUI is ALREADY root.
    ///
    /// A second `sudo` from a root process resets `SUDO_USER` to `root`, because
    /// root is then the invoking user. Every per-user command resolves its target
    /// from `SUDO_USER` (see `user_arg`), so nested privilege elevation silently
    /// retargets every per-user step (enrol, keyring).
    ///
    /// Running the command directly when root keeps the OUTER sudo's
    /// `SUDO_USER`, which names the person who started the TUI.
    fn privileged_cmd(args: &[&str], already_root: bool) -> std::process::Command {
        if already_root {
            let mut cmd = std::process::Command::new(args[0]);
            cmd.args(&args[1..]);
            cmd
        } else {
            let mut cmd = std::process::Command::new("sudo");
            cmd.args(args);
            cmd
        }
    }

    /// Run a privileged command and report its exit outcome. Failure does not
    /// prove rollback: a command can change state before exiting unsuccessfully.
    /// Suspend-return refreshes diagnostics; refresh the app cache here too.
    fn sudo_step(&mut self, what: &str, args: &[&str]) {
        // SAFETY: geteuid() reads the caller's own credentials and cannot fail.
        let already_root = unsafe { libc::geteuid() } == 0;
        self.sudo_step_as(what, args, already_root);
    }

    fn sudo_step_as(&mut self, what: &str, args: &[&str], already_root: bool) {
        let status = self.run_sudo_command(what, args, already_root);
        if status.is_ok() {
            // A child can change app policy before failing. Refresh after any
            // exit, since the exit status alone says nothing about rollback.
            self.preferences = None;
            self.light_load = None; // discard observations begun before the mutation
            self.refresh_heavy();
        }
        match status {
            Ok(st) if st.success() => {
                self.log('✓', format!("{what}: done"));
            }
            Ok(st) => {
                // Without confirmed success, do not automatically continue a
                // parked enrollment, even if the daemon may have started.
                self.resume_enroll = None;
                self.set_error(format!(
                    "{what}: command did not complete ({st}); some changes may already be applied; \
                     review its output and current status before retrying"
                ));
            }
            Err(e) => {
                self.resume_enroll = None;
                self.set_error(format!("{what}: could not start command: {e}"));
            }
        }
    }

    fn run_sudo_command(
        &self,
        what: &str,
        args: &[&str],
        already_root: bool,
    ) -> std::io::Result<std::process::ExitStatus> {
        // Invoke OUR OWN binary as root, not whatever `irlume` PATH resolves
        // to. Resolve the first "irlume" arg to the current exe; leave
        // non-irlume commands (systemd-pcrlock, sh -c) as is.
        let self_exe = Self::self_exe();
        let resolved: Vec<String> = args
            .iter()
            .enumerate()
            .map(|(i, &a)| match (i, a) {
                (0, "irlume") => self_exe.clone(),
                _ => a.to_string(),
            })
            .collect();
        let args: Vec<&str> = resolved.iter().map(String::as_str).collect();
        eprintln!(
            "\n{what}; running: {}{}…",
            if already_root { "" } else { "sudo " },
            args.join(" ")
        );
        // In the cooked terminal, Ctrl-C goes to the whole foreground group:
        // a user aborting the CHILD (a sudo prompt, the models license flow)
        // must not also kill the TUI. Ignore SIGINT here while the child runs;
        // the child gets the default disposition back pre-exec so Ctrl-C still
        // cancels IT. (Found live: Ctrl-C in the license prompt took the whole
        // TUI down.)
        use std::os::unix::process::CommandExt;
        let mut cmd = Self::privileged_cmd(&args, already_root);
        #[cfg(test)]
        if let Some(mock) = &self.mock_sudo_status {
            return mock(&cmd);
        }
        // SAFETY: signal() is async-signal-safe; this runs in the forked child
        // just before exec.
        unsafe {
            cmd.pre_exec(|| {
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                Ok(())
            });
        }
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        let old_int = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
        let status = cmd.status();
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        unsafe {
            libc::signal(libc::SIGINT, old_int)
        };
        status
    }

    fn refresh_after_suspend(&mut self, backend_switch: bool) {
        if self.screen == SC_SETTINGS {
            // Nothing polled while the terminal was handed over, so the tier
            // drawn, or a read still running, can be minutes old: supersede
            // it and read again, as entering the page does.
            let now = self.now();
            self.backend.tier_load = None;
            self.backend.refresh_tier(now, true);
        }
        if backend_switch {
            // The command may have left the daemon stopped. Refresh only
            // passive status, and supersede reads from before terminal return.
            let now = self.now();
            let had_load = self.backend.load.is_some();
            self.backend.refresh(now, true);
            if had_load {
                // If the old worker has already finished, replace it now;
                // otherwise the normal poll replaces it when it finishes.
                self.backend.poll(now);
            }
        } else {
            self.refresh();
        }
    }

    /// Run an interactive sub-flow outside the alt-screen via the CLI handlers
    /// (no-echo passphrase / fprintd prompts), then wait for the user to return.
    /// The arms that call a CLI handler returning `ExitCode` drop it
    /// (`let _ =`): the handler prints its result, failures included, above
    /// the Enter prompt below, and the TUI refreshes on return.
    fn run_suspended(&mut self, s: Suspend) {
        self.run_suspended_action(s);
        eprint!("\nPress Enter to return to the TUI… ");
        let _ = std::io::Write::flush(&mut std::io::stderr());
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }

    fn run_suspended_action(&mut self, s: Suspend) {
        let none: [String; 0] = [];
        // The account this TUI is managing, for the steps that act on ONE user.
        // `irlume tui --user bob` shows bob everywhere and sends bob in every
        // daemon request, but a step that shells out re-resolves its own subject
        // from SUDO_USER/$USER, which names whoever launched the TUI: an admin
        // managing bob could otherwise change their own enrolled fingerprints.
        // Built here so every per-user arm passes the same target.
        let for_user: [String; 2] = ["--user".to_string(), self.user.clone()];
        // A local copy for the shell-out slices: `sudo_step` takes `&mut self`,
        // so they cannot hold a borrow of `self.user` across the call.
        let target = self.user.clone();
        match s {
            Suspend::TraceRecord => self.sudo_step(
                "record a 60-second diagnostic trace",
                &["irlume", "trace", "record", "--duration", "60s"],
            ),
            Suspend::MoreAction(invocation) => {
                let args = invocation.args(&self.user);
                if invocation.action.args == ["auth", "test", "--events=jsonl"] {
                    println!("Look at the camera for the authentication test.");
                    match actions::auth_test_feedback(
                        std::process::Command::new(Self::self_exe())
                            .args(&args)
                            .output(),
                    ) {
                        Ok(true) => self.log('✓', "Face authentication succeeded."),
                        Ok(false) => self.set_error(
                            "Face authentication did not succeed. You can retry the test.",
                        ),
                        Err(message) => self.set_error(message),
                    }
                } else if invocation.action.root {
                    let mut command = vec!["irlume"];
                    command.extend(args.iter().map(String::as_str));
                    self.sudo_step(invocation.action.label, &command);
                } else {
                    // Exec our current build, with literal argument values. A
                    // child gets normal Ctrl-C behavior while the TUI survives.
                    let result = std::process::Command::new(Self::self_exe())
                        .args(&args)
                        .status();
                    match result {
                        Ok(status) if status.success() => self.log(
                            '✓',
                            format!(
                                "{}: command completed; see the result above",
                                invocation.action.label
                            ),
                        ),
                        Ok(status) => self.set_error(format!(
                            "{}: command failed or was cancelled ({status}); review its output",
                            invocation.action.label
                        )),
                        Err(error) => self.set_error(format!(
                            "{}: could not start: {error}",
                            invocation.action.label
                        )),
                    }
                }
            }
            Suspend::FingerprintAdd => {
                let _ = crate::fingerprint::run(Some("add"), &for_user);
            }
            Suspend::LoginStatus => {
                let _ = crate::pamwire::run(Some("status"), &none);
            }
            // Wire the login stack for the current method+tier (adds the keyring
            // line where the DM needs it). Idempotent; runs as root.
            Suspend::LoginEnable => self.sudo_step(
                "wire the login stack",
                &["irlume", "login", "enable", "--apply"],
            ),
            Suspend::SetCameras(rgb, ir, expected) => {
                let guard =
                    serde_json::to_string(&expected).expect("camera selection is serializable");
                self.sudo_step(
                    "switch the same connected camera pair",
                    &[
                        "irlume",
                        "set-cameras",
                        &rgb,
                        &ir,
                        "--expected-camera",
                        &guard,
                    ],
                );
            }
            Suspend::IrSetup => self.sudo_step("enable the IR emitter", &["irlume", "ir-setup"]),
            Suspend::CameraTune => self.sudo_step(
                "measure simultaneous RGB+IR capture",
                &["irlume", "camera-tune"],
            ),
            Suspend::BitwardenSetup => self.sudo_step(
                "install Bitwarden's polkit action",
                &["irlume", "bitwarden", "setup", "--apply"],
            ),
            Suspend::LoginEnableSudo => self.sudo_step(
                "wire face-sudo (opt-in)",
                &["irlume", "login", "enable", "--with-sudo", "--apply"],
            ),
            Suspend::LoginEnablePolkit => self.sudo_step(
                "wire app prompts / polkit (opt-in)",
                &["irlume", "login", "enable", "--with-polkit", "--apply"],
            ),
            Suspend::LoginDisable => self.sudo_step(
                "un-wire face auth from PAM",
                &["irlume", "login", "disable", "--apply"],
            ),
            Suspend::LoginReconcile => self.sudo_step(
                "re-apply the login wiring",
                &["irlume", "login", "reconcile"],
            ),
            Suspend::LogsDebug(on) => self.sudo_step(
                if on {
                    "turn daemon debug logging ON"
                } else {
                    "turn daemon debug logging OFF"
                },
                &["irlume", "logs", "debug", if on { "on" } else { "off" }],
            ),
            Suspend::FingerprintVerify => {
                let _ = crate::fingerprint::run(Some("verify"), &for_user);
            }
            Suspend::FingerprintEnable => self.sudo_step(
                "enable fingerprint login",
                &["irlume", "fingerprint", "enable", "--user", &target],
            ),
            Suspend::FingerprintDisable => self.sudo_step(
                "disable fingerprint for login",
                &["irlume", "fingerprint", "disable", "--user", &target],
            ),
            Suspend::FingerprintReset => self.sudo_step(
                "delete ALL enrolled fingerprints",
                &["irlume", "fingerprint", "reset", "--user", &target],
            ),
            Suspend::Update => {
                let _ = crate::commands::update(&none);
            }
            Suspend::Diag => {
                let _ = crate::commands::diag(&["--user".to_string(), self.user.clone()]);
            }
            Suspend::Doctor => {
                // The TUI already knows its target account; pass it so doctor
                // reports on the same user the rest of the screen does.
                let _ = crate::doctor(&["--user".to_string(), self.user.clone()]);
            }
            Suspend::DoctorAsRoot => self.sudo_step(
                "run the full diagnostics as administrator",
                &["irlume", "doctor", "--user", &target],
            ),
            Suspend::SupportReport => match crate::support_report::create_read_only_default() {
                Ok((path, who)) => {
                    // Print on the SUSPENDED terminal too: the report lands in
                    // the TUI's working directory, and a success line buried in
                    // the Activity log read as "nothing happened" (user report
                    // 2026-08-23: "[s] seems to not work"). Absolute path so
                    // the file is findable from wherever the TUI was launched,
                    // with the running account's home shown as `~`.
                    let absolute = std::fs::canonicalize(&path).unwrap_or(path);
                    let (printed, logged) = support_report_created(
                        &absolute,
                        &crate::where_to_report::display_homes(),
                        who,
                    );
                    print!("{printed}");
                    self.log('✓', logged);
                }
                Err(error) => {
                    println!("Support report FAILED: {error}");
                    self.set_error(format!("support report: {error}"));
                }
            },
            Suspend::PcrlockMakePolicy => self.sudo_step(
                "refresh the pcrlock policy (re-predict the boot measurements)",
                &["systemd-pcrlock", "make-policy"],
            ),
            Suspend::FaceSensorPolicy(ir_only) => self.sudo_step(
                if ir_only {
                    "enable experimental IR-only"
                } else {
                    "restore dual-camera authentication"
                },
                if ir_only {
                    &["irlume", "auth", "sensor", "ir-only", "--yes"]
                } else {
                    &["irlume", "auth", "sensor", "dual"]
                },
            ),
            Suspend::BackendSwitch(target) => {
                let status = self.run_sudo_command(
                    "change the machine-wide inference backend",
                    &actions::backend_set_args(target),
                    crate::is_root(),
                );
                match status {
                    Ok(status) if status.success() => {
                        self.log('✓', "Backend command finished; checking current status.");
                    }
                    Ok(status) => self.set_error(format!(
                        "Backend command did not complete ({status}). The selection may have changed. Review its output and current status before retrying. If approval failed, ask an administrator to use the matching CLI."
                    )),
                    Err(error) => self.set_error(format!(
                        "Could not start the backend command: {error}. {}",
                        BackendPreferences::ADMIN_HELP
                    )),
                }
            }
            Suspend::PrivilegedConsent(required) => self.sudo_step(
                if required {
                    "require confirmation for privileged face authentication"
                } else {
                    "enable hands-free privileged face authentication"
                },
                if required {
                    &["irlume", "auth", "consent", "required"]
                } else {
                    &["irlume", "auth", "consent", "hands-free", "--yes"]
                },
            ),
            Suspend::Biopolicy(on) => self.sudo_step(
                if on {
                    "enable the biopolicy gate"
                } else {
                    "disable the biopolicy gate"
                },
                &["irlume", "biopolicy", if on { "on" } else { "off" }],
            ),
            Suspend::SelfTestLiveness => self.sudo_step(
                "run the IR liveness self-test",
                &["irlume", "selftest", "liveness"],
            ),
            Suspend::Logs => self.sudo_step("show the face-auth journal", &["irlume", "logs"]),
            // The TUI already double-confirmed, so pass --yes; the CLI still
            // does the teardown (un-wire PAM, stop daemon, wipe data) as root
            // and prints the package-removal command.
            Suspend::Uninstall => {
                self.sudo_step("uninstall irlume", &["irlume", "uninstall", "--yes"]);
                self.quit = true; // irlume is being removed; leave the TUI after
            }
            // enable + restart: `enable` makes the unit survive reboots (fresh
            // installs ship disabled under distro preset policy) and `restart`
            // also revives an enabled-but-wedged daemon; either alone misses a case.
            Suspend::RestartDaemon => self.sudo_step(
                "enable + start irlumed",
                &[
                    "sh",
                    "-c",
                    "systemctl enable irlumed; systemctl restart irlumed",
                ],
            ),
            // Restarting may clear a claim error, but also interrupts active
            // fingerprint sessions. The confirmation explains that effect.
            Suspend::RestartFprintd => self.sudo_step(
                "restart fprintd (interrupt fingerprint sessions)",
                &[
                    "sh",
                    "-c",
                    "systemctl restart fprintd 2>/dev/null || pkill fprintd",
                ],
            ),
            // `selinux load` does the whole job: semodule -i, try-restart, and
            // the restorecon that actually settles the label. The old command
            // here appended its own `systemctl restart irlumed`, which under
            // socket activation relabels nothing (systemd owns the socket file
            // and a service restart never recreates it), so the step reported
            // done while the row stayed red.
            Suspend::SelinuxLoad => {
                // sudo_step resolves the leading "irlume" to the running
                // binary, so the rpm-path .pp lookup this build ships is the
                // one that runs, not an older PATH `irlume`.
                self.sudo_step(
                    "load the SELinux module + relabel the socket",
                    &["irlume", "selinux", "load"],
                );
            }
        }
    }

    /// Jump to the Welcome/Overview hub. Shared by 'h' and by Esc-with-
    /// nothing-to-close, so the reflexive "back out" key lands somewhere
    /// predictable instead of exiting the app.
    fn go_home(&mut self) {
        if self.visible.contains(&SC_WELCOME) && self.screen != SC_WELCOME {
            self.enter_screen(SC_WELCOME);
        }
    }

    fn on_key(&mut self, code: KeyCode) {
        // A key between two clicks ends a double click.
        self.repair_click = None;
        if matches!(code, KeyCode::Enter | KeyCode::Esc)
            && self.enrollment_result_is_exposed()
            && self.enrollment_result.take().is_some()
        {
            return;
        }
        // A long dialog owns its reading keys. They never dismiss/approve the
        // dialog or scroll the Activity behind it. Text-entry keeps its keys.
        if self.input.is_none() && self.dialog_open() {
            let (bounds, max) = self.dialog_view.get();
            let step = match code {
                KeyCode::Up => Some(-1),
                KeyCode::Down => Some(1),
                KeyCode::PageUp => Some(-i32::from(bounds.height.saturating_sub(4).max(1))),
                KeyCode::PageDown => Some(i32::from(bounds.height.saturating_sub(4).max(1))),
                _ => None,
            };
            if let Some(step) = step.filter(|_| max > 0 || self.error.is_none()) {
                self.dialog_scroll.set(
                    (i32::from(self.dialog_scroll.get()) + step).clamp(0, i32::from(max)) as u16,
                );
                return;
            }
        }
        if let Some(selected) = self.sections.filter(|_| self.error.is_none()) {
            match code {
                KeyCode::Esc | KeyCode::F(3) => self.sections = None,
                KeyCode::Up => self.sections = Some(selected.saturating_sub(1)),
                KeyCode::Down => {
                    self.sections = Some((selected + 1).min(self.visible.len().saturating_sub(1)))
                }
                KeyCode::Enter | KeyCode::Char(' ') => {
                    self.sections = None;
                    if let Some(&screen) = self.visible.get(selected) {
                        self.enter_screen(screen);
                    }
                }
                _ => {}
            }
            return;
        }
        self.dialog_scroll.set(0);
        // Reading keys were handled above. Every other key dismisses an error
        // before it can reach background controls or Activity.
        if self.error.is_some() {
            self.error = None;
            return;
        }
        if self.live_overlay_visible() {
            if matches!(code, KeyCode::Esc | KeyCode::F(4)) {
                self.show_live = false;
            }
            return;
        }
        if code == KeyCode::F(4)
            && !self.dialog_open()
            && self.sections.is_none()
            && self.more_actions.is_none()
        {
            self.show_live = true;
            return;
        }
        if self.activity_history_open && !self.dialog_open() {
            match code {
                KeyCode::Esc | KeyCode::Char('L') => self.activity_history_open = false,
                key => self.activity.scroll(key),
            }
            return;
        }
        if let Some((query, selected)) = self.more_actions.as_mut() {
            match code {
                KeyCode::Esc | KeyCode::F(2) => self.more_actions = None,
                KeyCode::Char(c) if !c.is_control() && query.len() < 128 => {
                    query.push(c);
                    *selected = 0;
                }
                KeyCode::Backspace => {
                    query.pop();
                    *selected = 0;
                }
                KeyCode::Up => *selected = selected.saturating_sub(1),
                KeyCode::Down => {
                    *selected =
                        (*selected + 1).min(actions::matching(query).len().saturating_sub(1));
                }
                KeyCode::Enter => {
                    if let Some(action) = actions::matching(query).get(*selected).copied() {
                        self.more_actions = None;
                        self.prepare_action(actions::Invocation {
                            action,
                            values: Vec::new(),
                        });
                    }
                }
                _ => {}
            }
            return;
        }
        // Explicit page focus owns page reading. Without it, keep Activity's
        // established PgUp/PgDn contract, including during a running operation.
        if self.focused_action().is_some()
            && !self.dialog_open()
            && self.op.is_none()
            && self.enroll.is_none()
        {
            let (screen, bounds, scroll, max) = self.page_view.get();
            if screen == self.screen && bounds.height > 0 {
                let next = match code {
                    KeyCode::PageUp => Some(scroll.saturating_sub(bounds.height)),
                    KeyCode::PageDown => Some(scroll.saturating_add(bounds.height).min(max)),
                    _ => None,
                };
                if let Some(next) = next {
                    self.page_view.set((screen, bounds, next, max));
                    self.action_reveal.set(false);
                    return;
                }
            }
        }
        // Activity history scroll works in every state except text entry:
        // mid-enroll and mid-op, when lines stream fastest, is exactly when
        // the user wants to read back. Handled before the state gates below
        // so those can't swallow it.
        if self.input.is_none() {
            match code {
                KeyCode::Char('L') if !self.dialog_open() => {
                    self.activity_history_open = true;
                    self.activity.follow();
                    return;
                }
                KeyCode::Char('A') => {
                    self.activity_open = !self.activity_open;
                    if !self.activity_open {
                        self.act_scroll = 0;
                    }
                    return;
                }
                KeyCode::PageUp => {
                    self.activity_open = true;
                    self.act_scroll = (self.act_scroll + 3).min(self.act_max());
                    return;
                }
                KeyCode::PageDown => {
                    self.act_scroll = self.act_scroll.saturating_sub(3);
                    return;
                }
                _ => {}
            }
        }
        if self
            .enroll
            .as_ref()
            .is_some_and(|e| e.session_merge.is_some())
        {
            match code {
                KeyCode::Char('y') => {
                    if let Some(e) = &mut self.enroll {
                        if let Some(prompt) = e.session_merge.take() {
                            let _ = prompt.answer.send(true);
                        }
                    }
                }
                KeyCode::Char('n') | KeyCode::Esc => {
                    if let Some(e) = self.enroll.take() {
                        self.enrollment_result = Some(e.result_view("Cancellation requested"));
                        if let Some(prompt) = e.session_merge {
                            let _ = prompt.answer.send(false);
                        }
                        e.stop.store(true, Ordering::Relaxed);
                    }
                    self.log(
                        '·',
                        "enrollment cancellation requested; refreshing saved profiles",
                    );
                    self.refresh_profiles();
                }
                _ => {}
            }
            return;
        }
        // Guided enroll: only Esc (cancel).
        if let Some(e) = &self.enroll {
            if matches!(code, KeyCode::Esc) {
                e.stop.store(true, Ordering::Relaxed);
                self.enrollment_result = Some(e.result_view("Cancellation requested"));
                self.enroll = None;
                self.log(
                    '·',
                    "enrollment cancellation requested; refreshing saved profiles",
                );
                // The daemon may already hold what the cancelled run created:
                // scan 1 creates the profile before any of the later scans, so
                // stopping after it leaves a real profile the cached list has
                // never seen. Without this the screen shows no profile at all,
                // and the user's reasonable next move is to enroll again on top
                // of it. Async, so the cancel stays instant.
                self.refresh_profiles();
            }
            return;
        }
        if self.op.is_some() {
            // An op (Identify / IR self-test) otherwise eats every key until the
            // worker returns, up to the 120s daemon budget. Keep a quit escape
            // hatch so a stalled probe can never trap the user; the worker result
            // is harmlessly dropped when we exit.
            // q remains the one escape hatch (ADR-0030 §1.2: Esc never
            // quits); Esc says so instead of ending the session.
            if code == KeyCode::Char('q') {
                self.quit = true;
            } else if code == KeyCode::Esc {
                self.log('·', "a task is running; q quits, other keys wait for it");
            }
            return;
        }
        if let Some((_, buf, pending)) = self.input.as_mut() {
            match code {
                KeyCode::Esc => {
                    // Wipe a half-typed password/passphrase on cancel.
                    if pending.masked() {
                        use zeroize::Zeroize;
                        buf.zeroize();
                    }
                    self.input = None;
                }
                KeyCode::Enter => self.submit_input(),
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char(c) => buf.push(c),
                _ => {}
            }
            return;
        }
        // Generic confirm (delete scan/profile, recovery-forget, keyring-forget):
        // [y] confirms, [n]/Esc cancels, any other key is ignored so a stray
        // keypress can't confirm OR cancel a destructive action.
        if self.confirm.is_some() {
            match code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    let (_, _, act) = self.confirm.take().unwrap();
                    if matches!(&act, ConfirmAct::Sus(Suspend::SetCameras(..)))
                        && !self
                            .camera_confirmation
                            .as_ref()
                            .is_some_and(|choice| self.camera_choice_current(choice))
                    {
                        self.camera_confirmation = None;
                        self.set_error("Current camera connection could not be confirmed. Select the camera again.");
                        return;
                    }
                    self.camera_confirmation = None;
                    match act {
                        // Async so the UI keeps animating; poll() logs the
                        // result (✓/error banner) and refreshes. map_confirm
                        // handles the Ok acks and PasswordForgotten.
                        // Its replies name the group by id, which never shows.
                        ConfirmAct::Daemon(req) => {
                            let group = match &req {
                                Request::RemoveCameraGroup { group, .. }
                                | Request::BackendProfileMutation {
                                    mutation:
                                        irlume_common::BackendProfileMutation::RemoveCameraGroup {
                                            group,
                                            ..
                                        },
                                    ..
                                } => Some(group.clone()),
                                _ => None,
                            };
                            if let Some(group) = group {
                                self.start_async_observed(
                                    "Remove Added Camera",
                                    OpTag::Generic,
                                    req,
                                    move |resp| map_camera_removed(resp, &group),
                                );
                            } else {
                                self.start_async_observed(
                                    "(confirmed)",
                                    OpTag::Generic,
                                    req,
                                    map_confirm,
                                );
                            }
                        }
                        // Root op: leave the alt-screen and run it under sudo.
                        ConfirmAct::Sus(Suspend::BackendSwitch(target))
                            if self.backend.target(self.now()) != Ok(target) =>
                        {
                            self.log('·', "Backend status changed or expired. Check it before confirming again.");
                        }
                        ConfirmAct::Sus(s) => self.suspend = Some(s),
                        ConfirmAct::CameraQualification => self.refresh_qualification(),
                    }
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.confirm = None;
                    self.camera_confirmation = None;
                    self.resume_enroll = None;
                }
                _ => {} // ignore stray keys
            }
            return;
        }
        // Merge confirm: scan 1 of a "new profile" enroll matched an existing
        // identity. [y] adds the rest of the scans to that profile, [n]/Esc
        // cancels (removing the one merged scan). Any other key is ignored so a
        // stray keypress can't silently cancel the enroll.
        if self.enroll_merge.is_some() {
            match code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    let mc = self.enroll_merge.take().unwrap();
                    self.confirm_enroll_merge(mc);
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    let mc = self.enroll_merge.take().unwrap();
                    self.cancel_enroll_merge(mc);
                }
                _ => {} // ignore stray keys; the modal stays up
            }
            return;
        }
        if self.show_help {
            // Any of the closers dismisses; other keys are ignored so the
            // overlay can't trigger actions the user can't see.
            if matches!(code, KeyCode::Char('?') | KeyCode::Esc | KeyCode::Char('q')) {
                self.show_help = false;
            }
            return;
        }
        match code {
            // 'q' is the ONLY global quit. Esc deliberately does not quit:
            // users press it reflexively to "back out", and at 0.11.0rc1 it
            // silently exited the whole TUI (verified on two hosts). Esc with
            // nothing to close lands on Overview instead — a harmless "back".
            KeyCode::Char('q') => self.quit = true,
            // The Cameras details panel is "something open": Esc closes it
            // instead of going home (ADR-0029).
            KeyCode::Esc if self.screen == SC_CAMERAS && self.cam_details => {
                self.cam_details = false;
            }
            // An open Diagnostics check is "something open" too.
            KeyCode::Esc
                if self.screen == SC_REPAIR && self.repair_expanded && !self.repair.is_empty() =>
            {
                self.repair_expanded = false;
                self.repair_reveal.set(true);
            }
            KeyCode::Esc => self.go_home(),
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::F(2) => self.more_actions = Some((String::new(), 0)),
            KeyCode::F(3) => {
                self.sections = Some(
                    self.visible
                        .iter()
                        .position(|&s| s == self.screen)
                        .unwrap_or(0),
                );
            }
            KeyCode::F(6) => {
                self.action_focus = if self.focused_action().is_some() {
                    None
                } else {
                    self.focus_actions()
                        .first()
                        .map(|&(key, _)| (self.screen, key))
                };
                self.action_reveal.set(true);
            }
            // Home: jump back to the Welcome hub from any tab, so the "at a
            // glance" summary is one key away instead of a Tab walk. (Home the
            // KEY is taken by activity scroll; 'h' for home is unused globally.)
            KeyCode::Char('h') if self.visible.contains(&SC_WELCOME) => self.go_home(),
            // Release/recapture the mouse: captured, the wheel scrolls the TUI
            // but the terminal cannot select text; released, highlight-to-copy
            // works. A toggle because both are legitimate wants.
            KeyCode::Char('M') => self.toggle_mouse(),
            // Advanced view: also show the diagnostic/tuning tabs.
            KeyCode::Char('v') => {
                self.advanced = !self.advanced;
                self.recompute_visible();
                self.log(
                    '·',
                    if self.advanced {
                        "technical tools shown ([v] to simplify)"
                    } else {
                        "technical tools hidden ([v] to show)"
                    },
                );
            }
            KeyCode::Tab | KeyCode::Right => self.step(1),
            KeyCode::BackTab | KeyCode::Left => self.step(-1),
            // ADR-0030 §1.3: digits jump to sections by a fixed table, so a
            // digit means the same thing whatever the sidebar shows; a
            // section this machine hides is named, not silently ignored.
            KeyCode::Char(digit @ '1'..='9') => {
                let target = match digit {
                    '1' => SC_WELCOME,
                    '2' => SC_PROFILES,
                    '3' => SC_KEYRING,
                    '4' => SC_RECOVERY,
                    '5' => SC_PAM,
                    '6' => SC_REPAIR,
                    '7' => SC_CAMERAS,
                    '8' => SC_SETTINGS,
                    _ => SC_FINGERPRINT,
                };
                if self.visible.contains(&target) {
                    self.enter_screen(target);
                } else {
                    let reason = self.hidden_section_reason(target);
                    self.log('·', format!("{} is hidden: {reason}", SCREENS[target]));
                }
            }
            KeyCode::Char('g') => self.move_sel_to_end(false),
            KeyCode::Char('G') => self.move_sel_to_end(true),
            KeyCode::Up | KeyCode::Char('k') if self.focused_action().is_some() => {
                self.move_action_focus(-1)
            }
            KeyCode::Down | KeyCode::Char('j') if self.focused_action().is_some() => {
                self.move_action_focus(1)
            }
            KeyCode::Enter | KeyCode::Char(' ') if self.focused_action().is_some() => {
                if let Some((key, _)) = self
                    .focused_action()
                    .and_then(|(k, d)| footer_keycode(k).map(|k| (k, d)))
                {
                    // Replay the established handler without interpreting a
                    // focused Enter (e.g. Use camera) recursively as activation.
                    let focus = self.action_focus.take();
                    self.on_key(key);
                    self.action_focus = focus;
                }
            }
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
            // Activity jump-to-oldest/newest (PgUp/PgDn are handled at the top
            // of on_key so they also work mid-op and mid-enroll).
            KeyCode::Home => self.act_scroll = self.act_max(),
            KeyCode::End => self.act_scroll = 0,
            _ => {
                self.on_action(code);
                if self.input.is_some() {
                    self.input_profile_generation = self.profile_generation;
                }
                if let (Some(generation), Some((_, _, ConfirmAct::Daemon(req)))) =
                    (self.profile_generation, self.confirm.as_mut())
                {
                    *req = req.clone().bind_profile_generation(generation);
                }
            }
        }
    }

    fn act_max(&self) -> usize {
        self.activity.len().saturating_sub(ACT_H)
    }

    fn focused_action(&self) -> Option<(&'static str, &'static str)> {
        self.action_focus
            .filter(|(screen, _)| *screen == self.screen)
            .and_then(|(_, focused)| {
                self.focus_actions()
                    .into_iter()
                    .find(|&(key, _)| key == focused)
            })
    }

    /// The actions F6 walks, in the page's reading order: the remedy row
    /// under unknown facts while the page draws it (ADR-0030 §1.6), then
    /// the page's own actions. The remedies' keys are global (`r`, `6`),
    /// which the [?] overlay's global list names, so `screen_actions`, and
    /// with it the unfocused bottom bar and the overlay's page list, keep
    /// to the page's own actions.
    fn focus_actions(&self) -> Vec<(&'static str, &'static str)> {
        if self.is_first_run() {
            return vec![("e", "Scan my face")];
        }
        self.unanswered_remedy()
            .iter()
            .map(|&(key, _, name)| (key, name))
            .chain(self.screen_actions().iter().copied())
            .collect()
    }

    /// Steps the focus one action along the walk, stopping at either end.
    /// The focus names its action by key, so a remedy row that appears or
    /// leaves above it never moves it onto a different action.
    fn move_action_focus(&mut self, direction: i32) {
        let actions = self.focus_actions();
        let position = self
            .focused_action()
            .and_then(|(focused, _)| actions.iter().position(|&(key, _)| key == focused));
        if let Some(index) = position {
            let index = if direction < 0 {
                index.saturating_sub(1)
            } else {
                index.saturating_add(1).min(actions.len().saturating_sub(1))
            };
            self.action_focus = actions.get(index).map(|&(key, _)| (self.screen, key));
        }
        self.action_reveal.set(true);
    }

    /// Step `d` tabs through the VISIBLE (hardware-applicable) screens, wrapping.
    /// Repair/Fingerprint pull their heavier probes immediately so the tab is
    /// fresh on open (the slow timer only refreshes them every ~10s).
    fn step(&mut self, d: i32) {
        if self.visible.is_empty() {
            return;
        }
        let n = self.visible.len() as i32;
        let pos = self
            .visible
            .iter()
            .position(|&s| s == self.screen)
            .unwrap_or(0) as i32;
        let new_pos = (((pos + d) % n + n) % n) as usize;
        self.enter_screen(self.visible[new_pos]);
    }

    /// Land on a screen, from Tab/arrows OR a sidebar click, and run the same
    /// per-screen refresh the step-walk did.
    fn enter_screen(&mut self, screen: usize) {
        self.enrollment_result = None;
        self.screen = screen;
        self.sel = 0;
        // Fast diagnostics on entering Repair/Fingerprint (no slow profile
        // poll, so the switch is instant); a fresh profile poll only when
        // landing on Profiles, where an external `irlume enroll` should show.
        // Repair too, not just Cameras. Its camera verdicts read the same
        // listing, and Cameras is hidden unless advanced view is on, so on a
        // default session the list was always empty and the "a privacy switch is
        // ON" warning could never fire: the one hardware state that silently
        // stops face auth was unreportable on the screen built to find it.
        if self.screen == SC_CAMERAS || self.screen == SC_REPAIR {
            self.refresh_camera_listing();
        }
        if self.screen == SC_REPAIR || self.screen == SC_FINGERPRINT {
            self.refresh_diagnostics();
        } else if self.screen == SC_PROFILES {
            self.refresh_profiles();
        }
        if self.screen == SC_REPAIR || self.screen == SC_KEYRING {
            self.refresh_keyring_diagnostic();
        }
        if self.screen == SC_WELCOME {
            self.refresh_attempts();
        }
        if self.screen == SC_SETTINGS {
            let now = self.now();
            self.backend.refresh(now, true);
            self.backend.refresh_tier(now, true);
        }
        if self.screen == SC_REPAIR {
            self.repair_reveal.set(true);
        }
    }

    /// Serves pending handoff connections from the single-instance guard's
    /// listener. One message per connection, navigate-only vocabulary,
    /// same-uid peers only.
    fn drain_handoff(&mut self) {
        let Some(listener) = self.handoff_listener.take() else {
            return;
        };
        // Lazy so every install site (run, tests) needs no ordering
        // agreement; repeated calls are cheap no-ops.
        let _ = listener.set_nonblocking(true);
        loop {
            let Ok((stream, _)) = listener.accept() else {
                break; // EWOULDBLOCK: nothing pending
            };
            self.serve_handoff(stream);
        }
        self.handoff_listener = Some(listener);
    }

    /// One accepted handoff connection: check the peer's credentials, read
    /// one bounded message, navigate if it parses. Never errors: a bad or
    /// unreadable peer is dropped, the TUI keeps running.
    fn serve_handoff(&mut self, mut stream: std::os::unix::net::UnixStream) {
        use std::io::Read;
        if !launch::stream_peer_is_self(&stream) {
            return;
        }
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(150)));
        let mut buf = [0u8; 128];
        let mut len = 0usize;
        loop {
            match stream.read(&mut buf[len..]) {
                Ok(0) => break,
                Ok(n) => {
                    len += n;
                    if len == buf.len() || buf[..len].contains(&b'\n') {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let Ok(message) = std::str::from_utf8(&buf[..len]) else {
            return;
        };
        match launch::parse_handoff(message) {
            Some(launch::Navigation::Goto(screen)) => {
                self.enter_screen(screen);
                self.log(
                    '·',
                    format!(
                        "another irlume launch switched to {}",
                        launch::page_name(screen).unwrap_or("?")
                    ),
                );
            }
            Some(launch::Navigation::Focus) | None => {}
        }
    }

    /// Move the current page's selection; pages without a selectable list
    /// are left alone (the Faces selection is not theirs to move).
    fn move_sel(&mut self, d: i32) {
        if self.screen == SC_REPAIR {
            // Bring the newly selected check, and what it has open, into view.
            self.repair_reveal.set(true);
        }
        let len = match self.screen {
            SC_REPAIR => self.repair.len(),
            SC_CAMERAS => self.pairs.len(),
            SC_WELCOME => self.hub_rows().len(),
            SC_PROFILES => self.rows().len(),
            _ => return,
        };
        let n = len.max(1) as i32;
        let cur = match self.screen {
            SC_REPAIR => &mut self.repair_sel,
            SC_CAMERAS => &mut self.cam_sel,
            SC_WELCOME => &mut self.hub_sel,
            _ => &mut self.sel,
        };
        *cur = if *cur >= len {
            if d < 0 {
                len.saturating_sub(1)
            } else {
                0
            }
        } else {
            (((*cur as i32 + d) % n + n) % n) as usize
        };
    }

    /// Why a fixed-digit section is absent from the sidebar, in the terms
    /// of `compute_visible`: a capability this machine lacks (no toggle
    /// brings it back), or the technical view being off (v does).
    fn hidden_section_reason(&self, target: usize) -> String {
        let rgb = self.caps.rgb || self.reported_caps.rgb;
        let ir = self.caps.ir_pair || self.reported_caps.ir_pair;
        match target {
            SC_PROFILES | SC_RECOVERY => "no camera was found on this machine".into(),
            SC_CAMERAS if !rgb => "no camera was found on this machine".into(),
            SC_CAMERAS => "it is a technical tool (v shows them)".into(),
            SC_FINGERPRINT => "no fingerprint reader was found on this machine".into(),
            SC_KEYRING if !ir => {
                "it needs an IR camera pair or a fingerprint reader, and neither was found".into()
            }
            _ => "it is not available in this view".into(),
        }
    }

    /// First (`last == false`) or last row of the current page's list.
    /// Pages without a selectable list (wallet, recovery, fingerprint,
    /// Login & Apps, preferences) are left alone: the Faces selection is
    /// not theirs to move.
    fn move_sel_to_end(&mut self, last: bool) {
        if self.screen == SC_REPAIR {
            // Bring the newly selected check, and what it has open, into view.
            self.repair_reveal.set(true);
        }
        let len = match self.screen {
            SC_REPAIR => self.repair.len(),
            SC_CAMERAS => self.pairs.len(),
            SC_WELCOME => self.hub_rows().len(),
            SC_PROFILES => self.rows().len(),
            _ => return,
        };
        let cur = match self.screen {
            SC_REPAIR => &mut self.repair_sel,
            SC_CAMERAS => &mut self.cam_sel,
            SC_WELCOME => &mut self.hub_sel,
            _ => &mut self.sel,
        };
        *cur = if last { len.saturating_sub(1) } else { 0 };
    }

    fn on_action(&mut self, code: KeyCode) {
        match (self.screen, code) {
            // Hub: Enter opens the selected section (the summary IS the nav).
            (SC_WELCOME, KeyCode::Enter) => {
                if let Some((_, _, target)) = self.hub_rows().get(self.hub_sel).copied() {
                    self.enter_screen(target);
                }
            }
            (SC_WELCOME, KeyCode::Char('d')) => self.enter_screen(SC_REPAIR),
            // Welcome / Done: refresh the whole snapshot.
            (SC_WELCOME, KeyCode::Char('r')) | (SC_DONE, KeyCode::Char('r')) => {
                self.log('·', "refreshing status…");
                self.refresh();
            }
            // ADR-0030 §1.3: r refreshes the current page's observations on
            // every page; Diagnostics and Cameras have their own arms below.
            // Each page refreshes only the observations it shows: the light
            // status poll for the wallet/recovery/preferences facts, the
            // machine probes for fingerprint and login wiring, the app scan
            // for Login & Apps, the profile listing for Faces. Never the
            // full refresh, which would also start a TPM-backed profile load
            // the page does not need.
            (SC_PROFILES, KeyCode::Char('r')) => {
                self.log('·', "refreshing faces…");
                // Invalidate first: a load already running (the TPM-backed
                // startup load, typically) then cannot publish a reply older
                // than this key press, and a replacement is queued.
                self.freshness.cycle_mut(Worker::Profiles).invalidate();
                self.refresh_profiles();
            }
            (SC_KEYRING | SC_RECOVERY | SC_SETTINGS, KeyCode::Char('r')) => {
                self.log('·', "refreshing this page…");
                // Only the light sources these pages show; never the
                // profile source, whose reload unseals through the TPM.
                for source in [Source::Wallet, Source::Recovery, Source::Preferences] {
                    self.invalidate_source(source);
                }
                self.freshness.cycle_mut(Worker::Light).invalidate();
                self.refresh_light();
                if self.screen == SC_SETTINGS {
                    self.backend.refresh(self.now(), true);
                }
                if self.screen == SC_KEYRING {
                    // The wallet page also shows the machine (TPM) row.
                    self.invalidate_source(Source::Machine);
                    self.freshness.cycle_mut(Worker::Machine).invalidate();
                    self.request_probes();
                    self.invalidate_keyring_diagnostic();
                    self.refresh_keyring_diagnostic();
                }
            }
            (SC_FINGERPRINT, KeyCode::Char('r')) => {
                self.log('·', "refreshing this page…");
                for source in [Source::Machine, Source::FingerprintReader, Source::Fingerprint] {
                    self.invalidate_source(source);
                }
                self.freshness.cycle_mut(Worker::Machine).invalidate();
                self.refresh_light();
                self.request_probes();
            }
            (SC_PAM, KeyCode::Char('r')) => {
                self.log('·', "refreshing this page…");
                // The tier explanation and the AppArmor row read Health.
                for source in [Source::Machine, Source::Apps, Source::Health] {
                    self.invalidate_source(source);
                }
                self.freshness.cycle_mut(Worker::Machine).invalidate();
                self.freshness.cycle_mut(Worker::Apps).invalidate();
                self.freshness.cycle_mut(Worker::Light).invalidate();
                self.request_probes();
                self.refresh_heavy();
                self.refresh_light();
            }
            // Welcome: start the uninstall challenge (capital U, so a stray
            // lower-case key can't begin it). The user must TYPE the word to
            // proceed, so it can never be triggered by accident.
            (SC_WELCOME, KeyCode::Char('U')) => {
                self.input = Some((
                    "Type  uninstall  to remove irlume (Esc cancels)".into(),
                    String::new(),
                    Pending::UninstallConfirm,
                ));
            }
            // Welcome quick-launch: jump to Profiles and start enrollment.
            // Gate on the CAMERA, not tab visibility: a visibility gate made
            // a camera key a silent no-op (then claim "no camera") in the
            // default essential view on a camera-equipped machine.
            (SC_WELCOME, KeyCode::Char('e')) if self.caps.rgb => {
                self.screen = SC_PROFILES;
                self.begin_enroll();
            }
            // ADR-0030 §1.3: i is Test Recognition on every page, and it
            // stays on the page it was pressed on.
            (
                SC_WELCOME | SC_PROFILES | SC_KEYRING | SC_RECOVERY | SC_FINGERPRINT | SC_PAM
                | SC_SETTINGS | SC_REPAIR | SC_CAMERAS,
                KeyCode::Char('i'),
            ) if self.caps.rgb => self.test_recognition(),
            (
                SC_PROFILES | SC_KEYRING | SC_RECOVERY | SC_FINGERPRINT | SC_PAM | SC_SETTINGS
                | SC_REPAIR | SC_CAMERAS,
                KeyCode::Char('i'),
            ) => {
                self.log('·', "current camera availability is unconfirmed; inspect Cameras or Diagnostics before face enrollment/identify");
            }
            (SC_WELCOME, KeyCode::Char('e' | 'i')) => {
                self.log('·', "current camera availability is unconfirmed; inspect Cameras or Diagnostics before face enrollment/identify");
            }
            // Cameras: switch the active pair; persists to /etc, so it's a root
            // op that suspends to `sudo irlume set-cameras`. Confirmed first:
            // an Enter on the row is easy to hit by accident (found during the
            // 0.11.0rc1 walkthrough: a mis-focused Enter ran it blind) and it
            // changes the persisted camera pin.
            // Cameras: Enter opens the details panel for the selected pair
            // (ADR-0029); it never changes state, so a stray Enter costs
            // nothing. Switching is [u], confirmed as before.
            (SC_CAMERAS, KeyCode::Enter) => {
                if self.pairs.get(self.cam_sel).is_some() {
                    self.cam_details = !self.cam_details;
                } else {
                    self.log(
                        '·',
                        "no paired Hello camera to inspect (an RGB-only device has no pair)",
                    );
                }
            }
            (SC_CAMERAS, KeyCode::Char('u')) => {
                // Use the cached pairs (clone the selected one so self stays
                // free for the log/suspend below).
                match self.pairs.get(self.cam_sel).cloned() {
                    Some(p) => {
                        let Some(choice) = self.camera_choice(&p.rgb, &p.ir) else {
                            self.set_error("Current camera connection is unavailable; wait for the live inventory and inspect the camera again.");
                            return;
                        };
                        self.camera_confirmation = Some(choice.clone());
                        self.confirm = Some((
                            format!(
                                "Always use {} ({} + {})? This writes \
                                 /etc/irlume/cameras.conf and asks for your \
                                 password.",
                                camera_row_name(&p),
                                p.rgb,
                                p.ir
                            ),
                            "Switch",
                            ConfirmAct::Sus(Suspend::SetCameras(p.rgb.clone(), p.ir.clone(),
                                irlume_common::live_camera::CameraSelection { supervisor_id: choice.supervisor, candidate: choice.candidate })),
                        ));
                    }
                    None => self.log(
                        '·',
                        "no paired Hello camera to switch to (an RGB-only device has no pair)",
                    ),
                }
            }
            // Repair: re-run checks, fix the selected issue, or run a live IR test.
            (SC_REPAIR, KeyCode::Char('r')) => {
                self.log('·', "re-running diagnostics…");
                self.refresh();
                // The camera check reads the classified pairs and their
                // privacy switches: re-list them too, superseding a listing
                // already in flight.
                self.freshness.cycle_mut(Worker::Cameras).invalidate();
                self.invalidate_source(Source::Cameras);
                self.refresh_camera_listing();
                self.refresh_keyring_diagnostic();
            }
            (SC_REPAIR, KeyCode::Char('f')) => self.apply_fix(self.repair_sel),
            // Enter opens or closes the selected check in place (ADR-0030
            // §1.1, §1.7): its full diagnosis and its fix's action row. It
            // never runs the fix; that is `f`, with its confirmation.
            (SC_REPAIR, KeyCode::Enter) => {
                if self.repair.get(self.repair_sel).is_some() {
                    self.repair_expanded = !self.repair_expanded;
                    self.repair_reveal.set(true);
                } else {
                    self.log('·', "no check is selected to show");
                }
            }
            // View the face-auth journal to see WHY a check failed. `logs debug
            // on` (a console step) adds per-stage tracing when a number is needed.
            // Key is 'g'; 'v' is the global basic/all-tabs toggle (on_key).
            (SC_REPAIR, KeyCode::Char('w')) => {
                self.log(
                    '→',
                    "sudo irlume logs: the daemon/PAM/keyring journal in one view",
                );
                self.log('·', "For bounded diagnostics use [T] Record Trace; review sensitive measurements before sharing.");
                self.confirm = Some((
                    "Show authentication logs as administrator? Debug logs may contain sensitive measurements. Nothing is changed.".into(),
                    "Show logs", ConfirmAct::Sus(Suspend::Logs),
                ));
            }
            // Full `irlume doctor` readout: the complete authoritative dump,
            // including the info-only lines the Repair checklist omits, for a
            // bug report. Runs as the user (no sudo prompt); root-only lines
            // say so.
            (SC_REPAIR, KeyCode::Char('a')) => {
                self.log('→', "irlume diag: TPM seal + PCR-drift readout (sudo adds envelope detail)");
                self.suspend = Some(Suspend::Diag);
            }
            (SC_REPAIR, KeyCode::Char('T')) => {
                self.confirm = Some((
                    "Record a 60-second trace? Requires administrator access and records sensitive diagnostic measurements. No frames, embeddings or credentials. Review before sharing.".into(),
                    "Record",
                    ConfirmAct::Sus(Suspend::TraceRecord),
                ));
            }
            (SC_REPAIR, KeyCode::Char('d')) => {
                self.log('→', "irlume doctor: the complete platform readout (it shows your account name)");
                self.suspend = Some(Suspend::Doctor);
            }
            // The same readout as root, for the checks irlumed answers only
            // to root (the TPM's firmware, lockout, storage keys and
            // endorsement key certificates).
            (SC_REPAIR, KeyCode::Char('D')) => {
                self.confirm = Some((
                    "Run the full diagnostics as administrator? sudo asks for your password; the TPM checks need root. Nothing is changed.".into(),
                    "Run",
                    ConfirmAct::Sus(Suspend::DoctorAsRoot),
                ));
            }
            (SC_REPAIR, KeyCode::Char('s')) => {
                self.log(
                    '→',
                    "creating a read-only support report (no camera capture)…",
                );
                self.confirm = Some((
                    "Create a support report in the current directory? No camera capture is performed. Inspect the report before sharing.".into(),
                    "Create", ConfirmAct::Sus(Suspend::SupportReport),
                ));
            }
            // IR liveness self-test: the daemon root-gates it (the raw
            // measurements are a spoof-tuning oracle), so like every other root
            // action it suspends to sudo instead of failing with a peer-uid
            // error on the direct socket call.
            (SC_REPAIR, KeyCode::Char('l')) => {
                self.log('→', "sudo irlume selftest liveness: fires the IR camera through the daemon and reports the liveness measurements");
                self.confirm = Some((
                    "Run the IR liveness self-test as administrator? This opens the camera and reports sensitive liveness measurements.".into(),
                    "Run test", ConfirmAct::Sus(Suspend::SelfTestLiveness),
                ));
            }
            // Cameras: IR emitter auto-setup (root; writes the persisted UVC
            // control) suspends to sudo; the [p] probe below is read-only.
            (SC_CAMERAS, KeyCode::Char('r')) => {
                self.freshness.cycle_mut(Worker::Cameras).invalidate();
                self.invalidate_source(Source::Cameras);
                self.refresh_camera_listing();
                // The role labels read the enrollment: refresh it too, and
                // as on Faces, a load already in flight is superseded.
                self.freshness.cycle_mut(Worker::Profiles).invalidate();
                self.refresh_profiles();
                // The configured marker reads Health and the policy status
                // reads Preferences: both are this page's too.
                for source in [Source::Health, Source::Preferences] {
                    self.invalidate_source(source);
                }
                self.freshness.cycle_mut(Worker::Light).invalidate();
                self.refresh_light();
            }
            (SC_CAMERAS, KeyCode::Char('c')) => {
                self.confirm = Some(("Inspect capture qualification? This opens camera controls when available; it does not capture frames. The result is a dated observation, not a live readiness guarantee.".into(), "Inspect", ConfirmAct::CameraQualification));
            }
            (SC_CAMERAS, KeyCode::Char('s')) => {
                self.log('→', "sudo irlume ir-setup: set up the 850nm emitter; this writes to the camera (you'll be asked for your password)");
                self.confirm = Some((
                    "Set up the IR emitter? This writes camera controls and saves the setup. Administrator approval may be requested.".into(),
                    "Set up", ConfirmAct::Sus(Suspend::IrSetup),
                ));
            }
            // Capture-mode tuning: some Hello modules starve their own RGB
            // interface when both stream, others keep the faster concurrent
            // path; only a measurement can tell which camera this is. Said
            // up front because it holds the camera for a while (#170).
            (SC_CAMERAS, KeyCode::Char('t')) => {
                // A modal, not an Activity line: the log-then-suspend shape
                // never RENDERS before the terminal leaves the alt screen (the
                // frame was drawn before the key was read, and the suspend
                // runs in the same loop iteration), so the explanation the
                // route promises would appear only after the run (#204
                // review). The confirm modal is drawn before any key can
                // schedule the suspend, which is the existing shape of every
                // other consequential route here.
                self.confirm = Some((
                    concat!(
                        "Tune capture mode? This holds the camera and fires the ",
                        "IR emitter for up to a minute, then stores the verdict ",
                        "for this exact camera and connection context. Your password will be ",
                        "requested."
                    )
                        .into(),
                    "Tune",
                    ConfirmAct::Sus(Suspend::CameraTune),
                ));
            }
            (SC_CAMERAS, KeyCode::Char('p')) => self.start_async(
                "IR emitter units",
                OpTag::Generic,
                Request::SetupIrEmitter { dry_run: true },
                map_ok,
            ),
            // Profiles.
            (SC_PROFILES, KeyCode::Char('e')) => self.begin_enroll(),
            (SC_PROFILES, KeyCode::Char('a')) => match self.sel_profile() {
                Some(p) => self.start_enroll(Some(p)),
                None => self.log('·', "select a profile first (↑↓), then [a] to add scans"),
            },
            (SC_PROFILES, KeyCode::Char('n')) => self.begin_rename(),
            (SC_PROFILES, KeyCode::Char('d')) => self.begin_delete(),
            (SC_PROFILES, KeyCode::Enter) => self.toggle_face_group(),
            // Keyring: masked in-TUI entry (goes to the root daemon; no sudo).
            // An explicit measurement is a new generation: it supersedes a
            // check already running rather than reusing its answer.
            (SC_KEYRING, KeyCode::Char('d')) => {
                self.invalidate_keyring_diagnostic();
                self.refresh_keyring_diagnostic();
            }
            (SC_KEYRING, KeyCode::Char('a')) => {
                self.input = Some((
                    keyring_arm_prompt(crate::nixos::host_is_nixos()),
                    String::new(),
                    Pending::KeyringPw(None),
                ));
            }
            // Refresh the pcrlock policy (Tier-2 only): re-predict the boot
            // measurements after a firmware/Secure Boot change so the seal keeps
            // validating. It writes system policy, even when idempotent.
            (SC_KEYRING, KeyCode::Char('p'))
                if self
                    .keyring_policy
                    .as_deref()
                    .is_some_and(|p| p.contains("Tier 2")) =>
            {
                self.log('→', "sudo systemd-pcrlock make-policy: refreshes the boot-measurement policy your seal is bound to");
                self.confirm = Some((
                    "Refresh the boot-measurement policy as administrator? This rewrites the systemd-pcrlock policy for the current boot state.".into(),
                    "Refresh policy", ConfirmAct::Sus(Suspend::PcrlockMakePolicy),
                ));
            }
            // The CLI owns seal-kind recovery (token seals must not be re-armed here).
            (SC_KEYRING, KeyCode::Char('b')) if self.keyring_armed == Some(true) => {
                self.prepare_action(actions::Invocation { action: &actions::WALLET_RESEAL, values: Vec::new() });
            }
            (SC_KEYRING, KeyCode::Char('f')) => {
                // The CLI refuses a GNOME keyring token and an unreported kind;
                // irlumed decides every other request on the envelope it holds.
                self.prepare_action(actions::Invocation { action: &actions::WALLET_FORGET, values: Vec::new() });
            }
            // Recovery: masked in-TUI entry.
            (SC_RECOVERY, KeyCode::Char('s')) => {
                self.input = Some((
                    format!(
                        "New recovery passphrase, at least {} characters (OS approval follows):",
                        irlume_core::recovery::MIN_PASSPHRASE_CHARS
                    ),
                    String::new(),
                    Pending::RecoveryPw(None),
                ));
            }
            (SC_RECOVERY, KeyCode::Char('t')) => {
                self.input = Some((
                    "Recovery passphrase to restore (••):".into(),
                    String::new(),
                    Pending::RecoveryRestorePw,
                ));
            }
            (SC_RECOVERY, KeyCode::Char('f')) => {
                self.confirm = Some((
                    "Erase the recovery passphrase? OS approval follows; templates stay encrypted.".into(),
                    "Erase",
                    ConfirmAct::Daemon(Request::RecoveryForget {
                        user: self.user.clone(),
                    }),
                ));
            }
            // Fingerprint.
            (SC_FINGERPRINT, KeyCode::Char('a')) => {
                if !self.fp_known || !self.source_usable(Source::FingerprintReader) {
                    self.log('·', "current fingerprint reader observation unavailable; refresh before enrollment");
                } else if self.fp.available {
                    self.confirm = Some((
                        format!("Enroll a fingerprint for {}? The reader will capture and save a fingerprint after its prompts.", self.user),
                        "Enroll", ConfirmAct::Sus(Suspend::FingerprintAdd),
                    ));
                } else {
                    self.log('✗', "no fingerprint reader detected");
                }
            }
            // 't' not 'v': 'v' is the global basic/advanced view toggle and
            // never reaches per-screen actions (found in container E2E).
            (SC_FINGERPRINT, KeyCode::Char('t')) => {
                if !self.fp_known || !self.source_usable(Source::FingerprintReader) {
                    self.log('·', "current fingerprint reader observation unavailable; refresh before verification");
                } else if self.fp.available {
                    self.suspend = Some(Suspend::FingerprintVerify);
                } else {
                    self.log('✗', "no fingerprint reader detected");
                }
            }
            (SC_FINGERPRINT, KeyCode::Char('e')) => {
                self.log('→', "sudo irlume fingerprint enable: enable fingerprint login");
                self.confirm = Some((
                    format!("Enable fingerprint login for {}? This changes system login wiring. Face availability depends on the supported hardware and selected method; password fallback remains.", self.user),
                    "Enable", ConfirmAct::Sus(Suspend::FingerprintEnable),
                ));
            }
            (SC_FINGERPRINT, KeyCode::Char('d')) => {
                self.log('→', "sudo irlume fingerprint disable: remove fingerprint from login");
                self.confirm = Some((
                    format!("Disable fingerprint login for {}? This removes fingerprint login wiring; password fallback remains available.", self.user),
                    "Disable", ConfirmAct::Sus(Suspend::FingerprintDisable),
                ));
            }
            (SC_FINGERPRINT, KeyCode::Char('x')) => {
                self.confirm = Some((
                    "Delete ALL enrolled fingerprints from the reader?".into(),
                    "Delete",
                    ConfirmAct::Sus(Suspend::FingerprintReset),
                ));
            }
            // Login wiring (PAM): [w] wires the login stack (root, suspends to
            // sudo) from either the wiring tab or the Done dashboard; the last
            // setup mile must not require leaving the TUI for a manual command.
            (SC_WELCOME, KeyCode::Char('w'))
            | (SC_PAM, KeyCode::Char('w'))
            | (SC_DONE, KeyCode::Char('w')) => {
                self.log('→', "sudo irlume login enable --apply: updates wiring for the current method");
                self.confirm = Some((
                    "Connect the current authentication method where supported?\n\
                     This changes system authentication settings.\n\
                     Administrator approval is required. Password fallback remains available.".into(),
                    "Wire login", ConfirmAct::Sus(Suspend::LoginEnable),
                ));
            }
            // Login wiring (PAM): show status outside the alt-screen.
            (SC_PAM, KeyCode::Char('s')) => self.suspend = Some(Suspend::LoginStatus),
            // Opt-in wiring extras; each logs the exact command then suspends,
            // so nothing needs to be copied out of the TUI to be run.
            (SC_PAM, KeyCode::Char('u')) => {
                self.log('→', "sudo irlume login enable --with-sudo --apply: updates sudo wiring for the current method");
                self.confirm = Some((
                    "Connect authentication for sudo where supported?\n\
                     This changes system PAM configuration. Password fallback remains available.".into(),
                    "Wire sudo", ConfirmAct::Sus(Suspend::LoginEnableSudo),
                ));
            }
            (SC_PAM, KeyCode::Char('p')) => {
                self.log('→', "sudo irlume login enable --with-polkit --apply: updates app approval wiring for the current method");
                self.confirm = Some((
                    "Connect authentication for app approvals where supported?\n\
                     This changes system polkit PAM configuration. Password fallback remains available.".into(),
                    "Wire prompts", ConfirmAct::Sus(Suspend::LoginEnablePolkit),
                ));
            }
            // Un-wiring is destructive-ish (face login stops working until
            // re-enabled), so it gets the y/n gate.
            (SC_PAM, KeyCode::Char('x')) => {
                self.confirm = Some((
                    "Un-wire face auth from login/lock/sudo/apps? (password logins are untouched)"
                        .into(),
                    "Un-wire",
                    ConfirmAct::Sus(Suspend::LoginDisable),
                ));
            }
            // Bitwarden app unlock: install its polkit action, only ever on
            // explicit request and only useful when the row says so.
            (SC_PAM, KeyCode::Char('b')) => match crate::bitwarden::tui_state() {
                Some(crate::bitwarden::TuiState::NeedsSetup) => {
                    self.log('→', "sudo irlume bitwarden setup --apply: installs Bitwarden's polkit action (host-side; the flatpak cannot)");
                    self.confirm = Some((
                        "Install Bitwarden's system authentication action? This changes host polkit configuration and requires administrator approval.".into(),
                        "Install", ConfirmAct::Sus(Suspend::BitwardenSetup),
                    ));
                }
                Some(crate::bitwarden::TuiState::Ready) => {
                    self.log('·', "Bitwarden's polkit action is already installed; enable \"unlock with system authentication\" in its settings")
                }
                Some(crate::bitwarden::TuiState::SnapMissing) => {
                    self.log('·', "snap install: snapd owns that file; run: sudo snap connect bitwarden:polkit")
                }
                None => self.log('·', "Bitwarden is not installed on this system"),
            },
            // Sensor selection is explicit; an unknown observation never guesses a toggle.
            (SC_SETTINGS, KeyCode::Char('o')) => {
                use irlume_common::config::FaceSensorPolicy;
                match self.preference_state().face_sensor_policy.resolve() {
                    Ok(FaceSensorPolicy::IrOnlyExperimental) => self.confirm = Some((
                        "Restore dual-camera face authentication? This changes the machine-wide sensor policy to use RGB and IR.".into(),
                        "Restore dual", ConfirmAct::Sus(Suspend::FaceSensorPolicy(false)),
                    )),
                    Ok(FaceSensorPolicy::Dual) => self.confirm = Some((
                        format!("Enable experimental IR-only? {}", crate::sensor_policy::WARNING),
                        "Enable", ConfirmAct::Sus(Suspend::FaceSensorPolicy(true)),
                    )),
                    Err(_) => self.log('·', "Sensor policy is unavailable or invalid. Open Repair and inspect the settings before changing it."),
                }
            }
            (SC_SETTINGS, KeyCode::Char('c')) => self.prepare_action(actions::Invocation { action: &actions::SENSOR_PREFLIGHT, values: Vec::new() }),
            (SC_SETTINGS, KeyCode::Char('s')) => match self.backend.target(self.now()) {
                Ok(target) => {
                    let button = match target {
                        Backend::Hybrid => "Restore Hybrid",
                        Backend::LiteRt => "Select LiteRT",
                    };
                    self.confirm = Some((
                        format!(
                            "{button}? This affects every account on this machine and can interrupt face sign-in.\n\n\
                             Existing enrollments stay with their own backend. Enroll again only if the profile for the selected backend is missing or invalid.\n\n\
                             Verify password sign-in and administrator recovery before proceeding."
                        ),
                        button,
                        ConfirmAct::Sus(Suspend::BackendSwitch(target)),
                    ));
                }
                Err(reason) => self.log('·', reason),
            },
            // Settings.
            (SC_SETTINGS, KeyCode::Char('p')) => {
                if self.consent_override_active() {
                    self.log('·', "An environment override controls privileged consent; remove it before changing the saved setting.");
                    return;
                }
                match self.preference_state().privileged_face_consent {
                    Some(true) => {
                        self.confirm = Some((
                            format!("Enable hands-free privileged face authentication? {} {}", crate::consent::SCOPE, crate::consent::WARNING),
                            "Enable",
                            ConfirmAct::Sus(Suspend::PrivilegedConsent(false)),
                        ));
                    }
                    Some(false) => self.confirm = Some((
                        "Require confirmation at privileged face prompts? This disables hands-free face authentication for those prompts; the password remains available.".into(),
                        "Require", ConfirmAct::Sus(Suspend::PrivilegedConsent(true)),
                    )),
                    None => self.log('·', "Preferences are unavailable. Open Repair to check the daemon, then refresh; no setting was changed."),
                }
            }
            // Biopolicy gate: enabling changes the security posture (restricts
            // which services a face may satisfy). Both directions need confirmation.
            (SC_SETTINGS, KeyCode::Char('b')) => {
                if self.preference_state().biopolicy_overridden || std::env::var_os("IRLUME_ENFORCE_BIOPOLICY").is_some() {
                    self.log('·', "An environment override controls biopolicy; remove it before changing the saved setting.");
                    return;
                }
                let Some(on) = self.preference_state().enforce_biopolicy else {
                    self.log(
                        '·',
                        "Preferences are unavailable. Open Repair to check the daemon, then refresh; no setting was changed.",
                    );
                    return;
                };
                if on {
                    self.log('→', "sudo irlume biopolicy off: relax back to the default (all services may verify)");
                    self.confirm = Some((
                        "Disable the biopolicy gate? This relaxes the operation-class restriction for face authentication and keyring release. Password fallback is unchanged.".into(),
                        "Disable", ConfirmAct::Sus(Suspend::Biopolicy(false)),
                    ));
                } else {
                    self.confirm = Some((
                        "Enable the biopolicy gate? Only Login/Elevation may then release the \
                         keyring; lock-screen becomes verify-only. Password stays available."
                            .into(),
                        "Enable",
                        ConfirmAct::Sus(Suspend::Biopolicy(true)),
                    ));
                }
            }
            // Daemon debug logging toggle; deny scores land in the journal
            // while on, so remind the user to turn it back off.
            (SC_REPAIR, KeyCode::Char('t')) => {
                let on = crate::logs::debug_active();
                if !on {
                    self.log('·', "debug logging writes per-stage detail (incl. scores) to the journal; press [t] again to turn it off when done");
                }
                self.confirm = Some((
                    if on {
                        "Turn off daemon debug logging? This changes the system logging configuration."
                    } else {
                        "Turn on daemon debug logging? Sensitive match and liveness measurements may be written to the system journal. Turn it off when finished."
                    }.into(),
                    if on { "Turn off" } else { "Turn on" },
                    ConfirmAct::Sus(Suspend::LogsDebug(!on)),
                ));
            }
            // Origin-aware updater, from the dashboard.
            (SC_WELCOME, KeyCode::Char('u')) => {
                self.log('→', "irlume update: checks the release feed and updates via the channel this install came from");
                self.confirm = Some((
                    "Check for and install an Irlume update? This uses the network and may change installed packages. The CLI retains its own update checks.".into(),
                    "Update", ConfirmAct::Sus(Suspend::Update),
                ));
            }
            (SC_DONE, KeyCode::Char('u')) => {
                self.log('→', "irlume update: checks the release feed and updates via the channel this install came from");
                self.confirm = Some((
                    "Check for and install an Irlume update? This uses the network and may change installed packages. The CLI retains its own update checks.".into(),
                    "Update", ConfirmAct::Sus(Suspend::Update),
                ));
            }
            _ => {}
        }
    }

    /// Enrollment (and add-scan) needs the daemon. When it's down, route
    /// straight into the Repair fix (sudo enable+start) instead of starting a
    /// doomed capture, the #1 first-run state (fresh package install, unit
    /// disabled by distro preset policy). The enroll intent is remembered and
    /// resumes automatically once the daemon answers.
    fn daemon_gate(&mut self, resume: ResumeEnroll) -> bool {
        if self.daemon_up {
            return true;
        }
        self.log(
            '✗',
            "irlumed isn't running; confirm starting it to continue enrollment",
        );
        self.recompute_visible(); // daemon down ⇒ Repair earns its tab back
        self.screen = SC_REPAIR;
        self.repair_sel = 0; // the Daemon row is always first
        self.repair_reveal.set(true);
        self.resume_enroll = Some(resume);
        self.resume_enroll_generation = self.profile_generation;
        self.confirm = Some((
            "Start Irlume and continue enrollment? This enables and restarts the daemon as administrator. Enrollment continues only if the command succeeds and the daemon answers.".into(),
            "Start", ConfirmAct::Sus(Suspend::RestartDaemon),
        ));
        false
    }

    /// Start a new-profile enrollment (prompts for a name; blank = default).
    fn begin_enroll(&mut self) {
        if !self.daemon_gate(ResumeEnroll::New) {
            return;
        }
        if self.profiles.len() >= MAX_PROFILES {
            self.log('·', format!(
                "All {MAX_PROFILES} person slots are used. A matching face can still Improve Recognition; a new person requires deleting a profile first."
            ));
        }
        // Let the daemon recognize an existing person even at the profile cap.
        // It remains authoritative for both merge eligibility and the cap.
        self.input = Some((
            "New profile name, for a new person only (blank = automatic). A matching face will use its saved profile:".into(),
            String::new(),
            Pending::EnrollName,
        ));
        self.input_profile_generation = self.profile_generation;
    }

    /// The recognition test for the account the TUI shows (ADR-0030 §2):
    /// `IdentifyFor` that account, never the account-less `Identify`, which
    /// as root searches every account and files no attempt. The result
    /// lands in Activity, on Faces and, through the attempt record the
    /// refresh after it reloads, on Overview.
    fn test_recognition(&mut self) {
        // The engine opens the camera before it finds nothing to compare
        // with, so an observed empty enrollment answers here.
        if self.profiles_loaded && self.profiles.is_empty() {
            self.log('·', "enroll a face first; there is nothing to recognize");
            return;
        }
        self.start_async(
            "Test Recognition",
            OpTag::Identify,
            Request::IdentifyFor {
                user: self.user.clone(),
            },
            map_identify,
        );
    }

    /// The profile the selected Faces row belongs to: any row under a
    /// profile, its added cameras included. An added camera whose profile
    /// is no longer listed belongs to none.
    fn sel_profile(&self) -> Option<String> {
        match self.rows().get(self.sel)? {
            Row::Profile(pi) | Row::PrimaryCamera(pi) | Row::Scan(pi, _) => {
                Some(self.profiles[*pi].name.clone())
            }
            Row::AddedCamera(gi, gpi) => {
                let name = &self.camera_groups[*gi].profiles[*gpi].profile;
                self.profiles
                    .iter()
                    .any(|profile| profile.name == *name)
                    .then(|| name.clone())
            }
        }
    }

    /// Enter on Faces opens or closes the selected profile's primary camera
    /// group (ADR-0030 §1.1): the view changes, nothing else does. A profile
    /// opens to the scans it holds, as its primary camera row does; every
    /// other row says why it opens nothing, since Enter is advertised here.
    fn toggle_face_group(&mut self) {
        match self.rows().get(self.sel).copied() {
            Some(Row::Profile(pi) | Row::PrimaryCamera(pi)) => {
                let name = self.profiles[pi].name.clone();
                if !self.faces_expanded.remove(&name) {
                    self.faces_expanded.insert(name);
                }
            }
            Some(Row::AddedCamera(_, _)) => self.log(
                '·',
                "an added camera reports how many scans it holds, not their names",
            ),
            Some(Row::Scan(_, _)) => self.log('·', "a scan has nothing more to open"),
            None => self.log('·', "select a profile to show or hide its scans"),
        }
    }

    fn begin_rename(&mut self) {
        match self.rows().get(self.sel).copied() {
            Some(Row::Profile(pi)) => {
                let name = self.profiles[pi].name.clone();
                self.input = Some((
                    format!("Rename profile '{name}' to:"),
                    String::new(),
                    Pending::RenameProfile(name),
                ));
            }
            Some(Row::Scan(pi, si)) => {
                let (p, s) = (
                    self.profiles[pi].name.clone(),
                    self.profiles[pi].scans[si].clone(),
                );
                self.input = Some((
                    format!("Rename scan '{s}' to:"),
                    String::new(),
                    Pending::RenameScan(p, s),
                ));
            }
            // Camera rows name nothing in profile space.
            Some(Row::PrimaryCamera(_) | Row::AddedCamera(_, _)) => self.log(
                '·',
                "a camera has no name here; select a profile or scan to rename",
            ),
            // Nothing selected (an empty profile list, or a selection left by
            // a list that shrank). [r] is advertised, so say why it did nothing.
            None => self.log('·', "select a profile or scan to rename"),
        }
    }

    fn begin_delete(&mut self) {
        match self.rows().get(self.sel).copied() {
            Some(Row::Profile(pi)) => {
                let p = self.profiles[pi].name.clone();
                self.confirm = Some((
                    format!(
                        "Delete profile '{p}' and all its scans? OS approval is required for non-root users. Removing the last profile also erases the added cameras' scans, the template key and the recovery passphrase."
                    ),
                    "Delete",
                    ConfirmAct::Daemon(Request::DeleteProfile {
                        user: self.user.clone(),
                        profile: p,
                    }),
                ));
            }
            Some(Row::Scan(pi, si)) => {
                let (p, s) = (
                    self.profiles[pi].name.clone(),
                    self.profiles[pi].scans[si].clone(),
                );
                self.confirm = Some((
                    format!("Delete scan '{s}' from '{p}'?"),
                    "Delete",
                    ConfirmAct::Daemon(Request::DeleteScan {
                        user: self.user.clone(),
                        profile: p,
                        scan: s,
                    }),
                ));
            }
            // The primary camera's scans go with the profile, or one scan
            // at a time.
            Some(Row::PrimaryCamera(_)) => self.log(
                '·',
                "select the profile or one of its scans to delete; the primary camera stays",
            ),
            // An added camera removes the whole GROUP (its binding, scans
            // and calibration go together, ADR-0024 §4.2), for every
            // profile on it.
            Some(Row::AddedCamera(gi, _)) => {
                let group = self.camera_groups[gi].id.clone();
                self.confirm = Some((
                    format!(
                        "Remove added camera #{} for {}? Its scans are deleted; the primary camera is unchanged. OS approval is required for non-root users.",
                        gi + 1,
                        self.user
                    ),
                    "Remove",
                    ConfirmAct::Daemon(Request::RemoveCameraGroup {
                        user: self.user.clone(),
                        group,
                    }),
                ));
            }
            // Same as the rename above: an advertised key must answer.
            None => self.log('·', "select a profile or scan to delete"),
        }
    }

    fn prepare_action(&mut self, invocation: actions::Invocation) {
        if let Some(field) = invocation.action.fields.get(invocation.values.len()) {
            self.input = Some((
                field.label.into(),
                String::new(),
                Pending::ActionField(invocation),
            ));
        } else {
            let scope = if invocation.action.per_user {
                format!("Account: {}", self.user)
            } else {
                "Scope: this system or the specified file".into()
            };
            // Debug quoting makes spaces and punctuation unambiguous. This is
            // only a preview: execution passes the vector directly, no shell.
            let command = invocation
                .args(&self.user)
                .iter()
                .map(|arg| format!("{arg:?}"))
                .collect::<Vec<_>>()
                .join(" ");
            self.confirm = Some((
                format!(
                    "{}\n\n{scope}\n\n{}\n\nRun: {}irlume {command}",
                    invocation.action.label,
                    invocation.action.description,
                    if invocation.action.root { "sudo " } else { "" }
                ),
                "Run",
                ConfirmAct::Sus(Suspend::MoreAction(invocation)),
            ));
        }
    }

    fn more_actions_rect(area: Rect) -> Rect {
        let width = area.width.saturating_sub(2).min(100);
        let height = area.height.saturating_sub(2).min(24);
        Rect::new(
            area.x + area.width.saturating_sub(width) / 2,
            area.y + area.height.saturating_sub(height) / 2,
            width,
            height,
        )
    }

    fn draw_more_actions(&self, f: &mut Frame, query: &str, selected: usize) {
        self.click_targets.borrow_mut().clear();
        let rect = Self::more_actions_rect(f.area());
        dim_backdrop(f, rect);
        f.render_widget(Clear, rect);
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .title(" More actions ")
            .padding(ratatui::widgets::Padding::horizontal(1))
            .border_style(Style::new().fg(th().accent));
        let inner = block.inner(rect);
        f.render_widget(block, rect);
        let rows = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(4),
            Constraint::Length(1),
        ])
        .split(inner);
        f.render_widget(
            Paragraph::new(format!(
                "Search: {query}▏\nType to filter; click or arrows select; Open continues"
            )),
            rows[0],
        );
        let matches = actions::matching(query);
        let [close, open] =
            Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
                .areas(rows[3]);
        let button_count = if matches.is_empty() { 1 } else { 2 };
        for (idx, (cell, label, key)) in [
            (close, "[Esc] Close", KeyCode::Esc),
            (open, "[Enter] Open", KeyCode::Enter),
        ]
        .into_iter()
        .enumerate()
        {
            if key == KeyCode::Enter && matches.is_empty() {
                continue;
            }
            let button_w = u16::try_from(Line::raw(label).width()).unwrap_or(u16::MAX);
            let button = Rect::new(cell.x, cell.y, cell.width.min(button_w), cell.height);
            f.render_widget(
                Paragraph::new(label).style(dialog_button_style(idx, button_count)),
                button,
            );
            self.hit(button, Click::DialogKey(key));
        }
        if matches.is_empty() {
            f.render_widget(
                Paragraph::new("No matching actions. Backspace to change the search."),
                rows[1],
            );
            return;
        }
        let items: Vec<_> = matches.iter().map(|a| ListItem::new(a.label)).collect();
        let mut state = ListState::default().with_selected(Some(selected));
        f.render_stateful_widget(
            List::new(items)
                .highlight_style(selected_style())
                .highlight_symbol("› "),
            rows[1],
            &mut state,
        );
        for (row, index) in (state.offset()..matches.len())
            .take(rows[1].height as usize)
            .enumerate()
        {
            self.hit(
                Rect::new(rows[1].x, rows[1].y + row as u16, rows[1].width, 1),
                Click::ActionRow(index),
            );
        }
        if let Some(action) = matches.get(selected) {
            f.render_widget(
                Paragraph::new(format!("\n{}", action.description)).wrap(Wrap { trim: true }),
                rows[2],
            );
        }
    }

    fn sections_rect(area: Rect) -> Rect {
        let width = area.width.saturating_sub(2).min(48);
        let height = area.height.saturating_sub(2).min(16);
        Rect::new(
            area.x + area.width.saturating_sub(width) / 2,
            area.y + area.height.saturating_sub(height) / 2,
            width,
            height,
        )
    }

    fn draw_sections(&self, f: &mut Frame, selected: usize) {
        self.click_targets.borrow_mut().clear();
        let rect = Self::sections_rect(f.area());
        dim_backdrop(f, rect);
        f.render_widget(Clear, rect);
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .title(" Choose section ")
            .border_style(Style::new().fg(th().accent));
        let inner = block.inner(rect);
        f.render_widget(block, rect);
        let [list, controls] =
            Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(inner);
        let items = self
            .visible
            .iter()
            .map(|&screen| {
                let mark = if screen == self.screen { "●" } else { " " };
                let digit = section_digit(screen)
                    .map(|d| format!("{d}  "))
                    .unwrap_or_else(|| "   ".into());
                ListItem::new(format!("{mark} {digit}{}", SCREENS[screen]))
            })
            .collect::<Vec<_>>();
        let mut state = ListState::default().with_selected(Some(selected));
        f.render_stateful_widget(
            List::new(items)
                .highlight_style(selected_style())
                .highlight_symbol("› "),
            list,
            &mut state,
        );
        for (row, index) in (state.offset()..self.visible.len())
            .take(list.height as usize)
            .enumerate()
        {
            self.hit(
                Rect::new(list.x, list.y + row as u16, list.width, 1),
                Click::SectionRow(index),
            );
        }
        let [close, open] =
            Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
                .areas(controls);
        for (idx, (cell, label, key)) in [
            (close, "[Esc] Close", KeyCode::Esc),
            (open, "[Enter] Open", KeyCode::Enter),
        ]
        .into_iter()
        .enumerate()
        {
            let button_w = u16::try_from(Line::raw(label).width()).unwrap_or(u16::MAX);
            let button = Rect::new(cell.x, cell.y, cell.width.min(button_w), cell.height);
            f.render_widget(
                Paragraph::new(label).style(dialog_button_style(idx, 2)),
                button,
            );
            self.hit(button, Click::DialogKey(key));
        }
    }

    fn submit_input(&mut self) {
        let Some((_, buf, pending)) = self.input.take() else {
            return;
        };
        // Wrap the raw buffer so it (a password on the secret paths) is zeroized
        // on drop, not left in swappable heap. The trimmed copy is computed only
        // in the non-secret arms so a password never leaves a plain-String copy.
        let buf = zeroize::Zeroizing::new(buf);
        // A new name targets no saved profile. The first observation of the
        // untouched hybrid store does not invalidate that prompt.
        let new_name_learned_default = matches!(pending, Pending::EnrollName)
            && self.input_profile_generation.is_none()
            && self.profile_generation == Some([0; 16]);
        if matches!(
            pending,
            Pending::EnrollName
                | Pending::RenameProfile(_)
                | Pending::RenameScan(..)
                | Pending::RecoveryPw(_)
                | Pending::RecoveryRestorePw
        ) && self.input_profile_generation != self.profile_generation
            && !new_name_learned_default
        {
            self.set_error("the face store changed; select the profile and confirm again");
            return;
        }
        match pending {
            Pending::ActionField(mut invocation) => {
                let field = invocation.action.fields[invocation.values.len()];
                let value = buf.trim();
                if let Err(message) = field.validate(value) {
                    self.input = Some((
                        format!("{}: {message}", field.label),
                        value.into(),
                        Pending::ActionField(invocation),
                    ));
                    return;
                }
                invocation.values.push(value.into());
                self.prepare_action(invocation);
            }
            // The uninstall challenge: only the exact word proceeds; anything
            // else (including empty / Esc, which submits nothing) cancels.
            Pending::UninstallConfirm => {
                if buf.trim() == "uninstall" {
                    self.log(
                        '→',
                        "uninstall confirmed; suspending to `sudo irlume uninstall --yes` \
                         (the TUI already confirmed)",
                    );
                    self.suspend = Some(Suspend::Uninstall);
                } else {
                    self.log('·', "uninstall cancelled (word did not match)");
                }
            }
            Pending::EnrollName => {
                let v = buf.trim().to_string();
                if !v.is_empty() && self.profiles.iter().any(|p| p.name == v) {
                    self.log('✗', format!("a profile named '{v}' already exists"));
                    return;
                }
                // Always pass a concrete name so the worker can add scans to it.
                let name = if v.is_empty() {
                    self.next_profile_name()
                } else {
                    v
                };
                self.start_enroll_named(name);
            }
            Pending::RenameProfile(old) => self.rename(Request::RenameProfile {
                user: self.user.clone(),
                profile: old,
                new_name: buf.trim().to_string(),
            }),
            Pending::RenameScan(p, s) => self.rename(Request::RenameScan {
                user: self.user.clone(),
                profile: p,
                scan: s,
                new_name: buf.trim().to_string(),
            }),
            // Passwords: use the RAW buffer (never trim). Double-entry to confirm.
            Pending::KeyringPw(None) => {
                if buf.is_empty() {
                    self.set_error("empty password; aborted (nothing sealed)");
                    return;
                }
                self.input = Some((
                    "Confirm login password (••):".into(),
                    String::new(),
                    Pending::KeyringPw(Some(zeroize::Zeroizing::new((*buf).clone()))),
                ));
            }
            Pending::KeyringPw(Some(first)) => {
                if *buf != *first {
                    self.set_error("passwords don't match; aborted (nothing sealed)");
                    return;
                }
                let user = self.user.clone();
                let pw = zeroize::Zeroizing::new(buf.as_bytes().to_vec());
                // Async: the TPM seal is the slowest daemon op; don't freeze
                // the frame. A closure task rather than a mapper, because a
                // TokenSealed reply (GNOME, #250) must be followed by the
                // keyring re-key, which needs the password and user.
                self.start_async_task(
                    "Connect Password Wallet: seal its secret with the TPM and update the wallet if needed",
                    OpTag::Generic,
                    Box::new(move || {
                        // On NixOS: refuse an account that has or would
                        // get a kind other than the login password, before
                        // anything is sealed.
                        let seal = match crate::nixos::seal_kind(&user) {
                            Ok(seal) => seal,
                            Err(refusal) => return (false, refusal),
                        };
                        let (kind, wallet_salt) = match seal.request_fields(&user) {
                            Ok(fields) => fields,
                            Err(e) => return (false, format!("keyring arm failed: {e}")),
                        };
                        // On NixOS the module's rules decide (a login
                        // password). Elsewhere the daemon judges from what the
                        // user has, unless oo7 runs this session's Secret
                        // Service (it takes the login password); an armed
                        // GNOME keyring token stops the arm there before
                        // anything is sent.
                        let kind = match kind {
                            Some(kind) => Ok(Some(kind)),
                            None => crate::secrets::arm_kind_hint(&user, wallet_salt.as_ref()),
                        };
                        // Where the daemon judges, it may mint a GNOME keyring
                        // token, so this is asked before sealing, as `keyring
                        // arm` does: a token this session could never deliver
                        // is not minted. A requested login password mints no
                        // token and skips the check.
                        if matches!(kind, Ok(None)) {
                            if let Some(why) =
                                crate::gkr_session::token_arm_refusal(&user, wallet_salt.as_ref())
                            {
                                return (
                                    false,
                                    format!("keyring not armed: {why}. Nothing was changed."),
                                );
                            }
                        }
                        let reply = kind.and_then(|kind| {
                            crate::daemon_request(&Request::SealPassword {
                                kind,
                                user: user.clone(),
                                password: irlume_common::SecretBytes::new(pw.to_vec()),
                                wallet_salt,
                                wallet_salt_checked: true,
                            })
                        });
                        let armed = match reply {
                            Ok(Response::TokenSealed { token, minted }) => {
                                match crate::finish_token_arm(&user, &pw, token.expose(), minted) {
                                    Ok(()) => {
                                        let mut done = String::from(
                                            "keyring armed with a token; the login keyring was \
                                             re-keyed to it",
                                        );
                                        if let Some(notice) =
                                            crate::upgrade_notice::host_token_upgrade_notice()
                                        {
                                            done.push_str(". ");
                                            done.push_str(&notice.advice(&user));
                                        }
                                        (true, done)
                                    }
                                    Err(e) => (false, e),
                                }
                            }
                            Ok(resp) => map_sealed(resp),
                            Err(e) => (false, e),
                        };
                        with_seal_note(&user, armed)
                    }),
                );
            }
            Pending::RecoveryPw(None) => {
                // The CLI's floor and words, checked before the confirmation
                // so a passphrase irlumed would refuse is never asked twice
                // and never sent; an older irlumed does not check it.
                if let Some(what) = crate::recovery::setup_refusal(&buf) {
                    self.set_error(format!("{what}; aborted (nothing set)"));
                    return;
                }
                self.input = Some((
                    "Confirm recovery passphrase (••):".into(),
                    String::new(),
                    Pending::RecoveryPw(Some(zeroize::Zeroizing::new((*buf).clone()))),
                ));
            }
            Pending::RecoveryPw(Some(first)) => {
                if *buf != *first {
                    self.set_error("passphrases don't match; aborted");
                    return;
                }
                let req = Request::RecoverySetup {
                    user: self.user.clone(),
                    passphrase: irlume_common::SecretBytes::new(buf.as_bytes().to_vec()),
                };
                self.start_async("RecoverySetup", OpTag::Generic, req, map_ok);
            }
            Pending::RecoveryRestorePw => {
                if buf.is_empty() {
                    self.set_error("empty passphrase; aborted");
                    return;
                }
                let req = Request::RecoveryRestore {
                    user: self.user.clone(),
                    passphrase: irlume_common::SecretBytes::new(buf.as_bytes().to_vec()),
                };
                self.start_async("RecoveryRestore", OpTag::Generic, req, map_ok);
            }
        }
    }

    fn rename(&mut self, req: Request) {
        self.start_async("Rename", OpTag::Generic, req, map_ok);
    }

    /// New-profile guided enroll with an explicit name.
    fn start_enroll_named(&mut self, name: String) {
        if !self.daemon_gate(ResumeEnroll::Named(name.clone())) {
            return;
        }
        let user = self.user.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (st, pn) = (stop.clone(), name.clone());
        let generation = self.profile_generation;
        let viewfinder = !self.reduce_motion;
        std::thread::spawn(move || {
            enroll_worker_scoped(user, pn, None, ENROLL_SCANS, st, tx, generation, viewfinder)
        });
        self.log(
            '→',
            format!("guided enroll → '{name}' ({ENROLL_SCANS} scans)"),
        );
        self.enroll = Some(EnrollUi {
            generation,
            session_merge: None,
            rx,
            stop,
            profile: name,
            last: None,
            viewfinder: None,
            phase: EnrollmentPhase::default(),
            capture_framing: None,
            count: None,
            stalled: None,
            captured: 0,
            target: ENROLL_SCANS,
            base: 0,
            ambient_base: 0,
        });
        self.enrollment_result = None;
    }

    // ---- rendering --------------------------------------------------------

    fn frame_rows(&self, area: Rect) -> [Rect; 5] {
        let expanded = self.activity_open || self.act_scroll > 0 || self.op.is_some();
        if expanded {
            tui_rows_with_activity(area, ACTIVITY_EXPANDED_ROWS)
        } else {
            tui_rows(area)
        }
    }

    /// Render only the resize notice below the supported terminal size.
    fn draw_window(&self, f: &mut Frame) {
        let area = f.area();
        self.window_area.set(Some(area));
        self.click_targets.borrow_mut().clear();
        if window_fits(area) {
            self.draw(f);
            return;
        }
        f.render_widget(Clear, area);
        let mut lines = vec![
            Line::styled("Window too small", Style::new().fg(th().warn).bold()),
            Line::raw(""),
            Line::raw(format!("Minimum: {MIN_WINDOW_COLS} × {MIN_WINDOW_ROWS}")),
            Line::raw(format!("Current: {} × {}", area.width, area.height)),
            Line::raw(""),
            Line::raw("Enlarge the terminal to continue."),
        ];
        if self.enroll.is_some() {
            lines.push(Line::raw("Esc: request enrollment cancellation"));
        }
        lines.push(Line::raw(if self.op.is_some() {
            "q: exit (current task keeps running)"
        } else {
            "q: exit"
        }));
        let notice = Paragraph::new(lines).centered().wrap(Wrap { trim: false });
        let rows = notice.line_count(area.width).min(usize::from(u16::MAX)) as u16;
        let offset = area.height.saturating_sub(rows) / 2;
        f.render_widget(
            notice,
            Rect::new(
                area.x,
                area.y.saturating_add(offset),
                area.width,
                area.height.saturating_sub(offset),
            ),
        );
    }

    fn draw(&self, f: &mut Frame) {
        self.click_targets.borrow_mut().clear();
        if self.activity_history_open && !self.dialog_open() {
            self.draw_activity_history(f);
            return;
        }
        let [header, hint, body, activity, footer] = self.frame_rows(f.area());
        self.draw_header(f, header);
        self.draw_hint(f, hint);
        // Redesign: the body splits into a settings-app sidebar and the content
        // pane on a roomy terminal, collapsing to full-width content below
        // SIDEBAR_MIN_COLS (login greeters / TTYs / SSH at 80). Arrows/Tab and
        // sidebar clicks both drive `self.screen`; `body_split` is shared with
        // `on_click` so a click lands on exactly the row the eye sees.
        if self.is_first_run() {
            // A not-yet-enrolled user gets a focused front door: one screen, one
            // action, no 12-item sidebar to parse. Tab or [v] leaves it.
            self.draw_firstrun(f, body);
        } else {
            let (sidebar, content) = self.body_split(body);
            if let Some(sb) = sidebar {
                self.draw_sidebar(f, sb);
            }
            // `draw_content` already frames each screen in its own titled card,
            // so the content pane needs no extra border here.
            self.draw_content(f, content);
        }
        self.draw_activity(f, activity);
        self.draw_footer(f, footer);
        if let Some(err) = &self.error {
            self.error_modal(f, err);
        } else if let Some((prompt, buf, pending)) = &self.input {
            let shown = if pending.masked() {
                "•".repeat(buf.chars().count())
            } else {
                buf.clone()
            };
            // Prompt in the wrapping body (a long name/prompt would truncate as a
            // border title); the typed field on its own line below it.
            let prompt = self.webcam_setup_copy(matches!(pending, Pending::EnrollName), prompt);
            self.modal(
                f,
                "Input",
                &format!("{prompt}\n\n{shown}▏"),
                &[
                    ("[Esc] Cancel", KeyCode::Esc),
                    ("[Enter] Continue", KeyCode::Enter),
                ],
            );
        } else if let Some((what, verb, act)) = &self.confirm {
            // Question in the body so a long target name isn't clipped by the
            // single-line border title.
            let face_setup = match act {
                ConfirmAct::Sus(
                    Suspend::LoginEnable | Suspend::LoginEnableSudo | Suspend::LoginEnablePolkit,
                ) => true,
                ConfirmAct::Sus(Suspend::MoreAction(invocation)) => matches!(
                    invocation.action.args,
                    ["enroll"]
                        | ["enroll", "--reset"]
                        | ["login", "enable", "--with-sudo", "--with-polkit", "--apply"]
                ),
                _ => false,
            };
            let what = self.webcam_setup_copy(face_setup, what);
            self.modal(
                f,
                "Confirm",
                &what,
                &[
                    ("[Esc] Cancel", KeyCode::Esc),
                    (&format!("[y] {verb}"), KeyCode::Char('y')),
                ],
            );
        } else if let Some(prompt) = self.enroll.as_ref().and_then(|e| e.session_merge.as_ref()) {
            self.modal(f, "Already enrolled", &format!(
                "This capture matches '{}'. Improve Recognition for this person?\n\nNo scans have been saved. Continue with up to {} more scans, then save the completed capture.", prompt.profile, prompt.remaining), &[("[Esc] Cancel", KeyCode::Esc), ("[y] Continue", KeyCode::Char('y'))]);
        } else if let Some(mc) = &self.enroll_merge {
            // Keep the message in the wrapping body, not the border title (which
            // is a single line clamped to the box width and would truncate).
            let body = format!(
                "This capture matches '{}' on this account. Improve Recognition for this person instead of creating another profile?\n\nOne scan has been added; [y] keeps it and captures up to {} more. [n]/Esc cancels and removes that scan.",
                mc.profile, mc.remaining
            );
            self.modal(
                f,
                "Already enrolled",
                &body,
                &[
                    ("[Esc] Cancel", KeyCode::Esc),
                    ("[y] add scans", KeyCode::Char('y')),
                ],
            );
        }
        if self.live_overlay_visible() {
            self.modal(
                f,
                "Current observations",
                &self.live_details(),
                &[("[Esc / F4] Close", KeyCode::Esc)],
            );
        }
        // Tier two of the key-disclosure ladder; drawn last so it sits above
        // everything except nothing (help is always answerable).
        if let Some((query, selected)) = &self.more_actions {
            self.draw_more_actions(f, query, *selected);
        }
        if self.show_help {
            self.modal(
                f,
                "Keyboard and mouse",
                &self.help_body(),
                &[("[Esc] Close", KeyCode::Esc)],
            );
        }
        if let Some(selected) = self.sections.filter(|_| self.error.is_none()) {
            self.draw_sections(f, selected);
        }
    }

    /// A red, dismissible error banner centred on screen.
    fn error_modal(&self, f: &mut Frame, msg: &str) {
        self.modal(
            f,
            "⚠ Problem",
            &format!("{msg}\n\n[Esc] dismiss · arrows scroll"),
            &[("[Esc] Dismiss", KeyCode::Esc)],
        );
    }

    /// A brand-new user (face camera present, nothing enrolled yet, sitting on
    /// Welcome, no capture in flight) gets one focused screen with one action
    /// instead of the full sidebar. Tab moves off Welcome and restores the
    /// sidebar; `[v]` changes which technical sections Tab can reach.
    /// Fingerprint-only / no-camera hosts keep the classic Welcome, whose wording
    /// already adapts to their hardware.
    fn is_first_run(&self) -> bool {
        self.enroll.is_none()
            && self.enrollment_result.is_none()
            && self.screen == SC_WELCOME
            && self.caps.rgb
            && self.enrolled_known() == Some(false)
    }

    /// The first-run front door: a single "scan your face" call to action, the
    /// three steps of what happens, and the reassurance that the password never
    /// stops working. Deliberately no sidebar — nothing to parse on run one.
    fn draw_firstrun(&self, f: &mut Frame, area: Rect) {
        let raw_title = format!(
            " Set up face unlock · daemon {} · F4 details ",
            self.daemon_state_label()
        );
        let title = fit_border_title_with_f4(&raw_title, usize::from(area.width.saturating_sub(2)));
        let hpad = if area.width >= 50 { 2 } else { 1 };
        let block = Block::bordered()
            .title(title.clone())
            .title_bottom(if self.focused_action().is_some() {
                " PgUp/Dn read · F6 back "
            } else {
                " F6 controls · wheel to read "
            })
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(th().accent))
            .padding(ratatui::widgets::Padding::new(
                hpad,
                hpad,
                u16::from(area.height >= 8),
                0,
            ));
        let inner = block.inner(area);
        f.render_widget(block, area);
        self.hit_border_text(area, &title, "F4 details", Click::Key(KeyCode::F(4)));
        let spacer = u16::from(inner.height >= 6);
        let [button_area, _, guidance] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(spacer),
            Constraint::Min(0),
        ])
        .areas(inner);
        // The only primary action stays visible even with a one-line guidance
        // viewport. Its hit region is the rendered button, not blank row space.
        let button = Line::from(Span::styled(" [e] Scan my face ", th().chip));
        let button_area = Rect::new(
            button_area.x,
            button_area.y,
            button_area.width.min(button.width() as u16),
            button_area.height,
        );
        f.render_widget(Paragraph::new(button), button_area);
        self.hit(button_area, Click::Key(KeyCode::Char('e')));
        let camera = if self.caps.ir_pair {
            "Private, local enrollment with your RGB + infrared cameras."
        } else {
            "Private, local enrollment with your RGB camera."
        };
        let webcam_only = self.observed_webcam_only();
        let mut lines = vec![Line::raw(camera)];
        if webcam_only {
            lines.extend(WEBCAM_ONLY_NOTICE.lines().map(Line::raw));
        } else {
            lines.push(Line::raw(
                "Your password remains available during and after setup.",
            ));
        }
        lines.extend([
            Line::raw(""),
            Line::raw("1  Look at the camera"),
            Line::raw("2  Follow the cues"),
            Line::raw(if webcam_only {
                "3  Finish setup"
            } else {
                "3  Finish login setup"
            }),
            Line::raw(""),
            Line::raw("F3 chooses a section; Tab goes to the next section."),
            Line::raw("v shows or hides technical tools."),
        ]);
        self.draw_action_paragraph(f, guidance, lines, &[]);
    }

    /// The left navigation rail: the visible screens grouped Setup / System /
    /// Advanced, current screen marked with an accent bar. This renders the same
    /// `self.visible` / `self.screen` model the horizontal step-walk used, so
    /// Tab and the arrows keep working unchanged.
    /// The grouped rail as a flat row list. Shared by `draw_sidebar` (render)
    /// and `on_click` (hit-testing) so the two never drift.
    fn sidebar_rows(&self) -> Vec<SidebarRow> {
        let groups: [(&str, &[usize]); 3] = [
            (
                "Setup",
                &[
                    SC_WELCOME,
                    SC_PROFILES,
                    SC_FINGERPRINT,
                    SC_KEYRING,
                    SC_RECOVERY,
                    SC_PAM,
                ],
            ),
            ("System", &[SC_REPAIR, SC_CAMERAS]),
            ("Advanced", &[SC_SETTINGS]),
        ];
        let mut rows: Vec<SidebarRow> = Vec::new();
        for (name, members) in groups {
            let shown = members.iter().copied().filter(|s| self.visible.contains(s));
            let mut any = false;
            for s in shown {
                if !any {
                    if !rows.is_empty() {
                        rows.push(SidebarRow::Blank);
                    }
                    rows.push(SidebarRow::Group(name));
                    any = true;
                }
                rows.push(SidebarRow::Nav(s));
            }
        }
        rows
    }

    fn sidebar_nav_label(&self, screen: usize) -> String {
        if screen != SC_REPAIR {
            return SCREENS[screen].to_string();
        }
        let mut issues = self
            .repair
            .iter()
            .filter(|c| c.sev == Sev::Fail || c.sev == Sev::Warn)
            .count();
        if !self.daemon_up && issues == 0 {
            issues = 1;
        }
        if issues == 0 {
            SCREENS[screen].to_string()
        } else {
            format!("{}  {issues}", SCREENS[screen])
        }
    }

    fn draw_sidebar(&self, f: &mut Frame, area: Rect) {
        let lines: Vec<Line> = self
            .sidebar_rows()
            .into_iter()
            .map(|r| match r {
                SidebarRow::Blank => Line::raw(""),
                SidebarRow::Group(name) => Line::from(Span::styled(
                    format!(" {name}"),
                    Style::new().dim().add_modifier(Modifier::BOLD),
                )),
                SidebarRow::Nav(s) if s == self.screen => {
                    let digit = section_digit(s)
                        .map(|d| format!(" {d} "))
                        .unwrap_or_else(|| " ".into());
                    Line::from(vec![
                        Span::styled("▎", Style::new().fg(th().accent)),
                        Span::styled(digit, Style::new().dim()),
                        Span::styled(
                            self.sidebar_nav_label(s),
                            Style::new().fg(th().accent).add_modifier(Modifier::BOLD),
                        ),
                    ])
                }
                SidebarRow::Nav(s) => {
                    let prefix = section_digit(s)
                        .map(|d| format!("  {d} "))
                        .unwrap_or_else(|| "  ".into());
                    Line::from(Span::styled(
                        format!("{prefix}{}", self.sidebar_nav_label(s)),
                        Style::new().dim(),
                    ))
                }
            })
            .collect();
        let blk = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().dim());
        let offset = self.sidebar_offset(blk.inner(area).height);
        f.render_widget(
            Paragraph::new(lines).scroll((offset as u16, 0)).block(blk),
            area,
        );
    }

    fn sidebar_offset(&self, height: u16) -> usize {
        let rows = self.sidebar_rows();
        let selected = rows
            .iter()
            .position(|row| matches!(row, SidebarRow::Nav(screen) if *screen == self.screen))
            .unwrap_or(0);
        selected
            .saturating_sub(usize::from(height.saturating_sub(1)))
            .min(rows.len().saturating_sub(usize::from(height)))
    }

    /// Split the body area into (optional sidebar, content). Shared by `draw`
    /// and `on_click`. Returns no sidebar on the first-run front door or a
    /// narrow terminal, where the content takes the whole body.
    fn body_split(&self, body: Rect) -> (Option<Rect>, Rect) {
        if self.is_first_run() || body.width < SIDEBAR_MIN_COLS {
            return (None, body);
        }
        let [sidebar, content] =
            Layout::horizontal([Constraint::Length(22), Constraint::Min(20)]).areas(body);
        (Some(sidebar), content)
    }

    /// Record a clickable content region for this frame.
    fn hit(&self, rect: Rect, c: Click) {
        self.click_targets.borrow_mut().push((rect, c));
    }

    /// Record a clickable region on a block's top border where `needle` appears
    /// inside `title` (one column past the left corner).
    fn hit_border_text(&self, area: Rect, title: &str, needle: &str, click: Click) {
        if area.height == 0 || area.width < 3 {
            return;
        }
        let Some(index) = title.find(needle) else {
            return;
        };
        let left = u16::try_from(Line::raw(&title[..index]).width()).unwrap_or(u16::MAX);
        let width = u16::try_from(Line::raw(needle).width()).unwrap_or(u16::MAX);
        let max_x = area.right().saturating_sub(1);
        let x = area.x.saturating_add(1).saturating_add(left);
        if x >= max_x {
            return;
        }
        let rect = Rect::new(x, area.y, width.min(max_x.saturating_sub(x)), 1);
        if !rect.is_empty() {
            self.hit(rect, click);
        }
    }

    fn live_overlay_visible(&self) -> bool {
        self.show_live
            && self.error.is_none()
            && self.input.is_none()
            && self.confirm.is_none()
            && self.enroll_merge.is_none()
            && !self.show_help
            && self
                .enroll
                .as_ref()
                .is_none_or(|enroll| enroll.session_merge.is_none())
    }

    fn daemon_ready_observed(&self) -> Option<bool> {
        self.live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
            .filter(|live| {
                live.tracking_available && live.stage != irlume_common::live::LiveStage::Unknown
            })
            .map(|live| live.stage == irlume_common::live::LiveStage::Ready)
    }

    fn dialog_open(&self) -> bool {
        self.error.is_some()
            || self.input.is_some()
            || self.confirm.is_some()
            || self.enroll_merge.is_some()
            || self.show_help
            || self.show_live
            || self
                .enroll
                .as_ref()
                .is_some_and(|e| e.session_merge.is_some())
    }

    fn enrollment_result_is_exposed(&self) -> bool {
        self.enroll.is_none()
            && !self.dialog_open()
            && !self.activity_history_open
            && self.more_actions.is_none()
            && self.sections.is_none()
    }

    fn on_scroll(&mut self, col: u16, row: u16, area: Rect, direction: i32) {
        if self.activity_history_open && !self.dialog_open() {
            self.activity.scroll(if direction < 0 {
                KeyCode::Up
            } else {
                KeyCode::Down
            });
            return;
        }
        if self.sections.is_some() && !self.dialog_open() {
            if Self::sections_rect(area).contains((col, row).into()) {
                self.on_key(if direction < 0 {
                    KeyCode::Up
                } else {
                    KeyCode::Down
                });
            }
            return;
        }
        if self.dialog_open() {
            let (bounds, max) = self.dialog_view.get();
            if bounds.contains((col, row).into()) {
                let scroll = self.dialog_scroll.get();
                self.dialog_scroll.set(
                    if direction < 0 {
                        scroll.saturating_sub(1)
                    } else {
                        scroll.saturating_add(1)
                    }
                    .min(max),
                );
            }
            return;
        }
        if self.more_actions.is_some() {
            if Self::more_actions_rect(area).contains((col, row).into()) {
                self.on_key(if direction < 0 {
                    KeyCode::Up
                } else {
                    KeyCode::Down
                });
            }
            return;
        }
        let [_, _, body, activity, _] = self.frame_rows(area);
        if activity.contains((col, row).into()) {
            if direction < 0 {
                self.activity_open = true;
                self.act_scroll = (self.act_scroll + 1).min(self.act_max());
            } else {
                self.act_scroll = self.act_scroll.saturating_sub(1);
            }
            return;
        }
        if self.op.is_some() || self.enroll.is_some() {
            return;
        }
        let (_, content) = self.body_split(body);
        if !content.contains((col, row).into()) {
            return;
        }
        let (screen, bounds, scroll, max) = self.page_view.get();
        if screen == self.screen && bounds.contains((col, row).into()) {
            let next = if direction < 0 {
                scroll.saturating_sub(1)
            } else {
                scroll.saturating_add(1)
            }
            .min(max);
            self.page_view.set((screen, bounds, next, max));
            return;
        }
        // Diagnostics' rows are inside its page view, so the wheel reads
        // that page rather than moving its selection.
        let (selected, len) = match self.screen {
            SC_PROFILES => {
                let len = self.rows().len();
                (&mut self.sel, len)
            }
            SC_CAMERAS => (&mut self.cam_sel, self.pairs.len()),
            SC_WELCOME => {
                let len = self.hub_rows().len();
                (&mut self.hub_sel, len)
            }
            _ => return,
        };
        *selected = if direction < 0 {
            selected.saturating_sub(1)
        } else {
            selected.saturating_add(1)
        }
        .min(len.saturating_sub(1));
    }

    /// Map a mouse click (or touchscreen tap, delivered as the same left-click)
    /// to an action: a sidebar row jumps to that screen, a footer chip or the
    /// first-run button replays its key. Clicks while a modal/flow owns the
    /// screen are ignored.
    fn on_click(&mut self, col: u16, row: u16, area: Rect) {
        let last_click = self.repair_click.take();
        if self.activity_history_open && !self.dialog_open() {
            let key = self
                .click_targets
                .borrow()
                .iter()
                .find_map(|(rect, click)| {
                    if rect.contains((col, row).into()) {
                        if let Click::DialogKey(key) = click {
                            return Some(*key);
                        }
                    }
                    None
                });
            if let Some(key) = key {
                self.on_key(key);
            }
            return;
        }
        // Only the top overlay registers targets; background clicks never
        // dismiss a warning, approve an action or navigate behind a dialog.
        if self.dialog_open() || self.more_actions.is_some() || self.sections.is_some() {
            let target = self
                .click_targets
                .borrow()
                .iter()
                .find_map(|(r, c)| r.contains((col, row).into()).then_some(*c));
            match target {
                Some(Click::DialogKey(key)) => self.on_key(key),
                Some(Click::ActionRow(index)) => {
                    if let Some((query, selected)) = self.more_actions.as_mut() {
                        if index < actions::matching(query).len() {
                            *selected = index;
                        }
                    }
                }
                Some(Click::SectionRow(index)) if !self.dialog_open() => {
                    if let Some(&screen) = self.visible.get(index) {
                        self.sections = None;
                        self.enter_screen(screen);
                    }
                }
                _ => {}
            }
            return;
        }
        // Activity remains usable while a camera/daemon operation owns normal
        // input, matching PgUp and [A]. Resolve that one safe disclosure before
        // the flow gate; it never starts, cancels, or confirms an operation.
        let activity_hit = self.click_targets.borrow().iter().find_map(|(r, c)| {
            if col >= r.x && col < r.x + r.width && row >= r.y && row < r.y + r.height {
                if let Click::Key(key @ (KeyCode::Char('A' | 'L') | KeyCode::F(4))) = c {
                    return Some(*key);
                }
            }
            None
        });
        if activity_hit.is_some()
            && !self.show_help
            && self.more_actions.is_none()
            && self.error.is_none()
            && self.input.is_none()
            && self.confirm.is_none()
            && self.enroll_merge.is_none()
        {
            if let Some(key) = activity_hit {
                self.on_key(key);
            }
            return;
        }
        if self.enroll.is_some() || self.op.is_some() {
            // Only the visible flow footer can cancel/exit. In particular,
            // normal page controls and the header never act behind a flow.
            // The footer registers Esc (cancel enrollment) or q (quit
            // during a task); nothing else is clickable behind a flow.
            let flow_control = self
                .click_targets
                .borrow()
                .iter()
                .find_map(|(rect, click)| match click {
                    Click::Key(key @ (KeyCode::Esc | KeyCode::Char('q')))
                        if rect.contains((col, row).into()) =>
                    {
                        Some(*key)
                    }
                    _ => None,
                });
            if let Some(key) = flow_control {
                self.on_key(key);
            }
            return;
        }
        if self.more_actions.is_some()
            || self.show_help
            || self.error.is_some()
            || self.input.is_some()
            || self.confirm.is_some()
            || self.enroll_merge.is_some()
        {
            return;
        }
        // Selecting a Diagnostics check moves the open check, so the second
        // click of a double click can land on another row or on a fix's
        // action row. It stays on the check the first click selected: a
        // second click is Enter, never a fix (ADR-0030 §1.1).
        let repeat = last_click
            .filter(|&(x, y, at, _)| {
                self.screen == SC_REPAIR
                    && (x, y) == (col, row)
                    && self.now().saturating_duration_since(at)
                        <= Duration::from_millis(DOUBLE_CLICK_MS)
            })
            .map(|(_, _, _, i)| Click::Select(i));
        // Content regions registered during render (footer chips, first-run
        // button). Copy out before acting so the RefCell borrow is released.
        let hit = repeat.or_else(|| {
            self.click_targets
                .borrow()
                .iter()
                .find(|(r, _)| {
                    col >= r.x && col < r.x + r.width && row >= r.y && row < r.y + r.height
                })
                .map(|(_, c)| *c)
        });
        if let Some(c) = hit {
            // A pointer-selected row or action owns the click. In particular,
            // an existing row's Enter must not activate a different F6 action.
            if !matches!(c, Click::Key(KeyCode::F(6))) {
                self.action_focus = None;
                self.action_reveal.set(false);
            }
            match c {
                Click::Key(kc) => self.on_key(kc),
                Click::DialogKey(_) | Click::ActionRow(_) | Click::SectionRow(_) => {}
                Click::Hub(i) => {
                    if let Some((_, _, target)) = self.hub_rows().get(i).copied() {
                        self.hub_sel = i;
                        self.enter_screen(target);
                    }
                }
                Click::Select(i) => match self.screen {
                    // A second click on the selected check is Enter: it
                    // opens or closes the check in place, never its fix
                    // (ADR-0030 §1.1; the fix stays behind `f` and its
                    // confirmation).
                    SC_REPAIR if i < self.repair.len() => {
                        if self.repair_sel == i {
                            self.on_key(KeyCode::Enter);
                        } else {
                            self.repair_sel = i;
                            self.repair_reveal.set(true);
                        }
                        self.repair_click = Some((col, row, self.now(), i));
                    }
                    SC_CAMERAS if i < self.pairs.len() => {
                        if self.cam_sel == i {
                            self.on_key(KeyCode::Enter);
                        } else {
                            self.cam_sel = i;
                        }
                    }
                    // A second click on the selected row is Enter.
                    SC_PROFILES if i < self.rows().len() => {
                        if self.sel == i {
                            self.on_key(KeyCode::Enter);
                        } else {
                            self.sel = i;
                        }
                    }
                    _ => {}
                },
            }
            return;
        }
        // Sidebar rail.
        let [_, _, body, _, _] = self.frame_rows(area);
        let (sidebar, _content) = self.body_split(body);
        let Some(sb) = sidebar else { return };
        let inner = Block::bordered().inner(sb);
        let in_inner = col >= inner.x
            && col < inner.x + inner.width
            && row >= inner.y
            && row < inner.y + inner.height;
        if !in_inner {
            return;
        }
        let idx = (row - inner.y) as usize + self.sidebar_offset(inner.height);
        if let Some(SidebarRow::Nav(s)) = self.sidebar_rows().get(idx).copied() {
            self.enter_screen(s);
        }
    }

    fn draw_header(&self, f: &mut Frame, area: Rect) {
        // Slim one-line title bar. On a wide terminal the sidebar shows position;
        // on a narrow terminal a compact N/M location keeps orientation without
        // presenting the persistent settings app as a wizard.
        let mut left = vec![Span::styled(" irlume ", th().chip), Span::raw("  ")];
        if (60..SIDEBAR_MIN_COLS).contains(&area.width) {
            left.push(Span::styled(
                format!(
                    "{}/{} · ",
                    self.visible
                        .iter()
                        .position(|&s| s == self.screen)
                        .map_or(1, |p| p + 1),
                    self.visible.len()
                ),
                Style::new().dim(),
            ));
        }
        left.push(Span::styled(
            SCREENS[self.screen],
            Style::new().fg(th().accent).add_modifier(Modifier::BOLD),
        ));
        // Give the page title and Exit separate rectangles. A long account
        // name must never overwrite either on a compact terminal.
        let exit_span = Span::styled(" ✕ Exit (q) ", th().chip);
        let exit_width = (exit_span.width() as u16).min(area.width);
        let exit = Rect::new(
            area.right().saturating_sub(exit_width),
            area.y,
            exit_width,
            area.height,
        );
        let title = Line::from(left);
        let remaining = area.width.saturating_sub(exit_width);
        let account = if self.advanced {
            format!("advanced (v) · {} ", self.user)
        } else {
            format!("{} ", self.user)
        };
        let account_width = (Span::raw(&account).width().min(u16::MAX as usize) as u16).min(
            remaining
                .saturating_sub((title.width().min(u16::MAX as usize) as u16).saturating_add(1)),
        );
        let title_area = Rect::new(
            area.x,
            area.y,
            remaining.saturating_sub(account_width),
            area.height,
        );
        let account_area = Rect::new(title_area.right(), area.y, account_width, area.height);
        f.render_widget(Paragraph::new(title), title_area);
        f.render_widget(
            Paragraph::new(account)
                .style(Style::new().dim())
                .right_aligned(),
            account_area,
        );
        f.render_widget(Paragraph::new(exit_span), exit);
        self.hit(exit, Click::Key(KeyCode::Char('q')));
    }

    /// A single plain-language line under the header: what THIS tab is for and
    /// the one thing to do here. The whole point is that a first-time user never
    /// lands on a screen not knowing why they're there: no jargon, names the key.
    fn draw_hint(&self, f: &mut Frame, area: Rect) {
        // During a capture the whole UI is about holding still; don't distract.
        // Kept to ~72 chars so it never wraps off this single row on an 80-col
        // terminal (the "  ℹ " prefix eats ~4). Each names the key to press.
        //
        // The four setup screens key their hint off observed state: a fixed
        // "go configure this" line told a fully configured user to redo every
        // step, which reads as "your setup did not take". Unknown state
        // (daemon unreachable, sweep not landed) asserts neither direction;
        // the tri-state rule the rest of this file follows.
        let text = if self.enroll.is_some() {
            "Follow the guide. Progress counts accepted scans."
        } else {
            match self.screen {
                SC_WELCOME => match self.enrolled_known() {
                    Some(true) => "Live status and the next recommended action.",
                    Some(false) => "Set up face unlock while keeping password access available.",
                    None => "Checking face authentication and system status.",
                },
                SC_REPAIR => "System health, clear explanations, and focused repairs.",
                SC_CAMERAS => "The cameras your face can sign in with; names are for you, the USB identity is what is checked.",
                SC_PROFILES => "Manage enrolled faces and improve recognition over time.",
                SC_KEYRING => match self.keyring_armed {
                    Some(true) => "Face or fingerprint login can open the password wallet.",
                    Some(false) => "Connect biometric login to the password wallet.",
                    None => "Checking password-wallet integration.",
                },
                SC_RECOVERY => match self.recovery.map(|r| r.recovery_set) {
                    Some(true) => "A recovery passphrase protects access if the TPM seal changes.",
                    Some(false) => "Add a recovery passphrase to protect the enrollment.",
                    None => "Checking enrollment recovery.",
                },
                SC_FINGERPRINT => "Manage fingerprint as an optional companion unlock method.",
                SC_PAM => match self.login_wired_known() {
                    Some(true) => "Face authentication is connected to system login surfaces.",
                    Some(false) => "Connect face authentication to login and the lock screen.",
                    None => "Checking login, lock-screen, and application integration.",
                },
                SC_SETTINGS => "Security preferences and per-service consent behavior.",
                SC_DONE => "Legacy setup summary; Overview now carries completion status.",
                _ => "",
            }
        };
        let line = Line::from(vec![
            Span::styled(
                "  ℹ ",
                Style::new().fg(th().accent).add_modifier(Modifier::BOLD),
            ),
            Span::styled(text, Style::new().fg(th().accent)),
        ]);
        f.render_widget(Paragraph::new(line), area);
    }

    fn draw_content(&self, f: &mut Frame, area: Rect) {
        let (screen, _, scroll, max) = self.page_view.get();
        self.page_view.set((screen, Rect::default(), scroll, max));
        let blk = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(th().accent))
            // Breathing room (whitespace over chrome): content never touches
            // the frame.
            .padding(ratatui::widgets::Padding::new(
                2,
                2,
                u16::from(area.height >= 6),
                0,
            ));
        // During enrollment the observation caption gives way to the
        // capture flow, but the daemon's state stays visible (ADR-0030
        // §1.9): a daemon that stops mid-capture must not vanish from view.
        let raw_obs_title = if self.enroll.is_none() {
            self.page_observation()
        } else {
            format!(
                " daemon {} · enrolling · F4 details ",
                self.daemon_state_label()
            )
        };
        let obs_title =
            fit_border_title_with_f4(&raw_obs_title, usize::from(area.width.saturating_sub(2)));
        let blk = blk.title(obs_title.clone());
        let inner = blk.inner(area);
        f.render_widget(blk.clone(), area);
        self.hit_border_text(area, &obs_title, "F4 details", Click::Key(KeyCode::F(4)));
        if self.enroll.is_some() {
            self.draw_enroll(f, inner);
            return;
        }
        if let Some(result) = &self.enrollment_result {
            self.draw_enrollment_result(f, inner, result);
            return;
        }
        match self.screen {
            SC_WELCOME => self.draw_welcome(f, inner),
            SC_REPAIR => self.draw_repair(f, inner),
            SC_CAMERAS => self.draw_cameras(f, inner),
            SC_PROFILES => self.draw_profiles(f, inner),
            SC_KEYRING => self.draw_keyring(f, inner),
            SC_RECOVERY => self.draw_recovery(f, inner),
            SC_FINGERPRINT => self.draw_fingerprint(f, inner),
            SC_PAM => self.draw_pam(f, inner),
            SC_SETTINGS => self.draw_settings(f, inner),
            _ => self.draw_done(f, inner),
        }
        let (screen, bounds, scroll, max) = self.page_view.get();
        let has_viewport = screen == self.screen && !bounds.is_empty();
        let scroll_cue = (has_viewport && max > 0).then(|| {
            if scroll == 0 {
                "▼ more below".to_string()
            } else if scroll >= max {
                "▲ more above".to_string()
            } else {
                let pct = ((u32::from(scroll) * 100) / u32::from(max.max(1))).clamp(1, 99);
                format!("▲▼ {pct}%")
            }
        });
        if let Some((_, label)) = self.focused_action() {
            let action_title = format!(" Action: {label} ");
            let inner_border_w = usize::from(area.width.saturating_sub(2));
            let action_w = Line::raw(&action_title).width();
            let right_hint = match (scroll_cue, has_viewport) {
                (Some(cue), true) => format!(" {cue} · ↑↓ · Enter · PgUp/Dn "),
                (None, true) => " ↑↓ · Enter · PgUp/Dn ".to_string(),
                (_, false) => " ↑↓ · Enter · F6 back ".to_string(),
            };
            let blk = blk.title_bottom(action_title);
            let blk = if action_w + 1 + Line::raw(&right_hint).width() <= inner_border_w {
                blk.title_bottom(Line::raw(right_hint).right_aligned())
            } else {
                blk
            };
            f.render_widget(blk, area);
        } else if let Some(cue) = scroll_cue {
            f.render_widget(
                blk.title_bottom(format!(" {cue} · Wheel scroll · F6 keyboard controls ")),
                area,
            );
        }
    }

    fn draw_enroll(&self, f: &mut Frame, area: Rect) {
        use framing_viewfinder::Guide;

        let e = self.enroll.as_ref().unwrap();
        let now = self.now();
        let fresh = |sampled_at| {
            now.checked_duration_since(sampled_at)
                .is_some_and(|age| age < Duration::from_secs(2))
        };
        let r = e.last.as_ref().filter(|(_, at)| fresh(*at)).map(|(r, _)| r);
        let framing_marker = e
            .viewfinder
            .as_ref()
            .and_then(|sample| sample.position.filter(|_| fresh(sample.sampled_at)));
        let captured = e.captured + e.base;
        let total = e.target + e.base;
        let cue = if e.stalled.is_some() {
            Line::from(Span::styled(
                "Camera guide not answering; this is not about your face or lighting.",
                Style::new().fg(th().err).bold(),
            ))
        } else if e.session_merge.is_some() {
            Line::from(Span::styled(
                "Waiting for confirmation",
                Style::new().bold(),
            ))
        } else if e.phase == EnrollmentPhase::Authorizing {
            Line::from(Span::styled(
                "Approve the system dialog if prompted",
                Style::new().bold(),
            ))
        } else if e.phase == EnrollmentPhase::LegacyScan {
            Line::from(Span::styled("Working on scan", Style::new().bold()))
        } else if e.phase == EnrollmentPhase::Capturing {
            let status = if captured >= total {
                "Finishing enrollment…"
            } else {
                "Keep facing the camera and hold still"
            };
            Line::from(Span::styled(status, Style::new().bold()))
        } else if let Some(count) = e.count {
            Line::from(Span::styled(
                format!("Hold still · {count}"),
                Style::new().bold(),
            ))
        } else {
            let guidance = r
                .map(|report| {
                    framing_marker
                        .and_then(|position| framing_direction(report, position))
                        .map(str::to_owned)
                        .unwrap_or_else(|| report.guidance.clone())
                })
                .unwrap_or_else(|| {
                    if e.last.is_some() {
                        return "Waiting for a fresh position…".into();
                    }
                    let spinner = if self.reduce_motion {
                        "·"
                    } else {
                        SPIN[self.spin]
                    };
                    format!("{spinner} Starting camera…")
                });
            Line::from(Span::styled(guidance, Style::new().bold()))
        };
        let guide = if !self.reduce_motion && f.area().width >= SIDEBAR_MIN_COLS && area.width >= 68
        {
            let marker = match e.phase {
                EnrollmentPhase::Framing if e.stalled.is_none() => framing_marker,
                EnrollmentPhase::Capturing if e.session_merge.is_none() && captured < total => {
                    e.capture_framing.and_then(|(position, sampled)| {
                        let now = irlume_common::enrollment_monotonic_ms()?;
                        irlume_common::enrollment_framing_is_fresh(sampled, now).then_some(position)
                    })
                }
                _ => None,
            };
            Guide::Frame(marker)
        } else {
            Guide::TextOnly
        };
        let detail = if let Some(error) = &e.stalled {
            format!("Check: journalctl -u irlumed -n 50 ({error})")
        } else if e.phase == EnrollmentPhase::LegacyScan {
            "Approve the system dialog if prompted".into()
        } else {
            String::new()
        };
        draw_enrollment_panel(f, area, cue, (captured, total), &e.profile, detail, guide);
    }

    fn draw_enrollment_result(&self, f: &mut Frame, area: Rect, result: &EnrollmentResultView) {
        use framing_viewfinder::Guide;

        let cue = Line::from(Span::styled(result.message, Style::new().bold()));
        let guide = if !self.reduce_motion && f.area().width >= SIDEBAR_MIN_COLS && area.width >= 68
        {
            Guide::Frame(None)
        } else {
            Guide::TextOnly
        };
        draw_enrollment_panel(
            f,
            area,
            cue,
            (result.captured, result.total),
            &result.profile,
            String::new(),
            guide,
        );
    }

    fn draw_profiles(&self, f: &mut Frame, area: Rect) {
        // Whether the added cameras could be read, and this session's last
        // recognition test, sit under the list, not in it: a full list
        // cannot push them off the pane (the List draws nothing after the
        // selected row once it scrolls), and they stay while the listing
        // reloads after the test or cannot be read. Each wraps under its
        // own start; a bounded footer shows when more text was truncated.
        let inner = area.width.saturating_sub(2);
        let mut footer = Vec::new();
        // Without the added-camera store every profile would look as if
        // it had its primary camera only (ADR-0030 §1.6).
        if let Some(err) = &self.camera_store_error {
            let mut facts = vec!["⚠ added cameras could not be read".to_string()];
            facts.extend(camera_store_cause(err).map(String::from));
            footer.extend(fact_lines(
                &facts,
                usize::from(inner),
                Style::new().fg(th().warn),
            ));
        }
        footer.extend(self.recognition_test_line());
        let area = if footer.is_empty() {
            area
        } else {
            let footer = Paragraph::new(footer).wrap(Wrap { trim: false });
            let lines = footer.line_count(inner);
            let height = u16::try_from(lines)
                .unwrap_or(u16::MAX)
                .min(area.height / 2);
            let [list, _, strip] = Layout::vertical([
                Constraint::Min(0),
                Constraint::Length(1),
                Constraint::Length(height),
            ])
            .areas(area);
            let text_area = Rect {
                x: strip.x.saturating_add(2),
                width: inner,
                ..strip
            };
            f.render_widget(footer, text_area);
            if lines > usize::from(text_area.height) && !text_area.is_empty() {
                // Clear the whole row so no half of a wide glyph survives the marker.
                let overflow = Rect {
                    y: text_area.bottom().saturating_sub(1),
                    height: 1,
                    ..text_area
                };
                f.render_widget(Clear, overflow);
                f.render_widget(Paragraph::new("…"), overflow);
            }
            list
        };
        let rows = self.rows();
        // An added camera whose profile is gone still lists (and can be
        // removed) with no profile beside it.
        if rows.is_empty() {
            // The list loads in the background (a TPM unseal, seconds on slow
            // TPMs). Until it lands, an empty list is "not loaded yet", and
            // saying "no profiles" would tell an enrolled user their face is
            // gone every time they open this tab.
            let msg = if self.profiles_load.is_some() {
                "\nLoading profiles… (decrypting the enrollment under the TPM key)".to_string()
            } else if let Some(err) = &self.enroll_error {
                // The load FAILED (daemon up, enrollment unreadable). The [e]
                // prompt here invited overwriting an enrollment that exists;
                // Repair carries the recovery guidance.
                format!(
                    "\nProfile list unreadable: {err}\n\nDo not re-enroll over it; see Diagnostics first."
                )
            } else if !self.profiles_loaded {
                // Never answered (daemon unreachable): the enrollment may
                // exist and be fine, so no "none" and no enroll prompt.
                "\nProfile list not read yet: irlumed is not reachable, so nothing is known about your enrollment.\n\nStart the daemon from Diagnostics and this list loads by itself."
                    .to_string()
            } else {
                "\nNo face profiles yet.\n\nPress [e] to enroll; irlume will guide your framing and capture automatically."
                    .to_string()
            };
            f.render_widget(Paragraph::new(msg).wrap(Wrap { trim: false }).dim(), area);
            return;
        }
        let mut action_lines = Vec::new();
        let mut action_targets = Vec::new();
        push_action_row(
            &mut action_lines,
            &mut action_targets,
            &[
                ("e", "enroll"),
                ("a", "improve"),
                ("n", "rename"),
                ("d", "delete"),
                ("i", "test"),
            ],
            area.width,
        );
        let action_h = u16::try_from(action_lines.len()).unwrap_or(0);
        let area = if action_h > 0 && area.height >= action_h.saturating_add(14) {
            let [list, _, actions_area] = Layout::vertical([
                Constraint::Min(0),
                Constraint::Length(1),
                Constraint::Length(action_h),
            ])
            .areas(area);
            let focused_key = self
                .focused_action()
                .and_then(|(key, _)| footer_keycode(key));
            for (row_idx, line) in action_lines.into_iter().enumerate() {
                let y = actions_area.y.saturating_add(row_idx as u16);
                let row_rect = Rect::new(actions_area.x, y, actions_area.width, 1);
                let line = match action_targets.iter().find(|target| {
                    target.line == row_idx
                        && matches!(target.click, Click::Key(k) if Some(k) == focused_key)
                }) {
                    Some(PageTarget {
                        columns: Some(columns),
                        ..
                    }) => highlight_columns(line, *columns),
                    Some(_) => line.style(selected_style()),
                    None => line,
                };
                f.render_widget(Paragraph::new(line), row_rect);
            }
            for target in &action_targets {
                let y = actions_area.y.saturating_add(target.line as u16);
                if y >= actions_area.bottom() {
                    continue;
                }
                let hit = match target.columns {
                    Some((start, end)) => Rect::new(
                        actions_area.x.saturating_add(start),
                        y,
                        end.saturating_sub(start)
                            .min(actions_area.width.saturating_sub(start)),
                        1,
                    ),
                    None => Rect::new(actions_area.x, y, actions_area.width, 1),
                };
                if !hit.is_empty() {
                    self.hit(hit, target.click);
                }
            }
            list
        } else {
            area
        };
        let width = usize::from(area.width);
        let utc_offset = |at| self.utc_offset(at);
        let items: Vec<ListItem> = rows
            .iter()
            .enumerate()
            .map(|(idx, row)| {
                let selected = idx == self.sel;
                let lines = self.face_row_lines(*row, width, &utc_offset);
                let lines = lines
                    .into_iter()
                    .map(|line| {
                        let clipped = clip_line(line, width);
                        if selected {
                            Line::from(
                                clipped
                                    .spans
                                    .into_iter()
                                    .map(|span| Span::raw(span.content))
                                    .collect::<Vec<_>>(),
                            )
                        } else {
                            clipped
                        }
                    })
                    .collect::<Vec<_>>();
                ListItem::new(lines)
            })
            .collect();
        // Every row's height, from the items as drawn, for the hit targets.
        let heights: Vec<u16> = items
            .iter()
            .map(|item| u16::try_from(item.height()).unwrap_or(u16::MAX))
            .collect();
        // Windows-Hello-style enrollment guidance (selection never reaches
        // these: `sel` is clamped to the real rows above).
        let mut items = items;
        items.push(ListItem::new(Line::raw("")));
        items.push(ListItem::new(
            "  One profile per person sharing this Linux account (up to 3).",
        ));
        items.push(ListItem::new(
            "  Each enrolled person can authenticate as this account.",
        ));
        // Pre-split like the two lines below: ratatui Lists never wrap a
        // ListItem, so one long line here was clipped at the terminal edge
        // and the sentence ended mid-word at every width. 74 columns is the
        // budget (80-col terminal minus borders and padding).
        items.push(ListItem::new(Line::from(Span::styled(
            "  Tips: look different sometimes (glasses, low light)? Add scans with",
            Style::new().dim(),
        ))));
        items.push(ListItem::new(Line::from(Span::styled(
            "  Improve Recognition; same identity, not a second profile.",
            Style::new().dim(),
        ))));
        items.push(ListItem::new(Line::from(Span::styled(
            "  Improve after big appearance changes, or where strong sunlight",
            Style::new().dim(),
        ))));
        items.push(ListItem::new(Line::from(Span::styled(
            "  (high ambient IR) makes recognition unreliable.",
            Style::new().dim(),
        ))));
        let mut st =
            ListState::default().with_selected((self.sel < rows.len()).then_some(self.sel));
        f.render_stateful_widget(
            List::new(items).highlight_style(selected_style()),
            area,
            &mut st,
        );
        // Hit targets must use the offset chosen by the rendered List. Long
        // profiles scroll; row zero in the viewport is not row zero in storage.
        // The List draws only rows that fit whole, so a row cut by the
        // bottom edge is blank there and has nothing to click. A List that
        // scrolled (the state starts at offset 0 each frame) ends at the
        // selected row and leaves the lines under it blank.
        let last = if st.offset() > 0 { st.selected() } else { None };
        let bottom = area.y.saturating_add(area.height);
        let mut row_y = area.y;
        for (i, height) in heights.iter().copied().enumerate().skip(st.offset()) {
            if row_y.saturating_add(height) > bottom || last.is_some_and(|last| i > last) {
                break;
            }
            self.hit(
                Rect::new(area.x, row_y, area.width, height),
                Click::Select(i),
            );
            row_y = row_y.saturating_add(height);
        }
    }

    /// One Faces row's lines within `width` cells where they can be
    /// (ADR-0030 §2): the facts of a row are " · "-separated, and a fact
    /// that does not fit moves whole to an indented line of its own.
    fn face_row_lines(
        &self,
        row: Row,
        width: usize,
        utc_offset: &dyn Fn(u64) -> i64,
    ) -> Vec<Line<'static>> {
        match row {
            Row::Profile(pi) => {
                let p = &self.profiles[pi];
                // Only the loaded recognizer's scans can match (#288); a
                // reply from before per-recognizer counts has the total only.
                let live = p.live_recognizer.as_deref();
                let live_count = match live {
                    Some(live) => p.scans_by_recognizer.get(live).copied().unwrap_or(0),
                    None => p.scans.len(),
                };
                let misleading = p.scans_by_recognizer.len() > 1
                    || (live.is_some() && live_count != p.scans.len());
                let count = capture_count(live_count, live_count >= ENROLL_SCANS, misleading);
                let name = format!("● {}", printable(&p.name));
                let name_style = Style::new().fg(th().accent).add_modifier(Modifier::BOLD);
                let mut lines = if Span::raw(format!("{name} · {count}")).width() <= width {
                    vec![Line::from(vec![
                        Span::styled(name, name_style),
                        Span::styled(format!(" · {count}"), Style::new().dim()),
                    ])]
                } else {
                    vec![
                        Line::from(Span::styled(name, name_style)),
                        Line::from(Span::styled(format!("     {count}"), Style::new().dim())),
                    ]
                };
                if misleading && live_count == 0 {
                    lines.push(Line::from(Span::styled(
                        "     none of these match the loaded recognizer; add scans with [a] Improve Recognition",
                        Style::new().fg(th().warn),
                    )));
                }
                for line in crate::profile_ir::lines(p) {
                    lines.push(Line::from(Span::styled(
                        format!("     {line}"),
                        Style::new().dim(),
                    )));
                }
                if crate::profile_ir::needs_capture(p) {
                    lines.push(Line::from(
                        "     [a] Improve Recognition with an IR camera.",
                    ));
                }
                lines
            }
            Row::PrimaryCamera(pi) => {
                let p = &self.profiles[pi];
                let glyph = if self.faces_expanded.contains(&p.name) {
                    "▾"
                } else {
                    "▸"
                };
                let mut facts = vec![
                    format!("  {glyph} primary camera"),
                    scan_count(p.scans.len()),
                ];
                if !p.scans.is_empty() {
                    facts.push(match dates::aligned(&p.scan_captured_at, p.scans.len()) {
                        Some(captured) => dates::scan_dates(captured, utc_offset),
                        None => dates::UNDATED.into(),
                    });
                }
                fact_lines(&facts, width, Style::new())
            }
            Row::Scan(pi, si) => {
                let p = &self.profiles[pi];
                let date = dates::aligned(&p.scan_captured_at, p.scans.len())
                    .and_then(|captured| captured[si])
                    .map_or_else(
                        || dates::UNDATED.into(),
                        |at| dates::capture_range(at, at, utc_offset),
                    );
                fact_lines(
                    &[format!("      ↳ {}", printable(&p.scans[si])), date],
                    width,
                    Style::new(),
                )
            }
            Row::AddedCamera(gi, gpi) => {
                let group = &self.camera_groups[gi];
                let entry = &group.profiles[gpi];
                let mut facts = vec![format!("  ▣ added camera #{}", gi + 1)];
                if !self.profiles.iter().any(|p| p.name == entry.profile) {
                    // The name gives way to the status: on a line of its
                    // own the fact always ends in "no longer present".
                    let room = width.saturating_sub(6 + "profile '' no longer present".len());
                    facts.push(format!(
                        "profile '{}' no longer present",
                        clip_columns(&printable(&entry.profile), room)
                    ));
                }
                facts.push(capture_count(entry.scans, entry.capture_target_met, false));
                facts.push(
                    if entry.calibrated {
                        "calibrated"
                    } else if entry.calibration_fittable {
                        "uncalibrated"
                    } else {
                        "no IR calibration"
                    }
                    .into(),
                );
                facts.push(dates::group_dates(
                    entry.first_captured_at,
                    entry.last_captured_at,
                    utc_offset,
                ));
                let mut state = String::from(if group.connected {
                    "connected"
                } else {
                    "not connected"
                });
                if group.selected {
                    state.push_str(", selected");
                }
                if group.stale {
                    state.push_str(", stale: re-add it");
                }
                facts.push(state);
                // A stale group cannot authenticate until it is added again
                // (ADR-0024 §1.1).
                let style = if group.stale {
                    Style::new().fg(th().warn)
                } else {
                    Style::new()
                };
                fact_lines(&facts, width, style)
            }
        }
    }

    /// This session's last recognition test, for the Faces page (ADR-0030
    /// §2): a line under the list, not a row, so no key can act on it. The
    /// label already says what was tested, so a result that starts by
    /// saying so again ("recognition test needs a newer irlumed") drops it.
    fn recognition_test_line(&self) -> Option<Line<'static>> {
        let (recognized, text) = self.identify_result.as_ref()?;
        let age = self
            .now()
            .saturating_duration_since(self.identify_checked_at?)
            .as_secs();
        let now = self.wall_now();
        let when = attempts::relative_time(now.saturating_sub(age), now, &|at| self.utc_offset(at));
        let text = text.strip_prefix("recognition test ").unwrap_or(text);
        Some(Line::from(vec![
            Span::raw("Last recognition test: "),
            Span::styled(
                printable(text),
                Style::new().fg(if *recognized { th().ok } else { th().warn }),
            ),
            Span::styled(format!(" · {when}"), Style::new().dim()),
        ]))
    }

    fn draw_action_paragraph(
        &self,
        f: &mut Frame,
        area: Rect,
        lines: Vec<Line<'_>>,
        actions: &[(usize, KeyCode)],
    ) {
        let targets: Vec<PageTarget> = actions
            .iter()
            .map(|&(row, key)| PageTarget::whole(row, Click::Key(key)))
            .collect();
        self.draw_page_paragraph(f, area, lines, &targets, None);
    }

    /// A page's lines in one wrapped, scrolling paragraph: the page view
    /// the wheel and PgUp/PgDn read. `targets` says what a click on a line
    /// does: an action row's key, or selecting the list row the line
    /// draws, over the whole line or, on a row that carries several
    /// actions, over each action's own cells (ADR-0030 §1.4); other lines
    /// never act. The F6-focused action is highlighted the same way, its
    /// line or its cells. `reveal` is a line range (a selected row and what
    /// it has open) to bring into view on this frame with the least
    /// movement; a range taller than the page shows its start.
    fn draw_page_paragraph(
        &self,
        f: &mut Frame,
        area: Rect,
        lines: Vec<Line<'_>>,
        targets: &[PageTarget],
        reveal: Option<std::ops::Range<usize>>,
    ) {
        let heights: Vec<u16> = lines
            .iter()
            .map(|line| {
                Paragraph::new(line.clone())
                    .wrap(Wrap { trim: false })
                    .line_count(area.width)
                    .min(u16::MAX as usize) as u16
            })
            .collect();
        let total = heights.iter().fold(0u16, |sum, h| sum.saturating_add(*h));
        let max = total.saturating_sub(area.height);
        let (screen, _, old_scroll, _) = self.page_view.get();
        let mut scroll = if screen == self.screen {
            old_scroll.min(max)
        } else {
            0
        };
        let row_of = |line: usize| {
            heights
                .iter()
                .take(line)
                .fold(0u16, |sum, height| sum.saturating_add(*height))
        };
        if let Some(range) = reveal {
            let (start, end) = (row_of(range.start), row_of(range.end));
            if start < scroll || end.saturating_sub(start) > area.height {
                scroll = start;
            } else if end > scroll.saturating_add(area.height) {
                scroll = end.saturating_sub(area.height);
            }
            scroll = scroll.min(max);
        }
        let focused_key = self
            .focused_action()
            .and_then(|(key, _)| footer_keycode(key));
        let focused = targets
            .iter()
            .find(|target| matches!(target.click, Click::Key(key) if Some(key) == focused_key));
        let focused_row = focused.map(|target| target.line);
        if self.action_reveal.replace(false) {
            if let Some(row) = focused_row {
                let start = heights
                    .iter()
                    .take(row)
                    .fold(0u16, |sum, height| sum.saturating_add(*height));
                let end = start.saturating_add(heights.get(row).copied().unwrap_or(1));
                if start < scroll || end > scroll.saturating_add(area.height) {
                    // Prioritize the beginning of a wrapped action even when
                    // its explanation is taller than the whole viewport.
                    scroll = if heights.get(row).copied().unwrap_or(0) > area.height {
                        start
                    } else {
                        end.saturating_sub(area.height).min(start)
                    }
                    .min(max);
                }
            }
        }
        self.page_view.set((self.screen, area, scroll, max));
        let mut offset = 0u16;
        for (index, (line, height)) in lines.into_iter().zip(heights).enumerate() {
            let end = offset.saturating_add(height);
            let skipped = scroll.saturating_sub(offset);
            let y = area.y.saturating_add(offset.saturating_sub(scroll));
            if end > scroll && y < area.bottom() {
                let rect = Rect::new(
                    area.x,
                    y,
                    area.width,
                    height.saturating_sub(skipped).min(area.bottom() - y),
                );
                let line = match focused.filter(|target| target.line == index) {
                    // A row of several actions highlights only the focused
                    // action's cells.
                    Some(PageTarget {
                        columns: Some(columns),
                        ..
                    }) => highlight_columns(line, *columns),
                    Some(_) => line.style(selected_style()),
                    None => line,
                };
                f.render_widget(
                    Paragraph::new(line)
                        .wrap(Wrap { trim: false })
                        .scroll((skipped, 0)),
                    rect,
                );
                for target in targets.iter().filter(|target| target.line == index) {
                    match target.columns {
                        None => self.hit(rect, target.click),
                        // Cells are exact on a line drawn as one row, which
                        // `push_action_row` keeps its shared rows to.
                        Some((start, end)) if height == 1 && start < area.width => self.hit(
                            Rect::new(
                                area.x.saturating_add(start),
                                rect.y,
                                end.min(area.width).saturating_sub(start),
                                1,
                            ),
                            target.click,
                        ),
                        Some(_) => {}
                    }
                }
            }
            offset = end;
        }
    }

    fn preference_state(&self) -> irlume_common::PreferencesState {
        self.preferences
            .filter(|_| self.source_usable(Source::Preferences))
            .unwrap_or(irlume_common::PreferencesState {
                face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::Unreadable,
                privileged_face_consent: None,
                enforce_biopolicy: None,
                consent_overridden: false,
                biopolicy_overridden: false,
                forbid_external_cameras: None,
            })
    }

    fn consent_override_active(&self) -> bool {
        crate::consent::overridden() || self.preference_state().consent_overridden
    }

    fn draw_settings(&self, f: &mut Frame, area: Rect) {
        let mut page_actions = Vec::new();
        // The shared reader, which agrees with the daemon's truthy set (`yes` and
        // `on` count too) and admits when the root-only file cannot be read. The
        // local `biopolicy_on` accepted only `1`/`true`, so `enforce_biopolicy=yes`
        // drew "turn it on" while the daemon was already enforcing.
        let bio = self.preference_state().enforce_biopolicy;
        let lines = {
            let mut v = Vec::new();
            let consent = self.preference_state().privileged_face_consent;
            let state = self.preference_state();
            v.push(Line::raw(if self.preferences.is_some() {
                "  State: daemon observed (refreshes automatically)"
            } else {
                "  State: daemon preferences unavailable"
            }));
            v.push(Line::raw(format!(
                "  {}",
                self.source_status(Source::Preferences)
            )));
            v.push(Line::raw(""));
            v.push(section("Face sensor policy"));
            let ir_only = state.face_sensor_policy.resolve().ok().map(|policy| {
                policy == irlume_common::config::FaceSensorPolicy::IrOnlyExperimental
            });
            v.push(Line::from(vec![
                Span::raw("  IR-only: "),
                setting_badge(ir_only),
                Span::raw(format!(
                    " · {}",
                    crate::sensor_policy::state_label(state.face_sensor_policy)
                )),
            ]));
            push_page_actions(
                &mut v,
                &mut page_actions,
                &[
                    (
                        "o",
                        match ir_only {
                            Some(true) => "turn IR-only off (use dual cameras)",
                            Some(false) => "turn IR-only on (experimental; asks first)",
                            None => "IR-only unavailable (inspect settings)",
                        },
                    ),
                    ("c", "check IR-only readiness for this account"),
                ],
            );
            v.push(Line::raw(
                "  Enabled policy does not guarantee readiness or a successful login.",
            ));
            self.push_backend_preferences(&mut v, &mut page_actions);
            v.push(Line::raw(""));
            v.push(section("Face authentication at privileged prompts"));
            v.push(Line::raw(""));
            v.push(Line::from(vec![
                Span::raw("  Hands-free: "),
                setting_badge(consent.map(|required| !required)),
                Span::raw(format!(" · {}", crate::consent::state_label(consent))),
            ]));
            v.push(Line::raw(
                "  Machine-wide for configured sudo/polkit and other privileged services.",
            ));
            v.push(Line::raw(
                "  Login and lock-screen start behavior is separate.",
            ));
            v.push(Line::raw(""));
            if self.consent_override_active() {
                v.push(Line::raw(if state.consent_overridden {
                    "  Daemon environment override controls this setting."
                } else {
                    "  Local environment override; daemon policy may differ."
                }));
                v.push(Line::raw(
                    "  Remove IRLUME_PRIVILEGED_FACE_CONSENT before changing this setting.",
                ));
            } else {
                let action = match consent {
                    Some(true) => "enable hands-free (asks first)",
                    Some(false) => "restore required confirmation",
                    None => "state unavailable; open Repair to check the daemon",
                };
                push_page_actions(&mut v, &mut page_actions, &[("p", action)]);
            }
            v.push(Line::raw(""));
            v.extend(vec![
                section("Biopolicy operation-class gate"),
                {
                    let detail = match bio {
                        Some(true) => " · ENFORCING",
                        Some(false) => " · off (default)",
                        None => " · settings unavailable",
                    };
                    Line::from(vec![
                        Span::raw("  state  "),
                        setting_badge(bio),
                        Span::raw(detail),
                    ])
                },
                Line::from(Span::styled(
                    "  When on: only Login/Elevation may release the keyring; lock-screen",
                    Style::new().dim(),
                )),
                Line::from(Span::styled(
                    "  is verify-only; remote/unknown services are denied. Advanced; the",
                    Style::new().dim(),
                )),
                Line::from(Span::styled(
                    "  password is always available, so this can restrict but never lock out.",
                    Style::new().dim(),
                )),
            ]);
            if state.biopolicy_overridden {
                v.push(Line::raw(if self.preferences.is_some_and(|state| state.biopolicy_overridden) { "  Daemon environment override controls biopolicy; the saved value has no effect." } else { "  Local environment override; daemon policy may differ. Remove it before changing this setting." }));
            }
            push_page_actions(
                &mut v,
                &mut page_actions,
                &[(
                    "b",
                    match bio {
                        Some(true) => "turn it off (sudo)",
                        Some(false) => "turn it on (sudo; asks first)",
                        None => "state unavailable; open Repair to check the daemon",
                    },
                )],
            );
            v.extend([
                Line::raw(""),
                section("Match thresholds (read-only)"),
                Line::from(Span::styled(
                    "  Calibrated per modality (RGB/IR), auto-scaled by enrolled scan count.",
                    Style::new().dim(),
                )),
            ]);
            v
        };
        self.draw_action_paragraph(f, area, lines, &page_actions);
    }

    fn push_backend_preferences(
        &self,
        lines: &mut Vec<Line<'_>>,
        actions: &mut Vec<(usize, KeyCode)>,
    ) {
        lines.push(Line::raw(""));
        lines.push(section("Inference backend (machine-wide)"));
        let now = self.now();
        let current = self.backend.current(now);
        match current {
            Ok(snapshot) => {
                let status = &snapshot.observation;
                let configured = match &status.configured {
                    Ok(selected) if status.selection_stable => backend_name(selected.backend),
                    Ok(_) => "unconfirmed (selection changed during check)",
                    Err(SelectionError::Invalid) => "invalid selection",
                    Err(_) => "unconfirmed",
                };
                let active = if let Some(selected) = status.active {
                    format!(
                        "{} (engine ready; not a face sign-in check)",
                        backend_name(selected.backend)
                    )
                } else if status.starting {
                    "unconfirmed (engine starting)".into()
                } else if status.reported.is_some_and(|reply| reply.active.is_some()) {
                    "unconfirmed (stale or mismatched report)".into()
                } else {
                    match status.query_error {
                        Some(
                            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::InvalidData,
                        ) => "unconfirmed (passive status refused)",
                        _ if snapshot.litert == LiteRtEligibility::Unsupported
                            && status.reported.is_none() =>
                        {
                            "unconfirmed (not reported on this install)"
                        }
                        Some(_) => "unconfirmed (daemon absent, older or not reporting)",
                        None => "unconfirmed (no ready engine reported)",
                    }
                    .into()
                };
                lines.push(Line::raw(format!("  Configured: {configured}")));
                lines.push(Line::raw(format!("  Active: {active}")));
                lines.push(Line::raw(match (snapshot.litert, self.backend.tier(now)) {
                    (LiteRtEligibility::Unsupported, _) => {
                        "  LiteRT: unsupported install (needs an admitted system and capable base package).".to_owned()
                    }
                    (LiteRtEligibility::MissingPayload, _) => {
                        "  LiteRT: optional payload missing (needs matching package).".to_owned()
                    }
                    (LiteRtEligibility::Unconfirmed, _) => {
                        "  LiteRT: eligibility unconfirmed.".to_owned()
                    }
                    (
                        LiteRtEligibility::NeedsPreflight,
                        Some(TierLine::Tier {
                            tier: Tier::Admitted,
                            ..
                        }),
                    ) => "  LiteRT: selection requires CLI preflight; admitted, not yet live-qualified on this system.".to_owned(),
                    (
                        LiteRtEligibility::NeedsPreflight,
                        Some(TierLine::NotAdmitted { property, detail }),
                    ) => format!(
                        "  LiteRT: not admitted on this system ({}: {}).",
                        printable(property),
                        printable(detail)
                    ),
                    (
                        LiteRtEligibility::NeedsPreflight,
                        Some(TierLine::Unconfirmed { property, detail }),
                    ) => format!(
                        "  LiteRT: admission unconfirmed on this system ({}: {}).",
                        printable(property),
                        printable(detail)
                    ),
                    (LiteRtEligibility::NeedsPreflight, _) => {
                        "  LiteRT: selection requires CLI preflight.".to_owned()
                    }
                }));
                match (snapshot.litert, self.backend.tier(now)) {
                    // The notes belong to a drawn tier label: only where the
                    // selection needs preflight and admission admitted.
                    (LiteRtEligibility::NeedsPreflight, Some(tier @ TierLine::Tier { .. })) => {
                        lines.extend(
                            crate::backend_control::tier_notes(tier)
                                .into_iter()
                                .map(Line::raw),
                        );
                    }
                    // Drawn in the line above.
                    (LiteRtEligibility::NeedsPreflight, _) => {}
                    // A refusal is a fact about the system whatever the
                    // install's eligibility, so it follows that line.
                    (_, Some(TierLine::NotAdmitted { property, detail })) => {
                        lines.push(Line::raw(format!(
                            "  LiteRT: not admitted on this system ({}: {}).",
                            printable(property),
                            printable(detail)
                        )));
                    }
                    // So is a busy system manager's unconfirmed admission.
                    (_, Some(TierLine::Unconfirmed { property, detail })) => {
                        lines.push(Line::raw(format!(
                            "  LiteRT: admission unconfirmed on this system ({}: {}).",
                            printable(property),
                            printable(detail)
                        )));
                    }
                    _ => {}
                }
            }
            Err(reason) => {
                lines.push(Line::raw(format!("  Configured: {reason}")));
                lines.push(Line::raw("  Active: unconfirmed"));
                lines.push(Line::raw("  LiteRT: eligibility not confirmed."));
            }
        }
        let target = self.backend.target(now);
        let label = match target {
            Ok(Backend::Hybrid) => "Restore Hybrid (asks first)",
            Ok(Backend::LiteRt) => "Select LiteRT (asks first)",
            Err(_) => "Change unavailable (details)",
        };
        push_page_actions(lines, actions, &[("s", label)]);
        if target.is_err() {
            let help = if current
                .is_ok_and(|snapshot| snapshot.litert == LiteRtEligibility::Unsupported)
            {
                BackendPreferences::STATUS_HELP
            } else {
                BackendPreferences::ADMIN_HELP
            };
            lines.push(Line::raw(format!("  {help}")));
        }
    }

    /// Width of the right-hand details column on list pages (ADR-0030 §1.8).
    const DETAILS_COLUMN_WIDTH: u16 = 42;
    /// Cameras rows keep their status column beside the details column
    /// from here: 142 terminal columns with the sidebar (22) and the
    /// content frame (6).
    const CAMERA_LIST_MIN_WIDTH: u16 = 72;
    /// Diagnostics rows beside the details column: a 120-column terminal
    /// leaves the content 92 columns with the sidebar open, 50 for the
    /// rows and 42 for the column, the width ADR-0030 §1.8 names.
    const DIAGNOSTICS_LIST_MIN_WIDTH: u16 = 50;

    /// Split a list page's content into the list and, when `area` holds
    /// both `list_min` columns for the rows and the details column, a
    /// right-hand details column (ADR-0030 §1.8). Each page passes what its
    /// rows need, so the column appears only where the rows keep what they
    /// must show.
    fn details_split(area: Rect, list_min: u16) -> (Rect, Option<Rect>) {
        if area.width < list_min.saturating_add(Self::DETAILS_COLUMN_WIDTH) {
            return (area, None);
        }
        let [list, details] = Layout::horizontal([
            Constraint::Fill(1),
            Constraint::Length(Self::DETAILS_COLUMN_WIDTH),
        ])
        .areas(area);
        (list, Some(details))
    }

    /// Draw a list page's details column (ADR-0030 §1.8): the selected
    /// row's `lines`, wrapped behind a rule on the left, with the action
    /// rows `actions` names clickable and the F6-focused one highlighted as
    /// on the page. The column does not scroll: content taller than the
    /// column ends in an ellipsis row (§1.7), and what Enter opens on the
    /// page is the readable copy. Returns whether every action row, and
    /// every row `required` names (a remedy with no key of its own), was
    /// drawn whole, so the page can keep its own copy of one the column cut.
    fn draw_details_column(
        &self,
        f: &mut Frame,
        area: Rect,
        lines: Vec<Line<'_>>,
        actions: &[(usize, KeyCode)],
        required: &[usize],
    ) -> bool {
        let block = Block::new().borders(ratatui::widgets::Borders::LEFT);
        let inner = block.inner(area);
        f.render_widget(block, area);
        let heights: Vec<u16> = lines
            .iter()
            .map(|line| {
                Paragraph::new(line.clone())
                    .wrap(Wrap { trim: false })
                    .line_count(inner.width)
                    .min(u16::MAX as usize) as u16
            })
            .collect();
        let total = heights.iter().fold(0u16, |sum, h| sum.saturating_add(*h));
        let room = if total <= inner.height || inner.height == 0 {
            inner.height
        } else {
            // The last row says there is more; Enter opens it on the page.
            let room = inner.height.saturating_sub(1);
            f.render_widget(
                Paragraph::new(Span::styled("  …", Style::new().dim())),
                Rect::new(inner.x, inner.y.saturating_add(room), inner.width, 1),
            );
            room
        };
        let focused_key = self
            .focused_action()
            .and_then(|(key, _)| footer_keycode(key));
        let mut whole = 0;
        let mut required_whole = 0;
        let mut used = 0u16;
        for (index, (line, height)) in lines.into_iter().zip(heights).enumerate() {
            if used >= room {
                break;
            }
            let rect = Rect::new(
                inner.x,
                inner.y.saturating_add(used),
                inner.width,
                height.min(room - used),
            );
            let key = actions
                .iter()
                .find(|(row, _)| *row == index)
                .map(|(_, key)| *key);
            let line = if key.is_some() && key == focused_key {
                line.style(selected_style())
            } else {
                line
            };
            f.render_widget(Paragraph::new(line).wrap(Wrap { trim: false }), rect);
            // Only a whole action row acts: a cut one would click a fix
            // whose words the column does not show.
            if let Some(key) = key.filter(|_| rect.height == height) {
                self.hit(rect, Click::Key(key));
                whole += 1;
            }
            if required.contains(&index) && rect.height == height {
                required_whole += 1;
            }
            used = used.saturating_add(rect.height);
        }
        whole == actions.len() && required_whole == required.len()
    }

    fn draw_cameras(&self, f: &mut Frame, area: Rect) {
        // Wide terminals get the selected camera's details in a right-hand
        // column, always; narrower ones keep the Enter panel below the list.
        let (area, details_area) = Self::details_split(area, Self::CAMERA_LIST_MIN_WIDTH);
        let wide = details_area.is_some();
        let mut page_actions = Vec::new();
        // The active pair comes from the daemon's Health, NOT from
        // select_pair(): that helper falls through to discovery when no
        // explicit pair is configured, and discovery opens every node. This
        // is a DRAW function, so it ran per frame (#187). Health reports the
        // selected configuration, not open devices or an active capture.
        let (argb, air) = self
            .health
            .as_ref()
            .map(|h| {
                (
                    h.rgb_dev.clone().unwrap_or_default(),
                    h.ir_dev.clone().unwrap_or_default(),
                )
            })
            .unwrap_or_default();
        let inventory = self.current_inventory();
        let pairs = if inventory.is_some() && self.source_usable(Source::Cameras) {
            self.pairs.as_slice()
        } else {
            &[]
        };
        // Size the list to its rows (header + one row per camera/note) so the
        // info block sits right under it instead of a stretched gap; leftover
        // space stays empty at the bottom (content near the top).
        let list_rows = pairs
            .len()
            .max(inventory.map_or(0, |value| value.candidates.len()))
            .max(1) as u16
            + 1;
        let [list_area, info_area] = Layout::vertical([
            Constraint::Length((list_rows + 1).min(area.height.saturating_sub(1).max(1))),
            Constraint::Min(0),
        ])
        .areas(area);

        // ---- selectable list of trusted (physical) Hello camera pairs ----
        // No pair ≠ no camera: an RGB-only device still serves the convenience
        // tier, so show what exists instead of only an error line.
        let items: Vec<ListItem> = if pairs.is_empty() {
            let mut v = Vec::new();
            if let Some(inventory) = inventory {
                for candidate in &inventory.candidates {
                    v.push(ListItem::new(Line::raw(format!(
                        " ◐ {} · {}",
                        if self.camera_load.is_some() {
                            "Inspecting"
                        } else {
                            "Attached; inspect roles"
                        },
                        candidate.endpoint_paths.join(" + ")
                    ))));
                }
            }
            if v.is_empty() {
                // Only claim "none" when the daemon actually said so. An
                // unanswered ListCameras (daemon down, busy with a capture,
                // or older than the request) is not an observation, and
                // printing "no camera found" for it contradicted the active
                // pair shown right below (#187).
                v.push(ListItem::new(Span::styled(
                    if inventory.is_some() {
                        "No UVC candidates in the current passive inventory; other camera backends are not covered."
                    } else {
                        "Current camera inventory unavailable; no hardware absence is inferred."
                    },
                    Style::new().dim(),
                )));
            }
            v
        } else {
            // Name, role, kind, then the one status that matters right now
            // (ADR-0029). Nodes and USB ids live in the details panel.
            let external_blocked = self
                .preferences
                .filter(|_| self.source_usable(Source::Preferences))
                .and_then(|state| state.forbid_external_cameras);
            pairs
                .iter()
                .map(|p| {
                    let active = p.rgb == argb && p.ir == air;
                    let kind = if p.fixed { "built-in" } else { "external" };
                    let priv_on = p.privacy && self.source_usable(Source::CameraPrivacy);
                    let role = self.camera_role(p);
                    let role_text = match role {
                        CameraRole::Secondary(index) => format!("Added camera #{index}"),
                        other => other.label().to_string(),
                    };
                    // A group whose store is stale cannot authenticate until
                    // it is re-authorized (ADR-0024 §1.1): the row says so
                    // instead of "ready".
                    let stale = matches!(role, CameraRole::Secondary(index)
                        if self.camera_groups.get(index - 1).is_some_and(|group| group.stale));
                    let no_usable_scans = self.no_usable_scans_for(role);
                    let line = Line::from(vec![
                        Span::styled(
                            if active { " ● " } else { " ○ " },
                            Style::new().fg(if active { th().ok } else { Color::Reset }),
                        ),
                        Span::styled(
                            fit_columns(&camera_row_name(p), 26),
                            if active {
                                Style::new().add_modifier(Modifier::BOLD)
                            } else {
                                Style::new()
                            },
                        ),
                        Span::styled(
                            format!("{role_text:<22}"),
                            match role {
                                CameraRole::Unenrolled | CameraRole::Unknown => Style::new().dim(),
                                _ => Style::new().fg(th().accent),
                            },
                        ),
                        // The kind column yields to the details column on
                        // wide terminals so the status stays visible.
                        Span::styled(
                            if wide {
                                String::new()
                            } else {
                                format!("{kind:<10}")
                            },
                            Style::new().dim(),
                        ),
                        if priv_on {
                            Span::styled("⚠ privacy ON", Style::new().fg(th().err))
                        } else if !p.fixed && external_blocked == Some(true) {
                            // The daemon refuses every non-fixed camera under
                            // this policy: "ready" would be a false promise.
                            Span::styled("○ blocked by policy", Style::new().dim())
                        } else if !p.fixed && external_blocked.is_none() {
                            Span::styled("◐ policy unobserved", Style::new().fg(th().warn))
                        } else if matches!(role, CameraRole::Unenrolled) {
                            // An unenrolled pair cannot sign in: "ready"
                            // would contradict the refusal it would get.
                            Span::styled("○ cannot sign in", Style::new().dim())
                        } else if matches!(role, CameraRole::Unknown) {
                            Span::styled("◐ role unknown", Style::new().dim())
                        } else if stale {
                            Span::styled("⚠ inactive (primary changed)", Style::new().fg(th().warn))
                        } else if no_usable_scans {
                            // The enrollment matches this camera but holds no
                            // template the loaded recognizer can use: the
                            // daemon refuses before capture, so not "ready".
                            Span::styled("○ no usable scans", Style::new().dim())
                        } else if !self.source_usable(Source::CameraPrivacy) {
                            Span::styled("◐ privacy unobserved", Style::new().fg(th().warn))
                        } else {
                            Span::styled("ready", Style::new().fg(th().ok))
                        },
                    ]);
                    ListItem::new(clip_line(line, usize::from(area.width)))
                })
                .collect()
        };
        let mut st = ListState::default()
            .with_selected((self.cam_sel < pairs.len()).then_some(self.cam_sel));
        // No inner border (whitespace over chrome; the content panel already
        // frames this). A section header carries what the border title did.
        let [hdr_area, rows_area] = Layout::vertical([
            Constraint::Length(u16::from(list_area.height > 1)),
            Constraint::Min(1),
        ])
        .areas(list_area);
        f.render_widget(
            Paragraph::new(clip_line(
                section("Cameras  (● active · ↑↓ select · Enter details · u use)"),
                usize::from(hdr_area.width),
            )),
            hdr_area,
        );
        f.render_stateful_widget(
            List::new(items).highlight_style(selected_style()),
            rows_area,
            &mut st,
        );
        for i in 0..pairs
            .len()
            .saturating_sub(st.offset())
            .min(rows_area.height as usize)
        {
            self.hit(
                Rect::new(
                    rows_area.x,
                    rows_area.y.saturating_add(i as u16),
                    rows_area.width,
                    1,
                ),
                Click::Select(i + st.offset()),
            );
        }

        // Health carries the daemon's cached device observation. Client-side
        // path visibility (permissions or a different mount namespace) cannot
        // establish camera absence, and rendering must not probe devices.
        let (active, active_style) = if self.health.is_none() {
            (
                "unknown (observation unavailable; see Diagnostics)".to_string(),
                Style::new().dim(),
            )
        } else {
            let ok = Style::new().fg(th().ok).add_modifier(Modifier::BOLD);
            match (!argb.is_empty(), !air.is_empty()) {
                (true, true) => (format!("{argb} + {air}"), ok),
                (true, false) => (format!("{argb} (RGB only)"), ok),
                (false, true) => (format!("{air} (IR only)"), ok),
                (false, false) => (
                    "no camera reported by daemon".to_string(),
                    Style::new().dim(),
                ),
            }
        };
        // Capture schedule in force (the `irlume camera-mode` answer): a
        // user deciding whether to run [t] tune wants the current verdict
        // without leaving the screen. Not-fetched draws as not fetched,
        // never as the default schedule and never as a daemon fault: the
        // poll simply has not run yet.
        // A failed latest request is reported before any cached schedule:
        // an old verdict must not read as the answer to the retry.
        let qualification_failed = self
            .freshness
            .observation(Source::Qualification)
            .last_request_failed();
        let capture = match &self.capture_mode {
            Some(_) if qualification_failed => Span::styled(
                "last inspection failed; press c to retry".to_string(),
                Style::new().fg(th().warn),
            ),
            // The observation belongs to the pair it was measured on; the
            // health snapshot names the pair the daemon holds now, so after
            // a camera switch it is not this pair's until re-inspected.
            Some(observed)
                if self.health.is_some() && (observed.rgb != argb || observed.ir != air) =>
            {
                Span::styled(
                    "measured on a previous pair; press c to inspect this one".to_string(),
                    Style::new().dim(),
                )
            }
            Some(observed) => Span::raw(format!(
                "last observation ({}): {}",
                self.source_status(Source::Qualification),
                observed.text
            )),
            // A request that ran and failed is reported as such; only a
            // request that was never made reads as not fetched.
            None if self
                .freshness
                .observation(Source::Qualification)
                .last_request_failed() =>
            {
                Span::styled(
                    "last inspection failed; press c to retry".to_string(),
                    Style::new().fg(th().warn),
                )
            }
            None => Span::styled("not fetched yet".to_string(), Style::new().dim()),
        };
        let details_for = |p: &irlume_common::CameraPairInfo, with_actions: bool| {
            let configured = argb == p.rgb && air == p.ir;
            let mut lines = self.camera_details_lines(p, configured);
            // The schedule observation belongs to the configured pair;
            // another camera's details do not borrow it.
            lines.push(Line::from(vec![
                Span::styled("  capture schedule  ", Style::new().dim()),
                if configured {
                    capture.clone()
                } else {
                    Span::styled(
                        "measured for the configured pair only; use this camera (u) to qualify it"
                            .to_string(),
                        Style::new().dim(),
                    )
                },
            ]));
            let mut actions = Vec::new();
            if with_actions {
                lines.push(Line::raw(""));
                push_page_actions(
                    &mut lines,
                    &mut actions,
                    &[
                        (
                            "u",
                            "always use this camera (writes /etc/irlume/cameras.conf)",
                        ),
                        ("s", "set up IR emitter"),
                        ("t", "tune capture (holds the camera ~1 min)"),
                        ("p", "list emitter units (writes nothing)"),
                        ("esc", "back to the list"),
                    ],
                );
            }
            (lines, actions)
        };
        if let Some(details_area) = details_area {
            let lines = match pairs.get(self.cam_sel) {
                Some(p) => details_for(p, false).0,
                None => vec![Line::from(Span::styled(
                    "  select a camera to see its details",
                    Style::new().dim(),
                ))],
            };
            self.draw_details_column(f, details_area, lines, &[], &[]);
        }
        // Enter opens the full panel below the list in either layout: on a
        // wide terminal it is the readable, scrollable copy of the column
        // (a short window clips the column) with the camera's actions, so
        // the state Esc closes is always one the person can see.
        if self.cam_details {
            if let Some(p) = pairs.get(self.cam_sel) {
                let (lines, actions) = details_for(p, true);
                page_actions = actions;
                self.draw_action_paragraph(f, info_area, lines, &page_actions);
                return;
            }
        }
        let mut lines = vec![Line::from(vec![
            Span::styled("  configured ", Style::new().dim()),
            Span::styled(active, active_style),
        ])];
        if let Some(p) = pairs.get(self.cam_sel) {
            if p.rgb != argb || p.ir != air {
                lines.push(Line::from(vec![
                    Span::styled("  selected ", Style::new().dim()),
                    Span::styled(camera_row_name(p), Style::new()),
                    Span::styled("   [u] to use it", Style::new().fg(th().accent)),
                ]));
            }
        }
        lines.push(Line::from(vec![
            Span::styled("  capture history  ", Style::new().dim()),
            capture,
        ]));
        lines.push(Line::raw(""));
        lines.push(section("IR emitter (850nm)"));
        lines.push(Line::from(Span::styled(
            "  Setting this up writes to your camera. It uses only the controls",
            Style::new().dim(),
        )));
        lines.push(Line::from(Span::styled(
            "  your camera's USB descriptor documents; this setup runs on request.",
            Style::new().dim(),
        )));
        lines.push(Line::raw(
            "  Authentication and automatic qualification may use the emitter.",
        ));
        lines.push(Line::raw(
            "  F4 shows known current work; it does not prove physical camera power.",
        ));
        push_page_actions(
            &mut lines,
            &mut page_actions,
            &[
                ("r", "refresh the camera list"),
                ("c", "inspect capture qualification (asks first)"),
                ("s", "set up emitter"),
                ("t", "tune capture (holds the camera ~1 min)"),
                ("p", "list units (writes nothing)"),
            ],
        );
        // Borderless (no box-in-box); the content panel is the only frame.
        self.draw_action_paragraph(f, info_area, lines, &page_actions);
    }

    fn draw_fingerprint(&self, f: &mut Frame, area: Rect) {
        let mut page_actions = Vec::new();
        if !self.fp_known {
            self.draw_action_paragraph(
                f,
                area,
                vec![
                    section("Fingerprint"),
                    Line::raw("  reader   unknown (waiting for background observation)"),
                    Line::raw("  enrolled unknown"),
                ],
                &page_actions,
            );
            return;
        }
        let reader = match (&self.fp.device, self.fp.available) {
            (Some(n), _) => Span::styled(format!("● {n}"), Style::new().fg(th().ok)),
            (None, true) => Span::styled("● present (unnamed)", Style::new().fg(th().ok)),
            // Observed absence is ✕, not ○: nothing is switched off here.
            (None, false) => Span::styled("✕ none detected", Style::new().dim()),
        };
        let enrolled = if !self.source_usable(Source::Fingerprint) {
            Span::styled(
                "unknown (enrollment observation unavailable)",
                Style::new().fg(th().warn),
            )
        } else if self.fp.enrolled.is_empty() {
            Span::styled("none".to_string(), Style::new().dim())
        } else {
            Span::styled(
                format!(
                    "{} ({})",
                    self.fp.enrolled.len(),
                    self.fp.enrolled.join(", ")
                ),
                Style::new().fg(th().ok),
            )
        };
        let mut lines = vec![
            section("Fingerprint"),
            state_row("reader", 14, reader),
            state_row("enrolled", 14, enrolled),
            state_row(
                "active method",
                14,
                Span::raw(method_label(&self.fp.method)),
            ),
            Line::raw(""),
        ];
        if self.fp.available {
            lines.push(Line::from(Span::styled(
                "  Uses stock fprintd + pam_fprintd. The active method determines whether face is enabled.",
                Style::new().dim(),
            )));
            // Per-surface coverage (#155), the same table `fingerprint status`
            // prints: which prompts a finger actually answers, over the same
            // search path libpam uses (machine then vendor, #208).
            // Shown only when at least one surface reaches the module; a
            // face-only box would render a column of ✗ noise.
            if self.fp_coverage.iter().any(|(_, _, reaches)| *reaches) {
                lines.push(Line::raw(""));
                lines.push(Line::from(Span::styled(
                    "  Where a finger can answer the prompt (per the PAM service path):",
                    Style::new().dim(),
                )));
                for (_, label, reaches) in &self.fp_coverage {
                    let mark = if *reaches {
                        Span::styled("● ", Style::new().fg(th().ok))
                    } else {
                        Span::styled("○ ", Style::new().dim())
                    };
                    lines.push(Line::from(vec![
                        Span::raw("    "),
                        mark,
                        Span::styled((*label).to_string(), Style::new().dim()),
                    ]));
                }
            }
            lines.push(Line::raw(""));
            push_page_actions(
                &mut lines,
                &mut page_actions,
                &[
                    ("a", "enroll a finger"),
                    ("t", "test a finger"),
                    ("x", "wipe all"),
                ],
            );
            push_page_actions(
                &mut lines,
                &mut page_actions,
                &[
                    ("e", "enable fingerprint login (sudo)"),
                    ("d", "remove from login"),
                ],
            );
        } else {
            lines.push(Line::from(Span::styled(
                "  No usable reader on this device; fingerprint unavailable.",
                Style::new().dim(),
            )));
        }
        self.draw_action_paragraph(f, area, lines, &page_actions);
    }

    /// Why a fact `source` carries is unknown, in the row that shows it
    /// (ADR-0030 §1.6): the daemon's reachability at the last status poll
    /// and, with the daemon running, whether its last answer left the fact
    /// out or no answer has landed since the page was refreshed. A failed
    /// read counts as the daemon's answer only when the light poll that
    /// made it saw the daemon running; one made while it was down reads as
    /// no answer yet.
    fn unanswered_reason(&self, source: Source) -> &'static str {
        use crate::commands::DaemonReach as R;
        match self.daemon_reach {
            R::Down => "daemon not answering",
            R::Starting => "daemon still starting",
            R::AccessDenied => "this account may not connect to the daemon",
            R::Running
                if self.light_reach == R::Running
                    && self.freshness.observation(source).last_request_failed() =>
            {
                "daemon did not report it"
            }
            R::Running => "no answer yet",
        }
    }

    /// The remedy the current page draws under its facts while one of them
    /// is unknown (ADR-0030 §1.6), each action as its key, its label on the
    /// row and its name in the bottom bar; none while every fact is known.
    /// Refresh, and Diagnostics, whose Daemon check carries the fix, while
    /// the daemon is down or refuses this account. The row and the F6 walk
    /// (`focus_actions`) both read this, so a remedy is focusable exactly
    /// when it is drawn.
    fn unanswered_remedy(&self) -> &'static [(&'static str, &'static str, &'static str)] {
        use crate::commands::DaemonReach as R;
        let unknown = match self.screen {
            // The wallet's state and binding, or the TPM row.
            SC_KEYRING => self.keyring_armed.is_none() || !self.source_usable(Source::Machine),
            SC_RECOVERY => self.recovery.is_none(),
            _ => false,
        };
        match self.daemon_reach {
            _ if !unknown => &[],
            R::Down | R::AccessDenied => &[
                ("r", "refresh", "Refresh Status"),
                ("6", "open Diagnostics", "Open Diagnostics"),
            ],
            R::Starting | R::Running => &[("r", "refresh", "Refresh Status")],
        }
    }

    /// The action row under a page's facts while one of them is unknown
    /// (ADR-0030 §1.6), from `unanswered_remedy`; nothing while every fact
    /// is known.
    fn push_unanswered_remedy(
        &self,
        lines: &mut Vec<Line<'_>>,
        targets: &mut Vec<PageTarget>,
        width: u16,
    ) {
        let items: Vec<(&str, &str)> = self
            .unanswered_remedy()
            .iter()
            .map(|&(key, label, _)| (key, label))
            .collect();
        push_action_row(lines, targets, &items, width);
    }

    fn draw_recovery(&self, f: &mut Frame, area: Rect) {
        let mut targets = Vec::new();
        // None = RecoveryStatus never answered. The old default here claimed
        // "plaintext at rest" and "No TPM" about templates that are encrypted
        // on a TPM machine, one Tab away from the Keyring tab saying "TPM
        // ● present"; a failed read establishes nothing (docs/reference/MACHINE-API.md).
        let unknown = || {
            Span::styled(
                format!("◐ unknown ({})", self.unanswered_reason(Source::Recovery)),
                Style::new().fg(th().warn),
            )
        };
        let enc = match self.recovery {
            Some(r) if r.encrypted && r.key_present => Span::styled(
                "● encrypted",
                Style::new().fg(th().ok).add_modifier(Modifier::BOLD),
            ),
            Some(r) if r.encrypted => Span::styled(
                if r.recovery_set {
                    "⚠ encrypted, TEMPLATE KEY MISSING (restore with passphrase)"
                } else {
                    "⚠ encrypted, TEMPLATE KEY MISSING (re-enroll; no recovery set)"
                },
                Style::new().fg(th().err).add_modifier(Modifier::BOLD),
            ),
            Some(_) => Span::styled("○ plaintext at rest", Style::new().dim()),
            None => unknown(),
        };
        let rec = match self.recovery {
            Some(r) if r.recovery_set => Span::styled(
                "● set",
                Style::new().fg(th().ok).add_modifier(Modifier::BOLD),
            ),
            Some(_) => Span::styled("○ not set", Style::new().dim()),
            None => unknown(),
        };
        let mut lines = vec![
            section("Recovery + template encryption"),
            Line::raw(format!("  {}", self.source_status(Source::Recovery))),
            state_row("templates", 12, enc),
            state_row("passphrase", 12, rec),
        ];
        // An unanswered status reads unknown with its reason in the rows
        // above; the remedy is this action row (ADR-0030 §1.6).
        self.push_unanswered_remedy(&mut lines, &mut targets, area.width);
        lines.extend([
            Line::raw(""),
            Line::from(Span::styled(
                "  A recovery passphrase backs up the face-template key, the manual",
                Style::new().dim(),
            )),
            Line::from(Span::styled(
                "  backstop after a TPM clear, firmware/dbx update, or disk move.",
                Style::new().dim(),
            )),
            Line::raw(""),
        ]);
        match self.recovery {
            Some(r) if !r.tpm_present => {
                lines.push(Line::from(Span::styled(
                    "  No TPM on this host: templates stay plaintext; recovery N/A.",
                    Style::new().fg(th().err),
                )));
            }
            Some(r) if r.encrypted && !r.key_present => {
                lines.push(Line::raw(if r.recovery_set {
                    "  Restore the existing backup; the passphrase is entered privately."
                } else {
                    "  No template key or recovery backup remains. Open Faces to re-enroll."
                }));
            }
            Some(r) if r.encrypted && !r.recovery_set => {
                lines.push(Line::from(Span::styled(
                    "  ⚠ No backstop: set one now, or a broken seal means re-enrolling.",
                    Style::new().fg(th().err),
                )));
            }
            Some(_) | None => {}
        }
        lines.push(Line::raw(""));
        push_action_row(
            &mut lines,
            &mut targets,
            &[("s", "set passphrase"), ("t", "restore"), ("f", "forget")],
            area.width,
        );
        self.draw_page_paragraph(f, area, lines, &targets, None);
    }

    /// The release's upgrade notice when the daemon reports a GNOME keyring
    /// token armed for this account; `None` for any other kind, an unknown
    /// kind, or a release with nothing listed.
    fn token_upgrade_notice(&self) -> Option<&'static crate::upgrade_notice::TokenUpgradeNotice> {
        let token = self.keyring_armed == Some(true)
            && self.keyring_kind == Some(irlume_common::KeyringSecretKind::GnomeKeyringToken);
        self.probes.token_upgrade_notice.filter(|_| token)
    }

    fn draw_keyring(&self, f: &mut Frame, area: Rect) {
        let mut targets = Vec::new();
        let armed = self.keyring_armed.unwrap_or(false);
        let status = match self.keyring_armed {
            Some(true) => Span::styled(
                "● armed",
                Style::new().fg(th().ok).add_modifier(Modifier::BOLD),
            ),
            Some(false) => Span::styled("○ not armed", Style::new().dim()),
            None => Span::styled(
                format!("◐ unknown ({})", self.unanswered_reason(Source::Wallet)),
                Style::new().fg(th().warn),
            ),
        };
        let tpm = self.probes.tpm_present;
        let mut lines = vec![
            section("TPM keyring unlock"),
            Line::raw(format!("  wallet {}", self.source_status(Source::Wallet))),
            Line::from(vec![Span::raw("  state    "), status]),
        ];
        // WHAT is sealed, not just whether something is. A GNOME token means
        // this user's password no longer opens that keyring on its own, which
        // is not a thing to leave them to discover at a prompt.
        if armed {
            use irlume_common::KeyringSecretKind as K;
            let (what, note) = match self.keyring_kind {
                Some(K::LoginPassword) => ("login password", ""),
                Some(K::KdeWalletKey) => ("KDE wallet key", " (a typed password still opens it)"),
                Some(K::GnomeKeyringToken) => (
                    "GNOME keyring token",
                    // `[f]` runs the CLI's `keyring forget`, which refuses
                    // this kind.
                    " (after a completed arm your password alone does not open it; token disarm \
                     is currently unavailable)",
                ),
                None => ("unreported by this daemon", ""),
            };
            lines.push(Line::from(vec![
                Span::raw("  sealed   "),
                Span::raw(what.to_string()),
                Span::styled(note.to_string(), Style::new().dim()),
            ]));
            if let Some(notice) = self.token_upgrade_notice() {
                lines.push(Line::from(Span::styled(
                    format!("  ⚠ {}", notice.advice(&self.user)),
                    Style::new().fg(th().warn),
                )));
            }
        }
        if armed {
            let drift = match (self.keyring_checked_at, self.keyring_drift) {
                (_, _) if self.keyring_load.is_some() => "checking…".into(),
                (Some(at), Some(drifted)) => format!(
                    "{} at last explicit check ({}s ago)",
                    if drifted {
                        "drifted since sealing"
                    } else {
                        "matched"
                    },
                    at.elapsed().as_secs(),
                ),
                // The check ran and the daemon gave no verdict.
                (Some(at), None) => format!(
                    "unknown (the check {}s ago gave no verdict)",
                    at.elapsed().as_secs()
                ),
                (None, _) => "unknown (not checked yet)".into(),
            };
            lines.push(Line::from(vec![
                Span::raw("  PCR check "),
                Span::styled(drift, Style::new().dim()),
            ]));
        }
        // The envelope's policy tier when the daemon reports it, in words:
        // its text also carries the pcrlock NV index, an identifier, which
        // F4 lists instead (ADR-0030 §1.10). The static text is the
        // pre-KeyringInfo default; it only applies once the daemon has
        // ANSWERED (an old daemon, or a fresh arm landing on the literal
        // tier). Unanswered, it read as this machine's binding.
        let binding = match (&self.keyring_policy, self.keyring_armed) {
            (Some(p), _) => Span::styled(
                seal_tier_label(p).unwrap_or_else(|| {
                    "tier not recognized; full text under current observations".into()
                }),
                Style::new().dim(),
            ),
            (None, None) => Span::styled(
                format!("◐ unknown ({})", self.unanswered_reason(Source::Wallet)),
                Style::new().fg(th().warn),
            ),
            (None, Some(true)) => Span::styled("policy unreported by daemon", Style::new().dim()),
            (None, Some(false)) => {
                Span::styled("not armed; tier decided at arm time", Style::new().dim())
            }
        };
        lines.extend([
            Line::from(vec![
                Span::raw("  TPM      "),
                if !self.source_usable(Source::Machine) {
                    Span::styled(
                        if self
                            .freshness
                            .observation(Source::Machine)
                            .last_request_failed()
                        {
                            "◐ unknown (system checks did not finish)"
                        } else if self.probes_landed {
                            "◐ unknown (system checks out of date)"
                        } else {
                            "◐ unknown (system checks pending)"
                        },
                        Style::new().fg(th().warn),
                    )
                } else if tpm {
                    Span::styled("● present", Style::new().fg(th().ok))
                } else {
                    Span::styled("✕ none", Style::new().fg(th().err))
                },
            ]),
            Line::from(vec![Span::raw("  binding  "), binding]),
        ]);
        // A fact above that reads unknown says why; its remedy is this
        // action row (ADR-0030 §1.6). `r` here re-reads the wallet and the
        // machine checks and re-runs the PCR check.
        self.push_unanswered_remedy(&mut lines, &mut targets, area.width);
        lines.push(Line::raw(""));
        // The unlock trigger depends on this box's hardware.
        if self.caps.ir_pair {
            lines.push(Line::from(Span::styled(
                "  At a face login the daemon unseals that secret and delivers it,",
                Style::new().dim(),
            )));
            lines.push(Line::from(Span::styled(
                "  so your wallet opens with no prompt.",
                Style::new().dim(),
            )));
        } else if self.fp_present {
            lines.push(Line::from(Span::styled(
                "  At a fingerprint login the daemon unseals that secret (ADR-0003)",
                Style::new().dim(),
            )));
            lines.push(Line::from(Span::styled(
                "  and delivers it, so your wallet opens with no prompt.",
                Style::new().dim(),
            )));
        }
        lines.push(Line::raw(""));
        let tier2 = self
            .keyring_policy
            .as_deref()
            .is_some_and(|p| p.contains("Tier 2"));
        if armed {
            if tier2 {
                lines.push(Line::from(Span::styled(
                    "  Tier 2 seal (survives kernel updates). After a firmware or Secure",
                    Style::new().dim(),
                )));
                lines.push(Line::from(Span::styled(
                    "  Boot change, the boot measurements move; refreshing the pcrlock",
                    Style::new().dim(),
                )));
                lines.push(Line::from(Span::styled(
                    "  policy keeps face unlock working (no re-arm needed).",
                    Style::new().dim(),
                )));
                lines.push(Line::from(Span::styled(
                    "  Resealing re-binds the same password to the current TPM state.",
                    Style::new().dim(),
                )));
            } else {
                lines.push(Line::from(Span::styled(
                    "  ⚠ if a firmware/dbx update moves the bound PCRs, unseal fails;",
                    Style::new().fg(th().warn),
                )));
                lines.push(Line::from(Span::styled(
                    "    resealing re-binds to the current PCRs with the same password.",
                    Style::new().dim(),
                )));
            }
            // The action row's labels are short; the prose says what re-arm
            // is for. Only a sealed login password goes stale when it changes.
            if self.keyring_kind == Some(irlume_common::KeyringSecretKind::LoginPassword) {
                lines.push(Line::from(Span::styled(
                    "  Re-arm after a login password change so the new password is sealed.",
                    Style::new().dim(),
                )));
            }
        } else if self.keyring_armed == Some(false) {
            // Only an OBSERVED not-armed earns this line; with the daemon
            // unreachable the state row above already says unknown, and
            // "won't open your wallet" would contradict it.
            let how = if self.caps.ir_pair {
                "face"
            } else {
                "fingerprint"
            };
            lines.push(Line::from(Span::styled(
                format!("  Not armed; {how} login won't open your wallet yet."),
                Style::new().dim(),
            )));
        }
        lines.push(Line::raw(""));
        // One action row (ADR-0030 §1.4), in `screen_actions`' order so the
        // F6 walk moves left to right. Reseal and the PCR check need a seal
        // that exists, so `b` and `d` show once armed; `p` refreshes the
        // policy a Tier 2 seal is bound to. The handlers keep their guards.
        let actions: &[(&str, &str)] = match (armed, tier2) {
            (true, true) => &[
                ("a", "re-arm"),
                ("b", "reseal"),
                ("f", "forget"),
                ("p", "refresh pcrlock"),
                ("d", "check PCRs"),
            ],
            (true, false) => &[
                ("a", "re-arm"),
                ("b", "reseal"),
                ("f", "forget"),
                ("d", "check PCRs"),
            ],
            (false, _) => &[("a", "arm with your login password"), ("f", "forget")],
        };
        push_action_row(&mut lines, &mut targets, actions, area.width);
        self.draw_page_paragraph(f, area, lines, &targets, None);
    }

    /// How many enrolled scans the LOADED recognizer can match, or `None`
    /// when the daemon predates per-recognizer reporting (then nothing can be
    /// said and the flat total stands). Feeds [`count_badge`]: a profile full
    /// of another recognizer's scans is not healthy enrollment (#288).
    fn live_scans(&self) -> Option<usize> {
        // One daemon, one loaded recognizer: every summary carries the same
        // live_recognizer, so the first is the answer.
        let live = self
            .profiles
            .iter()
            .find_map(|p| p.live_recognizer.as_deref())?;
        Some(
            self.profiles
                .iter()
                .map(|p| p.scans_by_recognizer.get(live).copied().unwrap_or(0))
                .sum(),
        )
    }

    /// The few outcomes that matter on Overview. Advanced tools remain in the
    /// sidebar instead of turning the summary into a second copy of navigation.
    fn hub_rows(&self) -> Vec<(&'static str, Option<bool>, usize)> {
        let scans: usize = self.profiles.iter().map(|p| p.scans.len()).sum();
        let diagnostics = if self
            .repair
            .iter()
            .any(|c| matches!(c.sev, Sev::Fail | Sev::Warn))
        {
            Some(false)
        } else if self.repair.iter().any(|c| c.sev == Sev::Unknown)
            || (!self.probes_landed && self.repair.is_empty())
        {
            None
        } else {
            Some(self.daemon_up)
        };
        // None means not observed yet, never "no". These rows express outcomes
        // in user language and follow the setup order in the sidebar.
        let all: [(&'static str, Option<bool>, usize); 6] = [
            (
                "Faces",
                self.profiles_loaded.then_some(scans > 0),
                SC_PROFILES,
            ),
            ("Login & Apps", self.login_wired_known(), SC_PAM),
            ("Password Wallet", self.keyring_armed, SC_KEYRING),
            (
                "Recovery",
                self.recovery
                    .map(|r| r.encrypted && r.recovery_set && r.key_present),
                SC_RECOVERY,
            ),
            (
                "Fingerprint",
                (self.source_usable(Source::FingerprintReader)
                    && self.source_usable(Source::Fingerprint))
                .then_some(self.fp_present && !self.fp.enrolled.is_empty()),
                SC_FINGERPRINT,
            ),
            ("Diagnostics", diagnostics, SC_REPAIR),
        ];
        all.into_iter()
            .filter(|(_, _, sc)| self.visible.contains(sc))
            .collect()
    }

    fn overview_primary(&self) -> (&'static str, &'static str) {
        let has_failure = !self.daemon_up || self.repair.iter().any(|c| c.sev == Sev::Fail);
        if self.is_first_run() && !has_failure {
            return ("e", "Enroll Face");
        }
        let needs_attention = has_failure || self.repair.iter().any(|c| c.sev == Sev::Warn);
        if needs_attention {
            ("d", "Open Diagnostics")
        } else if self.caps.rgb && self.enrolled_known() != Some(true) {
            ("e", "Enroll Face")
        } else if self.enrolled_known() == Some(true) && self.login_wired_known() == Some(false) {
            ("w", "Connect Login")
        } else if self.caps.rgb {
            ("i", "Test Recognition")
        } else {
            ("r", "Refresh Status")
        }
    }

    /// Concrete factual summary for an Overview status row (ADR-0030 §1.6:
    /// facts instead of bare "yes"/"no").
    fn overview_row_badge(&self, screen: usize, ok: Option<bool>, scans: usize) -> Span<'static> {
        match screen {
            SC_PROFILES => count_badge(
                self.profiles_loaded,
                self.profiles.len(),
                scans,
                self.live_scans(),
            ),
            SC_PAM => match ok {
                Some(true) => {
                    let wired: Vec<&str> = self
                        .pam_cache
                        .rows
                        .iter()
                        .filter(|(_, present, is_wired)| *present && *is_wired)
                        .map(|(label, _, _)| match label.as_str() {
                            "polkit (apps)" => "polkit",
                            other => other,
                        })
                        .collect();
                    let text = if wired.is_empty() {
                        "● wired".to_string()
                    } else {
                        format!("● wired: {}", wired.join(", "))
                    };
                    Span::styled(text, Style::new().fg(th().ok))
                }
                Some(false) => Span::styled("○ not connected", Style::new().dim()),
                None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
            },
            SC_KEYRING => match ok {
                Some(true) => {
                    let text = match self.keyring_policy.as_deref().and_then(seal_tier_label) {
                        Some(tier) => format!("● armed · {tier}"),
                        None => "● armed".to_string(),
                    };
                    Span::styled(text, Style::new().fg(th().ok))
                }
                Some(false) => Span::styled("○ not armed", Style::new().dim()),
                None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
            },
            SC_RECOVERY => match self.recovery {
                None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
                Some(r) if r.encrypted && !r.key_present => {
                    let text = if r.recovery_set {
                        "✕ key missing · passphrase set"
                    } else {
                        "✕ key missing · passphrase not set"
                    };
                    Span::styled(text, Style::new().fg(th().err))
                }
                Some(r) if r.recovery_set && r.encrypted => {
                    Span::styled("● passphrase set", Style::new().fg(th().ok))
                }
                Some(r) if r.recovery_set => {
                    let text = if r.key_present {
                        "⚠ passphrase set · not encrypted"
                    } else {
                        "⚠ passphrase set · unencrypted, no key"
                    };
                    Span::styled(text, Style::new().fg(th().warn))
                }
                Some(_) => Span::styled("○ not set", Style::new().dim()),
            },
            SC_FINGERPRINT => match ok {
                Some(true) => {
                    let count = self.fp.enrolled.len();
                    let noun = if count == 1 { "finger" } else { "fingers" };
                    Span::styled(format!("● {count} {noun}"), Style::new().fg(th().ok))
                }
                Some(false) => Span::styled("○ none enrolled", Style::new().dim()),
                None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
            },
            SC_REPAIR => {
                if !self.daemon_up {
                    use crate::commands::DaemonReach as R;
                    use irlume_common::live::LiveStage;
                    let live_stage = self
                        .live
                        .as_ref()
                        .filter(|_| self.source_usable(Source::Live))
                        .map(|live| live.stage);
                    return match (live_stage, self.daemon_reach) {
                        (Some(LiveStage::Starting), _) | (None, R::Starting) => {
                            Span::styled("◐ daemon starting", Style::new().fg(th().warn))
                        }
                        (Some(LiveStage::Stopping), _) => {
                            Span::styled("⚠ daemon stopping", Style::new().fg(th().warn))
                        }
                        (Some(LiveStage::Unknown), _) => {
                            Span::styled("◐ daemon state unknown", Style::new().fg(th().warn))
                        }
                        (None, R::AccessDenied) => {
                            Span::styled("✕ daemon access denied", Style::new().fg(th().err))
                        }
                        _ => Span::styled("✕ daemon stopped", Style::new().fg(th().err)),
                    };
                }
                let ok_n = self.repair.iter().filter(|c| c.sev == Sev::Ok).count();
                let warn_n = self.repair.iter().filter(|c| c.sev == Sev::Warn).count();
                let fail_n = self.repair.iter().filter(|c| c.sev == Sev::Fail).count();
                let unk_n = self.repair.iter().filter(|c| c.sev == Sev::Unknown).count();
                if fail_n > 0 {
                    let text = if warn_n > 0 {
                        format!("✕ {fail_n} failed, {warn_n} advisory")
                    } else {
                        format!("✕ {fail_n} failed")
                    };
                    Span::styled(text, Style::new().fg(th().err))
                } else if warn_n > 0 {
                    let text = if ok_n > 0 {
                        format!("⚠ {ok_n} ok, {warn_n} advisory")
                    } else {
                        format!("⚠ {warn_n} advisory")
                    };
                    Span::styled(text, Style::new().fg(th().warn))
                } else if unk_n > 0 || (!self.probes_landed && self.repair.is_empty()) {
                    Span::styled("◐ unknown", Style::new().fg(th().warn))
                } else if ok_n > 0 {
                    Span::styled(format!("● {ok_n} ok"), Style::new().fg(th().ok))
                } else {
                    Span::styled("● all ok", Style::new().fg(th().ok))
                }
            }
            _ => onoff_opt(ok),
        }
    }

    /// Whether the Overview leads with the attempt record: only where face
    /// authentication can happen at all (the same camera notion as the
    /// navigation), since the record is a face record (ADR-0030 §3).
    fn shows_attempts(&self) -> bool {
        self.caps.rgb || self.reported_caps.rgb
    }

    /// Unix seconds now, for the "when" of the attempt line and of the
    /// Faces recognition-test line.
    fn wall_now(&self) -> u64 {
        self.wall_override.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs())
        })
    }

    /// The local zone's offset from UTC at `at` (unix seconds), for the
    /// attempt line's dates, the Faces capture dates and the recognition-test
    /// line. A pinned wall clock pins the zone too, so tests read the same
    /// dates in every time zone.
    fn utc_offset(&self, at: u64) -> i64 {
        if self.wall_override.is_some() {
            0
        } else {
            local_utc_offset(at).unwrap_or(0)
        }
    }

    /// The Overview's attempt block (ADR-0030 §2) for a pane `width` cells
    /// wide, the camera on a `spare_row` of its own when it needs one;
    /// `None` on a machine without face authentication.
    fn attempt_lines(&self, width: usize, spare_row: bool) -> Option<Vec<String>> {
        if !self.shows_attempts() {
            return None;
        }
        // Only a listing that is still current places a camera; the
        // Overview never asks for one (ADR-0030 §6: it opens devices).
        let listed = self
            .source_usable(Source::Cameras)
            .then_some(self.pairs.as_slice());
        Some(attempts::block(
            self.attempts.as_ref(),
            self.freshness
                .observation(Source::Attempts)
                .last_request_failed(),
            &self.user,
            self.wall_now(),
            &|at| self.utc_offset(at),
            listed,
            width,
            spare_row,
        ))
    }

    fn draw_welcome(&self, f: &mut Frame, area: Rect) {
        let scans: usize = self.profiles.iter().map(|p| p.scans.len()).sum();
        let fails = self.repair.iter().filter(|c| c.sev == Sev::Fail).count();
        let warns = self.repair.iter().filter(|c| c.sev == Sev::Warn).count();
        let live_transition = self
            .live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
            .is_some_and(|live| {
                live.stage != irlume_common::live::LiveStage::Ready || !live.tracking_available
            });
        let (headline, detail, color) = if live_transition {
            ("Checking daemon readiness", "The daemon responded; its work state is changing or unavailable. F4 shows the current observation.", th().warn)
        } else if !self.daemon_up {
            (
                "Irlume needs attention",
                "The background service is not responding.",
                th().err,
            )
        } else if !self
            .live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
            .is_some_and(|live| {
                live.stage == irlume_common::live::LiveStage::Ready && live.tracking_available
            })
        {
            ("Checking daemon readiness", "Current daemon work state is unavailable or changing; F4 shows the latest observation.", th().warn)
        } else if fails > 0 {
            (
                "Irlume needs attention",
                "Diagnostics explains what failed and how to repair it.",
                th().err,
            )
        } else if self.caps.rgb && self.enrolled_known() == Some(false) {
            (
                "Set up face unlock",
                "Your password remains available during and after setup.",
                th().accent,
            )
        } else if self.enrolled_known() == Some(true) && self.login_wired_known() == Some(false) {
            (
                "Finish login setup",
                "Your face is enrolled; connect it to login and the lock screen.",
                th().warn,
            )
        } else if self.enrolled_known() == Some(true) && self.login_wired_known().is_none() {
            (
                "Checking login integration",
                "Your face is enrolled; login wiring has not been observed yet.",
                th().accent,
            )
        } else if self.enrolled_known() == Some(true) && self.face_camera_presence() != Some(true) {
            ("Camera availability unconfirmed", "The saved enrollment remains; current face-camera availability is not established.", th().warn)
        } else if !self.source_usable(Source::Machine) {
            (
                "Checking setup observations",
                "Current diagnostics are unavailable; previous checks are not a readiness result.",
                th().warn,
            )
        } else if warns > 0 {
            (
                "Setup has advisories",
                "Diagnostics has an advisory worth reviewing.",
                th().warn,
            )
        } else if self.enrolled_known() == Some(true) {
            (
                "Face unlock is ready",
                "Face unlock active; your password always remains available.",
                th().ok,
            )
        } else {
            (
                "Checking your setup",
                "Status fills in as the local service responds.",
                th().accent,
            )
        };
        // ADR-0030 §2: the Overview leads with the account's last face
        // attempt, and the one recommended step stays on screen under it. A
        // pane too short for every row at full spacing (`needed`; 13 rows at
        // 80x24) sheds the blank rows, then the "Recommended method" label,
        // before any row that carries content. Click targets take each row's
        // final place.
        let width = usize::from(area.width);
        let rows = self.hub_rows();
        let needed = |block: &Option<Vec<String>>| {
            block.as_ref().map_or(0, |block| block.len() + 1) + rows.len() + 8
        };
        // The camera takes a row of its own only when the pane has one to
        // spare at full spacing.
        let mut block = self.attempt_lines(width, false);
        if needed(&block) < usize::from(area.height) {
            block = self.attempt_lines(width, true);
        }
        let needed = needed(&block);
        let mut excess = needed.saturating_sub(usize::from(area.height));
        let mut keep = || {
            if excess == 0 {
                return true;
            }
            excess -= 1;
            false
        };
        let gap_after_block = block.is_some() && keep();
        let gap_before_status = keep();
        let gap_before_action = keep();
        let method_label = keep();
        let mut lines = Vec::new();
        if let Some(block) = block {
            for (index, text) in block.into_iter().enumerate() {
                let style = if index == 0 {
                    Style::new()
                } else {
                    Style::new().dim()
                };
                lines.push(Line::from(Span::styled(text, style)));
            }
            if gap_after_block {
                lines.push(Line::raw(""));
            }
        }
        lines.push(Line::from(Span::styled(
            format!("  {headline}"),
            Style::new().fg(color).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            format!("  {detail}"),
            Style::new().dim(),
        )));
        if gap_before_status {
            lines.push(Line::raw(""));
        }
        lines.push(section("Status  (↑↓ select · Enter open)"));
        for (i, (label, ok, screen)) in rows.into_iter().enumerate() {
            let selected = i == self.hub_sel;
            let mut style = Style::new();
            if selected {
                style = style.fg(th().accent).add_modifier(Modifier::BOLD);
            }
            let badge = self.overview_row_badge(screen, ok, scans);
            let marker = if selected { '▸' } else { ' ' };
            let y = area.y.saturating_add(lines.len() as u16);
            if y < area.y.saturating_add(area.height) {
                self.hit(Rect::new(area.x, y, area.width, 1), Click::Hub(i));
            }
            lines.push(Line::from(vec![
                Span::styled(format!("  {marker} {label:<20}"), style),
                badge,
            ]));
        }
        if gap_before_action {
            lines.push(Line::raw(""));
        }
        let (key, label) = self.overview_primary();
        if method_label {
            lines.push(Line::from(Span::styled(
                "  Recommended method",
                Style::new().dim(),
            )));
        }
        lines.push(Line::from(Span::styled(
            format!("  {}", self.recommended()),
            Style::new().fg(th().ok),
        )));
        let action_y = area.y.saturating_add(lines.len() as u16);
        if action_y < area.y.saturating_add(area.height) {
            self.hit(
                Rect::new(area.x, action_y, area.width, 1),
                Click::Key(footer_keycode(key).expect("overview actions use one key")),
            );
        }
        lines.push(Line::from(vec![
            Span::styled(format!("  {key} "), th().chip),
            Span::styled(label, Style::new().add_modifier(Modifier::BOLD)),
        ]));
        // The Paragraph does not wrap (the hit rows above rely on one line
        // per row), so a line wider than the pane ends in an ellipsis rather
        // than being cut silently (ADR-0030 §1.7).
        let lines: Vec<Line> = lines
            .into_iter()
            .map(|line| clip_line(line, width))
            .collect();
        f.render_widget(Paragraph::new(lines), area);
    }

    /// Diagnostics (ADR-0030 §2): the counts, one row per check (●/⚠/✕/◐)
    /// of everything irlume needs to run, then the platform trust anchors
    /// and the page's actions, in one scrolling page. The selected check
    /// opens in place on Enter (its full diagnosis, then its fix as an
    /// action row); at 120 columns or wider the same details also stand in
    /// a right-hand column (§1.8). Covers the `irlume doctor`/`diag`/`deps`
    /// checks that have a remediation or that a TUI-only user would
    /// otherwise miss (daemon, models, cameras, SELinux/AppArmor, wiring
    /// drift, keyring drift, login-keyring locked, recovery, TPM). Some
    /// advisory-only doctor lines (fingerprint vendor-stack, polkit sandbox,
    /// install hygiene) stay in `doctor`, which the page's actions open.
    fn draw_repair(&self, f: &mut Frame, area: Rect) {
        let (area, details_area) = Self::details_split(area, Self::DIAGNOSTICS_LIST_MIN_WIDTH);
        let width = usize::from(area.width);
        let reveal_selected = self.repair_reveal.replace(false);
        let selected = self.repair_sel.min(self.repair.len().saturating_sub(1));
        let check = self.repair.get(selected);
        let ok = self.repair.iter().filter(|c| c.sev == Sev::Ok).count();
        let fail = self.repair.iter().filter(|c| c.sev == Sev::Fail).count();
        let warn = self.repair.iter().filter(|c| c.sev == Sev::Warn).count();
        let unknown = self.repair.iter().filter(|c| c.sev == Sev::Unknown).count();

        // ---- details column ---------------------------------------------
        // Drawn first, so the page knows whether the column holds the fix.
        // An open check carries its fix under its row instead, so the fix's
        // action row is drawn once.
        let column_holds_fix = match details_area {
            Some(column) => {
                let (lines, actions, manual) = match check {
                    Some(c) => {
                        let (details, actions, manual) =
                            repair_details(c, fail, !self.repair_expanded);
                        let mut lines = vec![section(&c.label)];
                        lines.extend(details);
                        let actions: Vec<(usize, KeyCode)> = actions
                            .into_iter()
                            .map(|(row, key)| (row + 1, key))
                            .collect();
                        (lines, actions, manual.map(|row| row + 1))
                    }
                    None => (
                        vec![Line::from(Span::styled(
                            "  no check selected",
                            Style::new().dim(),
                        ))],
                        Vec::new(),
                        None,
                    ),
                };
                // A manual instruction the column cuts is shown nowhere, so
                // the page keeps `f`, which echoes it to Activity.
                self.draw_details_column(f, column, lines, &actions, manual.as_slice())
            }
            None => false,
        };

        // ---- counts and checklist ---------------------------------------
        let mut lines = vec![Line::from(vec![
            Span::styled(format!("  {ok} ok"), Style::new().fg(th().ok)),
            Span::styled(format!("   {warn} warn"), Style::new().fg(th().warn)),
            Span::styled(format!("   {fail} fail"), Style::new().fg(th().err)),
            Span::styled(format!("   {unknown} unknown"), Style::new().fg(th().warn)),
        ])];
        // The line under the counts is always there, and the refresh note
        // fits one row beside the details column: the periodic refresh
        // never moves the rows under the pointer.
        lines.push(if !self.probes_landed {
            Line::raw("  System checks pending; setup state is not fully established.")
        } else if self.probes_load.is_some() {
            Line::raw("  Refreshing; showing the last completed checks.")
        } else {
            Line::raw("")
        });
        let mut targets = Vec::new();
        let mut reveal = None;
        if self.repair.is_empty() {
            lines.push(Line::from(Span::styled(
                "  No checks have run yet.",
                Style::new().dim(),
            )));
        }
        for (i, c) in self.repair.iter().enumerate() {
            let start = lines.len();
            let open = i == selected && self.repair_expanded;
            targets.push(PageTarget::whole(start, Click::Select(i)));
            lines.push(repair_row(c, width, open, i == selected));
            if open {
                // The diagnosis under the row is explanatory text and never
                // acts; only the fix's action row does.
                let offset = lines.len();
                let (details, actions, _) = repair_details(c, fail, true);
                lines.extend(details);
                targets.extend(
                    actions
                        .into_iter()
                        .map(|(row, key)| PageTarget::whole(offset + row, Click::Key(key))),
                );
            }
            if i == selected && reveal_selected {
                // The first check also brings the counts into view.
                let first = if i == 0 { 0 } else { start };
                reveal = Some(first..lines.len());
            }
        }

        // ---- platform ---------------------------------------------------
        let (sb_present, sb_enabled, sb_setup) = self.probes.secureboot;
        let sb = if !self.probes_landed {
            ("unknown", th().warn)
        } else if sb_enabled {
            ("enabled", th().ok)
        } else if sb_setup {
            ("setup mode", th().warn)
        } else if sb_present {
            ("disabled", th().warn)
        } else {
            ("n/a", th().warn)
        };
        let (tpm_text, tpm_style) = if !self.probes_landed {
            ("◐ TPM unknown", Style::new().fg(th().warn))
        } else if self.probes.tpm_present {
            ("● TPM", Style::new().fg(th().ok))
        } else {
            ("✕ no TPM", Style::new().fg(th().err))
        };
        lines.push(Line::raw(""));
        lines.push(Line::from(vec![
            Span::styled("  platform  ", Style::new().dim()),
            Span::styled(tpm_text, tpm_style),
            Span::styled(" · ", Style::new().dim()),
            Span::styled(format!("Secure Boot {} · ", sb.0), Style::new().fg(sb.1)),
            Span::styled(self.probes.boot_mode.clone(), Style::new().dim()),
        ]));
        // The seal is pcrlock NV where provisioned, else literal PCR-7 (see
        // irlume-core/src/tpm.rs `seal`); a signed PCR-11 seal is only what an
        // earlier release left behind. The daemon's KeyringInfo names the
        // armed envelope's actual policy, shown here in full while the Wallet
        // page names only its tier; no local probe can predict it, so without
        // an answer this line says only whether anything is armed, and that
        // it does not know when the wallet state itself went unobserved.
        lines.push(Line::from(vec![
            Span::styled("  PCR policy ", Style::new().dim()),
            Span::styled(
                if let Some(p) = &self.keyring_policy {
                    p.clone()
                } else if !self.daemon_up {
                    "unknown (observation unavailable)".to_string()
                } else if self.keyring_armed == Some(true) {
                    "unreported by this daemon".to_string()
                } else if self.keyring_armed == Some(false) {
                    "not armed; tier decided at arm time".to_string()
                } else {
                    "unknown (wallet state not observed)".to_string()
                },
                Style::new().dim(),
            ),
        ]));
        lines.push(Line::raw(""));

        // ---- actions ----------------------------------------------------
        let mut page_actions = Vec::new();
        push_page_action(
            &mut lines,
            &mut page_actions,
            "l",
            "IR test",
            "runs the IR PAD self-test with sudo; look at the camera",
        );
        push_page_action(
            &mut lines,
            &mut page_actions,
            "s",
            "Create Support Report",
            "read-only; captures no camera data",
        );
        // The selected check's details carry its fix row, or say what to
        // do when nothing runs, wherever they show: under the open row, or
        // in a details column that drew the fix row, or the manual
        // instruction, whole.
        let fix_shown = check.is_some() && (self.repair_expanded || column_holds_fix);
        if !fix_shown {
            push_page_action(&mut lines, &mut page_actions, "f", "fix selected", "");
        }
        push_page_actions(
            &mut lines,
            &mut page_actions,
            &[
                ("r", "re-check"),
                ("d", "doctor"),
                ("D", "doctor as administrator"),
                ("w", "watch logs"),
            ],
        );
        targets.extend(
            page_actions
                .into_iter()
                .map(|(row, key)| PageTarget::whole(row, Click::Key(key))),
        );
        self.draw_page_paragraph(f, area, lines, &targets, reveal);
    }

    /// Shared by the body, help and F6; never probes the host while drawing.
    fn bitwarden_setup_needed(&self) -> bool {
        self.heavy_known
            && matches!(
                self.heavy.as_ref(),
                Some(crate::bitwarden::TuiState::NeedsSetup)
            )
    }

    fn draw_pam(&self, f: &mut Frame, area: Rect) {
        let mut page_actions = Vec::new();
        let mut lines = vec![
            section("PAM services (face auth wiring)"),
            Line::raw(format!("  {}", self.source_status(Source::Machine))),
        ];
        // Everything below renders `self.pam_cache`, computed with the
        // diagnostics: draw used to re-read every PAM service file and probe
        // the LSM on EVERY FRAME, which is I/O in a render loop.
        let mut absent = Vec::new();
        for (label, present, wired) in &self.pam_cache.rows {
            if !present {
                absent.push(label.as_str());
                continue;
            }
            let val = if *wired {
                Span::styled(
                    "● wired",
                    Style::new().fg(th().ok).add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled("○ not wired", Style::new().dim())
            };
            lines.push(Line::from(vec![Span::raw(format!("  {label:<16}")), val]));
        }
        if !absent.is_empty() {
            lines.push(Line::from(Span::styled(
                format!("  Not installed: {}", absent.join(", ")),
                Style::new().dim(),
            )));
        }
        // The #200 advisory, same walk as `login status`: a wired greeter
        // whose released password nothing turns into an open wallet is the
        // one failure the user sees as "KWallet prompts anyway", and every
        // other row here says wired ✓ while it happens.
        for w in &self.pam_cache.handoffs {
            let detail = match w.auth_only {
                Some(m) => format!(
                    "  ⚠ {}: {m} reads the password but has no session line; the wallet will still prompt",
                    w.service
                ),
                None => format!(
                    "  ⚠ {}: nothing reads the released password; the wallet will still prompt",
                    w.service
                ),
            };
            lines.push(Line::from(Span::styled(detail, Style::new().fg(th().err))));
        }
        // LSM row is distro-aware: SELinux (Fedora-family), AppArmor
        // (Debian/Ubuntu-family), or nothing (e.g. Arch default); showing a
        // SELinux row on a non-SELinux system reads as a fault that isn't one.
        if self.pam_cache.selinux_present {
            let sel = match self.pam_cache.selinux {
                Some(true) => Span::styled("● loaded", Style::new().fg(th().ok)),
                Some(false) => Span::styled("✕ not loaded", Style::new().fg(th().err)),
                None => Span::styled("unknown (needs root)", Style::new().dim()),
            };
            lines.push(Line::from(vec![
                Span::raw(format!("  {:<16}", "SELinux module")),
                sel,
            ]));
        } else {
            // AppArmor row: prefer the daemon's real confinement (Health.apparmor
            // from its /proc/self/attr). The on-disk profile existing does not
            // prove the daemon is confined (apparmor_parser can fail silently at
            // install). Fall back to the on-disk-profile heuristic only for an
            // older daemon that doesn't report the field.
            let aa = self.health.as_ref().and_then(|h| h.apparmor.as_deref());
            let val = match aa {
                Some(l) if l.contains("unconfined") => Some(Span::styled(
                    "⚠ daemon UNCONFINED (profile installed but not loaded)",
                    Style::new().fg(th().err),
                )),
                Some(l) if l.contains("(complain)") => Some(Span::styled(
                    "◐ profile loaded in complain mode (not enforcing)",
                    Style::new().dim(),
                )),
                Some(_) => Some(Span::styled(
                    "● daemon confined (enforce)",
                    Style::new().fg(th().ok),
                )),
                None if self.pam_cache.apparmor_enabled => {
                    Some(if self.pam_cache.apparmor_profiled {
                        Span::styled("● irlume profile installed", Style::new().fg(th().ok))
                    } else {
                        Span::styled(
                            "active; irlume unconfined (profile optional)",
                            Style::new().dim(),
                        )
                    })
                }
                None => None, // AppArmor not enabled this boot: no row
            };
            if let Some(val) = val {
                lines.push(Line::from(vec![
                    Span::raw(format!("  {:<16}", "AppArmor")),
                    val,
                ]));
            }
        }
        lines.push(Line::raw(""));
        lines.push(section("What each does"));
        let secure_face = self.observed_ir_pair();
        if secure_face {
            lines.push(Line::from(Span::styled(
                "  supported greeter: face can TPM-unseal password for a configured wallet",
                Style::new().dim(),
            )));
            lines.push(Line::from(Span::styled(
                "  lock screen: face verification only, no wallet release",
                Style::new().dim(),
            )));
        } else if self.observed_webcam_only() {
            lines.push(Line::from(Span::styled(
                "  greeter (RGB-only): face is not accepted for login",
                Style::new().dim(),
            )));
            lines.push(Line::from(Span::styled(
                "  face is only for supported lock screens after you sign in",
                Style::new().dim(),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                "  tier unknown (observation unavailable); password remains the fallback",
                Style::new().dim(),
            )));
        }
        lines.push(Line::from(Span::styled(
            "  always fail-safe to the password: no lockout.",
            Style::new().dim(),
        )));
        lines.push(Line::raw(""));
        lines.push(section("Change (root)"));
        // One consistent shape per action: [key] in a fixed accent column, a
        // verb-first label padded to a common width, then a dim detail column.
        // Scannable as a command list instead of a paragraph; the key never
        // wanders into the middle of a sentence.
        push_page_action(
            &mut lines,
            &mut page_actions,
            "w",
            "Wire login + lock",
            "connect login and lock screen where supported",
        );
        let extra_wiring_hint = if secure_face {
            "optional; if prompted, type yes for one face attempt"
        } else {
            "optional; connects the current method where supported"
        };
        push_page_action(
            &mut lines,
            &mut page_actions,
            "u",
            "Wire face-sudo",
            extra_wiring_hint,
        );
        push_page_action(
            &mut lines,
            &mut page_actions,
            "p",
            "Wire app prompts",
            extra_wiring_hint,
        );
        // [b] is an ACTION only when Bitwarden is installed without its polkit
        // action; otherwise its state shows as a status line below.
        if !self.heavy_known {
            lines.push(Line::from(Span::styled(
                "  Bitwarden status unknown (background observation pending)",
                Style::new().dim(),
            )));
        }
        if self.bitwarden_setup_needed() {
            push_page_action(
                &mut lines,
                &mut page_actions,
                "b",
                "Set up Bitwarden",
                "installs its polkit action for system authentication",
            );
        }
        push_page_action(
            &mut lines,
            &mut page_actions,
            "x",
            "Un-wire everything",
            "removes face auth from login/lock/sudo/apps; asks first",
        );
        push_page_action(
            &mut lines,
            &mut page_actions,
            "s",
            "Show full status",
            "opens the detailed console status view",
        );
        // Bitwarden status line (not an action): only when installed and the
        // action is present or snapd owns it. Set apart by a blank line.
        match &self.heavy {
            Some(crate::bitwarden::TuiState::Ready) => {
                let hint = if secure_face {
                    "  (turn on \"unlock with system authentication\"; if prompted, type yes for one face attempt)"
                } else {
                    "  (turn on \"unlock with system authentication\")"
                };
                lines.push(Line::raw(""));
                lines.push(Line::from(vec![
                    Span::raw("  Bitwarden   "),
                    Span::styled("● polkit action installed", Style::new().fg(th().ok)),
                    Span::styled(hint, Style::new().dim()),
                ]));
            }
            Some(crate::bitwarden::TuiState::SnapMissing) => {
                lines.push(Line::raw(""));
                lines.push(Line::from(vec![
                    Span::raw("  Bitwarden   "),
                    Span::styled("○ snap action missing", Style::new().fg(th().warn)),
                    Span::styled(
                        "  run: sudo snap connect bitwarden:polkit",
                        Style::new().dim(),
                    ),
                ]));
            }
            _ => {}
        }
        self.draw_action_paragraph(f, area, lines, &page_actions);
    }

    fn draw_done(&self, f: &mut Frame, area: Rect) {
        let mut page_actions = Vec::new();
        let scans: usize = self.profiles.iter().map(|p| p.scans.len()).sum();
        // Tri-state, not the raw probe bool: before the first sweep lands the
        // bool is a default, and this screen must not read a default as "one
        // step left" (nor as done).
        let wired = self.login_wired_known();
        let mut lines = vec![
            section("Setup dashboard"),
            Line::raw(""),
            Line::from(vec![
                Span::raw("  daemon            "),
                onoff_opt(self.daemon_ready_observed()),
            ]),
            Line::from(vec![
                Span::raw("  auth method       "),
                Span::styled(method_label(&self.fp.method), Style::new().fg(th().accent)),
            ]),
            Line::from(vec![
                Span::raw("  enrollment        "),
                count_badge(
                    self.profiles_loaded,
                    self.profiles.len(),
                    scans,
                    self.live_scans(),
                ),
            ]),
            Line::from(vec![
                Span::raw("  keyring unlock    "),
                onoff_opt(self.keyring_armed),
            ]),
            Line::from(vec![
                Span::raw("  templates enc     "),
                // Three states, not two. An encrypted store whose key is gone
                // cannot be opened by anything, and `encrypted` alone drew it as
                // a green yes; drawing it as "no" would be just as wrong in the
                // other direction. The Recovery tab already says this loudly.
                match self.recovery {
                    Some(r) if r.encrypted && r.key_present => onoff(true),
                    Some(r) if r.encrypted => Span::styled(
                        "⚠ key missing",
                        Style::new().fg(th().err).add_modifier(Modifier::BOLD),
                    ),
                    Some(_) => onoff(false),
                    None => onoff_opt(None),
                },
            ]),
            Line::from(vec![
                Span::raw("  recovery pass     "),
                onoff_opt(self.recovery.map(|r| r.recovery_set)),
            ]),
            Line::from(vec![
                Span::raw("  biopolicy         "),
                // Same tri-state as the policy rows: the CLI half fixed
                // this in `status` (settings.conf is 0600 root-only, so an
                // unreadable key must not print as off), and the two surfaces
                // must agree on the daemon's truthy set and env override.
                match self.preference_state().enforce_biopolicy {
                    Some(v) => onoff(v),
                    None => Span::styled("◐ root-only", Style::new().fg(th().warn)),
                },
            ]),
            Line::from(vec![
                Span::raw("  fingerprint       "),
                onoff_opt(
                    self.source_usable(Source::FingerprintReader)
                        .then_some(self.fp.available),
                ),
            ]),
            Line::from(vec![Span::raw("  login connection  "), onoff_opt(wired)]),
            Line::raw(""),
            Line::from(Span::styled(
                "  These are setup observations, not an authentication-readiness check. Closing this panel does not stop irlumed.",
                Style::new().dim(),
            )),
        ];
        if !self.profiles.is_empty() && wired == Some(false) {
            push_page_actions(&mut lines, &mut page_actions, &[("w", "wire login")]);
        }
        push_page_actions(
            &mut lines,
            &mut page_actions,
            &[("r", "refresh"), ("q", "quit")],
        );
        self.draw_action_paragraph(f, area, lines, &page_actions);
    }

    fn draw_activity(&self, f: &mut Frame, area: Rect) {
        let expanded = area.height >= ACTIVITY_EXPANDED_ROWS;
        let scrolled = self.act_scroll > 0;
        let spinner = if self.reduce_motion {
            "·"
        } else {
            SPIN[self.spin]
        };
        let title = match (&self.op, expanded, scrolled) {
            (Some(op), _, _) => format!(" Activity · {spinner} {}… ", op.label),
            (None, true, true) => format!(
                " Activity · ↑ history ({} up · PgDn/End to follow) ",
                self.act_scroll
            ),
            (None, true, false) => {
                " Activity · newest last · [A] collapse · [L] full history ".to_string()
            }
            (None, false, _) => " Session activity · [A] expand · [L] full history ".to_string(),
        };
        let history_button = title.find("[L]").map(|index| {
            let left = u16::try_from(Line::raw(&title[..index]).width()).unwrap_or(u16::MAX);
            Rect::new(area.x.saturating_add(1).saturating_add(left), area.y, 16, 1)
                .intersection(area)
        });
        let blk = Block::bordered()
            .title(title)
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(if scrolled { th().accent } else { th().blue }));
        let inner = blk.inner(area);
        f.render_widget(blk, area);
        // The collapsed strip is one large disclosure target. Once expanded,
        // only its title row collapses it, leaving log text easy to select/copy.
        let activity_target = if expanded {
            Rect::new(area.x, area.y, area.width, 1)
        } else {
            area
        };
        if let Some(button) = history_button {
            self.hit(button, Click::Key(KeyCode::Char('L')));
        }
        self.hit(activity_target, Click::Key(KeyCode::Char('A')));
        // Detail text always opens a fully readable view; the title keeps the
        // compact disclosure behavior. No normal screen action is dispatched.
        self.hit(inner, Click::Key(KeyCode::Char('L')));
        let h = inner.height as usize;
        // Window ends `act_scroll` lines up from the newest entry.
        // Designed empty state (HIG placeholders): say what will appear, not
        // nothing.
        if self.activity.is_empty() {
            f.render_widget(
                Paragraph::new("No actions recorded in this TUI session.")
                    .style(Style::new().dim()),
                inner,
            );
            return;
        }
        let end = self.activity.len().saturating_sub(self.act_scroll);
        let start = end.saturating_sub(h);
        let lines: Vec<Line> = self.activity[start..end]
            .iter()
            .enumerate()
            .map(|(offset, (g, message))| {
                if !expanded
                    && !scrolled
                    && (self.enroll.is_some() || self.enrollment_result.is_some())
                    && *g == '✓'
                    && message.starts_with(CAPTURED_SCAN_LOG_PREFIX)
                {
                    return Line::raw("Scan progress is shown above.");
                }
                let gs = match g {
                    '→' => Style::new().fg(th().accent),
                    '✓' => Style::new().fg(th().ok),
                    '✗' => Style::new().fg(th().err),
                    _ => Style::new().dim(),
                };
                Line::styled(self.activity.summary(start + offset, inner.width), gs)
            })
            .collect();
        f.render_widget(Paragraph::new(lines), inner);
    }

    fn draw_activity_history(&self, f: &mut Frame) {
        let area = f.area();
        f.render_widget(Clear, area);
        let block = Block::bordered()
            .title(" Session history · [F4] Current status ")
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(th().accent));
        let inner = block.inner(area);
        f.render_widget(block, area);
        self.hit(
            Rect::new(
                area.x.saturating_add(1),
                area.y,
                area.width.saturating_sub(2),
                u16::from(area.height > 0),
            ),
            Click::DialogKey(KeyCode::F(4)),
        );
        let descriptions = [
            "This TUI session: selected actions only; other apps and past sessions are not recorded. Status refreshes automatically query daemon, device and setup observations; camera enumeration may open devices. Setup/test actions can use the camera or TPM, or change configuration. Completion does not prove rollback or camera shutoff. F2 on the main screen opens history and diagnostic tools.",
            "This TUI session only. Refreshes query devices; actions may use hardware or change settings. F2: history/diagnostics.",
            "This TUI session. F2: tools.",
        ];
        // Shorten the explanation on small terminals, never the retained
        // detail viewport. All entry text remains available through scrolling.
        let scope = descriptions
            .iter()
            .copied()
            .find(|text| {
                Paragraph::new(*text)
                    .wrap(Wrap { trim: false })
                    .line_count(inner.width)
                    <= usize::from((inner.height / 2).max(1))
            })
            .unwrap_or(descriptions[2]);
        let scope_rows = Paragraph::new(scope)
            .wrap(Wrap { trim: false })
            .line_count(inner.width) as u16;
        let [context, state, _separator, body, controls] = Layout::vertical([
            Constraint::Length(scope_rows),
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .areas(inner);
        f.render_widget(
            Paragraph::new(scope)
                .wrap(Wrap { trim: false })
                .style(Style::new().dim()),
            context,
        );
        let status = if let Some(op) = &self.op {
            format!("In progress: {} (history does not cancel it)", op.label)
        } else if self.enroll.is_some() {
            "Enrollment in progress (history does not cancel it)".to_string()
        } else if self.activity.following() {
            "Following newest · ↑/PgUp to read earlier".to_string()
        } else {
            "Reading history · End to follow newest".to_string()
        };
        f.render_widget(
            Paragraph::new(vec![
                Line::raw(format!("{} · {status}", self.activity.retention())),
                Line::raw(format!("{} · F4 details", self.live_summary())),
            ]),
            state,
        );
        if self.activity.is_empty() {
            f.render_widget(
                Paragraph::new("No actions recorded in this TUI session."),
                body,
            );
        } else {
            f.render_widget(self.activity.paragraph(body.width, body.height), body);
        }
        let labels = if controls.width >= 39 {
            ["[Esc/L] Close", "[Home] First", "[End] Last"]
        } else {
            ["[Esc] Close", "[Home]", "[End]"]
        };
        let mut x = controls.x;
        for (label, key) in labels
            .into_iter()
            .zip([KeyCode::Esc, KeyCode::Home, KeyCode::End])
        {
            let width = (label.len() as u16).min(controls.right().saturating_sub(x));
            let button = Rect::new(x, controls.y, width, controls.height);
            f.render_widget(Paragraph::new(label).style(selected_style()), button);
            self.hit(button, Click::DialogKey(key));
            x = x
                .saturating_add(width)
                .saturating_add(2)
                .min(controls.right());
        }
    }

    /// Per-screen action keys, ordered primary-first: the footer shows
    /// the first two, the [?] overlay shows them all. Every bound key of a
    /// screen belongs here; the overlay claims to be the full keymap, so a
    /// key documented only in body text is invisible once the body scrolls
    /// or the user reaches for [?].
    fn screen_actions(&self) -> &'static [(&'static str, &'static str)] {
        match self.screen {
            SC_WELCOME => match self.overview_primary().0 {
                "d" => &[
                    ("d", "Open Diagnostics"),
                    ("e", "Enroll Face"),
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
                "e" => &[
                    ("e", "Enroll Face"),
                    ("i", "Test Recognition"),
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
                "w" => &[
                    ("w", "Connect Login…"),
                    ("i", "Test Recognition"),
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
                "i" => &[
                    ("i", "Test Recognition"),
                    ("e", "Enroll Face"),
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
                _ => &[
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
            },
            SC_REPAIR => &[
                ("f", "Fix Selected Issue…"),
                ("r", "Recheck"),
                ("d", "Full Diagnostics"),
                ("D", "Full Diagnostics as Administrator…"),
                ("a", "TPM Diagnostics"),
                ("T", "Record Trace (60s)"),
                ("s", "Create Support Report"),
                ("l", "Test Infrared Camera"),
                ("w", "Show Logs"),
                ("t", "Toggle Debug Logs"),
                ("enter", "Show or Hide Details"),
            ],
            SC_CAMERAS => &[
                ("enter", "Camera Details"),
                ("u", "Use This Camera…"),
                ("r", "Refresh Cameras"),
                ("c", "Inspect Qualification"),
                ("s", "Set Up Emitter…"),
                ("p", "List Units"),
                ("t", "Tune Capture…"),
            ],
            SC_PROFILES => &[
                ("e", "Enroll Face…"),
                ("a", "Improve Recognition"),
                ("n", "Rename…"),
                ("d", "Delete…"),
                ("i", "Test Recognition"),
                ("enter", "Show or Hide Scans"),
            ],
            // Both [b] and [p] are guarded in the handler: [b] reseals a seal that
            // must already exist, and [p] refreshes the boot-measurement policy a
            // Tier 2 seal is bound to. Advertising either where its guard cannot
            // pass offered a key that did nothing and said nothing.
            SC_KEYRING => match (
                self.keyring_armed == Some(true),
                self.keyring_policy
                    .as_deref()
                    .is_some_and(|p| p.contains("Tier 2")),
            ) {
                (true, true) => &[
                    ("a", "Connect Wallet…"),
                    ("b", "Reseal…"),
                    ("f", "Forget…"),
                    ("p", "Refresh PCR Policy…"),
                    ("d", "Check Current PCRs"),
                ],
                (true, false) => &[
                    ("a", "Connect Wallet…"),
                    ("b", "Reseal…"),
                    ("f", "Forget…"),
                    ("d", "Check Current PCRs"),
                ],
                (false, true) => &[
                    ("a", "Connect Wallet…"),
                    ("f", "Forget…"),
                    ("p", "Refresh PCR Policy…"),
                ],
                (false, false) => &[("a", "Connect Wallet…"), ("f", "Forget…")],
            },
            SC_RECOVERY => &[("s", "Set Recovery…"), ("t", "Restore…"), ("f", "Forget…")],
            SC_FINGERPRINT => &[
                ("a", "Enroll Finger…"),
                ("t", "Test Finger"),
                ("e", "Enable Fingerprint…"),
                ("d", "Disable…"),
                ("x", "Reset…"),
            ],
            SC_PAM if self.bitwarden_setup_needed() => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("b", "Configure App Unlock…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
            ],
            SC_PAM => &[
                ("w", "Connect Login…"),
                ("u", "Configure Sudo…"),
                ("p", "Configure App Prompts…"),
                ("x", "Disconnect…"),
                ("s", "Show Status"),
            ],
            SC_SETTINGS if self.consent_override_active() => &[
                ("o", "IR-only…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("b", "Biopolicy…"),
            ],
            SC_SETTINGS => &[
                ("o", "IR-only…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("b", "Biopolicy…"),
            ],
            // [w] only while wiring is OBSERVED missing: the body hides its
            // [w] line on a wired box, and a footer still offering it invites
            // a needless `sudo irlume login enable --apply` re-run. Unknown
            // state (no sweep yet) advertises nothing either way.
            SC_DONE => {
                if self.login_wired_known() == Some(false) {
                    &[
                        ("w", "Connect Login…"),
                        ("u", "Update…"),
                        ("r", "Refresh Status"),
                    ]
                } else {
                    &[("u", "Update…"), ("r", "Refresh Status")]
                }
            }
            _ => &[("r", "Refresh Status")],
        }
    }

    fn draw_footer(&self, f: &mut Frame, area: Rect) {
        let key = |k: &str| Span::styled(format!(" {k} "), th().chip);
        // These controls replay the same state-specific keys as the keyboard.
        // Leaving a generic operation does not retract its daemon request.
        if self.enroll.is_some()
            || self.op.is_some()
            || (self.enrollment_result.is_some() && self.enrollment_result_is_exposed())
        {
            // Esc cancels an enrollment; during a generic task only q leaves
            // (ADR-0030 §1.2: Esc never quits).
            let (chip, code, label) = if self.enroll.is_some() {
                ("esc", KeyCode::Esc, " cancel enrollment")
            } else if self.op.is_some() {
                ("q", KeyCode::Char('q'), " quit · task keeps running")
            } else {
                ("enter", KeyCode::Enter, " dismiss enrollment result")
            };
            let line = Line::from(vec![
                key(chip),
                Span::raw(label),
                Span::raw(if self.op.is_some() && area.width >= 60 {
                    " · working…"
                } else {
                    ""
                }),
            ]);
            let block = Block::bordered()
                .border_type(BorderType::Rounded)
                .border_style(Style::new().dim());
            let inner = block.inner(area);
            let width = (line.width().min(u16::MAX as usize) as u16).min(inner.width);
            f.render_widget(block, area);
            f.render_widget(Paragraph::new(line), inner);
            if width > 0 && inner.height > 0 {
                self.hit(Rect::new(inner.x, inner.y, width, 1), Click::Key(code));
            }
            return;
        }
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().dim());
        let inner = block.inner(area);
        let compact = inner.width < 78;
        let control = |key: &str, label: &str, primary: bool| {
            Line::from(vec![
                Span::styled(format!(" {key} "), th().chip),
                Span::styled(
                    if compact {
                        format!("{label} ")
                    } else {
                        format!(" {label}  ")
                    },
                    if primary {
                        Style::new().bold()
                    } else {
                        Style::new()
                    },
                ),
            ])
        };
        let labels = if compact {
            if inner.width >= 36 {
                ["Menu", "Focus", "More", "Help"]
            } else {
                ["", "", "", ""]
            }
        } else {
            ["sections", "controls", "actions", "shortcuts"]
        };
        let fixed = [
            (control("F3", labels[0], false), KeyCode::F(3)),
            (
                control("F6", labels[1], self.focused_action().is_some()),
                KeyCode::F(6),
            ),
            (control("F2", labels[2], false), KeyCode::F(2)),
            (control("?", labels[3], false), KeyCode::Char('?')),
        ];
        let reserved = fixed.iter().map(|(line, _)| line.width()).sum::<usize>();
        let mut controls = Vec::new();
        let mut used = 0;
        // Retain the familiar wide-screen Tab/action placement. On compact
        // terminals F3 provides direct access to every section in one menu.
        if !compact {
            let tab = Line::from(vec![key("Tab"), Span::raw(" sections  ")]);
            used += tab.width();
            controls.push((tab, KeyCode::Tab));
        }
        let actions = self.focused_action().map_or_else(
            || {
                self.screen_actions()
                    .iter()
                    .take(2)
                    .copied()
                    .collect::<Vec<_>>()
            },
            |action| vec![action],
        );
        for (index, (key, description)) in actions.into_iter().enumerate() {
            let line = control(key, description, index == 0);
            if used + line.width() + reserved <= usize::from(inner.width) {
                if let Some(key) = footer_keycode(key) {
                    used += line.width();
                    controls.push((line, key));
                }
            }
        }
        controls.extend(fixed);
        f.render_widget(block, area);
        let mut x = inner.x;
        for (line, key) in controls {
            let width =
                (line.width().min(u16::MAX as usize) as u16).min(inner.right().saturating_sub(x));
            if width == 0 || inner.height == 0 {
                break;
            }
            let rect = Rect::new(x, inner.y, width, 1);
            f.render_widget(Paragraph::new(line), rect);
            self.hit(rect, Click::Key(key));
            x = x.saturating_add(width);
        }
    }

    /// The full keymap for the [?] overlay: the global keys plus every action
    /// of the CURRENT screen (tier two of the disclosure ladder).
    fn help_body(&self) -> String {
        let mut b = String::from(
            "Global\n              F4  current daemon, camera inventory and observation age\n              F3  choose a section (click or arrows + Enter)\n              F6  focus page actions / return to page selection\n          ↑↓ + Enter/Space  choose and activate a focused action\n              F2  search more actions\n  Tab / \u{2190}\u{2192}  switch section       \u{2191}\u{2193} / j k  select (pages with a list)\n            1-9  section: 1 Overview 2 Faces 3 Wallet 4 Recovery 5 Login 6 Diagnostics 7 Cameras 8 Preferences 9 Fingerprint\n            g / G  first / last row (pages with a list)\n               v  show/hide technical tools\n               r  refresh this page         i  test recognition\n               A  expand/collapse activity history\n               L  full session history and wrapped details\n         PgUp/Dn  read page with F6 focus; otherwise Activity\n               h  Overview              q  quit\n           click  rows and action chips\n        Dialogs  ↑↓ / PgUp/Dn scroll long messages\n               M  release mouse (highlight/copy)\n\nThis screen\n",
        );
        for (k, d) in self.screen_actions() {
            b.push_str(&format!("  {k:<7} {d}\n"));
        }
        b
    }

    fn modal(&self, f: &mut Frame, title: &str, body: &str, buttons: &[(&str, KeyCode)]) {
        self.click_targets.borrow_mut().clear();
        let area = f.area();
        let w = area.width.saturating_sub(4).clamp(20, 72).min(area.width);
        // Grow the box to fit the wrapped body so a long message never clips,
        // on any terminal width; borders + 1-col horizontal padding = 4 chars.
        let inner = (w as usize).saturating_sub(4).max(1);
        let lines = wrapped_line_count(body, inner) as u16;
        // `clamp(3, area.height)` PANICS when the frame is shorter than 3 rows
        // (min > max), taking the whole interface down for anyone whose terminal
        // is a couple of rows tall (a dragged-narrow window, a small tmux split).
        // Cap the floor by what the frame actually has, so a tiny frame gets a
        // cramped box instead of a crash.
        let max_h = area.height.max(1);
        let controls = if buttons.is_empty() { 0 } else { 2 };
        let h = lines
            .saturating_add(2 + controls)
            .clamp(3.min(max_h), max_h);
        let rect = Rect {
            x: area.width.saturating_sub(w) / 2,
            y: area.height.saturating_sub(h) / 2,
            width: w,
            height: h,
        };
        dim_backdrop(f, rect);
        f.render_widget(Clear, rect);
        let blk = Block::bordered()
            .title(format!(" {title} "))
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(if title == "⚠ Problem" {
                th().err
            } else {
                th().accent
            }))
            .padding(ratatui::widgets::Padding::horizontal(1));
        let inner = blk.inner(rect);
        f.render_widget(blk, rect);
        let [body_area, _, button_area] = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(controls.saturating_sub(1)),
            Constraint::Length(u16::from(!buttons.is_empty())),
        ])
        .areas(inner);
        let max_scroll = lines.saturating_sub(body_area.height);
        self.dialog_view.set((rect, max_scroll));
        let scroll = self.dialog_scroll.get().min(max_scroll);
        self.dialog_scroll.set(scroll);
        f.render_widget(
            Paragraph::new(body.to_string())
                .wrap(Wrap { trim: true })
                .scroll((scroll, 0)),
            body_area,
        );
        if max_scroll > 0 {
            let hint = Rect::new(inner.x, button_area.y.saturating_sub(1), inner.width, 1)
                .intersection(inner);
            f.render_widget(
                Paragraph::new("↑↓ / PgUp/Dn / wheel: read more").style(Style::new().dim()),
                hint,
            );
        }
        let cells = Layout::horizontal(
            buttons
                .iter()
                .map(|_| Constraint::Ratio(1, buttons.len() as u32)),
        )
        .split(button_area);
        for (idx, ((label, key), cell)) in buttons.iter().zip(cells.iter()).enumerate() {
            let button_w = u16::try_from(Line::raw(*label).width()).unwrap_or(u16::MAX);
            let button = Rect::new(cell.x, cell.y, cell.width.min(button_w), cell.height);
            f.render_widget(
                Paragraph::new(*label).style(dialog_button_style(idx, buttons.len())),
                button,
            );
            self.hit(button, Click::DialogKey(*key));
        }
    }
}

/// Use the same grapheme-aware wrapper for layout and the scroll limit.
fn wrapped_line_count(text: &str, width: usize) -> usize {
    if width == 0 {
        return 1;
    }
    Paragraph::new(text)
        .wrap(Wrap { trim: true })
        .line_count(width.clamp(1, u16::MAX as usize) as u16)
}

// ---- rich-render helpers --------------------------------------------------

/// A bold accent section header line.
/// The default five stacked regions of the screen. Tests and ordinary frames
/// use the compact recent-activity strip; [`App::frame_rows`] selects the
/// expanded history height when needed.
fn tui_rows(area: Rect) -> [Rect; 5] {
    tui_rows_with_activity(area, ACTIVITY_COLLAPSED_ROWS)
}

fn tui_rows_with_activity(area: Rect, activity_rows: u16) -> [Rect; 5] {
    // Keep three rows for the footer and recent Activity, plus a usable page
    // before expanding history. Overconstraining Min(6) at small heights can
    // squeeze the bordered footer/history down to two rows with no content.
    let activity_rows = activity_rows.min(area.height.saturating_sub(9));
    let body_min = 6.min(area.height.saturating_sub(5 + activity_rows));
    Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(body_min),
        Constraint::Length(activity_rows),
        Constraint::Length(3),
    ])
    .areas(area)
}

/// Map a footer chip's label to the key it fires when clicked.
fn footer_keycode(k: &str) -> Option<KeyCode> {
    match k {
        "Tab" => Some(KeyCode::Tab),
        "enter" => Some(KeyCode::Enter),
        "esc" => Some(KeyCode::Esc),
        _ => {
            let mut ch = k.chars();
            match (ch.next(), ch.next()) {
                (Some(c), None) => Some(KeyCode::Char(c)),
                _ => None,
            }
        }
    }
}

/// Which enrolled role a listed camera pair holds for the account whose
/// enrollment the TUI shows (ADR-0029): the primary binding, an added
/// camera group by its 1-based store position (the "Added camera #N" of
/// Cameras and Faces alike), or none. Labels only: the daemon decides
/// which store an attempt scores against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CameraRole {
    Primary,
    Secondary(usize),
    Unenrolled,
    /// The daemon predates the role fields or the pair has no identity.
    Unknown,
}

impl CameraRole {
    fn label(self) -> &'static str {
        match self {
            CameraRole::Primary => "Primary camera",
            CameraRole::Secondary(_) => "Added camera",
            CameraRole::Unenrolled => "not enrolled",
            CameraRole::Unknown => "",
        }
    }
}

/// A binding (primary or group) names this identity when every bound side
/// equals it and at least one side is bound. An unbound side is unchecked,
/// as the dual path's `GroupPair::matches` treats it.
fn binding_names(rgb: Option<&str>, ir: Option<&str>, identity: &str) -> bool {
    let sides = [rgb, ir];
    let bound = sides.iter().flatten().count();
    bound > 0 && sides.iter().flatten().all(|side| *side == identity)
}

/// `vid:pid` of a binding identity (`vid:pid[:serial]`), for matching a
/// listing that withholds the serial.
fn without_serial(identity: &str) -> &str {
    match identity.match_indices(':').nth(1) {
        Some((at, _)) => &identity[..at],
        None => identity,
    }
}

/// What a listed pair tells the client about itself for role matching.
#[derive(Clone, Copy, Debug)]
struct RoleCandidate<'a> {
    /// The full binding identity; a root peer only.
    identity: Option<&'a str>,
    /// `vid:pid`, every peer.
    id: Option<&'a str>,
    /// Whether the unit reports a serial (withheld from non-root peers).
    serial_present: bool,
    /// The daemon's pair handle (ADR-0030 §4): when present, the daemon
    /// has correlated roles itself and the enrollment reply names this
    /// pair by `connected_handle`, so no identity matching is needed.
    handle: Option<&'a str>,
}

/// Whether a binding names the candidate: `Some(true)` / `Some(false)`
/// when the client can tell, `None` when it cannot.
fn binding_names_candidate(
    rgb: Option<&str>,
    ir: Option<&str>,
    candidate: RoleCandidate<'_>,
) -> Option<bool> {
    if let Some(identity) = candidate.identity {
        return Some(binding_names(rgb, ir, identity));
    }
    let id = candidate.id?;
    let bound_with_serial = [rgb, ir]
        .into_iter()
        .flatten()
        .any(|side| without_serial(side) != side);
    if !binding_names(rgb.map(without_serial), ir.map(without_serial), id) {
        return Some(false);
    }
    if !bound_with_serial {
        return Some(true);
    }
    // The binding carries a serial the daemon withheld. A unit without one
    // is definitely not it; with one, the client cannot tell this unit
    // from any other of the model (the enrolled one may be unplugged and a
    // twin attached alone), so no role is claimed: ADR-0030 moves this
    // correlation into the daemon.
    if candidate.serial_present {
        None
    } else {
        Some(false)
    }
}

fn camera_role_for(
    candidate: RoleCandidate<'_>,
    primary: Option<&irlume_common::PrimaryCameraBinding>,
    groups: &[irlume_common::CameraGroupSummary],
    enrollment_known: bool,
) -> CameraRole {
    // A daemon that mints handles has done the correlation with the full
    // identities (ADR-0030 §4): a pair is enrolled exactly when a binding
    // carries its handle. The identity rule below is for older daemons
    // only — with handles present, the redacted `vid:pid` sides such a
    // daemon sends could not tell two units of one model apart.
    if let Some(handle) = candidate.handle {
        if primary.is_some_and(|binding| binding.connected_handle.as_deref() == Some(handle)) {
            return CameraRole::Primary;
        }
        if let Some(index) = groups
            .iter()
            .position(|group| group.connected_handle.as_deref() == Some(handle))
        {
            return CameraRole::Secondary(index + 1);
        }
        return if enrollment_known {
            CameraRole::Unenrolled
        } else {
            CameraRole::Unknown
        };
    }
    if candidate.identity.is_none() && candidate.id.is_none() {
        return CameraRole::Unknown;
    }
    if let Some(primary) = primary {
        match binding_names_candidate(primary.rgb.as_deref(), primary.ir.as_deref(), candidate) {
            Some(true) => return CameraRole::Primary,
            None => return CameraRole::Unknown,
            Some(false) => {}
        }
    }
    for (index, group) in groups.iter().enumerate() {
        match binding_names_candidate(group.rgb.as_deref(), group.ir.as_deref(), candidate) {
            Some(true) => return CameraRole::Secondary(index + 1),
            None => return CameraRole::Unknown,
            Some(false) => {}
        }
    }
    if enrollment_known {
        CameraRole::Unenrolled
    } else {
        CameraRole::Unknown
    }
}

/// The name a row leads with: the camera's own name, else its node pair.
/// Device text is scrubbed of control characters here too, so the TUI
/// stays safe against a daemon that predates the camera crate's own
/// scrubbing.
fn camera_row_name(pair: &irlume_common::CameraPairInfo) -> String {
    pair.name
        .as_deref()
        .map(|name| {
            name.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect::<String>()
                .trim()
                .to_owned()
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| {
            format!(
                "{}+{}",
                pair.rgb.trim_start_matches("/dev/"),
                pair.ir.trim_start_matches("/dev/")
            )
        })
}

/// One Diagnostics row (ADR-0030 §2): status glyph, name, the diagnosis
/// cut to the row with an ellipsis (§1.7) and, in words, whether a fix
/// exists; the fix's key is on its action row and in the bottom bar
/// (§1.4). An open row leaves its diagnosis to the lines under it. The
/// selected row is padded to `width` so its highlight spans the row.
fn repair_row(check: &Check, width: usize, open: bool, selected: bool) -> Line<'static> {
    let (icon, color) = match check.sev {
        Sev::Ok => ("●", th().ok),
        Sev::Warn => ("⚠", th().warn),
        Sev::Fail => ("✕", th().err),
        Sev::Unknown => ("◐", th().warn),
    };
    let tag = match &check.fix {
        Fix::None => "",
        Fix::Manual(_) => " · manual",
        Fix::Root(_) => " · fix (sudo)",
        Fix::Goto(_) => " · fix",
        Fix::Action(_) => " · guided action",
    };
    let label = if open {
        format!("{:<19}", check.label)
    } else {
        format!("{:<19} · ", check.label)
    };
    let mut spans = vec![
        Span::styled(
            format!(" {icon} "),
            Style::new().fg(color).add_modifier(Modifier::BOLD),
        ),
        Span::styled(label, Style::new().add_modifier(Modifier::BOLD)),
    ];
    if !open {
        // Measured, not assumed: a name longer than 19 cells never pushes
        // the tag off the row.
        let used = spans.iter().map(Span::width).sum::<usize>() + Span::raw(tag).width();
        spans.push(Span::styled(
            clip_columns(&check.detail, width.saturating_sub(used)),
            Style::new().dim(),
        ));
    }
    spans.push(Span::styled(tag, Style::new().fg(th().accent)));
    let mut line = clip_line(Line::from(spans), width);
    if selected {
        let pad = width.saturating_sub(line.width());
        line.spans.push(Span::raw(" ".repeat(pad)));
        line = line.style(selected_style());
    }
    line
}

/// What a Diagnostics row opens to, in place and in the details column
/// (ADR-0030 §1.7, §1.8): the full diagnosis, then the fix as an action
/// row (with `with_actions`) or, when nothing runs, what to do instead.
/// Returns the lines, the action rows among them and the row of a manual
/// fix's instruction, the remedy a details column must show whole.
fn repair_details(
    check: &Check,
    fail: usize,
    with_actions: bool,
) -> (Vec<Line<'static>>, Vec<(usize, KeyCode)>, Option<usize>) {
    let mut lines = vec![Line::raw(format!("  {}", check.detail))];
    let mut actions = Vec::new();
    let manual = matches!(check.fix, Fix::Manual(_)).then_some(lines.len());
    let note = |text: &str| Line::from(Span::styled(format!("  {text}"), Style::new().dim()));
    match &check.fix {
        Fix::None => lines.push(note(match check.sev {
            Sev::Unknown => "This check has not completed; wait or re-check.",
            Sev::Ok if fail > 0 => {
                "No action needed for this check; the failed checks are marked ✕."
            }
            Sev::Ok => "No action needed.",
            Sev::Warn | Sev::Fail => {
                "No automatic repair for this check; use its explanation and Full Diagnostics."
            }
        })),
        Fix::Manual(cmd) => lines.push(Line::from(vec![
            Span::styled("  manual: ", Style::new().dim()),
            Span::raw(cmd.clone()),
        ])),
        _ if !with_actions => {}
        Fix::Root(root) => push_page_action(
            &mut lines,
            &mut actions,
            "f",
            root.label(),
            "asks first; may ask for your password",
        ),
        Fix::Goto(goto) => push_page_action(
            &mut lines,
            &mut actions,
            "f",
            goto.route().2,
            "opens the guided flow here",
        ),
        Fix::Action(action) => push_page_action(
            &mut lines,
            &mut actions,
            "f",
            action.label,
            "shows the command and asks first",
        ),
    }
    (lines, actions, manual)
}

/// A name clipped to a column slot with an ellipsis, so a long USB name
/// never pushes the role and status columns off the row. Measured in
/// terminal cells, not characters: a wide (CJK, emoji) name takes two
/// cells per character and is clipped accordingly.
fn clip_columns(text: &str, width: usize) -> String {
    let cells = |s: &str| Span::raw(s.to_owned()).width();
    if cells(text) <= width {
        return text.to_owned();
    }
    let mut out = String::new();
    for ch in text.chars() {
        let mut candidate = out.clone();
        candidate.push(ch);
        if cells(&candidate) > width.saturating_sub(1) {
            break;
        }
        out = candidate;
    }
    out.push('…');
    out
}

/// Keep the trailing `F4 details` click target intact on narrow top borders by
/// clipping only the leading status caption when the full title overflows.
fn fit_border_title_with_f4(title: &str, inner_w: usize) -> String {
    if Line::raw(title).width() <= inner_w {
        return title.to_owned();
    }
    const SUFFIX: &str = " · F4 details ";
    const COMPACT: &str = " F4 details ";
    let Some(prefix) = title.strip_suffix(SUFFIX) else {
        return clip_columns(title, inner_w);
    };
    let suffix_w = Line::raw(SUFFIX).width();
    if inner_w >= suffix_w + 4 {
        let prefix_budget = inner_w - suffix_w;
        format!("{}{SUFFIX}", clip_columns(prefix, prefix_budget))
    } else if inner_w >= Line::raw(COMPACT).width() {
        COMPACT.to_owned()
    } else {
        title.to_owned()
    }
}

/// "1 scan", "3 scans".
fn scan_count(scans: usize) -> String {
    if scans == 1 {
        "1 scan".into()
    } else {
        format!("{scans} scans")
    }
}

/// A scan count against the capture target (ADR-0030 §2): what is stored,
/// never whether recognition is ready, and nothing about glasses or
/// lighting, which the store does not record. `live_only` marks a count
/// that is the loaded recognizer's share of scans made by several.
fn capture_count(scans: usize, target_met: bool, live_only: bool) -> String {
    let which = if live_only {
        " for the loaded recognizer"
    } else {
        ""
    };
    if target_met {
        format!("{}{which} · capture target met", scan_count(scans))
    } else {
        format!("{scans} of {ENROLL_SCANS} scans{which} (capture target)")
    }
}

/// `facts` joined by " · " into lines at most `width` cells wide where
/// they fit: a fact that does not fit moves whole to the next line,
/// indented under the first. What still does not fit is for [`clip_line`]
/// to end in an ellipsis.
fn fact_lines(facts: &[String], width: usize, style: Style) -> Vec<Line<'static>> {
    let indent = facts
        .first()
        .map_or(0, |first| first.len() - first.trim_start().len());
    let indent = " ".repeat(indent + 4);
    let mut lines: Vec<String> = Vec::new();
    for fact in facts {
        match lines.last_mut() {
            Some(line) if Span::raw(format!("{line} · {fact}")).width() <= width => {
                line.push_str(" · ");
                line.push_str(fact);
            }
            Some(_) => lines.push(format!("{indent}{fact}")),
            None => lines.push(fact.clone()),
        }
    }
    lines
        .into_iter()
        .map(|line| Line::from(Span::styled(line, style)))
        .collect()
}

/// A styled line clipped to `width` cells, ending in an ellipsis when it
/// was wider (ADR-0030 §1.7): [`clip_columns`] across spans, each kept
/// span keeping its style.
fn clip_line(mut line: Line<'_>, width: usize) -> Line<'_> {
    if line.width() <= width {
        return line;
    }
    let mut room = width.saturating_sub(1);
    let mut kept = Vec::new();
    for span in std::mem::take(&mut line.spans) {
        let cells = span.width();
        if cells <= room {
            room -= cells;
            kept.push(span);
            continue;
        }
        let mut text = String::new();
        for ch in span.content.chars() {
            let mut candidate = text.clone();
            candidate.push(ch);
            if Span::raw(candidate.clone()).width() > room {
                break;
            }
            text = candidate;
        }
        text.push('…');
        kept.push(Span::styled(text, span.style));
        break;
    }
    line.spans = kept;
    line
}

/// The local zone's offset from UTC at `at` (unix seconds), in seconds
/// east, for dates a person reads; `None` when the C library cannot say.
fn local_utc_offset(at: u64) -> Option<i64> {
    let at = libc::time_t::try_from(at).ok()?;
    let mut broken_down = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: `at` is a live local and `broken_down` is writable storage for
    // exactly one `tm`; `localtime_r` keeps neither pointer.
    let result = unsafe { libc::localtime_r(&at, broken_down.as_mut_ptr()) };
    if result.is_null() {
        return None;
    }
    // SAFETY: `localtime_r` returned its non-null destination pointer, so it
    // initialized the `tm` before this read.
    let broken_down = unsafe { broken_down.assume_init() };
    #[allow(
        clippy::unnecessary_cast,
        reason = "`c_long` is 32 bits on some targets"
    )]
    let offset = broken_down.tm_gmtoff as i64;
    Some(offset)
}

/// `text` clipped to `width` cells and padded with spaces to exactly that
/// many cells, so the next column starts where it should whatever the
/// script.
fn fit_columns(text: &str, width: usize) -> String {
    let mut out = clip_columns(text, width);
    let used = Span::raw(out.clone()).width();
    out.extend(std::iter::repeat_n(' ', width.saturating_sub(used)));
    out
}

/// Why the added cameras could not be read, in fixed words, from the kind
/// of the daemon's store error. The error's detail can name a camera group
/// by its internal id, which carries the camera's serial, and is never
/// shown (ADR-0030 §1.10); a kind this client does not know adds nothing.
fn camera_store_cause(err: &str) -> Option<&'static str> {
    // The key failures are "invalid" store errors too, so they go first.
    if err.contains("template key is unavailable") {
        Some("the account's template key is unavailable")
    } else if err.starts_with("cannot read secondary store") {
        Some("the file could not be read")
    } else if err.starts_with("unsupported secondary store version") {
        Some("the file's format version is not supported")
    } else if err.starts_with("corrupt secondary store") {
        Some("the file is damaged")
    } else if err.starts_with("invalid secondary store") {
        Some("the file failed its checks")
    } else {
        None
    }
}

/// Device-supplied text for a screen: control characters blanked so a
/// crafted descriptor (name or serial) cannot inject terminal sequences.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// What the suspended terminal prints after the TUI wrote a support report,
/// and its Activity entry: the report's absolute path with the running
/// account's home (`homes`, empty for root) shown as `~`, then where to
/// report a problem.
fn support_report_created(
    absolute: &std::path::Path,
    homes: &[std::path::PathBuf],
    who: crate::where_to_report::ReportRun,
) -> (String, String) {
    let shown = crate::where_to_report::display_path(absolute, homes);
    (
        format!(
            "Support report created: {shown}\n\
             Inspect it before sharing (no camera data was captured).\n{}",
            crate::where_to_report::after_support_report(who)
        ),
        format!("Support report created: {shown}; inspect it before sharing"),
    )
}

fn section(title: &str) -> Line<'static> {
    Line::from(Span::styled(
        title.to_string(),
        Style::new().fg(th().accent).add_modifier(Modifier::BOLD),
    ))
}

/// Green ● ON / dim ○ off badge.
fn onoff(on: bool) -> Span<'static> {
    if on {
        Span::styled(
            "● yes",
            Style::new().fg(th().ok).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled("○ no", Style::new().dim())
    }
}

/// [`onoff`] with the honest third state: `None` means the question was never
/// answered (daemon unreachable), which must render as unknown, never as "no".
/// Same glyph and reasoning as the Done tab's root-only badge.
fn onoff_opt(state: Option<bool>) -> Span<'static> {
    match state {
        Some(v) => onoff(v),
        None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
    }
}

/// A screen state row: 2-space indent, label padded to `w`, then the value
/// span. One shape for every status line so screens line up the same way.
fn state_row(label: &str, w: usize, value: Span<'static>) -> Line<'static> {
    Line::from(vec![Span::raw(format!("  {label:<w$}")), value])
}

/// Explicit authored actions: one row per action, no spacer rows (ADR-0030
/// §1.4). The row metadata travels with the text so labels and wrapped
/// continuations share one target.
fn push_page_actions(
    lines: &mut Vec<Line<'_>>,
    actions: &mut Vec<(usize, KeyCode)>,
    items: &[(&str, &str)],
) {
    for (key, label) in items {
        push_page_action(lines, actions, key, label, "");
    }
}

fn push_page_action(
    lines: &mut Vec<Line<'_>>,
    actions: &mut Vec<(usize, KeyCode)>,
    key: &str,
    label: &str,
    detail: &str,
) {
    if let Some(code) = footer_keycode(key) {
        actions.push((lines.len(), code));
    }
    let mut spans = vec![Span::styled(
        format!("  [{key}] {label}"),
        Style::new().fg(th().accent),
    )];
    if !detail.is_empty() {
        spans.push(Span::styled(format!("  {detail}"), Style::new().dim()));
    }
    lines.push(Line::from(spans));
}

/// Append the action `[key] label` to `spans`, the row that becomes line
/// `line` of a page paragraph, with a click target on the cells it
/// occupies (ADR-0030 §1.4): several actions, or a fact and its action,
/// can share a row, and each acts only where its words are. The row must
/// fit the page's width: a row that wraps gets no column target.
fn append_row_action(
    spans: &mut Vec<Span<'_>>,
    targets: &mut Vec<PageTarget>,
    line: usize,
    key: &str,
    label: &str,
) {
    let start = spans.iter().map(Span::width).sum::<usize>();
    let action = Span::styled(format!("[{key}] {label}"), Style::new().fg(th().accent));
    let end = start + action.width();
    if let Some(code) = footer_keycode(key) {
        let cell = |x: usize| u16::try_from(x).unwrap_or(u16::MAX);
        targets.push(PageTarget {
            line,
            columns: Some((cell(start), cell(end))),
            click: Click::Key(code),
        });
    }
    spans.push(action);
}

/// A page's actions on one row (ADR-0030 §1.4): `[key] label` two spaces
/// apart, each a click target on its own cells. An action the row cannot
/// hold within `width` starts a further row rather than being cut; one
/// wider than `width` on its own takes a row alone, which wraps and acts
/// as a whole, as a `push_page_action` row does.
fn push_action_row(
    lines: &mut Vec<Line<'_>>,
    targets: &mut Vec<PageTarget>,
    items: &[(&str, &str)],
    width: u16,
) {
    let width = usize::from(width);
    let mut row: Vec<Span<'static>> = Vec::new();
    let mut row_targets = Vec::new();
    for (key, label) in items {
        let needed = Span::raw(format!("  [{key}] {label}")).width();
        let used = row.iter().map(Span::width).sum::<usize>();
        if !row.is_empty() && used + needed > width {
            lines.push(Line::from(std::mem::take(&mut row)));
            targets.append(&mut row_targets);
        }
        if row.is_empty() && needed > width {
            let mut alone = Vec::new();
            push_page_action(lines, &mut alone, key, label, "");
            targets.extend(
                alone
                    .into_iter()
                    .map(|(line, code)| PageTarget::whole(line, Click::Key(code))),
            );
            continue;
        }
        row.push(Span::raw("  "));
        append_row_action(&mut row, &mut row_targets, lines.len(), key, label);
    }
    if !row.is_empty() {
        lines.push(Line::from(row));
        targets.append(&mut row_targets);
    }
}

/// Highlight one action on a row that carries several (ADR-0030 §1.4):
/// only the spans inside `columns`, the cells its words occupy.
fn highlight_columns(mut line: Line<'_>, (start, end): (u16, u16)) -> Line<'_> {
    let mut x = 0usize;
    for span in &mut line.spans {
        let width = span.width();
        if x >= usize::from(start) && x + width <= usize::from(end) {
            span.style = span.style.patch(selected_style());
        }
        x += width;
    }
    line
}

/// Human label for the stored auth method string (`Method::as_str()`): the raw
/// `"both"` reads as opaque, so spell out the coexistence.
fn method_label(method: &str) -> String {
    match method {
        "both" => "face + fingerprint (either)".to_string(),
        "auto" => "auto (face; fingerprint if present)".to_string(),
        "fingerprint" => "fingerprint".to_string(),
        "face" => "face".to_string(),
        other => other.to_string(),
    }
}

/// The Wallet's binding in words (ADR-0030 §1.10): the seal's tier and how
/// it binds, from the daemon's policy text (`PolicyKind::describe` in
/// irlume-core), without the NV index that text carries for a pcrlock
/// seal. `None` for text that names no tier.
fn seal_tier_label(policy: &str) -> Option<String> {
    let tier = ["Tier 1", "Tier 2", "Tier 3"]
        .into_iter()
        .find(|tier| policy.contains(tier))?;
    let how = if policy.contains("pcrlock") {
        "pcrlock"
    } else if policy.contains("PolicyAuthorize") {
        "signed policy"
    } else if policy.contains("PolicyPCR") {
        "literal PCRs"
    } else {
        return Some(tier.to_string());
    };
    Some(format!("{tier} · {how}"))
}

/// "N profile(s), M scan(s)" or a dim "none". `live` is how many of those
/// scans the loaded recognizer can match, `None` when the daemon does not
/// report it. Zero live scans is a warning, not a green badge: enrollment
/// that cannot match is not healthy, however many scans it holds (#288).
/// `known` = a ListProfiles has landed; an empty list before that is "not
/// observed", and "○ none" there prompted enrolled users to re-enroll.
fn count_badge(known: bool, profiles: usize, scans: usize, live: Option<usize>) -> Span<'static> {
    if profiles == 0 {
        if !known {
            return Span::styled(
                "◐ unknown (profile list not read)",
                Style::new().fg(th().warn),
            );
        }
        return Span::styled("○ none", Style::new().dim());
    }
    match live {
        Some(0) => Span::styled(
            format!("● {profiles} profile(s), {scans} scan(s), none for the loaded recognizer"),
            Style::new().fg(th().warn).add_modifier(Modifier::BOLD),
        ),
        _ => Span::styled(
            format!("● {profiles} profile(s), {scans} scan(s)"),
            Style::new().fg(th().ok).add_modifier(Modifier::BOLD),
        ),
    }
}

/// Where the down-mode fallback probe looks for libonnxruntime.so. The first
/// two are the packaged bundle locations (keep in step with PACKAGED_ORTS in
/// crates/irlume-vision/src/lib.rs, the canonical list): the packages export
/// ORT_DYLIB_PATH only inside the daemon's unit drop-in, so this process's
/// environment cannot see it and the probe false-failed on every packaged
/// install until these paths were scanned too.
const ORT_FALLBACK_PATHS: &[&str] = &[
    "/usr/share/irlume/onnxruntime/lib/libonnxruntime.so",
    "/opt/irlume/onnxruntime/lib/libonnxruntime.so",
    "/usr/lib64/libonnxruntime.so",
    "/usr/lib/libonnxruntime.so",
];

/// The Repair row for the ONNX fallback probe (daemon down). Not-found is a
/// Warn, not a Fail: with the daemon down the probe is a guess about an env
/// it cannot see, and the Daemon row above already carries the real failure;
/// a Fail here sent users off to install packages they may already have.
fn ort_fallback_check(found: bool) -> Check {
    Check {
        label: "ONNX Runtime".into(),
        sev: if found { Sev::Ok } else { Sev::Warn },
        detail: if found {
            "library found".into()
        } else {
            "not seen by a local probe; the daemon's unit may set its own path".into()
        },
        fix: if found {
            Fix::None
        } else {
            Fix::Manual("start the daemon first; it reports its real ONNX state".into())
        },
    }
}

/// The TFLite mirror of [`ort_fallback_check`], with one extra state: an
/// explicit `IRLUME_TFLITE_LIB` override is the WHOLE candidate list (the
/// resolver refuses to fall through a broken override), so an override
/// pointing at a missing file is an operator error this environment CAN see,
/// and that one is a Fail rather than the not-seen Warn. Existence only, no
/// dlopen: the TUI runs unconfined and a load that succeeds here can still
/// fail under the daemon's AppArmor profile, so "found" is the strongest
/// claim a local probe can honestly make.
fn tflite_fallback_check(
    env_override: Option<&str>,
    exists: impl Fn(&std::path::Path) -> bool,
) -> Check {
    let candidates = irlume_vision::tflite::tflite_lib_candidates(env_override, &exists);
    let (sev, detail, fix) = match (env_override, candidates.first()) {
        (Some(_), Some(p)) if exists(p) => (
            Sev::Ok,
            format!("override found at {}", p.display()),
            Fix::None,
        ),
        (Some(_), Some(p)) => (
            Sev::Fail,
            format!(
                "IRLUME_TFLITE_LIB points at {}, which does not exist",
                p.display()
            ),
            Fix::Manual("fix or unset IRLUME_TFLITE_LIB; the resolver refuses to fall through a broken override".into()),
        ),
        (None, Some(p)) => (
            Sev::Ok,
            format!("library found at {}", p.display()),
            Fix::None,
        ),
        _ => (
            Sev::Warn,
            "not seen by a local probe; the daemon's unit may set its own path".into(),
            Fix::Manual(
                "install the irlume package's TFLite runtime (it ships at \
                 /usr/share/irlume/tflite/libtensorflowlite_c.so), or set \
                 IRLUME_TFLITE_LIB in the irlumed unit"
                    .into(),
            ),
        ),
    };
    Check {
        label: "TFLite runtime".into(),
        sev,
        detail,
        fix,
    }
}

// ---- async response mappers (Response -> (ok, message)) -------------------

/// Describe the requested effect without formatting request fields. Activity
/// records intent here; only the later response can establish an outcome.
fn request_effect(request: &Request) -> &'static str {
    match request {
        Request::BackendProfileMutation { mutation, .. } => request_effect(&mutation.clone().into_legacy_operation()),
        Request::IdentifyFor { .. } => {
            "Requests a camera capture and compares it with this account's enrolled faces only. This recognition test signs nothing in and does not change login wiring."
        }
        Request::SetupIrEmitter { dry_run: true } => {
            "Inspects the IR emitter controls without applying their configuration."
        }
        Request::SetupIrEmitter { dry_run: false } => {
            "Requests configuration of the camera's IR emitter controls."
        }
        Request::DeleteProfile { .. } => {
            "Requests deletion of the selected face profile and its saved scans."
        }
        Request::DeleteScan { .. } => "Requests deletion of the selected saved face scan.",
        Request::RemoveCameraGroup { .. } => {
            "Requests removal of the selected added camera with its scans and calibration; the primary camera is unchanged."
        }
        Request::RenameProfile { .. } | Request::RenameScan { .. } => {
            "Requests a new name for the selected saved profile or scan; no new capture."
        }
        Request::ForgetPassword { .. } => {
            "Requests removal of the sealed wallet secret; wallet unlock will need its password."
        }
        Request::RecoverySetup { .. } => {
            "Creates a passphrase-protected recovery backup for this account's template key."
        }
        Request::RecoveryRestore { .. } => {
            "Restores the template key from its recovery backup and seals it to the current TPM state."
        }
        Request::RecoveryForget { .. } => {
            "Requests removal of the recovery backup while keeping the current template key."
        }
        _ => "Requests an operation from the daemon. Waiting for its result.",
    }
}

fn unexpected_response() -> String {
    "unexpected daemon response; the operation's result was not confirmed. Refresh status before retrying.".into()
}

fn map_ok(resp: Response) -> (bool, String) {
    match resp {
        Response::Ok(m) => (true, m),
        Response::Error(e) => (false, e),
        _ => (false, unexpected_response()),
    }
}

/// A recognition test's result in plain words (ADR-0030 §2): who matched,
/// or the outcome and why nothing matched, in the Overview's words and from
/// its one cause table. It never shows how the matcher measured: no score,
/// no threshold.
fn map_identify(resp: Response) -> (bool, String) {
    use irlume_common::{AttemptResult, OutcomeCause};
    match resp {
        // The account is the one the page shows; the profile names who.
        Response::Identified {
            user: Some(_),
            profile,
            ..
        } => (
            true,
            match profile {
                Some(profile) => format!("recognized: {profile}"),
                None => "recognized".into(),
            },
        ),
        // As the daemon files the same reply in the attempt record: a face
        // verdict, or a cause this client cannot place, was a decision
        // against a face, and so were the probe throttle and a face method
        // that is not configured, which it decides before any camera. Any
        // other cause stopped the test first: it did not complete.
        Response::Identified { cause, .. } => {
            let decided = matches!(
                cause,
                Some(OutcomeCause::RetryThrottled | OutcomeCause::MethodNotAvailable)
            ) || !cause.is_some_and(OutcomeCause::is_operational);
            let outcome = attempts::outcome(if decided {
                AttemptResult::Refused
            } else {
                AttemptResult::Failed
            });
            (
                false,
                format!("{outcome}: {}", attempts::cause_phrase(cause)),
            )
        }
        // What a daemon without `IdentifyFor` answers any unknown request.
        Response::Error(e) if e == "bad request" => (
            false,
            "recognition test needs a newer irlumed; restart it after the upgrade".into(),
        ),
        // A daemon still loading its models answers in a login's words
        // ("use your password") and files the test as not completed
        // because it was still starting: the Overview's words for it.
        Response::Error(e) if e.starts_with("irlumed is still starting") => (
            false,
            format!(
                "{}: {}",
                attempts::outcome(AttemptResult::Failed),
                attempts::cause_phrase(Some(OutcomeCause::DaemonStarting))
            ),
        ),
        // Any other refusal (the camera busy, the account not allowed) ran
        // no test; the daemon's own words say why and when to retry.
        Response::Error(e) => (
            false,
            format!("{}: {e}", attempts::outcome(AttemptResult::Failed)),
        ),
        _ => (false, unexpected_response()),
    }
}

/// Removing an added camera (ADR-0024). The daemon names the group by the
/// id it was sent (`group`), which is never shown (ADR-0030 §1.10): its
/// acknowledgement and its "no such group" refusal (`protocol: no camera
/// group '<id>' is enrolled` on the wire) read in the TUI's words, and any
/// other refusal has the id replaced.
fn map_camera_removed(resp: Response, group: &str) -> (bool, String) {
    match resp {
        Response::Ok(_) => (
            true,
            "added camera removed with its scans and calibration; the primary camera is unchanged"
                .into(),
        ),
        Response::Error(e) if e.contains("no camera group '") => (
            false,
            "that added camera is no longer enrolled; nothing was removed".into(),
        ),
        Response::Error(e) if group.is_empty() => (false, e),
        Response::Error(e) => (
            false,
            e.replace(&format!("'{group}'"), "this added camera")
                .replace(group, "this added camera"),
        ),
        _ => (false, unexpected_response()),
    }
}

/// Confirm-flow ops (delete profile/scan, forget keyring/recovery). Delete and
/// recovery-forget ack with `Ok`; keyring-forget acks with `PasswordForgotten`.
fn map_confirm(resp: Response) -> (bool, String) {
    match resp {
        Response::Ok(m) => (true, m),
        Response::PasswordForgotten => (
            true,
            "sealed keyring secret erased; keyring unlock disarmed".into(),
        ),
        Response::Error(e) => (false, e),
        _ => (false, unexpected_response()),
    }
}

/// The first prompt of a keyring arm. Off NixOS irlumed picks what is sealed,
/// and one kind, a GNOME keyring token, has no disarm in this release, so the
/// prompt says so before a password is typed, as `irlume keyring arm` and the
/// `irlume setup` question do. On NixOS only the login password is sealed.
fn keyring_arm_prompt(nixos: bool) -> String {
    const PASSWORD: &str = "Login password to seal (••):";
    if nixos {
        PASSWORD.into()
    } else {
        format!(
            "A GNOME keyring token arm cannot be undone in this release: token disarm is \
             unavailable.\n\n{PASSWORD}"
        )
    }
}

/// Arm the TPM-sealed login password (a slow op worth keeping off the UI thread).
/// A keyring arm's result, with the sealed-storage guidance after a
/// successful one, as `keyring arm` prints it ([`crate::seal_storage_advice`]).
fn with_seal_note(user: &str, (ok, msg): (bool, String)) -> (bool, String) {
    if !ok {
        return (ok, msg);
    }
    match crate::seal_storage_advice(user) {
        Some(advice) => {
            let label = if advice.warn { "Warning" } else { "Note" };
            (ok, format!("{msg}. {label}: {}", advice.text))
        }
        None => (ok, msg),
    }
}

fn map_sealed(resp: Response) -> (bool, String) {
    match resp {
        Response::PasswordSealed => (true, "keyring armed".into()),
        Response::Error(e) => (false, format!("arm failed: {e}")),
        _ => (false, unexpected_response()),
    }
}

/// One transport miss against the framing guide, counted toward
/// [`GUIDE_MISS_LIMIT`]. Sends the stall (or the final give-up error) to the
/// UI. Returns what the caller must do next.
fn guide_miss(misses: &mut u32, e: String, send: &impl Fn(WMsg) -> bool) -> GuideOutcome {
    *misses += 1;
    if *misses >= GUIDE_MISS_LIMIT {
        let _ = send(WMsg::Err(format!(
            "the camera guide never answered ({e}); this is not a \
             detection result. Check: journalctl -u irlumed -n 50"
        )));
        return GuideOutcome::Halt;
    }
    if !send(WMsg::Stall(e)) {
        return GuideOutcome::Halt;
    }
    GuideOutcome::Reframe
}

enum GuideOutcome {
    /// Well-framed streak held through the countdown: fire the capture.
    Ready,
    /// Framing drifted or a sample was missed (under the limit): re-frame.
    /// The consecutive-miss counter lives with the SCAN, not this attempt,
    /// so countdown misses cannot reset it by re-entering (Codex round on
    /// #309: the re-entry reset made a flapping daemon loop forever).
    Reframe,
    /// Stop was requested, the UI hung up, or a fatal error was sent.
    Halt,
}

fn framing_direction(report: &PositionReport, position: FramingPosition) -> Option<&'static str> {
    if !report.face
        || report.centered
        || report.guidance != "Center your face in the frame"
        || !position.in_bounds()
        || position.size != 1
    {
        return None;
    }
    match framing_viewfinder::horizontal_offset(position) {
        2.. => Some("Move slightly to your left"),
        ..=-2 => Some("Move slightly to your right"),
        _ => None,
    }
}

fn enrollment_progress_line(captured: usize, total: usize, width: usize) -> Line<'static> {
    let digits = captured.max(total).to_string().len();
    let count = format!("{captured:digits$} of {total} captured");
    if width == 0 {
        return Line::raw(count);
    }
    let filled = (captured.saturating_mul(width) / total.max(1)).min(width);
    Line::from(vec![
        Span::styled(
            format!("[{}{}]", "█".repeat(filled), "░".repeat(width - filled)),
            Style::new().fg(th().accent),
        ),
        Span::raw(format!("  {count}")),
    ])
}

fn draw_enrollment_panel(
    f: &mut Frame,
    area: Rect,
    cue: Line<'_>,
    (captured, total): (usize, usize),
    profile: &str,
    detail: String,
    guide: framing_viewfinder::Guide,
) {
    let bar_width = usize::from(area.width.saturating_sub(23).min(24));
    let progress = enrollment_progress_line(captured, total, bar_width);
    let profile = Line::raw(format!("Profile '{profile}'"));
    let detail = if detail.is_empty() {
        Line::from(Span::styled(
            "Embeddings only · no photos saved",
            Style::new().dim(),
        ))
    } else {
        Line::raw(detail)
    };
    if !framing_viewfinder::draw_stack(
        f,
        area,
        cue.clone(),
        vec![progress.clone()],
        vec![profile.clone(), detail.clone()],
        guide,
    ) {
        f.render_widget(
            Paragraph::new(vec![cue, progress, profile, detail]).wrap(Wrap { trim: false }),
            area,
        );
    }
}

/// Framing streak + 3-2-1 countdown for one capture attempt, over an
/// injectable sampler so the miss/give-up state machine is testable without
/// a daemon socket.
fn guide_until_capture(
    user: &str,
    stop: &AtomicBool,
    send: &impl Fn(WMsg) -> bool,
    sample: &mut impl FnMut(&Request) -> Result<Response, String>,
    misses: &mut u32,
) -> GuideOutcome {
    // Framing loop: wait for a well-framed streak. Samples use a bounded
    // budget: a guide that does not answer is a transport fact, not a
    // framing fact, and must never leave the last cue on screen reading as
    // a current biometric verdict (#309). A missed sample shows a visible
    // "not answering" state; GUIDE_MISS_LIMIT consecutive misses (across
    // framing AND countdown) end the enrollment saying so plainly.
    let mut streak = 0u32;
    let mut seen_viewfinder = false;
    loop {
        if stop.load(Ordering::Relaxed) {
            return GuideOutcome::Halt;
        }
        let result = sample(&Request::PositionSample {
            user: Some(user.to_owned()),
        });
        // A blocking sample may finish after the UI has cancelled. Do not
        // publish its cue or let it advance the countdown in that case.
        if stop.load(Ordering::Relaxed) {
            return GuideOutcome::Halt;
        }
        match result {
            Ok(Response::Position(r)) => {
                *misses = 0;
                let good = r.well_framed;
                seen_viewfinder |= r.face && r.viewfinder.is_some();
                if !send(WMsg::Cue {
                    report: r,
                    sampled_at: Instant::now(),
                }) {
                    return GuideOutcome::Halt;
                }
                streak = if good { streak + 1 } else { 0 };
                if streak >= GOOD_STREAK {
                    break;
                }
            }
            Ok(Response::Error(e)) => {
                let _ = send(WMsg::Err(e));
                return GuideOutcome::Halt;
            }
            // A response of the wrong type is a protocol break, not a cue to
            // retry: swallowing it here would spin a tight request loop
            // against a confused daemon.
            Ok(_) => {
                let _ = send(WMsg::Err(unexpected_response()));
                return GuideOutcome::Halt;
            }
            Err(e) => {
                streak = 0;
                match guide_miss(misses, e, send) {
                    GuideOutcome::Reframe => {} // stay in the framing loop
                    halt => return halt,
                }
            }
        }
    }
    // 3-2-1 countdown: re-verify framing at each beat (the poll lands
    // just before the next beat / the capture). Drift off-angle aborts.
    for c in (1..=3).rev() {
        if stop.load(Ordering::Relaxed) {
            return GuideOutcome::Halt;
        }
        if !send(WMsg::Count(c)) {
            return GuideOutcome::Halt;
        }
        std::thread::sleep(Duration::from_millis(650));
        if stop.load(Ordering::Relaxed) {
            return GuideOutcome::Halt;
        }
        let result = sample(&Request::PositionSample {
            user: Some(user.to_owned()),
        });
        if stop.load(Ordering::Relaxed) {
            return GuideOutcome::Halt;
        }
        match result {
            // Still framed: keep counting (don't send a Cue; that would
            // clear the on-screen count). Only surface a cue on abort.
            Ok(Response::Position(r)) if r.well_framed => {
                *misses = 0;
                let position = r.viewfinder.filter(|_| r.face);
                seen_viewfinder |= position.is_some();
                if seen_viewfinder
                    && !send(WMsg::Viewfinder {
                        position,
                        sampled_at: Instant::now(),
                    })
                {
                    return GuideOutcome::Halt;
                }
            }
            Ok(Response::Position(r)) => {
                *misses = 0;
                let _ = send(WMsg::Cue {
                    report: r,
                    sampled_at: Instant::now(),
                });
                return GuideOutcome::Reframe;
            }
            Ok(Response::Error(e)) => {
                let _ = send(WMsg::Err(e));
                return GuideOutcome::Halt;
            }
            Ok(_) => {
                let _ = send(WMsg::Err(unexpected_response()));
                return GuideOutcome::Halt;
            }
            // A mid-countdown miss counts like any other: the counter
            // survives the trip back through the framing loop.
            Err(e) => match guide_miss(misses, e, send) {
                GuideOutcome::Reframe => return GuideOutcome::Reframe,
                halt => return halt,
            },
        }
    }
    GuideOutcome::Ready
}

fn merge_confirmation_required(first_new_profile_scan: bool, created: bool) -> bool {
    first_new_profile_scan && !created
}

fn enrollment_position_sample(request: &Request) -> Result<Response, String> {
    crate::daemon_sample(request).map(|mut response| {
        if let Response::Position(report) = &mut response {
            report.viewfinder = None;
        }
        response
    })
}

/// One framing/countdown phase followed by one authorized batch connection.
#[cfg(test)]
fn enroll_worker(
    user: String,
    profile: String,
    add: Option<String>,
    target: usize,
    viewfinder: bool,
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<WMsg>,
) {
    enroll_worker_scoped(user, profile, add, target, stop, tx, None, viewfinder);
}

#[expect(
    clippy::too_many_arguments,
    reason = "the framing request joins the store generation"
)]
fn enroll_worker_scoped(
    user: String,
    profile: String,
    add: Option<String>,
    target: usize,
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<WMsg>,
    generation: Option<[u8; 16]>,
    viewfinder: bool,
) {
    use irlume_common::client::PositionSession;

    let send = |m| tx.send(m).is_ok();
    if generation.is_none() && !crate::profile_backend_record_absent() {
        let _ = send(WMsg::Err(
            "refresh face profiles before enrolling on this backend".into(),
        ));
        return;
    }
    let mut misses = 0;
    let connect = if viewfinder {
        PositionSession::connect_with_viewfinder
    } else {
        PositionSession::connect
    };
    let mut session = match connect(&user, &stop) {
        Ok(session) => session,
        Err(error) => {
            let _ = send(WMsg::Err(format!("camera guide could not start: {error}")));
            return;
        }
    };
    loop {
        let mut sample = |request: &Request| match session.as_mut() {
            Some(session) => Ok(match session.sample(&stop) {
                Ok(mut report) => {
                    if !viewfinder || !report.face {
                        report.viewfinder = None;
                    }
                    Response::Position(report)
                }
                // An accepted session cannot safely resume through another
                // connection after a framing, transport or deadline failure.
                Err(error) => Response::Error(format!("camera guide stopped: {error}")),
            }),
            None => enrollment_position_sample(request),
        };
        match guide_until_capture(&user, &stop, &send, &mut sample, &mut misses) {
            GuideOutcome::Ready => break,
            GuideOutcome::Reframe => continue,
            GuideOutcome::Halt => return,
        }
    }
    // Await release, not just socket close: the daemon polls disconnects, so
    // a second camera request could otherwise overtake release of this one.
    if let Some(session) = session {
        if let Err(error) = session.finish(&stop) {
            let _ = send(WMsg::Err(format!("camera guide could not finish: {error}")));
            return;
        }
    }
    if stop.load(Ordering::Relaxed) || !send(WMsg::Authorizing) {
        return;
    }
    let request = Request::EnrollmentSession {
        user: user.clone(),
        profile: Some(profile.clone()),
        scans: target,
        improve: add.is_some(),
        viewfinder,
    };
    let request = match generation {
        Some(generation) => request.bind_profile_generation(generation),
        None => request,
    };
    let mut started = false;
    let result = irlume_common::client::enrollment_session(&request, &stop, |event| {
        match event {
            irlume_common::EnrollmentEvent::Started => {
                started = true;
                if !send(WMsg::CaptureStarted) {
                    return Err(std::io::Error::other("enrollment UI closed"));
                }
            }
            irlume_common::EnrollmentEvent::Framing {
                position,
                sampled_mono_ms,
            } => {
                if viewfinder
                    && started
                    && !send(WMsg::CaptureFraming {
                        position,
                        sampled_mono_ms,
                    })
                {
                    return Err(std::io::Error::other("enrollment UI closed"));
                }
            }
            irlume_common::EnrollmentEvent::Progress { captured, target } => {
                if !send(WMsg::Captured(captured, target)) {
                    return Err(std::io::Error::other("enrollment UI closed"));
                }
            }
            irlume_common::EnrollmentEvent::Merge { profile, remaining } => {
                let (answer, reply) = mpsc::channel();
                if !send(WMsg::SessionMerge(SessionMerge {
                    profile,
                    remaining,
                    answer,
                })) {
                    return Err(std::io::Error::other("enrollment UI closed"));
                }
                let deadline = std::time::Instant::now() + Duration::from_secs(60);
                loop {
                    if stop.load(Ordering::Relaxed) || std::time::Instant::now() >= deadline {
                        return Err(std::io::Error::other("enrollment cancelled"));
                    }
                    match reply.recv_timeout(Duration::from_millis(100)) {
                        Ok(accept) => return Ok(Some(accept)),
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            return Err(std::io::Error::other("enrollment UI closed"));
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                }
            }
        }
        Ok(None)
    });
    if stop.load(Ordering::Relaxed) {
        return;
    }
    match result {
        Ok(Response::Enrolled { ambient_lit, .. }) => {
            let _ = send(WMsg::Done {
                ambient_lit: ambient_lit.unwrap_or(0),
            });
        }
        // The old daemon answers an unknown request with exactly "bad request".
        // Only that pre-acceptance parse refusal permits the old path. Never repeat an accepted operation after a lost reply.
        Ok(Response::Error(error))
            if generation.is_none()
                && !started
                && error == "bad request"
                && crate::profile_backend_record_absent() =>
        {
            let _ = send(WMsg::Stall("older daemon: using per-scan enrollment; update and restart irlumed for the faster flow".into()));
            legacy_enroll_worker(user, profile, add, target, stop, tx);
        }
        Ok(Response::Error(error)) => {
            let _ = send(WMsg::Err(if error == "bad request" {
                "this operation needs a newer irlumed; restart it after the upgrade and list profiles again".into()
            } else {
                error
            }));
        }
        Ok(_) => {
            let _ = send(WMsg::Err(unexpected_response()));
        }
        Err(error) => {
            let _ = send(WMsg::Unknown(format!(
                "enrollment connection ended: {error}; refresh profiles before retrying"
            )));
        }
    }
}

/// Guided-enroll worker: poll the framing guide, count down on a good streak,
/// then capture, repeating until `target` scans. Streams cues to the UI.
fn legacy_enroll_worker(
    user: String,
    profile: String,
    add: Option<String>,
    target: usize,
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<WMsg>,
) {
    let send = |m: WMsg| tx.send(m).is_ok();
    // Scans this worker added whose IR burst the room mostly lit (#312);
    // summed across captures and reported once at Done.
    let mut ambient_lit_total = 0usize;
    for i in 0..target {
        if !crate::profile_backend_record_absent() {
            let _ = send(WMsg::Err(
                "the face store changed; refresh profiles before enrolling again".into(),
            ));
            return;
        }
        // Consecutive guide misses for THIS scan, framing and countdown
        // together; only a successful sample resets it.
        let mut misses = 0u32;
        // Retry this scan until it's captured while well-framed: a drift during
        // the 3-2-1 aborts the countdown and re-frames instead of firing capture.
        'scan: loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            match guide_until_capture(
                &user,
                &stop,
                &send,
                &mut enrollment_position_sample,
                &mut misses,
            ) {
                GuideOutcome::Ready => {}
                GuideOutcome::Reframe => continue 'scan,
                GuideOutcome::Halt => return,
            }
            // Capture: first scan of a NEW profile creates it; the rest append.
            let first_new_profile_scan = i == 0 && add.is_none();
            let req = if first_new_profile_scan {
                Request::Enroll {
                    user: user.clone(),
                    profile: Some(profile.clone()),
                    scans: Some(1),
                    reset: false,
                }
            } else {
                Request::AddScan {
                    user: user.clone(),
                    profile: profile.clone(),
                    scans: None,
                    // Every scan after the first arrives via AddScan, so
                    // without the structured reply the #312 ambient-lit
                    // count would cover only scan 1 (Codex round).
                    report_enrollment: true,
                }
            };
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if !send(WMsg::LegacyScanRequested) {
                return;
            }
            match irlume_common::client::request_cancellable(
                &req,
                std::time::Duration::from_secs(380),
                &stop,
            )
            .map_err(|error| error.to_string())
            {
                // Scan 1 of a new-profile enroll matched an existing identity:
                // the daemon merged it. Hand off to the UI to confirm before
                // adding the rest; the worker ends here (the UI spawns a
                // continuation on confirm, or undoes the scan on decline).
                Ok(Response::Enrolled {
                    created,
                    profile: resolved,
                    room,
                    added_scans,
                    ambient_lit,
                    ..
                }) if merge_confirmation_required(first_new_profile_scan, created) => {
                    let _ = send(WMsg::MergePrompt {
                        profile: resolved,
                        room,
                        added_scans,
                        ambient_lit,
                    });
                    return;
                }
                // A brand-new profile (created) or an AddScan success.
                Ok(Response::Enrolled { ambient_lit, .. }) => {
                    ambient_lit_total += ambient_lit.unwrap_or(0);
                    if !send(WMsg::Captured(i + 1, target)) {
                        return;
                    }
                    break 'scan;
                }
                Ok(Response::Ok(_)) => {
                    if !send(WMsg::Captured(i + 1, target)) {
                        return;
                    }
                    break 'scan;
                }
                Ok(Response::Error(e)) => {
                    let _ = send(WMsg::Err(e));
                    return;
                }
                Ok(_) => {
                    let _ = send(WMsg::Err(unexpected_response()));
                    return;
                }
                Err(e) => {
                    let _ = send(WMsg::Err(e));
                    return;
                }
            }
        }
    }
    let _ = send(WMsg::Done {
        ambient_lit: ambient_lit_total,
    });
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
}
