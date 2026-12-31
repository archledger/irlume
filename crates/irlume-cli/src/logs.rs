// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! `irlume logs`: one journal view for diagnosing auth problems, and the
//! switch for the daemon's diagnostic tracing.
//!
//!   irlume logs                    irlume-related journal lines, this boot
//!   irlume logs -f | --follow      live view (watch while you test a login)
//!   irlume logs --since "10m ago"  older window (passed to journalctl)
//!   irlume logs debug              show whether daemon tracing is on
//!   sudo irlume logs debug on|off  toggle IRLUME_LOG=debug via a systemd
//!                                  drop-in + daemon restart
//!
//! The view greps the SYSTEM journal for the whole face-auth story in one
//! stream: `irlumed` daemon lines (attempts, scores, gate reasons, `[debug]`
//! pipeline traces), PAM audit records naming `pam_irlume` (what the greeter
//! actually granted), and the keyring modules a face login is supposed to
//! feed: `pam_kwallet*`, `pam_gnome_keyring` (whose own lines are tagged
//! `gkr-pam`), and `pam_oo7` with the `oo7-daemon` it starts.

use crate::is_root;
use irlume_common::platform::SystemCommand;
use std::path::Path;
use std::process::{Command, ExitCode};

const DROPIN_DIR: &str = "/etc/systemd/system/irlumed.service.d";
const DROPIN: &str = "/etc/systemd/system/irlumed.service.d/50-irlume-debug.conf";

/// Whether the debug-logging drop-in is in place, `None` when this user
/// cannot tell (its directory is not readable, as under a restrictive umask
/// or when an administrator made it root-only). doctor and `irlume status`
/// report it.
pub(crate) fn debug_state() -> Option<bool> {
    debug_state_at(Path::new(DROPIN))
}

fn debug_state_at(dropin: &Path) -> Option<bool> {
    dropin.try_exists().ok()
}

/// Effective debug-logging state observed from the running daemon via
/// `Response::Health { debug_logging_active, .. }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DaemonDebugObservation {
    /// Running daemon confirmed `dbglog::on() == true`.
    Active,
    /// Running daemon confirmed `dbglog::on() == false`.
    Inactive,
    /// No daemon is listening (`NotFound` / `ConnectionRefused`).
    NotRunning,
    /// Daemon answered `Health`, but predates `debug_logging_active`.
    OlderDaemon,
    /// Socket connection was refused with `PermissionDenied` (`EACCES`).
    AccessDenied,
    /// Daemon reply did not establish runtime state (starting, timeout, or error).
    Unobserved,
}

/// Classify a `Request::Health` response into the daemon's effective debug state.
pub(crate) fn classify_daemon_debug(
    reply: &std::io::Result<irlume_common::Response>,
) -> DaemonDebugObservation {
    match reply {
        Ok(irlume_common::Response::Health {
            debug_logging_active: Some(true),
            ..
        }) => DaemonDebugObservation::Active,
        Ok(irlume_common::Response::Health {
            debug_logging_active: Some(false),
            ..
        }) => DaemonDebugObservation::Inactive,
        Ok(irlume_common::Response::Health {
            debug_logging_active: None,
            ..
        }) => DaemonDebugObservation::OlderDaemon,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            DaemonDebugObservation::AccessDenied
        }
        // A throttled live daemon dropping an unread connection produces
        // ECONNRESET; never treat that as daemon absence (which would mask
        // active debug logging as Pass).
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {
            DaemonDebugObservation::Unobserved
        }
        Err(error) if irlume_common::client::proves_daemon_absent(error) => {
            DaemonDebugObservation::NotRunning
        }
        _ => DaemonDebugObservation::Unobserved,
    }
}

/// Query the daemon's effective debug-logging state over the configured socket
/// (matching `doctor` and `status`).
///
/// Connecting to `/run/irlume.sock` on a socket-activated host where
/// `irlumed.socket` is listening can activate `irlumed.service` rather than
/// spawning `systemctl` (which `logs debug status` never runs), while still
/// detecting running older daemons that predate the passive backend-status
/// endpoint and remaining read-only with respect to unit files and drop-ins.
pub(crate) fn observe_daemon_debug() -> DaemonDebugObservation {
    classify_daemon_debug(&irlume_common::client::request_poll(
        &irlume_common::Request::Health,
    ))
}

/// What doctor and `irlume status` say when the drop-in cannot be checked.
pub(crate) const DEBUG_UNKNOWN_DETAIL: &str = "this user cannot read \
    /etc/systemd/system/irlumed.service.d; `sudo irlume doctor` tells whether a persistent \
    drop-in is present and whether the daemon logs exact scores and liveness measurements to \
    the system journal";

/// What doctor and `irlume status` say while the drop-in is active.
pub(crate) const DEBUG_ACTIVE_DETAIL: &str = "the daemon logs exact scores and liveness \
    measurements to the system journal until `sudo irlume logs debug off`; the drop-in \
    survives reboots";

/// Doctor's `debug-tracing` assessment combining the managed drop-in file and
/// the running daemon's observed effective state. Warnings stay visible until
/// both the drop-in and the running daemon are confirmed off.
pub(crate) fn assess_debug_tracing(
    dropin: Option<bool>,
    daemon: DaemonDebugObservation,
) -> (crate::doctor_report::State, Option<String>) {
    use crate::doctor_report::State;
    match (dropin, daemon) {
        (Some(true), DaemonDebugObservation::Active) => (
            State::Warn,
            Some(format!(
                "managed drop-in present and running daemon has debug tracing active; {DEBUG_ACTIVE_DETAIL}"
            )),
        ),
        (Some(true), DaemonDebugObservation::Inactive) => (
            State::Warn,
            Some(
                "managed drop-in present (survives reboots and enables debug tracing on the next \
                 daemon start), although the running daemon currently reports debug tracing \
                 inactive; remove with `sudo irlume logs debug off`"
                    .to_owned(),
            ),
        ),
        (Some(true), DaemonDebugObservation::NotRunning) => (
            State::Warn,
            Some(format!(
                "managed drop-in present (daemon not running; activates on next start); {DEBUG_ACTIVE_DETAIL}"
            )),
        ),
        (
            Some(true),
            DaemonDebugObservation::OlderDaemon
            | DaemonDebugObservation::AccessDenied
            | DaemonDebugObservation::Unobserved,
        ) => (
            State::Warn,
            Some(format!(
                "managed drop-in present (running daemon debug state unobserved); {DEBUG_ACTIVE_DETAIL}"
            )),
        ),
        (Some(false), DaemonDebugObservation::Active) => (
            State::Warn,
            Some(
                "managed drop-in is absent, but the running daemon still has debug tracing active \
                 (for example, a restart did not complete after removal or another environment \
                 override sets IRLUME_LOG=debug); exact scores and liveness measurements are \
                 logged until restarted without it (`sudo irlume logs debug off`)"
                    .to_owned(),
            ),
        ),
        (Some(false), DaemonDebugObservation::Inactive | DaemonDebugObservation::NotRunning) => {
            (State::Pass, None)
        }
        (Some(false), DaemonDebugObservation::OlderDaemon) => (
            State::Unknown,
            Some(
                "managed drop-in is absent, but this older daemon does not report its effective \
                 debug-tracing state; runtime tracing is unconfirmed"
                    .to_owned(),
            ),
        ),
        (Some(false), DaemonDebugObservation::AccessDenied) => (
            State::Unknown,
            Some(
                "managed drop-in is absent, but socket access was denied so the running daemon's \
                 effective debug-tracing state could not be observed"
                    .to_owned(),
            ),
        ),
        (Some(false), DaemonDebugObservation::Unobserved) => (
            State::Unknown,
            Some(
                "managed drop-in is absent, but the running daemon's effective debug-tracing \
                 state could not be observed"
                    .to_owned(),
            ),
        ),
        (None, DaemonDebugObservation::Active) => (
            State::Warn,
            Some(format!(
                "managed drop-in directory is unreadable, and the running daemon currently has \
                 debug tracing active; {DEBUG_ACTIVE_DETAIL}"
            )),
        ),
        (None, DaemonDebugObservation::Inactive) => (
            State::Unknown,
            Some(
                "running daemon currently reports debug tracing inactive, but this user cannot \
                 read /etc/systemd/system/irlumed.service.d; `sudo irlume doctor` checks whether \
                 a persistent drop-in is present"
                    .to_owned(),
            ),
        ),
        (
            None,
            DaemonDebugObservation::NotRunning
            | DaemonDebugObservation::OlderDaemon
            | DaemonDebugObservation::AccessDenied
            | DaemonDebugObservation::Unobserved,
        ) => (State::Unknown, Some(DEBUG_UNKNOWN_DETAIL.to_owned())),
    }
}

/// Human `irlume status` line for debug tracing, or `None` only when both the
/// managed drop-in and the running daemon are confirmed off (or daemon stopped).
pub(crate) fn status_debug_tracing_line(
    dropin: Option<bool>,
    daemon: DaemonDebugObservation,
) -> Option<String> {
    const WARN: &str = "\u{26a0}";
    match (dropin, daemon) {
        (Some(false), DaemonDebugObservation::Inactive | DaemonDebugObservation::NotRunning) => {
            None
        }
        (Some(true), DaemonDebugObservation::Active) => Some(format!(
            "ON (running daemon active; managed drop-in present) {WARN} ({DEBUG_ACTIVE_DETAIL})"
        )),
        (Some(true), DaemonDebugObservation::Inactive) => Some(format!(
            "ON on next start (managed drop-in present; running daemon inactive) {WARN} (remove with `sudo irlume logs debug off`)"
        )),
        (Some(true), DaemonDebugObservation::NotRunning) => Some(format!(
            "ON (managed drop-in present; daemon not running) {WARN} ({DEBUG_ACTIVE_DETAIL})"
        )),
        (
            Some(true),
            DaemonDebugObservation::OlderDaemon
            | DaemonDebugObservation::AccessDenied
            | DaemonDebugObservation::Unobserved,
        ) => Some(format!(
            "ON (managed drop-in present; running daemon state unknown) {WARN} ({DEBUG_ACTIVE_DETAIL})"
        )),
        (Some(false), DaemonDebugObservation::Active) => Some(format!(
            "ON (running daemon active; managed drop-in absent) {WARN} (restart needed or alternate IRLUME_LOG=debug override active; run `sudo irlume logs debug off`)"
        )),
        (Some(false), DaemonDebugObservation::OlderDaemon) => Some(format!(
            "unknown (managed drop-in absent; older daemon does not report effective debug state) {WARN}"
        )),
        (Some(false), DaemonDebugObservation::AccessDenied) => Some(format!(
            "unknown (managed drop-in absent; socket access denied) {WARN}"
        )),
        (Some(false), DaemonDebugObservation::Unobserved) => Some(format!(
            "unknown (managed drop-in absent; running daemon state unobserved) {WARN}"
        )),
        (None, DaemonDebugObservation::Active) => Some(format!(
            "ON (running daemon active; managed drop-in unreadable) {WARN} ({DEBUG_ACTIVE_DETAIL})"
        )),
        (None, DaemonDebugObservation::Inactive) => Some(format!(
            "unknown (running daemon inactive; managed drop-in unreadable) {WARN} ({DEBUG_UNKNOWN_DETAIL})"
        )),
        (
            None,
            DaemonDebugObservation::NotRunning
            | DaemonDebugObservation::OlderDaemon
            | DaemonDebugObservation::AccessDenied
            | DaemonDebugObservation::Unobserved,
        ) => Some(format!("unknown {WARN} ({DEBUG_UNKNOWN_DETAIL})")),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DebugAction {
    Status,
    On,
    Off,
}

fn parse_debug_action(args: &[String]) -> Result<DebugAction, String> {
    match args {
        [] => Ok(DebugAction::Status),
        [action] => match action.as_str() {
            "status" => Ok(DebugAction::Status),
            "on" => Ok(DebugAction::On),
            "off" => Ok(DebugAction::Off),
            other => Err(format!(
                "[logs] unknown: 'debug {other}' (use: debug [status|on|off])"
            )),
        },
        [first, rest @ ..] => Err(format!(
            "[logs] unexpected extra argument(s) for 'debug {first}': '{}' (use: debug [status|on|off])",
            rest.join(" ")
        )),
    }
}

pub fn run(sub: Option<&str>, args: &[String]) -> ExitCode {
    match sub {
        Some("debug") => debug_args(args.get(2..).unwrap_or(&[])),
        _ => view(&args[1..]),
    }
}

/// Build the full journalctl argv (program + args) from the view options, or an
/// error message for a bad option. Extracted verbatim from `view` so the argv
/// assembly (the whole point of the option parse) is unit-testable without
/// execing journalctl; `view` just runs what this returns. Zero behavior change.
/// Normalize a `--since` value into a form journalctl accepts (#561).
///
/// `2 min`, `5m`, `90s`, `2min`, `1h` (the shapes people type because the
/// CLI's own usage hint suggests `10 min ago`) become `<n> <unit> ago`, with
/// the one-letter abbreviations expanded to units systemd documents. Anything
/// else passes through byte-for-byte: values that already parse (`... ago`,
/// negative offsets, absolute timestamps, `yesterday`) must not be rewritten,
/// and multi-term or malformed input stays journalctl's to judge, with the
/// failure hint behind it. Pure, so the table is unit-testable.
fn normalize_since(value: &str) -> String {
    let trimmed = value.trim();
    // Exactly one number, optional space, one alpha unit: the bare relative
    // shape. A leading minus is already a systemd offset; leave it alone.
    if trimmed.starts_with('-') || trimmed.is_empty() {
        return value.to_string();
    }
    let (number, unit) = match trimmed.find(char::is_alphabetic) {
        Some(at) => {
            let n = trimmed[..at].trim();
            if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) {
                (n, &trimmed[at..])
            } else {
                return value.to_string();
            }
        }
        None => return value.to_string(),
    };
    let unit = match unit.trim() {
        "s" | "sec" => "sec".to_string(),
        "m" => "min".to_string(),
        "h" => "hr".to_string(),
        other => other.to_string(),
    };
    if unit.chars().all(|c| c.is_ascii_alphabetic()) && !unit.is_empty() {
        format!("{number} {unit} ago")
    } else {
        value.to_string()
    }
}

/// Conditional hint `view` prints when `journalctl` exits non-zero while a
/// `--since` window was passed: child stderr is inherited directly, so this
/// reminds the user of accepted `--since` syntax without blaming `--since`
/// for unrelated `journalctl` failures. Pure, so the wording is pinned.
fn since_hint(since_value: &str) -> String {
    format!(
        "[logs] hint: if the failure was due to --since '{since_value}', try a supported \
         time format. Accepted: an absolute timestamp (2026-08-27 12:00:00), \
         \"<N> sec|min|hr|day|week[s] ago\", or a negative offset like \"-90s\". \
         Retry: irlume logs --since \"10 min ago\""
    )
}

const JOURNAL_OUTPUT_FIELDS: &str =
    "__REALTIME_TIMESTAMP,_HOSTNAME,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,UNIT,_PID,PRIORITY,MESSAGE";

/// Initial matching entries displayed before live `--follow` streaming when no
/// `--since` window was given (matches `journalctl -f`'s 10-line default tail,
/// applied AFTER source-aware relevance filtering rather than raw system lines).
const FOLLOW_INITIAL_MATCHES: usize = 10;

/// Upper bound on raw journal entries scanned backward to collect initial
/// `--follow` context so idle hosts with large unrelated journals start fast.
const FOLLOW_INITIAL_SCAN_CAP: usize = 50_000;

/// Maximum accepted length of a systemd `__CURSOR` string forwarded via
/// `--after-cursor=`.
const MAX_CURSOR_BYTES: usize = 1024;

fn base_journalctl_argv() -> Vec<String> {
    // Request structured JSON fields with `--all` (so systemd emits >4 KiB
    // MESSAGE payloads instead of `null`, matching `logs_drawer.rs`) instead
    // of message-only `journalctl -g` prefiltering so source-only records from
    // known irlume units/identifiers are kept while unrelated substring hits
    // (such as `irlumedemo` or user names) are excluded (R2-VM-BACK-001).
    vec![
        "journalctl".to_string(),
        "--no-pager".to_string(),
        "--all".to_string(),
        "--output=json".to_string(),
        format!("--output-fields={JOURNAL_OUTPUT_FIELDS}"),
    ]
}

fn build_view_argv(opts: &[String]) -> Result<Vec<String>, String> {
    let mut argv = base_journalctl_argv();
    let mut follow = false;
    let mut since = false;
    let mut it = opts.iter().map(String::as_str);
    while let Some(o) = it.next() {
        match o {
            "-f" | "--follow" => follow = true,
            "--since" => match it.next() {
                Some(v) => {
                    since = true;
                    argv.push("--since".to_string());
                    // #561: bare relative forms are normalized here, once, on
                    // the only path into journalctl.
                    argv.push(normalize_since(v));
                }
                None => {
                    return Err(
                        "[logs] --since needs a value, e.g. --since \"10 min ago\"".to_string()
                    );
                }
            },
            other => {
                return Err(format!(
                    "[logs] unknown option '{other}' (usage: irlume logs [-f] [--since T] [debug on|off])"
                ));
            }
        }
    }
    if follow {
        argv.push("-f".to_string());
    } else if !since {
        argv.push("-b".to_string());
    } // default: this boot
    Ok(argv)
}

fn build_follow_initial_argv() -> Vec<String> {
    let mut argv = base_journalctl_argv();
    argv.push("-b".to_string());
    argv.push("-r".to_string());
    argv
}

fn build_follow_live_argv(after_cursor: Option<&str>) -> Vec<String> {
    let mut argv = base_journalctl_argv();
    match after_cursor {
        Some(cursor) => argv.push(format!("--after-cursor={cursor}")),
        None => argv.push("--lines=0".to_string()),
    }
    argv.push("-f".to_string());
    argv
}

/// Systemd units whose journal records are always relevant to irlume
/// authentication and keyring flows, regardless of message wording.
pub(crate) const RELEVANT_UNITS: &[&str] = &[
    "irlumed.service",
    "irlumed.socket",
    "irlume-reconcile.service",
    "irlume-reconcile.timer",
    "irlume-reconcile.path",
    "irlume-retry-reset.service",
    "irlume-lightdm-prepare.service",
    "irlume-lightdm-refresh.service",
    "irlume-lightdm-refresh.path",
    "irlume-lightdm-refresh.timer",
    "oo7-daemon.service",
];

/// Syslog identifiers for local PAM, fingerprint, and keyring helpers
/// (shared by CLI `logs`, TUI `LogsDrawer` Auth view, and TUI Helpers view).
pub(crate) const LOCAL_HELPER_IDENTIFIERS: &[&str] = &[
    "irlume-gkr-unlock",
    "irlume-kwallet-init",
    "irlume-password-verify",
    "irlume-fprintd",
    "pam_irlume",
    "pam_irlume_view",
    "gkr-pam",
    "pam_gnome_keyring",
    "pam_kwallet",
    "pam_kwallet5",
    "pam_kwallet6",
    "pam_oo7",
    "oo7-daemon",
];

/// Additional core irlume service and CLI syslog identifiers included in the
/// general auth log view alongside [`LOCAL_HELPER_IDENTIFIERS`].
pub(crate) const CORE_IDENTIFIERS: &[&str] = &[
    "irlumed",
    "irlume",
    "irlume-reconcile",
    "irlume-retry-reset",
    "irlume-pam-view",
    "irlume-lightdm-prepare",
    "irlume-lightdm-refresh",
    "irlume-lightdm-prestart",
];

fn is_pam_kwallet_token(token: &str) -> bool {
    const PREFIX: &[u8] = b"pam_kwallet";
    let bytes = token.as_bytes();
    bytes.len() >= PREFIX.len()
        && bytes[..PREFIX.len()].eq_ignore_ascii_case(PREFIX)
        && bytes[PREFIX.len()..].iter().all(u8::is_ascii_digit)
}

pub(crate) fn is_relevant_unit(unit: &str) -> bool {
    let u = unit.trim();
    RELEVANT_UNITS
        .iter()
        .any(|known| u.eq_ignore_ascii_case(known))
}

/// True when `identifier` belongs to a local PAM, fingerprint, or keyring
/// helper that participates in face-authentication login flows.
pub(crate) fn is_local_helper_identifier(identifier: &str) -> bool {
    let id = identifier.trim();
    LOCAL_HELPER_IDENTIFIERS
        .iter()
        .any(|known| id.eq_ignore_ascii_case(known))
        || is_pam_kwallet_token(id)
}

pub(crate) fn is_relevant_identifier(identifier: &str) -> bool {
    let id = identifier.trim();
    is_local_helper_identifier(id)
        || CORE_IDENTIFIERS
            .iter()
            .any(|known| id.eq_ignore_ascii_case(known))
}

const MESSAGE_RELEVANT_TOKENS: &[&str] = &[
    "irlumed",
    "pam_irlume",
    "pam_irlume_view",
    "pam_kwallet",
    "pam_kwallet5",
    "pam_kwallet6",
    "pam_gnome_keyring",
    "gkr-pam",
    "pam_oo7",
    "oo7-daemon",
    "irlume-gkr-unlock",
    "irlume-kwallet-init",
    "irlume-password-verify",
    "irlume-fprintd",
    "irlume-reconcile",
    "irlume-retry-reset",
    "irlume-pam-view",
    "irlume-lightdm-prepare",
    "irlume-lightdm-refresh",
    "irlume-lightdm-prestart",
];

pub(crate) fn message_has_relevant_token(message: &str) -> bool {
    // Token-boundary scan over `[A-Za-z0-9_-]` so exact PAM/keyring/helper
    // names match inside `pam_irlume(sddm:auth)`, `/usr/lib/security/pam_irlume.so`,
    // or `gkr-pam: ...`, while unrelated words such as `irlumedemo` or ordinary
    // account names like `irlume-qa` never match (R2-VM-BACK-001).
    let is_token_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    for token in message.split(|c: char| !is_token_char(c)) {
        if token.is_empty() {
            continue;
        }
        if MESSAGE_RELEVANT_TOKENS
            .iter()
            .any(|want| token.eq_ignore_ascii_case(want))
            || is_pam_kwallet_token(token)
        {
            return true;
        }
    }
    false
}

/// True when `message` carries a PAM or local keyring/fingerprint helper token
/// (for example `gkr-pam`, `pam_irlume`, `pam_kwallet6`, or `irlume-gkr-unlock`
/// logged under a PAM caller's `SYSLOG_IDENTIFIER` such as `gdm-password` or
/// `lightdm`). Shares the same token-boundary discipline as
/// [`message_has_relevant_token`].
pub(crate) fn message_has_local_helper_token(message: &str) -> bool {
    const HELPER_PREFIXES: &[&str] = &[
        "irlume-gkr",
        "irlume-kwallet",
        "irlume-password",
        "irlume-fprintd",
    ];
    let is_token_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    for token in message.split(|c: char| !is_token_char(c)) {
        if token.is_empty() {
            continue;
        }
        if is_local_helper_identifier(token) {
            return true;
        }
        let bytes = token.as_bytes();
        if HELPER_PREFIXES.iter().any(|prefix| {
            let pb = prefix.as_bytes();
            bytes.len() >= pb.len()
                && bytes[..pb.len()].eq_ignore_ascii_case(pb)
                && bytes
                    .get(pb.len())
                    .is_none_or(|&next| !next.is_ascii_alphabetic() && next != b'_')
        }) {
            return true;
        }
    }
    false
}

/// Source-aware journal relevance predicate (R2-VM-BACK-001): accepts records
/// from known irlume/keyring units or syslog identifiers regardless of message
/// wording, and falls back to strict token-aware PAM/helper matching for
/// greeter, sudo, polkit, and systemd messages.
pub(crate) fn is_relevant_journal_record(
    unit: Option<&str>,
    systemd_unit: Option<&str>,
    identifier: Option<&str>,
    message: &str,
) -> bool {
    if unit.is_some_and(is_relevant_unit)
        || systemd_unit.is_some_and(is_relevant_unit)
        || identifier.is_some_and(is_relevant_identifier)
    {
        return true;
    }
    message_has_relevant_token(message)
}

fn json_string_field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a str> {
    obj.get(key).and_then(serde_json::Value::as_str)
}

/// Decode a `journalctl --output=json` `MESSAGE` field, handling both UTF-8
/// strings and byte-integer arrays emitted for non-UTF-8 or control bytes.
pub(crate) fn json_message_field(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
    match obj.get("MESSAGE")? {
        serde_json::Value::String(s) => Some(s.clone()),
        // journalctl encodes messages containing non-UTF-8 or control bytes as
        // an array of unsigned byte integers.
        serde_json::Value::Array(items) => {
            let mut bytes = Vec::with_capacity(items.len());
            for item in items {
                let b = u8::try_from(item.as_u64()?).ok()?;
                bytes.push(b);
            }
            Some(String::from_utf8_lossy(&bytes).into_owned())
        }
        _ => None,
    }
}

fn format_realtime_utc(raw_usec: Option<&str>) -> String {
    let Some(usec) = raw_usec.and_then(|s| s.parse::<u64>().ok()) else {
        return "-".into();
    };
    let Ok(secs) = libc::time_t::try_from(usec / 1_000_000) else {
        return "-".into();
    };
    let mut tm = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: `secs` and `tm` are valid stack pointers for `gmtime_r`.
    let res = unsafe { libc::gmtime_r(&secs, tm.as_mut_ptr()) };
    if res.is_null() {
        return "-".into();
    }
    // SAFETY: `gmtime_r` returned non-null, initializing `tm`.
    let tm = unsafe { tm.assume_init() };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

fn priority_label(raw: Option<&str>) -> Option<&'static str> {
    match raw.map(str::trim) {
        Some("0") => Some("EMERG"),
        Some("1") => Some("ALERT"),
        Some("2") => Some("CRIT"),
        Some("3") => Some("ERR"),
        Some("4") => Some("WARN"),
        Some("5") => Some("NOTICE"),
        Some("6") => Some("INFO"),
        Some("7") => Some("DEBUG"),
        _ => None,
    }
}

/// Maximum bytes retained per single `journalctl --output=json` line before
/// draining and skipping the line to bound memory under hostile or huge entries.
const MAX_JOURNAL_LINE_BYTES: usize = 256 * 1024;

/// Strip ANSI escape sequences and C0/DEL/C1 control characters from untrusted
/// journal metadata or message text before printing to a terminal.
fn sanitize_terminal_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    // ANSI CSI sequence: ESC '[' ... final byte 0x40..=0x7e.
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    // ANSI OSC sequence: ESC ']' ... BEL or ST (ESC '\').
                    chars.next();
                    let mut prev_esc = false;
                    for next in chars.by_ref() {
                        if next == '\x07' || (prev_esc && next == '\\') {
                            break;
                        }
                        prev_esc = next == '\x1b';
                    }
                }
                Some(next) if ('@'..='_').contains(&next) => {
                    chars.next();
                }
                _ => {}
            }
            continue;
        }
        if c == '\u{009b}' {
            // 8-bit C1 CSI sequence until final byte 0x40..=0x7e.
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
            continue;
        }
        match c {
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn format_relevant_journal_json_object(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
    let unit = json_string_field(obj, "UNIT");
    let systemd_unit = json_string_field(obj, "_SYSTEMD_UNIT");
    let identifier = json_string_field(obj, "SYSLOG_IDENTIFIER");
    let message = json_message_field(obj)?;
    if !is_relevant_journal_record(unit, systemd_unit, identifier, &message) {
        return None;
    }
    let ts = format_realtime_utc(json_string_field(obj, "__REALTIME_TIMESTAMP"));
    let host = sanitize_terminal_text(json_string_field(obj, "_HOSTNAME").unwrap_or("-"));
    let ident = sanitize_terminal_text(identifier.or(systemd_unit).or(unit).unwrap_or("journal"));
    let pid = json_string_field(obj, "_PID").map(sanitize_terminal_text);
    let prio = priority_label(json_string_field(obj, "PRIORITY"));
    let single_line = sanitize_terminal_text(&message);
    let mut header = format!("{ts} {host} {ident}");
    if let Some(pid) = pid.filter(|p| !p.is_empty()) {
        header.push('[');
        header.push_str(&pid);
        header.push(']');
    }
    if let Some(prio) = prio {
        header.push_str(" [");
        header.push_str(prio);
        header.push(']');
    }
    Some(format!("{header}: {single_line}"))
}

/// Parse one `journalctl --output=json` line, apply [`is_relevant_journal_record`],
/// and format matching entries for terminal display.
pub(crate) fn format_relevant_journal_json_line(line: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let obj = value.as_object()?;
    format_relevant_journal_json_object(obj)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BoundedLine {
    Eof,
    Line,
    Oversized,
}

#[derive(Debug, PartialEq, Eq)]
enum StreamStop {
    Eof,
    BrokenPipe,
    WriteError,
    ReadError,
}

/// Read one `\n`-terminated record into `buf` without ever retaining more than
/// `max_bytes`. When `retain_prefix` is true, up to `max_bytes` of an oversized
/// line are retained in `buf`; otherwise `buf` is cleared on overflow. In both
/// cases, remaining bytes are drained to the next `\n` (or EOF) and reported as
/// [`BoundedLine::Oversized`] so subsequent records continue streaming.
fn read_bounded_line_with_prefix<R: std::io::BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
    retain_prefix: bool,
) -> std::io::Result<BoundedLine> {
    buf.clear();
    let mut oversized = false;
    loop {
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if chunk.is_empty() {
            if !oversized && buf.ends_with(b"\r") {
                buf.pop();
            }
            return Ok(if oversized {
                BoundedLine::Oversized
            } else if buf.is_empty() {
                BoundedLine::Eof
            } else {
                BoundedLine::Line
            });
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            if !oversized {
                let remaining = max_bytes.saturating_sub(buf.len());
                if pos <= remaining {
                    buf.extend_from_slice(&chunk[..pos]);
                    if buf.ends_with(b"\r") {
                        buf.pop();
                    }
                } else {
                    oversized = true;
                    if retain_prefix {
                        buf.extend_from_slice(&chunk[..remaining]);
                    } else {
                        buf.clear();
                    }
                }
            }
            reader.consume(pos + 1);
            return Ok(if oversized {
                BoundedLine::Oversized
            } else {
                BoundedLine::Line
            });
        }
        let chunk_len = chunk.len();
        if !oversized {
            let remaining = max_bytes.saturating_sub(buf.len());
            if chunk_len <= remaining {
                buf.extend_from_slice(chunk);
            } else {
                oversized = true;
                if retain_prefix {
                    buf.extend_from_slice(&chunk[..remaining]);
                } else {
                    buf.clear();
                }
            }
        }
        reader.consume(chunk_len);
    }
}

/// Read one `\n`-terminated record into `buf` without ever exceeding `max_bytes`.
/// Oversized lines are drained to the next `\n` (or EOF) and reported as
/// [`BoundedLine::Oversized`] so subsequent records continue streaming.
pub(crate) fn read_bounded_line<R: std::io::BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<BoundedLine> {
    read_bounded_line_with_prefix(reader, buf, max_bytes, false)
}

/// Read one `\n`-terminated UTF-8-lossy line using a reusable scratch buffer,
/// capping retained bytes at `max_bytes` and appending `… (truncated)` when the
/// source line exceeds `max_bytes`.
pub(crate) fn read_bounded_text_line<R: std::io::BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    match read_bounded_line_with_prefix(reader, buf, max_bytes, true)? {
        BoundedLine::Eof => Ok(None),
        BoundedLine::Line => Ok(Some(String::from_utf8_lossy(buf).into_owned())),
        BoundedLine::Oversized => {
            let mut text = String::from_utf8_lossy(buf).into_owned();
            text.push_str("… (truncated)");
            Ok(Some(text))
        }
    }
}

fn stream_relevant_journal_lines<R: std::io::BufRead, W: std::io::Write>(
    reader: &mut R,
    out: &mut W,
    max_line_bytes: usize,
) -> StreamStop {
    let mut buf = Vec::new();
    loop {
        match read_bounded_line(reader, &mut buf, max_line_bytes) {
            Ok(BoundedLine::Eof) => return StreamStop::Eof,
            Ok(BoundedLine::Oversized) => continue,
            Ok(BoundedLine::Line) => {
                // Invalid UTF-8 or malformed JSON lines are skipped without
                // aborting the rest of the stream.
                let Ok(line) = std::str::from_utf8(&buf) else {
                    continue;
                };
                if line.trim().is_empty() {
                    continue;
                }
                if let Some(formatted) = format_relevant_journal_json_line(line) {
                    if let Err(err) = writeln!(out, "{formatted}") {
                        return if err.kind() == std::io::ErrorKind::BrokenPipe {
                            StreamStop::BrokenPipe
                        } else {
                            StreamStop::WriteError
                        };
                    }
                }
            }
            Err(_) => return StreamStop::ReadError,
        }
    }
}

fn valid_journal_cursor(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CURSOR_BYTES
        || !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

#[derive(Debug, PartialEq, Eq)]
struct InitialFollowResult {
    /// Relevant formatted lines in chronological order (oldest -> newest).
    matches_chrono: Vec<String>,
    /// Cursor of the newest journal entry observed at the start of the reverse
    /// scan, used to hand off to `--after-cursor=` with zero gap or overlap.
    newest_cursor: Option<String>,
    /// Whether the scan stopped before EOF (reached match limit or scan cap).
    stopped_early: bool,
    /// Whether reading the reverse-scan stream hit an I/O error.
    read_error: bool,
}

/// Scan a reverse-ordered (`journalctl -b -r --output=json`) stream up to
/// `max_matches` relevant entries or `max_scanned` raw entries, returning the
/// collected relevant lines in chronological order and the newest `__CURSOR`.
fn collect_initial_follow_matches<R: std::io::BufRead>(
    reader: &mut R,
    max_line_bytes: usize,
    max_matches: usize,
    max_scanned: usize,
) -> InitialFollowResult {
    let mut buf = Vec::new();
    let mut matches_rev = Vec::with_capacity(max_matches.min(32));
    let mut newest_cursor = None;
    let mut scanned = 0usize;
    let mut stopped_early = false;
    let mut read_error = false;

    loop {
        if scanned >= max_scanned || matches_rev.len() >= max_matches {
            stopped_early = true;
            break;
        }
        match read_bounded_line(reader, &mut buf, max_line_bytes) {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::Oversized) => {
                scanned += 1;
                continue;
            }
            Ok(BoundedLine::Line) => {
                scanned += 1;
                let Ok(line) = std::str::from_utf8(&buf) else {
                    continue;
                };
                if line.trim().is_empty() {
                    continue;
                }
                let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                let Some(obj) = value.as_object() else {
                    continue;
                };
                if newest_cursor.is_none() {
                    newest_cursor =
                        json_string_field(obj, "__CURSOR").and_then(valid_journal_cursor);
                }
                if let Some(formatted) = format_relevant_journal_json_object(obj) {
                    matches_rev.push(formatted);
                }
            }
            Err(_) => {
                read_error = true;
                break;
            }
        }
    }

    matches_rev.reverse();
    InitialFollowResult {
        matches_chrono: matches_rev,
        newest_cursor,
        stopped_early,
        read_error,
    }
}

fn spawn_journalctl(argv: &[String]) -> Result<std::process::Child, String> {
    let mut cmd = if is_root() {
        SystemCommand::Journalctl
            .command()
            .map_err(|e| e.to_string())?
    } else {
        Command::new(&argv[0])
    };
    cmd.args(&argv[1..]).stdout(std::process::Stdio::piped());
    cmd.spawn().map_err(|e| e.to_string())
}

fn stream_journalctl_child(argv: &[String], hint_argv: &[String]) -> ExitCode {
    let mut child = match spawn_journalctl(argv) {
        Ok(child) => child,
        Err(e) => {
            eprintln!("[logs] could not run journalctl: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut stop = StreamStop::Eof;
    if let Some(stdout) = child.stdout.take() {
        let mut reader = std::io::BufReader::new(stdout);
        let mut out = std::io::stdout().lock();
        stop = stream_relevant_journal_lines(&mut reader, &mut out, MAX_JOURNAL_LINE_BYTES);
    }
    if stop != StreamStop::Eof {
        // Terminate journalctl before waiting so `--follow` never hangs on any
        // early stream stop (broken pipe, write error, or read error).
        let _ = child.kill();
    }
    match child.wait() {
        Ok(s) if stop == StreamStop::BrokenPipe || (stop == StreamStop::Eof && s.success()) => {
            ExitCode::SUCCESS
        }
        Ok(_) => {
            // #561: journalctl's own error ("Failed to parse timestamp: ...")
            // names neither the accepted forms nor the retry; add both. Only
            // meaningful when a --since value was in play.
            if stop == StreamStop::Eof {
                if let Some(hint) = failure_hint(hint_argv) {
                    eprintln!("{hint}");
                }
            }
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("[logs] could not run journalctl: {e}");
            ExitCode::FAILURE
        }
    }
}

fn view(opts: &[String]) -> ExitCode {
    use std::io::Write as _;

    let argv = match build_view_argv(opts) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            // A bad option is a usage error (2), not a runtime failure (1);
            // every other command in the CLI answers 2 here and a wrapper that
            // branches on the code was told the journal read had failed.
            return ExitCode::from(2);
        }
    };
    if !is_root() {
        eprintln!("[logs] note: without root (or the systemd-journal group) the system journal may be hidden; re-run with sudo if this looks empty");
    }

    // When following without `--since`, `journalctl -f` alone only emits the
    // last 10 raw system entries before blocking, which drops recent auth logs
    // whenever 10+ unrelated system entries follow them. Collect bounded
    // filtered history in reverse first, then hand off seamlessly via
    // `--after-cursor=` (or `--lines=0` when no cursor was observed).
    let follow_without_since =
        argv.last().map(String::as_str) == Some("-f") && !argv.iter().any(|a| a == "--since");
    if follow_without_since {
        let initial_argv = build_follow_initial_argv();
        let mut initial_child = match spawn_journalctl(&initial_argv) {
            Ok(child) => child,
            Err(e) => {
                eprintln!("[logs] could not run journalctl: {e}");
                return ExitCode::FAILURE;
            }
        };
        let initial = match initial_child.stdout.take() {
            Some(stdout) => {
                let mut reader = std::io::BufReader::new(stdout);
                collect_initial_follow_matches(
                    &mut reader,
                    MAX_JOURNAL_LINE_BYTES,
                    FOLLOW_INITIAL_MATCHES,
                    FOLLOW_INITIAL_SCAN_CAP,
                )
            }
            None => InitialFollowResult {
                matches_chrono: Vec::new(),
                newest_cursor: None,
                stopped_early: false,
                read_error: true,
            },
        };
        if initial.stopped_early || initial.read_error {
            let _ = initial_child.kill();
        }
        match initial_child.wait() {
            Ok(s) if initial.stopped_early || (!initial.read_error && s.success()) => {}
            Ok(_) => return ExitCode::FAILURE,
            Err(e) => {
                eprintln!("[logs] could not run journalctl: {e}");
                return ExitCode::FAILURE;
            }
        }
        {
            let mut out = std::io::stdout().lock();
            for line in &initial.matches_chrono {
                if let Err(err) = writeln!(out, "{line}") {
                    return if err.kind() == std::io::ErrorKind::BrokenPipe {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    };
                }
            }
            if let Err(err) = out.flush() {
                return if err.kind() == std::io::ErrorKind::BrokenPipe {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                };
            }
        }
        let live_argv = build_follow_live_argv(initial.newest_cursor.as_deref());
        return stream_journalctl_child(&live_argv, &argv);
    }

    stream_journalctl_child(&argv, &argv)
}

/// The hint `view` prints when journalctl rejected the `--since` value, or
/// `None` when no window was given (the failure is then journalctl's own
/// story to tell). Pure, so the gating is unit-testable.
fn failure_hint(argv: &[String]) -> Option<String> {
    let pos = argv.iter().position(|a| a == "--since")?;
    Some(since_hint(&argv[pos + 1]))
}

fn format_debug_status(
    dropin: Option<bool>,
    daemon: DaemonDebugObservation,
) -> (Vec<String>, ExitCode) {
    let summary = match (dropin, daemon) {
        (Some(true), DaemonDebugObservation::Active) => {
            "ON (drop-in present); running daemon active"
        }
        (Some(true), DaemonDebugObservation::Inactive) => {
            "ON (drop-in present); running daemon currently inactive (activates on next start)"
        }
        (Some(true), DaemonDebugObservation::NotRunning) => {
            "ON (drop-in present); daemon not running (activates on next start)"
        }
        (
            Some(true),
            DaemonDebugObservation::OlderDaemon
            | DaemonDebugObservation::AccessDenied
            | DaemonDebugObservation::Unobserved,
        ) => "ON (drop-in present); running daemon state unknown",
        (Some(false), DaemonDebugObservation::Active) => {
            "ON (running daemon active; managed drop-in absent)"
        }
        (Some(false), DaemonDebugObservation::Inactive) => {
            "off (managed drop-in absent; running daemon confirmed inactive)"
        }
        (Some(false), DaemonDebugObservation::NotRunning) => {
            "off (managed drop-in absent; daemon not running)"
        }
        (Some(false), DaemonDebugObservation::OlderDaemon) => {
            "unknown (managed drop-in absent; older daemon does not report effective state)"
        }
        (Some(false), DaemonDebugObservation::AccessDenied) => {
            "unknown (managed drop-in absent; socket access denied)"
        }
        (Some(false), DaemonDebugObservation::Unobserved) => {
            "unknown (managed drop-in absent; running daemon state unobserved)"
        }
        (None, DaemonDebugObservation::Active) => {
            "ON (running daemon active; managed drop-in unreadable)"
        }
        (None, DaemonDebugObservation::Inactive) => {
            "unknown (running daemon inactive; managed drop-in unreadable)"
        }
        (
            None,
            DaemonDebugObservation::NotRunning
            | DaemonDebugObservation::OlderDaemon
            | DaemonDebugObservation::AccessDenied
            | DaemonDebugObservation::Unobserved,
        ) => "unknown (managed drop-in unreadable; running daemon state not confirmed)",
    };
    let dropin_line = match dropin {
        Some(true) => format!("[logs] managed drop-in ({DROPIN}): present"),
        Some(false) => format!("[logs] managed drop-in ({DROPIN}): absent"),
        None => format!(
            "[logs] managed drop-in ({DROPIN}): unreadable (check with: sudo irlume logs debug status)"
        ),
    };
    let daemon_line = match daemon {
        DaemonDebugObservation::Active => {
            "[logs] running daemon effective state: active (IRLUME_LOG=debug)"
        }
        DaemonDebugObservation::Inactive => "[logs] running daemon effective state: inactive",
        DaemonDebugObservation::NotRunning => {
            "[logs] running daemon effective state: daemon not running"
        }
        DaemonDebugObservation::OlderDaemon => {
            "[logs] running daemon effective state: unknown (older daemon does not report effective debug state)"
        }
        DaemonDebugObservation::AccessDenied => {
            "[logs] running daemon effective state: unknown (socket access denied)"
        }
        DaemonDebugObservation::Unobserved => {
            "[logs] running daemon effective state: unknown (daemon did not report health)"
        }
    };
    let mut lines = vec![
        format!("[logs] daemon diagnostic tracing: {summary}"),
        dropin_line,
        daemon_line.to_owned(),
        "[logs] note: current status reflects this observation only and does not certify what earlier journal entries contain".to_owned(),
    ];
    match (dropin, daemon) {
        (Some(false), DaemonDebugObservation::Inactive | DaemonDebugObservation::NotRunning) => {
            lines.push("[logs] toggle: sudo irlume logs debug on".to_owned());
        }
        (Some(false), DaemonDebugObservation::Active) => {
            lines.push(
                "[logs] warning: the managed drop-in is absent, so a failed restart or another unit/environment override is keeping IRLUME_LOG=debug active; run `sudo irlume logs debug off` and check `systemctl cat irlumed`".to_owned(),
            );
        }
        (Some(true), _) | (None, DaemonDebugObservation::Active) => {
            lines.push("[logs] toggle: sudo irlume logs debug off".to_owned());
        }
        (Some(false), _) => {
            lines.push(
                "[logs] warning: effective runtime tracing is not confirmed off; verify daemon access or run `sudo irlume logs debug off`".to_owned(),
            );
        }
        (None, _) => {
            lines.push(
                "[logs] cannot inspect the tracing drop-in; check with: sudo irlume logs debug status".to_owned(),
            );
        }
    }
    let code = if dropin.is_none() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    };
    (lines, code)
}

fn debug_args(args: &[String]) -> ExitCode {
    let action = match parse_debug_action(args) {
        Ok(action) => action,
        Err(msg) => {
            // 2, not 1: this is a usage error, the convention the rest of the CLI
            // follows (and that `logs`'s own option handler a few lines above
            // already returns). FAILURE here told a script the command had run
            // and failed, when it had not run at all.
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    match action {
        DebugAction::Status => {
            let (lines, code) = format_debug_status(debug_state(), observe_daemon_debug());
            for line in lines {
                println!("{line}");
            }
            code
        }
        DebugAction::On => {
            if !is_root() {
                eprintln!("[logs] needs root: sudo irlume logs debug on");
                return ExitCode::FAILURE;
            }
            if let Err(error) = trusted_systemctl() {
                eprintln!("[logs] {error}");
                return ExitCode::FAILURE;
            }
            if let Err(e) = std::fs::create_dir_all(DROPIN_DIR).and_then(|()| std::fs::write(DROPIN,
                "# irlume: created by `irlume logs debug on`; remove with `irlume logs debug off`\n[Service]\nEnvironment=IRLUME_LOG=debug\n"))
            {
                eprintln!("[logs] could not write {DROPIN}: {e}");
                return ExitCode::FAILURE;
            }
            match restart_daemon_and_wait() {
                Ok(DebugDaemonState::Active) => {
                    println!("[logs] tracing ON: the daemon now logs per-stage pipeline lines (capture/detect/liveness cues/match scores; numbers only, never frames or embeddings).");
                }
                Ok(DebugDaemonState::Inactive) => {
                    println!("[logs] tracing configuration enabled for the daemon's next start; it is not running");
                }
                Err(error) => {
                    eprintln!("[logs] tracing configuration saved, but {error}; runtime tracing is unconfirmed. Retry: sudo irlume logs debug on");
                    return ExitCode::FAILURE;
                }
            }
            println!("[logs] ⚠ while on, DENIED attempts log their score vs threshold: feedback a journal-reader could use to tune a spoof. Diagnose, then turn it off:");
            println!("[logs] watch live with:  irlume logs -f    ·   turn off with:  sudo irlume logs debug off");
            ExitCode::SUCCESS
        }
        DebugAction::Off => {
            if !is_root() {
                eprintln!("[logs] needs root: sudo irlume logs debug off");
                return ExitCode::FAILURE;
            }
            if let Err(error) = remove_dropin_if_systemctl_present(
                Path::new(DROPIN),
                Path::new(DROPIN_DIR),
                trusted_systemctl(),
            ) {
                eprintln!("[logs] {error}");
                return ExitCode::FAILURE;
            }
            match restart_daemon_and_wait() {
                Ok(DebugDaemonState::Active) => {}
                Ok(DebugDaemonState::Inactive) => {
                    println!("[logs] tracing configuration disabled for the daemon's next start; it is not running");
                    return ExitCode::SUCCESS;
                }
                Err(error) => {
                    eprintln!("[logs] tracing drop-in is absent, but {error}; runtime tracing may still be active. Retry: sudo irlume logs debug off");
                    return ExitCode::FAILURE;
                }
            }
            println!("[logs] managed tracing drop-in removed and irlumed restarted; run `irlume logs debug status` to verify effective runtime tracing");
            ExitCode::SUCCESS
        }
    }
}

/// What `logs debug on|off` prints BEFORE the daemon restarts (#562): the
/// restart was silent, so anyone mid-testing got a surprise stop/start and a
/// request fired right after the command could race the model load.
fn restart_notice() -> &'static str {
    "[logs] restarting irlumed to apply the tracing change (takes a few seconds; \
     wait for 'serving on /run/irlume.sock')"
}

/// Testable core of [`wait_for_serving`]: poll `probe` until it first answers
/// true (serving) or `deadline` passes. Pure polling policy, no clock of its
/// own beyond `Instant::now`, so a test drives it with an already-passed
/// deadline for the timeout arm.
fn wait_for_serving_with(mut probe: impl FnMut() -> bool, deadline: std::time::Instant) -> bool {
    loop {
        if probe() {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

/// Wait until the daemon answers Ping as Running again (a restart spends a
/// few seconds loading models first; 21s measured on one host, so the budget
/// is generous). Returns whether serving was confirmed.
fn wait_for_serving() -> bool {
    wait_for_serving_with(
        || {
            crate::commands::classify_reach(irlume_common::client::request_poll(
                &irlume_common::Request::Ping,
            )) == crate::commands::DaemonReach::Running
        },
        std::time::Instant::now() + std::time::Duration::from_secs(45),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DebugDaemonState {
    Active,
    Inactive,
}

/// Announce and apply the change, then wait for an active daemon to serve.
/// Do not probe an inactive service through its activation socket.
fn restart_daemon_and_wait() -> Result<DebugDaemonState, String> {
    restart_daemon_and_wait_with(restart_daemon, wait_for_serving)
}

fn restart_daemon_and_wait_with(
    restart: impl FnOnce() -> Result<DebugDaemonState, String>,
    serving: impl FnOnce() -> bool,
) -> Result<DebugDaemonState, String> {
    println!("{}", restart_notice());
    let state = restart()?;
    if state == DebugDaemonState::Inactive {
        // Connecting to irlumed.socket could start the service we just found
        // inactive. Save the configuration without triggering that activation.
        return Ok(state);
    }
    if !serving() {
        return Err(
            "the daemon did not confirm serving within 45s; check: systemctl status irlumed".into(),
        );
    }
    println!("[logs] daemon serving again");
    Ok(DebugDaemonState::Active)
}

fn trusted_systemctl() -> Result<std::path::PathBuf, String> {
    SystemCommand::Systemctl
        .path()
        .ok_or_else(|| "could not run systemctl: trusted systemctl executable not found".to_owned())
}

fn remove_dropin_if_systemctl_present(
    dropin: &Path,
    dropin_dir: &Path,
    systemctl: Result<std::path::PathBuf, String>,
) -> Result<(), String> {
    systemctl?;
    match std::fs::remove_file(dropin) {
        Ok(()) => {}
        // A previous attempt may have removed the file but failed to
        // apply that change. An explicit retry must reconcile it too.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("could not remove {}: {e}", dropin.display())),
    }
    let _ = std::fs::remove_dir(dropin_dir); // only if now empty
    Ok(())
}

fn restart_daemon() -> Result<DebugDaemonState, String> {
    let systemctl = trusted_systemctl()?;
    for args in [
        &["daemon-reload"][..],
        &["try-restart", "irlumed.service"][..],
    ] {
        let status = Command::new(&systemctl)
            .args(args)
            .status()
            .map_err(|error| format!("could not run systemctl {}: {error}", args.join(" ")))?;
        if !status.success() {
            return Err(format!("systemctl {} failed ({status})", args.join(" ")));
        }
    }
    let output = Command::new(&systemctl)
        .args([
            "show",
            "--property=ActiveState",
            "--value",
            "irlumed.service",
        ])
        .output()
        .map_err(|error| format!("could not inspect irlumed.service: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "systemctl show irlumed.service failed ({})",
            output.status
        ));
    }
    let state = std::str::from_utf8(&output.stdout)
        .map_err(|_| "systemctl returned invalid service state".to_owned())?;
    match state.trim() {
        "active" | "activating" | "reloading" => Ok(DebugDaemonState::Active),
        "inactive" => Ok(DebugDaemonState::Inactive),
        _ => Err("irlumed.service is not active or inactive; runtime state is unconfirmed".into()),
    }
}

#[cfg(test)]
mod tests {

    /// The drop-in is on, off, or unknown when its directory cannot be read
    /// (root reads it anyway).
    #[test]
    fn the_debug_drop_in_is_unknown_where_its_directory_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("irlume-debug-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dropin = dir.join("50-irlume-debug.conf");
        assert_eq!(debug_state_at(&dropin), Some(false));
        std::fs::write(&dropin, "[Service]\n").unwrap();
        assert_eq!(debug_state_at(&dropin), Some(true));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable = std::fs::symlink_metadata(&dropin).is_ok();
        let state = debug_state_at(&dropin);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(state, if readable { Some(true) } else { None });
    }

    use super::*;

    fn opts(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// Every keyring provider's own journal lines match the unified filter:
    /// pam_gnome_keyring logs as `gkr-pam`, Plasma 6 uses `pam_kwallet6`, and
    /// oo7 has `pam_oo7` plus `oo7-daemon.service`.
    #[test]
    fn the_filter_matches_every_keyring_provider() {
        for (unit, ident, msg) in [
            (
                None,
                Some("gdm-password"),
                "gkr-pam: stashed password to try later in open session",
            ),
            (
                None,
                Some("gdm-password"),
                "pam_oo7(gdm-password:session): unlock failed",
            ),
            (
                Some("oo7-daemon.service"),
                Some("systemd"),
                "Started oo7 Secret Service",
            ),
            (
                None,
                Some("oo7-daemon"),
                "failed to unlock the login collection",
            ),
            (
                None,
                Some("plasmalogin"),
                "pam_kwallet5(plasmalogin:session): open_session called without kwallet5_key",
            ),
            (
                None,
                Some("sddm-helper"),
                "pam_kwallet6(sddm:auth): unlocked kdewallet",
            ),
            (None, Some("pam_kwallet6"), "kwallet6 unlocked cleanly"),
            (
                None,
                Some("pam_gnome_keyring"),
                "unlocked default login keyring",
            ),
            (
                None,
                Some("irlume-fprintd"),
                "fingerprint verification succeeded",
            ),
            (None, Some("irlumed"), "irlumed: UnsealKeyring: OK"),
        ] {
            assert!(
                is_relevant_journal_record(unit, unit, ident, msg),
                "unit={unit:?} ident={ident:?} msg={msg}"
            );
        }
    }

    #[test]
    fn default_view_uses_structured_json_this_boot_without_message_only_grep() {
        // No options -> structured JSON stream with `--all` for this boot, never message-only -g.
        let argv = build_view_argv(&[]).unwrap();
        assert_eq!(
            argv,
            vec![
                "journalctl",
                "--no-pager",
                "--all",
                "--output=json",
                &format!("--output-fields={JOURNAL_OUTPUT_FIELDS}"),
                "-b"
            ]
        );
        assert!(!argv.iter().any(|arg| arg == "-g"));
        assert!(build_follow_initial_argv().contains(&"--all".to_string()));
        assert!(build_follow_live_argv(Some("s=1;i=2")).contains(&"--all".to_string()));
        assert!(
            build_follow_live_argv(Some("s=1;i=2")).contains(&"--after-cursor=s=1;i=2".to_string())
        );
        assert!(build_follow_live_argv(None).contains(&"--lines=0".to_string()));
    }

    /// R2-VM-BACK-001: source-aware relevance accepts real irlume units and
    /// helpers even without `irlume` in the message body, and rejects
    /// unrelated `irlume-qa` / `irlumedemo` lookalikes.
    #[test]
    fn source_aware_journal_filter_covers_probes_a_through_f_and_helpers() {
        // Probe A: source-only warning (no "irlume" in MESSAGE).
        assert!(is_relevant_journal_record(
            None,
            None,
            Some("irlume-reconcile"),
            "T5A maintenance reminder"
        ));
        // Probe B: warning mentioning irlume from a known helper.
        assert!(is_relevant_journal_record(
            None,
            None,
            Some("irlume-retry-reset"),
            "T5B irlume maintenance reminder"
        ));
        // Probe C: info from helper mentioning failed/refused/timeout.
        assert!(is_relevant_journal_record(
            None,
            None,
            Some("irlume-lightdm-prepare"),
            "T5C failed refused timeout"
        ));
        // Probe D: error from helper with no keywords in message.
        assert!(is_relevant_journal_record(
            None,
            None,
            Some("irlume-fprintd"),
            "T5D routine status"
        ));
        // Helper without "irlume" in message body.
        assert!(is_relevant_journal_record(
            None,
            None,
            Some("irlume-gkr-unlock"),
            "credential delivered to session keyring"
        ));
        // Unit-based match even with generic syslog identifier.
        assert!(is_relevant_journal_record(
            None,
            Some("irlumed.service"),
            Some("systemd"),
            "Started service"
        ));
        assert!(is_relevant_journal_record(
            None,
            Some("oo7-daemon.service"),
            Some("systemd"),
            "Started Secret Service"
        ));
        // PAM and keyring lines via token-aware message matching.
        for msg in [
            "gkr-pam: stashed password to try later in open session",
            "pam_oo7(gdm-password:session): unlock failed",
            "oo7-daemon[1234]: failed to unlock the login collection",
            "pam_kwallet5(plasmalogin:session): open_session called without kwallet5_key",
            "pam_kwallet6(sddm:auth): unlocked kdewallet",
            "pam_irlume(sddm:auth): face verified",
            "pam_irlume_view(lightdm:session): detached private view",
            "irlume-fprintd: verified enrolled finger",
        ] {
            assert!(
                is_relevant_journal_record(None, None, Some("gdm-password"), msg),
                "{msg}"
            );
        }

        // Probe E: unrelated source mentioning username `irlume-qa`.
        assert!(!is_relevant_journal_record(
            None,
            None,
            Some("qa-unrelated"),
            "T5E user irlume-qa ran check"
        ));
        // Synthetic `irlume-qa` / `irlume-qa-check` identifiers must not bypass filtering.
        for fake in ["irlume-qa", "irlume-qa-check"] {
            assert!(
                !is_relevant_journal_record(None, None, Some(fake), "unrelated synthetic line"),
                "synthetic identifier {fake} must be rejected"
            );
            assert!(
                !is_relevant_unit(&format!("{fake}.service")),
                "synthetic unit {fake}.service must be rejected"
            );
        }
        // Probe F: unrelated source mentioning `irlumedemo`.
        assert!(!is_relevant_journal_record(
            None,
            None,
            Some("qa-unrelated"),
            "T5F service irlumedemo restarted"
        ));
        // Ordinary runuser session mentioning user `irlume-qa`.
        assert!(!is_relevant_journal_record(
            None,
            None,
            Some("runuser"),
            "pam_unix(runuser:session): session opened for user irlume-qa(uid=1001)"
        ));

        // JSON formatting preserves priority label and handles byte-array MESSAGE.
        let line_a = format_relevant_journal_json_line(
            r#"{"__REALTIME_TIMESTAMP":"1700000000000000","_HOSTNAME":"box","SYSLOG_IDENTIFIER":"irlume-reconcile","_PID":"42","PRIORITY":"4","MESSAGE":"T5A maintenance reminder"}"#,
        )
        .expect("probe A must pass");
        assert!(
            line_a.contains("irlume-reconcile[42] [WARN]: T5A maintenance reminder"),
            "{line_a}"
        );
        let line_bytes = format_relevant_journal_json_line(
            r#"{"__REALTIME_TIMESTAMP":"1700000000000000","_HOSTNAME":"box","SYSLOG_IDENTIFIER":"irlume-gkr-unlock","PRIORITY":"6","MESSAGE":[111,107]}"#,
        )
        .expect("byte-array MESSAGE must decode");
        assert!(line_bytes.contains("[INFO]: ok"), "{line_bytes}");
        assert!(format_relevant_journal_json_line(
            r#"{"SYSLOG_IDENTIFIER":"qa-unrelated","PRIORITY":"4","MESSAGE":"T5F irlumedemo"}"#
        )
        .is_none());
    }

    #[test]
    fn follow_replaces_the_boot_filter_with_f() {
        // -f / --follow both set follow, which suppresses -b and appends -f.
        for flag in ["-f", "--follow"] {
            let argv = build_view_argv(&opts(&[flag])).unwrap();
            assert_eq!(argv.last().unwrap(), "-f");
            assert!(!argv.contains(&"-b".to_string()));
        }
    }

    #[test]
    fn since_passes_its_value_through_and_drops_the_boot_filter() {
        let argv = build_view_argv(&opts(&["--since", "10 min ago"])).unwrap();
        // --since <value> present, in order, and no default -b when a window is given.
        let pos = argv.iter().position(|a| a == "--since").unwrap();
        assert_eq!(argv[pos + 1], "10 min ago");
        assert!(!argv.contains(&"-b".to_string()));
        assert!(!argv.contains(&"-f".to_string()));
    }

    #[test]
    fn since_without_a_value_is_an_error() {
        let err = build_view_argv(&opts(&["--since"])).unwrap_err();
        assert!(err.contains("--since needs a value"), "{err}");
    }

    #[test]
    fn an_unknown_option_names_itself_in_the_error() {
        let err = build_view_argv(&opts(&["--bogus"])).unwrap_err();
        assert!(err.contains("unknown option '--bogus'"), "{err}");
    }

    #[test]
    fn follow_and_since_compose() {
        // Both given: an already-valid --since value passes through untouched
        // AND -f is appended, still no -b.
        let argv = build_view_argv(&opts(&["--since", "10 min ago", "-f"])).unwrap();
        assert!(argv.windows(2).any(|w| w == ["--since", "10 min ago"]));
        assert_eq!(argv.last().unwrap(), "-f");
        assert!(!argv.contains(&"-b".to_string()));
    }

    // ---- #561: normalize the common relative --since forms ----

    /// Bare relative forms a user actually types become the systemd-accepted
    /// "<n> <unit> ago" shape; abbreviations expand to units journalctl
    /// documents.
    #[test]
    fn since_normalizes_bare_relative_forms() {
        assert_eq!(normalize_since("2 min"), "2 min ago");
        assert_eq!(normalize_since("5m"), "5 min ago");
        assert_eq!(normalize_since("90s"), "90 sec ago");
        assert_eq!(normalize_since("2min"), "2 min ago");
        assert_eq!(normalize_since("1h"), "1 hr ago");
        assert_eq!(normalize_since("3 hours"), "3 hours ago");
        assert_eq!(normalize_since("2 days"), "2 days ago");
        assert_eq!(normalize_since("  10  min  "), "10 min ago");
    }

    /// Anything journalctl already accepts passes through byte-for-byte:
    /// "... ago" forms, negative offsets, absolute timestamps, and words like
    /// yesterday; also multi-term values and garbage, which stay journalctl's
    /// to judge (with our failure hint behind them).
    #[test]
    fn since_passes_through_already_valid_forms() {
        for untouched in [
            "10 min ago",
            "-90s",
            "-2min",
            "2026-08-27 12:00",
            "yesterday",
            "now",
            "2 min 30 sec",
            "in 5 minutes",
            "",
        ] {
            assert_eq!(
                normalize_since(untouched),
                untouched,
                "value: {untouched:?}"
            );
        }
    }

    #[test]
    fn build_view_argv_feeds_the_normalized_value_to_journalctl() {
        let argv = build_view_argv(&opts(&["--since", "5m"])).unwrap();
        assert!(argv.windows(2).any(|w| w == ["--since", "5 min ago"]));
    }

    /// The failure hint exists exactly when a --since window was given, and
    /// it names the value journalctl actually saw (the normalized one).
    #[test]
    fn the_failure_hint_gates_on_a_since_window_and_names_its_value() {
        let with_since = ["journalctl", "--no-pager", "--since", "5 min ago"]
            .map(String::from)
            .to_vec();
        let hint = failure_hint(&with_since).expect("a window was given");
        assert!(hint.contains("'5 min ago'"), "names the value: {hint}");
        let without_since = [
            "journalctl".to_string(),
            "--no-pager".to_string(),
            "-b".to_string(),
        ];
        assert!(
            failure_hint(&without_since).is_none(),
            "no window, no hint: the failure is journalctl's own story"
        );
    }

    /// When journalctl exits non-zero with a --since window, the hint is
    /// phrased conditionally, names the accepted syntax, and carries the exact
    /// retry command (#561 acceptance).
    #[test]
    fn the_failure_hint_names_accepted_syntax_and_the_retry_command() {
        let hint = since_hint("nonsense value");
        assert!(
            hint.contains("if "),
            "must be phrased conditionally when cause is unknown: {hint}"
        );
        assert!(
            !hint.contains("journalctl rejected"),
            "must not claim timestamp rejection for unrelated failures: {hint}"
        );
        assert!(
            hint.contains("Accepted"),
            "must say what is accepted: {hint}"
        );
        assert!(
            hint.contains("irlume logs --since"),
            "must carry the exact retry command: {hint}"
        );
        let with_value = since_hint("2 fortnights");
        assert!(
            with_value.contains("'2 fortnights'"),
            "must name the window value: {with_value}"
        );
    }

    // ---- #562: the restart is announced before it happens ----

    /// The notice names the restart, the wait, and the serving line that ends
    /// it, so the restart is never a surprise mid-test.
    #[test]
    fn the_restart_notice_names_what_and_how_long() {
        let notice = restart_notice();
        assert!(notice.contains("restarting irlumed"), "{notice}");
        assert!(
            notice.contains("serving on /run/irlume.sock"),
            "the wait's end condition is named: {notice}"
        );
    }

    /// The serving wait stops on the probe's first serving answer...
    #[test]
    fn wait_for_serving_returns_once_the_probe_answers() {
        let mut calls = 0;
        let served = wait_for_serving_with(
            || {
                calls += 1;
                true
            },
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        );
        assert!(served);
        assert_eq!(calls, 1, "the first serving answer stops the wait");
    }

    /// ...and gives up at the deadline when nothing ever answers.
    #[test]
    fn wait_for_serving_times_out_when_nothing_answers() {
        let gave_up = wait_for_serving_with(|| false, std::time::Instant::now());
        assert!(!gave_up);
    }

    #[test]
    fn restart_failure_never_checks_readiness() {
        let result = restart_daemon_and_wait_with(
            || Err("restart refused".into()),
            || panic!("a failed restart must not be replaced by a successful Ping"),
        );
        assert_eq!(result.unwrap_err(), "restart refused");
    }

    #[test]
    fn serving_timeout_is_an_application_failure() {
        let result = restart_daemon_and_wait_with(|| Ok(DebugDaemonState::Active), || false);
        assert!(result
            .unwrap_err()
            .contains("did not confirm serving within 45s"));
    }

    #[test]
    fn successful_restart_is_checked_before_readiness() {
        let restarted = std::cell::Cell::new(false);
        let result = restart_daemon_and_wait_with(
            || {
                restarted.set(true);
                Ok(DebugDaemonState::Active)
            },
            || {
                assert!(restarted.get());
                true
            },
        );
        assert!(result.is_ok());
    }

    #[test]
    fn inactive_daemon_does_not_trigger_socket_activation() {
        let result = restart_daemon_and_wait_with(
            || Ok(DebugDaemonState::Inactive),
            || panic!("an inactive service must not be pinged"),
        );
        assert_eq!(result.unwrap(), DebugDaemonState::Inactive);
    }

    /// The acceptance IS the order: the notice prints before the restart
    /// fires, and both toggle paths go through the announcing wrapper. Pinned
    /// against the source (the daemon's startup-glue idiom) because the order
    /// lives in glue no behavioral test can drive without systemd.
    #[test]
    fn the_notice_precedes_the_restart_and_both_toggles_use_it() {
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/logs.rs"),
        )
        .expect("read own source");
        let production = &src[..src.find("\nmod tests").expect("tests module exists")];
        let flat = production.split_whitespace().collect::<Vec<_>>().join(" ");
        let region_start = flat
            .find("fn restart_daemon_and_wait_with(")
            .expect("wrapper exists");
        let region = &flat[region_start..];
        let notice_at = region
            .find("println!(\"{}\", restart_notice());")
            .expect("notice printed");
        let restart_at = region.find("restart()?;").expect("restart called");
        assert!(
            notice_at < restart_at,
            "the notice must print before the restart fires"
        );
        assert_eq!(
            flat.matches("match restart_daemon_and_wait()").count(),
            2,
            "exactly the two toggle paths (on and off) use the announcing wrapper"
        );
        assert!(flat.contains("restart_daemon_and_wait_with(restart_daemon, wait_for_serving)"));
    }

    #[test]
    fn debug_off_preserves_dropin_when_trusted_systemctl_is_missing() {
        let dir =
            std::env::temp_dir().join(format!("irlume-debug-off-preflight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dropin = dir.join("50-irlume-debug.conf");
        std::fs::write(&dropin, "[Service]\nEnvironment=IRLUME_LOG=debug\n").unwrap();

        let err = remove_dropin_if_systemctl_present(
            &dropin,
            &dir,
            Err("could not run systemctl: trusted systemctl executable not found".into()),
        )
        .expect_err("missing trusted systemctl must abort before deleting drop-in");
        assert!(err.contains("systemctl"), "{err}");
        assert!(
            dropin.exists(),
            "drop-in must remain intact when trusted systemctl is absent"
        );

        remove_dropin_if_systemctl_present(
            &dropin,
            &dir,
            Ok(std::path::PathBuf::from("/usr/bin/systemctl")),
        )
        .expect("present trusted systemctl permits drop-in removal");
        assert!(!dropin.exists());
        assert!(!dir.exists(), "now-empty drop-in directory is pruned");

        // Idempotent retry when the drop-in is already absent.
        remove_dropin_if_systemctl_present(
            &dropin,
            &dir,
            Ok(std::path::PathBuf::from("/usr/bin/systemctl")),
        )
        .expect("already-absent drop-in remains idempotent");
    }

    #[test]
    fn parse_debug_action_rejects_extra_or_contradictory_arguments() {
        assert_eq!(parse_debug_action(&[]), Ok(DebugAction::Status));
        assert_eq!(
            parse_debug_action(&opts(&["status"])),
            Ok(DebugAction::Status)
        );
        assert_eq!(parse_debug_action(&opts(&["on"])), Ok(DebugAction::On));
        assert_eq!(parse_debug_action(&opts(&["off"])), Ok(DebugAction::Off));

        for bad in [
            &["status", "off"][..],
            &["on", "off"][..],
            &["off", "--extra"][..],
            &["status", "--bogus"][..],
            &["--bogus"][..],
        ] {
            assert!(
                parse_debug_action(&opts(bad)).is_err(),
                "expected usage error for {bad:?}"
            );
        }
    }

    #[test]
    fn debug_status_and_doctor_separate_dropin_from_running_daemon_state() {
        use crate::doctor_report::State;

        // Absent drop-in + active daemon (failed restart or alternate override):
        // never claims "off", warns in doctor and status, and keeps historic-journal disclaimer.
        let (state, detail) = assess_debug_tracing(Some(false), DaemonDebugObservation::Active);
        assert_eq!(state, State::Warn);
        let detail = detail.expect("warn detail");
        assert!(detail.contains("managed drop-in is absent"), "{detail}");
        assert!(
            detail.contains("still has debug tracing active"),
            "{detail}"
        );
        let (lines, code) = format_debug_status(Some(false), DaemonDebugObservation::Active);
        assert_eq!(code, ExitCode::SUCCESS);
        let rendered = lines.join("\n");
        assert!(
            rendered.contains("ON (running daemon active; managed drop-in absent)"),
            "{rendered}"
        );
        assert!(rendered.contains("managed drop-in"), "{rendered}");
        assert!(
            rendered.contains("running daemon effective state: active"),
            "{rendered}"
        );
        assert!(
            rendered.contains("does not certify what earlier journal entries contain"),
            "{rendered}"
        );
        assert!(
            status_debug_tracing_line(Some(false), DaemonDebugObservation::Active)
                .expect("status warns")
                .contains("running daemon active")
        );

        // Present drop-in + inactive running daemon: still warns because reboot/restart enables it.
        let (state, detail) = assess_debug_tracing(Some(true), DaemonDebugObservation::Inactive);
        assert_eq!(state, State::Warn);
        assert!(detail.unwrap().contains("next daemon start"));
        let (lines, _) = format_debug_status(Some(true), DaemonDebugObservation::Inactive);
        assert!(
            lines[0].contains("ON (drop-in present); running daemon currently inactive"),
            "{}",
            lines[0]
        );

        // Absent drop-in + older daemon / access denied / unobserved: never Pass or plain "off".
        for obs in [
            DaemonDebugObservation::OlderDaemon,
            DaemonDebugObservation::AccessDenied,
            DaemonDebugObservation::Unobserved,
        ] {
            let (state, detail) = assess_debug_tracing(Some(false), obs);
            assert_eq!(state, State::Unknown, "{obs:?}");
            assert!(detail.is_some(), "{obs:?}");
            let (lines, _) = format_debug_status(Some(false), obs);
            assert!(lines[0].contains("unknown"), "{obs:?}: {}", lines[0]);
            assert!(!lines[0].contains(": off"), "{obs:?}: {}", lines[0]);
            assert!(
                status_debug_tracing_line(Some(false), obs)
                    .expect("status warns on unconfirmed runtime")
                    .contains("unknown"),
                "{obs:?}"
            );
        }

        // Absent drop-in + confirmed inactive or stopped daemon: Pass and silent in status.
        for obs in [
            DaemonDebugObservation::Inactive,
            DaemonDebugObservation::NotRunning,
        ] {
            assert_eq!(assess_debug_tracing(Some(false), obs), (State::Pass, None));
            assert_eq!(status_debug_tracing_line(Some(false), obs), None);
            let (lines, code) = format_debug_status(Some(false), obs);
            assert_eq!(code, ExitCode::SUCCESS);
            assert!(lines[0].contains(": off ("), "{obs:?}: {}", lines[0]);
        }

        // Unreadable drop-in + active daemon: Warn (do not downgrade active daemon to Unknown).
        let (state, _) = assess_debug_tracing(None, DaemonDebugObservation::Active);
        assert_eq!(state, State::Warn);
        let (_, code) = format_debug_status(None, DaemonDebugObservation::Inactive);
        assert_eq!(code, ExitCode::FAILURE);

        // Health response classification covers Some(true), Some(false), None (older), EACCES, absent.
        let health = |debug_logging_active| {
            Ok(irlume_common::Response::Health {
                tier: "none".into(),
                rgb_dev: None,
                ir_dev: None,
                mesh: false,
                adapter: false,
                rgb_pad: None,
                ir_pad: None,
                version: "0.22.0".into(),
                apparmor: None,
                split_trust: None,
                model_cache: None,
                capture_blocked: None,
                debug_logging_active,
            })
        };
        assert_eq!(
            classify_daemon_debug(&health(Some(true))),
            DaemonDebugObservation::Active
        );
        assert_eq!(
            classify_daemon_debug(&health(Some(false))),
            DaemonDebugObservation::Inactive
        );
        assert_eq!(
            classify_daemon_debug(&health(None)),
            DaemonDebugObservation::OlderDaemon
        );
        assert_eq!(
            classify_daemon_debug(&Err(std::io::ErrorKind::PermissionDenied.into())),
            DaemonDebugObservation::AccessDenied
        );
        assert_eq!(
            classify_daemon_debug(&Err(std::io::ErrorKind::NotFound.into())),
            DaemonDebugObservation::NotRunning
        );
        assert_eq!(
            classify_daemon_debug(&Err(std::io::ErrorKind::ConnectionRefused.into())),
            DaemonDebugObservation::NotRunning
        );
        assert_eq!(
            classify_daemon_debug(&Err(std::io::ErrorKind::ConnectionReset.into())),
            DaemonDebugObservation::Unobserved
        );
        assert_eq!(
            classify_daemon_debug(&Err(std::io::ErrorKind::TimedOut.into())),
            DaemonDebugObservation::Unobserved
        );
    }

    #[test]
    fn journal_filtering_handles_multibyte_utf8_oversized_malformed_and_ansi_escapes() {
        // Multi-byte UTF-8 straddling byte index 7 must never panic.
        for bad in ["éééé", "aaaa🎉", "irluméé", "aaaa🎉.service", "ééééééé"] {
            assert!(!is_relevant_unit(bad), "unit={bad}");
            assert!(!is_relevant_identifier(bad), "ident={bad}");
            assert!(
                !is_relevant_journal_record(Some(bad), Some(bad), Some(bad), "hello"),
                "record={bad}"
            );
        }

        // ANSI CSI, OSC, C1 CSI, and control bytes are sanitized across host, ident, pid, and message.
        let escape_line = serde_json::json!({
            "__REALTIME_TIMESTAMP": "1735560000000000",
            "UNIT": "irlumed.service",
            "_HOSTNAME": "host\x1b[31mred\x1b[0m",
            "SYSLOG_IDENTIFIER": "irlumed\x1b]0;evil\x07",
            "_PID": "42\x07\x1b[2J",
            "PRIORITY": "4",
            "MESSAGE": [
                0x1b, b'[', b'3', b'1', b'm', b'w', b'a', b'r', b'n',
                0x1b, b'[', b'0', b'm', b' ', 0xc2, 0x9b, b'3', b'2', b'm',
                b'o', b'k', 0x00, b'\n', b'x'
            ]
        })
        .to_string();
        let formatted = format_relevant_journal_json_line(&escape_line).expect("relevant record");
        assert!(
            !formatted.contains('\x1b')
                && !formatted.contains('\x07')
                && !formatted.contains('\x00')
                && !formatted.contains('\u{009b}')
                && !formatted.contains('\n'),
            "sanitized line must not contain control characters or ANSI escapes: {formatted:?}"
        );
        assert!(
            formatted.contains("hostred irlumed[42] [WARN]: warn ok x"),
            "{formatted}"
        );

        // Bounded streaming skips oversized lines, invalid UTF-8, and malformed JSON
        // without aborting subsequent valid records.
        let valid_first = serde_json::json!({
            "UNIT": "irlumed.service",
            "SYSLOG_IDENTIFIER": "irlumed",
            "MESSAGE": "first ok"
        })
        .to_string();
        let huge = format!(
            "{{\"UNIT\":\"irlumed.service\",\"MESSAGE\":\"{}\"}}",
            "A".repeat(4096)
        );
        let valid_last = serde_json::json!({
            "UNIT": "irlumed.service",
            "SYSLOG_IDENTIFIER": "irlumed",
            "MESSAGE": "last ok"
        })
        .to_string();
        let mut raw = Vec::new();
        raw.extend_from_slice(valid_first.as_bytes());
        raw.push(b'\n');
        raw.extend_from_slice(huge.as_bytes());
        raw.push(b'\n');
        raw.extend_from_slice(b"\xff\xfeinvalid-utf8\n");
        raw.extend_from_slice(b"{not-valid-json\n");
        raw.extend_from_slice(valid_last.as_bytes());
        raw.push(b'\n');

        let mut reader = std::io::BufReader::new(raw.as_slice());
        let mut out = Vec::new();
        let stop = stream_relevant_journal_lines(&mut reader, &mut out, 512);
        assert_eq!(stop, StreamStop::Eof);
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("first ok"), "{rendered}");
        assert!(rendered.contains("last ok"), "{rendered}");
        assert!(!rendered.contains("AAAA"), "{rendered}");

        // Messages > 4 KiB (emitted because `--all` is passed) are preserved
        // within the 256 KiB line cap without dropping to null.
        let over_4k = "M".repeat(6 * 1024);
        let long_record = serde_json::json!({
            "UNIT": "irlumed.service",
            "SYSLOG_IDENTIFIER": "irlumed",
            "MESSAGE": over_4k
        })
        .to_string();
        let formatted_long = format_relevant_journal_json_line(&long_record).expect("long record");
        assert!(formatted_long.contains(&over_4k));
    }

    #[test]
    fn follow_initial_scan_retains_relevant_history_past_unrelated_tail_lines() {
        // Reverse-ordered stream (`journalctl -b -r`): 15 unrelated lines
        // arrived after 2 relevant auth lines. Initial follow context must
        // skip the 15 unrelated lines, return the 2 auth lines in chronological
        // order, and hand off the newest entry's cursor for `--after-cursor=`.
        let mut raw = Vec::new();
        for i in (1..=15).rev() {
            let line = serde_json::json!({
                "__CURSOR": format!("s=boot;i={}", 100 + i),
                "__REALTIME_TIMESTAMP": format!("{}", 1735560000000000u64 + i * 1_000_000),
                "_HOSTNAME": "host",
                "SYSLOG_IDENTIFIER": "unrelated-daemon",
                "MESSAGE": format!("unrelated event {i}")
            })
            .to_string();
            raw.extend_from_slice(line.as_bytes());
            raw.push(b'\n');
        }
        for (seq, msg) in [(2, "second auth failure"), (1, "first auth failure")] {
            let line = serde_json::json!({
                "__CURSOR": format!("s=boot;i={seq}"),
                "__REALTIME_TIMESTAMP": format!("{}", 1735559000000000u64 + seq * 1_000_000),
                "_HOSTNAME": "host",
                "UNIT": "irlumed.service",
                "SYSLOG_IDENTIFIER": "irlumed",
                "MESSAGE": msg
            })
            .to_string();
            raw.extend_from_slice(line.as_bytes());
            raw.push(b'\n');
        }

        let mut reader = std::io::BufReader::new(raw.as_slice());
        let res = collect_initial_follow_matches(&mut reader, MAX_JOURNAL_LINE_BYTES, 10, 50_000);
        assert!(!res.read_error);
        assert_eq!(res.newest_cursor.as_deref(), Some("s=boot;i=115"));
        assert_eq!(res.matches_chrono.len(), 2, "{:?}", res.matches_chrono);
        assert!(res.matches_chrono[0].contains("first auth failure"));
        assert!(res.matches_chrono[1].contains("second auth failure"));

        // Match cap stops early and preserves chronological order.
        let mut reader_cap = std::io::BufReader::new(raw.as_slice());
        let capped =
            collect_initial_follow_matches(&mut reader_cap, MAX_JOURNAL_LINE_BYTES, 1, 50_000);
        assert!(capped.stopped_early);
        assert_eq!(capped.matches_chrono.len(), 1);
        assert!(capped.matches_chrono[0].contains("second auth failure"));
    }
}
