// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! In-TUI scrollable, filterable live authentication log drawer (`LogsDrawer`).
//!
//! Elevates Diagnostics `[w]` off-thread by streaming `journalctl` into a
//! bounded 500-line ring buffer with guaranteed child-process kill + reap on
//! close or drop. Supports `All` / `ERR` / `WARN` / `INFO` level pills, `/`
//! inline text filtering via [`TextInput`], `Space` pause/follow, `[y]` gated
//! OSC 52 copy of the selected line, and a graceful confirmed `sudo` handoff
//! ONLY if `journalctl` reports permission denied.

use super::super::*;
use super::{render_sheet_frame, sheet_bounds};
use ratatui::widgets::{Scrollbar, ScrollbarOrientation, ScrollbarState};
use std::cell::Cell;
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

pub(in crate::tui) const MAX_LOG_LINES: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum LogLevel {
    Err,
    Warn,
    Info,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum LogLevelFilter {
    All,
    Err,
    Warn,
    Info,
}

impl LogLevelFilter {
    pub(in crate::tui) const ALL: [Self; 4] = [Self::All, Self::Err, Self::Warn, Self::Info];

    pub(in crate::tui) const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Err => "ERR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
        }
    }

    pub(in crate::tui) const fn next(self) -> Self {
        match self {
            Self::All => Self::Err,
            Self::Err => Self::Warn,
            Self::Warn => Self::Info,
            Self::Info => Self::All,
        }
    }

    pub(in crate::tui) const fn matches(self, level: LogLevel) -> bool {
        match self {
            Self::All => true,
            Self::Err => matches!(level, LogLevel::Err),
            Self::Warn => matches!(level, LogLevel::Warn),
            Self::Info => matches!(level, LogLevel::Info),
        }
    }
}

/// Maximum byte length retained per streamed journal line before draining
/// the remainder up to `\n` so a pathological single line cannot OOM the TUI.
pub(in crate::tui) const MAX_LOG_LINE_BYTES: usize = 4096;

/// Maximum raw JSON object byte length read from `journalctl -o json` before
/// draining the remainder of the line, large enough for full structured systemd
/// metadata and multi-kilobyte `MESSAGE` payloads while bounding memory strictly.
pub(in crate::tui) const MAX_RAW_JSON_BYTES: usize = 65536;

/// Journal stream source selected inside [`LogsDrawer`] (`R2-DIAG-BUG-023` / `R2-VM-BACK-001`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::tui) enum LogSource {
    /// General auth view: source-selected irlume systemd units plus known
    /// irlume/PAM/keyring syslog identifiers (with no `-g` message prefilter).
    #[default]
    Auth,
    /// Local helper view: selected strictly by local helper syslog identifiers
    /// (`irlume-gkr-unlock`, `irlume-kwallet-init`, `irlume-password-verify`,
    /// `irlume-fprintd`, `pam_irlume`, `pam_irlume_view`, keyring helpers)
    /// without any `-g` message prefilter.
    Helpers,
}

impl LogSource {
    pub(in crate::tui) const fn label(self) -> &'static str {
        match self {
            Self::Auth => "Auth",
            Self::Helpers => "Helpers",
        }
    }

    pub(in crate::tui) const fn toggle(self) -> Self {
        match self {
            Self::Auth => Self::Helpers,
            Self::Helpers => Self::Auth,
        }
    }
}

/// Initial history target applied *after* source-aware relevance filtering so
/// unrelated host traffic (such as 200 non-irlume `sudo` lines) never hides
/// earlier `pam_irlume` or helper failures.
pub(in crate::tui) const INITIAL_HISTORY_MATCHES: usize = 200;

/// Upper bound on raw journal lines scanned in reverse to collect initial
/// history so busy hosts stay fast and bounded.
pub(in crate::tui) const INITIAL_HISTORY_SCAN_CAP: usize = 10_000;

const MAX_CURSOR_BYTES: usize = 1024;

/// Append `SYSLOG_IDENTIFIER=` matches for every PAM caller service in
/// `irlume_common::pam_service::SERVICES` plus host helper binaries whose
/// syslog identifier differs from the PAM service name.
fn append_pam_caller_identifiers(args: &mut Vec<String>) {
    for ident in [
        "polkit-agent-helper-1",
        "sddm-helper",
        "kscreenlocker_greet",
        "gdm-session-worker",
        "cockpit-session",
    ] {
        let entry = format!("SYSLOG_IDENTIFIER={ident}");
        if !args.contains(&entry) {
            args.push(entry);
        }
    }
    for &(service, _) in irlume_common::pam_service::SERVICES {
        let entry = format!("SYSLOG_IDENTIFIER={service}");
        if !args.contains(&entry) {
            args.push(entry);
        }
    }
}

fn append_source_filters(args: &mut Vec<String>, source: LogSource) {
    match source {
        LogSource::Auth => {
            args.extend(
                [
                    "_SYSTEMD_UNIT=irlumed.service",
                    "_SYSTEMD_UNIT=irlume-reconcile.service",
                    "_SYSTEMD_UNIT=irlume-retry-reset.service",
                    "_SYSTEMD_UNIT=irlume-lightdm-prepare.service",
                    "_SYSTEMD_UNIT=irlume-lightdm-refresh.service",
                    "+",
                    "UNIT=irlumed.service",
                    "UNIT=irlumed.socket",
                    "UNIT=irlume-reconcile.service",
                    "UNIT=irlume-reconcile.timer",
                    "UNIT=irlume-reconcile.path",
                    "UNIT=irlume-retry-reset.service",
                    "UNIT=irlume-lightdm-prepare.service",
                    "UNIT=irlume-lightdm-refresh.service",
                    "UNIT=irlume-lightdm-refresh.path",
                    "UNIT=irlume-lightdm-refresh.timer",
                    "+",
                    "SYSLOG_IDENTIFIER=irlumed",
                    "SYSLOG_IDENTIFIER=irlume",
                    "SYSLOG_IDENTIFIER=pam_irlume",
                    "SYSLOG_IDENTIFIER=pam_irlume_view",
                    "SYSLOG_IDENTIFIER=irlume-gkr-unlock",
                    "SYSLOG_IDENTIFIER=irlume-kwallet-init",
                    "SYSLOG_IDENTIFIER=irlume-password-verify",
                    "SYSLOG_IDENTIFIER=irlume-fprintd",
                    "SYSLOG_IDENTIFIER=gkr-pam",
                    "SYSLOG_IDENTIFIER=pam_gnome_keyring",
                    "SYSLOG_IDENTIFIER=pam_kwallet5",
                    "SYSLOG_IDENTIFIER=pam_kwallet",
                    "SYSLOG_IDENTIFIER=pam_oo7",
                    "SYSLOG_IDENTIFIER=oo7-daemon",
                ]
                .into_iter()
                .map(String::from),
            );
            append_pam_caller_identifiers(args);
        }
        LogSource::Helpers => {
            args.extend(
                [
                    "SYSLOG_IDENTIFIER=irlume-gkr-unlock",
                    "SYSLOG_IDENTIFIER=irlume-kwallet-init",
                    "SYSLOG_IDENTIFIER=irlume-password-verify",
                    "SYSLOG_IDENTIFIER=irlume-fprintd",
                    "SYSLOG_IDENTIFIER=pam_irlume",
                    "SYSLOG_IDENTIFIER=pam_irlume_view",
                    "SYSLOG_IDENTIFIER=gkr-pam",
                    "SYSLOG_IDENTIFIER=pam_gnome_keyring",
                    "SYSLOG_IDENTIFIER=pam_kwallet5",
                    "SYSLOG_IDENTIFIER=pam_kwallet",
                    "SYSLOG_IDENTIFIER=pam_oo7",
                    "SYSLOG_IDENTIFIER=oo7-daemon",
                ]
                .into_iter()
                .map(String::from),
            );
            // Include PAM host callers (e.g. `gdm-password`, `lightdm`,
            // `sddm-helper`) so PAM-hosted helper/keyring hand-off failures are
            // captured upstream and retained by `message_mentions_local_helper_handoff`.
            append_pam_caller_identifiers(args);
        }
    }
}

/// Source-aware `journalctl` arguments for Phase 1 bounded reverse history scan
/// (`R2-VM-BACK-001` & `R2-DIAG-BUG-023`). Uses `--all` so systemd emits
/// `> 4096`-byte `MESSAGE` payloads instead of `null`, scans backward with a
/// bounded cap (`INITIAL_HISTORY_SCAN_CAP`) so the 200-entry history target is
/// applied *after* relevance filtering, and never uses `-g`.
pub(in crate::tui) fn journalctl_drawer_args_for(source: LogSource) -> Vec<String> {
    let mut args: Vec<String> = [
        "--no-pager",
        "--all",
        "-b",
        "-r",
        "-n",
        "10000",
        "-o",
        "json",
        "--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,UNIT,_PID",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    append_source_filters(&mut args, source);
    args
}

/// Source-aware `journalctl` arguments for Phase 2 live follow streaming after
/// the initial bounded reverse history scan, handing off cleanly via
/// `--after-cursor=` when Phase 1 observed any journal entry (even a
/// non-matching entry) or following from `-b --no-tail` when Phase 1 saw an
/// empty matching boot journal so >10 inter-phase entries are never truncated
/// by `journalctl -f`'s default 10-line tail.
pub(in crate::tui) fn journalctl_drawer_follow_args_for(
    source: LogSource,
    after_cursor: Option<&str>,
) -> Vec<String> {
    let mut args: Vec<String> = vec!["--no-pager".into(), "--all".into(), "-f".into()];
    match after_cursor {
        Some(cursor) => args.push(format!("--after-cursor={cursor}")),
        None => {
            args.push("-b".into());
            args.push("--no-tail".into());
        }
    }
    args.extend(
        [
            "-o",
            "json",
            "--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,UNIT,_PID",
        ]
        .into_iter()
        .map(String::from),
    );
    append_source_filters(&mut args, source);
    args
}

/// Default source-aware `journalctl` arguments for [`LogsDrawer`].
#[cfg(test)]
pub(in crate::tui) fn journalctl_drawer_args() -> Vec<String> {
    journalctl_drawer_args_for(LogSource::Auth)
}

/// Bounded queue capacity between the `journalctl` worker and the UI thread.
const LOG_CHANNEL_CAPACITY: usize = 512;

/// Strip Unicode BiDi override/isolate controls matching `text_input`.
fn strip_bidi_controls(text: &str) -> String {
    text.chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{061C}'
            )
        })
        .collect()
}

/// Read one `\n`-terminated line from `reader`, retaining at most `max_bytes`
/// and discarding any remaining bytes up to the next `\n` without allocating
/// unbounded memory.
pub(in crate::tui) fn read_bounded_line<R: std::io::BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    use std::io::Read as _;

    let mut buf = Vec::with_capacity(max_bytes.min(256));
    let n = reader
        .by_ref()
        .take((max_bytes.saturating_add(1)) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    let truncated = if buf.ends_with(b"\n") {
        buf.pop();
        if buf.ends_with(b"\r") {
            buf.pop();
        }
        false
    } else if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        // Drain remaining bytes of this oversized line until `\n` or EOF.
        loop {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                break;
            }
            if let Some(nl) = available.iter().position(|&b| b == b'\n') {
                reader.consume(nl + 1);
                break;
            }
            let len = available.len();
            reader.consume(len);
        }
        true
    } else {
        if buf.ends_with(b"\r") {
            buf.pop();
        }
        false
    };
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        text.push_str("… (truncated)");
    }
    Ok(Some(text))
}

/// Biometric key names whose values must never be stored, rendered, or copied
/// in the TUI (ADR-0030 §5; `crates/irlume-cli/AGENTS.md`). Ordered longest
/// prefix first so more specific keys match before shorter stems.
const BIOMETRIC_KEY_PREFIXES: &[&str] = &[
    "ir_center_edge_ratio_floor",
    "ir_center_edge_ratio",
    "center_edge_ratio",
    "vit_pad_threshold",
    "calibrated floor",
    "rgb_pad_p_fake",
    "calib_centroid",
    "ir_pad_p_fake",
    "liveness_score",
    "embedding_sim",
    "match_score",
    "fused_score",
    "score_floor",
    "ratio_floor",
    "center/edge",
    "best_score",
    "raw_score",
    "rgb_score",
    "pad_score",
    "pad_median",
    "spoof_prob",
    "similarity",
    "probability",
    "confidence",
    "ir_score",
    "min_score",
    "threshold",
    "distance",
    "centroid",
    "p_spoof",
    "rgb_pad",
    "ir_pad",
    "p_fake",
    "p_live",
    "p_real",
    "cosine",
    "cos_sim",
    "margin",
    "thresh",
    "score",
    "floor",
    "glint",
    "prob",
    "conf",
    "dist",
    "best",
    "live",
    "thr",
    "sim",
    "gap",
];

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_non_biometric_unit(rest: &str) -> bool {
    const UNITS: &[&str] = &[
        "ms", "us", "ns", "fps", "hz", "kib", "mib", "gib", "kb", "mb", "gb", "px", "s",
    ];
    for unit in UNITS {
        if let Some(after) = rest.strip_prefix(unit) {
            if after.as_bytes().first().is_none_or(|&b| !is_ident_byte(b)) {
                return true;
            }
        }
    }
    false
}

/// Match a numeric, range, or wrapped (`Some(...)` / `Score(...)`) biometric
/// measurement starting at the beginning of `lower`, returning its byte length.
fn biometric_value_len(lower: &str, require_decimal: bool) -> Option<usize> {
    let bytes = lower.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if !require_decimal && (lower.starts_with("some(") || lower.starts_with("score(")) {
        let open = lower.find('(')?;
        let close = lower[open + 1..].find(')')?;
        return Some(open + 1 + close + 1);
    }
    for special in ["nan", "+inf", "-inf", "inf"] {
        if let Some(after) = lower.strip_prefix(special) {
            if after.as_bytes().first().is_none_or(|&b| !is_ident_byte(b)) {
                return Some(special.len());
            }
        }
    }
    let mut pos = 0usize;
    if !require_decimal {
        if lower.starts_with(">=") || lower.starts_with("<=") {
            pos += 2;
        } else if bytes[0] == b'<' || bytes[0] == b'>' {
            pos += 1;
        }
    }
    if bytes.get(pos).is_some_and(|&b| b == b'+' || b == b'-') {
        pos += 1;
    }
    if !bytes.get(pos).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let mut saw_dot = false;
    while pos < bytes.len() {
        let b = bytes[pos];
        if b.is_ascii_digit() {
            pos += 1;
        } else if b == b'.' {
            if bytes.get(pos + 1) == Some(&b'.')
                && bytes.get(pos + 2).is_some_and(u8::is_ascii_digit)
            {
                // Range like `0.45..0.50`
                pos += 2;
            } else if bytes.get(pos + 1).is_some_and(u8::is_ascii_digit) {
                saw_dot = true;
                pos += 1;
            } else {
                break;
            }
        } else if (b == b'-' || b == b'+') && bytes.get(pos + 1).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        } else if b == b'e'
            && (bytes.get(pos + 1).is_some_and(u8::is_ascii_digit)
                || (bytes.get(pos + 1).is_some_and(|&c| c == b'+' || c == b'-')
                    && bytes.get(pos + 2).is_some_and(u8::is_ascii_digit)))
        {
            pos += 1;
            if bytes.get(pos).is_some_and(|&c| c == b'+' || c == b'-') {
                pos += 1;
            }
        } else if b == b'%' {
            pos += 1;
            break;
        } else {
            break;
        }
    }
    if require_decimal && !saw_dot {
        return None;
    }
    if bytes.get(pos).is_some_and(|&b| is_ident_byte(b)) {
        // Reject tokens like `5-frame` or `640x480` unless it is purely numeric.
        return None;
    }
    Some(pos)
}

/// Redact biometric match scores, similarity values, PAD spoof probabilities,
/// liveness ratios, and numeric thresholds before a journal line is stored,
/// displayed, filtered, or copied (ADR-0030 §5).
pub(in crate::tui) fn redact_biometric_measurements(input: &str) -> String {
    // `to_ascii_lowercase` preserves exact byte offsets and UTF-8 boundaries.
    let lower = input.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut just_redacted = false;

    while i < input.len() {
        let at_boundary = i == 0 || !is_ident_byte(bytes[i - 1]);

        if at_boundary {
            // 1. Named biometric keys (`score=0.842`, `p_spoof 0.042`,
            //    `best 0.812`, `thr 0.550`, `calib_centroid=Some(0.791)`,
            //    `live 1.18 vs floor 1.35`, `ir_pad_p_fake=Some(0.031)`, etc.).
            let mut matched_named = false;
            for key in BIOMETRIC_KEY_PREFIXES {
                if lower[i..].starts_with(key) {
                    let after_key = i + key.len();
                    let next = bytes.get(after_key).copied();
                    let (val_start, is_space_sep) = match next {
                        Some(b'=' | b':') => {
                            let mut p = after_key + 1;
                            while bytes.get(p).is_some_and(|&b| b == b' ' || b == b'\t') {
                                p += 1;
                            }
                            (Some(p), false)
                        }
                        Some(b' ' | b'\t') => {
                            let mut p = after_key;
                            while bytes.get(p).is_some_and(|&b| b == b' ' || b == b'\t') {
                                p += 1;
                            }
                            (Some(p), true)
                        }
                        _ => (None, false),
                    };
                    if let Some(vs) = val_start {
                        if let Some(vlen) = biometric_value_len(&lower[vs..], false) {
                            let after_val = lower[vs + vlen..].trim_start_matches([' ', '\t']);
                            if !is_space_sep || !is_non_biometric_unit(after_val) {
                                out.push_str(&input[i..vs]);
                                out.push_str("[redacted]");
                                i = vs + vlen;
                                just_redacted = true;
                                matched_named = true;
                                break;
                            }
                        }
                    }
                }
            }
            if matched_named {
                continue;
            }

            // 2. Positional match header values: `match(ir-fallback): 0.741 vs thr 0.620`,
            //    `match(ir-centroid): 0.790 vs thr 0.600`, `match(rgb): 0.812 >= thr 0.550`,
            //    `match(ir/dark centroid): 0.791 vs thr 0.610`.
            if lower[i..].starts_with("match(") {
                if let Some(rel_close) = lower[i + 6..].find("):") {
                    if rel_close <= 48 {
                        let mut vs = i + 6 + rel_close + 2;
                        while bytes.get(vs).is_some_and(|&b| b == b' ' || b == b'\t') {
                            vs += 1;
                        }
                        if let Some(vlen) = biometric_value_len(&lower[vs..], false) {
                            let after_val = lower[vs + vlen..].trim_start_matches([' ', '\t']);
                            if !is_non_biometric_unit(after_val) {
                                out.push_str(&input[i..vs]);
                                out.push_str("[redacted]");
                                i = vs + vlen;
                                just_redacted = true;
                                continue;
                            }
                        }
                    }
                }
            }

            // 3. Short probability key `p=0.912` / `p=Some(0.12)`.
            if lower[i..].starts_with("p=") {
                let vs = i + 2;
                if let Some(vlen) = biometric_value_len(&lower[vs..], false) {
                    out.push_str(&input[i..vs]);
                    out.push_str("[redacted]");
                    i = vs + vlen;
                    just_redacted = true;
                    continue;
                }
            }

            // 4. Inline sensor score pairs like `(rgb 0.871 bright 120 / ir 0.803 bright 140)`
            //    and `(ir-fallback, dim light; rgb 0.42<0.55)`.
            let sensor_key_len = if lower[i..].starts_with("rgb") {
                Some(3)
            } else if lower[i..].starts_with("ir") {
                Some(2)
            } else {
                None
            };
            if let Some(klen) = sensor_key_len {
                let after = i + klen;
                let mut vs = after;
                if bytes.get(vs).is_some_and(|&b| b == b'=' || b == b':') {
                    vs += 1;
                }
                if bytes.get(vs).is_some_and(|&b| b == b' ' || b == b'\t') || vs > after {
                    while bytes.get(vs).is_some_and(|&b| b == b' ' || b == b'\t') {
                        vs += 1;
                    }
                    if let Some(vlen) = biometric_value_len(&lower[vs..], true) {
                        let after_val = lower[vs + vlen..].trim_start_matches([' ', '\t']);
                        if !is_non_biometric_unit(after_val) {
                            out.push_str(&input[i..vs]);
                            out.push_str("[redacted]");
                            i = vs + vlen;
                            just_redacted = true;
                            continue;
                        }
                    }
                }
            }
        }

        // 5. Comparison threshold expressions (`median >= 0.55`, `ratio < 1.15`,
        //    and compact `rgb 0.42<0.55` immediately after a redacted score).
        let cmp_boundary = i == 0 || bytes[i - 1].is_ascii_whitespace() || just_redacted;
        if cmp_boundary {
            let op_len = if lower[i..].starts_with(">=") || lower[i..].starts_with("<=") {
                Some(2)
            } else if bytes[i] == b'>' || bytes[i] == b'<' {
                Some(1)
            } else {
                None
            };
            if let Some(olen) = op_len {
                let mut vs = i + olen;
                while bytes.get(vs).is_some_and(|&b| b == b' ' || b == b'\t') {
                    vs += 1;
                }
                if let Some(vlen) = biometric_value_len(&lower[vs..], false) {
                    let after_val = &lower[vs + vlen..];
                    let trimmed_after = after_val.trim_start_matches([' ', '\t']);
                    if !is_non_biometric_unit(trimmed_after) {
                        out.push_str(&input[i..vs]);
                        out.push_str("[redacted]");
                        i = vs + vlen;
                        just_redacted = true;
                        continue;
                    }
                }
            }
        }

        // Advance by one full UTF-8 character.
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
        just_redacted = false;
    }

    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::tui) struct LogEntry {
    pub text: String,
    pub level: LogLevel,
}

/// Known systemd unit names belonging to irlume services, sockets, and timers.
fn is_irlume_systemd_unit(unit: &str) -> bool {
    matches!(
        unit,
        "irlumed.service"
            | "irlumed.socket"
            | "irlume-reconcile.service"
            | "irlume-reconcile.timer"
            | "irlume-reconcile.path"
            | "irlume-retry-reset.service"
            | "irlume-lightdm-prepare.service"
            | "irlume-lightdm-refresh.service"
            | "irlume-lightdm-refresh.path"
            | "irlume-lightdm-refresh.timer"
    )
}

/// Known syslog identifiers belonging to irlume, its helpers, or keyring PAM
/// modules that participate in face-authentication login flows.
fn is_irlume_syslog_identifier(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "irlumed"
            | "irlume"
            | "pam_irlume"
            | "pam_irlume_view"
            | "irlume-gkr-unlock"
            | "irlume-kwallet-init"
            | "irlume-password-verify"
            | "irlume-fprintd"
            | "irlume-reconcile"
            | "irlume-retry-reset"
            | "irlume-pam-view"
            | "gkr-pam"
            | "oo7-daemon"
            | "pam_gnome_keyring"
            | "pam_oo7"
    ) || lower.starts_with("irlume-lightdm-")
        || lower.starts_with("pam_kwallet")
}

/// True when `ident` is a local PAM or keyring helper identifier (`R2-DIAG-BUG-023`).
pub(in crate::tui) fn is_local_helper_identifier(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "irlume-gkr-unlock"
            | "irlume-kwallet-init"
            | "irlume-password-verify"
            | "irlume-fprintd"
            | "pam_irlume"
            | "pam_irlume_view"
            | "gkr-pam"
            | "pam_gnome_keyring"
            | "pam_oo7"
            | "oo7-daemon"
    ) || lower.starts_with("pam_kwallet")
}

fn is_ident_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Token-aware substring search: requires non-identifier boundaries before
/// `token` (and after `token` for exact tokens, or allowing `-`/digits for
/// helper/module prefixes) so `irlumed` never matches `irlumedemo` and
/// `irlume-qa` never matches (`R2-VM-BACK-001`).
fn contains_component_token(haystack: &str, token: &str, allow_suffix_segment: bool) -> bool {
    let bytes = haystack.as_bytes();
    for (idx, _) in haystack.match_indices(token) {
        let before_ok = idx == 0 || !is_ident_word_char(bytes[idx - 1]);
        if !before_ok {
            continue;
        }
        let end = idx + token.len();
        let after_ok = if end >= bytes.len() {
            true
        } else if allow_suffix_segment {
            let next = bytes[end];
            !next.is_ascii_alphabetic() && next != b'_'
        } else {
            !is_ident_word_char(bytes[end])
        };
        if after_ok {
            return true;
        }
    }
    false
}

/// Tokens inside a journal `MESSAGE` that indicate an irlume / PAM / keyring
/// authentication event without matching unrelated identifiers or usernames
/// such as `irlumedemo` or `irlume-qa` (`R2-VM-BACK-001`).
fn message_mentions_irlume_component(message: &str) -> bool {
    const EXACT_TOKENS: [&str; 9] = [
        "irlumed",
        "pam_irlume",
        "pam_irlume_view",
        "irlume-reconcile",
        "irlume-retry-reset",
        "pam_gnome_keyring",
        "gkr-pam",
        "pam_oo7",
        "oo7-daemon",
    ];
    const PREFIX_TOKENS: [&str; 6] = [
        "irlume-lightdm",
        "irlume-gkr",
        "irlume-kwallet",
        "irlume-password",
        "irlume-fprintd",
        "pam_kwallet",
    ];
    let lower = message.to_ascii_lowercase();
    EXACT_TOKENS
        .iter()
        .any(|tok| contains_component_token(&lower, tok, false))
        || PREFIX_TOKENS
            .iter()
            .any(|tok| contains_component_token(&lower, tok, true))
}

/// Tokens inside a journal `MESSAGE` emitted under a PAM caller's
/// `SYSLOG_IDENTIFIER` (e.g. `gdm-password`, `lightdm`, `sddm-helper`) that
/// indicate a PAM or keyring helper hand-off event (`LogSource::Helpers`).
fn message_mentions_local_helper_handoff(message: &str) -> bool {
    const HELPER_EXACT: [&str; 6] = [
        "pam_irlume",
        "pam_irlume_view",
        "pam_gnome_keyring",
        "gkr-pam",
        "pam_oo7",
        "oo7-daemon",
    ];
    const HELPER_PREFIX: [&str; 5] = [
        "irlume-gkr",
        "irlume-kwallet",
        "irlume-password",
        "irlume-fprintd",
        "pam_kwallet",
    ];
    let lower = message.to_ascii_lowercase();
    HELPER_EXACT
        .iter()
        .any(|tok| contains_component_token(&lower, tok, false))
        || HELPER_PREFIX
            .iter()
            .any(|tok| contains_component_token(&lower, tok, true))
}

/// True when a structured systemd journal record belongs in the selected log
/// source rather than an unrelated session line mentioning a username.
pub(in crate::tui) fn is_relevant_journal_record_for(
    source: LogSource,
    systemd_unit: Option<&str>,
    target_unit: Option<&str>,
    syslog_identifier: Option<&str>,
    message: &str,
) -> bool {
    match source {
        LogSource::Auth => {
            if systemd_unit.is_some_and(is_irlume_systemd_unit)
                || target_unit.is_some_and(is_irlume_systemd_unit)
                || syslog_identifier.is_some_and(is_irlume_syslog_identifier)
            {
                return true;
            }
            message_mentions_irlume_component(message)
        }
        LogSource::Helpers => {
            syslog_identifier.is_some_and(is_local_helper_identifier)
                || message_mentions_local_helper_handoff(message)
        }
    }
}

fn parse_priority_str(s: &str) -> Option<LogLevel> {
    let num = s.trim().parse::<u8>().ok()?;
    match num {
        0..=3 => Some(LogLevel::Err),
        4 => Some(LogLevel::Warn),
        5..=7 => Some(LogLevel::Info),
        _ => None,
    }
}

/// Map a syslog/systemd numeric `PRIORITY` (`0..=7`) to [`LogLevel`]:
/// `0..=3` (emerg..err) -> `Err`, `4` (warning) -> `Warn`, `5..=7` (notice..debug) -> `Info`.
pub(in crate::tui) fn level_from_journal_priority(
    priority: &serde_json::Value,
) -> Option<LogLevel> {
    let num = if let Some(s) = priority.as_str() {
        return parse_priority_str(s);
    } else {
        u8::try_from(priority.as_u64()?).ok()?
    };
    match num {
        0..=3 => Some(LogLevel::Err),
        4 => Some(LogLevel::Warn),
        5..=7 => Some(LogLevel::Info),
        _ => None,
    }
}

fn json_field_text(val: &serde_json::Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        return Some(s.to_owned());
    }
    let arr = val.as_array()?;
    let mut bytes = Vec::with_capacity(arr.len());
    for item in arr {
        let b = u8::try_from(item.as_u64()?).ok()?;
        bytes.push(b);
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn format_journal_utc_hms(us_str: &str) -> Option<String> {
    let us: u64 = us_str.trim().parse().ok()?;
    let secs = us / 1_000_000;
    let sod = secs % 86_400;
    let h = sod / 3600;
    let m = (sod % 3600) / 60;
    let s = sod % 60;
    Some(format!("{h:02}:{m:02}:{s:02}Z"))
}

fn infer_level_from_text(clean: &str) -> LogLevel {
    let lower = clean.to_ascii_lowercase();
    if lower.contains("error")
        || lower.contains(" err ")
        || lower.contains("[err]")
        || lower.contains("failed")
        || lower.contains("fatal")
        || lower.contains("panic")
        || lower.contains("denied")
    {
        LogLevel::Err
    } else if lower.contains("warn")
        || lower.contains("refused")
        || lower.contains("timeout")
        || lower.contains("timed out")
    {
        LogLevel::Warn
    } else {
        LogLevel::Info
    }
}

fn truncate_log_text(mut text: String) -> String {
    if text.len() <= MAX_LOG_LINE_BYTES {
        return text;
    }
    let mut end = MAX_LOG_LINE_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push_str("… (truncated)");
    text
}

/// Bounded single-pass cursor over a truncated `journalctl -o json` object
/// prefix so multi-kilobyte records exceeding `MAX_RAW_JSON_BYTES` still retain
/// relevant `MESSAGE` prefixes and real `PRIORITY` without OOM or raw metadata
/// leakage.
struct TruncJsonCursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> TruncJsonCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn bytes(&self) -> &'a [u8] {
        self.src.as_bytes()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn read_hex4(&mut self) -> Option<u16> {
        let slice = self.src.get(self.pos..self.pos + 4)?;
        let val = u16::from_str_radix(slice, 16).ok()?;
        self.pos += 4;
        Some(val)
    }

    /// Parse a JSON string starting at `"`, storing up to `max_out` bytes.
    /// Returns `(decoded, closed, capped)`.
    fn read_string(&mut self, max_out: usize) -> Option<(String, bool, bool)> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        let mut capped = false;
        while self.pos < self.src.len() {
            let b = self.bytes()[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Some((out, true, capped));
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Some((out, false, capped));
                };
                self.pos += 1;
                let ch = match esc {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{0008}',
                    b'f' => '\u{000C}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let Some(code) = self.read_hex4() else {
                            return Some((out, false, capped));
                        };
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.src[self.pos..].starts_with("\\u") {
                                self.pos += 2;
                                let Some(low) = self.read_hex4() else {
                                    return Some((out, false, capped));
                                };
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let cp = 0x10000
                                        + (((u32::from(code) - 0xD800) << 10)
                                            | (u32::from(low) - 0xDC00));
                                    char::from_u32(cp).unwrap_or('\u{FFFD}')
                                } else {
                                    '\u{FFFD}'
                                }
                            } else {
                                '\u{FFFD}'
                            }
                        } else {
                            char::from_u32(u32::from(code)).unwrap_or('\u{FFFD}')
                        }
                    }
                    _ => '\u{FFFD}',
                };
                if out.len().saturating_add(ch.len_utf8()) <= max_out {
                    out.push(ch);
                } else {
                    capped = true;
                }
                continue;
            }
            let Some(ch) = self.src[self.pos..].chars().next() else {
                break;
            };
            self.pos += ch.len_utf8();
            if out.len().saturating_add(ch.len_utf8()) <= max_out {
                out.push(ch);
            } else {
                capped = true;
            }
        }
        Some((out, false, capped))
    }

    fn skip_string(&mut self) -> bool {
        if self.peek() != Some(b'"') {
            return false;
        }
        self.pos += 1;
        while self.pos < self.src.len() {
            let b = self.bytes()[self.pos];
            self.pos += 1;
            if b == b'"' {
                return true;
            }
            if b == b'\\' {
                if self.pos >= self.src.len() {
                    return false;
                }
                self.pos += 1;
            }
        }
        false
    }

    /// Parse a JSON byte array (`[72, 101, ...]`) used by `journalctl -o json`
    /// for non-UTF-8 `MESSAGE` fields, keeping up to `max_out` bytes.
    fn read_byte_array(&mut self, max_out: usize) -> Option<(String, bool, bool)> {
        if self.peek() != Some(b'[') {
            return None;
        }
        self.pos += 1;
        let mut buf: Vec<u8> = Vec::new();
        let mut capped = false;
        loop {
            self.skip_ws();
            match self.peek() {
                None => return Some((String::from_utf8_lossy(&buf).into_owned(), false, capped)),
                Some(b']') => {
                    self.pos += 1;
                    return Some((String::from_utf8_lossy(&buf).into_owned(), true, capped));
                }
                Some(b'0'..=b'9') => {
                    let start = self.pos;
                    while let Some(b'0'..=b'9') = self.peek() {
                        self.pos += 1;
                    }
                    let token = &self.src[start..self.pos];
                    self.skip_ws();
                    let next = self.peek();
                    if matches!(next, Some(b',' | b']')) {
                        if let Ok(byte) = token.parse::<u8>() {
                            if buf.len() < max_out {
                                buf.push(byte);
                            } else {
                                capped = true;
                            }
                        }
                        if next == Some(b',') {
                            self.pos += 1;
                        }
                    } else {
                        return Some((String::from_utf8_lossy(&buf).into_owned(), false, capped));
                    }
                }
                Some(_) => {
                    return Some((String::from_utf8_lossy(&buf).into_owned(), false, capped))
                }
            }
        }
    }

    fn skip_nested(&mut self, open: u8, close: u8) -> bool {
        if self.peek() != Some(open) {
            return false;
        }
        let mut depth = 0usize;
        while let Some(b) = self.peek() {
            if b == b'"' {
                if !self.skip_string() {
                    return false;
                }
                continue;
            }
            self.pos += 1;
            if b == open {
                depth += 1;
            } else if b == close {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return true;
                }
            }
        }
        false
    }

    fn read_scalar(&mut self) -> (&'a str, bool) {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(b, b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n') {
                return (&self.src[start..self.pos], true);
            }
            self.pos += 1;
        }
        (&self.src[start..self.pos], false)
    }
}

impl LogEntry {
    /// Parse a plain-text log line, applying printable, BiDi, and biometric
    /// redaction and falling back to keyword-based level classification.
    pub(in crate::tui) fn parse(raw: &str) -> Self {
        let clean = truncate_log_text(redact_biometric_measurements(&strip_bidi_controls(
            &printable(raw),
        )));
        let level = infer_level_from_text(&clean);
        Self { text: clean, level }
    }

    /// Parse one `journalctl -o json` record, using systemd's real `PRIORITY`
    /// field when present and rejecting unrelated records (such as `runuser`
    /// session lines matching a username). Returns `None` when filtered out or
    /// when the record carries no message.
    #[cfg(test)]
    pub(in crate::tui) fn parse_journal_json(raw: &str) -> Option<Self> {
        Self::parse_journal_json_for(raw, LogSource::Auth)
    }

    #[cfg(test)]
    pub(in crate::tui) fn parse_journal_json_for(raw: &str, source: LogSource) -> Option<Self> {
        let obj: serde_json::Value = serde_json::from_str(raw).ok()?;
        Self::parse_journal_value_for(&obj, source)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_journal_entry_for(
        source: LogSource,
        unit: Option<&str>,
        target_unit: Option<&str>,
        ident: Option<&str>,
        pid: Option<&str>,
        realtime_ts: Option<&str>,
        priority: Option<LogLevel>,
        message: &str,
        force_truncated: bool,
    ) -> Option<Self> {
        let ident = ident.or(unit);
        if !is_relevant_journal_record_for(source, unit, target_unit, ident, message) {
            return None;
        }
        let ts = realtime_ts.and_then(format_journal_utc_hms);
        let mut formatted = String::new();
        if let Some(ts) = ts {
            formatted.push_str(&ts);
            formatted.push(' ');
        }
        if let Some(ident) = ident {
            formatted.push_str(ident);
            if let Some(pid) = pid {
                formatted.push('[');
                formatted.push_str(pid);
                formatted.push(']');
            }
            formatted.push_str(": ");
        }
        formatted.push_str(message);
        let mut clean = truncate_log_text(redact_biometric_measurements(&strip_bidi_controls(
            &printable(&formatted),
        )));
        if force_truncated && !clean.ends_with("… (truncated)") {
            clean.push_str("… (truncated)");
        }
        let level = priority.unwrap_or_else(|| infer_level_from_text(&clean));
        Some(Self { text: clean, level })
    }

    fn parse_journal_value_for(obj: &serde_json::Value, source: LogSource) -> Option<Self> {
        let map = obj.as_object()?;
        let message = map.get("MESSAGE").and_then(json_field_text)?;
        let unit = map.get("_SYSTEMD_UNIT").and_then(|v| v.as_str());
        let target_unit = map.get("UNIT").and_then(|v| v.as_str());
        let ident = map.get("SYSLOG_IDENTIFIER").and_then(|v| v.as_str());
        let pid = map.get("_PID").and_then(|v| v.as_str());
        let realtime_ts = map.get("__REALTIME_TIMESTAMP").and_then(|v| v.as_str());
        let priority = map.get("PRIORITY").and_then(level_from_journal_priority);
        Self::build_journal_entry_for(
            source,
            unit,
            target_unit,
            ident,
            pid,
            realtime_ts,
            priority,
            &message,
            false,
        )
    }

    /// Recover a bounded, filtered entry from an oversized `journalctl -o json`
    /// record truncated at `MAX_RAW_JSON_BYTES`, preserving real `PRIORITY` and
    /// relevance filtering while never dumping raw JSON metadata.
    fn parse_truncated_journal_json_for(raw: &str, source: LogSource) -> Option<Self> {
        const META_CAP: usize = 256;
        const MSG_CAP: usize = MAX_LOG_LINE_BYTES + 512;

        let prefix = raw.strip_suffix("… (truncated)")?;
        let mut cur = TruncJsonCursor::new(prefix);
        cur.skip_ws();
        if cur.peek() != Some(b'{') {
            return None;
        }
        cur.pos += 1;

        let mut unit: Option<String> = None;
        let mut target_unit: Option<String> = None;
        let mut ident: Option<String> = None;
        let mut pid: Option<String> = None;
        let mut realtime_ts: Option<String> = None;
        let mut priority: Option<LogLevel> = None;
        let mut message: Option<String> = None;
        let mut message_truncated = false;

        loop {
            cur.skip_ws();
            if cur.peek() != Some(b'"') {
                break;
            }
            let Some((key, key_closed, key_capped)) = cur.read_string(META_CAP) else {
                break;
            };
            if !key_closed || key_capped {
                break;
            }
            cur.skip_ws();
            if cur.peek() != Some(b':') {
                break;
            }
            cur.pos += 1;
            cur.skip_ws();

            let completed = match (key.as_str(), cur.peek()) {
                ("MESSAGE", Some(b'"')) => {
                    let Some((val, closed, capped)) = cur.read_string(MSG_CAP) else {
                        break;
                    };
                    message = Some(val);
                    message_truncated = !closed || capped;
                    closed
                }
                ("MESSAGE", Some(b'[')) => {
                    let Some((val, closed, capped)) = cur.read_byte_array(MSG_CAP) else {
                        break;
                    };
                    message = Some(val);
                    message_truncated = !closed || capped;
                    closed
                }
                ("_SYSTEMD_UNIT", Some(b'"')) => {
                    let Some((val, closed, capped)) = cur.read_string(META_CAP) else {
                        break;
                    };
                    if closed && !capped {
                        unit = Some(val);
                    }
                    closed
                }
                ("UNIT", Some(b'"')) => {
                    let Some((val, closed, capped)) = cur.read_string(META_CAP) else {
                        break;
                    };
                    if closed && !capped {
                        target_unit = Some(val);
                    }
                    closed
                }
                ("SYSLOG_IDENTIFIER", Some(b'"')) => {
                    let Some((val, closed, capped)) = cur.read_string(META_CAP) else {
                        break;
                    };
                    if closed && !capped {
                        ident = Some(val);
                    }
                    closed
                }
                ("_PID", Some(b'"')) => {
                    let Some((val, closed, capped)) = cur.read_string(META_CAP) else {
                        break;
                    };
                    if closed && !capped {
                        pid = Some(val);
                    }
                    closed
                }
                ("__REALTIME_TIMESTAMP", Some(b'"')) => {
                    let Some((val, closed, capped)) = cur.read_string(META_CAP) else {
                        break;
                    };
                    if closed && !capped {
                        realtime_ts = Some(val);
                    }
                    closed
                }
                ("PRIORITY", Some(b'"')) => {
                    let Some((val, closed, capped)) = cur.read_string(META_CAP) else {
                        break;
                    };
                    if closed && !capped {
                        priority = parse_priority_str(&val);
                    }
                    closed
                }
                ("PRIORITY", Some(b'0'..=b'9')) => {
                    let (tok, closed) = cur.read_scalar();
                    if closed {
                        priority = parse_priority_str(tok);
                    }
                    closed
                }
                (_, Some(b'"')) => cur.skip_string(),
                (_, Some(b'[')) => cur.skip_nested(b'[', b']'),
                (_, Some(b'{')) => cur.skip_nested(b'{', b'}'),
                (_, Some(_)) => cur.read_scalar().1,
                (_, None) => false,
            };
            if !completed {
                break;
            }
            cur.skip_ws();
            if cur.peek() == Some(b',') {
                cur.pos += 1;
            } else {
                break;
            }
        }

        let message = message?;
        Self::build_journal_entry_for(
            source,
            unit.as_deref(),
            target_unit.as_deref(),
            ident.as_deref(),
            pid.as_deref(),
            realtime_ts.as_deref(),
            priority,
            &message,
            message_truncated,
        )
    }

    /// Parse one streamed line from `journalctl`: structured JSON lines use
    /// real `PRIORITY` and unit/identifier filtering; oversized truncated JSON
    /// records recover their bounded `MESSAGE` prefix when relevant and drop
    /// unrelated or malformed JSON objects rather than dumping raw metadata.
    #[cfg(test)]
    pub(in crate::tui) fn parse_stream_line(raw: &str) -> Option<Self> {
        Self::parse_stream_line_for(raw, LogSource::Auth)
    }

    pub(in crate::tui) fn parse_stream_line_for(raw: &str, source: LogSource) -> Option<Self> {
        let trimmed = raw.trim_start();
        if trimmed.starts_with('{') {
            if let Ok(obj) = serde_json::from_str::<serde_json::Value>(trimmed) {
                return Self::parse_journal_value_for(&obj, source);
            }
            return Self::parse_truncated_journal_json_for(trimmed, source);
        }
        Some(Self::parse(raw))
    }
}

pub(in crate::tui) enum LogStreamMsg {
    Line(LogEntry),
    PermissionDenied(String),
    Error(String),
    Ended,
}

pub(in crate::tui) struct LogsDrawer {
    pub entries: VecDeque<LogEntry>,
    pub source: LogSource,
    pub level_filter: LogLevelFilter,
    pub filter_query: String,
    pub filter_active: bool,
    pub filter_cursor: Cell<widgets::TextCursor>,
    pub following: bool,
    pub selected: usize,
    pub scroll: usize,
    pub list_height: Cell<usize>,
    pub permission_denied: Option<String>,
    pub stream_error: Option<String>,
    pub streaming: bool,
    /// Inline feedback for drawer-local actions such as `[y]` copy so status
    /// never expires invisibly behind the drawer.
    pub feedback: Option<(String, bool)>,
    /// Monotonic entry sequence IDs parallel to `entries`, used to detect
    /// selection identity changes across evictions and stream updates (`R2-TUI-BUG-011`).
    entry_seqs: VecDeque<u64>,
    next_seq: u64,
    /// True when this drawer is backed by a live `journalctl` query (rather
    /// than a static test fixture), so toggling `LogSource` restarts the query
    /// even after an `Ended` or disconnected stream.
    live_backed: bool,
    #[cfg(test)]
    test_spawner: Option<Box<dyn FnMut(LogSource) -> mpsc::Receiver<LogStreamMsg>>>,
    stop: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
    rx: Option<mpsc::Receiver<LogStreamMsg>>,
}

impl Drop for LogsDrawer {
    fn drop(&mut self) {
        self.stop_and_reap();
    }
}

impl LogsDrawer {
    pub(in crate::tui) fn spawn() -> Self {
        Self::spawn_for(LogSource::Auth)
    }

    pub(in crate::tui) fn spawn_for(source: LogSource) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let child_slot: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
        let (tx, rx) = mpsc::sync_channel(LOG_CHANNEL_CAPACITY);
        let stop_w = Arc::clone(&stop);
        let child_w = Arc::clone(&child_slot);
        let _ = std::thread::Builder::new()
            .name("tui-logs-drawer".into())
            .spawn(move || {
                run_journalctl_worker(source, stop_w, child_w, tx);
            });
        Self {
            entries: VecDeque::with_capacity(MAX_LOG_LINES),
            source,
            level_filter: LogLevelFilter::All,
            filter_query: String::new(),
            filter_active: false,
            filter_cursor: Cell::new(widgets::TextCursor::default()),
            following: true,
            selected: 0,
            scroll: 0,
            list_height: Cell::new(10),
            permission_denied: None,
            stream_error: None,
            streaming: true,
            feedback: None,
            entry_seqs: VecDeque::with_capacity(MAX_LOG_LINES),
            next_seq: 1,
            live_backed: true,
            #[cfg(test)]
            test_spawner: None,
            stop,
            child: child_slot,
            rx: Some(rx),
        }
    }

    #[cfg(test)]
    pub(in crate::tui) fn from_receiver(rx: mpsc::Receiver<LogStreamMsg>) -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_LOG_LINES),
            source: LogSource::Auth,
            level_filter: LogLevelFilter::All,
            filter_query: String::new(),
            filter_active: false,
            filter_cursor: Cell::new(widgets::TextCursor::default()),
            following: true,
            selected: 0,
            scroll: 0,
            list_height: Cell::new(10),
            permission_denied: None,
            stream_error: None,
            streaming: true,
            feedback: None,
            entry_seqs: VecDeque::with_capacity(MAX_LOG_LINES),
            next_seq: 1,
            live_backed: true,
            test_spawner: None,
            stop: Arc::new(AtomicBool::new(false)),
            child: Arc::new(Mutex::new(None)),
            rx: Some(rx),
        }
    }

    #[cfg(test)]
    pub(in crate::tui) fn from_receiver_with_spawner(
        rx: mpsc::Receiver<LogStreamMsg>,
        spawner: impl FnMut(LogSource) -> mpsc::Receiver<LogStreamMsg> + 'static,
    ) -> Self {
        let mut drawer = Self::from_receiver(rx);
        drawer.test_spawner = Some(Box::new(spawner));
        drawer
    }

    #[cfg(test)]
    pub(in crate::tui) fn from_entries(lines: &[&str], permission_denied: Option<&str>) -> Self {
        let mut entries = VecDeque::with_capacity(MAX_LOG_LINES);
        let mut entry_seqs = VecDeque::with_capacity(MAX_LOG_LINES);
        let mut next_seq = 1u64;
        for line in lines {
            if entries.len() >= MAX_LOG_LINES {
                entries.pop_front();
                entry_seqs.pop_front();
            }
            entries.push_back(LogEntry::parse(line));
            entry_seqs.push_back(next_seq);
            next_seq = next_seq.wrapping_add(1);
        }
        let selected = entries.len().saturating_sub(1);
        Self {
            entries,
            source: LogSource::Auth,
            level_filter: LogLevelFilter::All,
            filter_query: String::new(),
            filter_active: false,
            filter_cursor: Cell::new(widgets::TextCursor::default()),
            following: true,
            selected,
            scroll: 0,
            list_height: Cell::new(10),
            permission_denied: permission_denied.map(String::from),
            stream_error: None,
            streaming: false,
            feedback: None,
            entry_seqs,
            next_seq,
            live_backed: false,
            test_spawner: None,
            stop: Arc::new(AtomicBool::new(true)),
            child: Arc::new(Mutex::new(None)),
            rx: None,
        }
    }

    /// Explicitly terminate and reap any running `journalctl` child process.
    pub(in crate::tui) fn stop_and_reap(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        self.streaming = false;
        self.rx = None;
    }

    /// Switch between the general auth view and the explicit local helper view
    /// (`R2-DIAG-BUG-023`), terminating any previous stream cleanly, clearing
    /// prior source records/errors, and restarting the query when backed by a
    /// live stream (even if the previous stream had already ended or errored).
    pub(in crate::tui) fn toggle_source(&mut self) {
        let next = self.source.toggle();
        let should_restart = self.live_backed || self.rx.is_some() || self.streaming;
        self.stop_and_reap();
        self.source = next;
        self.feedback = None;
        if should_restart {
            self.entries.clear();
            self.entry_seqs.clear();
            self.selected = 0;
            self.scroll = 0;
            self.following = true;
            self.permission_denied = None;
            self.stream_error = None;
            #[cfg(test)]
            if let Some(spawner) = self.test_spawner.as_mut() {
                self.stop = Arc::new(AtomicBool::new(false));
                self.child = Arc::new(Mutex::new(None));
                self.rx = Some(spawner(next));
                self.streaming = true;
                return;
            }
            let stop = Arc::new(AtomicBool::new(false));
            let child_slot: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
            let (tx, rx) = mpsc::sync_channel(LOG_CHANNEL_CAPACITY);
            let stop_w = Arc::clone(&stop);
            let child_w = Arc::clone(&child_slot);
            let _ = std::thread::Builder::new()
                .name("tui-logs-drawer".into())
                .spawn(move || {
                    run_journalctl_worker(next, stop_w, child_w, tx);
                });
            self.stop = stop;
            self.child = child_slot;
            self.rx = Some(rx);
            self.streaming = true;
        } else {
            self.clamp_view();
        }
    }

    fn entry_matches_filter(&self, entry: &LogEntry) -> bool {
        if self.source == LogSource::Helpers {
            let (head, body) = entry
                .text
                .split_once(": ")
                .map_or((entry.text.as_str(), entry.text.as_str()), |(h, b)| (h, b));
            let ident = head
                .split_whitespace()
                .last()
                .map(|tok| tok.split('[').next().unwrap_or(tok));
            if !ident.is_some_and(is_local_helper_identifier)
                && !message_mentions_local_helper_handoff(body)
            {
                return false;
            }
        }
        let q = self.filter_query.trim().to_ascii_lowercase();
        self.level_filter.matches(entry.level)
            && (q.is_empty() || entry.text.to_ascii_lowercase().contains(&q))
    }

    /// Unique monotonic sequence ID of the currently selected filtered entry,
    /// or `None` when no entry is selected. Used to invalidate copy feedback
    /// whenever the selected record changes (`R2-TUI-BUG-011`).
    pub(in crate::tui) fn selected_entry_seq(&self) -> Option<u64> {
        let indices = self.filtered_indices();
        let &idx = indices.get(self.selected)?;
        self.entry_seqs.get(idx).copied()
    }

    pub(in crate::tui) fn push_entry(&mut self, entry: LogEntry) {
        let prev_seq = self.selected_entry_seq();
        let evicted_matched = if self.entries.len() >= MAX_LOG_LINES {
            self.entry_seqs.pop_front();
            self.entries
                .pop_front()
                .is_some_and(|old| self.entry_matches_filter(&old))
        } else {
            false
        };
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.push_back(entry);
        self.entry_seqs.push_back(seq);
        if self.following {
            let count = self.filtered_indices().len();
            let h = self.list_height.get().max(1);
            self.selected = count.saturating_sub(1);
            self.scroll = count.saturating_sub(h);
        } else if evicted_matched {
            // Preserve the user's paused selection and scroll position on the
            // same retained entry across ring-buffer evictions.
            self.selected = self.selected.saturating_sub(1);
            self.scroll = self.scroll.saturating_sub(1);
            self.clamp_view();
        }
        if self.selected_entry_seq() != prev_seq {
            self.feedback = None;
        }
    }

    pub(in crate::tui) fn poll(&mut self) -> bool {
        let Some(rx) = self.rx.take() else {
            return false;
        };
        let mut changed = false;
        let mut keep_rx = true;
        // Drain a bounded batch per tick so a noisy journal cannot stall frames.
        for _ in 0..128 {
            match rx.try_recv() {
                Ok(LogStreamMsg::Line(entry)) => {
                    self.push_entry(entry);
                    changed = true;
                }
                Ok(LogStreamMsg::PermissionDenied(msg)) => {
                    // Keep `streaming = true` until `Ended` because journalctl
                    // can emit a non-fatal hint on stderr while continuing to
                    // stream user-readable journal entries.
                    self.permission_denied = Some(msg);
                    changed = true;
                }
                Ok(LogStreamMsg::Error(msg)) => {
                    // Keep `streaming = true` until `Ended` / `Disconnected` so
                    // benign stderr warnings emitted during a live stream never
                    // mark the drawer stopped prematurely.
                    self.stream_error = Some(msg);
                    changed = true;
                }
                Ok(LogStreamMsg::Ended) => {
                    self.streaming = false;
                    keep_rx = false;
                    changed = true;
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.streaming = false;
                    keep_rx = false;
                    changed = true;
                    break;
                }
            }
        }
        if keep_rx {
            self.rx = Some(rx);
        }
        changed
    }

    pub(in crate::tui) fn filtered_indices(&self) -> Vec<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| self.entry_matches_filter(e))
            .map(|(idx, _)| idx)
            .collect()
    }

    pub(in crate::tui) fn selected_line(&self) -> Option<&str> {
        let indices = self.filtered_indices();
        let &idx = indices.get(self.selected)?;
        self.entries.get(idx).map(|e| e.text.as_str())
    }

    /// Recompute the visible list scroll offset for `list_h` rows so the
    /// current selection stays inside the viewport when paused across terminal
    /// resizes (following `DoctorSheet::sync_scroll_for_height`).
    pub(in crate::tui) fn sync_scroll_for_height(&self, len: usize, list_h: usize) -> usize {
        if len == 0 {
            return 0;
        }
        let h = list_h.max(1);
        let max_off = len.saturating_sub(h);
        if self.following {
            return max_off;
        }
        let sel = self.selected.min(len.saturating_sub(1));
        let mut off = self.scroll.min(max_off);
        if sel < off {
            off = sel;
        } else if sel >= off + h {
            off = sel + 1 - h;
        }
        off.min(max_off)
    }

    pub(in crate::tui) fn clamp_view(&mut self) {
        let len = self.filtered_indices().len();
        let h = self.list_height.get().max(1);
        if len == 0 {
            self.selected = 0;
            self.scroll = 0;
        } else if self.following {
            self.selected = len - 1;
            self.scroll = len.saturating_sub(h);
        } else {
            self.selected = self.selected.min(len - 1);
            if self.selected < self.scroll {
                self.scroll = self.selected;
            } else if self.selected >= self.scroll + h {
                self.scroll = self.selected + 1 - h;
            }
            self.scroll = self.scroll.min(len.saturating_sub(h));
        }
    }

    /// Paste text into the active logs filter while preserving a paused
    /// selection's entry identity via [`Self::apply_filter_change`].
    pub(in crate::tui) fn paste_filter(&mut self, text: &str) {
        self.feedback = None;
        self.apply_filter_change(|drawer| {
            let mut cur = drawer.filter_cursor.get();
            let _ = cur.paste(&mut drawer.filter_query, text, 128);
            drawer.filter_cursor.set(cur);
        });
    }

    /// Apply a filter mutation while synchronizing selection: when Follow is
    /// enabled, jump selection and scroll offset to the latest matching entry;
    /// when paused, preserve the previously selected record identity if still
    /// present in the filtered view.
    pub(in crate::tui) fn apply_filter_change(&mut self, mutate: impl FnOnce(&mut Self)) {
        let prev_entry = (!self.following)
            .then(|| self.filtered_indices().get(self.selected).copied())
            .flatten();
        mutate(self);
        if !self.following {
            if let Some(entry_idx) = prev_entry {
                if let Some(pos) = self
                    .filtered_indices()
                    .iter()
                    .position(|&idx| idx == entry_idx)
                {
                    self.selected = pos;
                }
            }
        }
        self.clamp_view();
    }

    pub(in crate::tui) fn set_level_filter(&mut self, level: LogLevelFilter) {
        self.apply_filter_change(|d| d.level_filter = level);
    }

    pub(in crate::tui) fn move_selection(&mut self, delta: isize) {
        let len = self.filtered_indices().len();
        if len == 0 {
            return;
        }
        let next = if delta < 0 {
            self.following = false;
            self.selected.saturating_sub(delta.unsigned_abs())
        } else {
            self.selected
                .saturating_add(delta as usize)
                .min(len.saturating_sub(1))
        };
        self.selected = next;
        if next + 1 >= len && delta > 0 {
            self.following = true;
        }
        self.clamp_view();
    }

    pub(in crate::tui) fn scroll_by(&mut self, delta: isize) {
        let prev_scroll = self.scroll;
        let prev_selected = self.selected;
        let prev_following = self.following;
        let prev_seq = self.selected_entry_seq();
        let len = self.filtered_indices().len();
        let h = self.list_height.get().max(1);
        let max_off = len.saturating_sub(h);
        self.scroll = self.sync_scroll_for_height(len, h);
        if delta < 0 {
            self.following = false;
            self.scroll = self.scroll.saturating_sub(delta.unsigned_abs());
        } else {
            self.scroll = self.scroll.saturating_add(delta as usize).min(max_off);
            if self.scroll >= max_off {
                self.following = true;
                self.selected = len.saturating_sub(1);
            }
        }
        if self.selected < self.scroll {
            self.selected = self.scroll;
        } else if self.selected >= self.scroll + h {
            self.selected = (self.scroll + h)
                .saturating_sub(1)
                .min(len.saturating_sub(1));
        }
        if self.scroll != prev_scroll
            || self.selected != prev_selected
            || self.following != prev_following
            || self.selected_entry_seq() != prev_seq
        {
            self.feedback = None;
        }
    }

    pub(in crate::tui) fn toggle_follow(&mut self) {
        let prev_seq = self.selected_entry_seq();
        self.following = !self.following;
        if self.following {
            let len = self.filtered_indices().len();
            let h = self.list_height.get().max(1);
            self.selected = len.saturating_sub(1);
            self.scroll = len.saturating_sub(h);
        }
        if self.selected_entry_seq() != prev_seq {
            self.feedback = None;
        }
    }
}

fn looks_like_journal_hard_permission_denied(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("insufficient permissions")
        || lower.contains("permission denied")
        || lower.contains("failed to open system journal")
        || lower.contains("eacces")
}

/// Systemd `journalctl` emits non-fatal multi-line `Hint:` notices for
/// unprivileged desktop users (`not seeing messages from other users...`,
/// `Users in groups ...`, `Pass -q to turn off ...`, `See man:journalctl...`)
/// while continuing to stream the user's own logs. Never misclassify these as
/// fatal stream errors, and keep them distinct from hard permission failures so
/// genuine subsequent stderr errors or non-zero exits are still surfaced.
fn looks_like_journal_perm_hint(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("not seeing messages from other users and the system")
        || lower.contains("users in groups")
        || lower.contains("pass -q to turn off")
        || lower.contains("see man:journalctl")
}

pub(in crate::tui) fn classify_journalctl_stderr_line(
    trimmed: &str,
    saw_perm_hint: &AtomicBool,
    saw_hard_perm_denied: &AtomicBool,
    saw_err_w: &AtomicBool,
) -> Option<LogStreamMsg> {
    if trimmed.is_empty() {
        return None;
    }
    let clean = strip_bidi_controls(&printable(trimmed));
    if looks_like_journal_hard_permission_denied(&clean) {
        if !saw_hard_perm_denied.swap(true, Ordering::Relaxed) {
            return Some(LogStreamMsg::PermissionDenied(clean));
        }
        return None;
    }
    if looks_like_journal_perm_hint(&clean) {
        if !saw_perm_hint.swap(true, Ordering::Relaxed)
            && !saw_hard_perm_denied.load(Ordering::Relaxed)
        {
            return Some(LogStreamMsg::PermissionDenied(clean));
        }
        return None;
    }
    if !saw_hard_perm_denied.load(Ordering::Relaxed) && !saw_err_w.swap(true, Ordering::Relaxed) {
        return Some(LogStreamMsg::Error(clean));
    }
    None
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

fn extract_journal_cursor(raw: &str) -> Option<String> {
    if !raw.trim_start().starts_with('{') {
        return None;
    }
    if let Ok(obj) = serde_json::from_str::<serde_json::Value>(raw) {
        return obj
            .as_object()?
            .get("__CURSOR")
            .and_then(|v| v.as_str())
            .and_then(valid_journal_cursor);
    }
    let prefix = raw.strip_suffix("… (truncated)").unwrap_or(raw);
    let mut cur = TruncJsonCursor::new(prefix);
    cur.skip_ws();
    if cur.peek() != Some(b'{') {
        return None;
    }
    cur.pos += 1;
    loop {
        cur.skip_ws();
        if cur.peek() != Some(b'"') {
            break;
        }
        let (key, closed, capped) = cur.read_string(256)?;
        if !closed || capped {
            break;
        }
        cur.skip_ws();
        if cur.peek() != Some(b':') {
            break;
        }
        cur.pos += 1;
        cur.skip_ws();
        if key == "__CURSOR" {
            if cur.peek() == Some(b'"') {
                let (val, v_closed, v_capped) = cur.read_string(MAX_CURSOR_BYTES)?;
                if v_closed && !v_capped {
                    return valid_journal_cursor(&val);
                }
            }
            return None;
        }
        let ok = match cur.peek() {
            Some(b'"') => cur
                .read_string(MAX_LOG_LINE_BYTES + 512)
                .is_some_and(|(_, c, _)| c),
            Some(b'[') => cur
                .read_byte_array(MAX_LOG_LINE_BYTES + 512)
                .is_some_and(|(_, c, _)| c),
            Some(_) => cur.read_scalar().1,
            None => false,
        };
        if !ok {
            break;
        }
        cur.skip_ws();
        if cur.peek() == Some(b',') {
            cur.pos += 1;
        } else {
            break;
        }
    }
    None
}

/// Collected chronological result of the Phase 1 bounded reverse history scan.
pub(in crate::tui) struct InitialDrawerHistory {
    pub entries_chrono: Vec<LogEntry>,
    pub newest_cursor: Option<String>,
    pub stopped_early: bool,
}

/// Scan a reverse-ordered (`journalctl -b -r -o json`) stream up to
/// `max_matches` relevant entries or `max_scanned` raw entries so the history
/// cap applies *after* relevance filtering rather than letting unrelated host
/// lines hide earlier `pam_irlume` / helper failures.
pub(in crate::tui) fn collect_initial_drawer_history<R: std::io::BufRead>(
    reader: &mut R,
    source: LogSource,
    stop: &AtomicBool,
    max_matches: usize,
    max_scanned: usize,
) -> InitialDrawerHistory {
    let mut matches_rev = Vec::with_capacity(max_matches.min(256));
    let mut newest_cursor = None;
    let mut scanned = 0usize;
    let mut stopped_early = false;

    while !stop.load(Ordering::Relaxed) {
        if matches_rev.len() >= max_matches || scanned >= max_scanned {
            stopped_early = true;
            break;
        }
        match read_bounded_line(reader, MAX_RAW_JSON_BYTES) {
            Ok(None) | Err(_) => break,
            Ok(Some(line)) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    continue;
                }
                scanned += 1;
                if newest_cursor.is_none() {
                    newest_cursor = extract_journal_cursor(trimmed);
                }
                if let Some(entry) = LogEntry::parse_stream_line_for(trimmed, source) {
                    matches_rev.push(entry);
                }
            }
        }
    }
    matches_rev.reverse();
    InitialDrawerHistory {
        entries_chrono: matches_rev,
        newest_cursor,
        stopped_early,
    }
}

fn spawn_journalctl_phase(
    args: &[String],
    stop: &Arc<AtomicBool>,
    child_slot: &Arc<Mutex<Option<Child>>>,
    tx: &mpsc::SyncSender<LogStreamMsg>,
) -> Option<(
    Option<std::process::ChildStdout>,
    Option<std::process::ChildStderr>,
)> {
    if stop.load(Ordering::SeqCst) {
        return None;
    }
    let spawned = irlume_common::platform::SystemCommand::Journalctl
        .command()
        .and_then(|mut cmd| {
            cmd.args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        });

    let mut child = match spawned {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let _ = tx.try_send(LogStreamMsg::PermissionDenied(
                "Permission denied running journalctl.".into(),
            ));
            return None;
        }
        Err(e) => {
            let _ = tx.try_send(LogStreamMsg::Error(format!(
                "Could not start journalctl: {}",
                strip_bidi_controls(&printable(&e.to_string()))
            )));
            return None;
        }
    };

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    if let Ok(mut guard) = child_slot.lock() {
        // Re-check `stop` under the same mutex `stop_and_reap()` acquires so
        // an early close while `Command::spawn()` was in flight can never leak
        // a live `journalctl` child process.
        if stop.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        *guard = Some(child);
    }
    Some((stdout, stderr))
}

fn spawn_stderr_monitor(
    stderr: Option<std::process::ChildStderr>,
    stop: &Arc<AtomicBool>,
    tx: &mpsc::SyncSender<LogStreamMsg>,
    saw_perm_hint: &Arc<AtomicBool>,
    saw_hard_perm_denied: &Arc<AtomicBool>,
    saw_err_msg: &Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    let err_pipe = stderr?;
    let tx_err = tx.clone();
    let stop_err = Arc::clone(stop);
    let saw_perm_hint_w = Arc::clone(saw_perm_hint);
    let saw_hard_perm_w = Arc::clone(saw_hard_perm_denied);
    let saw_err_w = Arc::clone(saw_err_msg);
    std::thread::Builder::new()
        .name("tui-logs-stderr".into())
        .spawn(move || {
            let mut reader = BufReader::new(err_pipe);
            while !stop_err.load(Ordering::Relaxed) {
                match read_bounded_line(&mut reader, MAX_LOG_LINE_BYTES) {
                    Ok(None) | Err(_) => break,
                    Ok(Some(line)) => {
                        let trimmed = line.trim();
                        if let Some(msg) = classify_journalctl_stderr_line(
                            trimmed,
                            &saw_perm_hint_w,
                            &saw_hard_perm_w,
                            &saw_err_w,
                        ) {
                            let _ = tx_err.try_send(msg);
                        }
                    }
                }
            }
        })
        .ok()
}

fn reap_child_slot(
    child_slot: &Arc<Mutex<Option<Child>>>,
    kill_first: bool,
) -> Option<std::process::ExitStatus> {
    let mut guard = child_slot.lock().ok()?;
    let mut c = guard.take()?;
    if kill_first {
        let _ = c.kill();
    }
    c.wait().ok()
}

/// Decision after Phase 1 (`journalctl -b -r`) finishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum Phase1Outcome {
    /// Deliver collected history and proceed to Phase 2 live follow.
    Continue,
    /// Abort without emitting a duplicate status error (already reported via
    /// hard permission denial or stderr).
    AbortAlreadyReported,
    /// Abort and emit a generic non-zero exit status error.
    AbortWithExitStatus,
}

/// Classify whether Phase 1 should continue into Phase 2 or abort: only hard
/// permission denial or a non-zero exit (when not intentionally terminated
/// early after hitting the history cap) aborts. A benign stderr warning paired
/// with exit status `0` still delivers collected history and starts Phase 2.
pub(in crate::tui) fn classify_phase1_outcome(
    hard_perm_denied: bool,
    stopped_early: bool,
    exit_success: Option<bool>,
    saw_init_err_msg: bool,
) -> Phase1Outcome {
    if hard_perm_denied {
        return Phase1Outcome::AbortAlreadyReported;
    }
    if !stopped_early && exit_success == Some(false) {
        return if saw_init_err_msg {
            Phase1Outcome::AbortAlreadyReported
        } else {
            Phase1Outcome::AbortWithExitStatus
        };
    }
    Phase1Outcome::Continue
}

fn run_journalctl_worker(
    source: LogSource,
    stop: Arc<AtomicBool>,
    child_slot: Arc<Mutex<Option<Child>>>,
    tx: mpsc::SyncSender<LogStreamMsg>,
) {
    if stop.load(Ordering::SeqCst) {
        let _ = tx.try_send(LogStreamMsg::Ended);
        return;
    }

    let saw_perm_hint = Arc::new(AtomicBool::new(false));
    let saw_hard_perm_denied = Arc::new(AtomicBool::new(false));
    let saw_init_err_msg = Arc::new(AtomicBool::new(false));

    // Phase 1: bounded reverse backlog scan so the 200-entry history limit is
    // applied *after* relevance filtering rather than letting 200 unrelated
    // host lines hide earlier `pam_irlume` or helper failures.
    let init_args = journalctl_drawer_args_for(source);
    let Some((init_stdout, init_stderr)) =
        spawn_journalctl_phase(&init_args, &stop, &child_slot, &tx)
    else {
        let _ = tx.try_send(LogStreamMsg::Ended);
        return;
    };
    let init_stderr_handle = spawn_stderr_monitor(
        init_stderr,
        &stop,
        &tx,
        &saw_perm_hint,
        &saw_hard_perm_denied,
        &saw_init_err_msg,
    );
    let history = if let Some(out_pipe) = init_stdout {
        let mut reader = BufReader::new(out_pipe);
        collect_initial_drawer_history(
            &mut reader,
            source,
            &stop,
            INITIAL_HISTORY_MATCHES,
            INITIAL_HISTORY_SCAN_CAP,
        )
    } else {
        InitialDrawerHistory {
            entries_chrono: Vec::new(),
            newest_cursor: None,
            stopped_early: false,
        }
    };
    let init_status = reap_child_slot(
        &child_slot,
        history.stopped_early || stop.load(Ordering::SeqCst),
    );
    if let Some(handle) = init_stderr_handle {
        let _ = handle.join();
    }
    if stop.load(Ordering::SeqCst) {
        let _ = tx.try_send(LogStreamMsg::Ended);
        return;
    }
    match classify_phase1_outcome(
        saw_hard_perm_denied.load(Ordering::Relaxed),
        history.stopped_early,
        init_status.map(|s| s.success()),
        saw_init_err_msg.load(Ordering::Relaxed),
    ) {
        Phase1Outcome::Continue => {}
        Phase1Outcome::AbortAlreadyReported => {
            let _ = tx.try_send(LogStreamMsg::Ended);
            return;
        }
        Phase1Outcome::AbortWithExitStatus => {
            if let Some(status) = init_status {
                let _ = tx.try_send(LogStreamMsg::Error(format!(
                    "journalctl exited with status {status}."
                )));
            }
            let _ = tx.try_send(LogStreamMsg::Ended);
            return;
        }
    }
    for entry in history.entries_chrono {
        if stop.load(Ordering::Relaxed) {
            let _ = tx.try_send(LogStreamMsg::Ended);
            return;
        }
        match tx.try_send(LogStreamMsg::Line(entry)) {
            Ok(()) | Err(mpsc::TrySendError::Full(_)) => {}
            Err(mpsc::TrySendError::Disconnected(_)) => {
                let _ = tx.try_send(LogStreamMsg::Ended);
                return;
            }
        }
    }

    // Phase 2: live follow from the newest cursor seen in Phase 1 (zero gap/overlap).
    let saw_follow_err_msg = Arc::new(AtomicBool::new(false));
    let follow_args = journalctl_drawer_follow_args_for(source, history.newest_cursor.as_deref());
    let Some((stdout, stderr)) = spawn_journalctl_phase(&follow_args, &stop, &child_slot, &tx)
    else {
        let _ = tx.try_send(LogStreamMsg::Ended);
        return;
    };
    let stderr_handle = spawn_stderr_monitor(
        stderr,
        &stop,
        &tx,
        &saw_perm_hint,
        &saw_hard_perm_denied,
        &saw_follow_err_msg,
    );

    if let Some(out_pipe) = stdout {
        let mut reader = BufReader::new(out_pipe);
        while !stop.load(Ordering::Relaxed) {
            match read_bounded_line(&mut reader, MAX_RAW_JSON_BYTES) {
                Ok(None) | Err(_) => break,
                Ok(Some(line)) => {
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if !trimmed.is_empty() {
                        let Some(entry) = LogEntry::parse_stream_line_for(trimmed, source) else {
                            continue;
                        };
                        match tx.try_send(LogStreamMsg::Line(entry)) {
                            Ok(()) => {}
                            Err(mpsc::TrySendError::Full(_)) => {
                                // Bounded backpressure: drop excess burst lines
                                // rather than growing memory unboundedly.
                            }
                            Err(mpsc::TrySendError::Disconnected(_)) => break,
                        }
                    }
                }
            }
        }
    }

    // Reap child process cleanly and surface non-zero exit if not stopped.
    let exit_status = reap_child_slot(&child_slot, stop.load(Ordering::SeqCst));
    if let Some(handle) = stderr_handle {
        let _ = handle.join();
    }
    if !stop.load(Ordering::SeqCst) {
        if let Some(status) = exit_status {
            if !status.success()
                && !saw_hard_perm_denied.load(Ordering::Relaxed)
                && !saw_follow_err_msg.load(Ordering::Relaxed)
            {
                let _ = tx.try_send(LogStreamMsg::Error(format!(
                    "journalctl exited with status {status}."
                )));
            }
        }
    }
    let _ = tx.try_send(LogStreamMsg::Ended);
}

impl App {
    pub(in crate::tui) fn open_logs_drawer(&mut self) {
        self.close_active_sheets();
        self.log('→', "streaming authentication logs in-TUI (journalctl)");
        self.logs_drawer = Some(LogsDrawer::spawn());
    }

    pub(in crate::tui) fn close_logs_drawer(&mut self) {
        if let Some(mut drawer) = self.logs_drawer.take() {
            drawer.stop_and_reap();
        }
    }

    pub(in crate::tui) fn prompt_sudo_logs_handoff(&mut self) {
        self.close_logs_drawer();
        self.log(
            '→',
            "sudo irlume logs: the daemon/PAM/keyring journal in one view",
        );
        self.confirm = Some((
            "Show authentication logs as administrator? Debug logs may contain sensitive measurements. Nothing is changed.".into(),
            "Show logs",
            ConfirmAct::Sus(Suspend::Logs),
        ));
    }

    pub(in crate::tui) fn handle_logs_drawer_key(&mut self, code: KeyCode, mods: KeyModifiers) {
        let filter_active = self.logs_drawer.as_ref().is_some_and(|d| d.filter_active);
        if filter_active {
            if let Some(d) = self.logs_drawer.as_mut() {
                d.feedback = None;
            }
            match code {
                KeyCode::Esc => {
                    if let Some(d) = self.logs_drawer.as_mut() {
                        if !d.filter_query.is_empty() {
                            d.apply_filter_change(|drawer| {
                                drawer.filter_query.clear();
                                drawer.filter_cursor.set(widgets::TextCursor::default());
                            });
                        } else {
                            d.filter_active = false;
                        }
                    }
                }
                KeyCode::Enter => {
                    if let Some(d) = self.logs_drawer.as_mut() {
                        d.filter_active = false;
                    }
                }
                _ => {
                    if let Some(d) = self.logs_drawer.as_mut() {
                        d.apply_filter_change(|drawer| {
                            let mut cur = drawer.filter_cursor.get();
                            let _ = cur.handle_key(&mut drawer.filter_query, code, mods, 128);
                            drawer.filter_cursor.set(cur);
                        });
                    }
                }
            }
            return;
        }

        if !matches!(code, KeyCode::Char('y')) {
            if let Some(d) = self.logs_drawer.as_mut() {
                d.feedback = None;
            }
        }
        match code {
            KeyCode::Esc => {
                let had_query = self
                    .logs_drawer
                    .as_ref()
                    .is_some_and(|d| !d.filter_query.is_empty());
                if had_query {
                    if let Some(d) = self.logs_drawer.as_mut() {
                        d.apply_filter_change(|drawer| {
                            drawer.filter_query.clear();
                            drawer.filter_cursor.set(widgets::TextCursor::default());
                        });
                    }
                } else {
                    self.close_logs_drawer();
                }
            }
            KeyCode::Char('/') => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    d.filter_active = true;
                    d.filter_cursor
                        .set(widgets::TextCursor::end_of(&d.filter_query));
                }
            }
            KeyCode::Char(' ') => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    d.toggle_follow();
                }
            }
            KeyCode::Char('h') => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    d.toggle_source();
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    d.move_selection(-1);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    d.move_selection(1);
                }
            }
            KeyCode::PageUp => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    let step = d.list_height.get().max(1) as isize;
                    d.move_selection(-step);
                }
            }
            KeyCode::PageDown => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    let step = d.list_height.get().max(1) as isize;
                    d.move_selection(step);
                }
            }
            KeyCode::Home => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    d.following = false;
                    d.selected = 0;
                    d.scroll = 0;
                }
            }
            KeyCode::End => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    d.following = true;
                    let len = d.filtered_indices().len();
                    let h = d.list_height.get().max(1);
                    d.selected = len.saturating_sub(1);
                    d.scroll = len.saturating_sub(h);
                }
            }
            KeyCode::Tab => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    let next = d.level_filter.next();
                    d.set_level_filter(next);
                }
            }
            KeyCode::Char('1') => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    d.set_level_filter(LogLevelFilter::All);
                }
            }
            KeyCode::Char('2') => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    d.set_level_filter(LogLevelFilter::Err);
                }
            }
            KeyCode::Char('3') => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    d.set_level_filter(LogLevelFilter::Warn);
                }
            }
            KeyCode::Char('4') => {
                if let Some(d) = self.logs_drawer.as_mut() {
                    d.set_level_filter(LogLevelFilter::Info);
                }
            }
            KeyCode::Char('y') => {
                let line = self
                    .logs_drawer
                    .as_ref()
                    .and_then(|d| d.selected_line().map(String::from));
                let feedback = if let Some(text) = line {
                    match self.copy_text_osc52("log line", &text, false) {
                        widgets::context_menu::CopyOutcome::SentToClipboard => {
                            ("Clipboard request sent (log line)".to_string(), false)
                        }
                        widgets::context_menu::CopyOutcome::Unavailable
                        | widgets::context_menu::CopyOutcome::FallbackLogged => (
                            "Clipboard unavailable (OSC 52 unsupported or > 512 B)".to_string(),
                            true,
                        ),
                    }
                } else {
                    self.show_toast("No log line selected", false);
                    ("No log line selected".to_string(), true)
                };
                if let Some(d) = self.logs_drawer.as_mut() {
                    d.feedback = Some(feedback);
                }
            }
            KeyCode::Char('q') => {
                self.request_quit();
            }
            KeyCode::Char('S') => {
                let denied = self
                    .logs_drawer
                    .as_ref()
                    .is_some_and(|d| d.permission_denied.is_some());
                if denied {
                    self.prompt_sudo_logs_handoff();
                }
            }
            _ => {}
        }
    }

    pub(in crate::tui) fn draw_logs_drawer(&self, f: &mut Frame) {
        let Some(drawer) = &self.logs_drawer else {
            return;
        };
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();

        let bounds = self.modal_bounds(f.area());
        let rect = sheet_bounds(bounds, 98, 28);
        let status_tag = if drawer.stream_error.is_some() && !drawer.streaming {
            "ERROR"
        } else if !drawer.streaming {
            "ENDED"
        } else if drawer.following {
            "LIVE"
        } else {
            "PAUSED"
        };
        let title = format!("Authentication Logs ({status_tag})");
        let inner = render_sheet_frame(self, f, rect, &title, Some(Click::CloseSheet));
        if inner.width < 18 || inner.height < 5 {
            return;
        }
        let theme = th();
        let has_perm_banner = drawer.permission_denied.is_some();
        let has_err_banner = drawer.stream_error.is_some();
        let has_feedback = drawer.feedback.is_some();
        let [pill_row, filter_row, banner_row, err_row, list_area, feedback_row, footer_row] =
            Layout::vertical([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(if has_perm_banner { 2 } else { 0 }),
                Constraint::Length(if has_err_banner { 1 } else { 0 }),
                Constraint::Min(2),
                Constraint::Length(u16::from(has_feedback)),
                Constraint::Length(1),
            ])
            .areas(inner);

        // Level filter pills + live/pause toggle.
        let mut px = pill_row.x;
        let mut pill_spans = Vec::new();
        for (idx, level) in LogLevelFilter::ALL.iter().copied().enumerate() {
            let text = format!(" {}:{} ", idx + 1, level.label());
            let w = u16::try_from(text.len()).unwrap_or(8);
            let p_rect = Rect::new(
                px,
                pill_row.y,
                w.min(pill_row.right().saturating_sub(px)),
                1,
            );
            let active = drawer.level_filter == level;
            let style = if active {
                theme.pill_active_style()
            } else if self.is_hovered(p_rect) {
                theme.chrome_pill_hover_style()
            } else {
                theme.pill_inactive_style()
            };
            if p_rect.width > 0 {
                self.hit(p_rect, Click::LogsLevel(level));
            }
            pill_spans.push(Span::styled(text, style));
            pill_spans.push(Span::raw(" "));
            px = px.saturating_add(w).saturating_add(1);
        }
        let src_btn = format!("[h] {}", drawer.source.label());
        let sw = u16::try_from(src_btn.len()).unwrap_or(12);
        let s_rect = Rect::new(
            px,
            pill_row.y,
            sw.min(pill_row.right().saturating_sub(px)),
            1,
        );
        let s_style = if self.is_hovered(s_rect) {
            button_hover_style()
        } else if drawer.source == LogSource::Helpers {
            theme.pill_active_style()
        } else {
            theme.pill_inactive_style()
        };
        if s_rect.width > 0 {
            self.hit(s_rect, Click::LogsToggleSource);
        }
        pill_spans.push(Span::styled(src_btn, s_style));
        pill_spans.push(Span::raw(" "));
        px = px.saturating_add(sw).saturating_add(1);

        if drawer.streaming {
            let follow_btn = if drawer.following {
                "[Space] Pause"
            } else {
                "[Space] Follow"
            };
            let fw = u16::try_from(follow_btn.len()).unwrap_or(14);
            let f_rect = Rect::new(
                px,
                pill_row.y,
                fw.min(pill_row.right().saturating_sub(px)),
                1,
            );
            let f_style = if self.is_hovered(f_rect) {
                button_hover_style()
            } else if drawer.following {
                Style::new().fg(theme.ok)
            } else {
                Style::new().fg(theme.warn)
            };
            if f_rect.width > 0 {
                self.hit(f_rect, Click::LogsToggleFollow);
            }
            pill_spans.push(Span::styled(follow_btn, f_style));
        } else {
            pill_spans.push(Span::styled("Stream ended", theme.muted_style()));
        }
        f.render_widget(Paragraph::new(Line::from(pill_spans)), pill_row);

        // `/` inline TextInput filter bar: clickable in idle, committed, and editing states.
        let prefix = "Filter (/): ";
        let prefix_w = u16::try_from(prefix.len()).unwrap_or(12);
        let field_w = usize::from(filter_row.width.saturating_sub(prefix_w)).max(1);
        let field_origin_x = filter_row.x.saturating_add(prefix_w);
        if drawer.filter_active {
            let mut cursor = drawer.filter_cursor.get();
            let rendered = cursor.render_line(
                &drawer.filter_query,
                false,
                field_w,
                Style::default(),
                Style::new().fg(theme.accent),
            );
            drawer.filter_cursor.set(cursor);
            let mut spans = vec![Span::styled(prefix, Style::new().fg(theme.accent))];
            spans.extend(rendered.line.spans);
            f.render_widget(Paragraph::new(Line::from(spans)), filter_row);
            if filter_row.width > prefix_w {
                self.hit(
                    filter_row,
                    Click::TextField {
                        kind: TextFieldKind::LogsFilter,
                        origin_x: field_origin_x,
                        scroll_cols: rendered.scroll_cols,
                        painted_caret_col: Some(rendered.caret_col),
                    },
                );
            }
        } else {
            let placeholder = if drawer.filter_query.is_empty() {
                "press / to filter lines"
            } else {
                drawer.filter_query.as_str()
            };
            let style = if drawer.filter_query.is_empty() {
                theme.muted_style()
            } else {
                Style::new().fg(theme.accent)
            };
            f.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(prefix, theme.muted_style()),
                    Span::styled(fit_columns(placeholder, field_w), style),
                ])),
                filter_row,
            );
            if filter_row.width > prefix_w {
                self.hit(
                    filter_row,
                    Click::TextField {
                        kind: TextFieldKind::LogsFilter,
                        origin_x: field_origin_x,
                        scroll_cols: 0,
                        painted_caret_col: None,
                    },
                );
            }
        }

        // Graceful sudo handoff banner ONLY on permission denied.
        if let Some(reason) = &drawer.permission_denied {
            let btn = "[S] Open logs as administrator (sudo)";
            let b_rect = Rect::new(
                banner_row.x,
                banner_row.y.saturating_add(1),
                u16::try_from(btn.len()).unwrap_or(36).min(banner_row.width),
                1,
            );
            let b_style = if self.is_hovered(b_rect) {
                button_hover_style()
            } else {
                Style::new().fg(theme.accent).add_modifier(Modifier::BOLD)
            };
            self.hit(b_rect, Click::LogsSudoHandoff);
            let lines = vec![
                clip_line(
                    Line::from(Span::styled(
                        format!("⚠ System journal restricted: {reason}"),
                        Style::new().fg(theme.warn),
                    )),
                    usize::from(banner_row.width),
                ),
                Line::from(Span::styled(btn, b_style)),
            ];
            f.render_widget(Paragraph::new(lines), banner_row);
        }

        // Dedicated stream error banner visible even when prior entries remain.
        if let Some(err) = &drawer.stream_error {
            let err_line = clip_line(
                Line::from(Span::styled(
                    format!("✕ Log stream error: {err}"),
                    Style::new().fg(theme.err),
                )),
                usize::from(err_row.width),
            );
            f.render_widget(Paragraph::new(err_line), err_row);
        }

        // Log lines viewport.
        let filtered = drawer.filtered_indices();
        let list_h = usize::from(list_area.height).max(1);
        drawer.list_height.set(list_h);
        if filtered.is_empty() {
            let empty_msg = if drawer.stream_error.is_some() {
                "Log stream stopped before any matching entries were retained."
            } else if drawer.permission_denied.is_some() {
                "No user-readable irlume journal lines. Use [S] above to view system logs with sudo."
            } else if drawer.entries.is_empty() {
                if drawer.streaming {
                    "Waiting for matching journal entries…"
                } else {
                    "No matching authentication journal entries found for this boot."
                }
            } else {
                "No log lines match the active level/text filter."
            };
            f.render_widget(
                Paragraph::new(Span::styled(empty_msg, theme.muted_style()))
                    .wrap(Wrap { trim: false }),
                list_area,
            );
        } else {
            let max_off = filtered.len().saturating_sub(list_h);
            let offset = drawer.sync_scroll_for_height(filtered.len(), list_h);
            let show_bar = max_off > 0 && list_area.width > 5;
            let text_w = usize::from(if show_bar {
                list_area.width.saturating_sub(2)
            } else {
                list_area.width
            });
            for (vis, &entry_idx) in filtered.iter().skip(offset).take(list_h).enumerate() {
                let row_idx = offset + vis;
                let entry = &drawer.entries[entry_idx];
                let y = list_area.y.saturating_add(vis as u16);
                let row_rect = Rect::new(list_area.x, y, text_w as u16, 1);
                let is_sel = row_idx == drawer.selected;
                let (tag, col) = match entry.level {
                    LogLevel::Err => ("ERR ", theme.err),
                    LogLevel::Warn => ("WRN ", theme.warn),
                    LogLevel::Info => ("INF ", theme.muted),
                };
                let line = Line::from(vec![
                    Span::styled(tag, Style::new().fg(col)),
                    Span::raw(entry.text.clone()),
                ]);
                let styled = if is_sel {
                    clip_line(line, text_w).style(list_selection_style())
                } else if self.is_hovered(row_rect) {
                    clip_line(line, text_w).style(hover_style())
                } else {
                    clip_line(line, text_w)
                };
                f.render_widget(Paragraph::new(styled), row_rect);
                self.hit(row_rect, Click::LogsRow(row_idx));
            }
            if show_bar {
                let track = Rect::new(
                    list_area.right().saturating_sub(1),
                    list_area.y,
                    1,
                    list_area.height,
                );
                let mut sb = ScrollbarState::new(max_off.saturating_add(1)).position(offset);
                let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                    .begin_symbol(None)
                    .end_symbol(None)
                    .track_symbol(Some("│"))
                    .thumb_symbol("█")
                    .thumb_style(Style::new().fg(theme.accent))
                    .track_style(theme.muted_style());
                f.render_stateful_widget(bar, track, &mut sb);
                self.register_drag(
                    track,
                    DragTarget::ModalScrollbar {
                        kind: ScrollbarKind::LogsDrawer,
                        track,
                        max: max_off,
                    },
                );
                let h = track.height;
                for r in 0..h {
                    let target = if h <= 1 {
                        0
                    } else {
                        (usize::from(r) * max_off) / usize::from(h - 1)
                    };
                    self.hit(
                        Rect::new(track.x, track.y.saturating_add(r), 1, 1),
                        Click::ScrollLogsDrawer(target),
                    );
                }
            }
        }

        if let Some((msg, is_warn)) = &drawer.feedback {
            let (glyph, style) = if *is_warn {
                ("⚠ ", Style::new().fg(theme.warn))
            } else {
                ("● ", Style::new().fg(theme.ok))
            };
            let fb_line = clip_line(
                Line::from(vec![
                    Span::styled(glyph, style.add_modifier(Modifier::BOLD)),
                    Span::styled(msg.clone(), style),
                ]),
                usize::from(feedback_row.width),
            );
            f.render_widget(Paragraph::new(fb_line), feedback_row);
        }

        let footer_text = if drawer.filter_active {
            let esc_hint = if drawer.filter_query.is_empty() {
                "Esc leave filter"
            } else {
                "Esc clear"
            };
            format!(
                "{}/{} lines · Enter apply · {esc_hint}",
                filtered.len(),
                drawer.entries.len()
            )
        } else {
            let space_hint = if !drawer.streaming {
                ""
            } else if drawer.following {
                " · Space pause"
            } else {
                " · Space follow"
            };
            let esc_hint = if drawer.filter_query.is_empty() {
                "Esc close"
            } else {
                "Esc clear filter"
            };
            format!(
                "{}/{} lines · / filter · 1-4 level · h source{space_hint} · y copy · {esc_hint}",
                filtered.len(),
                drawer.entries.len()
            )
        };
        f.render_widget(
            Paragraph::new(clip_line(
                Line::from(Span::styled(footer_text, theme.muted_style())),
                usize::from(footer_row.width),
            )),
            footer_row,
        );
    }
}
