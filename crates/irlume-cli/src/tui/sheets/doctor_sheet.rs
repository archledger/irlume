// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! In-TUI interactive Full Diagnostics inspector sheet (`DoctorSheet`).
//!
//! Elevates Diagnostics `[d]` off-thread via `doctor_report::Mode::Collect`
//! without leaving the alternate screen. Supports `All` / `Fail` / `Warn` /
//! `Unknown` filter chips, keyboard + mouse-wheel scrolling, expandable check diagnosis
//! & remediation, and gated OSC 52 copy of suggested fix commands.

use super::super::*;
use super::camera_diag_sheet::draw_sheet_scrollbar;
use super::{render_sheet_frame, sheet_bounds};
use crate::doctor_report::{
    Check as DoctorCheck, CheckReason, Note as DoctorNote, Report as DoctorReport,
    State as DoctorState,
};
use ratatui::widgets::{Scrollbar, ScrollbarOrientation, ScrollbarState};
use std::cell::Cell;
use std::sync::mpsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum DoctorFilter {
    All,
    Fail,
    Warn,
    Unknown,
}

impl DoctorFilter {
    pub(in crate::tui) const ALL: [Self; 4] = [Self::All, Self::Fail, Self::Warn, Self::Unknown];

    pub(in crate::tui) const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Fail => "Fail",
            Self::Warn => "Warn",
            Self::Unknown => "Unknown",
        }
    }

    pub(in crate::tui) const fn next(self) -> Self {
        match self {
            Self::All => Self::Fail,
            Self::Fail => Self::Warn,
            Self::Warn => Self::Unknown,
            Self::Unknown => Self::All,
        }
    }

    pub(in crate::tui) const fn prev(self) -> Self {
        match self {
            Self::All => Self::Unknown,
            Self::Fail => Self::All,
            Self::Warn => Self::Fail,
            Self::Unknown => Self::Warn,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::tui) struct DoctorCheckRow {
    pub id: String,
    pub state: DoctorState,
    pub detail: Option<String>,
    pub reason: Option<CheckReason>,
    pub fix_command: Option<String>,
}

impl DoctorCheckRow {
    #[cfg(test)]
    pub(in crate::tui) fn from_report_check(check: DoctorCheck) -> Self {
        Self::from_report_check_for_user(check, None)
    }

    pub(in crate::tui) fn from_report_check_for_user(
        check: DoctorCheck,
        target_user: Option<&str>,
    ) -> Self {
        let fix_command = extract_fix_command_with_reason_for_user(
            check.id,
            check.detail.as_deref(),
            check.state,
            check.reason,
            target_user,
        );
        Self {
            id: check.id.to_string(),
            state: check.state,
            detail: check.detail.map(|d| printable(&d)),
            reason: check.reason,
            fix_command,
        }
    }

    pub(in crate::tui) fn title(&self) -> String {
        let mut out = String::with_capacity(self.id.len());
        let mut cap = true;
        for ch in self.id.chars() {
            if ch == '_' || ch == '-' || ch == '.' {
                out.push(' ');
                cap = true;
            } else if cap {
                out.extend(ch.to_uppercase());
                cap = false;
            } else {
                out.push(ch);
            }
        }
        out
    }
}

fn has_shell_metacharacters(text: &str) -> bool {
    text.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '<' | '>'
                    | ';'
                    | '|'
                    | '&'
                    | '`'
                    | '$'
                    | '\n'
                    | '\r'
                    | '('
                    | ')'
                    | '\''
                    | '"'
                    | '\\'
            )
    })
}

fn is_safe_cli_token(token: &str) -> bool {
    !token.is_empty()
        && !token.contains("..")
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':' | '='))
}

fn is_optional_user_flag(tail: &[&str]) -> bool {
    match tail {
        [] => true,
        [flag, user] if *flag == "--user" => is_safe_cli_token(user) && !user.starts_with('-'),
        _ => false,
    }
}

fn is_safe_fingerprint_enable_tail(tail: &[&str]) -> bool {
    let mut i = 0;
    let mut saw_fp_only = false;
    let mut saw_user = false;
    while i < tail.len() {
        let cur = tail[i];
        if cur == "--fingerprint-only" && !saw_fp_only {
            saw_fp_only = true;
            i += 1;
        } else if cur == "--user" && !saw_user {
            let Some(user) = tail.get(i + 1) else {
                return false;
            };
            if !is_safe_cli_token(user) || user.starts_with('-') {
                return false;
            }
            saw_user = true;
            i += 2;
        } else {
            return false;
        }
    }
    true
}

fn is_safe_irlume_fix_args(tokens: &[&str]) -> bool {
    const LOGIN_ENABLE_FLAGS: &[&str] = &["--apply", "--with-sudo", "--with-polkit"];
    let Some((&subcmd, rest)) = tokens.split_first() else {
        return false;
    };
    match subcmd {
        "doctor" | "enroll" | "reseal" | "status" | "diag" | "deps" | "camera-tune"
        | "camera-mode" => is_optional_user_flag(rest),
        "recovery" => matches!(
            rest,
            ["setup" | "restore" | "status", tail @ ..] if is_optional_user_flag(tail)
        ),
        "keyring" => matches!(
            rest,
            ["arm" | "status", tail @ ..] if is_optional_user_flag(tail)
        ),
        "profiles" => matches!(
            rest,
            ["list", tail @ ..] | ["eyes-open", "off", tail @ ..] if is_optional_user_flag(tail)
        ),
        "retry" => matches!(
            rest,
            ["status", tail @ ..] if is_optional_user_flag(tail)
        ),
        "fingerprint" => match rest {
            ["add" | "verify" | "status", tail @ ..] => is_optional_user_flag(tail),
            ["enable", tail @ ..] => is_safe_fingerprint_enable_tail(tail),
            _ => false,
        },
        "auth" => matches!(
            rest,
            ["test", tail @ ..]
                | ["sensor", "status" | "preflight", tail @ ..]
                | ["backend", "status", tail @ ..]
                | ["consent", "status", tail @ ..]
                if is_optional_user_flag(tail)
        ),
        "login" => match rest {
            ["enable", tail @ ..] => {
                tail.contains(&"--apply") && tail.iter().all(|tok| LOGIN_ENABLE_FLAGS.contains(tok))
            }
            ["reconcile"] | ["status"] => true,
            _ => false,
        },
        "selinux" => matches!(rest, ["load"] | ["status"]),
        "bitwarden" => matches!(rest, ["setup", "--apply"] | ["status"]),
        "ir-setup" => rest.is_empty() || rest == ["--dry-run"],
        "logs" => rest == ["debug", "off"],
        "camera" => matches!(rest, ["census"] | ["diagnostics"]),
        "config" => match rest {
            ["list"] => true,
            ["get", key] => is_safe_cli_token(key) && !key.starts_with('-'),
            _ => false,
        },
        _ => false,
    }
}

fn is_safe_systemctl_fix_args(args: &[&str]) -> bool {
    let Some((&action, mut rest)) = args.split_first() else {
        return false;
    };
    if !matches!(
        action,
        "restart" | "start" | "enable" | "reload" | "status" | "is-active"
    ) {
        return false;
    }
    if action == "enable" && rest.first() == Some(&"--now") {
        rest = &rest[1..];
    }
    matches!(
        rest,
        [unit]
            if matches!(
                *unit,
                "irlumed"
                    | "irlumed.service"
                    | "irlume-reconcile.path"
                    | "irlume-reconcile.service"
                    | "fprintd"
                    | "fprintd.service"
            )
    )
}

fn is_safe_journalctl_fix_args(tokens: &[&str]) -> bool {
    const STANDALONE: &[&str] = &["-b", "--no-pager"];
    const LINES_FLAGS: &[&str] = &["-n", "--lines"];
    const UNITS: &[&str] = &[
        "irlumed",
        "irlumed.service",
        "irlume-reconcile.service",
        "fprintd",
        "fprintd.service",
    ];
    if tokens.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < tokens.len() {
        let cur = tokens[i];
        if STANDALONE.contains(&cur) {
            i += 1;
        } else if cur == "-u" {
            let Some(unit) = tokens.get(i + 1) else {
                return false;
            };
            if !UNITS.contains(unit) {
                return false;
            }
            i += 2;
        } else if LINES_FLAGS.contains(&cur) {
            let Some(val) = tokens.get(i + 1) else {
                return false;
            };
            if val.is_empty() || !val.chars().all(|c| c.is_ascii_digit()) {
                return false;
            }
            i += 2;
        } else if cur == "--since" {
            let Some(val) = tokens.get(i + 1) else {
                return false;
            };
            if !is_safe_cli_token(val) {
                return false;
            }
            i += 2;
        } else {
            return false;
        }
    }
    true
}

fn is_safe_faillock_fix_args(tokens: &[&str]) -> bool {
    let mut i = 0;
    let mut saw_user = false;
    while i < tokens.len() {
        let cur = tokens[i];
        if cur == "--user" {
            let Some(user) = tokens.get(i + 1) else {
                return false;
            };
            if !is_safe_cli_token(user) || user.starts_with('-') {
                return false;
            }
            saw_user = true;
            i += 2;
        } else if cur == "--reset" {
            i += 1;
        } else {
            return false;
        }
    }
    saw_user
}

fn is_safe_tpm2_evictcontrol_args(args: &[&str]) -> bool {
    matches!(
        args,
        ["-C", "o", "-c", handle]
            if handle
                .strip_prefix("0x")
                .is_some_and(|hex| {
                    hex.len() == 8
                        && hex.starts_with("81")
                        && hex.chars().all(|c| c.is_ascii_hexdigit())
                })
    )
}

fn is_safe_tpm2_dictionarylockout_args(args: &[&str]) -> bool {
    let Some((&first, rest)) = args.split_first() else {
        return false;
    };
    if first != "--clear-lockout" {
        return false;
    }
    rest.iter().all(|arg| *arg == "--auth=file:-")
}

fn is_safe_mokutil_fix_args(args: &[&str]) -> bool {
    matches!(args, ["--enable-validation"] | ["--sb-state"])
}

pub(in crate::tui) fn is_safe_cli_fix(candidate: &str) -> bool {
    if has_shell_metacharacters(candidate) {
        return false;
    }
    let tokens: Vec<&str> = candidate.split_whitespace().collect();
    if tokens.is_empty() {
        return false;
    }
    // Only a bare leading `sudo` (never `sudo -s`, `sudo -u`, etc.) is allowed.
    let (with_sudo, rest) = if tokens[0] == "sudo" {
        (true, &tokens[1..])
    } else {
        (false, &tokens[..])
    };
    let Some((&program, args)) = rest.split_first() else {
        return false;
    };
    if args.is_empty() {
        return false;
    }
    match program {
        "irlume" => is_safe_irlume_fix_args(args),
        "systemctl" => is_safe_systemctl_fix_args(args),
        "journalctl" => is_safe_journalctl_fix_args(args),
        "faillock" => is_safe_faillock_fix_args(args),
        "tpm2_evictcontrol" => is_safe_tpm2_evictcontrol_args(args),
        "tpm2_dictionarylockout" => is_safe_tpm2_dictionarylockout_args(args),
        "mokutil" => is_safe_mokutil_fix_args(args),
        "dnf" => with_sudo && args == ["reinstall", "irlume"],
        "rpm-ostree" => {
            with_sudo && matches!(args, ["upgrade"] | ["install", "irlume-bitwarden-polkit"])
        }
        "bootc" => with_sudo && args == ["upgrade"],
        "transactional-update" => with_sudo && args == ["pkg", "in", "--force", "irlume"],
        "apt" | "apt-get" => with_sudo && args == ["install", "--reinstall", "irlume"],
        "pacman" => with_sudo && args == ["-S", "irlume"],
        "aa-enforce" => {
            with_sudo
                && matches!(
                    args,
                    ["/etc/apparmor.d/usr.bin.irlumed"] | ["/etc/apparmor.d/usr.local.bin.irlumed"]
                )
        }
        "apparmor_parser" => {
            with_sudo
                && matches!(
                    args,
                    ["-r", "/etc/apparmor.d/usr.bin.irlumed"]
                        | ["-r", "/etc/apparmor.d/usr.local.bin.irlumed"]
                )
        }
        _ => false,
    }
}

/// True when a validated remediation command targets a specific account and
/// accepts `--user <account>` (matching `diagnostics.rs:1134-1148`).
fn is_per_user_cli_fix(cmd: &str) -> bool {
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    let rest = if tokens.first() == Some(&"sudo") {
        &tokens[1..]
    } else {
        &tokens[..]
    };
    if rest.first() != Some(&"irlume") {
        return false;
    }
    let args = &rest[1..];
    match args.first().copied() {
        Some(
            "enroll" | "recovery" | "keyring" | "reseal" | "profiles" | "retry" | "doctor"
            | "status" | "diag",
        ) => true,
        Some("fingerprint") => matches!(
            args.get(1).copied(),
            Some("add" | "verify" | "reset" | "status" | "enable")
        ),
        Some("auth") => {
            matches!(args.get(1).copied(), Some("test"))
                || (args.get(1).copied() == Some("sensor")
                    && args.get(2).copied() == Some("preflight"))
        }
        _ => false,
    }
}

/// Append a shell-single-quoted `--user '<user>'` argument to per-user
/// remediation commands when they do not already name `--user`.
pub(in crate::tui) fn scope_fix_command_to_user(cmd: &str, target_user: &str) -> String {
    if target_user.is_empty()
        || target_user
            .chars()
            .any(widgets::text_input::is_disallowed_input_char)
        || !is_per_user_cli_fix(cmd)
        || cmd
            .split_whitespace()
            .any(|tok| tok == "--user" || tok.starts_with("--user="))
    {
        return cmd.to_string();
    }
    format!(
        "{cmd} --user {}",
        crate::enroll_cmd::shell_single_quote(target_user)
    )
}

/// Extract a strictly safe, copyable CLI command from a `Fix::Manual` advisory.
///
/// Rejects prose-only strings and any input containing shell metacharacters,
/// backticks, or newlines (so English warnings citing destructive commands in
/// backticks are never extracted as runnable fixes).
pub(in crate::tui) fn extract_manual_cli_fix(text: &str) -> Option<String> {
    if has_shell_metacharacters(text) {
        return None;
    }
    let trimmed = text.trim();
    if is_safe_cli_fix(trimmed) {
        return Some(printable(trimmed));
    }
    let lower = trimmed.to_ascii_lowercase();
    for marker in [
        "fix:",
        "clear it:",
        "enable it:",
        "enforce it:",
        "re-wire with:",
        "restore the packaged build with:",
    ] {
        if let Some(pos) = lower.find(marker) {
            let candidate = trimmed[pos + marker.len()..].trim().trim_end_matches('.');
            if is_safe_cli_fix(candidate) {
                return Some(printable(candidate));
            }
        }
    }
    None
}

/// True when the prose immediately surrounding a backticked command states
/// that running it does not apply or will not help (for example,
/// "`irlume login enable` does not change that").
fn is_negated_backtick_command(before: &str, after: &str) -> bool {
    let after_lower = after
        .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | ':' | ';'))
        .to_ascii_lowercase();
    if [
        "does not",
        "doesn't",
        "will not",
        "won't",
        "cannot",
        "can't",
        "has no effect",
        "leaves it",
        "refuses",
        "is not supported",
        "is unavailable",
    ]
    .iter()
    .any(|prefix| after_lower.starts_with(prefix))
    {
        return true;
    }
    let before_lower = before.trim_end().to_ascii_lowercase();
    [
        "do not run",
        "don't run",
        "never run",
        "avoid",
        "instead of",
        "rather than",
        "re-running",
        "without running",
    ]
    .iter()
    .any(|suffix| before_lower.ends_with(suffix))
}

/// True when a check detail or attached doctor note explains a non-actionable
/// exclusion condition where neither extracted commands nor synthesized default
/// CLI fallbacks (such as `sudo irlume login reconcile`) should be offered:
/// remote-seat LightDM exclusions, declarative NixOS PAM ownership, unsupported
/// display managers, or explicit command negations.
fn suppresses_cli_fix(id: &str, text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("on nixos the system configuration owns")
        || lower.contains("services.irlume.pam.services")
        || lower.contains("keeps face off")
        || lower.contains("keeps face and fingerprint off")
        || lower.contains("serves remote login screens")
        || lower.contains("no pam wiring recipe for the active display manager")
    {
        return true;
    }
    (id.contains("login") || id.contains("pam") || id == "display-manager")
        && (lower.contains("does not change that") || lower.contains("will not change"))
}

/// Extract a strictly allowlisted CLI remediation command directly from a
/// single trusted doctor note or check detail string (without synthesizing a
/// default fallback).
fn extract_safe_command_from_text(text: &str) -> Option<String> {
    let mut offset = 0usize;
    while let Some(rel_start) = text[offset..].find('`') {
        let start = offset + rel_start;
        let after_open = &text[start + 1..];
        let Some(rel_end) = after_open.find('`') else {
            break;
        };
        let end = start + 1 + rel_end;
        let candidate = after_open[..rel_end].trim();
        let before = &text[..start];
        let after = &text[end + 1..];
        if is_safe_cli_fix(candidate) && !is_negated_backtick_command(before, after) {
            return Some(printable(candidate));
        }
        offset = end + 1;
    }
    // Also support plain `fix:`, `clear it:`, `enable it:`, `enable with:`,
    // `re-wire with:`, and `restore the packaged build with:` advisories.
    let lower = text.to_ascii_lowercase();
    for marker in [
        "fix:",
        "clear it:",
        "enable it:",
        "enable with:",
        "enforce it:",
        "re-wire with:",
        "restore the packaged build with:",
    ] {
        if let Some(pos) = lower.find(marker) {
            let after = text[pos + marker.len()..].trim();
            let candidate = after
                .split([';', '\n', '\r', '·'])
                .next()
                .unwrap_or("")
                .trim()
                .trim_end_matches('.');
            if is_safe_cli_fix(candidate) {
                return Some(printable(candidate));
            }
        }
    }
    None
}

fn default_fix_command(
    id: &str,
    state: DoctorState,
    reason: Option<CheckReason>,
    detail: Option<&str>,
) -> Option<String> {
    let lower_detail = detail.map(str::to_ascii_lowercase).unwrap_or_default();
    if lower_detail.contains("template key observation complete") {
        return None;
    }
    if id == "install-origin" && lower_detail.contains("pending reboot") {
        return None;
    }
    match state {
        DoctorState::Fail | DoctorState::Warn => {
            if id.contains("daemon") || id.contains("service") {
                Some("sudo systemctl restart irlumed".into())
            } else if id.contains("selinux") {
                Some("sudo irlume selinux load".into())
            } else if id.contains("pam") || id.contains("login") {
                Some("sudo irlume login reconcile".into())
            } else if reason == Some(CheckReason::RequiresAdmin)
                || id.contains("tpm")
                || id.contains("lockout")
            {
                Some("sudo irlume doctor".into())
            } else {
                Some("irlume doctor".into())
            }
        }
        DoctorState::Unknown => {
            if reason == Some(CheckReason::RequiresAdmin)
                || lower_detail.contains("needs root")
                || lower_detail.contains("requires root")
                || lower_detail.contains("administrator")
            {
                Some("sudo irlume doctor".into())
            } else {
                None
            }
        }
        DoctorState::Pass | DoctorState::Info => None,
    }
}

/// Extract a share-safe suggested CLI fix command from a doctor check's detail
/// (preferring a backtick-quoted or `fix:` allowlisted command), or synthesize
/// a safe default remediation command for failing/warning checks.
#[cfg(test)]
pub(in crate::tui) fn extract_fix_command(
    id: &str,
    detail: Option<&str>,
    state: DoctorState,
) -> Option<String> {
    extract_fix_command_with_reason_for_user(id, detail, state, None, None)
}

/// Extract a share-safe suggested CLI fix command from a doctor check's detail
/// and append a shell-single-quoted `--user '<target_user>'` flag to per-user
/// commands when `target_user` is provided.
pub(in crate::tui) fn extract_fix_command_for_user(
    id: &str,
    detail: Option<&str>,
    state: DoctorState,
    target_user: Option<&str>,
) -> Option<String> {
    extract_fix_command_with_reason_for_user(id, detail, state, None, target_user)
}

pub(in crate::tui) fn extract_fix_command_with_reason_for_user(
    id: &str,
    detail: Option<&str>,
    state: DoctorState,
    reason: Option<CheckReason>,
    target_user: Option<&str>,
) -> Option<String> {
    if detail.is_some_and(|d| suppresses_cli_fix(id, d)) {
        return None;
    }
    let base = detail
        .and_then(extract_safe_command_from_text)
        .or_else(|| default_fix_command(id, state, reason, detail))?;
    Some(match target_user {
        Some(user) => scope_fix_command_to_user(&base, user),
        None => base,
    })
}

fn is_non_diagnostic_note(clean: &str, body_lower: &str, is_warn: bool, is_fail: bool) -> bool {
    if is_warn || is_fail {
        return false;
    }
    body_lower == "models:"
        || body_lower.starts_with("summary:")
        || body_lower.ends_with("is healthy")
        || (clean.contains('✓')
            && !body_lower.contains("not set")
            && !body_lower.contains("missing"))
}

fn check_matches_pre_note(id: &str, body_lower: &str) -> bool {
    match id {
        "polkit-helper-sandbox" => body_lower.contains("polkit helper sandbox"),
        "pam-faillock" => body_lower.starts_with("pam_faillock ("),
        "tpm" => body_lower.starts_with("tpm"),
        "secure-boot" => body_lower.starts_with("secure boot:"),
        "templates" => body_lower.starts_with("templates ("),
        "recovery-passphrase" => {
            body_lower.contains("recovery passphrase") || body_lower.starts_with("templates (")
        }
        "camera-groups" => {
            body_lower.starts_with("camera group") && !body_lower.ends_with("is healthy")
        }
        "install-hygiene" => {
            body_lower.contains("stray file")
                || body_lower.contains("differs from the packaged")
                || body_lower.contains("shadows the packaged")
                || body_lower.starts_with("/usr/")
                || body_lower.starts_with("/lib/")
        }
        _ => false,
    }
}

fn is_standalone_advisory_text(body_lower: &str) -> bool {
    body_lower.contains("fprint") || body_lower.starts_with("bitwarden ")
}

fn accepts_post_note(id: &str, body_lower: &str) -> bool {
    match id {
        "models" => body_lower.contains("not found"),
        "ir-calibration"
        | "login-wiring"
        | "display-manager"
        | "pam-regeneration-guard"
        | "camera-nodes" => true,
        // Known pre-note or note-less checks must never claim a trailing note
        // (such as a standalone fprintd or Bitwarden advisory).
        "polkit-helper-sandbox"
        | "pam-faillock"
        | "tpm"
        | "secure-boot"
        | "templates"
        | "recovery-passphrase"
        | "camera-groups"
        | "install-hygiene"
        | "keyring-secrets"
        | "keyring-os-upgrade"
        | "polkit-app-prompts"
        | "fingerprint-reader" => false,
        _ => !is_standalone_advisory_text(body_lower),
    }
}

fn is_install_hygiene_raw_path_note(clean: &str, body_lower: &str) -> bool {
    !clean.starts_with("[doctor]")
        || ((body_lower.starts_with("/usr/") || body_lower.starts_with("/lib/"))
            && !body_lower.contains("differs from the packaged")
            && !body_lower.contains("shadows the packaged"))
}

fn attach_detail_to_row(
    row: &mut DoctorCheckRow,
    has_explicit_fix: &mut bool,
    clean: &str,
    text: &str,
    body_lower: &str,
    target_user: Option<&str>,
) {
    match &mut row.detail {
        Some(existing) if !existing.is_empty() => {
            existing.push_str(" · ");
            existing.push_str(text);
        }
        _ => {
            row.detail = Some(text.to_string());
        }
    }
    if row.id == "camera-nodes" && !clean.starts_with("[doctor]") {
        // Never scrape raw hardware-census device lines attached to `camera-nodes`.
        return;
    }
    if row.id == "install-hygiene"
        && (is_install_hygiene_raw_path_note(clean, body_lower)
            || body_lower.contains("stray file")
            || body_lower.contains("shadows the packaged"))
    {
        // Never scrape raw filesystem paths (for example stray filenames
        // under `/usr/local/bin`) or report-only stray/shadow notices for
        // copyable commands.
        if !*has_explicit_fix {
            row.fix_command = None;
        }
        return;
    }
    if suppresses_cli_fix(&row.id, text) {
        *has_explicit_fix = true;
        row.fix_command = None;
        return;
    }
    if !*has_explicit_fix {
        if let Some(base) = extract_safe_command_from_text(text) {
            *has_explicit_fix = true;
            row.fix_command = Some(match target_user {
                Some(user) => scope_fix_command_to_user(&base, user),
                None => base,
            });
        }
    }
}

/// Merge structured `doctor` checks with human `dout!` diagnostic lines:
/// - Attach explanatory `dout!` lines (even without `⚠`/`✗`, such as
///   `ir-calibration`, `pam-faillock`, `camera-groups`, `models`, `tpm`,
///   `secure-boot`, and `recovery-passphrase`) directly onto their adjacent
///   detail-less `Warn`/`Fail`/`Unknown` check and recompute `fix_command`.
/// - Surface standalone non-check advisories (such as stale `fprintd` claims,
///   `pam_faillock` cohabitation warnings, or missing Bitwarden polkit action)
///   as `diagnostic-advisory` rows without duplicating structured check details.
#[cfg(test)]
pub(in crate::tui) fn rows_from_report(
    checks: Vec<DoctorCheck>,
    notes: Vec<DoctorNote>,
) -> Vec<DoctorCheckRow> {
    rows_from_report_for_user(checks, notes, None)
}

/// Merge structured `doctor` checks with human `dout!` diagnostic lines while
/// preserving `target_user` on per-user remediation commands (for example
/// `sudo irlume enroll --user '<user>'` and `irlume recovery setup --user '<user>'`).
pub(in crate::tui) fn rows_from_report_for_user(
    checks: Vec<DoctorCheck>,
    notes: Vec<DoctorNote>,
    target_user: Option<&str>,
) -> Vec<DoctorCheckRow> {
    let structured: Vec<bool> = checks.iter().map(|c| c.detail.is_some()).collect();
    let mut explicit_fix: Vec<bool> = checks
        .iter()
        .map(|c| {
            c.detail
                .as_deref()
                .and_then(extract_safe_command_from_text)
                .is_some()
        })
        .collect();
    let mut rows: Vec<DoctorCheckRow> = checks
        .into_iter()
        .map(|check| DoctorCheckRow::from_report_check_for_user(check, target_user))
        .collect();
    let structured_details: Vec<String> = rows
        .iter()
        .enumerate()
        .filter(|(idx, _)| structured[*idx])
        .filter_map(|(_, r)| r.detail.as_deref())
        .map(|d| d.to_ascii_lowercase())
        .collect();
    let check_count = rows.len();
    let needs_detail = |idx: usize, rows: &[DoctorCheckRow]| -> bool {
        idx < check_count
            && !structured[idx]
            && matches!(
                rows[idx].state,
                DoctorState::Warn | DoctorState::Fail | DoctorState::Unknown
            )
    };
    let mut seen_notes: Vec<String> = Vec::new();
    for note in notes {
        let collapsed: String = note.text.split_whitespace().collect::<Vec<_>>().join(" ");
        let clean = printable(&collapsed);
        let is_fail = clean.contains('✗');
        let is_warn = clean.contains('⚠');
        let body = clean
            .trim_start_matches("[doctor]")
            .trim()
            .trim_start_matches(['⚠', '✗', '⠿', '·'])
            .trim()
            .to_string();
        if body.is_empty() {
            continue;
        }
        let body_lower = body.to_ascii_lowercase();
        if is_non_diagnostic_note(&clean, &body_lower, is_warn, is_fail) {
            continue;
        }
        if seen_notes.iter().any(|s| s == &body_lower) {
            continue;
        }
        // Skip `dout!` lines already represented inside an existing structured
        // check's detail so we never duplicate structured checks as advisories.
        let probe: String = body_lower.chars().take(36).collect();
        let adjacent_structured_dup = |idx: usize| -> bool {
            if idx >= check_count || !structured[idx] {
                return false;
            }
            let Some(detail) = rows[idx].detail.as_deref() else {
                return false;
            };
            let d_lower = detail.to_ascii_lowercase();
            (!probe.is_empty() && d_lower.contains(&probe))
                || (d_lower.len() >= 12 && body_lower.contains(&d_lower))
                || (rows[idx].id == "login-overrides" && body_lower.starts_with("login override "))
                || (rows[idx].id == "secure-boot" && body_lower.starts_with("secure boot:"))
        };
        let dup_adjacent = note
            .after_checks
            .checked_sub(1)
            .is_some_and(adjacent_structured_dup)
            || adjacent_structured_dup(note.after_checks);
        let dup_global = !probe.is_empty() && structured_details.iter().any(|d| d.contains(&probe));
        if dup_adjacent || dup_global {
            continue;
        }
        seen_notes.push(body_lower.clone());

        // 1. Pre-check explanations emitted immediately before `report.check(...)`.
        let next = note.after_checks;
        let mut attached = false;
        if next < check_count
            && needs_detail(next, &rows)
            && check_matches_pre_note(&rows[next].id, &body_lower)
        {
            attach_detail_to_row(
                &mut rows[next],
                &mut explicit_fix[next],
                &clean,
                &body,
                &body_lower,
                target_user,
            );
            attached = true;
        }
        // `templates` and `recovery-passphrase` share the single pre-check
        // `[doctor] templates ({user}): ... · recovery passphrase ...` summary.
        if next + 1 < check_count
            && rows[next].id == "templates"
            && rows[next + 1].id == "recovery-passphrase"
            && needs_detail(next + 1, &rows)
            && check_matches_pre_note("recovery-passphrase", &body_lower)
        {
            attach_detail_to_row(
                &mut rows[next + 1],
                &mut explicit_fix[next + 1],
                &clean,
                &body,
                &body_lower,
                target_user,
            );
            attached = true;
        }
        if attached {
            continue;
        }

        // 2. Post-check explanations emitted immediately after `report.check(...)`
        //    (e.g. `ir-calibration`, `login-wiring`, `display-manager`,
        //    `pam-regeneration-guard`, and missing `models`).
        if let Some(prev) = note.after_checks.checked_sub(1) {
            if needs_detail(prev, &rows) && accepts_post_note(&rows[prev].id, &body_lower) {
                attach_detail_to_row(
                    &mut rows[prev],
                    &mut explicit_fix[prev],
                    &clean,
                    &body,
                    &body_lower,
                    target_user,
                );
                continue;
            }
        }

        // 3. Standalone non-check warning/error/fix advisories.
        if !is_fail && !is_warn && !body_lower.contains("fix:") {
            continue;
        }
        let state = if is_fail {
            DoctorState::Fail
        } else {
            DoctorState::Warn
        };
        // Never scrape raw/unprefixed hardware-census lines (for example USB
        // camera names or `[doctor] fingerprint reader: <device>`) for copyable
        // commands. The static stale-fprintd warning is the sole unprefixed
        // standalone advisory with a trusted remediation command.
        let trusted_advisory_for_scrape = (clean.starts_with("[doctor]")
            || body_lower.starts_with("the reader is held by a stale fprintd claim"))
            && !body_lower.starts_with("fingerprint reader:")
            && !body_lower.contains("stray file");
        let fix_command = if trusted_advisory_for_scrape {
            extract_fix_command_for_user("diagnostic-advisory", Some(&body), state, target_user)
        } else {
            None
        };
        rows.push(DoctorCheckRow {
            id: "diagnostic-advisory".into(),
            state,
            reason: None,
            detail: Some(body),
            fix_command,
        });
    }
    rows
}

pub(in crate::tui) struct DoctorSheet {
    pub loading: bool,
    pub error: Option<String>,
    pub checks: Vec<DoctorCheckRow>,
    pub filter: DoctorFilter,
    pub selected: usize,
    pub scroll: Cell<usize>,
    pub expanded: bool,
    pub detail_scroll: u16,
    pub detail_max_scroll: Cell<u16>,
    pub detail_rect: Cell<Rect>,
    pub rx: Option<mpsc::Receiver<Vec<DoctorCheckRow>>>,
    pub list_height: Cell<usize>,
    pub user: String,
    /// Inline status result for sheet-local actions such as `[y]` copy so
    /// feedback never expires invisibly behind the sheet.
    pub feedback: Option<(String, bool)>,
}

impl DoctorSheet {
    pub(in crate::tui) fn spawn(user: String, ir_pair: bool) -> Self {
        Self::spawn_with(user, move |worker_user| {
            let mut report = DoctorReport::new_collecting_notes();
            let _ = crate::doctor::doctor_run_passive_tui(
                &mut report,
                &["--user".to_string(), worker_user.clone()],
                ir_pair,
            );
            let (checks, notes) = report.into_checks_and_notes();
            rows_from_report_for_user(checks, notes, Some(&worker_user))
        })
    }

    pub(in crate::tui) fn spawn_with(
        user: String,
        collector: impl FnOnce(String) -> Vec<DoctorCheckRow> + Send + 'static,
    ) -> Self {
        let (tx, rx) = mpsc::channel();
        let worker_user = user.clone();
        if let Err(err) = std::thread::Builder::new()
            .name("tui-doctor-sheet".into())
            .spawn(move || {
                let rows = collector(worker_user);
                let _ = tx.send(rows);
            })
        {
            return Self::from_failure(
                user,
                format!("Diagnostics worker could not start ({err}). Re-run to retry."),
            );
        }
        Self::from_in_flight(user, rx)
    }

    pub(in crate::tui) fn from_failure(user: String, message: String) -> Self {
        Self {
            loading: false,
            error: Some(message),
            checks: Vec::new(),
            filter: DoctorFilter::All,
            selected: 0,
            scroll: Cell::new(0),
            expanded: false,
            detail_scroll: 0,
            detail_max_scroll: Cell::new(0),
            detail_rect: Cell::new(Rect::default()),
            rx: None,
            list_height: Cell::new(8),
            user,
            feedback: None,
        }
    }

    pub(in crate::tui) fn from_in_flight(
        user: String,
        rx: mpsc::Receiver<Vec<DoctorCheckRow>>,
    ) -> Self {
        Self {
            loading: true,
            error: None,
            checks: Vec::new(),
            filter: DoctorFilter::All,
            selected: 0,
            scroll: Cell::new(0),
            expanded: false,
            detail_scroll: 0,
            detail_max_scroll: Cell::new(0),
            detail_rect: Cell::new(Rect::default()),
            rx: Some(rx),
            list_height: Cell::new(8),
            user,
            feedback: None,
        }
    }

    #[cfg(test)]
    pub(in crate::tui) fn from_checks(
        user: impl Into<String>,
        checks: Vec<DoctorCheckRow>,
    ) -> Self {
        Self {
            loading: false,
            error: None,
            checks,
            filter: DoctorFilter::All,
            selected: 0,
            scroll: Cell::new(0),
            expanded: false,
            detail_scroll: 0,
            detail_max_scroll: Cell::new(0),
            detail_rect: Cell::new(Rect::default()),
            rx: None,
            list_height: Cell::new(8),
            user: user.into(),
            feedback: None,
        }
    }

    pub(in crate::tui) fn poll(&mut self) -> bool {
        let Some(rx) = &self.rx else {
            return false;
        };
        match rx.try_recv() {
            Ok(rows) => {
                self.checks = rows;
                self.error = None;
                self.loading = false;
                self.rx = None;
                self.clamp_selection();
                true
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.loading = false;
                self.rx = None;
                self.error = Some(
                    "Diagnostics collection ended without returning results. Re-run to retry."
                        .into(),
                );
                true
            }
            Err(mpsc::TryRecvError::Empty) => false,
        }
    }

    pub(in crate::tui) fn filtered_indices(&self) -> Vec<usize> {
        self.checks
            .iter()
            .enumerate()
            .filter(|(_, row)| match self.filter {
                DoctorFilter::All => true,
                DoctorFilter::Fail => row.state == DoctorState::Fail,
                DoctorFilter::Warn => row.state == DoctorState::Warn,
                DoctorFilter::Unknown => row.state == DoctorState::Unknown,
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    pub(in crate::tui) fn selected_check(&self) -> Option<&DoctorCheckRow> {
        let indices = self.filtered_indices();
        let &idx = indices.get(self.selected)?;
        self.checks.get(idx)
    }

    /// Stable identity of the currently selected check row (`R2-TUI-BUG-011`).
    pub(in crate::tui) fn selected_check_id(&self) -> Option<String> {
        self.selected_check().map(|c| c.id.clone())
    }

    pub(in crate::tui) fn copyable_fix_command(&self, check: &DoctorCheckRow) -> Option<String> {
        check
            .fix_command
            .as_deref()
            .map(|cmd| scope_fix_command_to_user(cmd, &self.user))
    }

    pub(in crate::tui) fn set_filter(&mut self, filter: DoctorFilter) {
        if self.filter != filter {
            let prev_id = self.selected_check_id();
            self.filter = filter;
            self.selected = 0;
            self.scroll.set(0);
            self.detail_scroll = 0;
            if self.selected_check_id() != prev_id {
                self.feedback = None;
            }
        }
    }

    /// Recompute the visible list scroll offset for `list_h` rows so the
    /// current selection stays inside the viewport across expansion toggles
    /// and terminal resizes.
    pub(in crate::tui) fn sync_scroll_for_height(&self, len: usize, list_h: usize) -> usize {
        if len == 0 {
            self.scroll.set(0);
            return 0;
        }
        let h = list_h.max(1);
        let sel = self.selected.min(len.saturating_sub(1));
        let max_off = len.saturating_sub(h);
        let mut off = self.scroll.get().min(max_off);
        if sel < off {
            off = sel;
        } else if sel >= off + h {
            off = sel + 1 - h;
        }
        off = off.min(max_off);
        self.scroll.set(off);
        off
    }

    pub(in crate::tui) fn toggle_expanded(&mut self) {
        self.expanded = !self.expanded;
        self.detail_scroll = 0;
        self.clamp_selection();
    }

    pub(in crate::tui) fn clamp_selection(&mut self) {
        let prev = self.selected;
        let prev_id = self.selected_check_id();
        let len = self.filtered_indices().len();
        if len == 0 {
            self.selected = 0;
            self.scroll.set(0);
        } else {
            self.selected = self.selected.min(len.saturating_sub(1));
            self.sync_scroll_for_height(len, self.list_height.get());
        }
        if self.selected != prev {
            self.detail_scroll = 0;
        }
        if self.selected_check_id() != prev_id {
            self.feedback = None;
        }
    }

    pub(in crate::tui) fn move_selection(&mut self, delta: isize) {
        let len = self.filtered_indices().len();
        if len == 0 {
            return;
        }
        let prev_id = self.selected_check_id();
        let next = if delta < 0 {
            self.selected.saturating_sub(delta.unsigned_abs())
        } else {
            self.selected
                .saturating_add(delta as usize)
                .min(len.saturating_sub(1))
        };
        if next != self.selected {
            self.selected = next;
            self.detail_scroll = 0;
        }
        self.clamp_selection();
        if self.selected_check_id() != prev_id {
            self.feedback = None;
        }
    }

    pub(in crate::tui) fn scroll_by(&mut self, delta: isize) {
        let prev = self.selected;
        let prev_scroll = self.scroll.get();
        let prev_id = self.selected_check_id();
        let len = self.filtered_indices().len();
        let h = self.list_height.get().max(1);
        let max_off = len.saturating_sub(h);
        let cur = prev_scroll;
        let next = if delta < 0 {
            cur.saturating_sub(delta.unsigned_abs())
        } else {
            cur.saturating_add(delta as usize).min(max_off)
        };
        self.scroll.set(next);
        if self.selected < next {
            self.selected = next;
        } else if self.selected >= next + h {
            self.selected = (next + h).saturating_sub(1).min(len.saturating_sub(1));
        }
        if self.selected != prev {
            self.detail_scroll = 0;
        }
        if self.selected != prev || next != prev_scroll || self.selected_check_id() != prev_id {
            self.feedback = None;
        }
    }

    pub(in crate::tui) fn scroll_detail_by(&mut self, delta: isize) {
        let prev = self.detail_scroll;
        let max = self.detail_max_scroll.get();
        let cur = prev.min(max);
        if delta < 0 {
            let step = u16::try_from(delta.unsigned_abs()).unwrap_or(u16::MAX);
            self.detail_scroll = cur.saturating_sub(step);
        } else {
            let step = u16::try_from(delta).unwrap_or(u16::MAX);
            self.detail_scroll = cur.saturating_add(step).min(max);
        }
        if self.detail_scroll != prev {
            self.feedback = None;
        }
    }

    pub(in crate::tui) fn counts(&self) -> (usize, usize, usize, usize, usize) {
        let mut pass = 0;
        let mut fail = 0;
        let mut warn = 0;
        let mut unknown = 0;
        let mut info = 0;
        for row in &self.checks {
            match row.state {
                DoctorState::Pass => pass += 1,
                DoctorState::Fail => fail += 1,
                DoctorState::Warn => warn += 1,
                DoctorState::Unknown => unknown += 1,
                DoctorState::Info => info += 1,
            }
        }
        (pass, warn, fail, unknown, info)
    }
}

impl App {
    fn spawn_doctor_sheet_for(&self, user: String) -> DoctorSheet {
        #[cfg(test)]
        if let Some(runner) = self.doctor_sheet_runner {
            return DoctorSheet::spawn_with(user, runner);
        }
        DoctorSheet::spawn(user, self.caps.ir_pair || self.reported_caps.ir_pair)
    }

    /// Dismiss `DoctorSheet`, preserving any in-flight passive doctor sweep in
    /// `self.doctor_sheet_bg` so re-opening reattaches cleanly and overlapping
    /// doctor sweeps cannot accumulate.
    pub(in crate::tui) fn dismiss_doctor_sheet(&mut self) {
        if let Some(mut sheet) = self.doctor_sheet.take() {
            if let Some(rx) = sheet.rx.take() {
                self.doctor_sheet_bg = Some((sheet.user, rx));
            }
        }
    }

    pub(in crate::tui) fn open_doctor_sheet(&mut self) {
        self.close_active_sheets();
        if let Some((bg_user, _)) = &self.doctor_sheet_bg {
            if bg_user == &self.user {
                if let Some((user, rx)) = self.doctor_sheet_bg.take() {
                    self.doctor_sheet = Some(DoctorSheet::from_in_flight(user, rx));
                    return;
                }
            } else {
                self.show_toast(
                    "Diagnostics collection is already running; wait a moment",
                    false,
                );
                return;
            }
        }
        self.log(
            '→',
            "irlume doctor (passive, no camera capture): platform readout (shows your account name)",
        );
        self.doctor_sheet = Some(self.spawn_doctor_sheet_for(self.user.clone()));
    }

    pub(in crate::tui) fn handle_doctor_sheet_key(&mut self, code: KeyCode, mods: KeyModifiers) {
        let ctrl = mods.contains(KeyModifiers::CONTROL);
        let alt = mods.contains(KeyModifiers::ALT);
        if alt && !ctrl {
            if let Some(sheet) = self.doctor_sheet.as_mut() {
                sheet.feedback = None;
            }
            match code {
                KeyCode::Up => {
                    if let Some(sheet) = self.doctor_sheet.as_mut() {
                        sheet.scroll_detail_by(-1);
                    }
                }
                KeyCode::Down => {
                    if let Some(sheet) = self.doctor_sheet.as_mut() {
                        sheet.scroll_detail_by(1);
                    }
                }
                _ => {}
            }
            return;
        }
        if ctrl {
            return;
        }
        if !matches!(code, KeyCode::Char('y')) {
            if let Some(sheet) = self.doctor_sheet.as_mut() {
                sheet.feedback = None;
            }
        }
        match code {
            KeyCode::Esc => {
                self.dismiss_doctor_sheet();
            }
            KeyCode::Char('q') => {
                self.request_quit();
            }
            KeyCode::Char('[') => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.scroll_detail_by(-1);
                }
            }
            KeyCode::Char(']') => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.scroll_detail_by(1);
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.move_selection(-1);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.move_selection(1);
                }
            }
            KeyCode::PageUp => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    if sheet.expanded && sheet.detail_max_scroll.get() > 0 {
                        sheet.scroll_detail_by(-4);
                    } else {
                        let step = sheet.list_height.get().max(1) as isize;
                        sheet.move_selection(-step);
                    }
                }
            }
            KeyCode::PageDown => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    if sheet.expanded && sheet.detail_max_scroll.get() > 0 {
                        sheet.scroll_detail_by(4);
                    } else {
                        let step = sheet.list_height.get().max(1) as isize;
                        sheet.move_selection(step);
                    }
                }
            }
            KeyCode::Home => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    if sheet.selected != 0 {
                        sheet.detail_scroll = 0;
                    }
                    sheet.selected = 0;
                    sheet.scroll.set(0);
                }
            }
            KeyCode::End => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    let len = sheet.filtered_indices().len();
                    if len > 0 {
                        if sheet.selected != len - 1 {
                            sheet.detail_scroll = 0;
                        }
                        sheet.selected = len - 1;
                        sheet.clamp_selection();
                    }
                }
            }
            KeyCode::Enter => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.toggle_expanded();
                }
            }
            KeyCode::Tab | KeyCode::Right => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    let next = sheet.filter.next();
                    sheet.set_filter(next);
                }
            }
            KeyCode::BackTab | KeyCode::Left => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    let prev = sheet.filter.prev();
                    sheet.set_filter(prev);
                }
            }
            KeyCode::Char('1') => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.set_filter(DoctorFilter::All);
                }
            }
            KeyCode::Char('2') => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.set_filter(DoctorFilter::Fail);
                }
            }
            KeyCode::Char('3') => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.set_filter(DoctorFilter::Warn);
                }
            }
            KeyCode::Char('4') => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.set_filter(DoctorFilter::Unknown);
                }
            }
            KeyCode::Char('y') => {
                let selected = self
                    .doctor_sheet
                    .as_ref()
                    .and_then(|s| s.selected_check().map(|c| s.copyable_fix_command(c)));
                let feedback = match selected {
                    Some(Some(cmd)) => match self.copy_cli_command_osc52(&cmd) {
                        widgets::context_menu::CopyOutcome::SentToClipboard => {
                            ("Clipboard request sent (fix command)".to_string(), false)
                        }
                        widgets::context_menu::CopyOutcome::FallbackLogged => (
                            "Clipboard unavailable; fix command logged to Activity".to_string(),
                            true,
                        ),
                        widgets::context_menu::CopyOutcome::Unavailable => (
                            "Clipboard unavailable (OSC 52 unsupported or > 512 B)".to_string(),
                            true,
                        ),
                    },
                    Some(None) => {
                        self.show_toast("No remediation command for this check", false);
                        ("No remediation command for this check".to_string(), true)
                    }
                    None => {
                        self.show_toast("No remediation command for this check", false);
                        (
                            "No check selected; no remediation command to copy".to_string(),
                            true,
                        )
                    }
                };
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.feedback = Some(feedback);
                }
            }
            KeyCode::Char('r') => {
                if self.doctor_sheet.as_ref().is_some_and(|s| s.loading)
                    || self.doctor_sheet_bg.is_some()
                {
                    return;
                }
                let user = self
                    .doctor_sheet
                    .as_ref()
                    .map(|s| s.user.clone())
                    .unwrap_or_else(|| self.user.clone());
                self.doctor_sheet = Some(self.spawn_doctor_sheet_for(user));
            }
            _ => {}
        }
    }

    pub(in crate::tui) fn draw_doctor_sheet(&self, f: &mut Frame) {
        let Some(sheet) = &self.doctor_sheet else {
            return;
        };
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();

        let bounds = self.modal_bounds(f.area());
        let rect = sheet_bounds(bounds, 96, 28);
        let title = format!("Full Diagnostics ({})", printable(&sheet.user));
        let inner = render_sheet_frame(self, f, rect, &title, Some(Click::CloseSheet));
        if inner.width < 12 || inner.height < 4 {
            return;
        }
        let theme = th();
        let (pass, warn, fail, unknown, info) = sheet.counts();
        let show_detail = sheet.expanded || inner.height >= 14;
        let detail_h = if show_detail {
            if sheet.expanded {
                6
            } else {
                4
            }
        } else {
            0
        };
        let feedback_h = u16::from(sheet.feedback.is_some());
        let [chip_row, summary_row, list_area, detail_area, feedback_row, footer_row] =
            Layout::vertical([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(3),
                Constraint::Length(detail_h),
                Constraint::Length(feedback_h),
                Constraint::Length(1),
            ])
            .areas(inner);

        // Filter chips row (`All` / `Fail` / `Warn` / `Unknown`).
        let mut chip_x = chip_row.x;
        let mut chip_spans = Vec::new();
        for (idx, filter) in DoctorFilter::ALL.iter().copied().enumerate() {
            let count = match filter {
                DoctorFilter::All => sheet.checks.len(),
                DoctorFilter::Fail => fail,
                DoctorFilter::Warn => warn,
                DoctorFilter::Unknown => unknown,
            };
            let text = format!(" {}: {} ({count}) ", idx + 1, filter.label());
            let w = u16::try_from(Line::raw(text.as_str()).width()).unwrap_or(10);
            let chip_rect = Rect::new(
                chip_x,
                chip_row.y,
                w.min(chip_row.right().saturating_sub(chip_x)),
                1,
            );
            let active = sheet.filter == filter;
            let style = if active {
                theme.pill_active_style()
            } else if self.is_hovered(chip_rect) {
                theme.chrome_pill_hover_style()
            } else {
                theme.pill_inactive_style()
            };
            if chip_rect.width > 0 {
                self.hit(chip_rect, Click::DoctorFilter(filter));
            }
            chip_spans.push(Span::styled(text, style));
            chip_spans.push(Span::raw(" "));
            chip_x = chip_x.saturating_add(w).saturating_add(1);
        }
        f.render_widget(Paragraph::new(Line::from(chip_spans)), chip_row);

        // Summary line.
        let summary_line = if sheet.loading {
            let spin = if self.reduce_motion {
                "·"
            } else {
                SPIN[self.spin]
            };
            Line::from(Span::styled(
                format!("{spin} Collecting full platform diagnostics (read-only)…"),
                Style::new().fg(theme.accent),
            ))
        } else if sheet.error.is_some() {
            Line::from(Span::styled(
                "✕ Diagnostics collection failed",
                Style::new().fg(theme.err),
            ))
        } else {
            let mut summary_spans = vec![
                Span::styled(format!("{pass} pass"), Style::new().fg(theme.ok)),
                Span::raw("  "),
                Span::styled(format!("{warn} warn"), Style::new().fg(theme.warn)),
                Span::raw("  "),
                Span::styled(format!("{fail} fail"), Style::new().fg(theme.err)),
            ];
            if unknown > 0 {
                summary_spans.push(Span::raw("  "));
                summary_spans.push(Span::styled(
                    format!("{unknown} unknown"),
                    Style::new().fg(theme.warn),
                ));
            }
            summary_spans.push(Span::raw("  "));
            summary_spans.push(Span::styled(format!("{info} info"), theme.muted_style()));
            Line::from(summary_spans)
        };
        f.render_widget(Paragraph::new(summary_line), summary_row);

        // Scrollable check list.
        let filtered = sheet.filtered_indices();
        let list_h = usize::from(list_area.height).max(1);
        sheet.list_height.set(list_h);
        if sheet.loading {
            f.render_widget(
                Paragraph::new(Span::styled(
                    "Running checks off-thread; press Esc to cancel view.",
                    theme.muted_style(),
                )),
                list_area,
            );
        } else if let Some(err) = &sheet.error {
            f.render_widget(
                Paragraph::new(Span::styled(err.as_str(), Style::new().fg(theme.err)))
                    .wrap(Wrap { trim: false }),
                list_area,
            );
        } else if filtered.is_empty() {
            f.render_widget(
                Paragraph::new(Span::styled(
                    "No checks match this filter.",
                    theme.muted_style(),
                )),
                list_area,
            );
        } else {
            let max_off = filtered.len().saturating_sub(list_h);
            let offset = sheet.sync_scroll_for_height(filtered.len(), list_h);
            let show_bar = max_off > 0 && list_area.width > 5;
            let text_w = usize::from(if show_bar {
                list_area.width.saturating_sub(2)
            } else {
                list_area.width
            });
            for (vis, &check_idx) in filtered.iter().skip(offset).take(list_h).enumerate() {
                let row_idx = offset + vis;
                let row = &sheet.checks[check_idx];
                let y = list_area.y.saturating_add(vis as u16);
                let row_rect = Rect::new(list_area.x, y, text_w as u16, 1);
                let is_sel = row_idx == sheet.selected;
                let (glyph, col) = match row.state {
                    DoctorState::Pass => ("●", theme.ok),
                    DoctorState::Fail => ("✕", theme.err),
                    DoctorState::Warn => ("⚠", theme.warn),
                    DoctorState::Unknown => ("◐", theme.warn),
                    DoctorState::Info => ("·", theme.muted),
                };
                let title_text = row.title();
                let preview = row.detail.as_deref().unwrap_or("");
                let lead = if is_sel && theme.uses_surface_elevation() {
                    "▎"
                } else {
                    " "
                };
                let line = if preview.is_empty() {
                    Line::from(vec![
                        Span::styled(lead, Style::new().fg(theme.accent)),
                        Span::styled(format!("{glyph} "), Style::new().fg(col)),
                        Span::raw(title_text),
                    ])
                } else {
                    let name_col = fit_columns(&title_text, 26);
                    Line::from(vec![
                        Span::styled(lead, Style::new().fg(theme.accent)),
                        Span::styled(format!("{glyph} "), Style::new().fg(col)),
                        Span::raw(format!("{name_col:<26} ")),
                        Span::styled(preview.to_string(), theme.muted_style()),
                    ])
                };
                let styled = if is_sel {
                    clip_line(line, text_w).style(list_selection_style())
                } else if self.is_hovered(row_rect) {
                    clip_line(line, text_w).style(hover_style())
                } else {
                    clip_line(line, text_w)
                };
                f.render_widget(Paragraph::new(styled), row_rect);
                self.hit(row_rect, Click::DoctorRow(row_idx));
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
                        kind: ScrollbarKind::DoctorSheet,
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
                        Click::ScrollDoctorSheet(target),
                    );
                }
            }
        }

        // Selected check diagnosis & remediation preview (scrollable when long).
        sheet.detail_rect.set(detail_area);
        if detail_area.height > 0 {
            let mut dlines = Vec::new();
            if let Some(sel) = sheet.selected_check() {
                let mut header_spans = vec![
                    Span::styled("Check: ", theme.muted_style()),
                    Span::styled(
                        format!("{} ({})", sel.title(), sel.id),
                        Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
                    ),
                ];
                if sel.reason == Some(CheckReason::RequiresAdmin) {
                    header_spans.push(Span::styled(
                        " · requires admin",
                        Style::new().fg(theme.warn),
                    ));
                }
                dlines.push(Line::from(header_spans));
                let body = sel.detail.as_deref().unwrap_or(match sel.state {
                    DoctorState::Unknown if sel.reason == Some(CheckReason::RequiresAdmin) => {
                        "Requires administrator privileges; run Doctor (sudo) [D] or `sudo irlume doctor`."
                    }
                    DoctorState::Unknown => {
                        "Observation unavailable (not established in this run)."
                    }
                    _ => "No additional details reported.",
                });
                dlines.push(Line::raw(body.to_string()));
                if let Some(cmd) = sheet.copyable_fix_command(sel) {
                    let is_generic_recheck =
                        cmd == "irlume doctor" || cmd.starts_with("irlume doctor --user ");
                    let (prefix, style) = if is_generic_recheck {
                        ("Check again: ", theme.muted_style())
                    } else if sel.reason == Some(CheckReason::RequiresAdmin)
                        && cmd.starts_with("sudo irlume doctor")
                    {
                        ("Run as admin: ", Style::new().fg(theme.warn))
                    } else {
                        ("Fix: ", Style::new().fg(theme.ok))
                    };
                    dlines.push(Line::from(vec![
                        Span::styled(prefix, style),
                        Span::raw(printable(&cmd)),
                        Span::styled("  ([y] copy)", theme.muted_style()),
                    ]));
                }
            }
            let d_inner_probe = Rect::new(
                detail_area.x,
                detail_area.y.saturating_add(1),
                detail_area.width,
                detail_area.height.saturating_sub(1),
            );
            let detail_p = Paragraph::new(dlines).wrap(Wrap { trim: false });
            let full_h =
                u16::try_from(detail_p.line_count(d_inner_probe.width.max(1))).unwrap_or(u16::MAX);
            let needs_sb = full_h > d_inner_probe.height && d_inner_probe.width > 4;
            let text_w = if needs_sb {
                d_inner_probe.width.saturating_sub(2).max(1)
            } else {
                d_inner_probe.width.max(1)
            };
            let total_h = u16::try_from(detail_p.line_count(text_w)).unwrap_or(u16::MAX);
            let max_s = total_h.saturating_sub(d_inner_probe.height);
            sheet.detail_max_scroll.set(max_s);
            let scroll = sheet.detail_scroll.min(max_s);
            let mut sep = Block::new()
                .borders(ratatui::widgets::Borders::TOP)
                .border_style(theme.muted_style());
            if max_s > 0 {
                let hint = if scroll < max_s {
                    " ▼ more (Alt+↑↓) "
                } else {
                    " ▲ scrolled (Alt+↑↓) "
                };
                sep = sep.title(Span::styled(hint, Style::new().fg(theme.accent)));
            }
            let d_inner = sep.inner(detail_area);
            f.render_widget(sep, detail_area);
            if d_inner.height > 0 && d_inner.width > 0 {
                f.render_widget(
                    detail_p.scroll((scroll, 0)),
                    Rect::new(
                        d_inner.x,
                        d_inner.y,
                        text_w.min(d_inner.width),
                        d_inner.height,
                    ),
                );
                if max_s > 0 {
                    draw_sheet_scrollbar(
                        self,
                        f,
                        d_inner,
                        scroll,
                        max_s,
                        ScrollbarKind::DoctorDetail,
                        Click::ScrollDoctorDetail,
                    );
                }
            }
        } else {
            sheet.detail_max_scroll.set(0);
        }

        // Inline feedback row (persists until next sheet action).
        if let Some((msg, is_warn)) = &sheet.feedback {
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

        // Footer bar.
        const FOOTER_FULL: &str = "↑↓ select · Enter expand · Alt+↑↓ detail · 1-4 filter · y copy fix · r re-run · Esc close";
        const FOOTER_COMPACT: &str =
            "↑↓ select · Enter expand · 1-4 filter · y copy · r re-run · Esc close";
        let footer_text = if usize::from(footer_row.width) >= FOOTER_FULL.chars().count() {
            FOOTER_FULL
        } else {
            FOOTER_COMPACT
        };
        let footer = clip_line(
            Line::from(Span::styled(footer_text, theme.muted_style())),
            usize::from(footer_row.width),
        );
        f.render_widget(Paragraph::new(footer), footer_row);
    }
}
