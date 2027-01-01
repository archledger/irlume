// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! `irlume doctor`: system readiness diagnostics across cameras, TPM, PAM, and models.

pub(crate) mod tpm;
pub(crate) use tpm::*;

use crate::*;

/// What `doctor` observed about the active camera pair's capture mode. Kept as
/// a value so the wording is decided by a pure function and tested, separately
/// from the root check and config reads that produce it.
pub(crate) enum CaptureModeReport {
    /// The daemon affirmatively reported unreadable v2 qualification metadata
    /// and confirmed the safe sequential fallback.
    Unreadable(String),
    /// The CLI could not obtain a valid capture-mode decision from the daemon
    /// (socket error, access denied, starting, operation error, or malformed
    /// reply); the active schedule is unknown (R2-DIAG-BUG-006).
    QueryUnavailable(String),
    /// A verdict was measured for this pair and stored.
    Measured(irlume_camera::CaptureMode, Option<String>),
    /// The pair is pinned but no verdict was ever measured for it.
    Unmeasured,
    /// This host has no IR endpoint, so RGB+IR qualification does not apply.
    NoIrPair,
    /// This host has no cameras at all, so capture-mode qualification does not
    /// apply.
    NoCamera,
    /// A controlled attempt ran but could not publish authority.
    Inconclusive(String),
    /// Stored capture qualification does not match the live camera, negotiated
    /// stream format/geometry (for example `YUYV` vs `MJPG`), or USB connection.
    ContextChanged(String),
    /// `IRLUME_SEQUENTIAL_CAPTURE` is set in THIS process's environment and
    /// decides alone, whatever is stored.
    Overridden(bool),
    /// A qualified concurrent context failed live in this daemon generation.
    RuntimeDegraded(String),
}

/// The `doctor` line and machine state for a capture-mode observation.
///
/// Pure, so the wording of each case is tested without a camera or a config
/// file. Every case is `Info` or `Unknown`, never `Warn`/`Fail`: a capture mode
/// is a strategy, not a fault, and even the slower sequential mode is a correct
/// choice for a camera that dims under concurrent capture. The point of
/// reporting it at all is that the adaptation is otherwise silent (#100): a
/// camera quietly parked in sequential mode forever teaches nobody that it has
/// that fault, and a bug in irlume's own capture path would then look like
/// normal behaviour.
pub(crate) fn capture_mode_report_line(
    report: &CaptureModeReport,
) -> (crate::doctor_report::State, String) {
    use crate::doctor_report::State;
    use irlume_camera::CaptureMode;
    match report {
        CaptureModeReport::Unreadable(why) => (
            State::Unknown,
            format!(
                "the daemon could not read v2 capture qualification ({why}); daemon reported \
                 the safe sequential fallback"
            ),
        ),
        CaptureModeReport::QueryUnavailable(why) => (
            State::Unknown,
            format!("Capture schedule unknown; check daemon status ({why})."),
        ),
        CaptureModeReport::Overridden(sequential) => (
            State::Info,
            format!(
                "{}, forced by IRLUME_SEQUENTIAL_CAPTURE in the daemon environment, which \
                 outranks durable qualification authority",
                if *sequential {
                    "sequential"
                } else {
                    "concurrent"
                }
            ),
        ),
        CaptureModeReport::Measured(CaptureMode::Sequential, reason) => (
            State::Info,
            // The measured range, not one end of it. 700ms is the ASUS figure,
            // and the ASUS keeps 102% of its brightness under concurrent
            // capture, so it is measured CONCURRENT and never reaches this
            // line. The population that gets a sequential verdict is the
            // NexiGo-shaped one, measured at 1.3s (#100 review).
            format!(
                "sequential, measured for this camera pair (RGB then IR, one after the other: \
             0.7s to 1.3s more per capture on the modules measured for #340, and the \
             reliable choice on a camera that dims when both sensors stream at once); reason: {}",
                reason.as_deref().unwrap_or("unspecified")
            ),
        ),
        CaptureModeReport::Measured(CaptureMode::Concurrent, _) => (
            State::Info,
            "concurrent, measured for this camera pair (RGB and IR captured together, the \
             faster path)"
                .to_string(),
        ),
        CaptureModeReport::Unmeasured => (
            State::Info,
            "not measured for this camera pair; using the safe sequential default. \
             Run `sudo irlume camera-tune` to measure whether this camera can capture RGB \
             and IR concurrently"
                .to_string(),
        ),
        CaptureModeReport::NoIrPair => (
            State::Info,
            "RGB-only capture: no IR endpoint is available, so RGB+IR capture-mode \
             qualification does not apply on this host"
                .to_string(),
        ),
        CaptureModeReport::NoCamera => (
            State::Info,
            "no camera available; capture-mode qualification does not apply on this host"
                .to_string(),
        ),
        CaptureModeReport::Inconclusive(reason) => (
            State::Info,
            format!(
                "the last RGB+IR capture-mode measurement was inconclusive ({reason}); using \
                 the safe sequential default. Run `sudo irlume camera-tune` under stable, lit \
                 conditions to measure again"
            ),
        ),
        CaptureModeReport::ContextChanged(reason) => (
            State::Info,
            format!(
                "stored capture qualification no longer matches the live camera, stream format, \
                 or USB connection ({reason}); using the safe sequential default. Run \
                 `sudo irlume camera-tune` to re-qualify this camera pair"
            ),
        ),
        CaptureModeReport::RuntimeDegraded(reason) => (
            State::Info,
            format!(
                "sequential for this daemon generation after a live concurrent-pair failure \
             ({reason}); \
             both streams and camera handles were dropped before the sequential retry. Run \
             `sudo irlume camera-tune` to publish fresh controlled evidence"
            ),
        ),
    }
}

pub(crate) fn capture_mode_report_from_status(
    mode: &str,
    source: &str,
    qualification_state: &str,
    qualification_reason: Option<String>,
    runtime_degradation: Option<String>,
) -> CaptureModeReport {
    let parsed = irlume_camera::CaptureMode::parse(mode);
    match (source, qualification_state, parsed) {
        ("IRLUME_SEQUENTIAL_CAPTURE", _, Some(mode)) => {
            CaptureModeReport::Overridden(mode == irlume_camera::CaptureMode::Sequential)
        }
        ("runtime-health", _, _) => CaptureModeReport::RuntimeDegraded(
            runtime_degradation.unwrap_or_else(|| "unspecified".into()),
        ),
        (_, "qualified_concurrent" | "measured_sequential", Some(mode)) => {
            CaptureModeReport::Measured(mode, qualification_reason)
        }
        (_, "unqualified_no_authority", _) => CaptureModeReport::Unmeasured,
        (_, "no_ir_pair", _) => CaptureModeReport::NoIrPair,
        (_, "inconclusive", _) => CaptureModeReport::Inconclusive(
            qualification_reason.unwrap_or_else(|| "unspecified".into()),
        ),
        (_, "unqualified_context_changed", _) => CaptureModeReport::ContextChanged(
            qualification_reason.unwrap_or_else(|| "context changed".into()),
        ),
        (_, "unreadable", Some(irlume_camera::CaptureMode::Sequential)) => {
            CaptureModeReport::Unreadable(
                qualification_reason.unwrap_or_else(|| qualification_state.into()),
            )
        }
        (_, "unreadable", _) => CaptureModeReport::QueryUnavailable(format!(
            "daemon reported unreadable qualification with unexpected mode '{mode}'"
        )),
        _ => CaptureModeReport::QueryUnavailable("malformed or unexpected daemon reply".into()),
    }
}

/// Doctor's capture-mode block: which capture strategy the active camera pair
/// uses, and whether that was measured or is the unmeasured default.
///
/// Asks the daemon to resolve policy from the exact pair it owns, serialized as
/// camera-class work. This includes process-local runtime degradation and the
/// daemon's environment, neither of which a CLI-side config read can observe.
/// The wording of every case is [`capture_mode_report_line`].
pub(crate) fn report_capture_mode(report: &mut crate::doctor_report::Report) {
    use irlume_common::{Request, Response};
    let mut observed = match daemon_request(&Request::CaptureModeStatus) {
        Ok(Response::CaptureModeStatus {
            mode,
            source,
            qualification_state,
            qualification_reason,
            runtime_degradation,
            ..
        }) => capture_mode_report_from_status(
            &mode,
            &source,
            &qualification_state,
            qualification_reason,
            runtime_degradation,
        ),
        Ok(Response::OperationError { code, .. }) => {
            CaptureModeReport::QueryUnavailable(format!("daemon returned {code:?}"))
        }
        Ok(Response::Error(error)) | Err(error) => CaptureModeReport::QueryUnavailable(error),
        Ok(other) => CaptureModeReport::QueryUnavailable(format!("unexpected response {other:?}")),
    };
    if matches!(observed, CaptureModeReport::NoIrPair)
        && matches!(
            daemon_request(&Request::Health),
            Ok(Response::Health { ref tier, .. }) if tier == "none"
        )
    {
        observed = CaptureModeReport::NoCamera;
    }
    let (state, detail) = capture_mode_report_line(&observed);
    report.check_detail("capture-mode", state, detail.clone());
    dout!(report, "[doctor] capture mode: {detail}");
}

/// Result of a `systemctl is-active <unit>` probe distinguishing an active
/// unit, a confirmed inactive/failed unit, and a systemd manager query failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SystemctlActiveState {
    Active,
    Inactive,
    Unknown(String),
}

pub(crate) fn classify_systemctl_is_active(
    output: Option<std::process::Output>,
) -> SystemctlActiveState {
    let Some(out) = output else {
        return SystemctlActiveState::Unknown("systemctl could not be executed".into());
    };
    if out.status.success() {
        return SystemctlActiveState::Active;
    }
    // `systemctl is-active` (with or without `--quiet`) returns exit code 3
    // for inactive/failed/deactivating/activating/reloading states and 4 for
    // unknown/not-found units only after the systemd manager answers. Manager
    // or D-Bus connection failures (for example containers without systemd PID
    // 1) exit with code 1 and must report `Unknown`.
    if matches!(out.status.code(), Some(3 | 4)) {
        return SystemctlActiveState::Inactive;
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let detail = stderr.trim();
    let token = stdout.lines().next().map(str::trim).unwrap_or("");
    if !detail.is_empty() {
        SystemctlActiveState::Unknown(detail.to_string())
    } else if !token.is_empty() {
        SystemctlActiveState::Unknown(format!("unexpected systemctl state: {token}"))
    } else {
        SystemctlActiveState::Unknown(format!("systemctl is-active exited {}", out.status))
    }
}

/// Result of `systemctl cat <unit>` distinguishing a loaded unit file, a
/// confirmed absent unit, and a systemd manager query failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SystemctlUnitCat {
    Content(String),
    NotFound,
    Unknown(String),
}

pub(crate) fn classify_systemctl_cat(output: Option<std::process::Output>) -> SystemctlUnitCat {
    let Some(out) = output else {
        return SystemctlUnitCat::Unknown("systemctl could not be executed".into());
    };
    if out.status.success() {
        return SystemctlUnitCat::Content(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let trimmed = stderr.trim();
    if trimmed.contains("No files found for") || trimmed.contains("could not be found") {
        SystemctlUnitCat::NotFound
    } else if !trimmed.is_empty() {
        SystemctlUnitCat::Unknown(trimmed.to_string())
    } else {
        SystemctlUnitCat::Unknown(format!("systemctl cat exited {}", out.status))
    }
}

/// Preflight diagnostics ("preparing"): discover + classify cameras, flag the
/// privacy switch, and confirm models + ONNX Runtime are present.
/// Certify that the polkit agent helper (polkit 126+ socket-activated,
/// device-sandboxed unit) can still reach the irlume daemon socket. irlume is
/// structurally immune to the sandbox that broke Howdy (it opens no camera in
/// the PAM process, only `/run/irlume.sock`), UNLESS a unit override hides the
/// socket path with a filesystem restriction. Best-effort, informative.
pub(crate) fn report_polkit_sandbox(report: &mut crate::doctor_report::Report) {
    use crate::doctor_report::State;
    // No socket-activated helper unit -> pre-126 setuid helper (runs unconfined);
    // failed systemd manager query -> Unknown rather than silently claiming OK.
    let cat_out = irlume_common::platform::SystemCommand::Systemctl
        .command()
        .ok()
        .and_then(|mut cmd| {
            cmd.env("LC_ALL", "C")
                .env("LANG", "C")
                .args(["cat", "polkit-agent-helper@.service"])
                .output()
                .ok()
        });
    let unit = match classify_systemctl_cat(cat_out) {
        SystemctlUnitCat::Content(content) => content,
        SystemctlUnitCat::NotFound => {
            // No socket-activated helper: nothing to certify, and silence would
            // make the check vanish from the machine report entirely.
            report.check("polkit-helper-sandbox", State::Info);
            return;
        }
        SystemctlUnitCat::Unknown(why) => {
            report.check_detail(
                "polkit-helper-sandbox",
                State::Unknown,
                format!("could not query polkit-agent-helper@.service: {why}"),
            );
            dout!(
                report,
                "[doctor] polkit helper sandbox: unknown (could not query systemd: {why})"
            );
            return;
        }
    };
    // If the socket-activated helper is inactive, polkit uses the setuid helper,
    // which runs UNCONFINED: no sandbox applies, so the socket is reachable.
    // A failed systemd query cannot establish that, so emit Unknown instead of Pass.
    let active_out = irlume_common::platform::SystemCommand::Systemctl
        .command()
        .ok()
        .and_then(|mut cmd| {
            cmd.env("LC_ALL", "C")
                .env("LANG", "C")
                .args(["is-active", "polkit-agent-helper.socket"])
                .output()
                .ok()
        });
    let socket_active = match classify_systemctl_is_active(active_out) {
        SystemctlActiveState::Active => true,
        SystemctlActiveState::Inactive => false,
        SystemctlActiveState::Unknown(why) => {
            report.check_detail(
                "polkit-helper-sandbox",
                State::Unknown,
                format!("could not query polkit-agent-helper.socket: {why}"),
            );
            dout!(
                report,
                "[doctor] polkit helper sandbox: unknown (could not query systemd: {why})"
            );
            return;
        }
    };
    // Directives that HIDE /run (and thus /run/irlume.sock) from the sandboxed
    // helper. Note what is NOT here: PrivateDevices/DeviceAllow (they gate
    // devices, not an AF_UNIX socket) and ProtectSystem=strict (it makes /run
    // READ-ONLY, but connect() to a socket does not write the file, so the
    // socket stays reachable). Only chroot/hide directives actually block it.
    let hides_run = socket_active
        && unit.lines().any(|l| {
            let t = l.trim();
            (t.starts_with("RootDirectory=") && !t.ends_with('='))
                || (t.starts_with("InaccessiblePaths=") && t.contains("/run"))
                || (t.starts_with("TemporaryFileSystem=") && t.contains("/run"))
        });
    if hides_run {
        dout!(report,
            "[doctor] ⚠ polkit helper sandbox may hide /run/irlume.sock; polkit face prompts\n     \
             would fall back to the password. Add a drop-in exposing only the socket:\n     \
             /etc/systemd/system/polkit-agent-helper@.service.d/irlume.conf with\n     \
             [Service] then a BindReadOnlyPaths=/run/irlume.sock line."
        );
        report.check("polkit-helper-sandbox", State::Warn);
    } else {
        dout!(
            report,
            "[doctor] polkit helper sandbox: OK ✓ (irlume uses the daemon socket, not the \
             camera, so the device sandbox that breaks Howdy does not apply)"
        );
        report.check("polkit-helper-sandbox", State::Pass);
    }
}

/// `--check` turns the report into a scriptable verdict; see `Summary`.
#[cfg(test)]
pub(crate) fn doctor_wants_check(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--check")
}

/// Validate the full argument list for human `irlume doctor` before running
/// any probes or daemon requests (DIAG-BUG-019). Accepts an optional leading
/// `"doctor"`, at most one `--check`, and at most one `--user <name>` or
/// `--user=<name>`.
pub(crate) fn parse_doctor_args(args: &[String]) -> Result<bool, String> {
    let mut slice = args;
    if slice.first().map(String::as_str) == Some("doctor") {
        slice = &slice[1..];
    }
    let mut wants_check = false;
    let mut saw_user = false;
    let mut idx = 0;
    while idx < slice.len() {
        let arg = slice[idx].as_str();
        match arg {
            "--check" => {
                if wants_check {
                    return Err(
                        "[doctor] duplicate option '--check' (usage: irlume doctor [--check] [--user <user>])"
                            .to_owned(),
                    );
                }
                wants_check = true;
                idx += 1;
            }
            "--user" => {
                if saw_user {
                    return Err(
                        "[doctor] duplicate option '--user' (usage: irlume doctor [--check] [--user <user>])"
                            .to_owned(),
                    );
                }
                let Some(val) = slice.get(idx + 1) else {
                    return Err("irlume: --user requires a username".to_owned());
                };
                if val.starts_with('-') {
                    return Err("irlume: --user requires a username".to_owned());
                }
                saw_user = true;
                idx += 2;
            }
            other if other.starts_with("--user=") => {
                if saw_user {
                    return Err(
                        "[doctor] duplicate option '--user' (usage: irlume doctor [--check] [--user <user>])"
                            .to_owned(),
                    );
                }
                saw_user = true;
                idx += 1;
            }
            other => {
                return Err(format!(
                    "[doctor] unknown argument '{other}' (usage: irlume doctor [--check] [--user <user>])"
                ));
            }
        }
    }
    Ok(wants_check)
}

/// The end of a human doctor run with at least one warning or failure: the
/// summary line, a blank line, then where to report a problem. Nothing for
/// a run without either; `unknown` and `info` are not findings.
pub(crate) fn doctor_closing(summary: crate::doctor_report::Summary) -> Option<String> {
    if summary.warnings + summary.failures == 0 {
        return None;
    }
    Some(format!(
        "[doctor] summary: {} warning(s), {} failure(s). Scripts: `irlume doctor --check` exits 1 on warnings, 2 on failures.\n{}",
        summary.warnings,
        summary.failures,
        crate::where_to_report::after_doctor()
    ))
}

/// Concise 3-line primary finding printed at the top of human `irlume doctor`
/// (R2-DIAG-IMP-001). Strictly local human output; never alters `--json`
/// contract 1 or `--check` exit codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PrimaryFinding {
    pub(crate) what_stopped: String,
    pub(crate) now: String,
    pub(crate) next: String,
}

/// Private local summary of retry accounting for human `irlume doctor`
/// (R2-DIAG-IMP-002).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalRetrySummary {
    pub(crate) failures: u32,
    pub(crate) cooldown_seconds: u64,
    pub(crate) recovery_required: bool,
    pub(crate) password_reset_available: bool,
    pub(crate) cumulative_unsuccessful: Option<u32>,
    pub(crate) cumulative_limit: Option<u32>,
    pub(crate) cumulative_reset_required: bool,
}

impl LocalRetrySummary {
    fn blocker_phrase(&self) -> Option<String> {
        if self.recovery_required {
            Some(
                "face retry recovery requires an administrator reset (`sudo irlume retry reset`)"
                    .into(),
            )
        } else if self.cumulative_reset_required {
            Some("cumulative face retry ceiling reached; verify with `irlume retry status` and reset with `irlume retry reset`".into())
        } else if self.cooldown_seconds > 0 {
            Some(format!(
                "face authentication is in a {}s retry cooldown (separate from system pam_faillock)",
                self.cooldown_seconds
            ))
        } else {
            None
        }
    }
}

/// Plain-language attempt cause for human `irlume doctor` (R2-DIAG-IMP-002):
/// never emits scores or thresholds, and keeps `SetupUnavailable` honest so
/// missing/unreadable template keys or store errors are never mislabeled as
/// "nothing enrolled".
pub(crate) fn doctor_attempt_cause_phrase(
    cause: Option<irlume_common::OutcomeCause>,
) -> &'static str {
    use irlume_common::OutcomeCause;
    match cause {
        None => "no reason recorded",
        Some(OutcomeCause::NoFace) => "no face seen in frame",
        Some(OutcomeCause::LivenessRefused) => "liveness check did not pass",
        Some(OutcomeCause::BelowThreshold) => "did not match an enrolled face",
        Some(OutcomeCause::PrivacyShutter) => "camera shutter closed",
        Some(OutcomeCause::CameraUnavailable) => "camera unavailable",
        Some(OutcomeCause::NotEnrolledOnThisCamera) => "not enrolled on this camera",
        Some(OutcomeCause::SetupUnavailable) => {
            "could not use enrollment; check profiles and recovery"
        }
        Some(OutcomeCause::Cancelled) => "cancelled",
        Some(OutcomeCause::TimedOut) => "timed out",
        Some(OutcomeCause::MethodNotAvailable) => "face unlock is disabled by auth method",
        Some(OutcomeCause::Policy) => "refused by policy",
        Some(OutcomeCause::Configuration) => "configuration problem",
        Some(OutcomeCause::RetryThrottled) => {
            "face retry throttled; use your password and check `irlume retry status`"
        }
        Some(OutcomeCause::DaemonStarting) => "daemon was still starting",
        Some(OutcomeCause::CameraInUse) => "camera in use by another application",
        Some(OutcomeCause::LidClosed) => "laptop lid closed",
        Some(OutcomeCause::StartupTimedOut) => "camera did not start in time",
        Some(OutcomeCause::CaptureBlocked) => "camera capture blocked after a stop fault",
        Some(OutcomeCause::Other | OutcomeCause::Unknown) => "no reason recorded",
    }
}

fn format_attempt_entry_line(prefix: &str, entry: &irlume_common::AttemptEntry) -> String {
    use irlume_common::{AttemptKind, AttemptResult, AttemptSurface};
    let surface = match entry.kind {
        AttemptKind::Identify => "recognition test",
        AttemptKind::Authenticate => match entry.surface {
            AttemptSurface::Login => "login",
            AttemptSurface::Lock => "lock screen",
            AttemptSurface::Elevation => "admin prompt",
            AttemptSurface::App => "app prompt",
            AttemptSurface::Other => "authentication",
        },
    };
    let result = match entry.result {
        AttemptResult::Granted => "granted",
        AttemptResult::Refused => "refused",
        AttemptResult::Failed => "did not complete",
    };
    if entry.result == AttemptResult::Granted {
        format!(
            "[doctor] {prefix}: {surface} {result} ({}ms)",
            entry.elapsed_ms
        )
    } else {
        format!(
            "[doctor] {prefix}: {surface} {result} ({}; {}ms)",
            doctor_attempt_cause_phrase(entry.cause),
            entry.elapsed_ms
        )
    }
}

/// Format private local attempt and retry status lines for human `irlume doctor`
/// ONLY (never emitted in `--json` or support reports; R2-DIAG-IMP-002).
pub(crate) fn format_local_attempt_and_retry_lines(
    user: &str,
    attempts: Option<&irlume_common::AttemptRecord>,
    retry: Option<&LocalRetrySummary>,
) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(record) = attempts {
        if let Some(auth) = &record.latest_authenticate {
            lines.push(format_attempt_entry_line(
                &format!("recent real sign-in ({user})"),
                auth,
            ));
        }
        if let Some(ident) = &record.latest_identify {
            lines.push(format_attempt_entry_line(
                &format!("recent recognition test ({user})"),
                ident,
            ));
        }
    }
    if let Some(retry) = retry {
        let ceiling = match (retry.cumulative_unsuccessful, retry.cumulative_limit) {
            (Some(used), Some(limit)) => format!(
                "; cumulative face budget {used}/{limit}{}",
                if retry.cumulative_reset_required {
                    " (reset required)"
                } else {
                    ""
                }
            ),
            (None, Some(limit)) => format!("; cumulative face budget limit {limit}"),
            _ => String::new(),
        };
        let reset_note = if retry.recovery_required {
            "admin reset required (`sudo irlume retry reset`)"
        } else if retry.password_reset_available {
            "password-verified reset available (`irlume retry reset`)"
        } else {
            "password-verified reset unavailable on this host"
        };
        lines.push(format!(
            "[doctor] face retry state ({user}): {} failure(s), {}s cooldown{ceiling}; {reset_note} (separate from system pam_faillock)",
            retry.failures, retry.cooldown_seconds
        ));
    }
    lines
}

/// Rank recorded doctor checks into a 3-line primary finding (R2-DIAG-IMP-001).
pub(crate) fn primary_finding_from_checks(
    checks: &[crate::doctor_report::Check],
    retry_blocker: Option<&str>,
) -> PrimaryFinding {
    use crate::doctor_report::State;

    let find = |id: &str| checks.iter().find(|c| c.id == id);

    if let Some(c) = find("capture-blocked").filter(|c| c.state == State::Fail) {
        return PrimaryFinding {
            what_stopped: "camera capture is blocked after a device stop fault".into(),
            now: c
                .detail
                .clone()
                .unwrap_or_else(|| crate::CAPTURE_BLOCKED_PRECAUTION.to_owned()),
            next: "use your password, check no sign-in is underway, restart irlumed when safe, then re-run `irlume doctor`"
                .into(),
        };
    }

    if let Some(c) = find("daemon").filter(|c| matches!(c.state, State::Fail | State::Warn)) {
        let detail = c.detail.as_deref().unwrap_or("daemon is not ready");
        let next = if detail.contains("starting") {
            "wait a few seconds for models to finish loading, then re-run `irlume doctor`"
        } else if detail.contains("access denied") || detail.contains("EACCES") {
            "run from an authorized account or check `/run/irlume.sock` permissions"
        } else {
            "inspect `systemctl status irlumed` and `irlume logs`"
        };
        return PrimaryFinding {
            what_stopped: format!("daemon readiness ({detail})"),
            now: "password sign-in remains available; live face checks cannot complete until irlumed answers"
                .into(),
            next: next.into(),
        };
    }

    if let Some(c) = find("templates").filter(|c| c.state == State::Fail) {
        return PrimaryFinding {
            what_stopped: "encrypted face templates cannot be opened (template key missing)".into(),
            now: c
                .detail
                .clone()
                .unwrap_or_else(|| "template key missing".into()),
            next: "run `irlume recovery restore` if a recovery passphrase is set, otherwise re-enroll with `irlume enroll --reset`"
                .into(),
        };
    }

    if let Some(c) = checks.iter().find(|c| c.state == State::Fail) {
        let detail = c.detail.as_deref().unwrap_or("failed check");
        return PrimaryFinding {
            what_stopped: format!("{} ({detail})", c.id),
            now: "password sign-in stays available while this failure blocks face readiness".into(),
            next: format!(
                "inspect the `{}` finding below and re-run `irlume doctor`",
                c.id
            ),
        };
    }

    if let Some(blocker) = retry_blocker {
        return PrimaryFinding {
            what_stopped: blocker.to_owned(),
            now: "ordinary password sign-in remains available".into(),
            next: "run `irlume retry status` (or `irlume retry reset` once ready)".into(),
        };
    }

    if let Some(c) = find("display-manager").filter(|c| c.state == State::Warn) {
        let detail = c
            .detail
            .as_deref()
            .unwrap_or("active display manager is unsupported or excluded");
        return PrimaryFinding {
            what_stopped: format!("display manager wiring ({detail})"),
            now: "password sign-in remains active; face login is not wired on the active greeter"
                .into(),
            next: "check the display-manager note below and `irlume login status`".into(),
        };
    }

    if let Some(c) = find("login-wiring").filter(|c| c.state == State::Warn) {
        return PrimaryFinding {
            what_stopped: c
                .detail
                .clone()
                .unwrap_or_else(|| "active login greeter is not wired for face auth".into()),
            now: "password sign-in stays active; face unlock will not run on the login screen"
                .into(),
            next: "check `irlume login status` (and the login-wiring guidance below)".into(),
        };
    }

    if let Some(c) = checks.iter().find(|c| {
        c.state == State::Warn
            && matches!(
                c.id,
                "keyring-secrets" | "keyring-os-upgrade" | "sealed-storage"
            )
    }) {
        let detail = c.detail.as_deref().unwrap_or("wallet or seal warning");
        return PrimaryFinding {
            what_stopped: format!("{} ({detail})", c.id),
            now: "face sign-in may leave the wallet locked or need re-binding".into(),
            next: "run `irlume keyring status` (and `sudo irlume diag` if PCR drift is suspected)"
                .into(),
        };
    }

    if let Some(c) = checks.iter().find(|c| c.state == State::Warn) {
        let detail = c.detail.as_deref().unwrap_or("attention recommended");
        return PrimaryFinding {
            what_stopped: format!("{} ({detail})", c.id),
            now: "no hard failure detected, but a warning needs attention".into(),
            next: format!("review the `{}` warning below", c.id),
        };
    }

    if let Some(c) = checks.iter().find(|c| c.state == State::Unknown) {
        let detail = c.detail.as_deref().unwrap_or("could not be verified");
        return PrimaryFinding {
            what_stopped: format!("unverified check: {} ({detail})", c.id),
            now: "no warnings or failures were observed in the checks that completed".into(),
            next:
                "re-run with `sudo irlume doctor` or verify daemon access to resolve unknown checks"
                    .into(),
        };
    }

    PrimaryFinding {
        what_stopped: "none (all observed checks passed)".into(),
        now: "no warnings or failures reported".into(),
        next: "check `irlume login status` to confirm your active trigger mode".into(),
    }
}

fn observe_local_doctor_context(
    user: &str,
) -> (
    Option<irlume_common::AttemptRecord>,
    Option<LocalRetrySummary>,
) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let attempts = match irlume_common::client::request_until(
        &irlume_common::Request::LastAttempts {
            user: user.to_owned(),
        },
        deadline,
    ) {
        Ok(irlume_common::Response::LastAttempts(record)) => Some(record),
        _ => None,
    };
    let retry = match irlume_common::client::request_until(
        &irlume_common::Request::RetryStatus {
            user: user.to_owned(),
        },
        deadline,
    ) {
        Ok(irlume_common::Response::RetryStatus {
            failures,
            cooldown_seconds,
            recovery_required,
            password_reset_available,
            face_budget,
            ..
        }) => Some(LocalRetrySummary {
            failures,
            cooldown_seconds,
            recovery_required,
            password_reset_available,
            cumulative_unsuccessful: face_budget.as_ref().and_then(|b| b.unsuccessful_requests),
            cumulative_limit: face_budget.as_ref().map(|b| b.limit),
            cumulative_reset_required: face_budget.as_ref().is_some_and(|b| b.reset_required),
        }),
        _ => None,
    };
    (attempts, retry)
}

pub(crate) fn doctor(args: &[String]) -> std::process::ExitCode {
    let wants_check = match parse_doctor_args(args) {
        Ok(wants_check) => wants_check,
        Err(msg) => {
            eprintln!("{msg}");
            return std::process::ExitCode::from(2);
        }
    };
    let mut report = crate::doctor_report::Report::new_human_buffered();
    let run = doctor_run(&mut report, args);
    let summary = report.summary();
    let user = user_arg(args);
    let (attempts, retry) = observe_local_doctor_context(&user);
    let retry_blocker = retry.as_ref().and_then(LocalRetrySummary::blocker_phrase);
    let primary = primary_finding_from_checks(report.checks(), retry_blocker.as_deref());
    println!("[doctor] What stopped: {}", primary.what_stopped);
    println!("[doctor] Now: {}", primary.now);
    println!("[doctor] Next: {}", primary.next);
    for line in format_local_attempt_and_retry_lines(&user, attempts.as_ref(), retry.as_ref()) {
        println!("{line}");
    }
    for line in report.into_human_lines() {
        println!("{line}");
    }
    if let Some(closing) = doctor_closing(summary) {
        println!("{closing}");
    }
    if wants_check {
        std::process::ExitCode::from(summary.check_exit_code())
    } else {
        run
    }
}

/// Whether an unreadable scan entry is a deliberately hardened no-records
/// YUYV IR node: the open was refused on permissions, the USB identity is in
/// the table the packaged rule ships, and the node's own state reads
/// hardened. Pure over the gathered facts so the rule is testable without a
/// camera (Codex #1109 round 5).
pub(crate) fn hardened_ir_node_present(
    errno: Option<i32>,
    usb: Option<(u16, u16)>,
    access: irlume_camera::node_access::NodeAccess,
) -> bool {
    matches!(errno, Some(libc::EACCES) | Some(libc::EPERM))
        && usb.is_some_and(|id| irlume_camera::uvc_descriptor::NO_RECORDS_YUYV_IR.contains(&id))
        && access == irlume_camera::node_access::NodeAccess::Hardened
}

/// The `camera-nodes` verdict when `/dev` listing succeeded: a classified IR
/// node passes, as does a deliberately hardened one (the daemon opens it as
/// root); nothing readable at all fails; some cameras but no IR warns.
#[cfg(test)]
pub(crate) fn camera_nodes_state(
    has_ir: bool,
    nothing_classified: bool,
    hardened_ir_present: bool,
) -> crate::doctor_report::State {
    camera_nodes_check(has_ir, nothing_classified, hardened_ir_present, false).0
}

/// The `camera-nodes` verdict taking `/dev` listing failure into account
/// (DIAG-BUG-013): positive IR evidence still passes, while an incomplete or
/// failed listing with no positive IR evidence is `Unknown` instead of `Fail`
/// or `Warn`.
pub(crate) fn camera_nodes_check(
    has_ir: bool,
    nothing_classified: bool,
    hardened_ir_present: bool,
    listing_error_present: bool,
) -> (crate::doctor_report::State, Option<&'static str>) {
    use crate::doctor_report::State;
    if has_ir || hardened_ir_present {
        (State::Pass, None)
    } else if listing_error_present {
        (
            State::Unknown,
            Some("camera device listing was incomplete or failed; IR camera presence is unknown"),
        )
    } else if nothing_classified {
        (State::Fail, None)
    } else {
        (State::Warn, None)
    }
}

/// The `ir-node-access` verdict taking `/dev` listing failure into account
/// (DIAG-BUG-013): never claim no affected IR camera is present when listing
/// failed, while keeping positive warnings observed on listed devices.
pub(crate) fn ir_node_access_check(
    rows: &[(crate::doctor_report::State, String)],
    listing_error_present: bool,
) -> (crate::doctor_report::State, String) {
    use crate::doctor_report::State;
    if rows.is_empty() {
        if listing_error_present {
            (
                State::Unknown,
                "camera device listing was incomplete or failed; whether a descriptor-attested \
                 YUYV IR camera without per-frame illumination records is present is unknown"
                    .to_owned(),
            )
        } else {
            (
                State::Info,
                "no descriptor-attested YUYV IR camera without per-frame illumination \
                 records on this machine"
                    .to_owned(),
            )
        }
    } else {
        let worst = ir_node_access_worst(rows);
        let mut detail = rows
            .iter()
            .map(|(_, detail)| detail.clone())
            .collect::<Vec<_>>()
            .join("; ");
        if listing_error_present {
            detail.push_str(
                "; camera device listing was incomplete, so additional cameras could not be checked",
            );
            let state = match worst {
                State::Warn | State::Fail => worst,
                State::Pass | State::Info | State::Unknown => State::Unknown,
            };
            (state, detail)
        } else {
            (worst, detail)
        }
    }
}

/// Whether an unreadable emitter store error string is an actual permission
/// refusal (as opposed to an I/O or non-directory error).
pub(crate) fn emitter_unreadable_reason(why: &str) -> Option<crate::doctor_report::CheckReason> {
    let lower = why.to_ascii_lowercase();
    (lower.contains("permission denied")
        || lower.contains("operation not permitted")
        || lower.contains("(os error 13)")
        || lower.contains("(os error 1)"))
    .then_some(crate::doctor_report::CheckReason::RequiresAdmin)
}

/// Classification of a failed daemon query in `doctor` (DIAG-BUG-012) so store,
/// permission, startup, busy, or older-daemon failures are never mistaken for
/// a stopped daemon or empty account, and machine JSON never embeds account
/// names or raw error prose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DaemonQueryFailure {
    Unreachable,
    SocketAccessDenied,
    PermissionRefused,
    DaemonStarting,
    DaemonBusy,
    DaemonUnsupported,
    StoreError,
    TransportError,
}

pub(crate) fn classify_daemon_query_failure(
    reply: &std::io::Result<irlume_common::Response>,
) -> DaemonQueryFailure {
    use irlume_common::{OperationErrorCode, OutcomeCause, Response};
    match reply {
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            DaemonQueryFailure::SocketAccessDenied
        }
        Err(error) if irlume_common::client::proves_daemon_absent(error) => {
            DaemonQueryFailure::Unreachable
        }
        Err(_) => DaemonQueryFailure::TransportError,
        Ok(Response::OperationError {
            code: OperationErrorCode::NotAuthorized,
            ..
        }) => DaemonQueryFailure::PermissionRefused,
        Ok(Response::OperationError {
            cause: Some(OutcomeCause::DaemonStarting),
            ..
        }) => DaemonQueryFailure::DaemonStarting,
        Ok(Response::OperationError { .. }) => DaemonQueryFailure::StoreError,
        Ok(Response::Error(msg)) => {
            let lower = msg.to_ascii_lowercase();
            if lower == "bad request" || lower.contains("unknown request") {
                DaemonQueryFailure::DaemonUnsupported
            } else if lower.contains("still starting") {
                DaemonQueryFailure::DaemonStarting
            } else if lower.contains("daemon busy") {
                DaemonQueryFailure::DaemonBusy
            } else if lower.starts_with("not authorized")
                || lower.contains("not authorized to ")
                || lower.contains("requires root")
            {
                DaemonQueryFailure::PermissionRefused
            } else {
                DaemonQueryFailure::StoreError
            }
        }
        Ok(_) => DaemonQueryFailure::TransportError,
    }
}

/// Known vs unknown enrollment observation for `ir-calibration` and
/// `login-wiring` (DIAG-BUG-012).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EnrollmentObservation {
    Known {
        enrolled: bool,
        ir_ratio_calibrated: bool,
        camera_groups: Vec<irlume_common::CameraGroupSummary>,
        camera_store_error: Option<String>,
    },
    Unknown(DaemonQueryFailure),
}

pub(crate) fn enrollment_unknown_detail(failure: DaemonQueryFailure) -> &'static str {
    match failure {
        DaemonQueryFailure::Unreachable => {
            "enrollment state unknown because daemon is not reachable"
        }
        DaemonQueryFailure::SocketAccessDenied => {
            "enrollment state unknown because daemon socket access was denied"
        }
        DaemonQueryFailure::PermissionRefused => {
            "enrollment state unknown because daemon refused access for this account"
        }
        DaemonQueryFailure::DaemonStarting => {
            "enrollment state unknown because daemon is still starting"
        }
        DaemonQueryFailure::DaemonBusy => "enrollment state unknown because daemon is busy",
        DaemonQueryFailure::DaemonUnsupported => {
            "enrollment state unknown because running daemon predates this query"
        }
        DaemonQueryFailure::StoreError => {
            "enrollment state unknown because daemon reported an enrollment store or metadata error"
        }
        DaemonQueryFailure::TransportError => {
            "enrollment state unknown because daemon query failed"
        }
    }
}

pub(crate) fn recovery_unknown_lines(
    user: &str,
    failure: DaemonQueryFailure,
) -> (String, &'static str) {
    match failure {
        DaemonQueryFailure::Unreachable => (
            format!(
                "[doctor] templates ({user}): unknown (daemon not reachable; run `irlume recovery status`)"
            ),
            "daemon not reachable",
        ),
        DaemonQueryFailure::SocketAccessDenied => (
            format!("[doctor] templates ({user}): unknown (socket access denied)"),
            "daemon socket access denied",
        ),
        DaemonQueryFailure::PermissionRefused => (
            format!(
                "[doctor] templates ({user}): unknown (daemon refused access for this account)"
            ),
            "daemon refused access to template status for this account",
        ),
        DaemonQueryFailure::DaemonStarting => (
            format!("[doctor] templates ({user}): unknown (daemon is still starting; retry shortly)"),
            "daemon is still starting",
        ),
        DaemonQueryFailure::DaemonBusy => (
            format!("[doctor] templates ({user}): unknown (daemon is busy; retry shortly)"),
            "daemon is busy",
        ),
        DaemonQueryFailure::DaemonUnsupported => (
            format!("[doctor] templates ({user}): unknown (running daemon predates this query)"),
            "running daemon predates this query",
        ),
        DaemonQueryFailure::StoreError => (
            format!(
                "[doctor] templates ({user}): unknown (daemon reported a template store or metadata error; run `irlume recovery status`)"
            ),
            "daemon reported a template store or metadata error",
        ),
        DaemonQueryFailure::TransportError => (
            format!(
                "[doctor] templates ({user}): unknown (daemon query failed; run `irlume recovery status`)"
            ),
            "daemon query failed",
        ),
    }
}

pub(crate) fn ir_calibration_check(
    enrollment: &EnrollmentObservation,
    ir_pair: bool,
) -> (crate::doctor_report::State, Option<&'static str>) {
    use crate::doctor_report::State;
    if !ir_pair {
        return (State::Info, None);
    }
    match enrollment {
        EnrollmentObservation::Known {
            enrolled: false, ..
        } => (State::Info, None),
        EnrollmentObservation::Known {
            enrolled: true,
            ir_ratio_calibrated: true,
            ..
        } => (State::Pass, None),
        EnrollmentObservation::Known {
            enrolled: true,
            ir_ratio_calibrated: false,
            ..
        } => (State::Warn, None),
        EnrollmentObservation::Unknown(failure) => {
            (State::Unknown, Some(enrollment_unknown_detail(*failure)))
        }
    }
}

#[cfg(test)]
pub(crate) fn login_wiring_check(
    login_ok: bool,
    enrollment: &EnrollmentObservation,
) -> (crate::doctor_report::State, Option<&'static str>) {
    use crate::doctor_report::State;
    if login_ok {
        return (State::Pass, None);
    }
    match enrollment {
        EnrollmentObservation::Known { enrolled: true, .. } => (State::Warn, None),
        EnrollmentObservation::Known {
            enrolled: false, ..
        } => (State::Info, None),
        EnrollmentObservation::Unknown(failure) => {
            (State::Unknown, Some(enrollment_unknown_detail(*failure)))
        }
    }
}

/// Active-surface-aware `login-wiring` verdict (R2-DIAG-BUG-004,
/// R2-DIAG-BUG-005): distinguishes unreadable/non-UTF-8 stacks (`Unknown`),
/// unmapped display managers (`Info`, since `display-manager` carries the
/// warning), and stacks with no safe anchor (`Warn` when enrolled / `Info`
/// when not, without suggesting a dead-end `login enable` loop) from
/// confirmed unwired stacks.
pub(crate) fn login_wiring_check_for(
    active_greeter: &crate::pamwire::ActiveLoginWiring,
    enrollment: &EnrollmentObservation,
    remote_seat_blocked: bool,
    no_anchor: bool,
) -> (crate::doctor_report::State, Option<&'static str>) {
    use crate::doctor_report::State;
    use crate::pamwire::ActiveLoginWiring;
    match active_greeter {
        ActiveLoginWiring::Wired { .. }
        | ActiveLoginWiring::NoActiveManager {
            any_greeter_face_wired: Some(true),
            ..
        } => (State::Pass, None),
        ActiveLoginWiring::Unreadable { .. } => (
            State::Unknown,
            Some("active greeter PAM stack is unreadable or non-UTF-8; cannot verify wiring"),
        ),
        ActiveLoginWiring::NoActiveManager {
            any_greeter_face_wired: None,
            ..
        } => (
            State::Unknown,
            Some("at least one greeter PAM stack is unreadable or non-UTF-8; cannot verify wiring"),
        ),
        ActiveLoginWiring::UnrecognizedManager { .. } => (
            State::Info,
            Some("active display manager has no PAM wiring recipe"),
        ),
        ActiveLoginWiring::NotWired { .. }
        | ActiveLoginWiring::NoActiveManager {
            any_greeter_face_wired: Some(false),
            ..
        } => match enrollment {
            EnrollmentObservation::Known { enrolled: true, .. } => (
                State::Warn,
                if remote_seat_blocked {
                    Some("active greeter is excluded while serving remote login screens")
                } else if no_anchor {
                    Some("active greeter PAM stack has no safe anchor for automatic wiring")
                } else {
                    None
                },
            ),
            EnrollmentObservation::Known {
                enrolled: false, ..
            } => (
                State::Info,
                no_anchor
                    .then_some("active greeter PAM stack has no safe anchor for automatic wiring"),
            ),
            EnrollmentObservation::Unknown(failure) => {
                (State::Unknown, Some(enrollment_unknown_detail(*failure)))
            }
        },
    }
}

/// Pure `display-manager` verdict combining recognition, remote-seat
/// exclusion, no-anchor stock PAM stacks, and PAM instruction visibility.
pub(crate) fn display_manager_check_for(
    dm_name: Option<&str>,
    recognized: bool,
    remote_seat_blocked: Option<&str>,
    no_anchor: bool,
    hides_pam_instructions: bool,
) -> (crate::doctor_report::State, Option<String>) {
    use crate::doctor_report::State;
    match (dm_name, recognized, remote_seat_blocked) {
        (Some(dm), true, Some(why)) => (
            State::Warn,
            Some(format!(
                "{dm}; irlume keeps face and fingerprint off it: {why}"
            )),
        ),
        (Some(dm), true, None) if no_anchor => (
            State::Warn,
            Some(format!(
                "{dm}; active PAM stack has no safe anchor for automatic wiring"
            )),
        ),
        (Some(dm), true, None) if hides_pam_instructions => (
            State::Pass,
            Some(format!(
                "{dm}; does not display PAM instructions to the user"
            )),
        ),
        (Some(_), true, None) => (State::Pass, None),
        (Some(_), false, _) => (State::Warn, None),
        (None, _, _) => (State::Info, None),
    }
}

/// One scanned node's facts for `ir_node_access_rows`: its role where the
/// scan classified it (`None` for the unreadable bucket), its USB identity
/// where sysfs answered, its measured access state and its path.
pub(crate) type NodeAccessFact = (
    Option<irlume_camera::Role>,
    Option<(u16, u16)>,
    irlume_camera::node_access::NodeAccess,
    String,
);

/// The `ir-node-access` rows: one per in-class device, over its candidate
/// nodes' measured states (#1069). Candidates are the scan's classified IR
/// nodes (`Some(Role::Ir)`) and its unreadable nodes (`None`), with their USB
/// identities where sysfs answered; anything else never reaches a row. A
/// device with several candidate nodes (its capture and metadata nodes share
/// the rule) gets one row over their worst state. The rows follow `report`,
/// as `Report::account` does: the human report names the device's nodes;
/// `doctor --json` names the device by its USB identity alone. Pure so the
/// wording is testable without a camera.
pub(crate) fn ir_node_access_rows(
    entries: Vec<NodeAccessFact>,
    report: &crate::doctor_report::Report,
) -> Vec<(crate::doctor_report::State, String)> {
    use crate::doctor_report::State;
    use irlume_camera::node_access::NodeAccess;
    let mut devices: std::collections::BTreeMap<(u16, u16), Vec<(String, NodeAccess)>> =
        std::collections::BTreeMap::new();
    for (role, usb, access, path) in entries {
        if !matches!(role, None | Some(irlume_camera::Role::Ir)) {
            continue;
        }
        let Some(id) = usb else { continue };
        if !irlume_camera::uvc_descriptor::NO_RECORDS_YUYV_IR.contains(&id) {
            continue;
        }
        devices.entry(id).or_default().push((path, access));
    }
    let mut rows = Vec::new();
    for (id, nodes) in devices {
        let paths = nodes
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let worst = nodes
            .iter()
            .map(|(_, access)| access)
            .max_by_key(|access| match access {
                NodeAccess::Hardened => 0,
                NodeAccess::Unreadable => 1,
                NodeAccess::Shared(_) => 2,
            })
            .expect("a device row has at least one node");
        let id_text = format!("{:04x}:{:04x}", id.0, id.1);
        // The human report names the nodes; `doctor --json` names the camera
        // by its USB identity (docs/reference/MACHINE-API.md, "Security and privacy").
        let device = if report.human() {
            format!("{id_text} ({paths})")
        } else {
            id_text
        };
        let (state, detail) = match worst {
            NodeAccess::Hardened => (
                State::Pass,
                format!(
                    "{device}: closed to everyone but root; the burst proof \
                     stands without the experimental opt-in"
                ),
            ),
            NodeAccess::Shared(why) => (
                State::Warn,
                format!(
                    "{device}: {why}, so a non-root program can reach the \
                     emitter control within a burst; the burst proof stays inside the \
                     experimental split opt-in until the packaged udev rule applies (it \
                     closes the node at the camera's next plug or boot) or an \
                     administrator closes it"
                ),
            ),
            NodeAccess::Unreadable => (
                State::Unknown,
                format!("{device}: the node's access state could not be read"),
            ),
        };
        rows.push((state, detail));
    }
    rows
}

/// The worst of the per-device row states: a shared device outranks an
/// unreadable one, which outranks a hardened one.
pub(crate) fn ir_node_access_worst(
    rows: &[(crate::doctor_report::State, String)],
) -> crate::doctor_report::State {
    use crate::doctor_report::State;
    if rows.iter().any(|(state, _)| *state == State::Warn) {
        State::Warn
    } else if rows.iter().any(|(state, _)| *state == State::Unknown) {
        State::Unknown
    } else {
        State::Pass
    }
}

/// The negotiated streams against the Windows Hello minimums (#223).
///
/// A line, not a gate: an under-spec stream still authenticates, but a smaller
/// face means fewer pixels behind the centre/edge ratio while a lower rate
/// means fewer usable frames per burst. Saying so is what the user can act on;
/// refusing would break cameras that work fine.
///
/// Both check ids are ALWAYS emitted, whatever this machine has: the machine
/// API's contract is that a check never disappears because it had nothing to
/// say, so an absent node reports Info rather than vanishing. Split from
/// `doctor_run` so a test can drive it against chosen paths; the camera nodes
/// come from `select_pair` at the call site.
pub(crate) fn stream_minimum_checks(
    report: &mut crate::doctor_report::Report,
    rgb_node: &str,
    ir_node: &str,
) {
    use crate::doctor_report::State;
    let checks: [(
        &str,
        &str,
        irlume_camera::Role,
        &str,
        &irlume_camera::StreamMinimum,
    ); 2] = [
        (
            "ir-stream-hello-minimum",
            "IR",
            irlume_camera::Role::Ir,
            ir_node,
            &irlume_camera::HELLO_IR_MIN,
        ),
        (
            "rgb-stream-hello-minimum",
            "RGB",
            irlume_camera::Role::Rgb,
            rgb_node,
            &irlume_camera::HELLO_RGB_MIN,
        ),
    ];
    for (id, label, role, node, min) in checks {
        if !std::path::Path::new(node).exists() {
            dout!(report, "[doctor] {label} stream: no selected node");
            report.check_detail(id, State::Info, "no selected node");
            continue;
        }
        let floor = format!("{}x{}@{}fps", min.width, min.height, min.fps);
        match irlume_camera::negotiated_stream(node, role) {
            Ok(spec) => {
                // Two decimals, because the floor itself is fractional
                // (7.5fps) and a 14.9 rounded to 15 would print a value that
                // contradicts the verdict beside it.
                let rate = match spec.fps {
                    Some(fps) => format!("@{fps:.2}fps"),
                    None => String::new(),
                };
                let shown = format!("{}x{}{rate} {}", spec.width, spec.height, spec.fourcc);
                record_negotiated_stream_check(report, id, label, &shown, &floor, spec.meets(min));
            }
            // Could not negotiate is "could not look" (the camera may be
            // mid-capture by the daemon), never silence and never a warn.
            Err(e) => {
                dout!(report, "[doctor] {label} stream: not readable now ({e})");
                report.check_detail(id, State::Unknown, e.to_string());
            }
        }
    }
}

pub(crate) fn format_negotiated_stream_line(
    label: &str,
    shown: &str,
    floor: &str,
    meets: Option<bool>,
) -> String {
    match meets {
        Some(true) => format!(
            "[doctor] {label} stream (negotiated): {shown} ✓ (Windows Hello minimum {floor})"
        ),
        Some(false) => format!(
            "[doctor] {label} stream (negotiated): {shown} ⚠ below the published Windows \
             Hello minimum {floor}; captures work, but expect weaker liveness \
             margins on this module"
        ),
        None => format!(
            "[doctor] {label} stream (negotiated): {shown}; dimensions meet the Windows \
             Hello minimum {floor}, the driver reports no frame rate"
        ),
    }
}

pub(crate) fn record_negotiated_stream_check(
    report: &mut crate::doctor_report::Report,
    id: &'static str,
    label: &str,
    shown: &str,
    floor: &str,
    meets: Option<bool>,
) {
    use crate::doctor_report::State;
    let line = format_negotiated_stream_line(label, shown, floor, meets);
    dout!(report, "{line}");
    let state = match meets {
        Some(true) => State::Pass,
        Some(false) => State::Warn,
        None => State::Info,
    };
    report.check_detail(id, state, shown);
}

pub(crate) fn selected_stream_minimum_checks(
    report: &mut crate::doctor_report::Report,
    pair: Option<(String, String)>,
) {
    let (rgb_node, ir_node) = pair.unwrap_or_default();
    stream_minimum_checks(report, &rgb_node, &ir_node);
}

pub(crate) fn format_usb_streaming_diagnostics_detail(
    diag: &irlume_camera::UsbStreamingDiagnostics,
) -> String {
    let mut parts = Vec::new();
    if diag.clock_frequency_hz > 0 && diag.clock_frequency_hz % 1_000_000 == 0 {
        parts.push(format!("clock={}MHz", diag.clock_frequency_hz / 1_000_000));
    } else if diag.clock_frequency_hz > 0 {
        parts.push(format!("clock={}Hz", diag.clock_frequency_hz));
    }
    parts.push(if diag.is_isochronous { "isoc" } else { "bulk" }.to_string());
    if let Some(cf) = diag.color_format {
        parts.push(format!(
            "color=({},{},{})",
            cf.color_primaries, cf.transfer_characteristics, cf.matrix_coefficients
        ));
    }
    if diag.speed_millimbps >= 5_000_000 {
        if let Some(ss) = diag.max_ss_bytes_per_interval {
            parts.push(format!("max_ss={ss}B/int"));
        } else if let Some(hs) = diag.max_hs_bytes_per_uframe {
            parts.push(format!("max_hs={hs}B/uf"));
        } else if let Some(pkt) = diag.bulk_max_packet_size {
            parts.push(format!("max_pkt={pkt}B"));
        }
    } else if let (Some(yuyv), Some(ir)) = (diag.yuyv_alt_bytes, diag.sibling_ir_alt_bytes) {
        let sum = yuyv.saturating_add(ir);
        let threshold =
            irlume_camera::uvc_descriptor::USB2_HS_CONSERVATIVE_PAIR_THRESHOLD_BYTES_PER_UFRAME;
        let mut bw = format!("yuyv={yuyv}B/uf + ir={ir}B/uf = {sum}/{threshold} B/uf");
        if sum > threshold {
            bw.push_str(" (above 3072 B/uf conservative pair threshold)");
        }
        if let Some(nv12) = diag.nv12_alt_bytes {
            bw.push_str(&format!(", nv12={nv12}B/uf"));
        }
        parts.push(bw);
    } else if let Some(hs) = diag.max_hs_bytes_per_uframe {
        parts.push(format!("max_hs={hs}B/uf"));
    } else if let Some(pkt) = diag.bulk_max_packet_size {
        parts.push(format!("max_pkt={pkt}B"));
    }
    parts.join(" ")
}

pub(crate) fn format_usb_streaming_diagnostics_line(
    diag: &irlume_camera::UsbStreamingDiagnostics,
) -> String {
    format!(
        "[doctor] RGB USB streaming: {}",
        format_usb_streaming_diagnostics_detail(diag)
    )
}

/// Passive sysfs USB VideoStreaming summary for the selected RGB node. Always
/// emits `rgb-usb-streaming` (`State::Info`) without opening `/dev/video*`.
pub(crate) fn selected_rgb_usb_streaming_check(
    report: &mut crate::doctor_report::Report,
    pair: Option<&(String, String)>,
) {
    use crate::doctor_report::State;
    if let Some((rgb_node, _)) = pair {
        if !rgb_node.is_empty() {
            if let Some(diag) = irlume_camera::usb_streaming_diagnostics(rgb_node) {
                let detail = format_usb_streaming_diagnostics_detail(&diag);
                dout!(report, "{}", format_usb_streaming_diagnostics_line(&diag));
                report.check_detail("rgb-usb-streaming", State::Info, detail);
                return;
            }
        }
    }
    report.check_detail(
        "rgb-usb-streaming",
        State::Info,
        "no selected RGB USB streaming descriptor",
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProfileRgbFormatDisableReason {
    EnvZero,
    EnvIgnore,
    DaemonEnvOverride,
    SettingsConf,
    UnverifiedUnreadableSettings,
}

impl ProfileRgbFormatDisableReason {
    const fn label(self) -> &'static str {
        match self {
            Self::EnvZero => "IRLUME_PROFILE_RGB_FORMAT=0",
            Self::EnvIgnore => "IRLUME_PROFILE_RGB_FORMAT=ignore",
            Self::DaemonEnvOverride => "IRLUME_PROFILE_RGB_FORMAT=0/ignore",
            Self::SettingsConf => "settings.conf profile_rgb_format=ignore",
            Self::UnverifiedUnreadableSettings => {
                "policy state unverified (settings.conf unreadable)"
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProfileRgbBlcDisableReason {
    EnvZero,
    EnvIgnore,
    DaemonEnvOverride,
    SettingsConf,
    UnsupportedByRunningDaemon,
    UnverifiedUnreadableSettings,
}

impl ProfileRgbBlcDisableReason {
    const fn label(self) -> &'static str {
        match self {
            Self::EnvZero => "IRLUME_PROFILE_RGB_BLC=0",
            Self::EnvIgnore => "IRLUME_PROFILE_RGB_BLC=ignore",
            Self::DaemonEnvOverride => "IRLUME_PROFILE_RGB_BLC=0/ignore",
            Self::SettingsConf => "settings.conf profile_rgb_blc=ignore",
            Self::UnsupportedByRunningDaemon => {
                "not applied by running irlumed (older daemon ignores schema v3 profiles)"
            }
            Self::UnverifiedUnreadableSettings => {
                "policy state unverified (settings.conf unreadable)"
            }
        }
    }
}

/// Higher-precedence RGB BLC overrides (`rgb_blc=0` kill switch or explicit
/// `rgb_blc_policy` in env or `settings.conf`) or unverified unreadable
/// settings that prevent asserting a matched `cameras.d` schema-v3
/// `[capture].preferred_rgb_blc` preference applies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ProfileRgbBlcPrecedenceOverride {
    #[default]
    None,
    KillSwitchEnv,
    KillSwitchSettingsConf,
    PolicyEnv(irlume_common::RgbBlcPolicy),
    PolicySettingsConf(irlume_common::RgbBlcPolicy),
    UnverifiedUnreadableSettings,
}

/// Observed runtime context used by `doctor` and TUI Diagnostics to attribute
/// `cameras.d` RGB format and RGB BLC profile suppression accurately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CameraProfilesDoctorContext {
    pub(crate) format_disable_reason: ProfileRgbFormatDisableReason,
    pub(crate) blc_disable_reason: ProfileRgbBlcDisableReason,
    pub(crate) blc_override: ProfileRgbBlcPrecedenceOverride,
}

impl Default for CameraProfilesDoctorContext {
    fn default() -> Self {
        Self {
            format_disable_reason: ProfileRgbFormatDisableReason::EnvZero,
            blc_disable_reason: ProfileRgbBlcDisableReason::EnvZero,
            blc_override: ProfileRgbBlcPrecedenceOverride::None,
        }
    }
}

#[cfg(test)]
pub(crate) fn format_camera_profiles_summary(
    summary: &irlume_camera::profiles::CameraProfilesSummary,
) -> (crate::doctor_report::State, String) {
    format_camera_profiles_summary_with_context(summary, CameraProfilesDoctorContext::default())
}

#[cfg(test)]
pub(crate) fn format_camera_profiles_summary_with_reason(
    summary: &irlume_camera::profiles::CameraProfilesSummary,
    disable_reason: ProfileRgbFormatDisableReason,
) -> (crate::doctor_report::State, String) {
    format_camera_profiles_summary_with_context(
        summary,
        CameraProfilesDoctorContext {
            format_disable_reason: disable_reason,
            ..CameraProfilesDoctorContext::default()
        },
    )
}

pub(crate) fn format_camera_profiles_summary_with_context(
    summary: &irlume_camera::profiles::CameraProfilesSummary,
    ctx: CameraProfilesDoctorContext,
) -> (crate::doctor_report::State, String) {
    use crate::doctor_report::State;
    use irlume_camera::profiles::{SelectedRgbBlcProfilePreference, SelectedRgbProfilePreference};

    if let Some(error) = &summary.load_error {
        return (
            State::Warn,
            format!(
                "could not read {}: {}",
                irlume_camera::profiles::DEFAULT_PROFILES_DIR,
                irlume_common::single_line(error, 160),
            ),
        );
    }

    let state = if summary.malformed_ignored_count() > 0 {
        State::Warn
    } else {
        State::Info
    };

    let mut parts = Vec::new();
    if summary.total_loaded() == 0 {
        parts.push("0 loaded".to_string());
    } else {
        parts.push(format!(
            "{} loaded ({} v1, {} v2, {} v3)",
            summary.total_loaded(),
            summary.v1_count,
            summary.v2_count,
            summary.v3_count,
        ));
    }

    if !summary.ignored.is_empty() {
        const MAX_SHOWN: usize = 4;
        // Surface malformed/rejected profiles ahead of future-schema entries so
        // truncation never hides the file(s) responsible for a `Warn` state.
        let shown: Vec<String> = summary
            .ignored
            .iter()
            .filter(|item| !item.future_schema)
            .chain(summary.ignored.iter().filter(|item| item.future_schema))
            .take(MAX_SHOWN)
            .map(|item| {
                format!(
                    "{}: {}",
                    irlume_common::single_line(&item.file_name, 64),
                    irlume_common::single_line(&item.reason, 120),
                )
            })
            .collect();
        let mut ignored_part = format!("{} ignored ({}", summary.ignored.len(), shown.join(", "));
        if summary.ignored.len() > MAX_SHOWN {
            ignored_part.push_str(&format!(", +{} more", summary.ignored.len() - MAX_SHOWN));
        }
        ignored_part.push(')');
        parts.push(ignored_part);
    }

    // An older running daemon predating `profile_rgb_blc` rejects the entire
    // schema-v3 TOML file (not just `preferred_rgb_blc`), so never attribute
    // `preferred_rgb_format` from a schema-v3+ file as active on it. Schema v2
    // profiles remain active when `profile_rgb_format` is enabled.
    let older_daemon_v3_version =
        if ctx.blc_disable_reason == ProfileRgbBlcDisableReason::UnsupportedByRunningDaemon {
            summary.selected_schema_version.filter(|&v| v >= 3)
        } else {
            None
        };

    match &summary.selected_rgb {
        Some(
            SelectedRgbProfilePreference::Active {
                vid, pid, format, ..
            }
            | SelectedRgbProfilePreference::SuppressedByEnv { vid, pid, format }
            | SelectedRgbProfilePreference::BrioQuirkPreserved { vid, pid, format }
            | SelectedRgbProfilePreference::BusSpeedMismatch {
                vid, pid, format, ..
            },
        ) if older_daemon_v3_version.is_some() => {
            let ver = older_daemon_v3_version.unwrap_or(3);
            parts.push(format!(
                "RGB format source: profile {vid}:{pid} v{ver} preference {} {}",
                format.as_str(),
                ctx.blc_disable_reason.label(),
            ));
        }
        Some(SelectedRgbProfilePreference::NoRgbFormatPreference {
            vid,
            pid,
            schema_version,
        }) if ctx.blc_disable_reason == ProfileRgbBlcDisableReason::UnsupportedByRunningDaemon
            && *schema_version >= 3 =>
        {
            parts.push(format!(
                "RGB format source: default (profile {vid}:{pid} v{schema_version} {})",
                ctx.blc_disable_reason.label(),
            ));
        }
        Some(
            SelectedRgbProfilePreference::Active {
                vid, pid, format, ..
            }
            | SelectedRgbProfilePreference::SuppressedByEnv { vid, pid, format },
        ) if ctx.format_disable_reason
            == ProfileRgbFormatDisableReason::UnverifiedUnreadableSettings =>
        {
            parts.push(format!(
                "RGB format source: profile {vid}:{pid} preference {} unverified \
                 (settings.conf unreadable; cannot determine effective format policy)",
                format.as_str(),
            ));
        }
        Some(SelectedRgbProfilePreference::Active {
            vid,
            pid,
            format,
            scope,
        }) => parts.push(format!(
            "RGB format source: profile {vid}:{pid} prefers {} (bus: {})",
            format.as_str(),
            scope.as_str(),
        )),
        Some(SelectedRgbProfilePreference::SuppressedByEnv { vid, pid, format }) => {
            parts.push(format!(
                "RGB format source: profile {vid}:{pid} preference {} suppressed by \
                 {} (using standard/USB 2.0 order)",
                format.as_str(),
                ctx.format_disable_reason.label(),
            ));
        }
        Some(SelectedRgbProfilePreference::BrioQuirkPreserved { vid, pid, format }) => {
            parts.push(format!(
                "RGB format source: profile {vid}:{pid} preference {} bypassed \
                 (Logitech BRIO 800x600 YUYV quirk preserved)",
                format.as_str(),
            ));
        }
        Some(SelectedRgbProfilePreference::BusSpeedMismatch {
            vid,
            pid,
            format,
            scope,
            speed_millimbps,
        }) => {
            let link = if *speed_millimbps == 0 {
                "unknown link speed".to_string()
            } else if *speed_millimbps % 1000 == 0 {
                format!("{} Mbps link", speed_millimbps / 1000)
            } else {
                let whole = speed_millimbps / 1000;
                let frac = format!("{:03}", speed_millimbps % 1000);
                let frac = frac.trim_end_matches('0');
                format!("{whole}.{frac} Mbps link")
            };
            parts.push(format!(
                "RGB format source: profile {vid}:{pid} preference {} inactive \
                 (scope {} does not match {link}; using standard/USB 2.0 order)",
                format.as_str(),
                scope.as_str(),
            ));
        }
        Some(SelectedRgbProfilePreference::NoRgbFormatPreference {
            vid,
            pid,
            schema_version,
        }) => parts.push(format!(
            "RGB format source: default (profile {vid}:{pid} v{schema_version} declares no \
             preferred_rgb_format)"
        )),
        Some(SelectedRgbProfilePreference::NoMatchingProfile) => {
            if summary.profile_rgb_format_enabled {
                parts.push("RGB format source: default (no matching profile)".to_string());
            } else {
                parts.push(format!(
                    "RGB format source: default (no matching profile; {})",
                    ctx.format_disable_reason.label(),
                ));
            }
        }
        None => {
            if !summary.profile_rgb_format_enabled {
                match ctx.format_disable_reason {
                    ProfileRgbFormatDisableReason::UnverifiedUnreadableSettings => {
                        parts.push(
                            "schema v2/v3 preferred_rgb_format status unverified (settings.conf \
                             unreadable)"
                                .to_string(),
                        );
                    }
                    ProfileRgbFormatDisableReason::EnvZero
                    | ProfileRgbFormatDisableReason::EnvIgnore
                    | ProfileRgbFormatDisableReason::DaemonEnvOverride
                    | ProfileRgbFormatDisableReason::SettingsConf => {
                        parts.push(format!(
                            "{} (schema v2/v3 preferred_rgb_format disabled)",
                            ctx.format_disable_reason.label(),
                        ));
                    }
                }
            }
        }
    }

    match &summary.selected_rgb_blc {
        Some(SelectedRgbBlcProfilePreference::Active { vid, pid, policy })
        | Some(SelectedRgbBlcProfilePreference::SuppressedByRollbackValve { vid, pid, policy }) => {
            match ctx.blc_override {
                ProfileRgbBlcPrecedenceOverride::KillSwitchEnv => parts.push(format!(
                    "RGB BLC source: profile {vid}:{pid} preference {} suppressed by \
                     IRLUME_RGB_BLC=0 (using keep)",
                    policy.as_str(),
                )),
                ProfileRgbBlcPrecedenceOverride::KillSwitchSettingsConf => parts.push(format!(
                    "RGB BLC source: profile {vid}:{pid} preference {} suppressed by \
                     settings.conf rgb_blc=0 (using keep)",
                    policy.as_str(),
                )),
                ProfileRgbBlcPrecedenceOverride::PolicyEnv(effective) => parts.push(format!(
                    "RGB BLC source: profile {vid}:{pid} preference {} suppressed by \
                     IRLUME_RGB_BLC_POLICY={}",
                    policy.as_str(),
                    effective.as_str(),
                )),
                ProfileRgbBlcPrecedenceOverride::PolicySettingsConf(effective) => {
                    parts.push(format!(
                        "RGB BLC source: profile {vid}:{pid} preference {} suppressed by \
                         settings.conf rgb_blc_policy={}",
                        policy.as_str(),
                        effective.as_str(),
                    ));
                }
                ProfileRgbBlcPrecedenceOverride::UnverifiedUnreadableSettings => {
                    parts.push(format!(
                        "RGB BLC source: profile {vid}:{pid} preference {} unverified \
                         (settings.conf unreadable; cannot determine effective BLC policy)",
                        policy.as_str(),
                    ));
                }
                ProfileRgbBlcPrecedenceOverride::None => {
                    if !summary.profile_rgb_blc_enabled
                        || matches!(
                            summary.selected_rgb_blc,
                            Some(SelectedRgbBlcProfilePreference::SuppressedByRollbackValve { .. })
                        )
                    {
                        match ctx.blc_disable_reason {
                            ProfileRgbBlcDisableReason::UnsupportedByRunningDaemon => {
                                parts.push(format!(
                                    "RGB BLC source: profile {vid}:{pid} preference {} {}",
                                    policy.as_str(),
                                    ctx.blc_disable_reason.label(),
                                ));
                            }
                            ProfileRgbBlcDisableReason::UnverifiedUnreadableSettings => {
                                parts.push(format!(
                                    "RGB BLC source: profile {vid}:{pid} preference {} unverified \
                                     (settings.conf unreadable; cannot determine effective BLC policy)",
                                    policy.as_str(),
                                ));
                            }
                            ProfileRgbBlcDisableReason::EnvZero
                            | ProfileRgbBlcDisableReason::EnvIgnore
                            | ProfileRgbBlcDisableReason::DaemonEnvOverride
                            | ProfileRgbBlcDisableReason::SettingsConf => {
                                parts.push(format!(
                                    "RGB BLC source: profile {vid}:{pid} preference {} suppressed by \
                                     {} (using compiled auto)",
                                    policy.as_str(),
                                    ctx.blc_disable_reason.label(),
                                ));
                            }
                        }
                    } else {
                        parts.push(format!(
                            "RGB BLC source: profile {vid}:{pid} prefers {}",
                            policy.as_str(),
                        ));
                    }
                }
            }
        }
        Some(SelectedRgbBlcProfilePreference::NoRgbBlcPreference { .. })
        | Some(SelectedRgbBlcProfilePreference::NoMatchingProfile)
        | None => {
            if !summary.profile_rgb_blc_enabled {
                match ctx.blc_disable_reason {
                    ProfileRgbBlcDisableReason::UnsupportedByRunningDaemon => {
                        parts.push(
                            "running irlumed predates profile_rgb_blc (older daemon ignores \
                             schema v3 profiles)"
                                .to_string(),
                        );
                    }
                    ProfileRgbBlcDisableReason::UnverifiedUnreadableSettings => {
                        parts.push(
                            "schema v3 preferred_rgb_blc status unverified (settings.conf \
                             unreadable)"
                                .to_string(),
                        );
                    }
                    ProfileRgbBlcDisableReason::EnvZero
                    | ProfileRgbBlcDisableReason::EnvIgnore
                    | ProfileRgbBlcDisableReason::DaemonEnvOverride
                    | ProfileRgbBlcDisableReason::SettingsConf => {
                        parts.push(format!(
                            "{} (schema v3 preferred_rgb_blc disabled)",
                            ctx.blc_disable_reason.label(),
                        ));
                    }
                }
            }
        }
    }

    (state, parts.join("; "))
}

pub(crate) fn format_camera_profiles_line(
    state: crate::doctor_report::State,
    detail: &str,
) -> String {
    if state == crate::doctor_report::State::Warn {
        format!("[doctor] \u{26a0} camera profiles: {detail}")
    } else {
        format!("[doctor] camera profiles: {detail}")
    }
}

#[cfg(test)]
pub(crate) fn record_camera_profiles_check(
    report: &mut crate::doctor_report::Report,
    summary: &irlume_camera::profiles::CameraProfilesSummary,
) {
    record_camera_profiles_check_with_context(
        report,
        summary,
        CameraProfilesDoctorContext::default(),
    );
}

fn record_camera_profiles_check_with_context(
    report: &mut crate::doctor_report::Report,
    summary: &irlume_camera::profiles::CameraProfilesSummary,
    ctx: CameraProfilesDoctorContext,
) {
    let (state, detail) = format_camera_profiles_summary_with_context(summary, ctx);
    dout!(report, "{}", format_camera_profiles_line(state, &detail));
    report.check_detail("camera-profiles", state, detail);
}

pub(crate) fn resolve_camera_profiles_from_snapshot(
    snapshot: &irlume_common::SettingsSnapshot,
    origin: irlume_common::client::SettingsOrigin,
) -> (bool, bool, CameraProfilesDoctorContext) {
    use irlume_common::client::SettingsOrigin;
    use irlume_common::settings::{
        self, RgbBlcPolicy, SettingKey, SettingSource, SettingsFileState,
    };

    // When `irlumed` answered `SettingsStatus`, its observed snapshot is
    // authoritative: invoking-shell environment variables must never mask the
    // running daemon's systemd drop-in or `settings.conf` state. Fall back to
    // local shell overrides only when `irlumed` is unavailable or older.
    let use_local_env = origin != SettingsOrigin::Daemon;
    let file_unreadable = matches!(
        snapshot.file_state,
        SettingsFileState::Unreadable | SettingsFileState::Unknown
    );

    let local_format_env = if use_local_env {
        std::env::var_os("IRLUME_PROFILE_RGB_FORMAT")
    } else {
        None
    };
    let (profile_rgb_format_enabled, format_disable_reason) = if let Some(raw) = local_format_env {
        if let Some(trimmed) = raw.to_str().map(str::trim) {
            if trimmed == "0" {
                (false, ProfileRgbFormatDisableReason::EnvZero)
            } else if trimmed.eq_ignore_ascii_case("ignore") {
                (false, ProfileRgbFormatDisableReason::EnvIgnore)
            } else {
                (true, ProfileRgbFormatDisableReason::EnvZero)
            }
        } else {
            (true, ProfileRgbFormatDisableReason::EnvZero)
        }
    } else if let Some(obs) = snapshot.get(SettingKey::ProfileRgbFormat) {
        if matches!(
            obs.source,
            SettingSource::Unreadable | SettingSource::Unknown
        ) {
            (
                false,
                ProfileRgbFormatDisableReason::UnverifiedUnreadableSettings,
            )
        } else if obs.effective_value.as_deref() == Some("ignore") {
            let reason = if obs.source == SettingSource::EnvOverride {
                if origin == SettingsOrigin::Daemon {
                    ProfileRgbFormatDisableReason::DaemonEnvOverride
                } else {
                    ProfileRgbFormatDisableReason::EnvIgnore
                }
            } else {
                ProfileRgbFormatDisableReason::SettingsConf
            };
            (false, reason)
        } else {
            (true, ProfileRgbFormatDisableReason::EnvZero)
        }
    } else if file_unreadable {
        (
            false,
            ProfileRgbFormatDisableReason::UnverifiedUnreadableSettings,
        )
    } else {
        (true, ProfileRgbFormatDisableReason::EnvZero)
    };

    let local_blc_env = if use_local_env {
        std::env::var_os("IRLUME_PROFILE_RGB_BLC")
    } else {
        None
    };
    let (profile_rgb_blc_enabled, blc_disable_reason) =
        if origin == SettingsOrigin::LocalOlderDaemon {
            (
                false,
                ProfileRgbBlcDisableReason::UnsupportedByRunningDaemon,
            )
        } else if let Some(raw) = local_blc_env {
            if let Some(trimmed) = raw.to_str().map(str::trim) {
                if trimmed == "0" {
                    (false, ProfileRgbBlcDisableReason::EnvZero)
                } else if trimmed.eq_ignore_ascii_case("ignore") {
                    (false, ProfileRgbBlcDisableReason::EnvIgnore)
                } else {
                    (true, ProfileRgbBlcDisableReason::EnvZero)
                }
            } else {
                (true, ProfileRgbBlcDisableReason::EnvZero)
            }
        } else if let Some(obs) = snapshot.get(SettingKey::ProfileRgbBlc) {
            if matches!(
                obs.source,
                SettingSource::Unreadable | SettingSource::Unknown
            ) {
                (
                    false,
                    ProfileRgbBlcDisableReason::UnverifiedUnreadableSettings,
                )
            } else if obs.effective_value.as_deref() == Some("ignore") {
                let reason = if obs.source == SettingSource::EnvOverride {
                    if origin == SettingsOrigin::Daemon {
                        ProfileRgbBlcDisableReason::DaemonEnvOverride
                    } else {
                        ProfileRgbBlcDisableReason::EnvIgnore
                    }
                } else {
                    ProfileRgbBlcDisableReason::SettingsConf
                };
                (false, reason)
            } else {
                (true, ProfileRgbBlcDisableReason::EnvZero)
            }
        } else if origin == SettingsOrigin::Daemon {
            // A running daemon answering `SettingsStatus` without a
            // `profile_rgb_blc` entry predates schema v3 BLC profiles.
            (
                false,
                ProfileRgbBlcDisableReason::UnsupportedByRunningDaemon,
            )
        } else if file_unreadable {
            (
                false,
                ProfileRgbBlcDisableReason::UnverifiedUnreadableSettings,
            )
        } else {
            (true, ProfileRgbBlcDisableReason::EnvZero)
        };

    enum Tier1State {
        Enabled,
        KillSwitch(ProfileRgbBlcPrecedenceOverride),
        Unverified,
    }

    let tier1 = if use_local_env && settings::active_env_var(SettingKey::RgbBlc).is_some() {
        if !settings::rgb_blc_enabled() {
            Tier1State::KillSwitch(ProfileRgbBlcPrecedenceOverride::KillSwitchEnv)
        } else {
            Tier1State::Enabled
        }
    } else if let Some(obs) = snapshot.get(SettingKey::RgbBlc) {
        if matches!(
            obs.source,
            SettingSource::Unreadable | SettingSource::Unknown
        ) {
            Tier1State::Unverified
        } else if obs.effective_value.as_deref() == Some("0") {
            Tier1State::KillSwitch(if obs.source == SettingSource::EnvOverride {
                ProfileRgbBlcPrecedenceOverride::KillSwitchEnv
            } else {
                ProfileRgbBlcPrecedenceOverride::KillSwitchSettingsConf
            })
        } else {
            Tier1State::Enabled
        }
    } else if file_unreadable {
        Tier1State::Unverified
    } else {
        Tier1State::Enabled
    };

    let blc_override = match tier1 {
        Tier1State::KillSwitch(kill) => kill,
        Tier1State::Unverified => ProfileRgbBlcPrecedenceOverride::UnverifiedUnreadableSettings,
        Tier1State::Enabled => {
            if use_local_env && settings::active_env_var(SettingKey::RgbBlcPolicy).is_some() {
                ProfileRgbBlcPrecedenceOverride::PolicyEnv(settings::rgb_blc_policy())
            } else if let Some(obs) = snapshot.get(SettingKey::RgbBlcPolicy) {
                match obs.source {
                    SettingSource::EnvOverride => ProfileRgbBlcPrecedenceOverride::PolicyEnv(
                        obs.effective_value
                            .as_deref()
                            .and_then(RgbBlcPolicy::parse)
                            .unwrap_or(RgbBlcPolicy::Auto),
                    ),
                    SettingSource::File => obs
                        .effective_value
                        .as_deref()
                        .and_then(RgbBlcPolicy::parse)
                        .map_or(
                            ProfileRgbBlcPrecedenceOverride::None,
                            ProfileRgbBlcPrecedenceOverride::PolicySettingsConf,
                        ),
                    SettingSource::Unreadable | SettingSource::Unknown => {
                        ProfileRgbBlcPrecedenceOverride::UnverifiedUnreadableSettings
                    }
                    _ => ProfileRgbBlcPrecedenceOverride::None,
                }
            } else if file_unreadable {
                ProfileRgbBlcPrecedenceOverride::UnverifiedUnreadableSettings
            } else {
                ProfileRgbBlcPrecedenceOverride::None
            }
        }
    };

    (
        profile_rgb_format_enabled,
        profile_rgb_blc_enabled,
        CameraProfilesDoctorContext {
            format_disable_reason,
            blc_disable_reason,
            blc_override,
        },
    )
}

pub(crate) fn resolve_camera_profiles_for_doctor() -> (bool, bool, CameraProfilesDoctorContext) {
    let (snapshot, origin) = crate::preferences::observed_settings();
    resolve_camera_profiles_from_snapshot(&snapshot, origin)
}

/// Passive summary of shipped `/usr/share/irlume/cameras.d` profiles and any
/// matching schema v2 RGB format and schema v3 RGB BLC preferences for the
/// selected RGB node. Always emits `camera-profiles` without opening
/// `/dev/video*` (ADR-0023 §8, ADR-0045 Phase 2).
pub(crate) fn selected_camera_profiles_check(
    report: &mut crate::doctor_report::Report,
    pair: Option<&(String, String)>,
) {
    let rgb_node = pair
        .map(|(rgb, _)| rgb.as_str())
        .filter(|rgb| !rgb.is_empty());
    let (profile_rgb_format_enabled, profile_rgb_blc_enabled, ctx) =
        resolve_camera_profiles_for_doctor();
    let summary = irlume_camera::camera_profiles_summary_with_controls(
        rgb_node,
        profile_rgb_format_enabled,
        profile_rgb_blc_enabled,
    );
    record_camera_profiles_check_with_context(report, &summary, ctx);
}

/// One pass over the machine. Prints the human report or stays silent and
/// records, depending on `report`.
/// `args` carries `--user`, which doctor reports on in eight per-user lines.
/// Resolving with an empty slice ignored the flag silently, while
/// `docs/reference/COMMANDS.md` documents `--user U` as a global convention.
/// Count the VALID failure records in `faillock --user` output. The tally
/// format is `When Type Source Valid` rows; a header-only output is zero.
/// Pure so the parsing is unit-testable against the live incident's shape.
pub(crate) fn count_faillock_records(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            let t = l.trim_end();
            // A record row ends in the Valid column; the header ends in
            // "Valid" itself and the tally title line ends in ':'.
            t.ends_with(" V") || t.ends_with("\tV")
        })
        .count()
}

/// Report the pam_faillock tally for `user` when doctor can read it (root and
/// the binary present). Clean emits a quiet pass; any recorded failure warns
/// with the remedy, because above the deny threshold every password - the
/// right one included - is refused for the unlock window and the lock screen
/// shows only a generic failure.
pub(crate) fn report_faillock_state(report: &mut crate::doctor_report::Report, user: &str) {
    use crate::doctor_report::State;
    if !is_root() {
        return;
    }
    let output = match irlume_common::platform::SystemCommand::Faillock
        .command()
        .and_then(|mut cmd| cmd.args(["--user", user]).output())
    {
        Ok(o) if o.status.success() => o,
        // Absent binary (no pam_faillock on this box) or a refused read:
        // nothing this check can say.
        _ => return,
    };
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let failures = count_faillock_records(&text);
    if failures == 0 {
        dout!(
            report,
            "[doctor] pam_faillock ({user}): no recorded failures"
        );
        report.check("pam-faillock", State::Pass);
        return;
    }
    dout!(
        report,
        "  ⠿ pam_faillock ({user}): {failures} recent failed login(s) recorded. Above the \
         deny threshold EVERY password, the correct one included, is refused until the \
         unlock window passes - the lock screen shows that as a plain failure. Clear it: \
         faillock --user {user} --reset"
    );
    report.check("pam-faillock", State::Warn);
}

/// Whether the armed keyring secret survives the next upgrade of this
/// release. Only a release listed in `upgrade_notice` asks the daemon; every
/// other host reports `info`. There, a GNOME keyring token warns with the
/// step, any other answer passes, and a daemon that does not answer the
/// metadata query or does not report the kind leaves the check `unknown`.
/// The query is `KeyringMetadata`, which reads the envelope only: the live
/// PCR diagnosis behind `KeyringInfo` waits on the daemon's TPM queue, and
/// this check needs only `armed` and `kind`.
pub(crate) fn report_keyring_os_upgrade(report: &mut crate::doctor_report::Report, user: &str) {
    use crate::doctor_report::State;
    const ID: &str = "keyring-os-upgrade";
    let notice = match upgrade_notice::host_token_upgrade_notice_checked() {
        Ok(Some(notice)) => notice,
        // A release that was read and is not listed: nothing to check.
        Ok(None) => {
            report.check(ID, State::Info);
            return;
        }
        // No os-release could be read: the check could not run.
        Err(_) => {
            report.check(ID, State::Unknown);
            return;
        }
    };
    let answer = daemon_request(&irlume_common::Request::KeyringMetadata {
        user: user.to_string(),
    });
    match upgrade_notice::token_armed(&answer) {
        Some(true) => {
            // By name in the human report, as "this account" in the machine
            // detail (`Report::account`).
            let advice = notice.advice(report.account(user));
            dout!(
                report,
                "[doctor] \u{26a0} {user} has a GNOME keyring token armed on {}.\n     {advice}",
                notice.release
            );
            report.check_detail(ID, State::Warn, advice);
        }
        Some(false) => report.check(ID, State::Pass),
        None => report.check(ID, State::Unknown),
    }
}

/// Doctor's line for an enrolled account whose active login manager is not
/// wired. On NixOS `irlume login enable` refuses, so it names the module.
pub(crate) fn unwired_login_line(user: &str, nixos: bool) -> String {
    if nixos {
        format!(
            "[doctor] ⚠ {user} is enrolled but no login manager is wired for face auth.\n     \
             On NixOS the system configuration owns the PAM stacks: list the display\n     \
             manager's PAM service under `services.irlume.pam.services` and rebuild\n     \
             (docs/user/NIXOS.md)."
        )
    } else {
        format!(
            "[doctor] ⚠ {user} is enrolled but no login manager is wired for face auth.\n     \
             A system update (authselect / pam-auth-update) may have regenerated the\n     \
             PAM stacks. The irlume-reconcile.path unit re-applies this automatically\n     \
             once login was enabled; if it persists, re-wire with:\n     \
             sudo irlume login enable --apply"
        )
    }
}

/// Doctor's line when the enrolled account's login screen is one irlume keeps
/// face off (a LightDM serving remote login screens), in place of
/// [`unwired_login_line`]: no regeneration stripped it, and re-running
/// `login enable` leaves it as it is.
pub(crate) fn face_kept_off_login_line(user: &str, dm: &str) -> String {
    format!(
        "[doctor] ⚠ {user} is enrolled, but {dm}'s login screen has no face line: irlume\n     \
         keeps face off it while it serves remote login screens (the {dm} note below\n     \
         says why and how to turn that off). `irlume login enable` does not change that."
    )
}

/// Doctor's line when the active display manager's stock PAM stack has no
/// safe anchor for automatic wiring (for example Arch's `/etc/pam.d/ly`
/// delegating `auth include login` where `login` begins with `pam_nologin.so`),
/// in place of [`unwired_login_line`]: no regeneration stripped it, and
/// re-running `sudo irlume login enable --apply` skips it with no anchor.
pub(crate) fn no_anchor_login_line(user: &str, service: &str) -> String {
    format!(
        "[doctor] ⚠ {user} is enrolled, but /etc/pam.d/{service} has no safe anchor for\n     \
         automatic wiring (`irlume login enable` skips it by design). Your password\n     \
         still works; inspect the PAM stack or switch to a supported layout."
    )
}

/// Doctor's line for an active display manager irlume has no wiring recipe
/// for. The same condition makes the `display-manager` check a warning, so
/// the run ends with where to report a problem (`doctor_closing`).
pub(crate) fn unknown_display_manager_line(dm: &str) -> String {
    format!(
        "[doctor] ⚠ irlume has no PAM wiring recipe for the active display manager\n     \
         '{dm}', so face login cannot be wired for it (your password still works).\n     \
         This is usually a display manager that is new, or was renamed by an update.\n     \
         Please report its name so we can add it; where to report is at the\n     \
         end of this output."
    )
}

/// Doctor's line when polkit app prompts are not wired. On NixOS `irlume
/// login enable` refuses, so it points to docs/user/NIXOS.md instead.
pub(crate) fn polkit_unwired_line(bitwarden_action: bool, nixos: bool) -> &'static str {
    match (bitwarden_action, nixos) {
        (true, false) => {
            "[doctor] polkit app prompts: NOT wired, but Bitwarden's polkit action is installed.\n     \
             Its biometric unlock will fall back to the password prompt. Enable with:\n     \
             sudo irlume login enable --with-polkit --apply"
        }
        (true, true) => {
            "[doctor] polkit app prompts: NOT wired, but Bitwarden's polkit action is installed.\n     \
             Its biometric unlock will fall back to the password prompt. On NixOS the\n     \
             system configuration owns the PAM stacks (docs/user/NIXOS.md)."
        }
        (false, false) => {
            "[doctor] polkit app prompts: not wired (opt-in: sudo irlume login enable \
             --with-polkit --apply)"
        }
        (false, true) => {
            "[doctor] polkit app prompts: not wired (on NixOS the system configuration owns \
             the PAM stacks; docs/user/NIXOS.md)"
        }
    }
}

/// Format and record doctor's `tflite-runtime` check from the cached winning
/// path returned by `irlume-vision` (DIAG-BUG-006), never recomputing the first
/// existing candidate on disk.
pub(crate) fn report_tflite_runtime_outcome(
    report: &mut crate::doctor_report::Report,
    loaded: Result<Option<&std::path::Path>, &irlume_vision::tflite::TfliteUnavailable>,
) {
    use crate::doctor_report::State;
    use irlume_vision::tflite::TfliteUnavailable;
    match loaded {
        Ok(path) => {
            let display = path.map_or_else(
                || "loaded, path unknown".to_owned(),
                |p| p.display().to_string(),
            );
            report.check_detail("tflite-runtime", State::Pass, &display);
            dout!(report, "[doctor] TFLite runtime: {display} ✓");
        }
        // A visible override error is an operator mistake THIS shell can
        // see: Fail. A plain not-found is a guess about the daemon's env
        // (the unit may set IRLUME_TFLITE_LIB), so Warn, matching the
        // ONNX fallback row's reasoning.
        Err(
            e @ (TfliteUnavailable::OverrideInvalid { .. }
            | TfliteUnavailable::OverrideFailed { .. }),
        ) => {
            report.check_detail("tflite-runtime", State::Fail, e.to_string());
            dout!(
                report,
                "[doctor] TFLite runtime: UNUSABLE ✗ ({e}); fix or unset \
                 IRLUME_TFLITE_LIB (the resolver refuses to fall through a \
                 broken override)"
            );
        }
        Err(e @ TfliteUnavailable::NotFound { .. }) => {
            report.check_detail("tflite-runtime", State::Warn, e.to_string());
            dout!(
                report,
                "[doctor] TFLite runtime: not loadable from this shell ⚠ ({e}). \
                 The mesh is a .tflite, so a daemon without it does not start; \
                 install the irlume package's runtime \
                 (/usr/share/irlume/tflite/libtensorflowlite_c.so) or set \
                 IRLUME_TFLITE_LIB in the irlumed unit"
            );
        }
    }
}

/// Evaluate doctor's `onnxruntime` check state and lines for a given confirmed
/// active backend (DIAG-BUG-007).
pub(crate) fn onnxruntime_check_outcome(
    source: &str,
    verdict: &Result<String, String>,
    active_backend: Option<irlume_common::backend::Backend>,
) -> (crate::doctor_report::State, String, String) {
    use crate::doctor_report::State;
    use irlume_common::backend::Backend;
    match verdict {
        Ok(version) => {
            let detail = format!("{source} ({version})");
            let human = format!("[doctor] ONNX Runtime: {detail} ✓");
            (State::Pass, detail, human)
        }
        Err(why) if active_backend == Some(Backend::LiteRt) => {
            let detail = format!(
                "{source}: not usable in this shell ({why}); unused while LiteRT is confirmed \
                 active (Hybrid fallback only)"
            );
            let human = format!("[doctor] ONNX Runtime: {detail}");
            (State::Info, detail, human)
        }
        Err(why) => {
            let detail = format!("{source}: {why}");
            let human = format!(
                "[doctor] ONNX Runtime: {source} UNUSABLE ✗ ({why}). The daemon \
                 cannot load Hybrid ONNX models from this; if a packaged path above is a \
                 leftover from a previous install, remove it"
            );
            (State::Fail, detail, human)
        }
    }
}

/// Evaluate one file-backed pipeline stage check taking the confirmed active
/// backend into account (DIAG-BUG-007).
pub(crate) fn stage_model_check(
    stage: &models::StageStatus,
    file: &str,
    active_backend: Option<irlume_common::backend::Backend>,
) -> (crate::doctor_report::State, String) {
    use crate::doctor_report::State;
    use irlume_common::backend::Backend;
    let litert_onnx_unused = active_backend == Some(Backend::LiteRt) && file.ends_with(".onnx");
    match &stage.resolved {
        Some(c) if c.readable => {
            if litert_onnx_unused {
                (
                    State::Pass,
                    format!(
                        "{file} - {} ({}) (Hybrid fallback asset; LiteRT is active)",
                        c.origin,
                        c.path.display()
                    ),
                )
            } else {
                (
                    State::Pass,
                    format!("{file} - {} ({})", c.origin, c.path.display()),
                )
            }
        }
        // Present but not readable as a regular file: the daemon's
        // fs::read of this same candidate would fail, so this is at
        // least as bad as absent and must not report Pass.
        Some(c) if litert_onnx_unused => (
            State::Info,
            format!(
                "{file} - {} ({}) is not readable in this shell; unused while LiteRT is confirmed \
                 active (Hybrid fallback only)",
                c.origin,
                c.path.display()
            ),
        ),
        Some(c) => (
            if stage.required {
                State::Fail
            } else {
                State::Warn
            },
            format!(
                "{file} - {} ({}) exists but is NOT readable as a model file; \
                 the daemon's load of it would fail",
                c.origin,
                c.path.display()
            ),
        ),
        None if litert_onnx_unused => (
            State::Info,
            format!(
                "{file} - not installed in this shell; unused while LiteRT is confirmed active \
                 (Hybrid fallback only)"
            ),
        ),
        None if stage.required => (
            State::Fail,
            format!("{file} - NOT FOUND; the daemon cannot start Hybrid inference without it"),
        ),
        None => (
            State::Warn,
            format!("{file} - not found; detection-rescue alignment is disabled"),
        ),
    }
}

pub(crate) fn report_model_runtime_checks_for_backend(
    report: &mut crate::doctor_report::Report,
    active_backend: Option<irlume_common::backend::Backend>,
) {
    use crate::doctor_report::State;
    use irlume_common::backend::Backend;

    dout!(report, "[doctor] models:");
    if commands::daemon_models_loaded() == Some(true) {
        if active_backend == Some(Backend::LiteRt) {
            dout!(report, "  loaded by the daemon (LiteRT active) ✓");
        } else {
            dout!(report, "  loaded by the daemon ✓");
        }
        report.check("models", State::Pass);
    } else if active_backend == Some(Backend::LiteRt) {
        dout!(report, "  active LiteRT daemon confirmed ✓");
        report.check("models", State::Pass);
    } else {
        report.check(
            "models",
            if commands::REQUIRED_MODELS
                .iter()
                .all(|(f, env)| commands::resolve_model(f, env).is_some())
            {
                State::Pass
            } else {
                State::Fail
            },
        );
        for (f, env) in commands::REQUIRED_MODELS {
            match commands::resolve_model(f, env) {
                Some(p) => dout!(report, "  {f}: present ✓ ({})", p.display()),
                None => {
                    dout!(
                        report,
                        "  {f}: not found; install the irlume package (or run from the repo)"
                    )
                }
            }
        }
    }
    let ort = std::env::var("ORT_DYLIB_PATH").unwrap_or_default();
    report.check("ort-dylib-path", State::Info);
    dout!(
        report,
        "[doctor] ORT_DYLIB_PATH: {}",
        if ort.is_empty() {
            "(unset)".into()
        } else {
            ort
        }
    );
    // Which ONNX Runtime this shell would actually load, and whether it is
    // usable. The resolver prefers a packaged copy over the system library,
    // so a stale file at a packaged path silently outranks a healthy system
    // install; naming the resolved candidate and its version here is what
    // makes that visible (#187: a below-floor leftover from a previous
    // distro's package hung the daemon, and nothing reported which library
    // had been chosen).
    {
        let (mut candidate, mut verdict) = irlume_vision::runtime_resolution();
        // Source installs place libonnxruntime.so under /usr/local/share/irlume/onnxruntime/
        // and pass ORT_DYLIB_PATH only in irlumed.service, so an unconfigured shell
        // should still discover and probe the source-installed copy before failing,
        // only after verifying every ancestor directory and the library itself are
        // root-owned and non-group/world-writable via `openat(..., O_NOFOLLOW)`.
        if candidate.is_none() && verdict.is_err() && std::env::var_os("ORT_DYLIB_PATH").is_none() {
            let source_ort = std::path::Path::new(SOURCE_ORT_PATH);
            if std::fs::symlink_metadata(source_ort).is_ok() {
                candidate = Some(source_ort.to_path_buf());
                verdict = probe_source_ort();
            }
        }
        let source = match &candidate {
            Some(path) => path.display().to_string(),
            None => "system libonnxruntime.so".to_string(),
        };
        let (state, detail, human) = onnxruntime_check_outcome(&source, &verdict, active_backend);
        report.check_detail("onnxruntime", state, detail);
        dout!(report, "{human}");
    }
    report_daemon_health(report);
    // The TFLite runtime the mesh runs on, probed the same way the ONNX row
    // is: a real load in this shell, reporting the exact winning library path
    // retained by `irlume-vision` (DIAG-BUG-006).
    {
        use irlume_vision::tflite::{loaded_tflite_library_path, tflite_runtime};
        let runtime = tflite_runtime();
        let outcome = runtime.as_ref().map(|_| loaded_tflite_library_path());
        report_tflite_runtime_outcome(report, outcome);
    }
}

pub(crate) fn format_smbios_shutter_line(
    shutter: Option<irlume_camera::SmbiosCameraShutter>,
) -> Option<String> {
    let shutter = shutter?;
    let detail = match shutter.privacy_refusal_hint() {
        Some(hint) => format!(
            "{} ({}); if capture is refused by V4L2_CID_PRIVACY, {hint}",
            shutter.label(),
            shutter.token()
        ),
        None => format!("{} ({})", shutter.label(), shutter.token()),
    };
    Some(format!("[doctor] firmware privacy shutter hint: {detail}"))
}

/// Passive daemon-reported camera pair (`Health.rgb_dev` / `ir_dev`) for
/// zero-camera-open TUI doctor runs. Never opens `/dev/video*`.
pub(crate) fn passive_daemon_rgb_pair() -> Option<(String, String)> {
    match daemon_poll(&irlume_common::Request::Health) {
        Ok(irlume_common::Response::Health {
            tier,
            rgb_dev: Some(rgb),
            ir_dev,
            ..
        }) if tier != "starting" && !rgb.is_empty() => Some((rgb, ir_dev.unwrap_or_default())),
        _ => None,
    }
}

fn explicit_camera_env_pair() -> Option<(String, String)> {
    let rgb = std::env::var("IRLUME_RGB_DEVICE")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    let ir = std::env::var("IRLUME_IR_DEVICE")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    match (rgb, ir) {
        (Some(rgb), Some(ir)) => Some((rgb, ir)),
        _ => None,
    }
}

/// Active daemon camera selection from `Health`.
///
/// Returns `Some((rgb, ir))` when a ready daemon reports an active camera
/// selection (including RGB-only, IR-only, or split pairs); returns `None`
/// when the daemon is unavailable, still starting, or has no cached selection
/// so foreground `doctor` can fall back to local discovery.
fn daemon_health_camera_pair() -> Option<(String, String)> {
    match daemon_poll(&irlume_common::Request::Health) {
        Ok(irlume_common::Response::Health {
            tier,
            rgb_dev,
            ir_dev,
            ..
        }) => {
            if tier == "starting" {
                return None;
            }
            let rgb = rgb_dev
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .unwrap_or_default();
            let ir = ir_dev
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .unwrap_or_default();
            if rgb.is_empty() && ir.is_empty() {
                None
            } else {
                Some((rgb, ir))
            }
        }
        _ => None,
    }
}

pub(crate) fn select_doctor_camera_pair_with(
    explicit_env: Option<(String, String)>,
    daemon_health: impl FnOnce() -> Option<(String, String)>,
    probe_pair: impl FnOnce() -> Option<(String, String)>,
    probe_rgb: impl FnOnce() -> Option<String>,
) -> Option<(String, String)> {
    if let Some(pair) = explicit_env {
        return Some(pair);
    }
    if let Some(daemon_selection) = daemon_health() {
        return Some(daemon_selection);
    }
    probe_pair().or_else(|| probe_rgb().map(|rgb| (rgb, String::new())))
}

fn select_doctor_camera_pair() -> Option<(String, String)> {
    select_doctor_camera_pair_with(
        explicit_camera_env_pair(),
        daemon_health_camera_pair,
        || {
            // deliberate camera probe: doctor's job is to inspect the hardware
            // when the daemon is unavailable, and negotiating a stream format
            // needs the node open. Foreground and occasional, not a refresh loop.
            irlume_camera::select_pair()
        },
        irlume_camera::select_rgb,
    )
}

/// Emit strictly passive camera diagnostics for the in-TUI `DoctorSheet`.
///
/// Never opens `/dev/video*` nodes: renders machine-level passive sysfs census
/// entries (MIPI/ISP/IPU, vendor bridges, unbound USB camera-class devices),
/// always emits `camera-profiles` and `rgb-usb-streaming` using the
/// daemon-reported RGB node when present, and marks live node/stream checks as
/// skipped with explicit guidance.
pub(crate) fn report_passive_tui_camera_checks(
    report: &mut crate::doctor_report::Report,
    passive_census: &[irlume_camera::census::CensusEntry],
    passive_pair: Option<&(String, String)>,
) {
    use crate::doctor_report::State;
    const PASSIVE_CAMERA_SKIP: &str =
        "skipped in passive TUI view (never opens camera devices); use Cameras [d] or run `sudo irlume doctor` for live node and stream probes";
    dout!(report, "[doctor] camera nodes: {PASSIVE_CAMERA_SKIP}");
    let camera_nodes_detail = if passive_census.is_empty() {
        PASSIVE_CAMERA_SKIP.to_string()
    } else {
        let rendered: Vec<String> = passive_census
            .iter()
            .map(irlume_camera::census::render_line)
            .collect();
        for line in &rendered {
            dout!(report, "  {line}");
        }
        format!("{PASSIVE_CAMERA_SKIP}; {}", rendered.join("; "))
    };
    report.check_detail("camera-nodes", State::Info, camera_nodes_detail);
    dout!(report, "[doctor] {}", sensor_policy::PAIRED_SUPPORT_NOTE);
    dout!(
        report,
        "[doctor] experimental split pairs: {}",
        split::experimental_status_line()
    );
    if let Some(line) = format_smbios_shutter_line(irlume_camera::smbios_camera_shutter()) {
        dout!(report, "{line}");
    }
    report.check_detail("ir-node-access", State::Info, PASSIVE_CAMERA_SKIP);
    selected_camera_profiles_check(report, passive_pair);
    selected_rgb_usb_streaming_check(report, passive_pair);
    report.check_detail("ir-stream-hello-minimum", State::Info, PASSIVE_CAMERA_SKIP);
    report.check_detail("rgb-stream-hello-minimum", State::Info, PASSIVE_CAMERA_SKIP);
}

pub(crate) fn doctor_run(
    report: &mut crate::doctor_report::Report,
    args: &[String],
) -> std::process::ExitCode {
    doctor_run_inner(report, args, None)
}

/// Passive, camera-free doctor collection for the in-TUI `DoctorSheet`.
///
/// Never opens `/dev/video*` nodes (`scan_nodes`, `select_pair`,
/// `negotiated_stream`, and process-global `crate::caps()` are all bypassed in
/// favor of the caller-supplied `ir_pair` observation), honoring `#187` and
/// passive TUI invariants.
pub(crate) fn doctor_run_passive_tui(
    report: &mut crate::doctor_report::Report,
    args: &[String],
    ir_pair: bool,
) -> std::process::ExitCode {
    doctor_run_inner(report, args, Some(ir_pair))
}

fn classify_install_origin_check(
    origin_obs: &commands::InstallOriginObservation,
    pending_reboot_for_irlume: bool,
    detail_fn: impl FnOnce(&commands::InstallOrigin) -> String,
) -> (
    crate::doctor_report::State,
    String,
    Option<commands::InstallOrigin>,
) {
    use crate::doctor_report::State;
    match origin_obs {
        commands::InstallOriginObservation::Confirmed(origin) => {
            let base = detail_fn(origin);
            if pending_reboot_for_irlume {
                (
                    State::Warn,
                    format!("{base} (staged deployment pending reboot)"),
                    Some(origin.clone()),
                )
            } else {
                (State::Info, base, Some(origin.clone()))
            }
        }
        commands::InstallOriginObservation::InstalledRepoUnverified(origin) => {
            let base = detail_fn(origin);
            if pending_reboot_for_irlume {
                (
                    State::Warn,
                    format!(
                        "{base} (repository origin query failed or timed out; staged deployment pending reboot)"
                    ),
                    Some(origin.clone()),
                )
            } else {
                (
                    State::Info,
                    format!("{base} (repository origin query failed or timed out)"),
                    Some(origin.clone()),
                )
            }
        }
        commands::InstallOriginObservation::Unverified(_) => (
            State::Unknown,
            "unknown (package manager query failed or timed out)".to_owned(),
            None,
        ),
    }
}

fn doctor_run_inner(
    report: &mut crate::doctor_report::Report,
    args: &[String],
    passive_ir_pair: Option<bool>,
) -> std::process::ExitCode {
    let passive_no_camera_open = passive_ir_pair.is_some();
    use crate::doctor_report::State;
    use irlume_common::secureboot;
    // --- platform / trust anchors ------------------------------------------
    dout!(
        report,
        "[doctor] platform: {}",
        irlume_common::platform::distro_family().as_str()
    );
    report.check_detail(
        "platform",
        State::Info,
        irlume_common::platform::distro_family().as_str(),
    );
    let origin_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let (origin_obs, pending_reboot_for_irlume) =
        commands::observe_install_origin_with_ostree_until(origin_deadline);
    let (origin_state, origin_detail, strays_origin) =
        classify_install_origin_check(&origin_obs, pending_reboot_for_irlume, |origin| {
            commands::origin_detail_until(origin, origin_deadline)
        });
    if origin_state == State::Warn {
        dout!(report, "[doctor] \u{26a0} install origin: {origin_detail}");
    } else {
        dout!(report, "[doctor] install origin: {origin_detail}");
    }
    report.check_detail("install-origin", origin_state, origin_detail);
    // `irlume logs debug on` persists across reboots, and while active the
    // journal gets exact scores and liveness measurements (DIAG-BUG-015).
    let (debug_state, debug_detail) =
        logs::assess_debug_tracing(logs::debug_state(), logs::observe_daemon_debug());
    match (debug_state, debug_detail) {
        (State::Warn, Some(detail)) => {
            dout!(report, "[doctor] \u{26a0} debug tracing: {detail}");
            report.check_detail("debug-tracing", State::Warn, detail);
        }
        (State::Pass, None) => report.check("debug-tracing", State::Pass),
        (state, Some(detail)) => {
            dout!(report, "[doctor] debug tracing: unknown: {detail}");
            report.check_detail("debug-tracing", state, detail);
        }
        (state, None) => report.check("debug-tracing", state),
    }
    // What irlumed reads about its TPM: the CLI never opens it (irlumed alone
    // owns the TPM), and the daemon reads with its own TPM and PCR settings.
    // Asked once: the `tpm` check reads it too.
    let readiness = irlume_common::client::request(&irlume_common::Request::TpmReadiness);
    // Host-wide TPM presence: its RecoveryStatus fallback names the invoking
    // account, which irlumed answers, not `--user`, which it refuses for
    // another non-root caller (matching `commands::diag`).
    let (tpm_state, tpm_line, tpm_detail, tpm_reason) = tpm_check_report(
        tpm_device(),
        &user_arg(&[]),
        &readiness,
        irlume_common::client::request,
    );
    dout!(report, "{tpm_line}");
    report.check_opt_detail_with_reason("tpm", tpm_state, tpm_detail, tpm_reason);
    let tpm = tpm_readiness(move |_| readiness);
    let tpm_admin_reason = tpm
        .privilege_refused
        .then_some(crate::doctor_report::CheckReason::RequiresAdmin);
    let with_tpm_reason = |(state, detail): (State, String)| {
        let reason = if state == State::Unknown {
            tpm_admin_reason
        } else {
            None
        };
        (state, detail, reason)
    };
    let (cert_state, cert_detail) = certificate_rollover_check(&secureboot::certificate_rollover());
    let (shim_state, shim_detail) = shim_validation_check(secureboot::shim_validation());
    for (id, (state, detail, reason)) in [
        (
            "tpm-firmware",
            with_tpm_reason(tpm_firmware_report(
                &tpm.identity,
                &tpm.storage_key,
                &tpm.storage_keys,
                &tpm.da_exempt_key,
            )),
        ),
        (
            "tpm-pcr-bank",
            with_tpm_reason(pcr_bank_check(&tpm.pcr_bank)),
        ),
        (
            "tpm-lockout",
            with_tpm_reason(tpm_lockout_check(&tpm.lockout, &tpm.da_exempt_key)),
        ),
        (
            "tpm-storage-keys",
            with_tpm_reason(tpm_storage_keys_check(&tpm.da_exempt_key)),
        ),
        // ADR-0036: irlumed's root-only TpmEndorsement request, with a
        // budget of its own, since deriving an EK can take seconds.
        (
            "tpm-endorsement",
            endorsement_check::check_with_reason(
                &endorsement_check::from_irlumed_classified(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs()),
            ),
        ),
        ("secure-boot-certificates", (cert_state, cert_detail, None)),
        ("shim-validation", (shim_state, shim_detail, None)),
        (
            "pcr7-binding",
            pcr7_binding_check_with_reason(&read_event_log()),
        ),
    ] {
        let mark = match state {
            State::Pass => " ✓",
            State::Warn => " ⚠",
            State::Fail => " ✗",
            State::Unknown | State::Info => "",
        };
        dout!(report, "[doctor] {id}: {detail}{mark}");
        report.check_detail_with_reason(id, state, detail, reason);
    }
    if !secureboot::secure_boot_present() {
        dout!(report, "[doctor] Secure Boot: unknown (not a UEFI boot?)");
        report.check("secure-boot", State::Unknown);
    } else if secureboot::is_secure_boot_enabled() {
        dout!(report, "[doctor] Secure Boot: enabled ✓");
        report.check("secure-boot", State::Pass);
    } else if secureboot::is_setup_mode() {
        dout!(report,
            "[doctor] Secure Boot: SETUP MODE ⚠ (keys not enrolled); PCR-7 binding is NOT enforcing"
        );
        report.check_detail("secure-boot", State::Warn, "setup mode: keys not enrolled");
    } else {
        dout!(
            report,
            "[doctor] Secure Boot: disabled ⚠ (TPM PCR-7 binding is weak; enable for trust)"
        );
        report.check_detail("secure-boot", State::Warn, "disabled");
    }
    dout!(
        report,
        "[doctor] boot mode: {}",
        secureboot::detect_boot_mode().as_str()
    );
    report.check_detail(
        "boot-mode",
        State::Info,
        secureboot::detect_boot_mode().as_str(),
    );
    // A control an interrupted `ir-setup` left changed on a camera. The capture
    // path puts it back on its own, but not when the operator has set
    // IRLUME_IR_EMITTER=off, and not while the camera is detached — which are
    // exactly the situations someone runs `doctor` in.
    match irlume_camera::emitter_journal::pending_summary() {
        irlume_camera::emitter_journal::PendingSummary::None => {
            report.check("emitter-undo-pending", State::Pass);
        }
        irlume_camera::emitter_journal::PendingSummary::Pending(entries) => {
            dout!(
                report,
                "[doctor] IR emitter: {} camera control(s) left changed by an interrupted \
                 setup ⚠ — {}. Reconnect the camera and authenticate, or run \
                 `sudo irlume ir-setup`, to put them back. If irlume has reported that \
                 its attempts ran out, shut the machine down fully and boot again: a \
                 reboot does not cut the camera's power, and a full power-off is what \
                 clears a stuck control on the hardware measured so far",
                entries.len(),
                entries.join("; ")
            );
            report.check_detail("emitter-undo-pending", State::Warn, entries.join("; "));
        }
        irlume_camera::emitter_journal::PendingSummary::Unreadable(why) => {
            // Root-only by design, so an ordinary run lands here. Emit
            // `requires_admin` only on actual permission refusal, never on I/O
            // or non-directory errors (DIAG-BUG-022).
            let reason = emitter_unreadable_reason(&why);
            report.check_detail_with_reason("emitter-undo-pending", State::Unknown, why, reason);
        }
    }
    // The stream store is the OTHER emitter ledger: per-stream writes whose
    // restore did not finish. A spent applied record here refuses every new
    // stream write, silently before #429, so a machine in that state had an
    // emitter that never lit and no surface saying why.
    match irlume_camera::stream_record::pending_summary() {
        irlume_camera::emitter_journal::PendingSummary::None => {
            report.check("emitter-stream-pending", State::Pass);
        }
        irlume_camera::emitter_journal::PendingSummary::Pending(entries) => {
            // The advice splits by record state, because the recovery paths
            // differ in kind (Codex round on #429): an APPLIED record is
            // claimed and restored by a later authentication, while a
            // PREPARED or unparseable one is never claimed (irlume cannot
            // prove its write reached the camera) and only an administrator
            // removing the named file resolves it.
            dout!(
                report,
                "[doctor] IR emitter: {} stream control record(s) still pending ⚠ — {}. \
                 A record marked 'applied' is put back by authenticating while the \
                 control still holds irlume's value; if its restore attempts ran out, \
                 shut the machine down fully (not a reboot) or unplug an external \
                 camera first. A record marked 'write may not have reached the camera' \
                 is never restored automatically, but stops blocking on its own once \
                 the control no longer holds its bytes: shut down fully, then \
                 authenticate once. A record that will not parse is the one case that \
                 needs an administrator to remove the named file",
                entries.len(),
                entries.join("; ")
            );
            report.check_detail("emitter-stream-pending", State::Warn, entries.join("; "));
        }
        irlume_camera::emitter_journal::PendingSummary::Unreadable(why) => {
            // Root-only by design, same as the journal store above.
            let reason = emitter_unreadable_reason(&why);
            report.check_detail_with_reason("emitter-stream-pending", State::Unknown, why, reason);
        }
    }
    // Which capture strategy this camera pair runs, and whether it was measured
    // or is the unmeasured default (#100): silent adaptation hides regressions,
    // so name it. `Request::CaptureModeStatus` is `Class::Camera` in `irlumed`
    // and opens the RGB/IR nodes, so passive TUI collection must skip it.
    if passive_no_camera_open {
        report.check_detail(
            "capture-mode",
            State::Info,
            "skipped in passive TUI view (never opens camera devices); see Cameras or run `sudo irlume doctor`",
        );
    } else {
        report_capture_mode(report);
    }
    report.check(
        "signed-pcr-policy",
        if irlume_core::pcrsig::signed_policy_available() {
            State::Pass
        } else {
            State::Info
        },
    );
    dout!(
        report,
        "[doctor] signed PCR policy: {}",
        if irlume_core::pcrsig::signed_policy_available() {
            "systemd PCR-11 signature present; not used for new seals (it binds only what the booted OS measures)"
        } else {
            "none (no Tier 1 on this boot chain)"
        }
    );
    // An invalid policy or one covering no firmware-measured PCR is passed
    // over for sealing. An index from pcrlock_provisioned alone does not
    // establish which condition made pcrlock_for_sealing reject the policy.
    let pcrlock = (
        irlume_core::tpm::pcrlock_provisioned(),
        irlume_core::tpm::pcrlock_for_sealing(),
    );
    report.check(
        "pcrlock",
        if pcrlock.1.is_some() {
            State::Pass
        } else {
            State::Info
        },
    );
    dout!(
        report,
        "[doctor] pcrlock: {}",
        match pcrlock {
            (Some(nv), Some(_)) => format!(
                "provisioned, NV 0x{nv:x}; an arm binds to it if it unseals on this boot (Tier 2)"
            ),
            (Some(nv), None) => format!(
                "NV 0x{nv:x} reported, not eligible for new seals (invalid policy or no \
                 firmware-measured PCR (0 to 7)); seals use the configured literal PCR policy"
            ),
            (None, _) =>
                "not provisioned: seals use the literal PCR-7 policy + recovery passphrase \
                     (re-arm/restore after firmware updates); `systemd-pcrlock make-policy` \
                     enables Tier 2"
                    .to_string(),
        }
    );

    // --- cameras -----------------------------------------------------------
    let mut passive_rgb = false;
    if passive_no_camera_open {
        // Passive TUI mode: never open `/dev/video*` nodes directly inside the
        // TUI process (honoring #187 and passive sheet invariants). Passing an
        // empty `NodeScan` to `census_from` skips all per-node opens and emits
        // only strictly passive machine-level sysfs entries (MIPI/ISP/IPU,
        // vendor bridges, unbound USB camera-class devices). Selected RGB
        // profile and USB streaming checks use daemon `Health.rgb_dev` via
        // passive sysfs reads only.
        let passive_census =
            irlume_camera::census::census_from(&irlume_camera::NodeScan::default());
        let passive_pair = passive_daemon_rgb_pair();
        passive_rgb = passive_pair
            .as_ref()
            .is_some_and(|(rgb, ir)| !rgb.is_empty() && (ir.is_empty() || ir == rgb));
        report_passive_tui_camera_checks(report, &passive_census, passive_pair.as_ref());
    } else {
        dout!(
            report,
            "[doctor] camera nodes (classified by pixel format):"
        );
        let scan = irlume_camera::scan_nodes();
        let nodes = scan.classified.clone();
        // Capability, not identity: a consumer is told an IR node was classified,
        // never which device it is. The human report below still names them, since
        // a person debugging their own machine needs the path.
        // The verdict is unchanged by #227: a node irlume cannot read is still a
        // node it cannot use, so "nodes present, none readable" fails exactly as
        // "no nodes" does. What changed is that the lines below now say which.
        // One deliberate exception (#1069, Codex round 5): a no-records YUYV IR
        // node hardened by the packaged udev rule is unreadable to this seat-user
        // scan BECAUSE hardening succeeded; the daemon opens it as root, so it
        // counts as the machine's IR capability when its own state proves the
        // hardening (refused on permissions, in the USB identity table, and
        // reading hardened).
        let hardened_ir_present = scan.unreadable.iter().any(|u| {
            hardened_ir_node_present(
                u.errno,
                irlume_camera::uvc_descriptor::usb_ids(&u.path).ok(),
                irlume_camera::node_access::node_access(std::path::Path::new(&u.path)),
            )
        });
        let (camera_nodes_state, camera_nodes_detail) = camera_nodes_check(
            nodes.iter().any(|(_, r)| *r == irlume_camera::Role::Ir),
            nodes.is_empty(),
            hardened_ir_present,
            scan.listing_error.is_some(),
        );
        report.check_opt_detail_with_reason(
            "camera-nodes",
            camera_nodes_state,
            camera_nodes_detail.map(str::to_owned),
            None,
        );
        // "Could not look" is not "nothing there". Reporting a /dev that would not
        // list as a machine with no cameras is the same mistake at one level up.
        if let Some(why) = &scan.listing_error {
            dout!(
                report,
                "  ⚠ {why}; whether this machine has camera nodes is unknown"
            );
        } else if nodes.is_empty()
            && scan.unreadable.is_empty()
            && scan.mc_centric.is_empty()
            && scan.other.is_empty()
        {
            dout!(report, "  (no /dev/video* nodes on this machine)");
        }
        // #575: the census renders every video-adjacent node and every
        // machine-level camera fact, each line carrying the evidence its
        // classification keyed on. The pieces this replaces (the per-node loop,
        // the IPU/bridge fallbacks, the grouped unreadable and MC-centric
        // lines) each told one part of the story; the census is the whole
        // answer to "broken, unusable class, or configuration", and it comes
        // from the same single scan the capability check above read, so doctor
        // classifies each node exactly once.
        let census_entries = irlume_camera::census::census_from(&scan);
        for entry in &census_entries {
            dout!(report, "  {}", irlume_camera::census::render_line(entry));
        }
        if let Some(hint) = irlume_camera::census::split_pair_candidate_hint(&census_entries) {
            dout!(report, "[doctor] {hint}");
        }
        dout!(report, "[doctor] {}", sensor_policy::PAIRED_SUPPORT_NOTE);
        dout!(
            report,
            "[doctor] experimental split pairs: {}",
            split::experimental_status_line()
        );
        if let Some(line) = format_smbios_shutter_line(irlume_camera::smbios_camera_shutter()) {
            dout!(report, "{line}");
        }

        // --- IR node access for the no-records YUYV class (#1069) --------------
        // A descriptor-attested YUYV IR camera without per-frame illumination
        // records proves active IR from the burst's own alternation, and that
        // proof is complete only while no non-root program can open the node
        // (ADR-0031, amendment 2026-10-17). Report the device's real access
        // state: a node still carrying the seat ACL keeps the proof inside the
        // experimental opt-in. A successfully hardened node is one this scan
        // cannot open as the seat user, so it lands in `unreadable`, not
        // `classified`: both buckets are searched (Codex #1109 round 1). The
        // class membership is keyed on the USB identity table the packaged udev
        // rule ships, so this row names exactly the cameras it covers.
        {
            let mut entries: Vec<NodeAccessFact> = Vec::new();
            for (path, role) in &scan.classified {
                entries.push((
                    Some(*role),
                    irlume_camera::uvc_descriptor::usb_ids(path).ok(),
                    irlume_camera::node_access::node_access(std::path::Path::new(path)),
                    path.clone(),
                ));
            }
            for unreadable in &scan.unreadable {
                entries.push((
                    None,
                    irlume_camera::uvc_descriptor::usb_ids(&unreadable.path).ok(),
                    irlume_camera::node_access::node_access(std::path::Path::new(&unreadable.path)),
                    unreadable.path.clone(),
                ));
            }
            let rows = ir_node_access_rows(entries, report);
            for (_, detail) in &rows {
                dout!(report, "[doctor] IR node access: {detail}");
            }
            let (state, detail) = ir_node_access_check(&rows, scan.listing_error.is_some());
            report.check_detail("ir-node-access", state, detail);
        }

        // --- stream vs the Windows Hello minimums (#223) -----------------------
        {
            let selected_pair = select_doctor_camera_pair();
            selected_camera_profiles_check(report, selected_pair.as_ref());
            selected_rgb_usb_streaming_check(report, selected_pair.as_ref());
            selected_stream_minimum_checks(report, selected_pair);
        }
    }

    let active_backend = crate::backend_control::read_backend_observation()
        .active
        .map(|selection| selection.backend);
    report_model_runtime_checks_for_backend(report, active_backend);

    // --- pipeline stages (#276) -----------------------------------------
    // Each stage's model CANDIDATE from this process's search order. A
    // candidate, not a claim about the daemon: the service unit (or a
    // drop-in) sets the daemon's own environment, which this shell cannot
    // observe.
    dout!(
        report,
        "[doctor] pipeline stages (candidate per this shell's search order):"
    );
    for s in models::stage_statuses() {
        let Some(file) = s.file else { continue };
        let id = match s.stage {
            "detection" => "stage-detection-model",
            "landmarks" => "stage-landmarks-model",
            "recognition" => "stage-recognition-model",
            other => unreachable!("file-backed stage without a check id: {other}"),
        };
        let (state, line) = stage_model_check(&s, file, active_backend);
        dout!(report, "  {}: {line}", s.stage);
        report.check_detail(id, state, line);
    }
    // --- companion factors / data-at-rest ----------------------------------
    let fp_obs = commands::observe_fingerprint_until(
        std::time::Instant::now() + commands::FINGERPRINT_OBSERVE_TIMEOUT,
    );
    match &fp_obs {
        commands::FingerprintObservation::Present { names } => {
            let fp = if names.is_empty() {
                "present ✓ (manage with `irlume fingerprint`)".to_owned()
            } else {
                format!("{} ✓ (manage with `irlume fingerprint`)", names.join(" + "))
            };
            dout!(report, "[doctor] fingerprint reader: {fp}");
            report.check("fingerprint-reader", State::Pass);
        }
        commands::FingerprintObservation::Absent => {
            dout!(report, "[doctor] fingerprint reader: none");
            report.check("fingerprint-reader", State::Info);
        }
        commands::FingerprintObservation::Unknown => {
            let detail =
                "could not observe fingerprint reader (fprintd/D-Bus unavailable or timed out)";
            dout!(report, "[doctor] fingerprint reader: unknown ({detail})");
            report.check_detail("fingerprint-reader", State::Unknown, detail);
        }
    }
    if irlume_fingerprint::fprintd_present() {
        // Vendor stack behind the fprint bus name: open-fprintd/python-validity
        // answer the same D-Bus name with different failure modes (stale PPAs,
        // resume crashes, missing RegisterDevice); name it so bug reports and
        // remedies point at the right daemon.
        if let Some(unit) = irlume_fingerprint::bus_owner_unit() {
            if unit != "fprintd.service" {
                dout!(
                    report,
                    "  ⚠ the fprint bus name is owned by '{unit}', not fprintd.service: a \
                     vendor driver stack is answering; its failure modes differ from stock \
                     fprintd"
                );
            }
        }
        // Stale device claim: pam_fprintd then fails silently and the finger
        // prompt never appears. The dominant post-suspend fingerprint failure.
        let user = user_arg(args);
        if irlume_fingerprint::reader_stuck(&user) {
            dout!(
                report,
                "  ⚠ the reader is held by a stale fprintd claim (finger prompts will not \
                 appear; common after suspend/resume); fix: sudo systemctl restart fprintd"
            );
        }
        // The same search path libpam uses, so a vendor-only stack is not
        // missed by a warning whose whole job is noticing one (#208).
        let pam_path = fingerprint::PamSearchPath::live();
        if fingerprint::faillock_cohabits(&pam_path) {
            dout!(
                report,
                "  ⚠ pam_faillock and pam_fprintd share a PAM stack: a touch-sensor misread \
                 can burn every fingerprint retry in seconds, and each one counts toward the \
                 account lockout. If you get locked out: faillock --user <you> --reset"
            );
        }
        if fingerprint::fprintd_in_sudo(&pam_path) && fingerprint::sshd_present() {
            dout!(
                report,
                "  ⚠ pam_fprintd is reachable from the sudo stack and an SSH server is \
                 enabled: `sudo` inside an SSH session will stall for the fingerprint \
                 timeout (up to 30s) waiting on the local reader. Consider scoping \
                 fingerprint to login/lock services only."
            );
        }
    }

    // Template encryption + recovery come from the daemon (root-only store).
    let user = user_arg(args);
    // pam_faillock tally for this account (root-only read; the check is
    // silently omitted for non-root and absent binaries). A tripped lock
    // refuses even CORRECT passwords for the unlock window, and the lock
    // screen surfaces that as a generic failure - after failed face rounds
    // pushed the user to the password, a mistype or two can escalate into
    // what looks like a broken password (live incident, 2026-09-17).
    report_faillock_state(report, &user);
    // Query ListProfiles (with structured errors, R2-DIAG-BUG-021, and the
    // 120 s daemon timeout from #1756) before assessing template encryption &
    // recovery eligibility (R2-DIAG-BUG-013, R2-VM-VIS-003), while keeping the
    // check emission order unchanged.
    let profiles_req = irlume_common::Request::ListProfiles {
        user: user.clone(),
        structured_errors: true,
        handles: false,
        report_backend_generation: false,
    };
    let profiles_reply = irlume_common::client::request_with_timeout(
        &profiles_req,
        std::time::Duration::from_secs(crate::daemon_client::request_timeout_secs(&profiles_req)),
    );
    let (enrollment, enrolled_profiles) = match &profiles_reply {
        Ok(irlume_common::Response::Enrollment {
            profiles,
            ir_ratio_calibrated,
            camera_groups,
            camera_store_error,
            ..
        }) => (
            EnrollmentObservation::Known {
                enrolled: !profiles.is_empty(),
                ir_ratio_calibrated: *ir_ratio_calibrated,
                camera_groups: camera_groups.clone(),
                camera_store_error: camera_store_error.clone(),
            },
            Some(profiles.len()),
        ),
        _ => (
            EnrollmentObservation::Unknown(classify_daemon_query_failure(&profiles_reply)),
            None,
        ),
    };
    let recovery_req = irlume_common::Request::RecoveryStatus { user: user.clone() };
    let recovery_io = irlume_common::client::request_with_timeout(
        &recovery_req,
        std::time::Duration::from_secs(crate::daemon_client::request_timeout_secs(&recovery_req)),
    );
    match &recovery_io {
        Ok(irlume_common::Response::RecoveryStatus {
            encrypted,
            recovery_set,
            key_present,
            tpm_present,
        }) => {
            let (encrypted, recovery_set, key_present, tpm_present) =
                (*encrypted, *recovery_set, *key_present, *tpm_present);
            let assessment = crate::recovery::assess_template_recovery(
                &user,
                encrypted,
                recovery_set,
                key_present,
                tpm_present,
                enrolled_profiles,
            );
            dout!(report, "{}", assessment.doctor_human_line);
            if encrypted && !key_present {
                dout!(
                    report,
                    "[doctor] {}",
                    crate::recovery::missing_key_advice(recovery_set)
                );
            }
            report.check_detail(
                "templates",
                assessment.doctor_templates_check.0,
                assessment.doctor_templates_check.1,
            );
            report.check_opt_detail_with_reason(
                "recovery-passphrase",
                assessment.doctor_recovery_check.0,
                assessment.doctor_recovery_check.1,
                None,
            );
        }
        _ => {
            let failure = classify_daemon_query_failure(&recovery_io);
            let (human_line, machine_detail) = recovery_unknown_lines(&user, failure);
            dout!(report, "{human_line}");
            // Unknown, not failing: distinguish unreachable daemon, socket
            // access denial, permission refusal, and store/metadata errors
            // without leaking account names or raw error prose into JSON.
            report.check_detail("templates", State::Unknown, machine_detail);
            report.check_detail("recovery-passphrase", State::Unknown, machine_detail);
        }
    }
    let recovery = recovery_io.map_err(|error| error.to_string());
    // What protects the sealed secrets at rest: the keyring secret (with its
    // policy) and the template key, against the storage irlumed reports with
    // `SealedStorage` for its keyring and template-key directories and `/`,
    // `/usr` and `/etc` (the CLI's own probe for an older or unreachable
    // daemon). A TPM seal binds the boot chain, not the root filesystem, so
    // this applies whatever tier a new seal would get (`seal_storage`). The
    // template key's policy is not reported; whether seals use a pcrlock
    // policy here tells which it can be.
    let sealed = seal_storage::Sealed {
        keyring: seal_storage::keyring_seal_for(&user, daemon_request),
        template_key: seal_storage::template_key_sealed(&recovery),
        pcrlock_seals: pcrlock.1.is_some(),
    };
    // The human line below names the account, in its prefix and in the
    // detail; the machine detail reads "this account" (`Report::account`).
    let (state, detail) = seal_storage::state_dir_check(report.account(&user), &sealed);
    dout!(
        report,
        "[doctor] {}sealed storage ({user}): {detail}",
        if state == State::Warn {
            "\u{26a0} "
        } else {
            ""
        }
    );
    report.check_detail("sealed-storage", state, detail);

    // --- polkit app prompts ------------------------------------------------
    // Apps like Bitwarden implement "biometric unlock" on Linux as a polkit
    // prompt; wiring pam_irlume into polkit-1 is what lets a face satisfy it.
    // Bitwarden's polkit action file doubles as the tell that the user expects
    // biometric unlock to work (its flatpak/snap can't install it themselves).
    // Counts both the filename Bitwarden's own setup writes AND the one snapd
    // installs for a snap; keying on only the former made doctor tell snap users
    // to run `bitwarden setup`, which then refuses (snapd owns that file).
    let bitwarden_action = bitwarden::action_present();
    // Reserved v1 check id; the retired feature has no runtime/configuration path.
    report.check("credential-release-challenge", State::Info);
    report.check(
        "polkit-app-prompts",
        match crate::pamwire::polkit_wired() {
            Some(true) => State::Pass,
            Some(false) => State::Info,
            None => State::Unknown,
        },
    );
    match crate::pamwire::polkit_wired() {
        Some(true) => dout!(
            report,
            "{}",
            polkit_wired_line(crate::preferences::observed().0.privileged_face_consent)
        ),
        Some(false) => dout!(
            report,
            "{}",
            polkit_unwired_line(bitwarden_action, crate::nixos::host_is_nixos())
        ),
        None => {}
    }
    // polkit 126+ moved the agent helper into a sandboxed, socket-activated
    // systemd unit (PrivateDevices etc.) that BROKE Howdy's polkit face path,
    // because Howdy opens the camera inside the PAM process. irlume's PAM module
    // opens no device: it only connects the AF_UNIX daemon socket, which the
    // device sandbox does not block. Certify that here so a future sandbox
    // tightening that hid /run/irlume.sock would be visible.
    if crate::pamwire::polkit_wired() == Some(true) {
        report_polkit_sandbox(report);
        // The inverse of the wired-check above: face auth answers polkit, but
        // Bitwarden is installed without its polkit action, so its biometric
        // unlock silently falls back to the password. One command fixes it.
        if !bitwarden_action && bitwarden::app_detected() {
            let fix = bitwarden::doctor_missing_action_fix_with_origin(strays_origin.as_ref());
            dout!(
                report,
                "[doctor] Bitwarden is installed but its polkit action is not; its biometric \
                 unlock\n     falls back to the password. Fix: {fix}"
            );
        }
    } else {
        // The helper sandbox only matters once polkit prompts are wired, but the
        // check still has to report: an id missing from the machine document
        // means "this engine does not run that check", so staying silent here
        // would tell a consumer the check does not exist rather than that it did
        // not apply. Same rule that put `keyring-secrets` on Unknown.
        report.check("polkit-helper-sandbox", State::Info);
    }
    // The login keyring an app like Bitwarden reads from: report whether a
    // Secret Service provider is up and the collection is unlocked. Self-gates
    // on a session bus, so it stays silent under `sudo irlume doctor`.
    crate::secrets::report_keyring_status(report);
    report_keyring_os_upgrade(report, &user);

    // --- wiring drift ------------------------------------------------------
    // Enrollment was observed once above (with structured errors and the
    // daemon timeout) so template recovery, camera groups, IR calibration, and
    // login wiring share the same snapshot.
    // Secondary camera groups (ADR-0024): a store that cannot be summarized
    // or a stale/disconnected group is a Warn, never a silent absence.
    if let EnrollmentObservation::Known {
        camera_groups,
        camera_store_error,
        ..
    } = &enrollment
    {
        if let Some(error) = camera_store_error {
            dout!(report, "[doctor] camera groups unusable: {error}");
            report.check("camera-groups", State::Warn);
        } else if !camera_groups.is_empty() {
            for group in camera_groups {
                let mut problems = Vec::new();
                if group.stale {
                    problems.push("stale (primary changed; re-add the camera)");
                }
                if !group.connected {
                    problems.push("disconnected");
                }
                if problems.is_empty() {
                    dout!(report, "[doctor] camera group {} is healthy", group.id);
                } else {
                    dout!(
                        report,
                        "[doctor] camera group {}: {}",
                        group.id,
                        problems.join(", ")
                    );
                }
            }
            let unhealthy = camera_groups.iter().any(|g| g.stale || !g.connected);
            report.check(
                "camera-groups",
                if unhealthy { State::Warn } else { State::Pass },
            );
        }
    }
    // An IR enrollment made before the per-user center/edge floor existed carries
    // no recorded ratio, so the personalized anti-print check never engages (new
    // IR enrollments fit it automatically). Nudge a re-enroll to activate it.
    // Secure/IR hardware only, and only when actually enrolled.
    let ir_pair = passive_ir_pair.unwrap_or_else(|| crate::caps().ir_pair);
    let (ir_cal_state, ir_cal_detail) = ir_calibration_check(&enrollment, ir_pair);
    report.check_opt_detail_with_reason(
        "ir-calibration",
        ir_cal_state,
        ir_cal_detail.map(str::to_owned),
        None,
    );
    match (&enrollment, ir_pair) {
        (
            EnrollmentObservation::Known {
                enrolled: true,
                ir_ratio_calibrated: false,
                ..
            },
            true,
        ) => {
            dout!(
                report,
                "[doctor] {user}'s face enrollment predates the per-user IR center/edge floor\n     \
                 (an anti-print check that new IR enrollments fit automatically).\n     \
                 Re-enroll to activate it: the TUI Profiles tab, or `sudo irlume enroll`."
            );
        }
        (EnrollmentObservation::Unknown(failure), true) => {
            dout!(
                report,
                "[doctor] IR calibration ({user}): unknown ({})",
                enrollment_unknown_detail(*failure)
            );
        }
        _ => {}
    }
    // Resolve the active display manager, PAM surface facts, and remote-seat
    // exclusion ONCE and feed both `login-wiring`, trigger guidance, and
    // `display-manager` from the same decision (R2-DIAG-BUG-004, R2-DIAG-BUG-005,
    // R2-DIAG-IMP-003).
    let nixos = crate::nixos::host_is_nixos();
    let dm_fact = crate::pamwire::login_manager_fact();
    let pam_facts = crate::pamwire::surface_facts();
    let unwired = crate::pamwire::active_dm_face_blocked();
    let rgb_only_tier = !ir_pair
        && if passive_no_camera_open {
            passive_rgb
        } else {
            crate::caps().rgb
        };
    let surface_decision = crate::pamwire::active_surface_decision(
        nixos,
        &dm_fact,
        &pam_facts,
        unwired.clone(),
        rgb_only_tier,
        irlume_core::policy::method().face_disabled(),
    );
    let no_anchor_service: Option<&str> = if !nixos && unwired.is_none() {
        match &surface_decision.active_greeter {
            crate::pamwire::ActiveLoginWiring::NotWired {
                service,
                present: true,
                ..
            } if crate::pamwire::greeter_has_no_anchor(service) => Some(service.as_str()),
            _ => None,
        }
    } else {
        None
    };
    let (login_state, login_detail) = login_wiring_check_for(
        &surface_decision.active_greeter,
        &enrollment,
        unwired.is_some(),
        no_anchor_service.is_some(),
    );
    report.check_opt_detail_with_reason(
        "login-wiring",
        login_state,
        login_detail.map(str::to_owned),
        None,
    );
    match &surface_decision.active_greeter {
        crate::pamwire::ActiveLoginWiring::Wired { .. }
        | crate::pamwire::ActiveLoginWiring::NoActiveManager {
            any_greeter_face_wired: Some(true),
            ..
        } => {}
        crate::pamwire::ActiveLoginWiring::Unreadable {
            service,
            read_state,
        } => {
            let reason = match read_state {
                crate::pamwire::SurfaceReadState::NonUtf8 => "non-UTF-8",
                _ => "unreadable",
            };
            dout!(
                report,
                "[doctor] login wiring ({user}): active greeter PAM file '{service}' is {reason}; \
                 inspect permissions and encoding with `sudo irlume login status` before changing PAM."
            );
        }
        crate::pamwire::ActiveLoginWiring::NoActiveManager {
            any_greeter_face_wired: None,
            ..
        } => {
            dout!(
                report,
                "[doctor] login wiring ({user}): at least one greeter PAM file is unreadable; \
                 inspect with `sudo irlume login status` before changing PAM."
            );
        }
        // Unmapped display manager is reported cleanly by `display-manager`
        // below without a contradictory `unwired_login_line` (R2-DIAG-BUG-005).
        crate::pamwire::ActiveLoginWiring::UnrecognizedManager { .. } => {}
        crate::pamwire::ActiveLoginWiring::NotWired { .. }
        | crate::pamwire::ActiveLoginWiring::NoActiveManager {
            any_greeter_face_wired: Some(false),
            ..
        } => match &enrollment {
            EnrollmentObservation::Known { enrolled: true, .. } => {
                let line = match (&unwired, no_anchor_service) {
                    (Some((dm, _)), _) if !nixos => face_kept_off_login_line(&user, dm),
                    (_, Some(service)) => no_anchor_login_line(&user, service),
                    _ => unwired_login_line(&user, nixos),
                };
                dout!(report, "{line}");
            }
            EnrollmentObservation::Unknown(failure) => {
                dout!(
                    report,
                    "[doctor] login wiring ({user}): active greeter is not wired for face login; {}",
                    enrollment_unknown_detail(*failure)
                );
            }
            EnrollmentObservation::Known {
                enrolled: false, ..
            } => {}
        },
    }
    for line in crate::pamwire::active_surface_trigger_lines(&surface_decision) {
        dout!(report, "[doctor] {}", line.trim_start());
    }
    // irlume's own /etc copies of vendor PAM files: whether each is in step
    // with its vendor copy. Emitted on every run; `pass` covers a machine with
    // none. The detail names services only, never paths.
    let override_reports = crate::pamwire::override_reports();
    let worst = override_reports
        .iter()
        .map(|r| r.level)
        .max()
        .unwrap_or(crate::pamwire::OverrideLevel::Pass);
    for r in &override_reports {
        dout!(
            report,
            "[doctor] {} login override {}: {}",
            if r.level == crate::pamwire::OverrideLevel::Warn {
                "⚠"
            } else {
                "·"
            },
            r.service,
            r.note
        );
    }
    // Joined with a separator no note contains, so a reader can split the
    // detail back into one note per service.
    let override_detail = override_reports
        .iter()
        .map(|r| format!("{}: {}", r.service, r.note))
        .collect::<Vec<_>>()
        .join(" | ");
    let override_state = match worst {
        crate::pamwire::OverrideLevel::Warn => State::Warn,
        crate::pamwire::OverrideLevel::Info => State::Info,
        crate::pamwire::OverrideLevel::Pass => State::Pass,
    };
    if override_detail.is_empty() {
        report.check("login-overrides", override_state);
    } else {
        report.check_detail("login-overrides", override_state, override_detail);
    }
    // A brand-new or renamed display manager irlume has no PAM mapping for:
    // `login enable` can't target it, so face login there quietly stays on the
    // password no matter how the reconcile self-heal runs. Derived from the
    // same `dm_fact` used by `login-wiring` above.
    let (dm_state, dm_detail) = display_manager_check_for(
        dm_fact.name.as_deref(),
        dm_fact.recognized,
        unwired.as_ref().map(|(_, why)| why.as_str()),
        no_anchor_service.is_some(),
        crate::pamwire::active_dm_hides_pam_instructions().is_some(),
    );
    match dm_detail {
        Some(detail) => report.check_detail("display-manager", dm_state, detail),
        None => report.check("display-manager", dm_state),
    }
    if let (Some(dm), Some(service)) = (dm_fact.name.as_deref(), no_anchor_service) {
        if !matches!(
            enrollment,
            EnrollmentObservation::Known { enrolled: true, .. }
        ) {
            dout!(
                report,
                "[doctor] ⚠ {dm}: /etc/pam.d/{service} has no safe anchor for automatic wiring\n     \
                 (`irlume login enable` skips it by design; your password still works)."
            );
        }
    }
    if let Some((dm, why)) = &unwired {
        // Said from the stack itself: where the reseal lines could not be
        // placed, irlume took all its lines out, the hand-off too.
        let handoff = if crate::pamwire::active_greeter_hands_tokens_over() {
            "a GNOME keyring token is still handed over"
        } else {
            "irlume's lines are all out of that stack, so a GNOME keyring token armed for \
             an account is not handed over there"
        };
        let reapply_hint = if nixos {
            "then rebuild your NixOS configuration (docs/user/NIXOS.md)"
        } else {
            "the reconcile unit then puts the face\n     lines back, or run `sudo irlume login enable --apply`"
        };
        dout!(
            report,
            "[doctor] ⚠ {why}.\n     irlume keeps face and fingerprint off {dm}'s login screen while \
             that is so; your\n     password works, and {handoff}. To use face\n     there, turn \
             that server off in LightDM's configuration and restart LightDM (it\n     keeps the \
             configuration it started with); {reapply_hint}."
        );
    }
    if let Some(dm) = dm_fact.name.as_deref().filter(|_| !dm_fact.recognized) {
        let dm = dm.to_owned();
        dout!(report, "{}", unknown_display_manager_line(&dm));
    }
    // authselect / pam-auth-update awareness: on hosts where a distro tool owns
    // the PAM stacks, confirm the self-heal watcher is in place so the user
    // knows a future `authselect apply` / `pam-auth-update` won't silently kill
    // face login (the reconcile.path re-applies it). Only meaningful once wired.
    if crate::pamwire::login_wired() {
        report_pam_regeneration_guard(report);
    } else {
        // Nothing is wired, so there is no wiring for a regeneration to strip.
        // Reported rather than skipped, for the same reason as the polkit
        // sandbox above: a vanished id is read as an absent check.
        report.check("pam-regeneration-guard", State::Info);
    }
    // Leftover backups next to the managed binaries, and hand-installed builds
    // overlaying the packaged ones (silent when clean). When install origin is
    // unverified, pass Source so stray files are still checked without making
    // packaged overlay/shadow assumptions.
    strays::report(
        report,
        &strays_origin.unwrap_or(commands::InstallOrigin::Source),
    );

    std::process::ExitCode::SUCCESS
}

/// Whether a PAM-regenerating distro tool manages this host's stacks, as a
/// human label: authselect (Fedora/RHEL) or pam-auth-update (Debian/Ubuntu).
/// `None` on a host where PAM files are hand-managed, so the guard advisory
/// stays quiet (nothing periodically rewrites the stack there).
pub(crate) fn pam_regenerator() -> Option<&'static str> {
    // authselect only "manages" a host when a profile is selected; `current`
    // exits non-zero on a host that opted out (e.g. custom /etc/pam.d).
    let authselect_active = irlume_common::platform::SystemCommand::Authselect
        .command()
        .ok()
        .and_then(|mut cmd| {
            cmd.arg("current")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .ok()
        })
        .map(|s| s.success())
        .unwrap_or(false);
    if authselect_active {
        return Some("authselect");
    }
    if std::path::Path::new("/usr/sbin/pam-auth-update").exists() {
        return Some("pam-auth-update");
    }
    None
}

/// Confirm the reconcile.path self-heal is armed on hosts whose PAM stacks a
/// distro tool regenerates. Prints a green line when protected, or a warning
/// (with the fix) when the tool is present but the watcher is not active.
pub(crate) fn report_pam_regeneration_guard(report: &mut crate::doctor_report::Report) {
    use crate::doctor_report::State;
    let Some(tool) = pam_regenerator() else {
        // No distro tool owns the PAM stacks here, so there is nothing to guard
        // against. Recorded rather than skipped so the check never silently
        // disappears from the machine report.
        report.check("pam-regeneration-guard", State::Info);
        return;
    };
    let active_out = irlume_common::platform::SystemCommand::Systemctl
        .command()
        .ok()
        .and_then(|mut cmd| {
            cmd.env("LC_ALL", "C")
                .env("LANG", "C")
                .args(["is-active", "--quiet", "irlume-reconcile.path"])
                .output()
                .ok()
        });
    match classify_systemctl_is_active(active_out) {
        SystemctlActiveState::Active => {
            report.check("pam-regeneration-guard", State::Pass);
            dout!(
                report,
                "[doctor] PAM regeneration guard: OK ✓ ({tool} manages this host; \
                 irlume-reconcile.path will re-apply face-auth wiring if it gets stripped)"
            );
        }
        SystemctlActiveState::Inactive => {
            report.check("pam-regeneration-guard", State::Warn);
            dout!(
                report,
                "[doctor] ⚠ {tool} manages this host's PAM stacks, but the irlume-reconcile.path\n     \
                 self-heal watcher is not active; a future regeneration could silently drop\n     \
                 face login. Enable it: sudo systemctl enable --now irlume-reconcile.path"
            );
        }
        SystemctlActiveState::Unknown(why) => {
            report.check_detail(
                "pam-regeneration-guard",
                State::Unknown,
                format!("could not query irlume-reconcile.path: {why}"),
            );
            dout!(
                report,
                "[doctor] PAM regeneration guard: unknown ({tool} manages this host, but systemd \
                 could not be queried: {why})"
            );
        }
    }
}

/// Source-install ONNX Runtime location placed by `scripts/install-host.sh --ort`.
pub(crate) const SOURCE_ORT_PATH: &str = "/usr/local/share/irlume/onnxruntime/libonnxruntime.so";
const SOURCE_ORT_COMPONENTS: [&str; 6] = [
    "usr",
    "local",
    "share",
    "irlume",
    "onnxruntime",
    "libonnxruntime.so",
];

/// Format the wired polkit-app-prompts doctor line reflecting the effective
/// `privileged_face_consent` policy (`Some(true)` = keyboard confirmation
/// required, `Some(false)` = hands-free owner opt-in, `None` = unreadable).
pub(crate) fn polkit_wired_line(consent: Option<bool>) -> &'static str {
    match consent {
        Some(true) => "[doctor] polkit app prompts: wired ✓ (keyboard confirmation required)",
        Some(false) => {
            "[doctor] polkit app prompts: wired ✓ (hands-free owner opt-in; no keyboard confirmation)"
        }
        None => "[doctor] polkit app prompts: wired ✓ (confirmation policy unreadable; fail-closed to keyboard confirmation)",
    }
}

/// Walk `root` through every directory component of `components` using
/// `openat(..., O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and open the
/// final shared object with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, requiring
/// `expected_uid` ownership and `(mode & 0o022) == 0` on EVERY directory and
/// on the library file itself.
///
/// Prevents root `irlume doctor` from executing arbitrary constructors via
/// `dlopen` when a parent directory (such as Debian/Ubuntu's `2775 root:staff`
/// `/usr/local` or `/usr/local/share`) or the library itself is writable by
/// non-root accounts or redirected via symlinks.
fn open_trusted_source_ort(
    root: &std::path::Path,
    components: &[&str],
    expected_uid: u32,
) -> Result<std::fs::File, String> {
    use std::os::unix::fs::MetadataExt as _;

    let (leaf, dirs) = components
        .split_last()
        .ok_or_else(|| "empty ONNX Runtime path".to_string())?;
    let check_trust = |meta: &std::fs::Metadata, path: &std::path::Path| -> Result<(), String> {
        if meta.uid() != expected_uid {
            return Err(format!(
                "refusing to dlopen untrusted {}: owner uid {} is not uid {expected_uid}",
                path.display(),
                meta.uid()
            ));
        }
        if (meta.mode() & 0o022) != 0 {
            return Err(format!(
                "refusing to dlopen untrusted {}: mode {:04o} is group/world-writable",
                path.display(),
                meta.mode() & 0o7777
            ));
        }
        Ok(())
    };
    let shown = std::cell::RefCell::new(root.to_path_buf());
    let parent_dir = crate::fs_walk::open_dir_nofollow_from(
        root,
        dirs,
        crate::fs_walk::LeafMode::Path,
        crate::fs_walk::MissingDir::Fail,
        |seg, err| match seg {
            None => format!("cannot open {}: {err}", root.display()),
            Some(seg) => {
                let mut p = shown.borrow().clone();
                p.push(seg);
                format!(
                    "refusing to dlopen {}: cannot open directory {} without following symlinks: {err}",
                    SOURCE_ORT_PATH,
                    p.display()
                )
            }
        },
        |step, meta| {
            if let Some(seg) = step.segment {
                shown.borrow_mut().push(seg);
            }
            let cur = shown.borrow();
            if !meta.is_dir() {
                return Err(format!("{} is not a directory", cur.display()));
            }
            check_trust(meta, &cur)
        },
    )?;

    let mut shown = shown.into_inner();
    shown.push(leaf);
    let file = crate::fs_walk::open_child_file_nofollow(&parent_dir, std::ffi::OsStr::new(leaf))
        .map_err(|err| {
            format!(
                "refusing to dlopen {}: cannot open regular file without following symlinks: {err}",
                shown.display()
            )
        })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", shown.display()))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(format!(
            "refusing to dlopen {}: not a non-empty regular file",
            shown.display()
        ));
    }
    check_trust(&meta, &shown)?;
    Ok(file)
}

/// Probe the source-installed `libonnxruntime.so` via a verified fd path
/// (`/proc/self/fd/<fd>`) and `OrtGetApiBase` without mutating process
/// environment variables.
fn probe_source_ort() -> Result<String, String> {
    let file = open_trusted_source_ort(std::path::Path::new("/"), &SOURCE_ORT_COMPONENTS, 0)?;
    probe_source_ort_file(&file)
}

fn probe_source_ort_file(file: &std::fs::File) -> Result<String, String> {
    use std::os::fd::AsRawFd as _;
    #[repr(C)]
    struct OrtApiBase {
        get_api: unsafe extern "C" fn(u32) -> *const libc::c_void,
        get_version_string: unsafe extern "C" fn() -> *const libc::c_char,
    }
    const ORT_MIN_API_VERSION: u32 = 24;
    let fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let c_path =
        std::ffi::CString::new(fd_path).map_err(|_| "invalid /proc/self/fd path".to_string())?;
    // SAFETY: `c_path` names the already-opened, trust-verified descriptor
    // held alive by `file` across the `dlopen` call.
    let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        // SAFETY: `dlerror` returns a thread-local C string or null after a failed `dlopen`.
        let err = unsafe {
            let ptr = libc::dlerror();
            if ptr.is_null() {
                "dlopen failed".to_string()
            } else {
                std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        };
        return Err(err);
    }
    let sym_name = c"OrtGetApiBase";
    // SAFETY: `handle` is a live dlopen handle and `sym_name` is a static C string.
    let sym = unsafe { libc::dlsym(handle, sym_name.as_ptr()) };
    if sym.is_null() {
        // SAFETY: `handle` is live and non-null.
        unsafe { libc::dlclose(handle) };
        return Err("missing OrtGetApiBase symbol; not a usable ONNX Runtime".to_string());
    }
    // SAFETY: `OrtGetApiBase` has C ABI `extern "C" fn() -> *const OrtApiBase`
    // in every ONNX Runtime shared library, and `handle` stays mapped while
    // `version_ptr` and `get_api` are inspected.
    let result = unsafe {
        let get_base: unsafe extern "C" fn() -> *const OrtApiBase = std::mem::transmute(sym);
        let base = get_base();
        if base.is_null() {
            Err("OrtGetApiBase returned null; not a usable ONNX Runtime".to_string())
        } else {
            let version_ptr = ((*base).get_version_string)();
            let version = if version_ptr.is_null() {
                "(unknown version)".to_string()
            } else {
                std::ffi::CStr::from_ptr(version_ptr)
                    .to_string_lossy()
                    .into_owned()
            };
            let api = ((*base).get_api)(ORT_MIN_API_VERSION);
            if api.is_null() {
                Err(format!(
                    "this is ONNX Runtime {version}, which does not provide API level {ORT_MIN_API_VERSION}"
                ))
            } else {
                Ok(version)
            }
        }
    };
    // SAFETY: `handle` is a live dlopen handle obtained above; strings were copied out.
    unsafe { libc::dlclose(handle) };
    result
}

pub(crate) fn format_model_cache_status(
    status: &irlume_common::ModelCacheStatus,
) -> (crate::doctor_report::State, String) {
    use crate::doctor_report::State;
    use irlume_common::ModelCacheStatus;
    match status {
        ModelCacheStatus::Active {
            cached_roles,
            fsverity_active,
            disk_bytes,
        } => {
            let roles = if cached_roles.is_empty() {
                "none".to_string()
            } else {
                cached_roles.join(", ")
            };
            let integrity = if *fsverity_active {
                "fs-verity active"
            } else {
                "SHA-256 verified"
            };
            let mib = disk_bytes / (1024 * 1024);
            (
                State::Pass,
                format!("active ({roles}; {integrity}; {mib} MiB)"),
            )
        }
        ModelCacheStatus::Disabled => (State::Info, "disabled".to_string()),
        ModelCacheStatus::Fallback { reason } => (
            State::Info,
            format!(
                "in-memory fallback ({})",
                irlume_common::single_line(reason, 160)
            ),
        ),
        ModelCacheStatus::Unknown => (State::Unknown, "unknown daemon state".to_string()),
    }
}

/// Report the daemon's host-local prepacked ONNX model cache status from
/// `Response::Health` (ADR-0047). Because `/var/cache/irlume` is `0700 root`,
/// non-root `irlume doctor` reads this summary from `irlumed` rather than
/// inspecting the cache directory directly.
pub(crate) fn report_daemon_health(report: &mut crate::doctor_report::Report) {
    if let Ok(irlume_common::Response::Health {
        model_cache,
        capture_blocked,
        ..
    }) = daemon_request(&irlume_common::Request::Health)
    {
        if capture_blocked == Some(true) {
            report.check_detail(
                "capture-blocked",
                crate::doctor_report::State::Fail,
                crate::CAPTURE_BLOCKED_PRECAUTION,
            );
            dout!(report, "[doctor] {}", crate::CAPTURE_BLOCKED_PRECAUTION);
        }
        let Some(status) = model_cache else { return };
        let (state, detail) = format_model_cache_status(&status);
        report.check_detail("model-cache", state, &detail);
        let mark = match state {
            crate::doctor_report::State::Pass => " ✓",
            _ => "",
        };
        dout!(report, "[doctor] ONNX model cache: {detail}{mark}");
    }
}

#[cfg(test)]
mod model_cache_report_tests {
    use super::format_model_cache_status;
    use crate::doctor_report::State;
    use irlume_common::ModelCacheStatus;

    #[test]
    fn format_model_cache_status_covers_all_states() {
        let (state, detail) = format_model_cache_status(&ModelCacheStatus::Active {
            cached_roles: vec!["recognizer".into(), "rgb_pad".into()],
            fsverity_active: true,
            disk_bytes: 950 * 1024 * 1024,
        });
        assert_eq!(state, State::Pass);
        assert!(detail.contains("recognizer, rgb_pad"));
        assert!(detail.contains("fs-verity active"));
        assert!(detail.contains("950 MiB"));

        let (state, detail) = format_model_cache_status(&ModelCacheStatus::Active {
            cached_roles: vec!["recognizer".into()],
            fsverity_active: false,
            disk_bytes: 298 * 1024 * 1024,
        });
        assert_eq!(state, State::Pass);
        assert!(detail.contains("SHA-256 verified"));

        let (state, detail) = format_model_cache_status(&ModelCacheStatus::Disabled);
        assert_eq!(state, State::Info);
        assert_eq!(detail, "disabled");

        let (state, detail) = format_model_cache_status(&ModelCacheStatus::Fallback {
            reason: "insufficient free space".into(),
        });
        assert_eq!(state, State::Info);
        assert!(detail.contains("insufficient free space"));

        let (state, _) = format_model_cache_status(&ModelCacheStatus::Unknown);
        assert_eq!(state, State::Unknown);
    }

    #[test]
    fn format_smbios_shutter_line_covers_all_variants() {
        use super::format_smbios_shutter_line;
        use irlume_camera::SmbiosCameraShutter;

        assert_eq!(format_smbios_shutter_line(None), None);

        let none_line = format_smbios_shutter_line(Some(SmbiosCameraShutter::None))
            .expect("CAM_ST_NO still reports the parsed firmware token");
        assert!(none_line.contains("CAM_ST_NO"));
        assert!(!none_line.contains("V4L2_CID_PRIVACY"));

        let mech_line = format_smbios_shutter_line(Some(SmbiosCameraShutter::Mechanical))
            .expect("CAM_ST_ME emits advisory hint");
        assert!(mech_line.contains("CAM_ST_ME"));
        assert!(mech_line.contains("slide the physical camera shutter open"));

        let elec_line = format_smbios_shutter_line(Some(SmbiosCameraShutter::Electronic))
            .expect("CAM_ST_EL emits advisory hint");
        assert!(elec_line.contains("CAM_ST_EL"));
        assert!(elec_line.contains("toggle the keyboard camera privacy key or shutter switch"));

        let auto_line = format_smbios_shutter_line(Some(SmbiosCameraShutter::ElectronicAuto))
            .expect("CAM_ST_EA emits advisory hint");
        assert!(auto_line.contains("CAM_ST_EA"));
        assert!(auto_line.contains("toggle the keyboard camera privacy key or shutter switch"));
    }

    #[test]
    fn systemctl_query_classifiers_emit_unknown_on_manager_failures() {
        use super::{
            classify_systemctl_cat, classify_systemctl_is_active, SystemctlActiveState,
            SystemctlUnitCat,
        };
        use std::os::unix::process::ExitStatusExt as _;
        let out = |code: i32, stdout: &str, stderr: &str| std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        };

        assert_eq!(
            classify_systemctl_is_active(Some(out(0, "active\n", ""))),
            SystemctlActiveState::Active
        );
        assert_eq!(
            classify_systemctl_is_active(Some(out(3, "inactive\n", ""))),
            SystemctlActiveState::Inactive
        );
        assert!(matches!(
            classify_systemctl_is_active(Some(out(
                1,
                "",
                "System has not been booted with systemd as init system"
            ))),
            SystemctlActiveState::Unknown(_)
        ));
        assert!(matches!(
            classify_systemctl_is_active(None),
            SystemctlActiveState::Unknown(_)
        ));

        assert_eq!(
            classify_systemctl_cat(Some(out(0, "[Service]\n", ""))),
            SystemctlUnitCat::Content("[Service]\n".into())
        );
        assert_eq!(
            classify_systemctl_cat(Some(out(
                1,
                "",
                "No files found for polkit-agent-helper@.service."
            ))),
            SystemctlUnitCat::NotFound
        );
        assert!(matches!(
            classify_systemctl_cat(Some(out(1, "", "Failed to connect to bus: No such file"))),
            SystemctlUnitCat::Unknown(_)
        ));
        assert!(matches!(
            classify_systemctl_cat(None),
            SystemctlUnitCat::Unknown(_)
        ));
    }

    #[test]
    fn polkit_wired_line_reflects_effective_consent_policy() {
        use super::polkit_wired_line;
        assert!(polkit_wired_line(Some(true)).contains("keyboard confirmation required"));
        assert!(polkit_wired_line(Some(false)).contains("hands-free"));
        assert!(polkit_wired_line(None).contains("policy unreadable"));
    }

    #[test]
    fn capture_mode_report_classifies_no_camera_distinctly() {
        use super::{capture_mode_report_line, CaptureModeReport};
        let (state, detail) = capture_mode_report_line(&CaptureModeReport::NoCamera);
        assert_eq!(state, State::Info);
        assert!(detail.contains("no camera"), "{detail}");
    }

    #[test]
    fn open_trusted_source_ort_rejects_writable_parents_symlinks_and_untrusted_files() {
        use super::{open_trusted_source_ort, SOURCE_ORT_COMPONENTS};
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let (root, _guard) = crate::testenv::scratch("trusted-source-ort");
        let uid = std::fs::metadata(&root).unwrap().uid();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut dir = root.clone();
        for comp in &SOURCE_ORT_COMPONENTS[..SOURCE_ORT_COMPONENTS.len() - 1] {
            dir.push(comp);
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let lib = dir.join("libonnxruntime.so");
        std::fs::write(&lib, b"\x7fELFstub-ort").unwrap();
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o644)).unwrap();

        // Clean owner-only-writable path chain succeeds.
        assert!(open_trusted_source_ort(&root, &SOURCE_ORT_COMPONENTS, uid).is_ok());

        // Wrong expected owner uid (e.g. non-root file when expecting root) is refused.
        let other_uid = uid.wrapping_add(1);
        let err = open_trusted_source_ort(&root, &SOURCE_ORT_COMPONENTS, other_uid).unwrap_err();
        assert!(err.contains("owner uid"), "{err}");

        // Debian/Ubuntu-style 2775 group-writable `/usr/local/share` MUST be refused.
        let local_share = root.join("usr/local/share");
        std::fs::set_permissions(&local_share, std::fs::Permissions::from_mode(0o2775)).unwrap();
        let err = open_trusted_source_ort(&root, &SOURCE_ORT_COMPONENTS, uid).unwrap_err();
        assert!(err.contains("group/world-writable"), "{err}");
        std::fs::set_permissions(&local_share, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Group/world-writable library file itself MUST be refused.
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o664)).unwrap();
        let err = open_trusted_source_ort(&root, &SOURCE_ORT_COMPONENTS, uid).unwrap_err();
        assert!(err.contains("group/world-writable"), "{err}");
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o644)).unwrap();

        // Symlinked library file MUST be refused (`O_NOFOLLOW`).
        let real_lib = root.join("real.so");
        std::fs::rename(&lib, &real_lib).unwrap();
        std::os::unix::fs::symlink(&real_lib, &lib).unwrap();
        assert!(open_trusted_source_ort(&root, &SOURCE_ORT_COMPONENTS, uid).is_err());
        std::fs::remove_file(&lib).unwrap();
        std::fs::rename(&real_lib, &lib).unwrap();

        // Symlinked ancestor directory MUST be refused (`O_NOFOLLOW`).
        let real_ort_dir = root.join("real-ort-dir");
        std::fs::rename(&dir, &real_ort_dir).unwrap();
        std::os::unix::fs::symlink(&real_ort_dir, &dir).unwrap();
        assert!(open_trusted_source_ort(&root, &SOURCE_ORT_COMPONENTS, uid).is_err());
    }

    #[test]
    fn capture_mode_from_status_splits_unreadable_from_malformed_and_failed_queries() {
        use super::{capture_mode_report_from_status, capture_mode_report_line, CaptureModeReport};

        // Daemon-confirmed unreadable qualification with sequential mode.
        let r = capture_mode_report_from_status(
            "sequential",
            "default",
            "unreadable",
            Some("bad checksum".into()),
            None,
        );
        assert!(matches!(r, CaptureModeReport::Unreadable(_)));
        let (state, detail) = capture_mode_report_line(&r);
        assert_eq!(state, State::Unknown);
        assert!(detail.contains("safe sequential"), "{detail}");

        // Malformed / unexpected daemon status must NOT claim sequential fallback.
        let bad = capture_mode_report_from_status("bogus", "default", "unreadable", None, None);
        assert!(matches!(bad, CaptureModeReport::QueryUnavailable(_)));
        let (state, detail) = capture_mode_report_line(&bad);
        assert_eq!(state, State::Unknown);
        assert!(
            detail.contains("Capture schedule unknown; check daemon status"),
            "{detail}"
        );
        assert!(!detail.contains("safe sequential"), "{detail}");
    }

    #[test]
    fn login_wiring_check_for_handles_unreadable_and_unrecognized_dm_honestly() {
        use super::{
            display_manager_check_for, login_wiring_check_for, no_anchor_login_line,
            EnrollmentObservation,
        };
        use crate::pamwire::{ActiveLoginWiring, SurfaceReadState};

        let enrolled = EnrollmentObservation::Known {
            enrolled: true,
            ir_ratio_calibrated: true,
            camera_groups: Vec::new(),
            camera_store_error: None,
        };
        let not_enrolled = EnrollmentObservation::Known {
            enrolled: false,
            ir_ratio_calibrated: true,
            camera_groups: Vec::new(),
            camera_store_error: None,
        };

        // Unreadable active greeter -> Unknown, never Warn suggesting apply.
        let (state, detail) = login_wiring_check_for(
            &ActiveLoginWiring::Unreadable {
                service: "gdm-password".into(),
                read_state: SurfaceReadState::Unreadable,
            },
            &enrolled,
            false,
            false,
        );
        assert_eq!(state, State::Unknown);
        assert!(detail.unwrap().contains("unreadable"), "{detail:?}");

        // Unrecognized display manager -> Info (display-manager owns the Warn).
        let (state, detail) = login_wiring_check_for(
            &ActiveLoginWiring::UnrecognizedManager {
                dm: "unmapped".into(),
            },
            &enrolled,
            false,
            false,
        );
        assert_eq!(state, State::Info);
        assert!(
            detail.unwrap().contains("no PAM wiring recipe"),
            "{detail:?}"
        );

        // Recognized DM (e.g. Arch `ly`) whose stock PAM stack returns NoAnchor:
        // must warn honestly without claiming system-update regeneration or
        // looping the user back into `sudo irlume login enable --apply`.
        let ly_not_wired = ActiveLoginWiring::NotWired {
            service: "ly".into(),
            present: true,
            mode: None,
        };
        let (state, detail) = login_wiring_check_for(&ly_not_wired, &enrolled, false, true);
        assert_eq!(state, State::Warn);
        let detail = detail.unwrap();
        assert!(detail.contains("no safe anchor"), "{detail}");
        assert!(!detail.contains("login enable"), "{detail}");

        let (state, detail) = login_wiring_check_for(&ly_not_wired, &not_enrolled, false, true);
        assert_eq!(state, State::Info);
        assert!(detail.unwrap().contains("no safe anchor"));

        let (dm_state, dm_detail) = display_manager_check_for(Some("ly"), true, None, true, false);
        assert_eq!(dm_state, State::Warn);
        let dm_detail = dm_detail.unwrap();
        assert!(
            dm_detail.starts_with("ly;") && dm_detail.contains("no safe anchor"),
            "{dm_detail}"
        );

        let (dm_pass, dm_pass_detail) =
            display_manager_check_for(Some("ly"), true, None, false, false);
        assert_eq!(dm_pass, State::Pass);
        assert_eq!(dm_pass_detail, None);

        let hint = no_anchor_login_line("alice", "ly");
        assert!(hint.contains("/etc/pam.d/ly"), "{hint}");
        assert!(hint.contains("no safe anchor"), "{hint}");
        assert!(!hint.contains("regenerated"), "{hint}");
        assert!(!hint.contains("login enable --apply"), "{hint}");
        assert!(!hint.contains('\u{2014}'), "{hint}");
        for line in hint.lines() {
            assert!(line.chars().count() <= 80, "line too wide: {line}");
        }
    }

    #[test]
    fn primary_finding_and_local_attempts_prioritize_and_avoid_scores() {
        use super::{
            format_local_attempt_and_retry_lines, primary_finding_from_checks, LocalRetrySummary,
        };
        use crate::doctor_report::Check;
        use irlume_common::{
            AttemptEntry, AttemptKind, AttemptRecord, AttemptResult, AttemptSurface, OutcomeCause,
        };

        let checks = vec![
            Check {
                id: "login-wiring",
                state: State::Warn,
                detail: Some("not wired".into()),
                reason: None,
            },
            Check {
                id: "capture-blocked",
                state: State::Fail,
                detail: Some(crate::CAPTURE_BLOCKED_PRECAUTION.into()),
                reason: None,
            },
        ];
        let finding = primary_finding_from_checks(&checks, Some("cooldown"));
        assert!(
            finding.what_stopped.contains("capture is blocked"),
            "capture-blocked must outrank login-wiring and retry: {finding:?}"
        );

        let record = AttemptRecord {
            latest_authenticate: Some(AttemptEntry {
                at: 100,
                seq: 1,
                kind: AttemptKind::Authenticate,
                surface: AttemptSurface::Login,
                result: AttemptResult::Failed,
                cause: Some(OutcomeCause::SetupUnavailable),
                elapsed_ms: 42,
                capture_ms: None,
                camera: None,
            }),
            latest_identify: Some(AttemptEntry {
                at: 110,
                seq: 2,
                kind: AttemptKind::Identify,
                surface: AttemptSurface::Other,
                result: AttemptResult::Granted,
                cause: None,
                elapsed_ms: 190,
                capture_ms: Some(120),
                camera: None,
            }),
            cameras: Vec::new(),
        };
        let retry = LocalRetrySummary {
            failures: 2,
            cooldown_seconds: 15,
            recovery_required: false,
            password_reset_available: true,
            cumulative_unsuccessful: Some(4),
            cumulative_limit: Some(10),
            cumulative_reset_required: false,
        };
        let rendered =
            format_local_attempt_and_retry_lines("alice", Some(&record), Some(&retry)).join("\n");
        assert!(
            rendered.contains("recent real sign-in (alice)")
                && rendered.contains("could not use enrollment; check profiles and recovery")
                && !rendered.contains("nothing enrolled"),
            "{rendered}"
        );
        assert!(
            rendered.contains("recent recognition test (alice): recognition test granted"),
            "{rendered}"
        );
        assert!(
            rendered.contains("15s cooldown")
                && rendered.contains("4/10")
                && rendered.contains("separate from system pam_faillock"),
            "{rendered}"
        );
    }

    #[test]
    fn install_origin_doctor_check_warns_only_when_ostree_reboot_is_pending() {
        use super::classify_install_origin_check;
        use crate::commands::{InstallOrigin, InstallOriginObservation};
        use crate::doctor_report::State;

        let obs = InstallOriginObservation::Confirmed(InstallOrigin::OstreeCopr);
        let (state, detail, strays) =
            classify_install_origin_check(&obs, false, InstallOrigin::describe);
        assert_eq!(state, State::Info);
        assert_eq!(detail, "rpm-ostree Copr (archledger/irlume)");
        assert_eq!(strays, Some(InstallOrigin::OstreeCopr));

        let (state, detail, strays) =
            classify_install_origin_check(&obs, true, InstallOrigin::describe);
        assert_eq!(state, State::Warn);
        assert_eq!(
            detail,
            "rpm-ostree Copr (archledger/irlume) (staged deployment pending reboot)"
        );
        assert_eq!(strays, Some(InstallOrigin::OstreeCopr));

        let unverified = InstallOriginObservation::Unverified("rpm failed".into());
        let (state, detail, strays) =
            classify_install_origin_check(&unverified, true, InstallOrigin::describe);
        assert_eq!(state, State::Unknown);
        assert!(detail.contains("unknown"));
        assert_eq!(strays, None);
    }

    #[test]
    fn doctor_camera_selection_prefers_daemon_health_for_rgb_only_and_split_pairs() {
        use super::{
            daemon_health_camera_pair, explicit_camera_env_pair, select_doctor_camera_pair_with,
        };
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        // Pure precedence checks: explicit paired env wins, ready daemon Health
        // with an active camera wins without probing, unavailable/starting/empty
        // daemon Health falls back to select_pair then select_rgb.
        assert_eq!(
            select_doctor_camera_pair_with(
                Some(("/dev/video9".into(), "/dev/video10".into())),
                || panic!("explicit env must bypass daemon Health"),
                || panic!("explicit env must bypass select_pair"),
                || panic!("explicit env must bypass select_rgb"),
            ),
            Some(("/dev/video9".into(), "/dev/video10".into()))
        );
        assert_eq!(
            select_doctor_camera_pair_with(
                None,
                || Some(("/dev/video0".into(), String::new())),
                || panic!("RGB-only daemon Health must not fall back to select_pair"),
                || panic!("RGB-only daemon Health must not fall back to select_rgb"),
            ),
            Some(("/dev/video0".into(), String::new()))
        );
        assert_eq!(
            select_doctor_camera_pair_with(
                None,
                || Some(("/dev/video0".into(), "/dev/video4".into())),
                || panic!("split-pair daemon Health must not fall back to select_pair"),
                || panic!("split-pair daemon Health must not fall back to select_rgb"),
            ),
            Some(("/dev/video0".into(), "/dev/video4".into()))
        );
        assert_eq!(
            select_doctor_camera_pair_with(
                None,
                || None,
                || Some(("/dev/video2".into(), "/dev/video3".into())),
                || panic!("select_pair hit must not call select_rgb"),
            ),
            Some(("/dev/video2".into(), "/dev/video3".into()))
        );
        assert_eq!(
            select_doctor_camera_pair_with(None, || None, || None, || Some("/dev/video1".into())),
            Some(("/dev/video1".into(), String::new()))
        );

        // Wire round-trip against a fake daemon socket for RGB-only and split-pair Health.
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        struct EnvRestore {
            sock: Option<std::ffi::OsString>,
            rgb: Option<std::ffi::OsString>,
            ir: Option<std::ffi::OsString>,
        }
        impl Drop for EnvRestore {
            fn drop(&mut self) {
                match self.sock.take() {
                    Some(v) => std::env::set_var("IRLUME_SOCKET", v),
                    None => std::env::remove_var("IRLUME_SOCKET"),
                }
                match self.rgb.take() {
                    Some(v) => std::env::set_var("IRLUME_RGB_DEVICE", v),
                    None => std::env::remove_var("IRLUME_RGB_DEVICE"),
                }
                match self.ir.take() {
                    Some(v) => std::env::set_var("IRLUME_IR_DEVICE", v),
                    None => std::env::remove_var("IRLUME_IR_DEVICE"),
                }
            }
        }
        struct RemoveFile(std::path::PathBuf);
        impl Drop for RemoveFile {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _env_restore = EnvRestore {
            sock: std::env::var_os("IRLUME_SOCKET"),
            rgb: std::env::var_os("IRLUME_RGB_DEVICE"),
            ir: std::env::var_os("IRLUME_IR_DEVICE"),
        };
        std::env::remove_var("IRLUME_RGB_DEVICE");
        std::env::remove_var("IRLUME_IR_DEVICE");

        for (tag, tier, rgb_dev, ir_dev, split_trust, expected) in [
            (
                "rgb-only",
                "convenience",
                Some("/dev/video0"),
                None,
                Some(false),
                Some(("/dev/video0".to_owned(), String::new())),
            ),
            (
                "split-pair",
                "secure",
                Some("/dev/video0"),
                Some("/dev/video4"),
                Some(true),
                Some(("/dev/video0".to_owned(), "/dev/video4".to_owned())),
            ),
        ] {
            let sock = std::env::temp_dir().join(format!(
                "irlume-doctor-health-{tag}-{}.sock",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&sock);
            let _sock_cleanup = RemoveFile(sock.clone());
            let listener = UnixListener::bind(&sock).unwrap();
            let reply = irlume_common::Response::Health {
                tier: tier.into(),
                rgb_dev: rgb_dev.map(str::to_owned),
                ir_dev: ir_dev.map(str::to_owned),
                mesh: true,
                adapter: false,
                rgb_pad: None,
                ir_pad: None,
                version: "test".into(),
                apparmor: None,
                split_trust,
                model_cache: None,
                capture_blocked: Some(false),
                debug_logging_active: Some(false),
            };
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let req: irlume_common::Request = serde_json::from_str(&line).unwrap();
                assert!(matches!(req, irlume_common::Request::Health));
                let mut out = serde_json::to_vec(&reply).unwrap();
                out.push(b'\n');
                stream.write_all(&out).unwrap();
            });
            std::env::set_var("IRLUME_SOCKET", &sock);
            let selected = select_doctor_camera_pair_with(
                explicit_camera_env_pair(),
                daemon_health_camera_pair,
                || panic!("{tag}: daemon Health must prevent local select_pair probe"),
                || panic!("{tag}: daemon Health must prevent local select_rgb probe"),
            );
            server.join().unwrap();
            assert_eq!(selected, expected, "{tag}");
        }

        // Partial env overrides (only RGB or only IR) must be ignored so they
        // never bypass daemon selection or select_pair with a blank peer node.
        for (rgb_val, ir_val, expected_env) in [
            (Some("/dev/video9"), None, None),
            (Some("/dev/video9"), Some("   "), None),
            (None, Some("/dev/video10"), None),
            (
                Some("/dev/video9"),
                Some("/dev/video10"),
                Some(("/dev/video9".to_owned(), "/dev/video10".to_owned())),
            ),
        ] {
            match rgb_val {
                Some(v) => std::env::set_var("IRLUME_RGB_DEVICE", v),
                None => std::env::remove_var("IRLUME_RGB_DEVICE"),
            }
            match ir_val {
                Some(v) => std::env::set_var("IRLUME_IR_DEVICE", v),
                None => std::env::remove_var("IRLUME_IR_DEVICE"),
            }
            assert_eq!(
                explicit_camera_env_pair(),
                expected_env,
                "rgb={rgb_val:?} ir={ir_val:?}"
            );
        }
        std::env::set_var("IRLUME_RGB_DEVICE", "/dev/video9");
        std::env::remove_var("IRLUME_IR_DEVICE");
        assert_eq!(
            select_doctor_camera_pair_with(
                explicit_camera_env_pair(),
                || Some(("/dev/video0".into(), "/dev/video2".into())),
                || panic!("daemon Health must win over partial env override"),
                || panic!("daemon Health must win over partial env override"),
            ),
            Some(("/dev/video0".into(), "/dev/video2".into()))
        );
        std::env::remove_var("IRLUME_RGB_DEVICE");
        std::env::remove_var("IRLUME_IR_DEVICE");

        // Ready daemon with empty cached Health selection (e.g. booted before
        // a camera was plugged in) must let foreground doctor discover the
        // newly connected camera via local probing.
        let sock = std::env::temp_dir().join(format!(
            "irlume-doctor-health-empty-hotplug-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock);
        let _sock_cleanup = RemoveFile(sock.clone());
        let listener = UnixListener::bind(&sock).unwrap();
        let reply = irlume_common::Response::Health {
            tier: "convenience".into(),
            rgb_dev: None,
            ir_dev: None,
            mesh: true,
            adapter: false,
            rgb_pad: None,
            ir_pad: None,
            version: "test".into(),
            apparmor: None,
            split_trust: Some(false),
            model_cache: None,
            capture_blocked: Some(false),
            debug_logging_active: Some(false),
        };
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            let req: irlume_common::Request = serde_json::from_str(&line).unwrap();
            assert!(matches!(req, irlume_common::Request::Health));
            let mut out = serde_json::to_vec(&reply).unwrap();
            out.push(b'\n');
            stream.write_all(&out).unwrap();
        });
        std::env::set_var("IRLUME_SOCKET", &sock);
        let selected = select_doctor_camera_pair_with(
            explicit_camera_env_pair(),
            daemon_health_camera_pair,
            || Some(("/dev/video6".into(), "/dev/video7".into())),
            || panic!("hotplugged pair should satisfy select_pair"),
        );
        server.join().unwrap();
        assert_eq!(
            selected,
            Some(("/dev/video6".to_owned(), "/dev/video7".to_owned())),
            "empty ready daemon Health must fall back to local discovery for hotplugged cameras"
        );
    }

    #[test]
    fn passive_tui_doctor_emits_rgb_only_notice_only_on_webcam_only_hosts() {
        use super::doctor_run_passive_tui;
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };

        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        struct EnvRestore {
            sock: Option<std::ffi::OsString>,
            cfg: Option<std::ffi::OsString>,
        }
        impl Drop for EnvRestore {
            fn drop(&mut self) {
                match self.sock.take() {
                    Some(v) => std::env::set_var("IRLUME_SOCKET", v),
                    None => std::env::remove_var("IRLUME_SOCKET"),
                }
                match self.cfg.take() {
                    Some(v) => std::env::set_var("IRLUME_CONFIG_DIR", v),
                    None => std::env::remove_var("IRLUME_CONFIG_DIR"),
                }
            }
        }
        struct CleanupDir(std::path::PathBuf);
        impl Drop for CleanupDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        struct CleanupSock(std::path::PathBuf);
        impl Drop for CleanupSock {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _env_restore = EnvRestore {
            sock: std::env::var_os("IRLUME_SOCKET"),
            cfg: std::env::var_os("IRLUME_CONFIG_DIR"),
        };

        let cfg_dir =
            std::env::temp_dir().join(format!("irlume-passive-doctor-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cfg_dir);
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let _cfg_cleanup = CleanupDir(cfg_dir.clone());
        std::env::set_var("IRLUME_CONFIG_DIR", &cfg_dir);

        let notice =
            "sensor tier note: RGB-only tier applies to eligible live-session lock screens only";
        for (tag, tier, rgb_dev, ir_dev, ir_pair, expect_notice) in [
            (
                "webcam-only",
                "convenience",
                Some("/dev/video0"),
                None,
                false,
                true,
            ),
            ("no-camera", "convenience", None, None, false, false),
            (
                "rgb-ir-pair",
                "secure",
                Some("/dev/video0"),
                Some("/dev/video2"),
                true,
                false,
            ),
            (
                "rgb-ir-pair-stale-false",
                "secure",
                Some("/dev/video0"),
                Some("/dev/video2"),
                false,
                false,
            ),
        ] {
            let sock = std::env::temp_dir().join(format!(
                "irlume-passive-doctor-{tag}-{}.sock",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&sock);
            let _sock_cleanup = CleanupSock(sock.clone());
            let listener = UnixListener::bind(&sock).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_srv = Arc::clone(&stop);
            let health_reply = irlume_common::Response::Health {
                tier: tier.into(),
                rgb_dev: rgb_dev.map(str::to_owned),
                ir_dev: ir_dev.map(str::to_owned),
                mesh: true,
                adapter: false,
                rgb_pad: None,
                ir_pad: None,
                version: "test".into(),
                apparmor: None,
                split_trust: Some(false),
                model_cache: None,
                capture_blocked: Some(false),
                debug_logging_active: Some(false),
            };
            let server = std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop_srv.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(mut stream) = stream else {
                        break;
                    };
                    let mut line = String::new();
                    if BufReader::new(&stream).read_line(&mut line).is_err() || line.is_empty() {
                        continue;
                    }
                    let reply = match serde_json::from_str::<irlume_common::Request>(&line) {
                        Ok(irlume_common::Request::Health) => health_reply.clone(),
                        _ => irlume_common::Response::Error("not handled in test".into()),
                    };
                    let mut out = serde_json::to_vec(&reply).unwrap();
                    out.push(b'\n');
                    let _ = stream.write_all(&out);
                }
            });

            std::env::set_var("IRLUME_SOCKET", &sock);
            let mut report = crate::doctor_report::Report::new_collecting_notes();
            let _ =
                doctor_run_passive_tui(&mut report, &["--user".into(), "alice".into()], ir_pair);
            stop.store(true, Ordering::Relaxed);
            let _ = UnixStream::connect(&sock);
            server.join().unwrap();

            let (_checks, notes) = report.into_checks_and_notes();
            let has_notice = notes.iter().any(|line| line.text.contains(notice));
            assert_eq!(
                has_notice, expect_notice,
                "{tag}: expected RGB-only notice={expect_notice}, got notes={notes:#?}"
            );
        }
    }
}
