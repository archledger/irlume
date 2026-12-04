// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use crate::backend_systemd::{
    admission_for_status, admit::Refusal, Installed, Report, Systemd, Unperformed, MANUAL_STOP,
};
use irlume_common::{
    backend::{read_selection, Backend, Selection, SelectionError, SELECTION_PATH},
    backend_activation::{
        ActivationError, ActivationOps, PendingReason, PlatformReason, UnitsAfterFailedResume,
    },
    backend_platform::{installed_family, installed_tier, PlatformFamily, Tier},
    backend_receipt::{trusted_open, Receipt},
    backend_status::{self, BackendReadiness, BackendStatus},
};
use std::{
    io,
    path::Path,
    process::ExitCode,
    time::{Duration, Instant},
};

#[derive(Debug)]
pub(crate) struct BackendObservation {
    pub(crate) configured: Result<Selection, SelectionError>,
    pub(crate) selection_stable: bool,
    pub(crate) active: Option<Selection>,
    pub(crate) starting: bool,
    pub(crate) query_error: Option<io::ErrorKind>,
    pub(crate) reported: Option<BackendStatus>,
}

pub(crate) fn read_backend_observation() -> BackendObservation {
    observe(
        || read_selection(Path::new(SELECTION_PATH)),
        || {
            backend_status::query(Instant::now() + Duration::from_millis(500))
                .map(|(_, reply)| reply)
                .map_err(|error| error.kind())
        },
    )
}

fn observe(
    mut read: impl FnMut() -> Result<Selection, SelectionError>,
    query: impl FnOnce() -> Result<BackendStatus, io::ErrorKind>,
) -> BackendObservation {
    let before = read();
    let query = query();
    let response = query.ok();
    let configured = read();
    let stable = configured
        .as_ref()
        .is_ok_and(|value| before.as_ref().ok() == Some(value));
    let active = if stable {
        configured
            .as_ref()
            .ok()
            .copied()
            .filter(|selected| response.is_some_and(|reply| reply.confirmed(*selected)))
    } else {
        None
    };
    let starting = stable
        && response.is_some_and(|reply| {
            reply.readiness == BackendReadiness::Starting && reply.active.is_none()
        });
    BackendObservation {
        configured,
        selection_stable: stable,
        active,
        starting,
        query_error: query.err(),
        reported: response,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LiteRtEligibility {
    Unsupported,
    MissingPayload,
    Unconfirmed,
    NeedsPreflight,
}

/// A negative-only hint for Preferences. Neither a receipt nor readable
/// files prove package pairing, effective unit eligibility or payload bytes.
pub(crate) fn read_litert_eligibility() -> LiteRtEligibility {
    // Default installs can lack both the base receipt and the passive status
    // endpoint. Establish that absence even when the OS release is unreadable.
    match Receipt::present() {
        Ok(true) => {}
        Ok(false) => return LiteRtEligibility::Unsupported,
        Err(_) => return LiteRtEligibility::Unconfirmed,
    }
    match installed_family() {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::Unsupported => {
            return LiteRtEligibility::Unsupported;
        }
        Err(_) => return LiteRtEligibility::Unconfirmed,
    }
    match Receipt::installed() {
        Ok(Some(_)) => {}
        Ok(None) => return LiteRtEligibility::Unsupported,
        Err(_) => return LiteRtEligibility::Unconfirmed,
    }
    litert_presence(|path| trusted_open(Path::new(path)).map(drop))
}

fn litert_presence(check: impl Fn(&str) -> io::Result<()>) -> LiteRtEligibility {
    // Only an absence hint for the v1 paths. The daemon checker owns the
    // actual payload contract, including the pinned bytes and model loading.
    const MEMBERS: [&str; 8] = [
        "/usr/lib/irlume/litert-v1/libtensorflowlite_c.so",
        "/usr/share/irlume/litert-v1/payload-abi",
        "/usr/share/irlume/litert-v1/face_detection_yunet_2023mar_float32.tflite",
        "/usr/share/irlume/litert-v1/glintr100_float32.tflite",
        "/usr/share/irlume/litert-v1/face_landmarks_detector.tflite",
        "/usr/share/irlume/litert-v1/blaze_face_short_range_float32.tflite",
        "/usr/share/irlume/litert-v1/liveness_vit_float32.tflite",
        "/usr/share/irlume/litert-v1/flir_float32.tflite",
    ];
    let mut result = LiteRtEligibility::NeedsPreflight;
    for path in MEMBERS {
        match check(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return LiteRtEligibility::MissingPayload;
            }
            Err(_) => result = LiteRtEligibility::Unconfirmed,
        }
    }
    result
}

/// The LiteRT tier of this host, as the status command and the TUI show it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum TierLine {
    /// Admission refused this host: the property and what was seen.
    NotAdmitted { property: String, detail: String },
    /// The system manager was busy (a queued job, or no answer in time), so
    /// admission decided nothing: the property and what was seen.
    Unconfirmed { property: String, detail: String },
    /// Admission admitted this host's row, with the checks it could not
    /// perform for this caller.
    Tier {
        tier: Tier,
        unperformed: Vec<Unperformed>,
    },
}

/// What status says beside an admitted or qualified tier about the one
/// admission condition it does not check.
pub(crate) const PACKAGE_LOCK_NOTE: &str = "  The package manager's lock is not checked here; preflight takes it and refuses as busy while it is held.";

/// The LiteRT tier of this host: what the admission preflight runs decides
/// for its family, systemd major and display-manager row together, read
/// without root and without a package lock, then the qualification overlay
/// for the admitted row. `None` only for a well-formed os-release of a
/// distribution that is not in the table; an os-release that cannot be
/// read or parsed is not admitted, naming why.
pub(crate) fn read_litert_tier() -> Option<TierLine> {
    resolve_tier(
        installed_family(),
        || {
            admission_for_status(installed()).map(|status| {
                (
                    status.admitted.row,
                    status.admitted.pam_stack_sha256,
                    status.unperformed,
                )
            })
        },
        // The PAM stack identity is the admission read's own: `Some` only
        // for a shared-stack row whose stack is the recipe.
        installed_tier,
    )
}

/// The installed system, with the login wiring's PAM checks.
pub(crate) fn installed() -> Installed {
    Installed::new(
        crate::pamwire::greeter_stack_evidence,
        crate::pamwire::host_view_walk,
    )
}

/// [`read_litert_tier`] over the family lookup, the status admission, which
/// names the admitted row and the checks it skipped, and the tier of a row.
fn resolve_tier(
    family: io::Result<&'static PlatformFamily>,
    admission: impl FnOnce() -> Result<(&'static str, Option<String>, Vec<Unperformed>), Refusal>,
    tier: impl FnOnce(&str, Option<&str>) -> Tier,
) -> Option<TierLine> {
    if let Err(error) = family {
        if error.kind() == io::ErrorKind::Unsupported {
            return None;
        }
        return Some(TierLine::NotAdmitted {
            property: "os-release".to_owned(),
            detail: irlume_common::single_line(&error.to_string(), 200),
        });
    }
    Some(match admission() {
        Err(refusal) if refusal.reason == PlatformReason::Busy => TierLine::Unconfirmed {
            property: refusal.property,
            detail: refusal.detail,
        },
        Err(refusal) => TierLine::NotAdmitted {
            property: refusal.property,
            detail: refusal.detail,
        },
        Ok((row, stack, unperformed)) => TierLine::Tier {
            tier: if unperformed.is_empty() {
                tier(row, stack.as_deref())
            } else {
                Tier::Admitted
            },
            unperformed,
        },
    })
}

/// The notes beside an admitted or qualified tier: the package lock status
/// does not take, and each check the caller could not perform.
pub(crate) fn tier_notes(tier: &TierLine) -> Vec<String> {
    match tier {
        TierLine::NotAdmitted { .. } | TierLine::Unconfirmed { .. } => Vec::new(),
        TierLine::Tier { unperformed, .. } => std::iter::once(PACKAGE_LOCK_NOTE.to_owned())
            .chain(unperformed.iter().map(|skipped| {
                format!(
                    "  Not checked here (needs root): {} ({}); preflight, run by root, checks it.",
                    skipped.check,
                    skipped.file.display()
                )
            }))
            .collect(),
    }
}

/// What `auth backend status` prints for the tier, after the `Active:`
/// line; nothing for a distribution that is not in the table.
fn status_tier_lines(tier: Option<&TierLine>) -> Vec<String> {
    let Some(tier) = tier else {
        return Vec::new();
    };
    let first = match tier {
        TierLine::NotAdmitted { property, detail } => {
            format!("Tier: not admitted on this system ({property}: {detail})")
        }
        TierLine::Unconfirmed { property, detail } => {
            format!("Tier: unconfirmed (the system manager is busy: {property}: {detail})")
        }
        TierLine::Tier {
            tier: Tier::Admitted,
            ..
        } => "Tier: admitted, not yet live-qualified on this system".to_owned(),
        TierLine::Tier {
            tier: Tier::Qualified,
            ..
        } => "Tier: qualified".to_owned(),
    };
    std::iter::once(first).chain(tier_notes(tier)).collect()
}

fn label(backend: Backend) -> &'static str {
    match backend {
        Backend::Hybrid => "Hybrid (ONNX Runtime and TFLite)",
        Backend::LiteRt => "LiteRT",
    }
}

pub(crate) fn run_backend(args: &[String]) -> ExitCode {
    match args {
        [status] if status == "status" => {
            print_status();
            for line in status_tier_lines(read_litert_tier().as_ref()) {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        [preflight, target] if preflight == "preflight" && target == "litert" => preflight_litert(),
        [set, target] if set == "set" && matches!(target.as_str(), "litert" | "hybrid") => {
            acknowledge(target)
        }
        [set, target, yes] if set == "set" && yes == "--yes" => match target.as_str() {
            "litert" => change(Backend::LiteRt),
            "hybrid" => change(Backend::Hybrid),
            _ => usage(),
        },
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: irlume auth backend <status|preflight litert|set litert --yes|set hybrid --yes>"
    );
    ExitCode::from(2)
}

fn print_status() {
    let observation = read_backend_observation();
    match observation.configured {
        Ok(selection) => println!("Configured: {}", label(selection.backend)),
        Err(SelectionError::Invalid) => println!("Configured: invalid selection"),
        Err(
            SelectionError::Untrusted
            | SelectionError::MalformedLockFile { .. }
            | SelectionError::Io(_),
        ) => {
            println!("Configured: unconfirmed")
        }
    }
    match (observation.active, observation.starting, observation.query_error, observation.reported) {
        (Some(selection), _, _, _) => {
            println!(
                "Active: {} (engine ready, not authentication qualification)",
                label(selection.backend)
            );
        }
        (None, true, _, _) => println!("Active: unconfirmed (engine starting)"),
        (None, false, Some(_), _) => {
            let receipt = if matches!(Receipt::present(), Ok(false)) {
                "; base package receipt absent"
            } else {
                ""
            };
            println!(
                "Active: unconfirmed (daemon not reporting: absent, still starting, older build, or unsupported install{receipt})"
            );
        }
        (None, false, None, Some(reply)) => match reply.active {
            Some(selected) => println!(
                "Active: unconfirmed (daemon reports {}, but the reply does not confirm the configured selection)",
                label(selected.backend)
            ),
            None => println!("Active: unconfirmed (daemon has not reported a ready engine)"),
        },
        (None, false, None, None) => println!("Active: unconfirmed"),
    }
}

fn acknowledge(target: &str) -> ExitCode {
    eprintln!("This changes face sign-in for every account on this machine and can interrupt it while the daemon restarts.");
    eprintln!("Enrollments are kept for their own backend. Accounts without an enrollment for the selected backend need their password.");
    eprintln!("Verify password sign-in and administrator recovery before running: sudo irlume auth backend set {target} --yes");
    ExitCode::from(2)
}

fn preflight_litert() -> ExitCode {
    if !crate::is_root() {
        eprintln!("LiteRT preflight requires root");
        return ExitCode::FAILURE;
    }
    let mut adapter = Systemd::new(installed(), Backend::LiteRt);
    let result = adapter
        .supported_platform()
        .map_err(ActivationError::UnsupportedPlatform)
        .and_then(|()| adapter.prepare().map_err(ActivationError::Preparation))
        .and_then(|()| {
            adapter
                .check_litert_payload()
                .map_err(ActivationError::Preflight)
        });
    adapter.release();
    let recovery = adapter.report().package_release.clone();
    if let Err(error) = &result {
        eprintln!("{error}");
        for line in report_details(adapter.report()) {
            eprintln!("{line}");
        }
    } else {
        println!(
            "LiteRT preflight passed. No units were changed. This does not qualify face sign-in."
        );
        if adapter
            .report()
            .admitted
            .as_ref()
            .is_some_and(|admitted| admitted.socket_service.is_none())
        {
            println!("Socket.Service: not available on this manager.");
        }
    }
    // A package lock that could not be let go as it was taken is said last.
    if let Some(recovery) = &recovery {
        for line in release_lines("preflight", result.is_ok(), recovery) {
            eprintln!("{line}");
        }
    }
    exit_code(result.is_ok(), recovery.is_some())
}

/// What a command says when a package lock could not be let go as it was
/// taken: whether the `command` itself completed, then the recovery, last.
fn release_lines(command: &str, completed: bool, recovery: &str) -> [String; 2] {
    let first = if completed {
        format!("The {command} itself is complete, but a package lock could not be released as it was taken.")
    } else {
        "A package lock could not be released as it was taken.".to_owned()
    };
    [first, recovery.to_owned()]
}

/// The exit status: success only when the command succeeded and every
/// package lock was let go as it was taken. A lock left for an
/// administrator to remove is a failure a script must see.
fn exit_code(success: bool, release_failed: bool) -> ExitCode {
    if success && !release_failed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn report_details(report: &Report) -> impl Iterator<Item = String> + '_ {
    report
        .refusal
        .iter()
        .map(|(property, detail)| format!("{property}: {detail}"))
        .chain(report.checker.iter().cloned())
}

fn change(target: Backend) -> ExitCode {
    let mut adapter = Systemd::new(installed(), target);
    let result = adapter.change(true);
    let reply = change_reply(target, &result, adapter.report());
    for line in reply.stdout {
        println!("{line}");
    }
    for line in reply.stderr {
        eprintln!("{line}");
    }
    if reply.passive_status {
        print_status();
    }
    // The switch is decided; a package lock it could not let go as it took
    // it is said last, with what to do by hand.
    let recovery = &adapter.report().package_release;
    if let Some(recovery) = recovery {
        for line in release_lines("switch", reply.success, recovery) {
            eprintln!("{line}");
        }
    }
    exit_code(reply.success, recovery.is_some())
}

#[derive(Default)]
struct ChangeReply {
    stdout: Vec<String>,
    stderr: Vec<String>,
    success: bool,
    passive_status: bool,
}

fn change_reply(
    target: Backend,
    result: &Result<Selection, ActivationError>,
    report: &Report,
) -> ChangeReply {
    let mut reply = ChangeReply::default();
    match result {
        Ok(selection)
            if target == Backend::Hybrid
                && *selection == Selection::default()
                && report.were_active.is_none() =>
        {
            reply
                .stdout
                .push("Already the default backend; no units changed.".to_owned());
            reply.passive_status = true;
            reply.success = true;
        }
        Ok(selection) => {
            reply.stdout.push(format!(
                "Saved and confirmed engine ready: {}. This does not qualify face sign-in.",
                label(selection.backend)
            ));
            reply.success = true;
        }
        Err(ActivationError::Pending {
            selection,
            reason: PendingReason::NotConfirmed,
        }) if report.kept_stopped && report.stopped && !report.started => {
            reply.stdout.push(format!(
                "Saved: {}. Both units are stopped; no active engine was confirmed.",
                label(selection.backend)
            ));
            reply.stdout.extend(held_unit_policy(report));
            reply.success = true;
        }
        Err(error) => {
            reply.stderr.push(error.to_string());
            if let Some(path) = malformed_lock(error) {
                reply.stderr.push(format!(
                    "A lock file with another type, owner, link count or mode is refused. Repair: as root, while irlumed is stopped and no other backend change runs, remove {}; it is created again when next needed.",
                    path.display()
                ));
            }
            match error {
                ActivationError::Pending { selection, reason } => {
                    reply
                        .stderr
                        .push(format!("Saved: {}.", label(selection.backend)));
                    if report.stopped {
                        reply.stderr.push("Both units are stopped.".to_owned());
                    } else if socket_only(*reason, report) {
                        reply.stderr.push(
                            "Only the socket was started, as before the switch; the service is left to socket activation, so the selection is not confirmed active."
                                .to_owned(),
                        );
                        reply.stderr.extend(unit_observation(report));
                    } else {
                        reply
                            .stderr
                            .push("One or both units may still be running.".to_owned());
                        reply.stderr.extend(unit_observation(report));
                    }
                    reply.stderr.extend(held_unit_policy(report));
                    if target == Backend::Hybrid
                        && matches!(reason, PendingReason::InstallChanged(_))
                    {
                        reply.stderr.push(
                            "Use password sign-in. As root, inspect or repair the units before starting the known pair with `systemctl start irlumed.socket` and `systemctl start irlumed.service`."
                                .to_owned(),
                        );
                    }
                }
                ActivationError::VisibleNotDurable { observed, .. } => {
                    match observed {
                        Ok(selection) => {
                            let generation = selection
                                .generation
                                .iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect::<String>();
                            reply.stderr.push(format!(
                                "Observed selector: {} (generation {generation}).",
                                label(selection.backend)
                            ));
                        }
                        Err(_) => reply
                            .stderr
                            .push("Observed selector: unconfirmed.".to_owned()),
                    }
                    reply
                        .stderr
                        .push("No units were started; no retry was attempted.".to_owned());
                }
                ActivationError::ResumeFailed {
                    units: UnitsAfterFailedResume::Unproven,
                    ..
                } => {
                    reply.stderr.extend(unit_observation(report));
                }
                _ => {}
            }
            let unproven_stop = match error {
                ActivationError::Quiescence(_) => true,
                ActivationError::ResumeFailed { refused, .. } => {
                    matches!(**refused, ActivationError::Quiescence(_))
                }
                _ => false,
            };
            if unproven_stop && target == Backend::Hybrid {
                reply.stderr.push(format!(
                    "Before retrying recovery, stop both units: {} and {}.",
                    MANUAL_STOP[0], MANUAL_STOP[1]
                ));
            }
            reply.stderr.extend(report_details(report));
        }
    }
    reply
}

/// The switch started the socket alone because the service was idle
/// before it, and that is what was last observed.
fn socket_only(reason: PendingReason, report: &Report) -> bool {
    reason == PendingReason::NotConfirmed
        && report.started
        && report.kept_stopped
        && report
            .settled
            .as_ref()
            .is_some_and(|[socket, service]| socket == "active" && service == "inactive")
}

/// The lock file a writer or engine lease refused as malformed, also when
/// the refusal was followed by a failed resume.
fn malformed_lock(error: &ActivationError) -> Option<&std::path::Path> {
    match error {
        ActivationError::Writer(SelectionError::MalformedLockFile { path })
        | ActivationError::EngineFence(SelectionError::MalformedLockFile { path }) => Some(path),
        ActivationError::ResumeFailed { refused, .. } => malformed_lock(refused),
        _ => None,
    }
}

fn unit_observation(report: &Report) -> Option<String> {
    report.settled.as_ref().map(|[socket, service]| {
        format!("Last observed: irlumed.socket {socket}; irlumed.service {service}.")
    })
}

fn held_unit_policy(report: &Report) -> impl Iterator<Item = String> {
    ["irlumed.socket", "irlumed.service"]
        .into_iter()
        .zip(report.masked)
        .filter(|(_, masked)| *masked)
        .map(|(unit, _)| format!("{unit} was left masked."))
        .chain(
            report.disabled.then(|| {
                "Unit enablement was left unchanged; the pair was not restarted.".to_owned()
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_common::backend_activation::{RecheckReason, ResumeReason};

    fn pending(selection: Selection, reason: PendingReason) -> Result<Selection, ActivationError> {
        Err(ActivationError::Pending { selection, reason })
    }

    /// A package lock left to be removed by hand fails the command, whatever
    /// the switch did, and the recovery is said last.
    #[test]
    fn a_lock_not_released_as_it_was_taken_fails_the_command() {
        assert_eq!(exit_code(true, false), ExitCode::SUCCESS);
        assert_eq!(exit_code(true, true), ExitCode::FAILURE);
        assert_eq!(exit_code(false, false), ExitCode::FAILURE);
        assert_eq!(exit_code(false, true), ExitCode::FAILURE);
        let recovery = "pacman lock /var/lib/pacman/db.lck is no longer the one irlume created; \
                        remove it by hand once no package operation runs";
        let [first, last] = release_lines("switch", true, recovery);
        assert!(
            first.starts_with("The switch itself is complete"),
            "{first}"
        );
        assert_eq!(last, recovery);
        let [first, _] = release_lines("preflight", false, recovery);
        assert!(!first.contains("complete"), "{first}");
    }

    #[test]
    fn change_reply_distinguishes_ready_already_default_and_intentionally_stopped() {
        let default = Selection::default();
        let ready = Report {
            were_active: Some(true),
            started: true,
            ..Report::default()
        };
        let reply = change_reply(Backend::Hybrid, &Ok(default), &ready);
        assert!(reply.success && !reply.passive_status && reply.stderr.is_empty());
        assert!(reply.stdout.join("\n").contains("confirmed engine ready"));

        let reply = change_reply(Backend::Hybrid, &Ok(default), &Report::default());
        assert!(reply.success && reply.passive_status && reply.stderr.is_empty());
        assert!(reply.stdout.join("\n").contains("Already the default"));
        assert!(!reply.stdout.join("\n").contains("confirmed"));

        let stopped = Report {
            were_active: Some(true),
            stopped: true,
            kept_stopped: true,
            masked: [true, false],
            disabled: true,
            ..Report::default()
        };
        let reply = change_reply(
            Backend::Hybrid,
            &pending(default, PendingReason::NotConfirmed),
            &stopped,
        );
        assert!(reply.success && !reply.passive_status && reply.stderr.is_empty());
        let text = reply.stdout.join("\n");
        for fragment in [
            "Saved:",
            "Both units are stopped",
            "irlumed.socket was left masked",
            "pair was not restarted",
        ] {
            assert!(text.contains(fragment), "{text}");
        }
        assert!(!text.contains("confirmed engine ready"));

        let reply = change_reply(
            Backend::Hybrid,
            &pending(default, PendingReason::NotConfirmed),
            &ready,
        );
        assert!(!reply.success && !reply.passive_status);
        let text = reply.stderr.join("\n");
        assert!(
            text.contains("saved but not confirmed active")
                && !text.contains("confirmed engine ready"),
            "{text}"
        );
    }

    #[test]
    fn change_reply_says_only_the_socket_came_back_when_the_service_was_idle() {
        let socket_only = Report {
            were_active: Some(true),
            started: true,
            kept_stopped: true,
            settled: Some(["active".to_owned(), "inactive".to_owned()]),
            ..Report::default()
        };
        let reply = change_reply(
            Backend::Hybrid,
            &pending(Selection::default(), PendingReason::NotConfirmed),
            &socket_only,
        );
        assert!(!reply.success && !reply.passive_status);
        let text = reply.stderr.join("\n");
        for fragment in [
            "Saved: Hybrid",
            "Only the socket was started, as before the switch",
            "left to socket activation",
            "irlumed.socket active; irlumed.service inactive",
        ] {
            assert!(text.contains(fragment), "{fragment}: {text}");
        }
        assert!(!text.contains("may still be running"), "{text}");

        // Both were started and the service went idle: the hedge stays.
        let both = Report {
            kept_stopped: false,
            ..socket_only
        };
        let reply = change_reply(
            Backend::Hybrid,
            &pending(Selection::default(), PendingReason::NotConfirmed),
            &both,
        );
        let text = reply.stderr.join("\n");
        assert!(text.contains("may still be running"), "{text}");
        assert!(!text.contains("Only the socket was started"), "{text}");
    }

    #[test]
    fn change_reply_reports_the_recovery_reason_and_fresh_stop_state() {
        for stopped in [true, false] {
            let report = Report {
                stopped,
                settled: Some([
                    "inactive".to_owned(),
                    if stopped { "inactive" } else { "activating" }.to_owned(),
                ]),
                refusal: Some((
                    "Service.ExecStartEx".to_owned(),
                    "not the stock layout".to_owned(),
                )),
                ..Report::default()
            };
            let result = pending(
                Selection::default(),
                PendingReason::InstallChanged(RecheckReason::LayoutUnverified),
            );
            let reply = change_reply(Backend::Hybrid, &result, &report);
            assert!(!reply.success && !reply.passive_status);
            let text = reply.stderr.join("\n");
            for fragment in [
                "Saved: Hybrid",
                "Service.ExecStartEx",
                "inspect or repair",
                "systemctl start irlumed.socket",
                "systemctl start irlumed.service",
            ] {
                assert!(text.contains(fragment), "{fragment}: {text}");
            }
            assert_eq!(text.contains("Both units are stopped"), stopped, "{text}");
            assert_eq!(text.contains("may still be running"), !stopped, "{text}");
            assert!(
                !text.contains("confirmed engine ready") && !text.contains("daemon changed"),
                "{text}"
            );
        }
        for units in [
            UnitsAfterFailedResume::Stopped,
            UnitsAfterFailedResume::Unproven,
        ] {
            let error = ActivationError::ResumeFailed {
                refused: Box::new(ActivationError::Recheck(RecheckReason::ManagerBusy)),
                reason: ResumeReason::StartFailed,
                units,
            };
            let report = Report {
                settled: Some(["active".to_owned(), "inactive".to_owned()]),
                ..Report::default()
            };
            let reply = change_reply(Backend::LiteRt, &Err(error), &report);
            assert!(!reply.success);
            let text = reply.stderr.join("\n");
            assert_eq!(
                text.contains("socket and daemon are stopped"),
                units == UnitsAfterFailedResume::Stopped,
                "{text}"
            );
            assert_eq!(
                text.contains("irlumed.socket active; irlumed.service inactive"),
                units == UnitsAfterFailedResume::Unproven,
                "{text}"
            );
        }
    }

    #[test]
    fn change_reply_names_a_malformed_lock_file_and_its_removal() {
        let malformed = |path: &str| SelectionError::MalformedLockFile {
            path: std::path::PathBuf::from(path),
        };
        let writer = "/etc/irlume/inference-backend-writer.lock";
        let engine = irlume_common::backend::ENGINE_LOCK_PATH;
        for (error, path) in [
            (ActivationError::Writer(malformed(writer)), writer),
            (ActivationError::EngineFence(malformed(engine)), engine),
            (
                ActivationError::ResumeFailed {
                    refused: Box::new(ActivationError::EngineFence(malformed(engine))),
                    reason: ResumeReason::StartFailed,
                    units: UnitsAfterFailedResume::Stopped,
                },
                engine,
            ),
        ] {
            let reply = change_reply(Backend::LiteRt, &Err(error), &Report::default());
            assert!(!reply.success && !reply.passive_status);
            let text = reply.stderr.join("\n");
            assert!(text.contains(path), "{text}");
            assert!(
                text.contains(&format!("Repair: as root, while irlumed is stopped and no other backend change runs, remove {path}")),
                "{text}"
            );
        }
        // Contention names no repair.
        let busy = ActivationError::Writer(io::Error::from(io::ErrorKind::WouldBlock).into());
        let reply = change_reply(Backend::LiteRt, &Err(busy), &Report::default());
        assert!(!reply.stderr.join("\n").contains("Repair:"));
    }

    #[test]
    fn change_reply_uses_only_the_observed_generation_on_uncertain_durability() {
        let observed = Selection {
            backend: Backend::LiteRt,
            generation: [0xa9; 16],
        };
        for readback in [Ok(observed), Err(SelectionError::Untrusted)] {
            let known = readback.is_ok();
            let result = Err(ActivationError::VisibleNotDurable {
                observed: readback,
                sync: io::Error::other("sync failed"),
            });
            let reply = change_reply(Backend::Hybrid, &result, &Report::default());
            assert!(!reply.success && !reply.passive_status);
            let text = reply.stderr.join("\n");
            assert_eq!(
                text.contains("LiteRT (generation a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9)"),
                known,
                "{text}"
            );
            assert_eq!(
                text.contains("Observed selector: unconfirmed"),
                !known,
                "{text}"
            );
            assert!(
                text.contains("durability is unconfirmed") && text.contains("no retry"),
                "{text}"
            );
            assert!(!text.contains("confirmed engine ready"), "{text}");
        }
    }

    #[test]
    fn backend_status_stale_or_legacy_is_not_an_active_claim() {
        let default = Selection::default();
        let selected = Selection {
            backend: Backend::LiteRt,
            generation: [9; 16],
        };
        for (first, last, answer, active) in [
            (default, default, None, None),
            (
                selected,
                selected,
                Some(BackendStatus::ready(default)),
                None,
            ),
            (default, selected, Some(BackendStatus::ready(default)), None),
            (
                default,
                selected,
                Some(BackendStatus::ready(selected)),
                None,
            ),
            (selected, selected, Some(BackendStatus::starting()), None),
            (
                selected,
                selected,
                Some(BackendStatus::ready(selected)),
                Some(selected),
            ),
        ] {
            let mut reads = [first, last].into_iter();
            let observed = observe(
                || Ok(reads.next().unwrap()),
                || answer.ok_or(io::ErrorKind::NotFound),
            );
            assert_eq!(observed.active, active);
            assert_eq!(observed.selection_stable, first == last);
            assert_eq!(observed.configured.unwrap(), last);
        }
        let invalid = observe(
            || Err(SelectionError::Invalid),
            || Err(io::ErrorKind::ConnectionReset),
        );
        assert!(invalid.active.is_none());
        assert!(!invalid.selection_stable);
        assert_eq!(invalid.query_error, Some(io::ErrorKind::ConnectionReset));
    }

    fn admitted(unperformed: Vec<Unperformed>) -> TierLine {
        TierLine::Tier {
            tier: Tier::Admitted,
            unperformed,
        }
    }

    const LOCK_NOTE: &str = "  The package manager's lock is not checked here; preflight takes it and refuses as busy while it is held.";

    /// The tier is printed when the host is of a known family, whatever
    /// admission then decides, and nothing is printed for a well-formed
    /// os-release of another distribution, which admission is not asked
    /// about.
    #[test]
    fn status_names_the_tier_only_when_a_row_applies() {
        use irlume_common::backend_platform::DEBIAN_12;
        let unknown = resolve_tier(
            Err(io::Error::new(io::ErrorKind::Unsupported, "fedora 44")),
            || panic!("admission is not asked for an unknown distribution"),
            |_, _| panic!("no tier without admission"),
        );
        assert_eq!(unknown, None);
        assert!(status_tier_lines(None).is_empty());

        let mut asked = None;
        let line = resolve_tier(
            Ok(&DEBIAN_12),
            || Ok(("debian-12-lightdm", None, Vec::new())),
            |row, stack| {
                assert_eq!(stack, None);
                asked = Some(row.to_owned());
                Tier::Admitted
            },
        );
        assert_eq!(asked.as_deref(), Some("debian-12-lightdm"));
        assert_eq!(line, Some(admitted(Vec::new())));
        assert_eq!(
            status_tier_lines(line.as_ref())[0],
            "Tier: admitted, not yet live-qualified on this system"
        );
        let qualified = TierLine::Tier {
            tier: Tier::Qualified,
            unperformed: Vec::new(),
        };
        assert_eq!(status_tier_lines(Some(&qualified))[0], "Tier: qualified");
    }

    /// A refusal is printed with its property and detail, and so is an
    /// os-release that could not be read or parsed: neither is "admitted",
    /// and neither is an unknown distribution.
    #[test]
    fn status_says_not_admitted_with_the_refusal_reason() {
        use irlume_common::backend_activation::PlatformReason;
        use irlume_common::backend_platform::DEBIAN_12;
        let line = TierLine::NotAdmitted {
            property: "Manager.Version".to_owned(),
            detail: "263.1-1".to_owned(),
        };
        let lines = status_tier_lines(Some(&line));
        assert_eq!(
            lines,
            ["Tier: not admitted on this system (Manager.Version: 263.1-1)"]
        );
        assert!(!lines.join("\n").contains("admitted,"), "{lines:?}");

        let refused = resolve_tier(
            Ok(&DEBIAN_12),
            || {
                Err(Refusal::new(
                    PlatformReason::Unsupported,
                    "Manager.Version",
                    "263.1-1",
                ))
            },
            |_, _| panic!("no tier for a refused host"),
        );
        assert_eq!(refused, Some(line));

        for kind in [io::ErrorKind::InvalidData, io::ErrorKind::PermissionDenied] {
            let unidentified = resolve_tier(
                Err(io::Error::new(kind, "malformed os-release")),
                || panic!("admission is not asked for an unidentified host"),
                |_, _| panic!("no tier without admission"),
            );
            assert_eq!(
                unidentified,
                Some(TierLine::NotAdmitted {
                    property: "os-release".to_owned(),
                    detail: "malformed os-release".to_owned(),
                }),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn status_says_the_package_lock_is_not_checked() {
        for tier in [Tier::Admitted, Tier::Qualified] {
            let lines = status_tier_lines(Some(&TierLine::Tier {
                tier,
                unperformed: Vec::new(),
            }));
            assert_eq!(lines.len(), 2, "{lines:?}");
            assert_eq!(lines[1], LOCK_NOTE);
        }
        let lines = status_tier_lines(Some(&TierLine::NotAdmitted {
            property: "Manager.Version".to_owned(),
            detail: "263.1-1".to_owned(),
        }));
        assert!(!lines.iter().any(|line| line.contains("lock")), "{lines:?}");
    }

    /// A queued job or a manager that did not answer in time is a moment,
    /// not a platform verdict: status says the tier is unconfirmed.
    #[test]
    fn status_says_unconfirmed_when_the_manager_is_busy() {
        use irlume_common::backend_activation::PlatformReason;
        use irlume_common::backend_platform::DEBIAN_12;
        let line = TierLine::Unconfirmed {
            property: "Manager.NJobs".to_owned(),
            detail: "1".to_owned(),
        };
        let lines = status_tier_lines(Some(&line));
        assert_eq!(
            lines,
            ["Tier: unconfirmed (the system manager is busy: Manager.NJobs: 1)"]
        );
        let text = lines.join("\n");
        assert!(!text.contains("not admitted"), "{text}");
        assert!(!text.contains(LOCK_NOTE.trim_start()), "{text}");

        // The refusal the status admission gives for a queued job, as
        // `status_admission_reports_a_queued_job_as_busy` pins it on the
        // Debian 12 capture.
        let busy = resolve_tier(
            Ok(&DEBIAN_12),
            || Err(Refusal::new(PlatformReason::Busy, "Manager.NJobs", "1")),
            |_, _| panic!("no tier while the manager is busy"),
        );
        assert_eq!(busy, Some(line));
        // Any other refusal stays a verdict.
        let refused = resolve_tier(
            Ok(&DEBIAN_12),
            || {
                Err(Refusal::new(
                    PlatformReason::Unverified,
                    "receipt",
                    "untrusted",
                ))
            },
            |_, _| panic!("no tier for a refused host"),
        );
        assert!(
            matches!(refused, Some(TierLine::NotAdmitted { .. })),
            "{refused:?}"
        );
    }

    #[test]
    fn status_says_which_checks_need_root() {
        let lines = status_tier_lines(Some(&admitted(vec![Unperformed {
            check: "LightDM private view",
            file: "/run/irlume-lightdm/policy.json".into(),
        }])));
        assert_eq!(
            lines,
            [
                "Tier: admitted, not yet live-qualified on this system",
                LOCK_NOTE,
                "  Not checked here (needs root): LightDM private view (/run/irlume-lightdm/policy.json); preflight, run by root, checks it.",
            ]
        );
        assert!(!lines.join("\n").contains("not admitted"), "{lines:?}");
    }

    /// A status that could not read the installed method keeps the admitted
    /// tier line and says the check needs root.
    #[test]
    fn an_unperformed_method_check_keeps_the_admitted_tier_line() {
        use irlume_common::backend_platform::ARCH;
        let tier = resolve_tier(
            Ok(&ARCH),
            || {
                Ok((
                    "arch-plasmalogin",
                    None,
                    vec![Unperformed {
                        check: "installed method",
                        file: "/etc/irlume/method".into(),
                    }],
                ))
            },
            installed_tier,
        );
        assert_eq!(
            status_tier_lines(tier.as_ref()),
            [
                "Tier: admitted, not yet live-qualified on this system",
                LOCK_NOTE,
                "  Not checked here (needs root): installed method (/etc/irlume/method); preflight, run by root, checks it.",
            ]
        );
    }

    #[test]
    fn matching_shared_stack_evidence_qualifies_only_when_status_checks_completed() {
        use irlume_common::backend_platform::{tier_from_records, ARCH};
        let row = "arch-plasmalogin";
        let digest = "a".repeat(64);
        let records = serde_json::json!({
            "version": 1,
            "records": [{
                "row": row,
                "date": "2026-12-01",
                "daemon_sha256": digest,
                "receipt_sha256": digest,
                "payload_sha256sums_sha256": digest,
                "pam_stack_sha256": digest,
            }]
        })
        .to_string();
        let status = |unperformed| {
            let line = resolve_tier(
                Ok(&ARCH),
                || Ok((row, Some(digest.clone()), unperformed)),
                |row, stack| {
                    tier_from_records(records.as_bytes(), row, &digest, &digest, &digest, stack)
                },
            );
            status_tier_lines(line.as_ref())
        };
        assert_eq!(status(Vec::new())[0], "Tier: qualified");
        let partial = status(vec![Unperformed {
            check: "daemon identity",
            file: "/usr/bin/irlumed".into(),
        }]);
        assert_eq!(
            partial[0],
            "Tier: admitted, not yet live-qualified on this system"
        );
        assert!(partial[2].contains("Not checked here (needs root): daemon identity"));
    }

    #[test]
    fn backend_payload_presence_never_replaces_preflight() {
        assert_eq!(
            litert_presence(|_| Ok(())),
            LiteRtEligibility::NeedsPreflight
        );
        assert_eq!(
            litert_presence(|_| Err(io::ErrorKind::PermissionDenied.into())),
            LiteRtEligibility::Unconfirmed
        );
        assert_eq!(
            litert_presence(|path| {
                if path.ends_with("/flir_float32.tflite") {
                    Err(io::ErrorKind::NotFound.into())
                } else {
                    Ok(())
                }
            }),
            LiteRtEligibility::MissingPayload
        );
    }
}
