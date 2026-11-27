// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use crate::backend_systemd::{Installed, Report, Systemd, MANUAL_STOP};
use irlume_common::{
    backend::{read_selection, Backend, Selection, SelectionError, SELECTION_PATH},
    backend_activation::{ActivationError, ActivationOps, PendingReason, UnitsAfterFailedResume},
    backend_receipt::Receipt,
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
        active,
        starting,
        query_error: query.err(),
        reported: response,
    }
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
        Err(SelectionError::Untrusted | SelectionError::Io(_)) => {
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
    let mut adapter = Systemd::new(Installed::default(), Backend::LiteRt);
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
    if let Err(error) = result {
        eprintln!("{error}");
        print_detail(adapter.report());
        return ExitCode::FAILURE;
    }
    println!("LiteRT preflight passed. No units were changed. This does not qualify face sign-in.");
    if adapter
        .report()
        .admitted
        .as_ref()
        .is_some_and(|admitted| admitted.socket_service.is_none())
    {
        println!("Socket.Service: not available on this manager.");
    }
    ExitCode::SUCCESS
}

fn print_detail(report: &Report) {
    if let Some((property, detail)) = &report.refusal {
        eprintln!("{property}: {detail}");
    }
    if let Some(message) = &report.checker {
        eprintln!("{message}");
    }
}

fn change(target: Backend) -> ExitCode {
    let mut adapter = Systemd::new(Installed::default(), target);
    let result = adapter.change(true);
    let report = adapter.report();
    match result {
        Ok(_) if report.were_active.is_none() => {
            println!("Already the default backend; no units changed.");
            print_status();
            ExitCode::SUCCESS
        }
        Ok(selection) => {
            println!(
                "Saved and confirmed engine ready: {}. This does not qualify face sign-in.",
                label(selection.backend)
            );
            ExitCode::SUCCESS
        }
        Err(ActivationError::Pending {
            selection,
            reason: PendingReason::NotConfirmed,
        }) if report.stopped && !report.started => {
            println!(
                "Saved: {}. Both units are stopped; no active engine was confirmed.",
                label(selection.backend)
            );
            for (unit, masked) in ["irlumed.socket", "irlumed.service"]
                .into_iter()
                .zip(report.masked)
            {
                if masked {
                    println!("{unit} was left masked.");
                }
            }
            if report.disabled {
                println!("Unit enablement was left unchanged; the pair was not restarted.");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            match &error {
                ActivationError::Pending { selection, .. } => {
                    eprintln!("Saved: {}.", label(selection.backend));
                }
                ActivationError::VisibleNotDurable { observed, .. } => {
                    match observed {
                        Ok(selection) => {
                            eprintln!("Observed selector: {}.", label(selection.backend))
                        }
                        Err(_) => eprintln!("Observed selector: unconfirmed."),
                    }
                    eprintln!("No units were started; no retry was attempted.");
                }
                ActivationError::ResumeFailed {
                    units: UnitsAfterFailedResume::Unproven,
                    ..
                } => {
                    if let Some([socket, service]) = &report.settled {
                        eprintln!(
                            "Last observed: irlumed.socket {socket}; irlumed.service {service}."
                        );
                    }
                }
                _ => {}
            }
            let unproven_stop = match &error {
                ActivationError::Quiescence(_) => true,
                ActivationError::ResumeFailed { refused, .. } => {
                    matches!(**refused, ActivationError::Quiescence(_))
                }
                _ => false,
            };
            if unproven_stop && target == Backend::Hybrid {
                eprintln!(
                    "Before retrying recovery, stop both units: {} and {}.",
                    MANUAL_STOP[0], MANUAL_STOP[1]
                );
            }
            print_detail(report);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            assert_eq!(observed.configured.unwrap(), last);
        }
        let invalid = observe(
            || Err(SelectionError::Invalid),
            || Err(io::ErrorKind::ConnectionReset),
        );
        assert!(invalid.active.is_none());
        assert_eq!(invalid.query_error, Some(io::ErrorKind::ConnectionReset));
    }
}
