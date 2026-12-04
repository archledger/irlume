// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The transaction through the adapter: what is asked for, in which order,
//! and what each refusal leaves behind.

use super::admission::PACMAN_252;
use super::backend_systemd::admit::{SERVICE_UNIT, SOCKET_UNIT};
use super::backend_systemd::pam::Wiring;
use super::backend_systemd::{Systemd, MANUAL_STOP, STOCK_PATH};
use super::scripted::{arch_capable, Lock, Phase, Scripted, ARCH_262, BOOKWORM_252};
use irlume_common::backend::{Backend, Selection, SelectionError};
use irlume_common::backend_activation::PlatformReason;
use irlume_common::backend_activation::{
    ActivationError, PendingReason, QuiesceReason, RecheckReason, ResumeReason,
    UnitsAfterFailedResume,
};
use irlume_common::backend_platform::{ARCH, DEBIAN_12};
use irlume_common::backend_status::BackendStatus;
use irlume_common::AtomicWrite;
use serde_json::{json, Value};

type OutcomeCase<'a, R> = (&'static str, Box<dyn FnOnce(&mut Scripted) + 'a>, R);
use std::io;
use std::os::unix::process::ExitStatusExt as _;
use std::time::Duration;

/// The pid the service reports once the daemon runs.
const DAEMON: u32 = 4242;

fn typed(signature: &str, data: Value) -> Value {
    json!({"type": signature, "data": data})
}

/// A daemon that answers from `DAEMON` with whatever selection was published.
fn serving(host: &mut Scripted) {
    host.script.confirm = Some(DAEMON);
    host.script.daemon_pids.insert(DAEMON);
    host.script.running.insert(
        (SERVICE_UNIT, "Service", "MainPID"),
        typed("u", json!(DAEMON)),
    );
}

fn switch(
    host: Scripted,
    target: Backend,
    acknowledged: bool,
) -> (Result<Selection, ActivationError>, Systemd<Scripted>) {
    let mut adapter = Systemd::new(host, target);
    (adapter.change(acknowledged), adapter)
}

fn starts(host: &Scripted) -> usize {
    host.log
        .iter()
        .filter(|line| line.starts_with("run:Systemctl --system start "))
        .count()
}

#[test]
fn a_litert_switch_runs_in_the_admitted_order() {
    let mut host = Scripted::running();
    serving(&mut host);
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    let selected = outcome.expect("the switch is confirmed");
    assert_eq!(selected.backend, Backend::LiteRt);
    assert_ne!(selected.generation, [0; 16], "a fresh, nonzero generation");
    let host = &adapter.host;
    let report = adapter.report();
    assert_eq!(host.published, [Some(selected)]);
    assert_eq!(
        (report.were_active, report.started, report.masked),
        (Some(true), true, [false; 2])
    );
    assert_eq!(
        report.settled,
        Some(["active".to_owned(), "active".to_owned()])
    );
    assert_eq!(report.package_locks, Some(2));

    // The order, each pair in turn.
    for (first, later) in [
        // The lease before the selector read, and the package locks before
        // the preflight.
        ("lease:Writer", "selection"),
        ("selection", "package-locks"),
        ("package-locks", "check"),
        ("check", "run:Systemctl --system stop irlumed.socket"),
        // The socket, then the service; the proof of the stop; then the fence.
        ("stop irlumed.socket", "stop irlumed.service"),
        ("stop irlumed.service", "bound:/run/irlume.sock"),
        ("bound:/run/irlume.sock", "lease:EngineExclusive"),
        // Admission again, then the commit, then the start.
        ("lease:EngineExclusive", "publish:litert"),
        ("publish:litert", "reset-failed irlumed.socket"),
        ("reset-failed irlumed.socket", "start irlumed.socket"),
        ("reset-failed irlumed.service", "start irlumed.service"),
        ("start irlumed.socket", "start irlumed.service"),
        ("start irlumed.service", "status"),
        ("executable:4242", "package-locks-released"),
    ] {
        assert!(
            host.before(first, later),
            "{first} before {later}: {:?}",
            host.log
        );
    }
    // The fence is released before the start: the last admission before the
    // start follows the commit.
    let publication = host
        .log
        .iter()
        .position(|line| line == "publish:litert")
        .unwrap();
    assert!(host.log[publication + 1..]
        .iter()
        .take_while(|line| !line.contains("start irlumed.socket"))
        .any(|line| line == "installed"));
    // One commit, one preflight, no removal.
    assert_eq!(
        host.log
            .iter()
            .filter(|line| line.starts_with("publish:"))
            .count(),
        1
    );
    assert_eq!(
        host.log
            .iter()
            .filter(|line| line.as_str() == "check")
            .count(),
        1
    );
    assert!(!host.asked("remove"), "{:?}", host.log);
    // A failed state is cleared on the two units only.
    let cleared: std::collections::BTreeSet<&str> = host
        .log
        .iter()
        .filter_map(|line| line.strip_prefix("run:Systemctl --system reset-failed "))
        .collect();
    assert_eq!(
        cleared,
        ["irlumed.service", "irlumed.socket"].into_iter().collect()
    );
    // The checker got the eight stock assignments as the unit gave them and
    // a path, and nothing else.
    let mut expected: Vec<(std::ffi::OsString, std::ffi::OsString)> = DEBIAN_12
        .stock_exec_env()
        .iter()
        .map(|(key, value)| (key.into(), value.into()))
        .collect();
    expected.push(("PATH".into(), STOCK_PATH.into()));
    assert_eq!(host.checker_environment, expected);
    // Every call went through one of the four tools: nothing else ran, and
    // the authentication socket was never connected to. `dpkg-query` is a
    // deliberate addition for Debian 12 (PR 3, Task 13): LightDM's private
    // view is admitted only when the packaged drop-in and the packaged
    // `pam_irlume_view.so` match their package's `md5sums` record, which
    // `dpkg-query -S` and `--control-show <package> md5sums` read.
    let runs: Vec<&String> = host
        .log
        .iter()
        .filter(|line| line.starts_with("run:"))
        .collect();
    let prefixes = [
        "run:Busctl --system --auto-start=no --json=short ",
        "run:Systemctl --system ",
    ];
    let exact = [
        "run:Dpkg --print-architecture",
        "run:DpkgQuery -S /usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf",
        "run:DpkgQuery -S /usr/lib/x86_64-linux-gnu/security/pam_irlume_view.so",
        "run:DpkgQuery --control-show irlume md5sums",
    ];
    assert!(
        runs.iter().all(|line| {
            prefixes.iter().any(|prefix| line.starts_with(prefix)) || exact.contains(&line.as_str())
        }),
        "{runs:?}"
    );
    assert!(
        runs.iter().any(|line| line.starts_with("run:DpkgQuery ")),
        "the private view's package records are read: {runs:?}"
    );
}

/// The Arch capture in the capable layout switches to LiteRT in the order
/// the Debian switch keeps, under pacman's one lock in the directory the
/// capture's `DBPath` names, with the Arch stock environment.
#[test]
fn an_arch_switch_holds_the_pacman_lock_and_runs_in_the_admitted_order() {
    let mut host = Scripted::on(ARCH_262, &ARCH);
    arch_capable(&mut host);
    serving(&mut host);
    let db_dir = host.fixture["package_db_dir"]
        .as_str()
        .expect("the captured DBPath")
        .to_owned();
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    let selected =
        outcome.unwrap_or_else(|error| panic!("{error:?}: {:?}", adapter.report().refusal));
    assert_eq!(selected.backend, Backend::LiteRt);
    let host = &adapter.host;
    let report = adapter.report();
    assert_eq!(host.published, [Some(selected)]);
    assert_eq!(report.package_locks, Some(1));
    assert_eq!(report.admitted.as_ref().unwrap().row, "arch-plasmalogin");
    let lock = format!("package-locks:pacman:{db_dir}");
    for (first, later) in [
        ("lease:Writer", "selection"),
        ("selection", lock.as_str()),
        (lock.as_str(), "check"),
        ("check", "run:Systemctl --system stop irlumed.socket"),
        ("stop irlumed.socket", "stop irlumed.service"),
        ("stop irlumed.service", "bound:/run/irlume.sock"),
        ("bound:/run/irlume.sock", "lease:EngineExclusive"),
        ("lease:EngineExclusive", "publish:litert"),
        ("publish:litert", "reset-failed irlumed.socket"),
        ("reset-failed irlumed.socket", "start irlumed.socket"),
        ("reset-failed irlumed.service", "start irlumed.service"),
        ("start irlumed.socket", "start irlumed.service"),
        ("start irlumed.service", "status"),
        ("executable:4242", "package-locks-released"),
    ] {
        assert!(
            host.before(first, later),
            "{first} before {later}: {:?}",
            host.log
        );
    }
    assert!(
        !host.log.iter().any(|line| line == "package-locks"),
        "dpkg's locks are not taken on Arch: {:?}",
        host.log
    );
    let mut expected: Vec<(std::ffi::OsString, std::ffi::OsString)> = ARCH
        .stock_exec_env()
        .iter()
        .map(|(key, value)| (key.into(), value.into()))
        .collect();
    expected.push(("PATH".into(), STOCK_PATH.into()));
    assert_eq!(host.checker_environment, expected);
    let foreign: Vec<&String> = host
        .log
        .iter()
        .filter(|line| line.starts_with("run:"))
        .filter(|line| {
            ![
                "run:Busctl --system --auto-start=no --json=short ",
                "run:Systemctl --system ",
            ]
            .iter()
            .any(|prefix| line.starts_with(prefix))
                && !["run:PacmanConf Architecture", "run:PacmanConf DBPath"]
                    .contains(&line.as_str())
        })
        .collect();
    assert!(foreign.is_empty(), "{foreign:?}");
}

#[test]
fn root_and_the_acknowledgement_come_before_anything_is_asked() {
    let mut host = Scripted::running();
    host.script.root = false;
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    assert!(matches!(outcome, Err(ActivationError::Unauthorized)));
    assert!(adapter.host.log.is_empty(), "{:?}", adapter.host.log);

    let host = Scripted::running();
    let (outcome, adapter) = switch(host, Backend::Hybrid, false);
    assert!(matches!(
        outcome,
        Err(ActivationError::AcknowledgementRequired)
    ));
    assert!(adapter.host.log.is_empty(), "{:?}", adapter.host.log);
}

#[test]
fn units_unpaired_during_preflight_are_not_stopped_or_switched() {
    let mut host = Scripted::running();
    serving(&mut host);
    host.script.checker_unpairs_units = true;
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    assert!(
        matches!(
            outcome,
            Err(ActivationError::Quiescence(QuiesceReason::StateChanged))
        ),
        "{outcome:?}"
    );
    assert!(adapter
        .report()
        .refusal
        .as_ref()
        .is_some_and(|(_, detail)| detail.contains("unpaired units")));
    assert!(adapter.host.asked("check"));
    assert!(!adapter.host.asked("run:Systemctl"));
    assert!(adapter.host.published.is_empty());
}

#[test]
fn checker_completion_is_not_authority_to_stop_if_jobs_or_image_changed() {
    for busy in [true, false] {
        let mut host = Scripted::running();
        serving(&mut host);
        host.script.manager_busy_after_checker = busy;
        host.script.checker_replaces_daemon = !busy;
        let (outcome, adapter) = switch(host, Backend::LiteRt, true);
        assert!(
            matches!(
                outcome,
                Err(ActivationError::Quiescence(QuiesceReason::StateChanged))
            ),
            "{outcome:?}"
        );
        assert!(adapter.host.asked("check"));
        assert!(!adapter.host.asked("run:Systemctl"), "{outcome:?}");
        assert!(adapter.host.published.is_empty());
        let (property, _) = adapter.report().refusal.as_ref().unwrap();
        assert_eq!(
            property,
            if busy {
                "Manager.NJobs"
            } else {
                "/usr/bin/irlumed"
            }
        );
    }
}

#[test]
fn a_busy_manager_after_stop_gets_a_bounded_resume_window() {
    for settles in [true, false] {
        let mut host = Scripted::running();
        serving(&mut host);
        let delay = Duration::from_millis(750);
        host.script.manager_settles_after = settles.then_some(delay);
        host.script.manager_stays_busy = !settles;
        let (outcome, adapter) = switch(host, Backend::LiteRt, true);
        if settles {
            assert!(
                matches!(
                    outcome,
                    Err(ActivationError::Recheck(RecheckReason::ManagerBusy))
                ),
                "{outcome:?}"
            );
            assert_eq!(starts(&adapter.host), 2);
            assert!(adapter.host.paused >= delay);
        } else {
            assert!(
                matches!(
                    outcome,
                    Err(ActivationError::ResumeFailed {
                        reason: ResumeReason::Recheck(RecheckReason::ManagerBusy),
                        units: UnitsAfterFailedResume::Stopped,
                        ..
                    })
                ),
                "{outcome:?}"
            );
            assert_eq!(starts(&adapter.host), 0);
            assert!(adapter.host.paused >= delay && adapter.host.paused <= Duration::from_secs(30));
            assert_eq!(
                adapter.report().settled,
                Some(["inactive".to_owned(), "inactive".to_owned()])
            );
        }
        assert!(adapter.host.published.is_empty());
        assert!(matches!(adapter.host.record, Ok(record) if record == Selection::default()));
    }
}

#[test]
fn lost_lightdm_mount_evidence_aborts_new_selection_and_resumes_previous_daemon() {
    let mut host = Scripted::running();
    serving(&mut host);
    host.observe_running_lightdm();
    host.script.lightdm_mounts_lost_when_stopped = true;
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    assert!(
        matches!(outcome, Err(ActivationError::Recheck(_))),
        "{outcome:?}"
    );
    assert!(adapter.host.published.is_empty());
    assert!(adapter
        .host
        .asked("run:Systemctl --system start irlumed.service"));
    assert!(matches!(adapter.host.record, Ok(record) if record == Selection::default()));
}

/// The proof of the running LightDM's services is re-read with the rest of
/// admission after the stop; once it is gone the new selection is not
/// published and the previous daemon is started again.
#[test]
fn lost_proof_of_lightdm_s_services_aborts_new_selection_and_resumes_previous_daemon() {
    let mut host = Scripted::running();
    serving(&mut host);
    host.observe_running_lightdm();
    host.script.lightdm_mounts = (0..8).map(|_| Ok(vec![((1, 2), 3)])).collect();
    host.script.loaded_services_lost_when_stopped = true;
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    assert!(
        matches!(outcome, Err(ActivationError::Recheck(_))),
        "{outcome:?}"
    );
    assert_eq!(
        adapter.report().refusal.as_ref().unwrap().0,
        "/run/irlume-lightdm-managed/lightdm-pam-services.json"
    );
    assert!(adapter.host.published.is_empty());
    assert!(matches!(adapter.host.record, Ok(record) if record == Selection::default()));
    assert_eq!(adapter.host.started_units(), [SOCKET_UNIT, SERVICE_UNIT]);
    assert_eq!(
        adapter.report().settled,
        Some(["active".to_owned(), "active".to_owned()])
    );
}

#[test]
fn lost_litert_admission_after_stop_resumes_hybrid_without_publishing() {
    let mut missing_view = Scripted::running();
    missing_view.observe_running_lightdm();
    missing_view.script.lightdm_mounts = (0..8).map(|_| Ok(vec![((1, 2), 3)])).collect();
    missing_view.script.pam_view_lost_when_stopped = true;
    let mut missing_pam = Scripted::on(ARCH_262, &ARCH);
    arch_capable(&mut missing_pam);
    missing_pam
        .script
        .pam_when_stopped
        .insert("plasmalogin", Ok(Wiring::Absent));
    let mut missing_library = Scripted::running();
    missing_library.script.library_lost_when_stopped = true;
    for (mut host, property) in [
        (missing_view, "/run/irlume-lightdm/pam.d/lightdm"),
        (missing_pam, "/etc/pam.d/plasmalogin"),
        (missing_library, "symbol floor"),
    ] {
        serving(&mut host);
        let (outcome, adapter) = switch(host, Backend::LiteRt, true);
        assert!(
            matches!(outcome, Err(ActivationError::Recheck(_))),
            "{property}: {outcome:?}"
        );
        assert_eq!(adapter.report().refusal.as_ref().unwrap().0, property);
        assert!(adapter.host.published.is_empty(), "{property}");
        assert!(matches!(adapter.host.record, Ok(record) if record == Selection::default()));
        assert_eq!(adapter.host.started_units(), [SOCKET_UNIT, SERVICE_UNIT]);
        assert_eq!(
            adapter.report().settled,
            Some(["active".to_owned(), "active".to_owned()])
        );
    }
}

#[test]
fn a_failed_recheck_before_the_commit_publishes_nothing_and_resumes() {
    let new_drop_in = || {
        typed(
            "as",
            json!([
                "/usr/lib/systemd/system/irlumed.service.d/10-ort.conf",
                "/etc/systemd/system/irlumed.service.d/50-later.conf"
            ]),
        )
    };
    let cases: Vec<OutcomeCase<'_, RecheckReason>> = vec![
        (
            "a drop-in appeared",
            Box::new(|host: &mut Scripted| {
                host.script
                    .local_drop_ins
                    .insert("/etc/systemd/system/irlumed.service.d/50-later.conf");
                host.script
                    .stopped
                    .insert((SERVICE_UNIT, "Unit", "DropInPaths"), new_drop_in());
            }),
            RecheckReason::UnitsChanged,
        ),
        (
            "the daemon identity could not be verified",
            Box::new(|host: &mut Scripted| {
                host.installed_fails_at = Some(4);
            }),
            RecheckReason::IdentityUnverified,
        ),
        (
            "the manager grew busy",
            Box::new(|host: &mut Scripted| {
                host.script.manager_busy_when_stopped = true;
            }),
            RecheckReason::ManagerBusy,
        ),
    ];
    for (name, prepare, reason) in cases {
        let mut host = Scripted::running();
        serving(&mut host);
        prepare(&mut host);
        let (outcome, adapter) = switch(host, Backend::LiteRt, true);
        assert!(
            matches!(outcome, Err(ActivationError::Recheck(found)) if found == reason),
            "{name}"
        );
        let host = &adapter.host;
        assert!(
            host.published.is_empty(),
            "{name}: nothing is published after a failed recheck"
        );
        assert!(!host.asked("publish"), "{name}");
        // The prior selection runs again: the stop was made, so the units are
        // started, and nothing was cleared for a new daemon to confirm.
        assert!(
            host.asked("run:Systemctl --system start irlumed.service"),
            "{name}: {:?}",
            host.log
        );
        assert!(
            matches!(host.record, Ok(record) if record == Selection::default()),
            "{name}"
        );
        assert!(!host.asked("status"), "{name}: a resume observes nothing");
        assert!(host.asked("package-locks-released"), "{name}");
    }
}

/// A shared PAM stack that changes between the admission and the recheck
/// is named as the PAM stack, not as the loaded units or the package.
#[test]
fn a_pam_stack_change_before_the_commit_is_named_as_pam() {
    let mut host = Scripted::on(ARCH_262, &ARCH);
    arch_capable(&mut host);
    serving(&mut host);
    host.script.pam_when_stopped.insert(
        "plasmalogin",
        Ok(Wiring::Recipe {
            digest: "e".repeat(64),
        }),
    );
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    assert!(
        matches!(
            outcome,
            Err(ActivationError::Recheck(RecheckReason::UnitsChanged))
        ),
        "{outcome:?}"
    );
    let (property, detail) = adapter.report().refusal.clone().expect("named");
    assert_eq!(property, "/etc/pam.d/plasmalogin");
    assert!(detail.contains("PAM stack"), "{detail}");
    assert!(!detail.contains("loaded units"), "{detail}");
    assert!(adapter.host.published.is_empty());
}

#[test]
fn a_visible_but_unsynced_selection_starts_nothing() {
    let mut host = Scripted::running();
    serving(&mut host);
    host.write = Ok(AtomicWrite::VisibleNotDurable(io::Error::other(
        "directory sync failed",
    )));
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    let selected = match outcome {
        Err(ActivationError::VisibleNotDurable {
            observed: Ok(selected),
            ..
        }) => selected,
        other => panic!("{other:?}"),
    };
    let host = &adapter.host;
    assert_eq!(host.published, [Some(selected)]);
    assert_eq!(starts(host), 0, "{:?}", host.log);
    assert!(!host.asked("reset-failed"));
    // Read back under both guards, and nothing resumed or retried.
    assert_eq!(
        host.log
            .iter()
            .filter(|line| line.as_str() == "selection")
            .count(),
        2
    );
    let readback = host
        .log
        .iter()
        .rposition(|line| line == "selection")
        .unwrap();
    assert!(host.log[readback + 1..]
        .iter()
        .any(|line| line == "package-locks-released"));
    assert!(adapter.report().refusal.is_none(), "{:?}", adapter.report());
}

#[test]
fn a_refused_fence_resumes_the_prior_selection() {
    let mut host = Scripted::running();
    serving(&mut host);
    host.contended.insert("EngineExclusive");
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    assert!(matches!(outcome, Err(ActivationError::EngineFence(_))));
    let host = &adapter.host;
    assert!(host.asked("run:Systemctl --system stop irlumed.service"));
    assert!(host.published.is_empty());
    assert!(host.before(
        "lease:EngineExclusive",
        "run:Systemctl --system reset-failed irlumed.socket"
    ));
    assert!(host.before(
        "run:Systemctl --system start irlumed.socket",
        "run:Systemctl --system start irlumed.service"
    ));
    assert_eq!(
        adapter.report().settled,
        Some(["active".to_owned(), "active".to_owned()])
    );

    // A resume that fails is its own outcome, and says what is true of each unit.
    let mut host = Scripted::running();
    serving(&mut host);
    host.contended.insert("EngineExclusive");
    host.script.start_refused.insert(SERVICE_UNIT);
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    assert!(
        matches!(
            &outcome,
            Err(ActivationError::ResumeFailed { refused, reason: ResumeReason::StartFailed, units: UnitsAfterFailedResume::Unproven })
                if matches!(**refused, ActivationError::EngineFence(_))
        ),
        "{outcome:?}"
    );
    assert_eq!(
        adapter.report().settled,
        Some(["active".to_owned(), "inactive".to_owned()])
    );
    assert!(
        adapter
            .report()
            .refusal
            .as_ref()
            .is_some_and(|(_, detail)| detail.contains("systemctl start irlumed.service failed")),
        "{:?}",
        adapter.report()
    );
}

#[test]
fn units_that_were_stopped_are_not_started() {
    for target in [Backend::LiteRt, Backend::Hybrid] {
        let mut host = Scripted::at(Phase::Stopped);
        if target == Backend::Hybrid {
            host.record = Err(SelectionError::Invalid);
        }
        let (outcome, adapter) = switch(host, target, true);
        // Nothing confirmed a daemon, because none was started: the reply
        // says the selection is saved and the units are stopped.
        assert!(
            matches!(outcome, Err(ActivationError::Pending { selection, reason: PendingReason::NotConfirmed }) if selection.backend == target),
            "{target:?}: {outcome:?}"
        );
        let report = adapter.report();
        assert_eq!((report.were_active, report.started), (Some(false), false));
        assert_eq!(
            report.settled,
            Some(["inactive".to_owned(), "inactive".to_owned()])
        );
        let host = &adapter.host;
        assert_eq!(starts(host), 0, "{:?}", host.log);
        assert!(!host.asked("reset-failed"), "{:?}", host.log);
        assert!(!host.asked("status"));
        assert_eq!(host.published.len(), 1);
    }
}

/// A host that will run the transaction for `target`: Hybrid recovery
/// needs a record to remove.
fn for_target(mut host: Scripted, target: Backend) -> Scripted {
    if target == Backend::Hybrid {
        host.record = Err(SelectionError::Invalid);
    }
    host
}

/// The socket goes first so that a sign-in during a switch has its connection
/// refused at once instead of queued for a service that is stopping. The
/// LiteRT switch's stop order is pinned by
/// `a_litert_switch_runs_in_the_admitted_order`; this pins the Hybrid restore.
#[test]
fn the_socket_stops_before_the_service_on_the_hybrid_restore() {
    let host = for_target(Scripted::running(), Backend::Hybrid);
    let (_, adapter) = switch(host, Backend::Hybrid, true);
    let host = &adapter.host;
    assert!(
        host.before("stop irlumed.socket", "stop irlumed.service"),
        "{:?}",
        host.log
    );
    assert!(
        host.before("stop irlumed.service", "bound:/run/irlume.sock"),
        "{:?}",
        host.log
    );
}

#[test]
fn a_refused_socket_stop_never_stops_the_service() {
    for target in [Backend::LiteRt, Backend::Hybrid] {
        let mut host = for_target(Scripted::running(), target);
        serving(&mut host);
        host.script.stop_refused.insert(SOCKET_UNIT);
        let (outcome, adapter) = switch(host, target, true);
        assert!(
            matches!(
                outcome,
                Err(ActivationError::Quiescence(QuiesceReason::StopFailed))
            ),
            "{target:?}: {outcome:?}"
        );
        let host = &adapter.host;
        // The same line shape for the unit that was asked, so the absence
        // below is not vacuous.
        assert!(
            host.log
                .iter()
                .any(|line| line == "run:Systemctl --system stop irlumed.socket"),
            "{target:?}: {:?}",
            host.log
        );
        assert!(
            !host
                .log
                .iter()
                .any(|line| line == "run:Systemctl --system stop irlumed.service"),
            "{target:?}: {:?}",
            host.log
        );
    }
}

#[test]
fn manual_stop_names_the_socket_first() {
    assert_eq!(
        MANUAL_STOP,
        [
            "systemctl stop irlumed.socket",
            "systemctl stop irlumed.service"
        ]
    );
}

#[test]
fn a_malformed_writer_lock_refuses_before_anything_is_read_or_stopped() {
    for target in [Backend::LiteRt, Backend::Hybrid] {
        let mut host = for_target(Scripted::running(), target);
        serving(&mut host);
        host.script.malformed.insert(Lock::Writer);
        let (outcome, adapter) = switch(host, target, true);
        assert!(
            matches!(
                &outcome,
                Err(ActivationError::Writer(SelectionError::MalformedLockFile { path }))
                    if path == std::path::Path::new("/etc/irlume/inference-backend-writer.lock")
            ),
            "{target:?}: {outcome:?}"
        );
        let host = &adapter.host;
        assert!(!host.asked("selection"), "{target:?}: {:?}", host.log);
        assert!(!host.asked("run:Systemctl"), "{target:?}: {:?}", host.log);
        assert!(host.published.is_empty(), "{target:?}");
        assert!(!host.asked("lease:Engine"), "{target:?}");
    }
}

#[test]
fn a_malformed_engine_lock_refuses_the_fence_and_resumes_the_prior_state() {
    // ADR-0043 6.5 takes the exclusive engine lease after the stop, so the
    // refusal comes after it and the prior state is resumed.
    for target in [Backend::LiteRt, Backend::Hybrid] {
        let mut host = for_target(Scripted::running(), target);
        serving(&mut host);
        host.script.malformed.insert(Lock::Engine);
        let (outcome, adapter) = switch(host, target, true);
        assert!(
            matches!(
                &outcome,
                Err(ActivationError::EngineFence(SelectionError::MalformedLockFile { path }))
                    if path == std::path::Path::new(irlume_common::backend::ENGINE_LOCK_PATH)
            ),
            "{target:?}: {outcome:?}"
        );
        let host = &adapter.host;
        assert!(host.published.is_empty(), "{target:?}");
        assert!(
            !host.asked("publish") && !host.asked("remove"),
            "{target:?}"
        );
        assert!(host.before(
            "run:Systemctl --system stop irlumed.service",
            "lease:EngineExclusive"
        ));
        assert_eq!(
            host.started_units(),
            [SOCKET_UNIT, SERVICE_UNIT],
            "{target:?}: the prior state is resumed"
        );
    }
}

#[test]
fn a_listening_socket_with_an_idle_service_resumes_only_the_socket_after_a_refusal() {
    let mut host = for_target(Scripted::listening(), Backend::Hybrid);
    host.contended.insert("EngineExclusive");
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(
        matches!(outcome, Err(ActivationError::EngineFence(_))),
        "{outcome:?}"
    );
    let host = &adapter.host;
    assert!(host.asked("run:Systemctl --system stop irlumed.socket"));
    assert!(host.published.is_empty());
    assert_eq!(host.started_units(), [SOCKET_UNIT], "{:?}", host.log);
    assert_eq!(
        adapter.report().settled,
        Some(["active".to_owned(), "inactive".to_owned()])
    );
}

#[test]
fn a_listening_socket_with_an_idle_service_is_saved_with_only_the_socket_started() {
    let mut host = for_target(Scripted::listening(), Backend::Hybrid);
    serving(&mut host);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    // The service is left to socket activation: nothing was there to
    // confirm, so the selection is saved and not confirmed active.
    assert!(
        matches!(outcome, Err(ActivationError::Pending { selection, reason: PendingReason::NotConfirmed }) if selection == Selection::default()),
        "{outcome:?}"
    );
    let host = &adapter.host;
    assert_eq!(host.published, [None]);
    assert_eq!(host.started_units(), [SOCKET_UNIT], "{:?}", host.log);
    assert!(!host.asked("status"), "{:?}", host.log);
    let report = adapter.report();
    assert_eq!((report.were_active, report.started), (Some(true), true));
    // The service was kept as it was, which the reply reads.
    assert!(report.kept_stopped);
    assert!(!report.stopped);
    assert_eq!(
        report.settled,
        Some(["active".to_owned(), "inactive".to_owned()])
    );
}

#[test]
fn a_service_up_without_its_socket_is_started_alone_and_pulls_the_socket_in() {
    for refused in [true, false] {
        let mut host = for_target(Scripted::service_only(), Backend::Hybrid);
        serving(&mut host);
        if refused {
            host.contended.insert("EngineExclusive");
        }
        let (outcome, adapter) = switch(host, Backend::Hybrid, true);
        assert_eq!(outcome.is_ok(), !refused, "refused {refused}: {outcome:?}");
        assert_eq!(
            adapter.host.started_units(),
            [SERVICE_UNIT],
            "refused {refused}"
        );
        assert_eq!(
            adapter.report().settled,
            Some(["active".to_owned(), "active".to_owned()]),
            "refused {refused}"
        );
    }
}

#[test]
fn units_that_were_both_active_are_both_started_after_a_refusal_and_after_publication() {
    for target in [Backend::LiteRt, Backend::Hybrid] {
        for refused in [true, false] {
            let mut host = for_target(Scripted::running(), target);
            serving(&mut host);
            if refused {
                host.contended.insert("EngineExclusive");
            }
            let (outcome, adapter) = switch(host, target, true);
            let name = format!("{target:?}, refused {refused}");
            assert_eq!(outcome.is_ok(), !refused, "{name}: {outcome:?}");
            assert_eq!(
                adapter.host.started_units(),
                [SOCKET_UNIT, SERVICE_UNIT],
                "{name}: {:?}",
                adapter.host.log
            );
        }
    }
}

#[test]
fn units_that_were_both_stopped_are_not_started_after_a_refusal_or_after_publication() {
    for target in [Backend::LiteRt, Backend::Hybrid] {
        for refused in [true, false] {
            let mut host = for_target(Scripted::at(Phase::Stopped), target);
            if refused {
                host.contended.insert("EngineExclusive");
            }
            let (outcome, adapter) = switch(host, target, true);
            let name = format!("{target:?}, refused {refused}");
            assert!(outcome.is_err(), "{name}: nothing confirms a stopped pair");
            assert!(
                adapter.host.started_units().is_empty(),
                "{name}: {:?}",
                adapter.host.log
            );
        }
    }
}

#[test]
fn a_service_that_was_active_and_fails_to_start_after_publication_is_never_confirmed() {
    for target in [Backend::LiteRt, Backend::Hybrid] {
        let mut host = for_target(Scripted::running(), target);
        serving(&mut host);
        host.script.start_refused.insert(SERVICE_UNIT);
        let (outcome, adapter) = switch(host, target, true);
        assert!(
            matches!(
                outcome,
                Err(ActivationError::Pending {
                    reason: PendingReason::StartupFailed,
                    ..
                })
            ),
            "{target:?}: {outcome:?}"
        );
        let host = &adapter.host;
        assert_eq!(host.published.len(), 1, "{target:?}");
        assert_eq!(host.started_units(), [SOCKET_UNIT, SERVICE_UNIT]);
        assert!(!host.asked("status"), "{target:?}: nothing was confirmed");
        assert!(
            adapter.report().refusal.as_ref().is_some_and(
                |(_, detail)| detail.contains("systemctl start irlumed.service failed")
            ),
            "{target:?}: {:?}",
            adapter.report()
        );
    }
}

#[test]
fn nothing_is_removed_while_the_stop_is_unproven() {
    // The service does not stop.
    let mut host = Scripted::running();
    host.record = Err(SelectionError::Invalid);
    host.script.stop_ignored.insert(SERVICE_UNIT);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(matches!(
        outcome,
        Err(ActivationError::Quiescence(QuiesceReason::StillRunning))
    ));
    let host = &adapter.host;
    assert!(!host.asked("remove"), "{:?}", host.log);
    assert!(matches!(host.record, Err(SelectionError::Invalid)));
    assert_eq!(
        starts(host),
        2,
        "the prior state is resumed: {:?}",
        host.log
    );
    let (_, detail) = adapter.report().refusal.clone().unwrap();
    assert!(
        detail.contains("irlumed.service is active running"),
        "{detail}"
    );

    // Something is still bound to the authentication socket.
    let mut host = Scripted::running();
    host.record = Err(SelectionError::Invalid);
    host.script.bound_after_stop = Some(true);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(matches!(
        outcome,
        Err(ActivationError::Quiescence(QuiesceReason::StillRunning))
    ));
    assert!(!adapter.host.asked("remove"));
    let (_, detail) = adapter.report().refusal.clone().unwrap();
    assert!(
        detail.contains("something is bound to /run/irlume.sock"),
        "{detail}"
    );

    // The manager cannot stop: the two manual commands are named.
    for unit in [SOCKET_UNIT, SERVICE_UNIT] {
        let mut host = Scripted::running();
        host.record = Err(SelectionError::Invalid);
        host.script.stop_refused.insert(unit);
        let (outcome, adapter) = switch(host, Backend::Hybrid, true);
        assert!(matches!(
            outcome,
            Err(ActivationError::Quiescence(QuiesceReason::StopFailed))
        ));
        assert!(!adapter.host.asked("remove"));
        let (property, detail) = adapter.report().refusal.clone().unwrap();
        assert_eq!(property, format!("systemctl stop {unit}"));
        for command in MANUAL_STOP {
            assert!(detail.contains(command), "{detail}");
        }
    }

    // The state cannot be read: nothing is stopped and nothing removed.
    let mut host = Scripted::running();
    host.record = Err(SelectionError::Invalid);
    host.script
        .missing
        .insert((SERVICE_UNIT, "Unit", "ActiveState"));
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(matches!(
        outcome,
        Err(ActivationError::Quiescence(QuiesceReason::Unverifiable))
    ));
    assert!(!adapter.host.asked("remove"));
    assert_eq!(
        adapter
            .host
            .log
            .iter()
            .filter(|line| line.contains("stop "))
            .count(),
        0,
        "{:?}",
        adapter.host.log
    );
}

#[test]
fn a_restore_on_an_absent_record_touches_no_unit() {
    let mut host = Scripted::running();
    host.package_locks = Some(Err(irlume_common::backend::PackageLockError::Busy {
        path: "/var/lib/dpkg/lock-frontend".into(),
    }));
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert_eq!(outcome.unwrap(), Selection::default());
    let host = &adapter.host;
    assert!(!host.asked("run:Systemctl"), "{:?}", host.log);
    assert!(!host.asked("remove"));
    assert!(!host.asked("lease:EngineExclusive"));
    assert!(!host.asked("status"));
    assert!(!host.asked("package-locks"));
    assert_eq!(
        host.log
            .iter()
            .filter(|line| line.as_str() == "selection")
            .count(),
        1
    );
}

#[test]
fn recovery_never_removes_an_untrusted_selector() {
    let mut host = Scripted::running();
    host.record = Err(SelectionError::Untrusted);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(matches!(
        outcome,
        Err(ActivationError::ReadSelection(SelectionError::Untrusted))
    ));
    assert!(!adapter.host.asked("package-locks"));
    assert!(!adapter.host.asked("run:Systemctl"));
    assert!(adapter.host.published.is_empty());
}

#[test]
fn a_restore_removes_an_invalid_or_a_litert_record_and_observes_the_default() {
    let litert = Selection {
        backend: Backend::LiteRt,
        generation: [9; 16],
    };
    // The repair: an invalid record, with the LiteRT daemon unable to start
    // (failed, at its start limit) and nothing answering the status socket
    // until the default daemon is up.
    for record in [Err(SelectionError::Invalid), Ok(litert)] {
        let mut host = Scripted::running();
        host.record = record;
        host.script.failed_units.insert(SERVICE_UNIT);
        serving(&mut host);
        let (outcome, adapter) = switch(host, Backend::Hybrid, true);
        assert_eq!(outcome.unwrap(), Selection::default());
        let host = &adapter.host;
        assert_eq!(
            host.published,
            [None],
            "the record is removed, not replaced"
        );
        assert!(matches!(host.record, Ok(record) if record == Selection::default()));
        assert!(host.before("lease:Writer", "remove"));
        assert!(host.before("selection", "package-locks"));
        assert!(host.before(
            "package-locks",
            "run:Systemctl --system stop irlumed.socket"
        ));
        assert!(host.before(
            "run:Systemctl --system stop irlumed.service",
            "lease:EngineExclusive"
        ));
        assert!(host.before("lease:EngineExclusive", "remove"));
        assert!(host.before("reset-failed irlumed.service", "remove"));
        assert!(host.before("remove", "run:Systemctl --system start irlumed.socket"));
        assert!(host.before("run:Systemctl --system start irlumed.service", "status"));
        assert!(!host.asked("check"), "a restore needs no LiteRT payload");
        assert_eq!(
            host.log
                .iter()
                .filter(|line| line.starts_with("publish:"))
                .count(),
            0
        );
    }
}

#[test]
fn without_a_receipt_restoration_does_not_infer_readiness_from_main_pid() {
    let mut host = Scripted::running();
    serving(&mut host);
    host.script.no_receipt = true;
    host.script.confirm = None;
    host.record = Err(SelectionError::Invalid);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(
        matches!(
            outcome,
            Err(ActivationError::Pending { selection, reason: PendingReason::NotConfirmed })
                if selection == Selection::default()
        ),
        "{outcome:?}"
    );
    assert_eq!(adapter.host.published, [None]);
    assert!(adapter.host.asked("start irlumed.service"));
    assert!(adapter.host.asked("status"));
    assert!(!adapter.host.asked("check"));
}

#[test]
fn a_recovery_identity_is_never_authority_to_run_the_checker() {
    use irlume_common::backend_activation::{ActivationOps as _, PreflightReason};
    let mut host = Scripted::running();
    host.script.no_receipt = true;
    let mut adapter = Systemd::new(host, Backend::Hybrid);
    adapter.prepare().unwrap();
    assert!(adapter.host.asked("stock-daemon"));
    assert_eq!(
        adapter.check_litert_payload(),
        Err(PreflightReason::Unavailable)
    );
    assert!(!adapter.host.asked("check"));
}

#[test]
fn preflight_cannot_run_a_checker_after_readmission_fails() {
    use irlume_common::backend_activation::{ActivationOps as _, PreflightReason};
    let mut host = Scripted::running();
    host.installed_fails_at = Some(2);
    let mut adapter = Systemd::new(host, Backend::LiteRt);
    adapter.supported_platform().unwrap();
    assert_eq!(adapter.prepare(), Err(PlatformReason::Unverified));
    assert_eq!(
        adapter.check_litert_payload(),
        Err(PreflightReason::Unavailable)
    );
    assert!(!adapter.host.asked("check"));
}

#[test]
fn an_invalid_receipt_cannot_block_removal_or_authorize_restart() {
    let mut host = Scripted::running();
    serving(&mut host);
    host.installed = Some(("receipt", io::ErrorKind::InvalidData));
    host.record = Err(SelectionError::Invalid);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(
        matches!(
            outcome,
            Err(ActivationError::Pending { selection, reason: PendingReason::InstallChanged(RecheckReason::IdentityUnverified) })
                if selection == Selection::default()
        ),
        "{outcome:?}"
    );
    assert_eq!(adapter.host.published, [None]);
    assert_eq!(starts(&adapter.host), 0);
    assert!(!adapter.host.asked("check"));
    assert_eq!(adapter.report().refusal.as_ref().unwrap().0, "receipt");
    assert!(adapter
        .host
        .log
        .iter()
        .skip_while(|line| line.as_str() != "remove")
        .any(|line| line == "bound:/run/irlume.sock"));
}

#[test]
fn verified_hybrid_restart_does_not_require_lightdm_or_a_litert_payload_configuration() {
    let mut host = Scripted::running();
    serving(&mut host);
    host.record = Err(SelectionError::Invalid);
    host.script.unloaded.insert("lightdm.service");
    let mut environment: Vec<_> = DEBIAN_12
        .stock_exec_env()
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    environment.push("IRLUME_IR_ADAPTER=/etc/irlume/ir_adapter.onnx".to_owned());
    host.script.replaced.insert(
        (SERVICE_UNIT, "Service", "Environment"),
        typed("as", json!(environment)),
    );
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert_eq!(outcome.unwrap(), Selection::default());
    assert_eq!(adapter.host.published, [None]);
    assert_eq!(starts(&adapter.host), 2);
    assert!(!adapter.host.asked("check"));

    let mut host = Scripted::running();
    serving(&mut host);
    host.record = Err(SelectionError::Invalid);
    host.script.unloaded.insert("lightdm.service");
    host.script.replaced.insert(
        (SERVICE_UNIT, "Service", "ExecStartPreEx"),
        typed(
            "a(sasasttttuii)",
            json!([["/bin/true", ["/bin/true"], [], 0, 0, 0, 0, 0, 0, 0]]),
        ),
    );
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(
        matches!(outcome, Err(ActivationError::Pending { selection, reason: PendingReason::InstallChanged(RecheckReason::LayoutUnverified) }) if selection == Selection::default())
    );
    assert_eq!(adapter.host.published, [None]);
    assert_eq!(starts(&adapter.host), 0);
    assert_eq!(
        adapter.report().refusal.as_ref().unwrap().0,
        "Service.ExecStartPreEx"
    );
}

#[test]
fn a_hybrid_restart_is_unverified_with_a_condition_an_assert_or_a_reverse_stop_edge() {
    for (unit, property, value) in [
        (
            SERVICE_UNIT,
            "Conditions",
            typed(
                "a(sbbsi)",
                json!([["ConditionPathExists", false, false, "/etc/irlume/skip", 0]]),
            ),
        ),
        (
            SOCKET_UNIT,
            "Asserts",
            typed(
                "a(sbbsi)",
                json!([["AssertPathExists", false, false, "/etc/irlume/skip", 0]]),
            ),
        ),
        (
            SERVICE_UNIT,
            "RequiredBy",
            typed("as", json!(["x.service"])),
        ),
    ] {
        let name = format!("{unit} {property}");
        let mut host = for_target(Scripted::running(), Backend::Hybrid);
        serving(&mut host);
        host.script.replaced.insert((unit, "Unit", property), value);
        let (outcome, adapter) = switch(host, Backend::Hybrid, true);
        // The removal is saved; the restart was not verified, so nothing
        // starts and the units stay stopped.
        assert!(
            matches!(outcome, Err(ActivationError::Pending { selection, reason: PendingReason::InstallChanged(RecheckReason::LayoutUnverified) }) if selection == Selection::default()),
            "{name}: {outcome:?}"
        );
        assert_eq!(adapter.host.published, [None], "{name}");
        assert!(adapter.host.started_units().is_empty(), "{name}");
        assert!(adapter.report().stopped, "{name}");
        assert_eq!(
            adapter.report().refusal.as_ref().unwrap().0,
            format!("Unit.{property}"),
            "{name}"
        );
    }
}

#[test]
fn a_failed_recheck_before_the_start_leaves_the_selection_saved_and_unstarted() {
    let mut host = Scripted::running();
    serving(&mut host);
    host.changed_daemon_at = Some(5);
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    let selected = match outcome {
        Err(ActivationError::Pending {
            selection,
            reason: PendingReason::InstallChanged(RecheckReason::BinaryChanged),
        }) => selection,
        other => panic!("{other:?}"),
    };
    assert_eq!(selected.backend, Backend::LiteRt);
    let host = &adapter.host;
    assert_eq!(host.published, [Some(selected)]);
    assert_eq!(starts(host), 0, "{:?}", host.log);
    assert!(!host.asked("status"));
    assert_eq!(
        adapter.report().settled,
        Some(["inactive".to_owned(), "inactive".to_owned()])
    );
}

#[test]
fn only_the_service_s_own_process_confirming_the_selection_counts() {
    let other = Selection {
        backend: Backend::LiteRt,
        generation: [5; 16],
    };
    let cases: Vec<OutcomeCase<'_, PendingReason>> = vec![
        (
            "a reply from another pid",
            Box::new(|host: &mut Scripted| {
                host.script.confirm = Some(999);
                host.script.daemon_pids.insert(999);
            }),
            PendingReason::NotConfirmed,
        ),
        (
            "the right pid with another generation",
            Box::new(|host: &mut Scripted| {
                host.script.confirm = None;
                host.script
                    .status
                    .push_back(Ok((DAEMON, BackendStatus::ready(other))));
                host.script
                    .status
                    .push_back(Ok((DAEMON, BackendStatus::starting())));
            }),
            PendingReason::NotConfirmed,
        ),
        (
            "the right pid running another image",
            Box::new(|host: &mut Scripted| {
                host.script.daemon_pids.clear();
            }),
            PendingReason::NotConfirmed,
        ),
        (
            "silence",
            Box::new(|host: &mut Scripted| {
                host.script.confirm = None;
            }),
            PendingReason::NotConfirmed,
        ),
    ];
    for (name, prepare, reason) in cases {
        let mut host = Scripted::running();
        serving(&mut host);
        prepare(&mut host);
        let (outcome, adapter) = switch(host, Backend::LiteRt, true);
        match outcome {
            Err(ActivationError::Pending {
                selection,
                reason: found,
            }) => {
                assert_eq!(found, reason, "{name}");
                assert_eq!(selection.backend, Backend::LiteRt);
            }
            other => panic!("{name}: {other:?}"),
        }
        // Not confirmed is never a rollback: the selection stays, nothing is
        // resumed, and the whole window was waited out.
        let host = &adapter.host;
        assert_eq!(host.published.len(), 1, "{name}");
        assert_eq!(host.published[0].unwrap().backend, Backend::LiteRt);
        assert_eq!(starts(host), 2, "{name}");
        assert!(!host.asked("remove"), "{name}");
        assert!(
            host.paused >= super::backend_systemd::OBSERVE_TIMEOUT,
            "{name}: {:?}",
            host.paused
        );
    }
}

#[test]
fn a_daemon_that_fails_to_start_is_reported_at_once() {
    // The start itself is refused.
    let mut host = Scripted::running();
    serving(&mut host);
    host.script.start_refused.insert(SERVICE_UNIT);
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    assert!(matches!(
        outcome,
        Err(ActivationError::Pending {
            reason: PendingReason::StartupFailed,
            ..
        })
    ));
    assert!(adapter
        .report()
        .refusal
        .as_ref()
        .is_some_and(|(_, detail)| detail.contains("systemctl start irlumed.service failed")));

    // It starts, fails and reaches its start limit while the adapter waits.
    let mut host = Scripted::running();
    serving(&mut host);
    host.script.confirm = None;
    host.script.fail_after_start = true;
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    assert!(matches!(
        outcome,
        Err(ActivationError::Pending {
            reason: PendingReason::StartupFailed,
            ..
        })
    ));
    assert!(
        adapter.host.paused < super::backend_systemd::OBSERVE_TIMEOUT,
        "not the whole window"
    );
    assert_eq!(adapter.host.published.len(), 1);
}

#[test]
fn the_package_locks_are_held_from_admission_and_a_busy_one_refuses() {
    use irlume_common::backend::PackageLockError;
    // Busy: nothing else is asked for.
    let mut host = Scripted::running();
    host.package_locks = Some(Err(PackageLockError::Busy {
        path: "/var/lib/dpkg/lock-frontend".into(),
    }));
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    assert!(matches!(
        outcome,
        Err(ActivationError::Preparation(PlatformReason::Busy))
    ));
    let host = &adapter.host;
    assert!(
        host.before("selection", "package-locks")
            && !host.asked("check")
            && !host.asked("run:Systemctl"),
        "{:?}",
        host.log
    );
    let (property, detail) = adapter.report().refusal.clone().unwrap();
    assert_eq!(property, "dpkg locks");
    assert!(detail.contains("/var/lib/dpkg/lock-frontend"), "{detail}");

    // Missing package lock files refuse LiteRT, but do not block recovery.
    let mut host = Scripted::running();
    serving(&mut host);
    host.package_locks = Some(Ok(0));
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    assert!(matches!(
        outcome,
        Err(ActivationError::Preparation(PlatformReason::Unverified))
    ));
    assert_eq!(adapter.report().package_locks, Some(0));
    assert!(!adapter.host.asked("check"));
    let mut host = Scripted::running();
    serving(&mut host);
    host.record = Err(SelectionError::Invalid);
    host.package_locks = Some(Ok(0));
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert_eq!(outcome.unwrap(), Selection::default());
    assert_eq!(adapter.report().package_locks, Some(0));
    assert!(adapter.host.before("package-locks", "remove"));
}

#[test]
fn disabled_units_stay_disabled_and_are_not_restarted_on_restore() {
    let mut host = Scripted::running();
    host.record = Err(SelectionError::Invalid);
    host.script.replaced.insert(
        (SOCKET_UNIT, "Unit", "UnitFileState"),
        typed("s", json!("disabled")),
    );
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(matches!(
        outcome,
        Err(ActivationError::Pending {
            reason: PendingReason::NotConfirmed,
            ..
        })
    ));
    assert_eq!(adapter.host.published, [None]);
    assert_eq!(starts(&adapter.host), 0);
    assert!(adapter.report().disabled);
}

#[test]
fn a_missing_configuration_directory_is_a_refusal_and_never_an_acquired_lock() {
    let mut host = Scripted::running();
    host.directory = false;
    let (outcome, adapter) = switch(host, Backend::LiteRt, true);
    assert!(
        matches!(&outcome, Err(ActivationError::Writer(SelectionError::Io(error))) if error.kind() == io::ErrorKind::NotFound),
        "{outcome:?}"
    );
    assert!(!adapter.host.asked("check"));

    let mut host = Scripted::running();
    host.missing_fence = true;
    host.record = Err(SelectionError::Invalid);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(
        matches!(&outcome, Err(ActivationError::EngineFence(SelectionError::Io(error))) if error.kind() == io::ErrorKind::NotFound),
        "{outcome:?}"
    );
    assert!(!adapter.host.asked("remove"));
}

#[test]
fn every_new_generation_is_fresh() {
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..8 {
        let mut host = Scripted::running();
        serving(&mut host);
        let (outcome, _) = switch(host, Backend::LiteRt, true);
        let selected = outcome.unwrap();
        assert_ne!(selected.generation, [0; 16]);
        assert!(
            seen.insert(selected.generation),
            "a generation is never reused"
        );
    }
}

#[test]
fn a_restore_leaves_a_masked_unit_masked_and_says_so() {
    // Both masked and stopped: nothing is started.
    let mut host = Scripted::at(Phase::Stopped);
    host.script.masked.insert(SERVICE_UNIT);
    host.script.masked.insert(SOCKET_UNIT);
    host.record = Err(SelectionError::Invalid);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(matches!(
        outcome,
        Err(ActivationError::Pending {
            reason: PendingReason::NotConfirmed,
            ..
        })
    ));
    assert_eq!(adapter.report().masked, [true; 2]);
    assert_eq!(starts(&adapter.host), 0);
    assert!(!adapter.host.asked("status"));

    // Do not start half of the pair, or pull a masked unit as a dependency.
    let mut host = Scripted::running();
    serving(&mut host);
    host.script.masked.insert(SOCKET_UNIT);
    host.record = Err(SelectionError::Invalid);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(matches!(
        outcome,
        Err(ActivationError::Pending {
            reason: PendingReason::NotConfirmed,
            ..
        })
    ));
    assert_eq!(adapter.report().masked, [true, false]);
    let host = &adapter.host;
    assert!(!host.asked("run:Systemctl --system start irlumed.service"));
    assert!(
        !host.asked("run:Systemctl --system start irlumed.socket"),
        "{:?}",
        host.log
    );
    assert!(!host.asked("reset-failed irlumed.socket"));
    assert!(!host.asked("check"));
}

#[test]
fn a_preflight_admits_checks_and_touches_no_unit() {
    use irlume_common::backend_activation::{ActivationOps as _, PreflightReason};
    let host = Scripted::running();
    let mut adapter = Systemd::new(host, Backend::LiteRt);
    adapter.supported_platform().expect("admitted");
    adapter.prepare().expect("package coordination");
    adapter.check_litert_payload().expect("the checker passed");
    adapter.release();
    let host = &adapter.host;
    assert!(
        !host.asked("run:Systemctl") && !host.asked("lease:") && !host.asked("selection"),
        "{:?}",
        host.log
    );
    assert!(host.asked("check") && host.asked("package-locks-released"));
    assert_eq!(host.published, []);

    // Each refusal of the checker, in its own words.
    for (stderr, reason) in [
        (
            "irlumed: policy: LiteRT is incompatible with IRLUME_IR_ADAPTER\n",
            PreflightReason::Incompatible,
        ),
        (
            "irlumed: policy: this irlumed build has no LiteRT backend\n",
            PreflightReason::Unavailable,
        ),
        (
            "irlumed: policy: LiteRT runtime digest mismatch\n",
            PreflightReason::InvalidPayload,
        ),
        (
            "irlumed: io: LiteRT runtime: No such file or directory (os error 2)\n",
            PreflightReason::InvalidPayload,
        ),
        (
            "irlumed: policy: LiteRT models did not load\n",
            PreflightReason::Failed,
        ),
        ("", PreflightReason::Failed),
    ] {
        let mut host = Scripted::running();
        let mut output = failure();
        output.stderr = stderr.as_bytes().to_vec();
        host.checker = Some(output);
        let mut adapter = Systemd::new(host, Backend::LiteRt);
        adapter.supported_platform().expect("admitted");
        adapter.prepare().expect("package coordination");
        let found = adapter.check_litert_payload().unwrap_err();
        adapter.release();
        assert_eq!(found, reason, "{stderr:?}");
        assert_eq!(
            adapter.report().checker.as_deref(),
            Some(stderr.trim_end()).filter(|s| !s.is_empty()),
            "{stderr:?}"
        );
        assert!(!adapter.host.asked("run:Systemctl"));
    }
}

fn failure() -> std::process::Output {
    std::process::Output {
        status: std::process::ExitStatus::from_raw(1 << 8),
        stdout: Vec::new(),
        stderr: Vec::new(),
    }
}

/// An Arch host whose record needs the default restored. A restore reads no
/// systemd major and no display-manager row, so the Debian capture serves.
fn arch_restore() -> Scripted {
    let mut host = Scripted::on(BOOKWORM_252, &ARCH);
    host.record = Err(SelectionError::Invalid);
    host
}

/// The position of the last line that contains `needle`.
fn last(host: &Scripted, needle: &str) -> usize {
    host.log
        .iter()
        .rposition(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("{needle:?} was never asked for: {:?}", host.log))
}

#[test]
fn an_arch_hybrid_restore_holds_the_pacman_lock() {
    let (_outcome, adapter) = switch(arch_restore(), Backend::Hybrid, true);
    let host = &adapter.host;
    assert!(host.asked("run:PacmanConf DBPath"), "{:?}", host.log);
    assert!(
        host.log
            .iter()
            .any(|line| line == "package-locks:pacman:/var/lib/pacman"),
        "{:?}",
        host.log
    );
    assert!(
        !host.log.iter().any(|line| line == "package-locks"),
        "dpkg's locks are not taken on Arch: {:?}",
        host.log
    );
    assert_eq!(adapter.report().package_locks, Some(1));
    assert!(host.before(
        "package-locks:pacman:/var/lib/pacman",
        "run:Systemctl --system stop irlumed.socket"
    ));
    assert_eq!(host.published, [None], "the restore went through");
    assert!(
        last(host, "run:Systemctl") < last(host, "package-locks-released"),
        "the lock is held through the restore's last unit action: {:?}",
        host.log
    );

    // A DBPath query that fails refuses the restore before any unit is
    // touched: a restore never runs without the fence.
    let mut host = arch_restore();
    host.script.dbpath.push_back(None);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(
        matches!(
            outcome,
            Err(ActivationError::Preparation(PlatformReason::Unverified))
        ),
        "{outcome:?}"
    );
    let host = &adapter.host;
    assert!(!host.asked("stop"), "{:?}", host.log);
    assert!(!host.asked("package-locks"), "{:?}", host.log);
    assert!(host.published.is_empty());
    let (property, _) = adapter.report().refusal.clone().unwrap();
    assert_eq!(property, "pacman-conf DBPath");
}

/// The captured Arch host is a standard base, so the restore above ends
/// with the units stopped. A restore that restarts them holds pacman's lock
/// through the start: the Debian 12 capture on a family with pacman's lock
/// admits the restart.
#[test]
fn a_restarted_hybrid_restore_holds_the_pacman_lock_through_the_start() {
    let mut host = Scripted::on(BOOKWORM_252, &PACMAN_252);
    host.record = Err(SelectionError::Invalid);
    serving(&mut host);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    let restored = outcome.expect("restored and restarted");
    assert_eq!(restored.backend, Backend::Hybrid);
    let host = &adapter.host;
    assert!(
        host.log
            .iter()
            .any(|line| line == "package-locks:pacman:/var/lib/pacman"),
        "{:?}",
        host.log
    );
    assert_eq!(adapter.report().package_locks, Some(1));
    assert!(
        last(host, "run:Systemctl --system start irlumed.service")
            < last(host, "package-locks-released"),
        "the lock is held through the start: {:?}",
        host.log
    );
}

#[test]
fn a_restore_with_an_unidentifiable_os_release_refuses() {
    let mut host = Scripted::running();
    host.record = Err(SelectionError::Invalid);
    host.family_error = Some(io::ErrorKind::InvalidData);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(
        matches!(
            outcome,
            Err(ActivationError::Preparation(PlatformReason::Unverified))
        ),
        "{outcome:?}"
    );
    let host = &adapter.host;
    assert!(!host.asked("stop"), "{:?}", host.log);
    assert!(!host.asked("package-locks"), "{:?}", host.log);
    assert!(host.published.is_empty());
    let (property, detail) = adapter.report().refusal.clone().unwrap();
    assert_eq!(property, "os-release");
    assert_eq!(
        detail,
        "cannot identify this distribution from /usr/lib/os-release (scripted os-release); \
         the package-manager fence cannot be chosen"
    );
}

#[test]
fn a_restore_on_an_unknown_identity_keeps_the_dpkg_locks() {
    let mut host = Scripted::running();
    host.record = Err(SelectionError::Invalid);
    host.family_error = Some(io::ErrorKind::Unsupported);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    let host = &adapter.host;
    assert!(
        host.log.iter().any(|line| line == "package-locks"),
        "{:?}",
        host.log
    );
    assert!(!host.asked("package-locks:pacman"), "{:?}", host.log);
    assert!(!host.asked("PacmanConf"), "{:?}", host.log);
    assert!(host.before(
        "package-locks",
        "run:Systemctl --system stop irlumed.socket"
    ));
    assert_eq!(adapter.report().package_locks, Some(2));
    assert_eq!(host.published, [None], "{outcome:?}");
}

#[test]
fn pacman_conf_dbpath_changed_after_the_lock_refuses() {
    let mut host = arch_restore();
    host.script.dbpath = std::collections::VecDeque::from([
        Some("/var/lib/pacman/"),
        Some("/var/lib/pacman-other/"),
    ]);
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(
        matches!(
            outcome,
            Err(ActivationError::Preparation(PlatformReason::Unverified))
        ),
        "{outcome:?}"
    );
    let host = &adapter.host;
    assert!(host.before(
        "package-locks:pacman:/var/lib/pacman",
        "package-locks-released"
    ));
    assert!(!host.asked("stop"), "{:?}", host.log);
    assert!(host.published.is_empty());
    let (property, _) = adapter.report().refusal.clone().unwrap();
    assert_eq!(property, "pacman-conf DBPath");
}

#[test]
fn pacman_conf_replaced_after_the_lock_refuses() {
    let mut host = arch_restore();
    host.script.pacman_conf_replaced = true;
    let (outcome, adapter) = switch(host, Backend::Hybrid, true);
    assert!(
        matches!(
            outcome,
            Err(ActivationError::Preparation(PlatformReason::Unverified))
        ),
        "{outcome:?}"
    );
    let host = &adapter.host;
    assert!(host.before(
        "package-locks:pacman:/var/lib/pacman",
        "package-locks-released"
    ));
    assert!(!host.asked("stop"), "{:?}", host.log);
    assert!(host.published.is_empty());
    let (property, _) = adapter.report().refusal.clone().unwrap();
    assert_eq!(property, "pacman-conf DBPath");
}
