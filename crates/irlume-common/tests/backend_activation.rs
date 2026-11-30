// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use irlume_common::{
    backend::{Backend, Selection, SelectionError},
    backend_activation::{
        activate, ActivationError, ActivationOps, PendingReason, PlatformReason, PreflightReason,
        QuiesceReason, RecheckReason, ResumeReason, UnitsAfterFailedResume,
    },
    AtomicWrite,
};
use std::{
    ffi::{CString, OsStr},
    fs::{File, OpenOptions},
    io::{self, Read as _},
    os::unix::{
        ffi::OsStrExt as _,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
};

const BEFORE: Selection = Selection {
    backend: Backend::Hybrid,
    generation: [0; 16],
};
const LITERT: Selection = Selection {
    backend: Backend::LiteRt,
    generation: [17; 16],
};

struct Fixture {
    run: PrivateDir,
    authorized: bool,
    platform: Result<(), PlatformReason>,
    preflight: Result<(), PreflightReason>,
    stop: Result<(), QuiesceReason>,
    publish_ok: bool,
    sync_ok: bool,
    awaiting_readback: bool,
    readback_fails: bool,
    restart_ok: bool,
    commit_recheck: Result<(), RecheckReason>,
    start_recheck: Result<(), RecheckReason>,
    resume_result: Result<(), ResumeReason>,
    observed: Option<Selection>,
    selected: Result<Selection, SelectionError>,
    generation: [u8; 16],
    listener: Option<UnixListener>,
    service_listener: Option<UnixListener>,
    engine: Option<File>,
    /// What the one publication asked for, when it landed: `Some(None)` is
    /// a removal.
    publication: Option<Option<Selection>>,
    reads: usize,
    draws: usize,
    preflights: usize,
    writes: usize,
    stops: usize,
    resumes: usize,
    starts: usize,
}

/// A private directory from `mkdtemp`, below the caller's temporary
/// directory: no fixed name, no dependence on the umask.
struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new() -> Self {
        let template = std::env::temp_dir().join("irlume-backend-activation-XXXXXX");
        let mut template = CString::new(template.as_os_str().as_bytes())
            .unwrap()
            .into_bytes_with_nul();
        // SAFETY: mkdtemp receives a writable, NUL-terminated template.
        assert!(!unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null());
        Self(PathBuf::from(OsStr::from_bytes(
            template.strip_suffix(&[0]).unwrap(),
        )))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lock(root: &Path, name: &str, exclusive: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(name))?;
    let mode = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    // SAFETY: the live file owns the descriptor; flock takes no pointers.
    if unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&file), mode | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

impl Fixture {
    fn new() -> Self {
        let run = PrivateDir::new();
        let listener = UnixListener::bind(run.path().join("socket")).unwrap();
        let service_listener = listener.try_clone().unwrap();
        for (name, contents) in [("hybrid", b"hybrid".as_slice()), ("litert", b"litert")] {
            std::fs::write(run.path().join(name), contents).unwrap();
        }
        Self {
            run,
            authorized: true,
            platform: Ok(()),
            preflight: Ok(()),
            stop: Ok(()),
            publish_ok: true,
            sync_ok: true,
            awaiting_readback: false,
            readback_fails: false,
            restart_ok: true,
            commit_recheck: Ok(()),
            start_recheck: Ok(()),
            resume_result: Ok(()),
            observed: Some(LITERT),
            selected: Ok(BEFORE),
            generation: LITERT.generation,
            listener: Some(listener),
            service_listener: Some(service_listener),
            engine: None,
            publication: None,
            reads: 0,
            draws: 0,
            preflights: 0,
            writes: 0,
            stops: 0,
            resumes: 0,
            starts: 0,
        }
    }

    fn assert_stores_untouched(&self) {
        assert_eq!(
            std::fs::read(self.run.path().join("hybrid")).unwrap(),
            b"hybrid"
        );
        assert_eq!(
            std::fs::read(self.run.path().join("litert")).unwrap(),
            b"litert"
        );
    }

    /// The service is (re)started: a new listener owns the socket.
    fn bind(&mut self) {
        let socket = self.run.path().join("socket");
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(socket).unwrap();
        self.service_listener = Some(listener.try_clone().unwrap());
        self.listener = Some(listener);
    }

    fn assert_running(&self) {
        assert!(
            UnixStream::connect(self.run.path().join("socket")).is_ok(),
            "the service must be running"
        );
    }

    fn assert_stopped(&self) {
        assert!(
            UnixStream::connect(self.run.path().join("socket")).is_err(),
            "the service must be stopped"
        );
    }
}

impl ActivationOps for Fixture {
    type Writer = File;
    type Fence = File;

    fn authorized(&self) -> bool {
        self.authorized
    }

    fn supported_platform(&mut self) -> Result<(), PlatformReason> {
        self.platform
    }

    fn lock_writer(&mut self) -> Result<File, SelectionError> {
        Ok(lock(self.run.path(), "writer", true)?)
    }

    fn read_selection(&mut self) -> Result<Selection, SelectionError> {
        self.reads += 1;
        if std::mem::take(&mut self.awaiting_readback) {
            assert!(lock(self.run.path(), "writer", true).is_err());
            assert!(lock(self.run.path(), "engine", false).is_err());
            if self.readback_fails {
                return Err(SelectionError::Untrusted);
            }
        }
        match self.selected {
            Ok(value) => Ok(value),
            Err(SelectionError::Invalid) => Err(SelectionError::Invalid),
            Err(SelectionError::Untrusted) => Err(SelectionError::Untrusted),
            Err(SelectionError::MalformedLockFile { ref path }) => {
                Err(SelectionError::MalformedLockFile { path: path.clone() })
            }
            Err(SelectionError::Io(ref error)) => Err(io::Error::from(error.kind()).into()),
        }
    }

    fn new_generation(&mut self) -> io::Result<[u8; 16]> {
        self.draws += 1;
        Ok(self.generation)
    }

    fn prepare(&mut self) -> Result<(), PlatformReason> {
        assert!(lock(self.run.path(), "writer", true).is_err());
        assert!(
            self.reads > 0,
            "the selector is read before package coordination"
        );
        Ok(())
    }

    fn check_litert_payload(&mut self) -> Result<(), PreflightReason> {
        self.preflights += 1;
        self.preflight
    }

    fn quiesce(&mut self) -> Result<(), QuiesceReason> {
        self.stops += 1;
        if self.stop.is_ok() {
            self.listener.take();
            self.service_listener.take();
            // A daemon that stopped lets go of its shared engine lease.
            self.engine.take();
        }
        self.stop
    }

    fn fence_engines(&mut self) -> Result<File, SelectionError> {
        Ok(lock(self.run.path(), "engine", true)?)
    }

    fn recheck_before_commit(&mut self) -> Result<(), RecheckReason> {
        assert!(
            lock(self.run.path(), "engine", false).is_err(),
            "the fence is held at the commit recheck"
        );
        self.commit_recheck
    }

    fn commit(
        &mut self,
        _writer: &File,
        _fence: &File,
        selection: Option<Selection>,
    ) -> Result<AtomicWrite, SelectionError> {
        assert!(lock(self.run.path(), "writer", true).is_err());
        assert!(lock(self.run.path(), "engine", false).is_err());
        self.writes += 1;
        if !self.publish_ok {
            return Err(io::Error::other("no publish").into());
        }
        self.publication = Some(selection);
        // A removal makes the host a default host; a record is published as it is.
        self.selected = Ok(selection.unwrap_or_default());
        Ok(if self.sync_ok {
            AtomicWrite::Durable
        } else {
            self.awaiting_readback = true;
            AtomicWrite::VisibleNotDurable(io::Error::other("directory sync failed"))
        })
    }

    fn recheck_before_start(&mut self) -> Result<(), RecheckReason> {
        assert!(
            lock(self.run.path(), "engine", false).is_ok(),
            "the fence is released before the service starts"
        );
        self.start_recheck
    }

    fn restart_and_observe(&mut self, _: Selection) -> Result<Option<Selection>, PendingReason> {
        self.starts += 1;
        assert!(lock(self.run.path(), "writer", true).is_err());
        let engine = lock(self.run.path(), "engine", false).unwrap();
        if !self.restart_ok {
            return Err(PendingReason::StartupFailed);
        }
        self.bind();
        self.engine = Some(engine);
        Ok(self.observed)
    }

    fn resume(&mut self) -> Result<(), ResumeReason> {
        self.resumes += 1;
        assert!(
            lock(self.run.path(), "writer", true).is_err(),
            "the writer is held through the resume"
        );
        assert!(
            self.publication.is_none(),
            "nothing is resumed after a publication"
        );
        self.resume_result?;
        // The daemon needs its shared lease to come back.
        let engine = lock(self.run.path(), "engine", false).unwrap();
        self.bind();
        self.engine = Some(engine);
        Ok(())
    }

    fn units_after_failed_resume(&mut self) -> UnitsAfterFailedResume {
        if self.listener.is_none() && self.service_listener.is_none() {
            UnitsAfterFailedResume::Stopped
        } else {
            UnitsAfterFailedResume::Unproven
        }
    }
}

#[test]
fn backend_switch_races_or_interruption() {
    let mut fixture = Fixture::new();
    let socket = fixture.run.path().join("socket");
    let mut old_client = UnixStream::connect(&socket).unwrap();
    let competing_writer = lock(fixture.run.path(), "writer", true).unwrap();
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::Writer(SelectionError::Io(error)))
            if error.kind() == io::ErrorKind::WouldBlock
    ));
    assert_eq!((fixture.reads, fixture.writes, fixture.starts), (0, 0, 0));
    assert!(fixture.listener.is_some());
    drop(competing_writer);

    fixture.preflight = Err(PreflightReason::InvalidPayload);
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::Preflight(PreflightReason::InvalidPayload))
    ));
    assert_eq!(fixture.selected.as_ref().unwrap(), &BEFORE);
    assert_eq!(
        (fixture.stops, fixture.resumes),
        (0, 0),
        "a preflight refusal stops nothing"
    );
    fixture.assert_running();
    fixture.assert_stores_untouched();

    fixture.preflight = Ok(());
    fixture.stop = Err(QuiesceReason::StillRunning);
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::Quiescence(QuiesceReason::StillRunning))
    ));
    assert_eq!((fixture.writes, fixture.starts), (0, 0));
    assert_eq!(
        fixture.resumes, 1,
        "a stop was attempted, so the prior selection is resumed"
    );
    fixture.assert_running();

    fixture.stop = Ok(());
    let competing = lock(fixture.run.path(), "engine", false).unwrap();
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::EngineFence(_))
    ));
    assert_eq!(fixture.writes, 0);
    assert!(
        fixture.listener.is_some(),
        "the prior selection was resumed"
    );
    drop(competing);
    assert!(activate(&mut fixture, Backend::LiteRt, true).is_ok());
    // The old peer was queued against the old listener. The newly bound
    // endpoint must not receive it or any response from that queue.
    fixture
        .listener
        .as_ref()
        .unwrap()
        .set_nonblocking(true)
        .unwrap();
    assert_eq!(
        fixture
            .listener
            .as_ref()
            .unwrap()
            .accept()
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    old_client
        .set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();
    match old_client.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("old queued client was not disconnected: {other:?}"),
    }
    fixture.assert_stores_untouched();
}

#[test]
fn backend_switch_names_the_platform_preflight_and_stop_refusals() {
    let mut fixture = Fixture::new();
    for reason in [
        PlatformReason::Unsupported,
        PlatformReason::Unverified,
        PlatformReason::Busy,
    ] {
        fixture.platform = Err(reason);
        assert!(
            matches!(
                activate(&mut fixture, Backend::LiteRt, true),
                Err(ActivationError::UnsupportedPlatform(found)) if found == reason
            ),
            "{reason:?}"
        );
    }
    fixture.platform = Ok(());
    assert_eq!(
        (fixture.reads, fixture.stops, fixture.resumes),
        (0, 0, 0),
        "admission precedes the writer lock and every side effect"
    );

    for reason in [
        PreflightReason::Unavailable,
        PreflightReason::InvalidPayload,
        PreflightReason::Incompatible,
        PreflightReason::Failed,
    ] {
        fixture.preflight = Err(reason);
        assert!(
            matches!(
                activate(&mut fixture, Backend::LiteRt, true),
                Err(ActivationError::Preflight(found)) if found == reason
            ),
            "{reason:?}"
        );
    }
    fixture.preflight = Ok(());
    assert_eq!((fixture.stops, fixture.resumes, fixture.writes), (0, 0, 0));
    assert_eq!(fixture.preflights, 4, "only LiteRT asks for the payload");

    for reason in [
        QuiesceReason::StopFailed,
        QuiesceReason::StillRunning,
        QuiesceReason::Unverifiable,
    ] {
        fixture.stop = Err(reason);
        assert!(
            matches!(
                activate(&mut fixture, Backend::LiteRt, true),
                Err(ActivationError::Quiescence(found)) if found == reason
            ),
            "{reason:?}"
        );
        assert!(fixture.listener.is_some(), "{reason:?}: resumed");
    }
    assert_eq!(fixture.writes, 0);
    assert_eq!(fixture.selected.as_ref().unwrap(), &BEFORE);
}

#[test]
fn backend_switch_refused_after_the_stop_resumes_the_prior_selection() {
    let mut fixture = Fixture::new();
    let socket = fixture.run.path().join("socket");
    let competing = lock(fixture.run.path(), "engine", false).unwrap();
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::EngineFence(_))
    ));
    assert_eq!((fixture.reads, fixture.writes, fixture.starts), (1, 0, 0));
    assert_eq!((fixture.stops, fixture.resumes), (1, 1));
    assert!(
        UnixStream::connect(&socket).is_ok(),
        "a refusal after the stop must return the host to its prior running selection"
    );
    drop(competing);

    // A resume that fails is its own outcome, and after a stop that
    // succeeded it says the units are stopped.
    let competing = lock(fixture.run.path(), "engine", false).unwrap();
    fixture.resume_result = Err(ResumeReason::NotRunning);
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::ResumeFailed {
            refused,
            reason: ResumeReason::NotRunning,
            units: UnitsAfterFailedResume::Stopped
        }) if matches!(*refused, ActivationError::EngineFence(_))
    ));
    drop(competing);
    assert_eq!(fixture.resumes, 2);
    let outcome = ActivationError::ResumeFailed {
        refused: Box::new(ActivationError::Unauthorized),
        reason: ResumeReason::NotRunning,
        units: UnitsAfterFailedResume::Stopped,
    }
    .to_string();
    assert!(
        outcome.contains("socket and daemon are stopped"),
        "the outcome names the stopped units: {outcome}"
    );
    fixture.assert_stopped();
    assert_eq!(
        fixture.selected.as_ref().unwrap(),
        &BEFORE,
        "the selector was never written"
    );
    fixture.assert_stores_untouched();
}

/// A failed resume says what is true of the units. A stop that could not be
/// proven leaves them stopped or still running; only a refusal that follows
/// a successful stop leaves them stopped.
#[test]
fn backend_failed_resume_names_the_state_a_failed_stop_leaves() {
    let mut fixture = Fixture::new();
    fixture.stop = Err(QuiesceReason::StillRunning);
    fixture.resume_result = Err(ResumeReason::StartFailed);
    let refused = activate(&mut fixture, Backend::LiteRt, true).unwrap_err();
    assert!(
        matches!(
            &refused,
            ActivationError::ResumeFailed {
                refused: inner,
                reason: ResumeReason::StartFailed,
                ..
            } if matches!(**inner, ActivationError::Quiescence(QuiesceReason::StillRunning))
        ),
        "{refused}"
    );
    let outcome = refused.to_string();
    assert!(
        outcome.contains("may be stopped or still running"),
        "{outcome}"
    );
    assert!(!outcome.contains("daemon are stopped"), "{outcome}");

    // After a stop that succeeded, they are stopped.
    let mut fixture = Fixture::new();
    let competing = lock(fixture.run.path(), "engine", false).unwrap();
    fixture.resume_result = Err(ResumeReason::NotRunning);
    let refused = activate(&mut fixture, Backend::LiteRt, true).unwrap_err();
    drop(competing);
    assert!(
        matches!(
            &refused,
            ActivationError::ResumeFailed {
                reason: ResumeReason::NotRunning,
                ..
            }
        ),
        "{refused}"
    );
    assert!(
        refused
            .to_string()
            .contains("the inference socket and daemon are stopped"),
        "{refused}"
    );
}

#[test]
fn backend_switch_rechecks_the_install_before_commit_and_before_start() {
    for reason in [
        RecheckReason::UnitsChanged,
        RecheckReason::BinaryChanged,
        RecheckReason::ManagerBusy,
    ] {
        // Before the commit: nothing is published, and the prior selection
        // is resumed.
        let mut fixture = Fixture::new();
        fixture.commit_recheck = Err(reason);
        assert!(matches!(
            activate(&mut fixture, Backend::LiteRt, true),
            Err(ActivationError::Recheck(found)) if found == reason
        ));
        assert_eq!(
            (fixture.writes, fixture.starts, fixture.resumes),
            (0, 0, 1),
            "{reason:?}"
        );
        fixture.assert_running();
        assert_eq!(fixture.selected.as_ref().unwrap(), &BEFORE);

        // Before the start: the selection is saved and not started, and
        // nothing is resumed.
        let mut fixture = Fixture::new();
        fixture.start_recheck = Err(reason);
        assert!(matches!(
            activate(&mut fixture, Backend::LiteRt, true),
            Err(ActivationError::Pending {
                selection: LITERT,
                reason: PendingReason::InstallChanged(found)
            }) if found == reason
        ));
        assert_eq!(
            (fixture.writes, fixture.starts, fixture.resumes),
            (1, 0, 0),
            "{reason:?}"
        );
        fixture.assert_stopped();
        assert_eq!(fixture.selected.as_ref().unwrap(), &LITERT);
    }
}

#[test]
fn backend_restore_without_daemon_or_payload() {
    let mut fixture = Fixture::new();
    fixture.preflight = Err(PreflightReason::Unavailable);
    fixture.listener.take();
    fixture.service_listener.take();
    fixture.selected = Err(SelectionError::Invalid);
    fixture.observed = Some(Selection::default());

    fixture.authorized = false;
    assert!(matches!(
        activate(&mut fixture, Backend::Hybrid, true),
        Err(ActivationError::Unauthorized)
    ));
    fixture.authorized = true;
    assert!(matches!(
        activate(&mut fixture, Backend::Hybrid, false),
        Err(ActivationError::AcknowledgementRequired)
    ));
    fixture.platform = Err(PlatformReason::Unsupported);
    assert!(matches!(
        activate(&mut fixture, Backend::Hybrid, true),
        Err(ActivationError::UnsupportedPlatform(
            PlatformReason::Unsupported
        ))
    ));
    fixture.platform = Ok(());
    fixture.selected = Err(SelectionError::Untrusted);
    assert!(matches!(
        activate(&mut fixture, Backend::Hybrid, true),
        Err(ActivationError::ReadSelection(SelectionError::Untrusted))
    ));
    assert_eq!(
        (
            fixture.writes,
            fixture.stops,
            fixture.resumes,
            fixture.starts
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(fixture.publication, None);

    fixture.selected = Err(SelectionError::Invalid);
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::ReadSelection(SelectionError::Invalid))
    ));
    fixture.assert_stopped();

    assert_eq!(
        activate(&mut fixture, Backend::Hybrid, true).unwrap(),
        Selection::default()
    );
    assert_eq!(fixture.selected.as_ref().unwrap(), &Selection::default());
    assert_eq!(
        fixture.publication,
        Some(None),
        "the restore removed the record"
    );
    fixture.assert_running();
    assert_eq!(fixture.starts, 1);
    assert_eq!(
        (fixture.preflights, fixture.draws),
        (0, 0),
        "a removal needs neither the LiteRT payload nor a generation"
    );
    fixture.assert_stores_untouched();
}

/// `set hybrid` returns the host to an absent record, never to a new
/// explicit Hybrid record: a restored host is a default host.
#[test]
fn backend_restore_returns_the_host_to_an_absent_record() {
    let mut fixture = Fixture::new();
    fixture.selected = Err(SelectionError::Invalid);
    // The restart confirms whatever the transaction asks for, so the
    // assertion below is about what it asked for.
    fixture.observed = None;
    let restored = activate(&mut fixture, Backend::Hybrid, true);
    assert!(
        matches!(
            restored,
            Err(ActivationError::Pending {
                selection,
                reason: PendingReason::NotConfirmed
            }) if selection == Selection::default()
        ),
        "`set hybrid` must leave no record behind: {restored:?}"
    );
    assert_eq!(fixture.selected.as_ref().unwrap(), &Selection::default());
}

/// Restoring Hybrid from a valid LiteRT record removes the record, as it
/// does from an invalid one. The transaction asks for neither the payload
/// nor a generation, publishes once, and the restart confirms the default
/// selection.
#[test]
fn backend_restore_from_a_valid_litert_record_removes_it() {
    let mut fixture = Fixture::new();
    fixture.selected = Ok(LITERT);
    fixture.observed = Some(Selection::default());
    let restored = activate(&mut fixture, Backend::Hybrid, true);
    assert!(
        matches!(restored, Ok(selection) if selection == Selection::default()),
        "{restored:?}"
    );
    assert_eq!(fixture.selected.as_ref().unwrap(), &Selection::default());
    assert_eq!(
        fixture.publication,
        Some(None),
        "the LiteRT record was removed, not overwritten"
    );
    assert_eq!(
        (fixture.writes, fixture.resumes),
        (1, 0),
        "one publication, the removal, and no resume"
    );
    assert_eq!(
        (
            fixture.preflights,
            fixture.draws,
            fixture.stops,
            fixture.starts
        ),
        (0, 0, 1, 1)
    );
    fixture.assert_running();
    fixture.assert_stores_untouched();
}

/// `set hybrid` on a host that is already absent is a no-op: it reports the
/// current state and touches no unit.
#[test]
fn backend_restore_on_an_absent_host_touches_no_unit() {
    let mut fixture = Fixture::new();
    let restored = activate(&mut fixture, Backend::Hybrid, true);
    assert_eq!(
        (fixture.reads, fixture.writes, fixture.starts, fixture.stops),
        (1, 0, 0, 0),
        "an absent host needs no stop, no publication and no restart: {restored:?}"
    );
    assert!(
        matches!(restored, Ok(selection) if selection == Selection::default()),
        "an absent host is reported as it is: {restored:?}"
    );
    assert_eq!((fixture.resumes, fixture.draws), (0, 0));
    assert_eq!(fixture.publication, None);
    fixture.assert_running();
}

#[test]
fn backend_visible_not_durable_reads_back_and_does_not_restart_or_rollback() {
    let mut fixture = Fixture::new();
    fixture.publish_ok = false;
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::Publish(_))
    ));
    assert_eq!(fixture.selected.as_ref().unwrap(), &BEFORE);
    assert_eq!(
        (
            fixture.reads,
            fixture.writes,
            fixture.starts,
            fixture.resumes
        ),
        (1, 1, 0, 1),
        "a publication that did not land is a refusal after the stop"
    );
    assert_eq!(fixture.publication, None);
    fixture.assert_running();

    fixture.publish_ok = true;
    fixture.sync_ok = false;
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::VisibleNotDurable {
            observed: Ok(LITERT),
            ..
        })
    ));
    assert_eq!(fixture.selected.as_ref().unwrap(), &LITERT);
    assert_eq!(
        (
            fixture.reads,
            fixture.writes,
            fixture.starts,
            fixture.resumes
        ),
        (3, 2, 0, 1),
        "nothing is restarted or resumed after a publication"
    );
    fixture.assert_stopped();
    fixture.assert_stores_untouched();

    let mut fixture = Fixture::new();
    fixture.sync_ok = false;
    fixture.readback_fails = true;
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::VisibleNotDurable {
            observed: Err(SelectionError::Untrusted),
            ..
        })
    ));
    assert_eq!(
        (
            fixture.reads,
            fixture.writes,
            fixture.starts,
            fixture.resumes
        ),
        (2, 1, 0, 0)
    );
    assert_eq!(fixture.selected.as_ref().unwrap(), &LITERT);

    // A removal that is not known durable is reported the same way, with
    // the absent record read back, and starts nothing.
    let mut fixture = Fixture::new();
    fixture.selected = Err(SelectionError::Invalid);
    fixture.sync_ok = false;
    assert!(matches!(
        activate(&mut fixture, Backend::Hybrid, true),
        Err(ActivationError::VisibleNotDurable {
            observed: Ok(selection),
            ..
        }) if selection == Selection::default()
    ));
    assert_eq!(fixture.publication, Some(None));
    assert_eq!((fixture.starts, fixture.resumes), (0, 0));
}

#[test]
fn backend_pending_commit_is_not_reported_as_rollback() {
    let mut fixture = Fixture::new();
    fixture.restart_ok = false;
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::Pending {
            selection: LITERT,
            reason: PendingReason::StartupFailed
        })
    ));
    assert_eq!(fixture.selected.as_ref().unwrap(), &LITERT);
    assert_eq!(fixture.resumes, 0);
    fixture.assert_stopped();
    fixture.assert_stores_untouched();
}

#[test]
fn backend_write_requires_a_fresh_generation_and_restart_requires_the_same_one() {
    let mut fixture = Fixture::new();
    fixture.generation = [0; 16];
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::Generation(_))
    ));
    assert_eq!(
        fixture.stops, 0,
        "an empty generation must not stop the service"
    );
    fixture.assert_running();

    // A nonzero generation the host already uses is refused the same way.
    let mut fixture = Fixture::new();
    fixture.selected = Ok(LITERT);
    fixture.generation = LITERT.generation;
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::Generation(_))
    ));
    assert_eq!((fixture.stops, fixture.writes), (0, 0));
    assert_eq!(fixture.selected.as_ref().unwrap(), &LITERT);
    fixture.assert_running();

    fixture.generation = [18; 16];
    fixture.observed = Some(Selection {
        backend: Backend::LiteRt,
        generation: [18; 16],
    });
    assert_eq!(
        activate(&mut fixture, Backend::LiteRt, true).unwrap(),
        fixture.observed.unwrap()
    );

    let mut fixture = Fixture::new();
    fixture.generation = LITERT.generation;
    fixture.observed = Some(Selection {
        generation: [16; 16],
        ..LITERT
    });
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::Pending {
            selection: LITERT,
            reason: PendingReason::NotConfirmed
        })
    ));
    fixture.generation = [18; 16];
    fixture.observed = Some(Selection {
        backend: Backend::Hybrid,
        generation: [18; 16],
    });
    fixture.engine.take();
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::Pending {
            reason: PendingReason::NotConfirmed,
            ..
        })
    ));
    fixture.generation = [19; 16];
    fixture.observed = None;
    fixture.engine.take();
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::Pending {
            reason: PendingReason::NotConfirmed,
            ..
        })
    ));
}
