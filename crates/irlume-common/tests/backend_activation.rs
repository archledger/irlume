// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use irlume_common::{
    backend::{Backend, Selection, SelectionError},
    backend_activation::{activate, ActivationError, ActivationOps, PendingReason},
    AtomicWrite,
};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read as _},
    os::unix::{
        fs::DirBuilderExt as _,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

const BEFORE: Selection = Selection {
    backend: Backend::Hybrid,
    generation: [0; 16],
};
const LITERT: Selection = Selection {
    backend: Backend::LiteRt,
    generation: [17; 16],
};
const RESTORED: Selection = Selection {
    backend: Backend::Hybrid,
    generation: [29; 16],
};

struct Fixture {
    run: PrivateDir,
    authorized: bool,
    supported: bool,
    preflight_ok: bool,
    stop_ok: bool,
    publish_ok: bool,
    sync_ok: bool,
    awaiting_readback: bool,
    readback_fails: bool,
    restart_ok: bool,
    observed: Option<Selection>,
    selected: Result<Selection, SelectionError>,
    generation: [u8; 16],
    listener: Option<UnixListener>,
    service_listener: Option<UnixListener>,
    engine: Option<File>,
    reads: usize,
    writes: usize,
    starts: usize,
}

struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = Path::new("/tmp").join(format!("irlume-ba-{}-{n}", std::process::id()));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Self(dir),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create private fixture: {error}"),
            }
        }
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
            supported: true,
            preflight_ok: true,
            stop_ok: true,
            publish_ok: true,
            sync_ok: true,
            awaiting_readback: false,
            readback_fails: false,
            restart_ok: true,
            observed: Some(LITERT),
            selected: Ok(BEFORE),
            generation: LITERT.generation,
            listener: Some(listener),
            service_listener: Some(service_listener),
            engine: None,
            reads: 0,
            writes: 0,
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
}

impl ActivationOps for Fixture {
    type Writer = File;
    type Fence = File;

    fn authorized(&self) -> bool {
        self.authorized
    }

    fn supported_platform(&mut self) -> bool {
        self.supported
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
            Err(SelectionError::Io(ref error)) => Err(io::Error::from(error.kind()).into()),
        }
    }

    fn new_generation(&mut self) -> io::Result<[u8; 16]> {
        Ok(self.generation)
    }

    fn check_litert_payload(&mut self) -> bool {
        self.preflight_ok
    }

    fn quiesce(&mut self) -> bool {
        if self.stop_ok {
            self.listener.take();
            self.service_listener.take();
            true
        } else {
            false
        }
    }

    fn fence_engines(&mut self) -> Result<File, SelectionError> {
        Ok(lock(self.run.path(), "engine", true)?)
    }

    fn commit(
        &mut self,
        _writer: &File,
        _fence: &File,
        selected: Selection,
    ) -> Result<AtomicWrite, SelectionError> {
        assert!(lock(self.run.path(), "writer", true).is_err());
        assert!(lock(self.run.path(), "engine", false).is_err());
        self.writes += 1;
        if !self.publish_ok {
            return Err(io::Error::other("no publish").into());
        }
        self.selected = Ok(selected);
        Ok(if self.sync_ok {
            AtomicWrite::Durable
        } else {
            self.awaiting_readback = true;
            AtomicWrite::VisibleNotDurable(io::Error::other("directory sync failed"))
        })
    }

    fn restart_and_observe(&mut self, _: Selection) -> Result<Option<Selection>, PendingReason> {
        self.starts += 1;
        assert!(lock(self.run.path(), "writer", true).is_err());
        let engine = lock(self.run.path(), "engine", false).unwrap();
        if !self.restart_ok {
            return Err(PendingReason::StartupFailed);
        }
        let socket = self.run.path().join("socket");
        std::fs::remove_file(&socket).unwrap();
        let listener = UnixListener::bind(socket).unwrap();
        self.service_listener = Some(listener.try_clone().unwrap());
        self.listener = Some(listener);
        self.engine = Some(engine);
        Ok(self.observed)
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

    fixture.preflight_ok = false;
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::Preflight)
    ));
    assert_eq!(fixture.selected.as_ref().unwrap(), &BEFORE);
    assert!(fixture.listener.is_some());
    fixture.assert_stores_untouched();

    fixture.preflight_ok = true;
    fixture.stop_ok = false;
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::Quiescence)
    ));
    assert_eq!(fixture.writes, 0);
    assert_eq!(fixture.starts, 0);

    fixture.stop_ok = true;
    let competing = lock(fixture.run.path(), "engine", false).unwrap();
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::EngineFence(_))
    ));
    assert_eq!(fixture.writes, 0);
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
fn backend_restore_without_daemon_or_payload() {
    let mut fixture = Fixture::new();
    fixture.preflight_ok = false;
    fixture.listener.take();
    fixture.service_listener.take();
    fixture.selected = Err(SelectionError::Invalid);
    fixture.observed = Some(RESTORED);
    fixture.generation = RESTORED.generation;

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
    fixture.supported = false;
    assert!(matches!(
        activate(&mut fixture, Backend::Hybrid, true),
        Err(ActivationError::UnsupportedPlatform)
    ));
    fixture.supported = true;
    fixture.selected = Err(SelectionError::Untrusted);
    assert!(matches!(
        activate(&mut fixture, Backend::Hybrid, true),
        Err(ActivationError::ReadSelection(SelectionError::Untrusted))
    ));
    assert_eq!(fixture.writes, 0);
    assert_eq!(fixture.starts, 0);

    fixture.selected = Err(SelectionError::Invalid);
    assert!(matches!(
        activate(&mut fixture, Backend::LiteRt, true),
        Err(ActivationError::ReadSelection(SelectionError::Invalid))
    ));
    assert!(fixture.listener.is_none());
    assert_eq!(
        activate(&mut fixture, Backend::Hybrid, true).unwrap(),
        RESTORED
    );
    assert_eq!(fixture.selected.as_ref().unwrap(), &RESTORED);
    fixture.assert_stores_untouched();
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
    assert_eq!((fixture.reads, fixture.writes, fixture.starts), (1, 1, 0));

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
    assert_eq!((fixture.reads, fixture.writes, fixture.starts), (3, 2, 0));
    assert!(UnixStream::connect(fixture.run.path().join("socket")).is_err());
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
    assert_eq!((fixture.reads, fixture.writes, fixture.starts), (2, 1, 0));
    assert_eq!(fixture.selected.as_ref().unwrap(), &LITERT);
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
    assert!(fixture.listener.is_none());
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
    assert!(
        fixture.listener.is_some(),
        "invalid generation must not stop services"
    );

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
