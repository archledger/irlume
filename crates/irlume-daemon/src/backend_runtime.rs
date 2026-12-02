// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Process-lifetime selector binding and the independent passive status
//! listener (ADR-0043 §2, §5 and §8).

use crate::connection_slots::ConnectionSlots;
use irlume_common::backend_env::{check_payload_env, unrelated_keys};
use irlume_common::backend_platform::installed_family;
use irlume_common::{
    backend::{
        read_selection, try_backend_lease, Backend, BackendLease, BackendLeaseKind, Selection,
        SelectionError, SELECTION_PATH,
    },
    backend_receipt::Receipt,
    backend_status::{self, BackendStatus, STATUS_PATH},
};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::{
    fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _},
    net::{UnixListener, UnixStream},
};
use std::path::Path;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

/// What a stock start-up says when a record has no lease to stand on.
const BASE_PACKAGE: &str = "backend selection requires the supported base package";
/// ...and when an explicit LiteRT selection did not come from the packaged
/// socket.
const PACKAGED_SOCKET: &str = "explicit backend selection requires the packaged activation socket";

pub(super) struct AppliedSelection {
    pub(super) selection: Selection,
    lease: Option<BackendLease>,
}

/// Clears readiness when the worker that owns the engine ends, so the
/// passive status socket cannot report a ready engine with no worker behind
/// it. Only an explicit selection installs it; the default path is unchanged.
pub(super) struct WorkerReadiness(pub(super) Arc<AtomicBool>);

impl Drop for WorkerReadiness {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The fixed facts a stock start-up binds, in the order ADR-0043 §2 fixes.
/// The installed system answers through the production paths; a test
/// records the order they are asked in.
trait StartupOps {
    /// The shared engine lease, held for the process lifetime.
    type Lease;

    /// Whether a receipt is installed at its path. Presence alone: a host
    /// with no record must not depend on what the receipt says.
    ///
    /// # Errors
    /// Fails only when the path cannot be looked at.
    fn receipt_installed(&mut self) -> io::Result<bool>;

    /// Whether a record is at the selector's path, by one lookup of the
    /// path itself: no directory is trusted for it. Asked only without a
    /// receipt.
    ///
    /// # Errors
    /// Fails for any error but a missing path.
    fn record_present(&mut self) -> io::Result<bool>;

    /// Take the shared engine lease. `Ok(None)` when the trusted
    /// configuration directory does not exist, so nothing holds a lease.
    ///
    /// # Errors
    /// Contention, an untrusted path and I/O failure are all fatal, and the
    /// error names the lock file. Only an untrusted path or lock file also
    /// names its repair.
    fn take_lease(&mut self) -> io::Result<Option<Self::Lease>>;

    /// Read the selector once.
    ///
    /// # Errors
    /// An invalid record and an untrusted path are errors, never the default.
    fn read_selector(&mut self) -> Result<Selection, SelectionError>;

    /// Prove the receipt is valid for this platform and layout and that the
    /// running image is the one it names.
    ///
    /// # Errors
    /// Refuses any other platform, layout or image.
    fn verify_image(&mut self) -> io::Result<()>;

    /// Check the environment against the payload contract, journaling the
    /// unrelated `IRLUME_*` and TPM variables by name.
    ///
    /// # Errors
    /// Refuses a value outside its row of the contract.
    fn payload_environment(&mut self) -> io::Result<()>;
}

/// A bound start-up: what the engine must be, and the lease held for it.
#[derive(Debug)]
struct Applied<Lease> {
    selection: Selection,
    lease: Option<Lease>,
}

impl AppliedSelection {
    /// Enter before reading any supported selector or opening any work
    /// socket. A daemon that is not root, or that does not serve the stock
    /// socket, keeps the stock path and reads nothing.
    pub(super) fn load(socket: &str, inherited: Option<&UnixListener>) -> io::Result<Self> {
        // SAFETY: geteuid takes no arguments and does not change credentials.
        let stock = unsafe { libc::geteuid() } == 0
            && serves_stock_socket(socket, inherited.map(stock_address));
        if !stock {
            return Ok(Self::legacy());
        }
        let applied = bind(&mut Installed, inherited.is_some_and(stock_listener))?;
        Ok(Self {
            selection: applied.selection,
            lease: applied.lease,
        })
    }

    fn legacy() -> Self {
        Self {
            selection: Selection::default(),
            lease: None,
        }
    }

    /// Serve the passive status socket for the rest of the process. Only a
    /// daemon that holds a lease has a selection to report, so only that
    /// daemon binds it.
    pub(super) fn start_status(&self, ready: Arc<AtomicBool>) -> io::Result<()> {
        if self.lease.is_none() {
            return Ok(());
        }
        let listener = bind_status(Path::new(STATUS_PATH), 0)?;
        listener.set_nonblocking(true)?;
        let selected = self.selection;
        let answer = move |stream: UnixStream| {
            // Observed once the request frame is read, not at accept: a LiteRT
            // panic rebuild clears readiness in between, and a reply that
            // carries the earlier Ready would outlive it.
            let _ = backend_status::answer(&stream, Instant::now() + STATUS_BUDGET, || {
                observe_ready(
                    selected,
                    ready.load(Ordering::Acquire),
                    crate::ACTIVE_FACE_SELECTION.get().copied(),
                )
            });
        };
        std::thread::Builder::new()
            .name("irlume-backend-status".into())
            .spawn(move || {
                let slots = Arc::new(ConnectionSlots::with_limits(
                    STATUS_TOTAL,
                    STATUS_ROOT_RESERVED,
                    STATUS_PER_ACCOUNT,
                ));
                serve_status(&slots, || accept(&listener).map(Some), answer);
            })?;
        Ok(())
    }
}

/// Bind a stock start-up to its selection.
fn bind<O: StartupOps>(ops: &mut O, packaged_listener: bool) -> io::Result<Applied<O::Lease>> {
    if !ops.receipt_installed()? {
        // Without a receipt no record can be honoured, and the trusted walk
        // buys nothing. One lookup of the record path, as the shipped daemon
        // did: a host that never opted in must not become stricter.
        return if ops.record_present()? {
            Err(io::Error::other(BASE_PACKAGE))
        } else {
            Ok(Applied {
                selection: Selection::default(),
                lease: None,
            })
        };
    }
    // With a receipt the lease comes first, and nothing reads the selector
    // before it is held.
    let lease = ops.take_lease()?;
    let selection = ops.read_selector().map_err(io::Error::other)?;
    if selection == Selection::default() {
        // Absent: the stock Hybrid engine. No platform, unit, image or
        // environment check runs.
        return Ok(Applied { selection, lease });
    }
    // A record without a lease has no base package to stand on.
    let Some(lease) = lease else {
        return Err(io::Error::other(BASE_PACKAGE));
    };
    match selection.backend {
        // Generation binding only, and no check the default path lacks.
        Backend::Hybrid => Ok(Applied {
            selection,
            lease: Some(lease),
        }),
        Backend::LiteRt => {
            if !packaged_listener {
                return Err(io::Error::other(PACKAGED_SOCKET));
            }
            ops.verify_image()?;
            ops.payload_environment()?;
            Ok(Applied {
                selection,
                lease: Some(lease),
            })
        }
    }
}

/// The installed system, read through the production paths.
struct Installed;

impl StartupOps for Installed {
    type Lease = BackendLease;

    fn receipt_installed(&mut self) -> io::Result<bool> {
        Receipt::present()
    }

    fn record_present(&mut self) -> io::Result<bool> {
        match std::fs::symlink_metadata(SELECTION_PATH) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn take_lease(&mut self) -> io::Result<Option<BackendLease>> {
        try_backend_lease(BackendLeaseKind::EngineShared).map_err(lease_refusal)
    }

    fn read_selector(&mut self) -> Result<Selection, SelectionError> {
        read_selection(Path::new(SELECTION_PATH))
    }

    fn verify_image(&mut self) -> io::Result<()> {
        let receipt = Receipt::installed()?.ok_or_else(|| io::Error::other(BASE_PACKAGE))?;
        let packaged = receipt.verify_installed_files()?.metadata()?;
        let running = std::fs::metadata("/proc/self/exe")?;
        if (packaged.dev(), packaged.ino()) != (running.dev(), running.ino()) {
            return Err(io::Error::other(
                "running daemon does not match the base package receipt",
            ));
        }
        Ok(())
    }

    fn payload_environment(&mut self) -> io::Result<()> {
        let environment: Vec<(std::ffi::OsString, std::ffi::OsString)> =
            std::env::vars_os().collect();
        for key in unrelated_keys(environment.iter().cloned()) {
            // By name, never by value: a TPM transport or handle may be sensitive.
            irlume_common::jout_info!(
                "irlumed: explicit LiteRT selection with unrelated environment variable {}",
                crate::journal_safe(&key.to_string_lossy())
            );
        }
        check_payload_env(environment, installed_family()?.units).map_err(|refused| {
            io::Error::other(format!(
                "explicit LiteRT selection requires the payload environment: {}",
                refused.subject()
            ))
        })
    }
}

/// The error for a lease that could not be taken, worded for what happened.
/// Contention means a switch transaction holds the lock file exclusively:
/// the journal line says a backend change is in progress and names no
/// repair, because removing the file then would let the next start lock a
/// new inode while the transaction holds the old one. The removal repair
/// belongs to a malformed lock file alone (ADR-0043 §3.1); any other
/// failure, an untrusted directory included, names the lock file and no repair.
fn lease_refusal(error: SelectionError) -> io::Error {
    let line = match &error {
        SelectionError::Io(cause) if cause.kind() == io::ErrorKind::WouldBlock => format!(
            "the shared engine lease could not be taken ({error}): another process holds it, \
             so a backend change is in progress"
        ),
        // The error names the lock file, from the path the check refused.
        SelectionError::MalformedLockFile { .. } => format!(
            "the shared engine lease could not be taken ({error}): one with another type, \
             owner, link count or mode is refused, and the repair is to remove it as root \
             while irlumed is stopped"
        ),
        _ => format!(
            "the shared engine lease could not be taken ({error}). Its lock file is {}",
            irlume_common::backend::ENGINE_LOCK_PATH
        ),
    };
    io::Error::other(line)
}

/// Whether the daemon serves the stock socket: the listener it inherited
/// when there is one, whatever `IRLUME_SOCKET` names beside it, and otherwise
/// the configured path. A daemon that inherits a private listener keeps the
/// legacy path and reads nothing, as one does that names a private path.
/// Paths compare by component, as [`stock_address`] compares them: `.` and
/// repeated separators drop out, and a path with `..` stays private.
fn serves_stock_socket(configured: &str, inherited: Option<bool>) -> bool {
    match inherited {
        Some(stock) => stock,
        None => Path::new(configured) == Path::new(irlume_common::SOCKET_PATH),
    }
}

fn observe_ready(selected: Selection, ready: bool, built: Option<Selection>) -> BackendStatus {
    if let Some(built) = built.filter(|applied| ready && *applied == selected) {
        BackendStatus::ready(built)
    } else {
        BackendStatus::starting()
    }
}

fn stock_address(listener: &UnixListener) -> bool {
    listener
        .local_addr()
        .ok()
        .as_ref()
        .and_then(std::os::unix::net::SocketAddr::as_pathname)
        == Some(Path::new(irlume_common::SOCKET_PATH))
}

fn stock_listener(listener: &UnixListener) -> bool {
    if !stock_address(listener) {
        return false;
    }
    let mut accepts: libc::c_int = 0;
    let size = std::mem::size_of_val(&accepts) as libc::socklen_t;
    let mut len = size;
    // SAFETY: listener owns the live socket, with sufficient output storage.
    let result = unsafe {
        libc::getsockopt(
            listener.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            std::ptr::from_mut(&mut accepts).cast(),
            &mut len,
        )
    };
    result == 0 && len == size && accepts == 1
}

/// Slots of the passive status listener: how many connections it serves at
/// once, how many of those only root may take, and how many one uid may
/// hold. The exchange lasts milliseconds, so the caps are small.
const STATUS_TOTAL: usize = 16;
const STATUS_ROOT_RESERVED: usize = 4;
const STATUS_PER_ACCOUNT: usize = 4;
/// The whole budget of one exchange.
const STATUS_BUDGET: Duration = Duration::from_millis(200);
/// How long the accept loop pauses after an error, so a failing accept
/// cannot spin.
const ACCEPT_RETRY: Duration = Duration::from_millis(50);

/// One accepted connection and the uid its credentials name.
struct Connection {
    stream: UnixStream,
    uid: Option<u32>,
}

/// The passive status listener's accept loop. A connection takes a slot at
/// accept and its own thread, so no reader waits behind another and root
/// keeps its reserve whatever other accounts hold. A refused connection is
/// closed without being read: a client that has sent its frame then reads a
/// reset or an end of file, either of which it reports as unconfirmed. An
/// accept error is logged, bounded, and the loop goes on.
///
/// `next` yields the next connection; `Ok(None)` ends the loop, which only a
/// test asks for.
fn serve_status(
    slots: &Arc<ConnectionSlots>,
    mut next: impl FnMut() -> io::Result<Option<Connection>>,
    answer: impl Fn(UnixStream) + Send + Clone + 'static,
) {
    let (refused, failed) = (AtomicU64::new(0), AtomicU64::new(0));
    loop {
        let connection = match next() {
            Ok(Some(connection)) => connection,
            Ok(None) => break,
            Err(error) => {
                // One failed accept must not end status for the life of the
                // process.
                bounded(
                    &failed,
                    format!(
                        "irlumed: passive backend status could not accept a connection ({error}); continuing"
                    ),
                );
                std::thread::sleep(ACCEPT_RETRY);
                continue;
            }
        };
        let slot = match slots.take(connection.uid) {
            Ok(slot) => slot,
            Err(refusal) => {
                bounded(
                    &refused,
                    format!(
                        "irlumed: passive backend status refused a connection ({})",
                        refusal.message()
                    ),
                );
                continue;
            }
        };
        let answer = answer.clone();
        if let Err(error) = std::thread::Builder::new()
            .name("irlume-backend-status-peer".into())
            .spawn(move || {
                let _slot = slot;
                answer(connection.stream);
            })
        {
            bounded(
                &failed,
                format!("irlumed: passive backend status could not start a reply thread ({error})"),
            );
        }
    }
}

/// Journal the first of a kind and then every hundredth, so a peer that
/// keeps failing cannot flood the journal.
fn bounded(seen: &AtomicU64, line: String) {
    let count = seen.fetch_add(1, Ordering::Relaxed) + 1;
    if report(count) {
        irlume_common::jout_warn!("{line} ({count} so far)");
    }
}

/// Whether the `count`-th event of one kind is journaled.
fn report(count: u64) -> bool {
    count == 1 || count % 100 == 0
}

/// Wait for the next connection and read its credentials. A nonblocking
/// listener with `poll` keeps one idle peer from holding the loop.
fn accept(listener: &UnixListener) -> io::Result<Connection> {
    let mut poller = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: `poll` reads one descriptor entry and writes only its own
        // event word.
        let ready = unsafe { libc::poll(std::ptr::from_mut(&mut poller).cast(), 1, -1) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
            continue;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let uid = peer_uid(&stream);
                return Ok(Connection { stream, uid });
            }
            // Readable when polled, nothing to take now: look again.
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
}

/// The uid at the other end, or `None` when its credentials cannot be read.
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let expected = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = expected;
    // SAFETY: the live stream owns its descriptor, and both outputs have the
    // size `getsockopt` is told.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut credentials).cast(),
            &mut len,
        )
    };
    (result == 0 && len == expected).then_some(credentials.uid)
}

/// Bind the status endpoint beside a directory `owner` trusts, replacing a
/// socket an earlier daemon left. It is bound under a staging name and
/// renamed into place, so no client meets a name with no listener behind it.
fn bind_status(path: &Path, owner: u32) -> io::Result<UnixListener> {
    let dir = std::fs::symlink_metadata(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    if !dir.is_dir() || dir.uid() != owner || dir.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() && meta.uid() == owner => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => return Err(io::ErrorKind::PermissionDenied.into()),
        Err(error) => return Err(error),
    }
    let staging = path.with_extension(format!("sock.{}", std::process::id()));
    let listener = UnixListener::bind(&staging)?;
    let publish = std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o666))
        .and_then(|()| std::fs::rename(&staging, path));
    if publish.is_err() {
        let _ = std::fs::remove_file(&staging);
    }
    publish.map(|()| listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::ffi::{CStr, CString, OsStr};
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::PathBuf;
    use std::sync::Mutex;

    const LITERT: Selection = Selection {
        backend: Backend::LiteRt,
        generation: [9; 16],
    };

    #[test]
    fn backend_status_reports_starting_until_the_worker_publishes_this_selection() {
        let selected = Selection::default();
        let stale = Selection {
            generation: [5; 16],
            ..selected
        };
        for (ready, built) in [
            (true, None),
            (false, Some(selected)),
            (true, Some(stale)),
            (false, Some(stale)),
            (false, None),
        ] {
            assert_eq!(
                observe_ready(selected, ready, built),
                BackendStatus::starting(),
                "({ready}, {built:?})"
            );
            assert!(!observe_ready(selected, ready, built).confirmed(selected));
        }
        assert_eq!(
            observe_ready(selected, true, Some(selected)),
            BackendStatus::ready(selected)
        );
    }

    /// Answers each step from fixed facts and records the order they are
    /// asked in.
    #[derive(Default)]
    struct Recorder {
        calls: Vec<&'static str>,
        receipt: Option<io::Result<bool>>,
        present: Option<io::Result<bool>>,
        lease: Option<io::Result<Option<()>>>,
        selector: Option<Result<Selection, SelectionError>>,
        image: Option<io::Result<()>>,
        environment: Option<io::Result<()>>,
    }

    impl StartupOps for Recorder {
        type Lease = ();

        fn receipt_installed(&mut self) -> io::Result<bool> {
            self.calls.push("receipt");
            self.receipt.take().unwrap_or(Ok(true))
        }

        fn record_present(&mut self) -> io::Result<bool> {
            self.calls.push("present");
            self.present.take().unwrap_or(Ok(false))
        }

        fn take_lease(&mut self) -> io::Result<Option<()>> {
            self.calls.push("lease");
            self.lease.take().unwrap_or(Ok(Some(())))
        }

        fn read_selector(&mut self) -> Result<Selection, SelectionError> {
            self.calls.push("selector");
            self.selector.take().unwrap_or(Ok(Selection::default()))
        }

        fn verify_image(&mut self) -> io::Result<()> {
            self.calls.push("image");
            self.image.take().unwrap_or(Ok(()))
        }

        fn payload_environment(&mut self) -> io::Result<()> {
            self.calls.push("environment");
            self.environment.take().unwrap_or(Ok(()))
        }
    }

    fn run(recorder: &mut Recorder, packaged_listener: bool) -> io::Result<Applied<()>> {
        bind(recorder, packaged_listener)
    }

    #[test]
    fn backend_startup_takes_the_lease_before_it_reads_the_selector() {
        let mut recorder = Recorder {
            selector: Some(Ok(LITERT)),
            ..Recorder::default()
        };
        let applied = run(&mut recorder, true).unwrap();
        assert_eq!(applied.selection, LITERT);
        assert!(applied.lease.is_some());
        assert_eq!(
            recorder.calls,
            ["receipt", "lease", "selector", "image", "environment"]
        );
    }

    #[test]
    fn backend_startup_without_a_receipt_never_walks_the_selector() {
        // No record can be honoured without a receipt, so the trusted walk
        // buys nothing: a configuration directory it would refuse must not
        // stop a host that never opted in.
        let mut recorder = Recorder {
            receipt: Some(Ok(false)),
            selector: Some(Err(SelectionError::Untrusted)),
            ..Recorder::default()
        };
        let applied = run(&mut recorder, true).unwrap();
        assert_eq!(applied.selection, Selection::default());
        assert!(applied.lease.is_none());
        assert!(
            !recorder.calls.contains(&"selector"),
            "{:?}",
            recorder.calls
        );
    }

    #[test]
    fn backend_startup_reads_an_absent_selector_without_any_litert_check() {
        let mut recorder = Recorder::default();
        let applied = run(&mut recorder, false).unwrap();
        assert_eq!(applied.selection, Selection::default());
        assert!(
            applied.lease.is_some(),
            "the lease is held, so the status socket runs"
        );
        assert_eq!(recorder.calls, ["receipt", "lease", "selector"]);
        assert_eq!(
            recorder
                .calls
                .iter()
                .filter(|call| **call == "selector")
                .count(),
            1,
            "the selector is read once"
        );
    }

    #[test]
    fn backend_startup_binds_a_hybrid_record_with_its_generation_only() {
        let mut recorder = Recorder {
            selector: Some(Ok(Selection {
                backend: Backend::Hybrid,
                generation: [9; 16],
            })),
            ..Recorder::default()
        };
        // The packaged listener is not asked for either.
        let applied = run(&mut recorder, false).unwrap();
        assert_eq!(applied.selection.generation, [9; 16]);
        assert!(applied.lease.is_some());
        assert_eq!(recorder.calls, ["receipt", "lease", "selector"]);
    }

    #[test]
    fn backend_startup_refuses_a_hybrid_record_without_a_receipt() {
        // A record of either backend needs the base package. It is not read
        // to learn which one it names.
        let hybrid = Selection {
            backend: Backend::Hybrid,
            generation: [9; 16],
        };
        let mut recorder = Recorder {
            receipt: Some(Ok(false)),
            present: Some(Ok(true)),
            selector: Some(Ok(hybrid)),
            ..Recorder::default()
        };
        assert_eq!(
            run(&mut recorder, true).unwrap_err().to_string(),
            BASE_PACKAGE
        );
        assert_eq!(recorder.calls, ["receipt", "present"]);
    }

    #[test]
    fn backend_startup_refuses_litert_without_the_packaged_listener() {
        let mut recorder = Recorder {
            selector: Some(Ok(LITERT)),
            ..Recorder::default()
        };
        let refused = run(&mut recorder, false).unwrap_err();
        assert_eq!(refused.to_string(), PACKAGED_SOCKET);
        assert_eq!(
            recorder.calls,
            ["receipt", "lease", "selector"],
            "no receipt or environment check runs first"
        );
    }

    #[test]
    fn backend_startup_fails_closed_for_a_record_without_a_lease() {
        // Without a receipt no lease is taken and no directory is walked: a
        // record at the path, of any kind, is refused.
        let mut recorder = Recorder {
            receipt: Some(Ok(false)),
            present: Some(Ok(true)),
            selector: Some(Ok(LITERT)),
            ..Recorder::default()
        };
        assert_eq!(
            run(&mut recorder, true).unwrap_err().to_string(),
            BASE_PACKAGE
        );
        assert_eq!(recorder.calls, ["receipt", "present"]);

        // Without a receipt and without a record, the stock engine and no
        // lease.
        let mut recorder = Recorder {
            receipt: Some(Ok(false)),
            ..Recorder::default()
        };
        let applied = run(&mut recorder, false).unwrap();
        assert_eq!(applied.selection, Selection::default());
        assert!(applied.lease.is_none());
        assert_eq!(recorder.calls, ["receipt", "present"]);

        // A directory nothing has provisioned holds no lease either.
        let mut recorder = Recorder {
            lease: Some(Ok(None)),
            selector: Some(Ok(LITERT)),
            ..Recorder::default()
        };
        assert_eq!(
            run(&mut recorder, true).unwrap_err().to_string(),
            BASE_PACKAGE
        );
        assert_eq!(recorder.calls, ["receipt", "lease", "selector"]);

        // With no record, the same host runs the stock engine without a
        // lease.
        let mut recorder = Recorder {
            lease: Some(Ok(None)),
            ..Recorder::default()
        };
        let applied = run(&mut recorder, false).unwrap();
        assert_eq!(applied.selection, Selection::default());
        assert!(applied.lease.is_none());
    }

    #[test]
    fn backend_startup_treats_lease_trouble_as_fatal_before_any_read() {
        // Contention is fatal...
        let mut recorder = Recorder {
            lease: Some(Err(io::Error::from(io::ErrorKind::WouldBlock))),
            // ...and the selector is never reached to answer either way.
            selector: Some(Err(SelectionError::Invalid)),
            ..Recorder::default()
        };
        assert!(run(&mut recorder, true).is_err());
        assert_eq!(
            recorder.calls,
            ["receipt", "lease"],
            "nothing is read from the selector without the lease held"
        );

        // So is an untrusted lock file.
        let mut recorder = Recorder {
            lease: Some(Err(io::Error::other("untrusted lock file"))),
            ..Recorder::default()
        };
        assert!(run(&mut recorder, true).is_err());
        assert_eq!(recorder.calls, ["receipt", "lease"]);
    }

    #[test]
    fn an_inherited_listener_decides_whether_the_daemon_serves_the_stock_socket() {
        let stock = irlume_common::SOCKET_PATH;
        let private = "/run/irlume-private.sock";
        // No listener: the configured path decides.
        assert!(serves_stock_socket(stock, None));
        assert!(!serves_stock_socket(private, None));
        // A listener: what it is decides, beside whatever the variable names.
        assert!(serves_stock_socket(private, Some(true)));
        assert!(!serves_stock_socket(stock, Some(false)));
    }

    #[test]
    fn an_equivalent_spelling_of_the_stock_socket_is_the_stock_socket() {
        assert_eq!(irlume_common::SOCKET_PATH, "/run/irlume.sock");
        for stock in [
            "/run/./irlume.sock",
            "//run/irlume.sock",
            "/run//irlume.sock",
        ] {
            assert!(serves_stock_socket(stock, None), "{stock}");
        }
        for private in [
            "/run/../run/irlume.sock",
            "/run/irlume.sockx",
            "/run/other/irlume.sock",
            "run/irlume.sock",
        ] {
            assert!(!serves_stock_socket(private, None), "{private}");
        }
    }

    #[test]
    fn backend_lease_refusal_names_the_lock_file_and_the_repair() {
        let refusal = lease_refusal(SelectionError::MalformedLockFile {
            path: Path::new(irlume_common::backend::ENGINE_LOCK_PATH).to_path_buf(),
        })
        .to_string();
        assert_eq!(
            refusal
                .matches(irlume_common::backend::ENGINE_LOCK_PATH)
                .count(),
            1,
            "the lock file is named once: {refusal}"
        );
        assert!(refusal.contains("remove it as root"), "{refusal}");
        assert!(
            refusal.contains("another type, owner, link count or mode"),
            "{refusal}"
        );
        assert!(
            refusal.contains("malformed inference backend lock file"),
            "{refusal}"
        );
    }

    #[test]
    fn backend_lease_refusal_for_an_untrusted_directory_names_no_repair() {
        // Removing the lock file does not repair the directory above it.
        let refusal = lease_refusal(SelectionError::Untrusted).to_string();
        assert!(
            refusal.contains(irlume_common::backend::ENGINE_LOCK_PATH),
            "{refusal}"
        );
        assert!(
            refusal.contains("untrusted inference backend selection"),
            "{refusal}"
        );
        assert!(!refusal.contains("remove it"), "{refusal}");
    }

    #[test]
    fn backend_lease_refusal_for_contention_names_no_repair() {
        // Contention: a switch transaction holds the lock file exclusively.
        // Removing it then would let the next start lock a new inode while
        // the transaction holds the old one.
        let refusal = lease_refusal(SelectionError::Io(io::Error::from(
            io::ErrorKind::WouldBlock,
        )))
        .to_string();
        assert!(
            refusal.contains("a backend change is in progress"),
            "{refusal}"
        );
        assert!(!refusal.contains("remove it"), "{refusal}");
    }

    #[test]
    fn backend_lease_refusal_for_any_other_failure_names_no_repair() {
        let refusal = lease_refusal(SelectionError::Io(io::Error::from(
            io::ErrorKind::PermissionDenied,
        )))
        .to_string();
        assert!(
            refusal.contains(irlume_common::backend::ENGINE_LOCK_PATH),
            "{refusal}"
        );
        assert!(!refusal.contains("remove it"), "{refusal}");
    }

    #[test]
    fn backend_startup_takes_a_failed_lookup_as_fatal() {
        // The other lookup errors are fatal: for the receipt, and for the
        // record that is looked up without one. Neither may read as absent.
        let mut recorder = Recorder {
            receipt: Some(Err(io::Error::other("receipt path unreadable"))),
            ..Recorder::default()
        };
        assert_eq!(
            run(&mut recorder, true).unwrap_err().to_string(),
            "receipt path unreadable"
        );
        assert_eq!(recorder.calls, ["receipt"]);

        let mut recorder = Recorder {
            receipt: Some(Ok(false)),
            present: Some(Err(io::Error::other("record path unreadable"))),
            ..Recorder::default()
        };
        assert_eq!(
            run(&mut recorder, true).unwrap_err().to_string(),
            "record path unreadable"
        );
        assert_eq!(recorder.calls, ["receipt", "present"]);
    }

    #[test]
    fn backend_startup_fails_closed_on_the_image_and_the_environment_for_litert() {
        let mut recorder = Recorder {
            selector: Some(Ok(LITERT)),
            image: Some(Err(io::Error::other("another image"))),
            ..Recorder::default()
        };
        assert!(run(&mut recorder, true).is_err());
        assert_eq!(recorder.calls, ["receipt", "lease", "selector", "image"]);

        let mut recorder = Recorder {
            selector: Some(Ok(LITERT)),
            environment: Some(Err(io::Error::other("IRLUME_PAD_IR"))),
            ..Recorder::default()
        };
        assert!(run(&mut recorder, true).is_err());
        assert_eq!(
            recorder.calls,
            ["receipt", "lease", "selector", "image", "environment"]
        );

        // An invalid or untrusted record is refused before its backend is
        // even looked at.
        for error in [SelectionError::Invalid, SelectionError::Untrusted] {
            let mut recorder = Recorder {
                selector: Some(Err(error)),
                ..Recorder::default()
            };
            assert!(run(&mut recorder, true).is_err());
            assert_eq!(recorder.calls, ["receipt", "lease", "selector"]);
        }
    }

    #[test]
    fn backend_status_journals_the_first_refusal_and_then_every_hundredth() {
        assert!((1..=300)
            .filter(|count| report(*count))
            .eq([1, 100, 200, 300]));
    }

    /// A private directory from `mkdtemp` with a listener for the status
    /// loop. Its owner stands in for root through the `owner` argument.
    struct StatusFixture {
        dir: PathBuf,
        listener: UnixListener,
    }

    impl StatusFixture {
        fn new() -> Self {
            let template = std::env::temp_dir().join("irlume-backend-status-XXXXXX");
            let mut template = CString::new(template.as_os_str().as_bytes())
                .unwrap()
                .into_bytes_with_nul();
            // SAFETY: mkdtemp receives a writable, NUL-terminated template.
            assert!(!unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null());
            let dir = PathBuf::from(OsStr::from_bytes(
                CStr::from_bytes_with_nul(&template).unwrap().to_bytes(),
            ));
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            let listener = UnixListener::bind(dir.join("status.sock")).unwrap();
            listener.set_nonblocking(true).unwrap();
            Self { dir, listener }
        }

        fn path(&self) -> PathBuf {
            self.dir.join("status.sock")
        }
    }

    impl Drop for StatusFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// The status loop on its own thread, until the test ends.
    struct Served {
        path: PathBuf,
        done: Arc<AtomicBool>,
        server: Option<std::thread::JoinHandle<()>>,
        /// The loop's own pool, so a test can wait for a slot to be free.
        slots: Arc<ConnectionSlots>,
    }

    impl Served {
        fn start(
            fixture: &StatusFixture,
            mut next: impl FnMut() -> io::Result<Option<Connection>> + Send + 'static,
            answer: impl Fn(UnixStream) + Send + Clone + 'static,
        ) -> Self {
            let path = fixture.path();
            let listener = fixture.listener.try_clone().unwrap();
            let done = Arc::new(AtomicBool::new(false));
            let stop = Arc::clone(&done);
            let slots = Arc::new(ConnectionSlots::with_limits(
                STATUS_TOTAL,
                STATUS_ROOT_RESERVED,
                STATUS_PER_ACCOUNT,
            ));
            let served_slots = Arc::clone(&slots);
            let server = std::thread::Builder::new()
                .name("status-test-server".into())
                .spawn(move || {
                    // The listener stays alive as long as the loop.
                    let _listener = listener;
                    serve_status(
                        &slots,
                        move || {
                            if stop.load(Ordering::Acquire) {
                                Ok(None)
                            } else {
                                next()
                            }
                        },
                        answer,
                    )
                })
                .unwrap();
            Self {
                path,
                done,
                server: Some(server),
                slots: served_slots,
            }
        }

        /// One status exchange: the reply line, or `None` when the
        /// connection ended without a reply. A refusal closes the connection
        /// unread, so the client meets an end of file or a reset; a timeout
        /// is a failure, not a refusal.
        fn ask(&self) -> Option<String> {
            let mut stream = UnixStream::connect(&self.path).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            // A refused peer is closed unread. If it is already gone, the
            // write itself fails, and that is the refusal too.
            let sent = stream
                .write_all(b"\"BackendStatus\"\n")
                .and_then(|()| stream.shutdown(std::net::Shutdown::Write));
            if let Err(error) = sent {
                return match error.kind() {
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => None,
                    _ => panic!("the status frame was not sent: {error}"),
                };
            }
            let mut reply = String::new();
            match BufReader::new(stream).read_line(&mut reply) {
                Ok(_) if reply.is_empty() => None,
                Ok(_) => Some(reply),
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => None,
                Err(error) => panic!("no reply and no refusal: {error}"),
            }
        }

        fn stop(&mut self) {
            self.done.store(true, Ordering::Release);
            // Wake a loop that is waiting for a connection.
            let _ = UnixStream::connect(&self.path);
            if let Some(server) = self.server.take() {
                server.join().unwrap();
            }
        }
    }

    impl Drop for Served {
        fn drop(&mut self) {
            self.stop();
        }
    }

    /// A ready reply through the production frame.
    fn reply(stream: UnixStream) {
        let _ = backend_status::answer(&stream, Instant::now() + STATUS_BUDGET, || {
            BackendStatus::ready(LITERT)
        });
    }

    /// Wait for `condition`, for as long as many exchanges' budgets allow.
    fn until(condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(
                Instant::now() < deadline,
                "the status loop did not catch up"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The status loop's connections as a test assigns them uids, with the
    /// counts the test waits on.
    #[derive(Default)]
    struct Peers {
        accepted: Arc<AtomicU64>,
        entered: Arc<AtomicU64>,
        left: Arc<AtomicU64>,
        release: Arc<AtomicBool>,
    }

    impl Peers {
        /// Start the loop. Each accepted connection takes the next uid from
        /// `labels`; the first `held` connections keep their slots until
        /// [`Self::let_go`], and every other one gets a ready reply.
        fn start(
            &self,
            fixture: &StatusFixture,
            labels: VecDeque<Option<u32>>,
            held: u64,
        ) -> Served {
            let labels = Arc::new(Mutex::new(labels));
            let poll = fixture.listener.try_clone().unwrap();
            let (accepted, entered, left, release) = (
                Arc::clone(&self.accepted),
                Arc::clone(&self.entered),
                Arc::clone(&self.left),
                Arc::clone(&self.release),
            );
            Served::start(
                fixture,
                move || {
                    let connection = accept(&poll)?;
                    accepted.fetch_add(1, Ordering::SeqCst);
                    Ok(Some(Connection {
                        uid: labels.lock().unwrap().pop_front().flatten(),
                        stream: connection.stream,
                    }))
                },
                move |stream: UnixStream| {
                    if entered.fetch_add(1, Ordering::SeqCst) < held {
                        while !release.load(Ordering::Acquire) {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    } else {
                        reply(stream);
                    }
                    left.fetch_add(1, Ordering::SeqCst);
                },
            )
        }

        /// Connect, and wait until the loop has taken `n` connections.
        fn hold(&self, path: &Path, n: u64) -> UnixStream {
            let stream = UnixStream::connect(path).unwrap();
            self.taken(n);
            stream
        }

        fn taken(&self, n: u64) {
            until(|| self.accepted.load(Ordering::SeqCst) >= n);
        }

        fn let_go(&self) {
            self.release.store(true, Ordering::Release);
        }
    }

    #[test]
    fn backend_status_binds_only_beside_a_trusted_directory() {
        let fixture = StatusFixture::new();
        let owner = std::fs::metadata(&fixture.dir).unwrap().uid();
        let path = fixture.dir.join("bound.sock");

        let listener = bind_status(&path, owner).unwrap();
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.mode() & 0o777, 0o666, "any local account may read it");
        assert_eq!(meta.uid(), owner);
        assert_eq!(
            std::fs::read_dir(&fixture.dir).unwrap().count(),
            2,
            "the staging name is renamed into place"
        );
        // A socket an earlier daemon left is replaced.
        drop(listener);
        let _again = bind_status(&path, owner).unwrap();
        let _ = bind_status(&path, owner).unwrap();

        // Another owner for the directory is refused, and so is a directory
        // that group or others can write.
        assert_eq!(
            bind_status(&path, owner ^ 1).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        for mode in [0o775, 0o757] {
            std::fs::set_permissions(&fixture.dir, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                bind_status(&path, owner).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied,
                "{mode:o}"
            );
        }
        std::fs::set_permissions(&fixture.dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        // An entry that is not a socket is never replaced.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"not a socket").unwrap();
        assert_eq!(
            bind_status(&path, owner).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"not a socket");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(bind_status(&path, owner).is_err());
    }

    #[test]
    fn backend_status_serves_root_while_unprivileged_peers_hold_their_slots() {
        let fixture = StatusFixture::new();
        // Three accounts at their cap fill every slot that non-root peers
        // share.
        let shared = (STATUS_TOTAL - STATUS_ROOT_RESERVED) as u64;
        assert_eq!(shared as usize % STATUS_PER_ACCOUNT, 0);
        let mut labels: VecDeque<Option<u32>> = (0..shared)
            .map(|n| Some(1 + (n / STATUS_PER_ACCOUNT as u64) as u32))
            .collect();
        // Then one more unprivileged peer, then root.
        labels.extend([Some(9), Some(0)]);
        let peers = Peers::default();
        let mut served = peers.start(&fixture, labels, shared);

        let mut held = Vec::new();
        for n in 1..=shared {
            held.push(peers.hold(&served.path, n));
        }
        until(|| peers.entered.load(Ordering::SeqCst) == shared);

        // The shared pool is full: another unprivileged peer is closed
        // without a reply...
        assert!(
            served.ask().is_none(),
            "a peer beyond the shared pool is refused"
        );
        until(|| peers.accepted.load(Ordering::SeqCst) == shared + 1);
        // ...and root is answered from its reserve within the CLI's budget.
        let started = Instant::now();
        let reply = served.ask();
        assert!(
            reply
                .as_deref()
                .is_some_and(|reply| reply.contains("\"BackendStatus\"")),
            "root was refused: {reply:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "root waited {:?} behind unprivileged readers",
            started.elapsed()
        );

        peers.let_go();
        until(|| peers.left.load(Ordering::SeqCst) == shared + 1);
        drop(held);
        served.stop();
    }

    #[test]
    fn backend_status_caps_one_uid_and_serves_it_again_once_its_slots_are_free() {
        let fixture = StatusFixture::new();
        let cap = STATUS_PER_ACCOUNT as u64;
        // One account at its cap, its next connection, another account, and
        // the first again once its slots are free.
        let mut labels: VecDeque<Option<u32>> = (0..cap).map(|_| Some(1)).collect();
        labels.extend([Some(1), Some(2), Some(1)]);
        let peers = Peers::default();
        let mut served = peers.start(&fixture, labels, cap);

        let mut held = Vec::new();
        for n in 1..=cap {
            held.push(peers.hold(&served.path, n));
        }
        until(|| peers.entered.load(Ordering::SeqCst) == cap);
        assert!(
            served.ask().is_none(),
            "a connection over one uid's cap is refused"
        );
        until(|| peers.accepted.load(Ordering::SeqCst) == cap + 1);
        assert!(
            served
                .ask()
                .is_some_and(|reply| reply.contains("\"BackendStatus\"")),
            "another account is served"
        );
        until(|| peers.accepted.load(Ordering::SeqCst) == cap + 2);

        peers.let_go();
        until(|| peers.left.load(Ordering::SeqCst) == cap + 1);
        drop(held);
        // A reply thread counts itself out inside its callback and frees its
        // slot only after that returns: wait for the pool, not the counter.
        until(|| served.slots.take(Some(1)).is_ok());
        assert!(
            served
                .ask()
                .is_some_and(|reply| reply.contains("\"BackendStatus\"")),
            "the uid is served again once its slots are free"
        );
        until(|| peers.accepted.load(Ordering::SeqCst) == cap + 3);
        until(|| peers.left.load(Ordering::SeqCst) == cap + 2);
        served.stop();
    }

    #[test]
    fn backend_status_listener_survives_accept_errors() {
        let fixture = StatusFixture::new();
        let poll = fixture.listener.try_clone().unwrap();
        let failures = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&failures);
        let mut served = Served::start(
            &fixture,
            move || {
                if seen.fetch_add(1, Ordering::SeqCst) < 3 {
                    return Err(io::Error::other("synthetic accept failure"));
                }
                accept(&poll).map(Some)
            },
            reply,
        );
        until(|| failures.load(Ordering::SeqCst) >= 3);
        assert!(
            served
                .ask()
                .is_some_and(|reply| reply.contains("\"BackendStatus\"")),
            "the loop goes on after failed accepts"
        );
        served.stop();
    }
}
