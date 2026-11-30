// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Host inference backend activation record.
//!
//! V1 is a JSON object with `version: 1`, a `backend` of `"hybrid"` or
//! `"litert"`, and a nonzero `generation` encoded as 32 lowercase hex digits.
//! The record is limited to 1024 bytes.
//!
//! An absent record is the default backend, and restoring the default
//! removes the record (ADR-0043 §7): [`remove_selection`] is that
//! publication. The engine lease and the writer lock are taken beside it.

use crate::AtomicWrite;
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fs::{File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};

/// The production activation record. It is independent of `settings.conf`.
pub const SELECTION_PATH: &str = "/etc/irlume/inference-backend-v1.json";
const RECORD_NAME: &CStr = c"inference-backend-v1.json";
const WRITER_LOCK: &CStr = c"inference-backend-writer.lock";
const ENGINE_LOCK: &CStr = c"inference-backend-engine.lock";
/// The engine lease's lock file, in the record's directory. A daemon that
/// cannot take the lease names it in the journal. Only a refusal for a
/// malformed lock file also states the repair; contention means a backend
/// change is in progress and names none.
pub const ENGINE_LOCK_PATH: &str = "/etc/irlume/inference-backend-engine.lock";
const ROOT_UID: u32 = 0;
const RECORD_VERSION: u8 = 1;
const RECORD_MODE: u32 = 0o644;
const MAX_RECORD_BYTES: usize = 1024;
const NO_GENERATION: [u8; 16] = [0; 16];
const ABSENT_SELECTION: Selection = Selection {
    backend: Backend::Hybrid,
    generation: NO_GENERATION,
};

/// The inference backend selected for the host.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    /// The stable ONNX Runtime and TFLite combination.
    Hybrid,
    /// The opt-in all-LiteRT backend.
    LiteRt,
}

/// Configured backend and the generation of its activation record.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    /// The configured backend, not necessarily the running backend.
    pub backend: Backend,
    /// All zeroes only for an absent record, never for an explicit selection.
    pub generation: [u8; 16],
}

impl Default for Selection {
    fn default() -> Self {
        ABSENT_SELECTION
    }
}

/// A selection could not be read or published.
#[derive(Debug, thiserror::Error)]
pub enum SelectionError {
    /// The record has invalid v1 contents, or a write requests a zero generation.
    #[error("invalid inference backend selection")]
    Invalid,
    /// A path component failed the ownership, permission, or file-type check.
    #[error("untrusted inference backend selection path")]
    Untrusted,
    /// A lease lock file is not a regular root-owned 0600 file with one link.
    #[error("malformed inference backend lock file {}", path.display())]
    MalformedLockFile {
        /// The lock file, from the root the lookup started at.
        path: std::path::PathBuf,
    },
    /// A filesystem operation failed before a selection could be read or published.
    #[error("inference backend selection I/O: {0}")]
    Io(#[from] io::Error),
}

/// Which activation lock to take alongside the selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendLeaseKind {
    /// Serialize administrator transactions through readiness verification.
    Writer,
    /// Hold from before reading the selector to daemon process exit.
    EngineShared,
    /// Exclude old or racing daemon startups during publication.
    EngineExclusive,
}

/// A trusted backend activation lock, held while the guard is live.
#[derive(Debug)]
#[must_use = "the lease is held only while the guard is live"]
pub struct BackendLease {
    _file: File,
}

impl Drop for BackendLease {
    fn drop(&mut self) {
        // Release the lease here and now. Closing the descriptor alone would
        // leave that to the last copy of it: a child forked while the lease
        // was held keeps its copy until it execs, and a helper that outlived
        // its deadline keeps its copy until it is reaped. Either would hold a
        // fence or the writer lock after the transaction let it go.
        // SAFETY: `_file` owns a live descriptor until this returns, and flock
        // takes flags only.
        let _ = unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Try to acquire a root-only lock in the trusted [`SELECTION_PATH`] directory.
///
/// Both engine modes lock the same file. The writer lock is independent so an
/// admin can wait for a new daemon without blocking its shared engine lease.
/// A missing lock file is created root-owned with mode 0600 and one link,
/// and appears under its name only so, whatever the umask. Lock files are
/// never removed or replaced by Irlume. One with another type,
/// owner, link count or mode is refused; the repair is to remove it as root
/// while `irlumed` is stopped, and the next acquirer creates it again.
///
/// # Errors
/// Returns [`SelectionError::MalformedLockFile`] for a lock file with another
/// type, owner, link count or mode, [`SelectionError::Untrusted`] for an
/// unsafe directory on the way to it or an entry replaced while it was
/// opened, and [`SelectionError::Io`] for non-root callers, lock contention and
/// filesystem failures. A missing selector directory is `Ok(None)`, not an
/// error: a directory nothing has provisioned holds no lease.
pub fn try_backend_lease(kind: BackendLeaseKind) -> Result<Option<BackendLease>, SelectionError> {
    // SAFETY: geteuid has no pointer arguments and does not change privilege.
    if unsafe { libc::geteuid() } != ROOT_UID {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied).into());
    }
    let relative = Path::new(SELECTION_PATH)
        .strip_prefix("/")
        .map_err(|_| SelectionError::Untrusted)?;
    try_backend_lease_from(&open_root(ROOT_UID)?, relative, ROOT_UID, kind)
}

fn try_backend_lease_from(
    base: &File,
    selector: &Path,
    owner: u32,
    kind: BackendLeaseKind,
) -> Result<Option<BackendLease>, SelectionError> {
    try_backend_lease_with(base, selector, owner, kind, create_lock_file)
}

/// Create the missing lock file `name` in `dir` with mode 0600 and publish
/// it under its name only then: an unnamed `O_TMPFILE` inode gets its mode
/// on the descriptor and is linked in without replacing anything, so no
/// acquirer ever sees it with another mode or a second link, whatever the
/// umask. A taken name is `AlreadyExists`. Where the filesystem or kernel
/// refuses `O_TMPFILE`, or a confinement profile refuses the link, the file
/// is created by name and its mode set right after creation. That is not
/// atomic: a umask that masks owner bits shows the file with another mode
/// until the fchmod (ADR-0043, amendment 2026-11-30).
fn create_lock_file(dir: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    create_lock_file_with(dir, name, flags, open_at, link_unnamed)
}

/// `open` and `link` are `open_at` and `link_unnamed`; a test supplies ones
/// that fail as a filesystem or a confinement profile can.
fn create_lock_file_with(
    dir: &File,
    name: &CStr,
    flags: libc::c_int,
    open: fn(&File, &CStr, libc::c_int, libc::mode_t) -> io::Result<File>,
    link: fn(&File, &File, &CStr) -> io::Result<()>,
) -> io::Result<File> {
    // O_TMPFILE takes no O_CREAT, O_EXCL (which would forbid the link) or O_NOFOLLOW.
    let unnamed = (flags & !libc::O_NOFOLLOW) | libc::O_TMPFILE;
    let by_name = || -> io::Result<File> {
        let file = open(dir, name, flags | libc::O_CREAT | libc::O_EXCL, 0o600)?;
        file.set_permissions(Permissions::from_mode(0o600))?;
        Ok(file)
    };
    match open(dir, c".", unnamed, 0o600) {
        Ok(file) => {
            // The umask or an inherited ACL narrowed the creation mode.
            file.set_permissions(Permissions::from_mode(0o600))?;
            match link(&file, dir, name) {
                Ok(()) => Ok(file),
                // A confinement profile cannot name an unnamed inode and refuses
                // the link, with ENOENT for the shipped one. The unit's UMask=0027
                // never masks owner bits, so the fallback's window stays shut there.
                Err(error) if link_refused(&error) => {
                    drop(file);
                    by_name()
                }
                Err(error) => Err(error),
            }
        }
        Err(error) if tmpfile_unsupported(&error) => by_name(),
        Err(error) => Err(error),
    }
}

/// The errors with which a confinement profile refuses linking the unnamed
/// inode into place.
fn link_refused(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOENT | libc::EACCES | libc::EPERM)
    )
}

/// open(2): `EOPNOTSUPP` from a filesystem without `O_TMPFILE`, `EISDIR`
/// from a kernel without it; `EINVAL` and `EPERM` from some filesystems.
fn tmpfile_unsupported(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::EISDIR | libc::EINVAL | libc::EPERM)
    )
}

/// Give the unnamed inode `file` the name `name` in `dir`. `linkat` never
/// replaces an entry: a taken name is `EEXIST`. Linking through
/// `/proc/self/fd` needs no `CAP_DAC_READ_SEARCH`, unlike `AT_EMPTY_PATH`.
fn link_unnamed(file: &File, dir: &File, name: &CStr) -> io::Result<()> {
    let source = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: `dir` and `file` stay live for the call (the source is AT_FDCWD
    // plus a path naming `file`), and both paths are NUL-terminated strings
    // that outlive it.
    let linked = unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            source.as_ptr(),
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    };
    if linked != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `create` makes a lock file that is missing. A test supplies one that
/// loses the race to another first acquirer.
fn try_backend_lease_with(
    base: &File,
    selector: &Path,
    owner: u32,
    kind: BackendLeaseKind,
    create: fn(&File, &CStr, libc::c_int) -> io::Result<File>,
) -> Result<Option<BackendLease>, SelectionError> {
    let Some(dir) = open_selection_dir(base, selector, owner)? else {
        return Ok(None);
    };
    let (name, op) = match kind {
        BackendLeaseKind::Writer => (WRITER_LOCK, libc::LOCK_EX),
        BackendLeaseKind::EngineShared => (ENGINE_LOCK, libc::LOCK_SH),
        BackendLeaseKind::EngineExclusive => (ENGINE_LOCK, libc::LOCK_EX),
    };
    let flags = libc::O_RDWR | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW;
    let probe = || -> Result<Option<Metadata>, SelectionError> {
        // O_PATH inspects the entry without operating a device or opening a FIFO.
        let file = match open_at(&dir, name, libc::O_PATH | libc::O_NOFOLLOW, 0) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(path_error(error)),
        };
        let meta = file.metadata()?;
        if verify_record(&meta, owner).is_err()
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o600
        {
            return Err(SelectionError::MalformedLockFile {
                path: Path::new("/")
                    .join(selector)
                    .with_file_name(std::ffi::OsStr::from_bytes(name.to_bytes())),
            });
        }
        Ok(Some(meta))
    };
    // Open what the probe inspected, and refuse an entry replaced in between.
    let open_probed = |expected: Metadata| -> Result<File, SelectionError> {
        let file = open_at(&dir, name, flags, 0).map_err(path_error)?;
        if !same_lease_inode(&file.metadata()?, &expected) {
            return Err(SelectionError::Untrusted);
        }
        Ok(file)
    };
    let file = match probe()? {
        Some(expected) => open_probed(expected)?,
        None => match create(&dir, name, flags) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                // Another first acquirer created the file between the probe and
                // this call. Open and re-verify theirs; only the lock decides.
                open_probed(probe()?.ok_or_else(vanished)?)?
            }
            Err(error) => return Err(path_error(error)),
        },
    };
    // SAFETY: file owns a live descriptor; flock takes flags and no pointers.
    if unsafe { libc::flock(file.as_raw_fd(), op | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if !same_lease_inode(&file.metadata()?, &probe()?.ok_or_else(vanished)?) {
        return Err(SelectionError::Untrusted);
    }
    Ok(Some(BackendLease { _file: file }))
}

fn vanished() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "lock file vanished while it was acquired",
    )
}

fn same_lease_inode(left: &Metadata, right: &Metadata) -> bool {
    (left.dev(), left.ino()) == (right.dev(), right.ino())
}

/// The package database's lock files, in the order dpkg takes them. A backend
/// transaction holds write locks on the ones that exist from its admission to
/// readiness, so no package operation replaces the daemon, a unit file or the
/// payload under it (ADR-0043 §6).
pub const PACKAGE_LOCKS: [&str; 2] = ["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"];

/// A write lock on one package database file, held while the guard is live.
#[derive(Debug)]
#[must_use = "the lock is held only while the guard is live"]
pub struct PackageLock {
    _file: File,
}

/// Why the package database could not be locked.
#[derive(Debug, thiserror::Error)]
pub enum PackageLockError {
    /// Another process holds the file: a package operation is running.
    #[error("the package database lock {path} is held by another process")]
    Busy {
        /// The lock file, among [`PACKAGE_LOCKS`].
        path: &'static str,
    },
    /// The file, or a directory on the way to it, is not root's alone.
    #[error("untrusted package database lock {path}")]
    Untrusted {
        /// The lock file the walk had reached.
        path: &'static str,
    },
    /// The lock could not be taken for another filesystem reason, or the
    /// caller is not root.
    #[error("package database lock {path}: {source}")]
    Io {
        /// The lock file the call had reached.
        path: &'static str,
        #[source]
        source: io::Error,
    },
}

/// Hold the package database's write locks without waiting.
///
/// Each of [`PACKAGE_LOCKS`] that exists is opened through directories that
/// are root-owned and not writable by group or others, following no symlink,
/// and locked for writing with `fcntl`: the lock dpkg and a package manager
/// take, so it conflicts with theirs. The lock covers the whole file and the
/// descriptor is close-on-exec. Nothing is created: an absent file, or an
/// absent directory on the way to it, is skipped. The files are locked in
/// dpkg's order, and a refusal at one releases those before it.
///
/// # Errors
/// [`PackageLockError::Busy`] for a file another process holds,
/// [`PackageLockError::Untrusted`] for an unsafe path or file, and
/// [`PackageLockError::Io`] for any other failure, a caller who is not root
/// included. The error names the file it concerns.
pub fn try_package_locks() -> Result<Vec<PackageLock>, PackageLockError> {
    // SAFETY: geteuid has no pointer arguments and does not change privilege.
    if unsafe { libc::geteuid() } != ROOT_UID {
        return Err(PackageLockError::Io {
            path: PACKAGE_LOCKS[0],
            source: io::Error::from(io::ErrorKind::PermissionDenied),
        });
    }
    let root = open_root(ROOT_UID).map_err(|error| match error {
        // `/` itself failed the check, so the first lock file is named.
        SelectionError::Untrusted => PackageLockError::Untrusted {
            path: PACKAGE_LOCKS[0],
        },
        // Opening `/` cannot reach the record's own refusals.
        error => PackageLockError::Io {
            path: PACKAGE_LOCKS[0],
            source: match error {
                SelectionError::Io(source) => source,
                _ => io::Error::new(io::ErrorKind::PermissionDenied, "untrusted root"),
            },
        },
    })?;
    package_locks_from(&root, ROOT_UID, &PACKAGE_LOCKS)
}

/// [`try_package_locks`] below an opened root, where `owner` stands in for
/// root. `paths` are absolute and name the files in the order to take them.
fn package_locks_from(
    base: &File,
    owner: u32,
    paths: &[&'static str],
) -> Result<Vec<PackageLock>, PackageLockError> {
    let mut held = Vec::with_capacity(paths.len());
    for &path in paths {
        let refused = |source| PackageLockError::Io { path, source };
        let relative = Path::new(path)
            .strip_prefix("/")
            .map_err(|_| PackageLockError::Untrusted { path })?;
        let file = match crate::backend_receipt::open_member_as(
            base,
            relative,
            owner,
            libc::O_RDWR | libc::O_NONBLOCK,
        ) {
            Ok(file) => file,
            // Nothing to hold: the package database is not installed here,
            // or its lock file was just removed by root.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                return Err(PackageLockError::Untrusted { path })
            }
            Err(error) => return Err(refused(error)),
        };
        if let Err(error) = write_lock(&file, 0, 0) {
            return Err(match error.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::PermissionDenied => {
                    PackageLockError::Busy { path }
                }
                _ => refused(error),
            });
        }
        held.push(PackageLock { _file: file });
    }
    Ok(held)
}

/// One non-blocking `fcntl` write lock on `file`: bytes `start` to
/// `start + len`, the whole file when `len` is zero. A conflicting lock
/// answers `WouldBlock` (the kernel's `EAGAIN`) or `PermissionDenied`
/// (`EACCES`).
fn write_lock(file: &File, start: libc::off_t, len: libc::off_t) -> io::Result<()> {
    let mut lock = libc::flock {
        l_type: libc::F_WRLCK as libc::c_short,
        l_whence: libc::SEEK_SET as libc::c_short,
        l_start: start,
        l_len: len,
        l_pid: 0,
    };
    loop {
        // SAFETY: `file` owns a live descriptor, and `lock` is one plain
        // struct that fcntl only reads.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &mut lock) } != -1 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    #[serde(deserialize_with = "deserialize_disk_backend")]
    backend: Backend,
    generation: String,
}

/// Read the configured backend. Production callers use [`SELECTION_PATH`].
///
/// Only a missing record or missing containing directory under a trusted
/// ancestor yields [`Backend::Hybrid`] with generation `[0; 16]`.
///
/// # Errors
///
/// Returns [`SelectionError::Invalid`] for a malformed or oversized record,
/// [`SelectionError::Untrusted`] for a path other than an absolute path to a
/// record with the dedicated filename under root-owned, non-group/other-writable
/// directories (or for an untrusted record), and [`SelectionError::Io`] if a
/// filesystem operation fails. Symlinks are not allowed.
pub fn read_selection(path: &Path) -> Result<Selection, SelectionError> {
    let relative = path
        .strip_prefix("/")
        .map_err(|_| SelectionError::Untrusted)?;
    read_selection_from(&open_root(ROOT_UID)?, relative, ROOT_UID)
}

/// Publish a root-owned mode-0644 record. Production callers use [`SELECTION_PATH`].
///
/// The privileged caller must hold the activation lock. This only writes the
/// record; it does not authorize or activate a backend. An existing trusted
/// regular file can be replaced even if its contents are invalid.
///
/// [`AtomicWrite::Durable`] means publication and sync succeeded.
/// [`AtomicWrite::VisibleNotDurable`] means the rename succeeded, but the
/// directory sync failed. Read back the visible selection and report the
/// uncertain durability; do not automatically retry or activate it.
///
/// # Errors
///
/// These errors occur before publication: [`SelectionError::Invalid`] for a zero generation,
/// [`SelectionError::Untrusted`] for the same path restrictions as
/// [`read_selection`], and [`SelectionError::Io`] on filesystem failure,
/// including if the containing directory does not exist.
pub fn write_selection(path: &Path, value: Selection) -> Result<AtomicWrite, SelectionError> {
    let relative = path
        .strip_prefix("/")
        .map_err(|_| SelectionError::Untrusted)?;
    write_selection_from(&open_root(ROOT_UID)?, relative, value, ROOT_UID)
}

/// `/`, opened for the descriptor walk of a trusted absolute path.
pub(crate) fn open_root(owner: u32) -> Result<File, SelectionError> {
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
        .open("/")?;
    verify_owner(&root.metadata()?, owner)?;
    Ok(root)
}

fn read_selection_from(base: &File, path: &Path, owner: u32) -> Result<Selection, SelectionError> {
    let Some(dir) = open_selection_dir(base, path, owner)? else {
        return Ok(ABSENT_SELECTION);
    };
    let Some(metadata) = trusted_record(&dir, owner)? else {
        return Ok(ABSENT_SELECTION);
    };
    if metadata.len() > MAX_RECORD_BYTES as u64 {
        return Err(SelectionError::Invalid);
    }
    let file = open_at(
        &dir,
        RECORD_NAME,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY,
        0,
    )
    .map_err(path_error)?;
    // An atomic publish can replace the inode between opens. Validate the
    // descriptor we will actually read, and never reinterpret a failed open
    // after the observed record as absence.
    verify_record(&file.metadata()?, owner)?;
    let mut bytes = Vec::new();
    file.take((MAX_RECORD_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    decode(&bytes)
}

fn write_selection_from(
    base: &File,
    path: &Path,
    value: Selection,
    owner: u32,
) -> Result<AtomicWrite, SelectionError> {
    if value.generation == NO_GENERATION {
        return Err(SelectionError::Invalid);
    }
    let dir = open_selection_dir(base, path, owner)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "selection directory is absent"))?;
    let _ = trusted_record(&dir, owner)?;
    // The traversal uses O_PATH, which cannot be fsynced. Open the same
    // directory for syncing before any change, without resolving its name again.
    let dir = open_at(&dir, c".", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    publish(&dir, value, owner)
}

/// Remove the activation record. Production callers use [`SELECTION_PATH`].
///
/// The privileged caller holds the writer and engine locks. A trusted
/// regular file is removed whatever its contents; an untrusted entry is never
/// removed. [`AtomicWrite::Durable`] means the directory was synced after the
/// removal, and [`AtomicWrite::VisibleNotDurable`] that the record is gone but
/// this call synced nothing. A record that is already absent is `Durable` once
/// the directory is synced.
///
/// # Errors
///
/// [`SelectionError::Untrusted`] for the same path restrictions as
/// [`read_selection`] and for an untrusted entry, and
/// [`SelectionError::Io`] on filesystem failure, including if the containing
/// directory does not exist.
pub fn remove_selection(path: &Path) -> Result<AtomicWrite, SelectionError> {
    let relative = path
        .strip_prefix("/")
        .map_err(|_| SelectionError::Untrusted)?;
    remove_selection_from(&open_root(ROOT_UID)?, relative, ROOT_UID)
}

fn remove_selection_from(
    base: &File,
    path: &Path,
    owner: u32,
) -> Result<AtomicWrite, SelectionError> {
    let dir = open_selection_dir(base, path, owner)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "selection directory is absent"))?;
    trusted_record(&dir, owner)?;
    // The traversal uses O_PATH, which cannot be fsynced. Open the same
    // directory for syncing before any change, without resolving its name again.
    let dir = open_at(&dir, c".", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    remove_record(&dir, owner, unlink_record)
}

/// `unlink` is the operation that removes the record's entry. A test supplies
/// one that finds the entry already gone.
fn remove_record(
    dir: &File,
    owner: u32,
    unlink: fn(&File) -> io::Result<()>,
) -> Result<AtomicWrite, SelectionError> {
    if trusted_record(dir, owner)?.is_none() {
        // The directory already says the host is a default host. It is synced
        // all the same, so `Durable` is never reported without a sync.
        return Ok(match dir.sync_all() {
            Ok(()) => AtomicWrite::Durable,
            Err(error) => AtomicWrite::VisibleNotDurable(error),
        });
    }
    if let Err(error) = unlink(dir) {
        return match error.kind() {
            // Another writer removed it first: visible, but this call synced nothing.
            io::ErrorKind::NotFound => Ok(AtomicWrite::VisibleNotDurable(io::Error::new(
                error.kind(),
                "the record was removed before this call unlinked it",
            ))),
            _ => Err(error.into()),
        };
    }
    Ok(match dir.sync_all() {
        Ok(()) => AtomicWrite::Durable,
        Err(error) => AtomicWrite::VisibleNotDurable(error),
    })
}

fn unlink_record(dir: &File) -> io::Result<()> {
    // SAFETY: only the record's name in this live, trusted directory is unlinked.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), RECORD_NAME.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn open_selection_dir(
    base: &File,
    path: &Path,
    owner: u32,
) -> Result<Option<File>, SelectionError> {
    let parent = path.parent().ok_or(SelectionError::Untrusted)?;
    if path.file_name().map(OsStrExt::as_bytes) != Some(RECORD_NAME.to_bytes())
        || !parent
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(SelectionError::Untrusted);
    }

    // Open one component at a time from a verified ancestor. Never resolve a
    // symlink, and use the checked directory fd for subsequent file operations.
    let mut dir = base.try_clone()?;
    let mut parts = parent.iter().peekable();
    while let Some(part) = parts.next() {
        let name = CString::new(part.as_bytes()).map_err(|_| SelectionError::Untrusted)?;
        let child = match open_at(
            &dir,
            &name,
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        ) {
            Ok(child) => child,
            Err(error) if error.kind() == io::ErrorKind::NotFound && parts.peek().is_none() => {
                return Ok(None);
            }
            Err(error) => return Err(path_error(error)),
        };
        verify_owner(&child.metadata()?, owner)?;
        dir = child;
    }
    Ok(Some(dir))
}

fn trusted_record(dir: &File, owner: u32) -> Result<Option<Metadata>, SelectionError> {
    // O_PATH inspects the entry without operating a device or opening a FIFO.
    let file = match open_at(dir, RECORD_NAME, libc::O_PATH | libc::O_NOFOLLOW, 0) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(path_error(error)),
    };
    let metadata = file.metadata()?;
    verify_record(&metadata, owner)?;
    Ok(Some(metadata))
}

fn verify_record(metadata: &Metadata, owner: u32) -> Result<(), SelectionError> {
    if !metadata.is_file() {
        return Err(SelectionError::Untrusted);
    }
    verify_owner(metadata, owner)
}

fn verify_owner(metadata: &Metadata, owner: u32) -> Result<(), SelectionError> {
    if metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
        return Err(SelectionError::Untrusted);
    }
    Ok(())
}

fn path_error(error: io::Error) -> SelectionError {
    match error.raw_os_error() {
        Some(libc::ENOTDIR | libc::ELOOP) => SelectionError::Untrusted,
        _ => error.into(),
    }
}

/// `openat` below a live directory descriptor, close-on-exec.
pub(crate) fn open_at(
    dir: &File,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> io::Result<File> {
    // SAFETY: `dir` stays live, `name` is NUL-terminated, and mode is provided
    // for O_CREAT and O_TMPFILE, which both read it.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new fd, now owned by File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn deserialize_disk_backend<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Backend, D::Error> {
    let name = String::deserialize(deserializer)?;
    match name.as_str() {
        "hybrid" => Ok(Backend::Hybrid),
        "litert" => Ok(Backend::LiteRt),
        _ => Err(serde::de::Error::unknown_variant(
            &name,
            &["hybrid", "litert"],
        )),
    }
}

fn decode(bytes: &[u8]) -> Result<Selection, SelectionError> {
    // Serde's struct decoder also accepts positional arrays. V1 is an object.
    if bytes.len() > MAX_RECORD_BYTES || bytes.trim_ascii_start().first() != Some(&b'{') {
        return Err(SelectionError::Invalid);
    }
    let record: Record = serde_json::from_slice(bytes).map_err(|_| SelectionError::Invalid)?;
    if record.version != RECORD_VERSION
        || record.generation.len() != 32
        || !record
            .generation
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(SelectionError::Invalid);
    }
    let generation = u128::from_str_radix(&record.generation, 16)
        .map_err(|_| SelectionError::Invalid)?
        .to_be_bytes();
    if generation == NO_GENERATION {
        return Err(SelectionError::Invalid);
    }
    Ok(Selection {
        backend: record.backend,
        generation,
    })
}

fn publish(dir: &File, value: Selection, owner: u32) -> Result<AtomicWrite, SelectionError> {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let (name, mut file) = loop {
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let name = CString::new(format!(
            ".inference-backend-v1.tmp.{}.{sequence}",
            std::process::id()
        ))
        .map_err(io::Error::other)?;
        match open_at(
            dir,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            0o600,
        ) {
            Ok(file) => break (name, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    };

    let result = (|| -> Result<(), SelectionError> {
        let record = Record {
            version: RECORD_VERSION,
            backend: value.backend,
            generation: format!("{:032x}", u128::from_be_bytes(value.generation)),
        };
        serde_json::to_writer(&mut file, &record).map_err(io::Error::from)?;
        file.write_all(b"\n")?;
        file.set_permissions(Permissions::from_mode(RECORD_MODE))?;
        verify_record(&file.metadata()?, owner)?;
        file.sync_all()?;

        // SAFETY: both NUL-terminated names are relative to the live dir fd.
        let renamed = unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                name.as_ptr(),
                dir.as_raw_fd(),
                RECORD_NAME.as_ptr(),
            )
        };
        if renamed < 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    })();
    if result.is_err() {
        // SAFETY: only the temporary name in this live directory is unlinked.
        unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
    }
    result?;
    Ok(match dir.sync_all() {
        Ok(()) => AtomicWrite::Durable,
        Err(error) => AtomicWrite::VisibleNotDurable(error),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, DirBuilderExt as _};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    const RECORD: &str = "etc/irlume/inference-backend-v1.json";
    const HYBRID_JSON: &str =
        r#"{"version":1,"backend":"hybrid","generation":"0123456789abcdef0011223344556677"}"#;
    const LITERT_JSON: &str =
        r#"{"version":1,"backend":"litert","generation":"0123456789abcdef0011223344556677"}"#;
    const GENERATION: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77,
    ];
    const LITERT: Selection = Selection {
        backend: Backend::LiteRt,
        generation: GENERATION,
    };

    struct Fixture {
        path: PathBuf,
        base: File,
        uid: u32,
    }

    impl Fixture {
        fn new() -> Self {
            let template = std::env::temp_dir().join("irlume-backend-XXXXXX");
            let mut template = CString::new(template.as_os_str().as_bytes())
                .unwrap()
                .into_bytes_with_nul();
            // SAFETY: mkdtemp receives a writable, NUL-terminated template.
            let result = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
            assert!(!result.is_null(), "{}", io::Error::last_os_error());
            let path = PathBuf::from(std::ffi::OsStr::from_bytes(
                CStr::from_bytes_with_nul(&template).unwrap().to_bytes(),
            ));
            let base = File::open(&path).unwrap();
            let uid = base.metadata().unwrap().uid();
            let fixture = Self { path, base, uid };
            make_dir(&fixture.path.join("etc"));
            make_dir(&fixture.path.join("etc/irlume"));
            fixture
        }

        fn read(&self) -> Result<Selection, SelectionError> {
            read_selection_from(&self.base, Path::new(RECORD), self.uid)
        }

        fn write(&self, value: Selection) -> Result<AtomicWrite, SelectionError> {
            write_selection_from(&self.base, Path::new(RECORD), value, self.uid)
        }

        fn remove(&self) -> Result<AtomicWrite, SelectionError> {
            remove_selection_from(&self.base, Path::new(RECORD), self.uid)
        }

        fn assert_untrusted(&self) {
            assert!(matches!(self.read(), Err(SelectionError::Untrusted)));
            assert!(matches!(self.write(LITERT), Err(SelectionError::Untrusted)));
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_dir(path: &Path) {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    fn seed_record(path: &Path, bytes: impl AsRef<[u8]>) {
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .create(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .write_all(bytes.as_ref())
            .unwrap();
    }

    #[test]
    fn backend_leases_keep_the_writer_and_engine_fences_independent() {
        let fixture = Fixture::new();
        let acquire =
            |kind| try_backend_lease_from(&fixture.base, Path::new(RECORD), fixture.uid, kind);
        let writer = acquire(BackendLeaseKind::Writer).unwrap().unwrap();
        let startup_one = acquire(BackendLeaseKind::EngineShared).unwrap().unwrap();
        let startup_two = acquire(BackendLeaseKind::EngineShared).unwrap().unwrap();
        for kind in [BackendLeaseKind::Writer, BackendLeaseKind::EngineExclusive] {
            assert!(matches!(
                acquire(kind),
                Err(SelectionError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock
            ));
        }
        drop(startup_one);
        assert!(matches!(
            acquire(BackendLeaseKind::EngineExclusive),
            Err(SelectionError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock
        ));
        drop(startup_two);
        let fence = acquire(BackendLeaseKind::EngineExclusive).unwrap();
        assert!(matches!(
            acquire(BackendLeaseKind::EngineShared),
            Err(SelectionError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock
        ));
        drop(fence);
        let _started = acquire(BackendLeaseKind::EngineShared).unwrap().unwrap();
        assert!(acquire(BackendLeaseKind::Writer).is_err());
        drop(writer);
        let _writer = acquire(BackendLeaseKind::Writer).unwrap().unwrap();
        assert_eq!(fixture.read().unwrap(), ABSENT_SELECTION);
    }

    /// A copy of the lease's descriptor must not keep the lease held once its
    /// guard is dropped. A child forked while the lease was held has such a
    /// copy until it execs, and a helper that outlived its deadline has one
    /// until it is reaped: either way the next acquirer would meet a lease
    /// nobody holds, and a daemon could not start after a transaction. A
    /// duplicated descriptor is one more reference to the same open file
    /// description, which is exactly what that child keeps.
    #[test]
    fn backend_leases_release_when_dropped_while_a_copy_of_the_descriptor_is_open() {
        let fixture = Fixture::new();
        for kind in [
            BackendLeaseKind::EngineExclusive,
            BackendLeaseKind::EngineShared,
            BackendLeaseKind::Writer,
        ] {
            let acquire =
                |kind| try_backend_lease_from(&fixture.base, Path::new(RECORD), fixture.uid, kind);
            let lease = acquire(kind).unwrap().unwrap();
            let copy = lease._file.try_clone().unwrap();

            // The copy is open. The dropped lease is released all the same,
            // at once: the same mode is taken again, and so is the other
            // mode of the same file.
            drop(lease);
            let again = acquire(kind).unwrap_or_else(|error| {
                panic!("{kind:?}: a dropped lease is still held while a copy of its descriptor is open: {error}")
            });
            assert!(again.is_some());
            drop(again);
            if kind != BackendLeaseKind::Writer {
                let other = acquire(match kind {
                    BackendLeaseKind::EngineExclusive => BackendLeaseKind::EngineShared,
                    _ => BackendLeaseKind::EngineExclusive,
                })
                .unwrap()
                .expect("the other mode of the same file is free too");
                drop(other);
            }
            // The copy was open throughout.
            assert!(copy.metadata().is_ok());
        }
    }

    thread_local! {
        /// The other first acquirer's descriptor, for the test to let go
        /// of. Test-local: the creation runs on the test's own thread, and
        /// two of these tests run at once. A shared slot let one test drop
        /// the other's held lock.
        static WINNER: std::cell::RefCell<Option<File>> = const {
            std::cell::RefCell::new(None)
        };
    }

    fn stash(winner: File) {
        WINNER.with(|slot| *slot.borrow_mut() = Some(winner));
    }

    fn stashed() -> File {
        WINNER.with(|slot| slot.borrow_mut().take().expect("the winner ran"))
    }

    /// Make the lock file exactly as the production creation does.
    fn create_winner(dir: &File, name: &CStr) -> File {
        create_lock_file(dir, name, libc::O_RDWR).unwrap()
    }

    /// The other first acquirer, in a race it does not lock: it makes the
    /// file and keeps its descriptor, and the real creation then meets the
    /// taken name.
    fn win_without_a_lock(dir: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
        stash(create_winner(dir, name));
        create_lock_file(dir, name, flags)
    }

    /// The other first acquirer, holding the file exclusively, as a writer
    /// does across its publication.
    fn win_and_hold(dir: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
        let winner = create_winner(dir, name);
        // SAFETY: the live file owns its descriptor; flock takes flags only.
        let held = unsafe { libc::flock(winner.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(held, 0);
        stash(winner);
        create_lock_file(dir, name, flags)
    }

    /// Run `f` on a thread with its own umask `mask`. The umask is shared by
    /// every thread of the process, and a process-wide one made a concurrent
    /// test's fixture unreadable; `CLONE_FS` gives that thread its own.
    fn with_private_umask<T: Send>(mask: libc::mode_t, f: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    // SAFETY: unshare takes flags only; CLONE_FS copies this
                    // thread's umask, root and working directory for it alone.
                    let unshared = unsafe { libc::unshare(libc::CLONE_FS) };
                    assert_eq!(unshared, 0, "{}", io::Error::last_os_error());
                    // SAFETY: umask takes a mode and no pointers; it cannot fail.
                    unsafe { libc::umask(mask) };
                    f()
                })
                .join()
                .unwrap()
        })
    }

    /// What a concurrent acquirer saw under the lock file's name: nothing,
    /// or whether it was a regular file, its mode and its link count.
    type Seen = Option<(bool, u32, u64)>;

    thread_local! {
        static PROBED: std::cell::Cell<Option<Seen>> = const { std::cell::Cell::new(None) };
        static OPENS: std::cell::RefCell<Vec<libc::c_int>> = const {
            std::cell::RefCell::new(Vec::new())
        };
    }

    /// The real creation with every open recorded, then a look at the name as
    /// another first acquirer would take it, before the lease code can touch
    /// the file.
    fn create_then_probe(dir: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
        let created = create_lock_file_with(dir, name, flags, open_recorded, link_unnamed);
        let seen = match open_at(dir, name, libc::O_PATH | libc::O_NOFOLLOW, 0) {
            Ok(entry) => {
                let meta = entry.metadata()?;
                Some((meta.is_file(), meta.mode() & 0o7777, meta.nlink()))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        PROBED.with(|slot| slot.set(Some(seen)));
        created
    }

    /// An `open_at` on a filesystem that refuses `O_TMPFILE`.
    fn open_without_tmpfile(
        dir: &File,
        name: &CStr,
        flags: libc::c_int,
        mode: libc::mode_t,
    ) -> io::Result<File> {
        OPENS.with(|opens| opens.borrow_mut().push(flags));
        if flags & libc::O_TMPFILE == libc::O_TMPFILE {
            return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
        }
        open_at(dir, name, flags, mode)
    }

    fn create_without_tmpfile(dir: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
        create_lock_file_with(dir, name, flags, open_without_tmpfile, link_unnamed)
    }

    /// An `open_at` that records the flags of every open.
    fn open_recorded(
        dir: &File,
        name: &CStr,
        flags: libc::c_int,
        mode: libc::mode_t,
    ) -> io::Result<File> {
        OPENS.with(|opens| opens.borrow_mut().push(flags));
        open_at(dir, name, flags, mode)
    }

    type OpenFn = fn(&File, &CStr, libc::c_int, libc::mode_t) -> io::Result<File>;

    /// Whether the fixture's selector directory takes an unnamed inode. An
    /// open of its own asks, not the creation's first open: a flag regression
    /// there (a dropped O_RDWR gives EINVAL) must fail, not read as no support.
    /// `open` is `open_at`; a test can stand in a filesystem without O_TMPFILE.
    fn tmpfile_supported(fixture: &Fixture, open: OpenFn) -> bool {
        let dir = File::open(fixture.path.join("etc/irlume")).unwrap();
        match open(&dir, c".", libc::O_RDWR | libc::O_TMPFILE, 0o600) {
            Ok(_) => true,
            Err(error) if matches!(error.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EISDIR)) => {
                eprintln!(
                    "{}: no O_TMPFILE ({error}): the unnamed path was not exercised",
                    fixture.path.display()
                );
                false
            }
            Err(error) => panic!("O_TMPFILE probe: {error}"),
        }
    }

    /// Assert the creation took the by-name fallback: an unnamed open first,
    /// then a create by name.
    fn assert_by_name(opens: &[libc::c_int], context: &str) {
        assert_eq!(opens.len(), 2, "{context}: {opens:?}");
        assert_eq!(
            opens[0] & libc::O_TMPFILE,
            libc::O_TMPFILE,
            "{context}: {opens:?}"
        );
        assert_eq!(
            opens[1] & (libc::O_CREAT | libc::O_EXCL | libc::O_TMPFILE),
            libc::O_CREAT | libc::O_EXCL,
            "{context}: {opens:?}"
        );
    }

    thread_local! {
        static LINK_ERRNO: std::cell::Cell<libc::c_int> = const { std::cell::Cell::new(0) };
        static LINKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// A `link_unnamed` refused with `LINK_ERRNO`, as a confinement profile
    /// that cannot name the unnamed inode refuses it.
    fn refuse_link(_file: &File, _dir: &File, _name: &CStr) -> io::Result<()> {
        LINKS.with(|links| links.set(links.get() + 1));
        Err(io::Error::from_raw_os_error(
            LINK_ERRNO.with(std::cell::Cell::get),
        ))
    }

    fn create_with_link_refused(dir: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
        create_lock_file_with(dir, name, flags, open_recorded, refuse_link)
    }

    /// Acquire through a creation whose link fails with `errno`, and return
    /// the result with the flags of every open it made.
    fn acquire_with_link_refused(
        fixture: &Fixture,
        errno: libc::c_int,
    ) -> (
        Result<Option<BackendLease>, SelectionError>,
        Vec<libc::c_int>,
    ) {
        LINK_ERRNO.with(|slot| slot.set(errno));
        LINKS.with(|links| links.set(0));
        OPENS.with(|opens| opens.borrow_mut().clear());
        let lease = try_backend_lease_with(
            &fixture.base,
            Path::new(RECORD),
            fixture.uid,
            BackendLeaseKind::EngineShared,
            create_with_link_refused,
        );
        (lease, OPENS.with(|opens| opens.take()))
    }

    #[test]
    fn backend_leases_create_by_name_when_the_link_is_refused() {
        for errno in [libc::ENOENT, libc::EACCES, libc::EPERM] {
            let fixture = Fixture::new();
            let lock = fixture
                .path
                .join("etc/irlume/inference-backend-engine.lock");
            let unnamed = tmpfile_supported(&fixture, open_at);
            let (lease, opens) = acquire_with_link_refused(&fixture, errno);
            let lease = lease
                .unwrap_or_else(|error| panic!("errno {errno}: {error}"))
                .expect("the fallback acquires");
            // Without O_TMPFILE the creation never reaches the link.
            let links = LINKS.with(std::cell::Cell::get);
            if unnamed {
                assert_eq!(links, 1, "errno {errno}: the link was tried once");
            } else {
                assert_eq!(links, 0, "errno {errno}");
                eprintln!("errno {errno}: the refused link was not exercised");
            }
            assert_by_name(&opens, &format!("errno {errno}"));
            let meta = fs::symlink_metadata(&lock).unwrap();
            assert!(meta.is_file(), "errno {errno}");
            assert_eq!(
                (meta.mode() & 0o7777, meta.nlink()),
                (0o600, 1),
                "errno {errno}"
            );
            drop(lease);
        }
    }

    #[test]
    fn backend_leases_return_any_other_link_failure() {
        for errno in [libc::EIO, libc::ENOSPC] {
            let fixture = Fixture::new();
            let lock = fixture
                .path
                .join("etc/irlume/inference-backend-engine.lock");
            if !tmpfile_supported(&fixture, open_at) {
                // The creation takes the by-name path and never reaches the link.
                let (lease, opens) = acquire_with_link_refused(&fixture, errno);
                assert!(matches!(lease, Ok(Some(_))), "errno {errno}: {lease:?}");
                assert_by_name(&opens, &format!("errno {errno}"));
                eprintln!("errno {errno}: the failed link was not exercised");
                continue;
            }
            let (lease, opens) = acquire_with_link_refused(&fixture, errno);
            assert_eq!(LINKS.with(std::cell::Cell::get), 1, "errno {errno}");
            assert!(
                matches!(&lease, Err(SelectionError::Io(error)) if error.raw_os_error() == Some(errno)),
                "errno {errno}: {lease:?}"
            );
            assert_eq!(opens.len(), 1, "errno {errno}: no fallback: {opens:?}");
            assert!(
                fs::symlink_metadata(&lock).is_err(),
                "errno {errno}: no named file is left"
            );
        }
    }

    #[test]
    fn backend_leases_publish_a_new_lock_file_only_with_its_final_mode() {
        // Fixture::new reads the environment (TMPDIR), which env tests change under this lock.
        let _env = crate::testenv::lock();
        let fixture = Fixture::new();
        let unnamed = tmpfile_supported(&fixture, open_at);
        let (lease, seen, opens) = with_private_umask(0o777, || {
            OPENS.with(|opens| opens.borrow_mut().clear());
            let lease = try_backend_lease_with(
                &fixture.base,
                Path::new(RECORD),
                fixture.uid,
                BackendLeaseKind::EngineShared,
                create_then_probe,
            );
            (
                lease,
                PROBED.with(std::cell::Cell::take),
                OPENS.with(|opens| opens.take()),
            )
        });
        if unnamed {
            // One unnamed open, and no create by name that a later chmod repairs.
            assert_eq!(opens.len(), 1, "{opens:?}");
            assert_eq!(opens[0] & libc::O_TMPFILE, libc::O_TMPFILE, "{opens:?}");
            assert_eq!(opens[0] & libc::O_CREAT, 0, "{opens:?}");
        } else {
            assert_by_name(&opens, "without O_TMPFILE");
        }
        let seen = seen.expect("the creation ran");
        assert_eq!(
            seen,
            Some((true, 0o600, 1)),
            "a concurrent acquirer saw {seen:?} under an owner-masking umask"
        );
        assert!(lease.unwrap().is_some());
    }

    #[test]
    fn backend_leases_create_the_lock_file_without_o_tmpfile_too() {
        // Fixture::new reads the environment (TMPDIR), which env tests change under this lock.
        let _env = crate::testenv::lock();
        let fixture = Fixture::new();
        let lock = fixture
            .path
            .join("etc/irlume/inference-backend-engine.lock");
        // Under a umask that masks every bit, the fallback's fchmod restores 0600.
        let (lease, opens) = with_private_umask(0o777, || {
            OPENS.with(|opens| opens.borrow_mut().clear());
            let lease = try_backend_lease_with(
                &fixture.base,
                Path::new(RECORD),
                fixture.uid,
                BackendLeaseKind::EngineShared,
                create_without_tmpfile,
            );
            (lease, OPENS.with(|opens| opens.take()))
        });
        let lease = lease.unwrap().expect("the fallback acquires");
        assert_eq!(opens.len(), 2, "{opens:?}");
        assert_eq!(opens[0] & libc::O_TMPFILE, libc::O_TMPFILE, "{opens:?}");
        assert_eq!(
            opens[1] & (libc::O_CREAT | libc::O_EXCL | libc::O_TMPFILE),
            libc::O_CREAT | libc::O_EXCL,
            "{opens:?}"
        );
        let meta = fs::symlink_metadata(&lock).unwrap();
        assert!(meta.is_file());
        assert_eq!((meta.mode() & 0o7777, meta.nlink()), (0o600, 1));
        // The file the fallback made is one the production path accepts.
        let other = try_backend_lease_from(
            &fixture.base,
            Path::new(RECORD),
            fixture.uid,
            BackendLeaseKind::EngineShared,
        )
        .unwrap()
        .expect("a second shared lease on the same file");
        drop((lease, other));
    }

    #[test]
    fn backend_leases_loser_of_a_creation_race_opens_the_winners_file() {
        let fixture = Fixture::new();
        let race = |kind| {
            try_backend_lease_with(
                &fixture.base,
                Path::new(RECORD),
                fixture.uid,
                kind,
                win_without_a_lock,
            )
        };
        let lock = fixture
            .path
            .join("etc/irlume/inference-backend-engine.lock");
        assert!(!lock.exists(), "the race starts without a lock file");

        // The loser takes its shared lease on the file the winner made.
        let loser = race(BackendLeaseKind::EngineShared)
            .unwrap()
            .expect("the loser of the race still acquires its lease");
        let winner = stashed();
        let other = File::open(&lock).unwrap();
        assert_eq!(
            (
                other.metadata().unwrap().dev(),
                other.metadata().unwrap().ino()
            ),
            (
                winner.metadata().unwrap().dev(),
                winner.metadata().unwrap().ino()
            ),
            "the lock file is the winner's"
        );
        // SAFETY: the opened lock file owns a live descriptor.
        let taken = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_ne!(taken, 0, "the loser holds its lease on the winner's file");
        drop(loser);
        // SAFETY: the same descriptor, once the loser has let go.
        let taken = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(
            taken, 0,
            "and on no other: nothing else was locked or left behind"
        );
    }

    #[test]
    fn backend_leases_report_contention_not_a_taken_name_after_the_race() {
        let fixture = Fixture::new();
        let race = |kind| {
            try_backend_lease_with(
                &fixture.base,
                Path::new(RECORD),
                fixture.uid,
                kind,
                win_and_hold,
            )
        };
        // The winner holds the file it made. An exclusive loser opens that
        // file and meets the winner's lease: contention, never a taken name.
        assert!(matches!(
            race(BackendLeaseKind::EngineExclusive),
            Err(SelectionError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock
        ));
        let winner = stashed();
        assert_eq!(
            winner.metadata().unwrap().mode() & 0o7777,
            0o600,
            "the winner made the file as the production creation does"
        );
        drop(winner);
        assert!(race(BackendLeaseKind::EngineExclusive).unwrap().is_some());
    }

    #[test]
    fn backend_leases_hold_nothing_without_the_configuration_directory() {
        let fixture = Fixture::new();
        fs::remove_dir(fixture.path.join("etc/irlume")).unwrap();
        for kind in [
            BackendLeaseKind::Writer,
            BackendLeaseKind::EngineShared,
            BackendLeaseKind::EngineExclusive,
        ] {
            assert!(
                try_backend_lease_from(&fixture.base, Path::new(RECORD), fixture.uid, kind)
                    .unwrap()
                    .is_none(),
                "{kind:?}"
            );
        }
        assert!(!fixture.path.join("etc/irlume").exists());
        // Writing still needs the directory.
        assert!(matches!(
            fixture.write(LITERT),
            Err(SelectionError::Io(error)) if error.kind() == io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn backend_leases_refuse_a_lock_file_without_the_exact_mode() {
        let fixture = Fixture::new();
        let name = fixture
            .path
            .join("etc/irlume/inference-backend-engine.lock");
        let acquire = || {
            try_backend_lease_from(
                &fixture.base,
                Path::new(RECORD),
                fixture.uid,
                BackendLeaseKind::EngineShared,
            )
        };
        // Each mode passes the ownership check and differs from 0600 alone.
        for mode in [0o400, 0o644, 0o700, 0o755, 0o4600] {
            let _ = fs::remove_file(&name);
            seed_record(&name, b"");
            fs::set_permissions(&name, Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(
                    acquire(),
                    Err(SelectionError::MalformedLockFile { path })
                        if path == Path::new("/etc/irlume/inference-backend-engine.lock")
                ),
                "mode {mode:o} must be refused as a malformed lock file"
            );
        }
        fs::remove_file(&name).unwrap();
        assert!(acquire().unwrap().is_some());
    }

    #[test]
    fn backend_leases_refuse_untrusted_ancestors_and_lock_members() {
        let fixture = Fixture::new();
        let root = fixture.path.join("etc/irlume");
        let acquire = || {
            try_backend_lease_from(
                &fixture.base,
                Path::new(RECORD),
                fixture.uid,
                BackendLeaseKind::Writer,
            )
        };
        let innocent = fixture.path.join("untouched");
        let name = root.join("inference-backend-writer.lock");
        seed_record(&innocent, b"unrelated data");
        fs::set_permissions(&innocent, Permissions::from_mode(0o600)).unwrap();
        // The lock file itself is malformed: a symlink, a second link, a
        // group-writable mode. The refusal names it.
        let malformed = || {
            matches!(
                acquire(),
                Err(SelectionError::MalformedLockFile { path })
                    if path == Path::new("/etc/irlume/inference-backend-writer.lock")
            )
        };
        symlink(&innocent, &name).unwrap();
        assert!(malformed());
        fs::remove_file(&name).unwrap();
        fs::hard_link(&innocent, &name).unwrap();
        assert!(malformed());
        fs::remove_file(&name).unwrap();
        assert_eq!(fs::read(&innocent).unwrap(), b"unrelated data");

        seed_record(&name, b"");
        fs::set_permissions(&name, Permissions::from_mode(0o620)).unwrap();
        assert!(malformed());
        fs::remove_file(&name).unwrap();
        // An untrusted directory is not the lock file's fault, even with a
        // malformed lock file beneath it.
        fs::set_permissions(&root, Permissions::from_mode(0o770)).unwrap();
        assert!(matches!(acquire(), Err(SelectionError::Untrusted)));
        assert!(!name.exists());
        seed_record(&name, b"");
        fs::set_permissions(&name, Permissions::from_mode(0o620)).unwrap();
        assert!(matches!(acquire(), Err(SelectionError::Untrusted)));
    }

    /// The child modes of the package lock test, each one other process for
    /// the whole test. With `ATTEMPTER` set, the child makes one non-blocking
    /// write-lock attempt for each input line `<offset> <path>` and prints `0`
    /// or `3`. With `HOLDER` set, `hold <path>` keeps that file locked until
    /// `release <path>` comes for it.
    fn package_lock_child() {
        const ATTEMPTER: &str = "IRLUME_TEST_PACKAGE_LOCK_ATTEMPTER";
        const HOLDER: &str = "IRLUME_TEST_PACKAGE_LOCK_HOLDER";
        let attempter = match (std::env::var_os(ATTEMPTER), std::env::var_os(HOLDER)) {
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => return,
            (Some(_), Some(_)) => panic!("one child mode at a time"),
        };
        use std::io::BufRead as _;
        let opened = |path: &str| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .unwrap()
        };
        // One entry per held file: a process holds an `fcntl` lock only
        // while it has the file open.
        let mut held: Vec<(String, File)> = Vec::new();
        for line in std::io::stdin().lock().lines() {
            let line = line.expect("the parent's request");
            if attempter {
                let (offset, path) = line.split_once(' ').expect("offset and path");
                let offset: libc::off_t = offset.parse().expect("a numeric offset");
                // As the package manager locks, the whole file; or with an
                // offset, one byte far into it, to show the whole file is covered.
                let taken = write_lock(&opened(path), offset, i64::from(offset != 0)).is_ok();
                println!("{}", if taken { 0 } else { 3 });
            } else if let Some(path) = line.strip_prefix("hold ") {
                let file = opened(path);
                if write_lock(&file, 0, 0).is_err() {
                    println!("busy");
                } else {
                    held.push((path.to_owned(), file));
                    println!("held");
                }
            } else if let Some(path) = line.strip_prefix("release ") {
                let position = held
                    .iter()
                    .position(|(name, _)| name == path)
                    .expect("a held file");
                drop(held.remove(position));
                println!("released");
            } else {
                panic!("unknown request {line:?}");
            }
        }
        std::process::exit(0);
    }

    /// One child of the test binary in a mode of [`package_lock_child`],
    /// spoken to through its standard streams.
    struct Child {
        stdin: Option<std::process::ChildStdin>,
        stdout: std::io::BufReader<std::process::ChildStdout>,
        child: Option<std::process::Child>,
    }

    impl Child {
        fn start(mode: &str) -> Self {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "backend::tests::backend_package_locks_exclude_another_process_in_dpkg_order",
                    "--nocapture",
                ])
                .env(mode, "1")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            Self {
                stdin: Some(child.stdin.take().unwrap()),
                stdout: std::io::BufReader::new(child.stdout.take().unwrap()),
                child: Some(child),
            }
        }

        /// Send one line and return the child's answer: its next line that is
        /// not what the test harness prints around the test.
        fn ask(&mut self, request: &str) -> String {
            use std::io::{BufRead as _, Write as _};
            let stdin = self.stdin.as_mut().expect("the child's request stream");
            writeln!(stdin, "{request}").unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            loop {
                line.clear();
                assert!(
                    self.stdout.read_line(&mut line).unwrap() > 0,
                    "the child ended before it answered {request:?}"
                );
                let answer = line.trim_end();
                if !answer.is_empty()
                    && !answer.starts_with("running ")
                    && !answer.starts_with("test ")
                {
                    return answer.to_owned();
                }
            }
        }
    }

    impl Drop for Child {
        fn drop(&mut self) {
            if let Some(mut child) = self.child.take() {
                // Closing the request stream ends the child; it is reaped here.
                drop(self.stdin.take());
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    /// The child that makes one lock attempt for each request.
    struct Attempter(Child);

    impl Attempter {
        /// Another process can take a write lock on one byte of `path` at
        /// `offset` now.
        fn free_at(&mut self, path: &Path, offset: libc::off_t) -> bool {
            assert_eq!(
                self.0.ask(&format!("{offset} {}", path.display())),
                "0",
                "another process is excluded from {}",
                path.display()
            );
            true
        }

        /// Another process is refused that lock now.
        fn busy_at(&mut self, path: &Path, offset: libc::off_t) {
            assert_eq!(
                self.0.ask(&format!("{offset} {}", path.display())),
                "3",
                "another process was not excluded from {}",
                path.display()
            );
        }
    }

    /// The child that keeps a lock on request.
    struct Holder(Child);

    impl Holder {
        fn hold(&mut self, path: &Path) {
            assert_eq!(self.0.ask(&format!("hold {}", path.display())), "held");
        }

        fn release(&mut self, path: &Path) {
            assert_eq!(
                self.0.ask(&format!("release {}", path.display())),
                "released"
            );
        }
    }

    /// dpkg's two locks are write locks another process is excluded from,
    /// taken frontend first, over absent files that are never created, and
    /// refused for a file or directory that is not root's alone.
    #[test]
    fn backend_package_locks_exclude_another_process_in_dpkg_order() {
        package_lock_child();
        // The two other processes are started late on purpose. A child forked
        // while another test of this binary holds an `flock` carries a copy of
        // that descriptor until it execs, and the copy holds the lock; the
        // tests that drop such a lock and take it again run in the first wave.
        std::thread::sleep(std::time::Duration::from_millis(250));
        let mut attempter = Attempter(Child::start("IRLUME_TEST_PACKAGE_LOCK_ATTEMPTER"));
        let mut holder = Holder(Child::start("IRLUME_TEST_PACKAGE_LOCK_HOLDER"));
        let fixture = Fixture::new();
        let dpkg = fixture.path.join("var/lib/dpkg");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&dpkg)
            .unwrap();
        // Fixed modes, whatever the umask: each directory is the caller's
        // alone, and later cases change only the one they name.
        for dir in [
            fixture.path.join("var"),
            fixture.path.join("var/lib"),
            dpkg.clone(),
        ] {
            fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        }
        let frontend = dpkg.join("lock-frontend");
        let database = dpkg.join("lock");
        let take = || package_locks_from(&fixture.base, fixture.uid, &PACKAGE_LOCKS);

        // Absent files are skipped and never created.
        assert!(take().unwrap().is_empty());
        assert!(!frontend.exists() && !database.exists());

        // One file: it alone is locked, whole, and another process is
        // excluded from it for as long as the guard lives.
        seed_record(&frontend, b"");
        assert!(attempter.free_at(&frontend, 0));
        let held = take().unwrap();
        assert_eq!(held.len(), 1);
        attempter.busy_at(&frontend, 0);
        attempter.busy_at(&frontend, 1 << 20);
        assert!(!database.exists());
        drop(held);
        assert!(attempter.free_at(&frontend, 0), "released with its guard");

        // Both files: the other process is excluded from each.
        seed_record(&database, b"");
        let held = take().unwrap();
        assert_eq!(held.len(), 2);
        attempter.busy_at(&frontend, 0);
        attempter.busy_at(&database, 0);
        drop(held);
        assert!(attempter.free_at(&frontend, 0) && attempter.free_at(&database, 0));

        // The frontend lock comes first: with both held elsewhere the refusal
        // names it, and with only the database lock held it names that one.
        holder.hold(&frontend);
        holder.hold(&database);
        assert!(matches!(
            take(),
            Err(PackageLockError::Busy {
                path: "/var/lib/dpkg/lock-frontend"
            })
        ));
        holder.release(&frontend);
        assert!(attempter.free_at(&frontend, 0));
        assert!(matches!(
            take(),
            Err(PackageLockError::Busy {
                path: "/var/lib/dpkg/lock"
            })
        ));
        // A refusal at the second file leaves the first one free.
        assert!(attempter.free_at(&frontend, 0));
        holder.release(&database);
        assert_eq!(take().unwrap().len(), 2);

        // A file that group can write is not trusted, and neither is one
        // that others can write; nothing stays held after either refusal.
        for mode in [0o660, 0o602] {
            fs::set_permissions(&database, Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(
                    take(),
                    Err(PackageLockError::Untrusted {
                        path: "/var/lib/dpkg/lock"
                    })
                ),
                "mode {mode:o}"
            );
            assert!(attempter.free_at(&frontend, 0));
        }
        fs::set_permissions(&database, Permissions::from_mode(0o600)).unwrap();
        assert_eq!(take().unwrap().len(), 2);

        // A directory where the lock file should be.
        fs::remove_file(&database).unwrap();
        fs::create_dir(&database).unwrap();
        assert!(matches!(
            take(),
            Err(PackageLockError::Untrusted {
                path: "/var/lib/dpkg/lock"
            })
        ));
        fs::remove_dir(&database).unwrap();

        // A directory that others can write: refused before anything in it
        // is opened.
        fs::set_permissions(&dpkg, Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            take(),
            Err(PackageLockError::Untrusted {
                path: "/var/lib/dpkg/lock-frontend"
            })
        ));

        // The production order and names, and a caller who is not root is
        // refused before any of the files is looked at.
        assert_eq!(
            PACKAGE_LOCKS,
            ["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"]
        );
        // SAFETY: geteuid takes no arguments and does not change credentials.
        if unsafe { libc::geteuid() } != ROOT_UID {
            assert!(matches!(
                try_package_locks(),
                Err(PackageLockError::Io { source, .. })
                    if source.kind() == io::ErrorKind::PermissionDenied
            ));
        }
    }

    #[test]
    fn backend_engine_lock_path_is_the_lease_file_in_the_records_directory() {
        let path = Path::new(ENGINE_LOCK_PATH);
        assert_eq!(path.parent(), Path::new(SELECTION_PATH).parent());
        assert_eq!(
            path.file_name().map(OsStrExt::as_bytes),
            Some(ENGINE_LOCK.to_bytes())
        );
    }

    #[test]
    fn backend_selector_production_wrappers_and_root() {
        let relative = Path::new("inference-backend-v1.json");
        assert!(matches!(
            read_selection(relative),
            Err(SelectionError::Untrusted)
        ));
        // Even if the wrapper accepted the relative path, this cannot publish.
        let zero = Selection {
            generation: [0; 16],
            ..LITERT
        };
        assert!(matches!(
            write_selection(relative, zero),
            Err(SelectionError::Untrusted)
        ));
        assert_eq!(SELECTION_PATH, "/etc/irlume/inference-backend-v1.json");
        let canonical = Path::new(SELECTION_PATH);
        assert_eq!(
            canonical.file_name().unwrap().as_bytes(),
            RECORD_NAME.to_bytes()
        );
        assert_eq!(ROOT_UID, 0);

        let expected = fs::metadata("/").unwrap();
        let root = open_root(ROOT_UID);
        if expected.uid() == 0 && expected.mode() & 0o022 == 0 {
            let actual = root.unwrap().metadata().unwrap();
            assert!(actual.is_dir());
            assert_eq!(
                (actual.dev(), actual.ino()),
                (expected.dev(), expected.ino())
            );
        } else {
            assert!(matches!(root, Err(SelectionError::Untrusted)));
        }
        assert!(matches!(
            open_root(expected.uid() ^ 1),
            Err(SelectionError::Untrusted)
        ));
    }

    #[test]
    fn backend_selector_post_publish_sync_failure_is_visible() {
        let fixture = Fixture::new();
        seed_record(&fixture.path.join(RECORD), HYBRID_JSON);
        let dir = open_selection_dir(&fixture.base, Path::new(RECORD), fixture.uid)
            .unwrap()
            .unwrap();
        // This O_PATH fd supports the rename but the kernel rejects fsync on it.
        let result = publish(&dir, LITERT, fixture.uid);
        assert_eq!(fixture.read().unwrap(), LITERT, "the rename must land");
        assert!(
            matches!(&result, Ok(AtomicWrite::VisibleNotDurable(error))
                if error.raw_os_error() == Some(libc::EBADF)),
            "directory fsync must be reported separately from rename: {result:?}"
        );
    }

    #[test]
    fn backend_selector_pre_publish_failure_keeps_old_record() {
        let fixture = Fixture::new();
        let record = fixture.path.join(RECORD);
        seed_record(&record, HYBRID_JSON);
        let parent = record.parent().unwrap();
        let dir = File::open(parent).unwrap();
        let result = publish(&dir, LITERT, fixture.uid ^ 1);
        assert!(matches!(result, Err(SelectionError::Untrusted)));
        assert_eq!(fs::read_to_string(&record).unwrap(), HYBRID_JSON);
        assert_eq!(fs::read_dir(parent).unwrap().count(), 1);
    }

    #[test]
    fn backend_selector_disk_backend_requires_string() {
        let fixture = Fixture::new();
        let record = fixture.path.join(RECORD);
        for value in [
            r#"{"hybrid":null}"#,
            r#"{"litert":null}"#,
            r#"["hybrid"]"#,
            "0",
            "null",
            "true",
        ] {
            seed_record(&record, HYBRID_JSON.replace(r#""hybrid""#, value));
            assert!(
                matches!(fixture.read(), Err(SelectionError::Invalid)),
                "non-string JSON backend was not rejected: {value}"
            );
        }
    }

    #[test]
    fn backend_selector_default_and_exact_values() {
        let fixture = Fixture::new();
        let default = Selection {
            backend: Backend::Hybrid,
            generation: [0; 16],
        };
        assert_eq!(fixture.read().unwrap(), default);
        let config = fixture.path.join("etc/irlume");
        fs::remove_dir(&config).unwrap();
        assert_eq!(fixture.read().unwrap(), default);
        assert!(!config.exists());
        assert!(matches!(
            fixture.write(LITERT),
            Err(SelectionError::Io(error)) if error.kind() == io::ErrorKind::NotFound
        ));
        make_dir(&config);

        let record = fixture.path.join(RECORD);
        for (backend, json) in [
            (Backend::Hybrid, HYBRID_JSON),
            (Backend::LiteRt, LITERT_JSON),
        ] {
            let value = Selection {
                backend,
                generation: GENERATION,
            };
            seed_record(&record, json);
            assert_eq!(fixture.read().unwrap(), value);
            fs::remove_file(&record).unwrap();
            assert!(matches!(fixture.write(value), Ok(AtomicWrite::Durable)));
            assert_eq!(fixture.read().unwrap(), value);
            assert_eq!(fs::read_to_string(&record).unwrap().trim_end(), json);
            let metadata = fs::metadata(&record).unwrap();
            assert_eq!(metadata.uid(), fixture.uid);
            assert_eq!(metadata.mode() & 0o7777, 0o644);
        }
    }

    #[test]
    fn backend_selector_repair_boundary() {
        let fixture = Fixture::new();
        let record = fixture.path.join(RECORD);
        let settings = fixture.path.join("etc/irlume/settings.conf");
        let original_settings = b"# preserve whitespace and line endings\r\nkey = untouched\r\n";
        fs::write(&settings, original_settings).unwrap();

        let invalid = [
            "{".into(),
            r#"{"version":1,"backend":"hybrid"}"#.into(),
            r#"[1,"hybrid","0123456789abcdef0011223344556677"]"#.into(),
            HYBRID_JSON.replace(r#""version":1"#, r#""version":1,"version":1"#),
            HYBRID_JSON.replace(r#""version":1"#, r#""version":1,"extra":null"#),
            HYBRID_JSON.replace(r#""version":1"#, r#""version":"1""#),
            HYBRID_JSON.replace(r#""version":1"#, r#""version":2"#),
            HYBRID_JSON.replace("hybrid", "Hybrid"),
            HYBRID_JSON.replace("hybrid", "onnx"),
            HYBRID_JSON.replace("0123", "012"),
            HYBRID_JSON.replace("0123", "00123"),
            HYBRID_JSON.replace("abcd", "ABCD"),
            HYBRID_JSON.replace("abcd", "abgd"),
            HYBRID_JSON.replace("abcd", "éab"),
            HYBRID_JSON.replace(
                "0123456789abcdef0011223344556677",
                "00000000000000000000000000000000",
            ),
            format!("{HYBRID_JSON} {{}}"),
        ];
        for input in &invalid {
            seed_record(&record, input);
            assert!(
                matches!(fixture.read(), Err(SelectionError::Invalid)),
                "{input:?} was not rejected as invalid"
            );
        }
        seed_record(&record, b"\xff");
        assert!(matches!(fixture.read(), Err(SelectionError::Invalid)));
        let mut before_repair = File::open(&record).unwrap();
        fixture.write(LITERT).unwrap();
        assert_eq!(fixture.read().unwrap(), LITERT);
        let mut old_bytes = Vec::new();
        before_repair.read_to_end(&mut old_bytes).unwrap();
        assert_eq!(old_bytes, b"\xff", "repair must replace, not truncate");

        let zero = Selection {
            generation: [0; 16],
            ..LITERT
        };
        assert!(matches!(fixture.write(zero), Err(SelectionError::Invalid)));
        assert_eq!(fixture.read().unwrap(), LITERT);
        assert!(matches!(
            write_selection_from(
                &fixture.base,
                Path::new("etc/irlume/settings.conf"),
                LITERT,
                fixture.uid,
            ),
            Err(SelectionError::Untrusted)
        ));
        assert_eq!(fs::read(&settings).unwrap(), original_settings);
        assert_eq!(fs::read_dir(settings.parent().unwrap()).unwrap().count(), 2);
    }

    #[test]
    fn backend_selector_rejects_untrusted_records() {
        let fixture = Fixture::new();
        let record = fixture.path.join(RECORD);
        let target = fixture.path.join("target");
        fs::write(&target, HYBRID_JSON).unwrap();
        symlink(&target, &record).unwrap();
        fixture.assert_untrusted();
        assert_eq!(fs::read_to_string(&target).unwrap(), HYBRID_JSON);
        fs::remove_file(target).unwrap();
        fixture.assert_untrusted();
        assert!(fs::symlink_metadata(&record)
            .unwrap()
            .file_type()
            .is_symlink());
        fs::remove_file(&record).unwrap();

        fs::create_dir(&record).unwrap();
        fixture.assert_untrusted();
        fs::remove_dir(&record).unwrap();
        let fifo = CString::new(record.as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo` is a valid C pathname in the private fixture.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        fixture.assert_untrusted();
        fs::remove_file(&record).unwrap();
        let _socket = UnixListener::bind(&record).unwrap();
        fixture.assert_untrusted();
        fs::remove_file(&record).unwrap();

        seed_record(&record, HYBRID_JSON);
        for mode in [0o664, 0o646] {
            fs::set_permissions(&record, Permissions::from_mode(mode)).unwrap();
            fixture.assert_untrusted();
            assert_eq!(fs::read_to_string(&record).unwrap(), HYBRID_JSON);
        }
        fs::set_permissions(&record, Permissions::from_mode(0o644)).unwrap();
        let dir = File::open(record.parent().unwrap()).unwrap();
        assert!(matches!(trusted_record(&dir, fixture.uid), Ok(Some(_))));
        assert!(matches!(
            trusted_record(&dir, fixture.uid ^ 1),
            Err(SelectionError::Untrusted)
        ));
    }

    #[test]
    fn backend_selector_rejects_untrusted_directories() {
        let fixture = Fixture::new();
        let config = fixture.path.join("etc/irlume");
        for dir in [&config, &fixture.path.join("etc")] {
            for mode in [0o770, 0o707] {
                fs::set_permissions(dir, Permissions::from_mode(mode)).unwrap();
                fixture.assert_untrusted();
            }
            fs::set_permissions(dir, Permissions::from_mode(0o755)).unwrap();
        }

        let etc = File::open(fixture.path.join("etc")).unwrap();
        let path = Path::new("irlume/inference-backend-v1.json");
        assert!(matches!(
            read_selection_from(&etc, path, fixture.uid ^ 1),
            Err(SelectionError::Untrusted)
        ));
        assert!(matches!(
            write_selection_from(&etc, path, LITERT, fixture.uid ^ 1),
            Err(SelectionError::Untrusted)
        ));

        fs::remove_dir(&config).unwrap();
        fs::write(&config, b"not a directory").unwrap();
        fixture.assert_untrusted();
        fs::remove_file(&config).unwrap();
        let target = fixture.path.join("target");
        fs::create_dir(&target).unwrap();
        symlink(&target, &config).unwrap();
        fixture.assert_untrusted();
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        fs::remove_dir(&target).unwrap();
        fixture.assert_untrusted();
    }

    #[test]
    fn backend_selector_limits_reads_and_distinguishes_io() {
        let fixture = Fixture::new();
        let record = fixture.path.join(RECORD);
        let mut input = LITERT_JSON.to_owned();
        input.push_str(&" ".repeat(1024 - input.len()));
        seed_record(&record, &input);
        assert_eq!(fixture.read().unwrap(), LITERT);
        input.push(' ');
        seed_record(&record, &input);
        assert!(matches!(fixture.read(), Err(SelectionError::Invalid)));

        let too_long = format!("{}/irlume/inference-backend-v1.json", "x".repeat(4096));
        let too_long = Path::new(&too_long);
        assert!(matches!(
            read_selection_from(&fixture.base, too_long, fixture.uid),
            Err(SelectionError::Io(error)) if error.raw_os_error() == Some(libc::ENAMETOOLONG)
        ));
        assert!(matches!(
            write_selection_from(&fixture.base, too_long, LITERT, fixture.uid),
            Err(SelectionError::Io(error)) if error.raw_os_error() == Some(libc::ENAMETOOLONG)
        ));
    }

    #[test]
    fn backend_selector_removal_returns_the_host_to_the_default() {
        let fixture = Fixture::new();
        let dir = fixture.path.join("etc/irlume");

        // Already absent: the directory says so and nothing appears.
        assert!(matches!(fixture.remove(), Ok(AtomicWrite::Durable)));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);

        // A valid record and an invalid one are both removed, and the
        // removal leaves no other entry behind.
        for bytes in [HYBRID_JSON.as_bytes(), b"\xff".as_slice()] {
            seed_record(&fixture.path.join(RECORD), bytes);
            assert!(matches!(fixture.remove(), Ok(AtomicWrite::Durable)));
            assert_eq!(fixture.read().unwrap(), ABSENT_SELECTION);
            assert_eq!(
                fs::read_dir(&dir).unwrap().count(),
                0,
                "removal leaves no temporary entry"
            );
        }

        // An untrusted entry is never removed.
        let record = fixture.path.join(RECORD);
        let target = fixture.path.join("target");
        fs::write(&target, HYBRID_JSON).unwrap();
        symlink(&target, &record).unwrap();
        assert!(matches!(fixture.remove(), Err(SelectionError::Untrusted)));
        assert!(fs::symlink_metadata(&record)
            .unwrap()
            .file_type()
            .is_symlink());
        fs::remove_file(&record).unwrap();
        seed_record(&record, HYBRID_JSON);
        fs::set_permissions(&record, Permissions::from_mode(0o664)).unwrap();
        assert!(matches!(fixture.remove(), Err(SelectionError::Untrusted)));
        assert_eq!(fs::read_to_string(&record).unwrap(), HYBRID_JSON);
        fs::set_permissions(&record, Permissions::from_mode(0o644)).unwrap();

        // A default host takes its next record as before.
        assert!(matches!(fixture.remove(), Ok(AtomicWrite::Durable)));
        assert!(matches!(fixture.write(LITERT), Ok(AtomicWrite::Durable)));
        assert_eq!(fixture.read().unwrap(), LITERT);
    }

    #[test]
    fn backend_selector_removal_syncs_an_already_absent_directory() {
        let fixture = Fixture::new();
        // Nothing to remove. The directory is synced all the same, so a
        // sync that fails is never reported as durable: this O_PATH
        // descriptor supports the lookup, but the kernel rejects fsync on it.
        let dir = open_selection_dir(&fixture.base, Path::new(RECORD), fixture.uid)
            .unwrap()
            .unwrap();
        let result = remove_record(&dir, fixture.uid, unlink_record);
        assert!(
            matches!(&result, Ok(AtomicWrite::VisibleNotDurable(error))
                if error.raw_os_error() == Some(libc::EBADF)),
            "{result:?}"
        );
        // A directory that syncs makes the absence durable.
        let dir = File::open(fixture.path.join("etc/irlume")).unwrap();
        assert!(matches!(
            remove_record(&dir, fixture.uid, unlink_record),
            Ok(AtomicWrite::Durable)
        ));
        assert_eq!(fixture.read().unwrap(), ABSENT_SELECTION);
    }

    #[test]
    fn backend_selector_removal_reports_uncertain_durability() {
        let fixture = Fixture::new();
        let record = fixture.path.join(RECORD);

        // The directory sync fails: the record is gone, and the result says
        // that this call established no durability.
        seed_record(&record, HYBRID_JSON);
        let dir = open_selection_dir(&fixture.base, Path::new(RECORD), fixture.uid)
            .unwrap()
            .unwrap();
        let result = remove_record(&dir, fixture.uid, unlink_record);
        assert_eq!(fixture.read().unwrap(), ABSENT_SELECTION);
        assert!(
            matches!(&result, Ok(AtomicWrite::VisibleNotDurable(error))
                if error.raw_os_error() == Some(libc::EBADF)),
            "{result:?}"
        );

        // Another writer removed the record before this call unlinked it.
        fn already_removed(dir: &File) -> io::Result<()> {
            unlink_record(dir)?;
            unlink_record(dir)
        }
        seed_record(&record, LITERT_JSON);
        let dir = File::open(record.parent().unwrap()).unwrap();
        let result = remove_record(&dir, fixture.uid, already_removed);
        assert!(
            matches!(&result, Ok(AtomicWrite::VisibleNotDurable(error))
                if error.kind() == io::ErrorKind::NotFound),
            "{result:?}"
        );
        assert_eq!(fixture.read().unwrap(), ABSENT_SELECTION);
    }
}
