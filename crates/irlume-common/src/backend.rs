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

use crate::backend_platform::PackageManager;
use crate::AtomicWrite;
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fs::{File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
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

/// The lock file libalpm creates in pacman's database directory
/// (`alpm_initialize` in `lib/libalpm/alpm.c`).
pub const PACMAN_LOCK_NAME: &str = "db.lck";
const PACMAN_LOCK: &CStr = c"db.lck";

/// The package-database locks of one package manager.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackageLocks {
    /// dpkg's two lock files, [`PACKAGE_LOCKS`].
    Dpkg,
    /// pacman's lock file in the database directory `pacman-conf DBPath`
    /// names.
    Pacman {
        /// The database directory, absolute, without a trailing `/`.
        db_dir: PathBuf,
    },
}

/// How many locks [`try_package_locks`] takes for `manager` when every one
/// can be held: dpkg's two files, or pacman's one.
#[must_use]
pub fn package_lock_count(manager: PackageManager) -> usize {
    match manager {
        PackageManager::Dpkg => PACKAGE_LOCKS.len(),
        PackageManager::Pacman => 1,
    }
}

/// The database directory in the standard output of `pacman-conf DBPath`:
/// exactly one line holding an absolute path with no `.` or `..` component
/// and no NUL. pacman-conf prints the default with a trailing `/`
/// (`/var/lib/pacman/`), which is dropped. Anything else is `None`.
#[must_use]
pub fn pacman_db_dir(reply: &str) -> Option<PathBuf> {
    let line = reply.strip_suffix('\n').unwrap_or(reply);
    if line.contains(['\n', '\0']) || !line.starts_with('/') {
        return None;
    }
    if line
        .split('/')
        .any(|component| component == "." || component == "..")
    {
        return None;
    }
    let trimmed = match line.strip_suffix('/') {
        Some(rest) if !rest.is_empty() => rest,
        _ => line,
    };
    Some(PathBuf::from(trimmed))
}

/// What a package manager recorded for one installed file when its package
/// was installed: the digest of the file's bytes as shipped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shipped {
    /// pacman's per-package mtree records a SHA-256 for every file.
    Sha256([u8; 32]),
    /// dpkg's `md5sums` control file records an MD5 for every plain file.
    Md5([u8; 16]),
}

impl Shipped {
    /// The MD5 record `bytes` would have in a dpkg `md5sums` file.
    #[must_use]
    pub fn md5_of(bytes: &[u8]) -> Self {
        Shipped::Md5(md5(bytes))
    }

    /// Whether `bytes` are what the package shipped.
    #[must_use]
    pub fn matches(&self, bytes: &[u8]) -> bool {
        match self {
            Shipped::Sha256(digest) => {
                use sha2::Digest as _;
                sha2::Sha256::digest(bytes).as_slice() == digest
            }
            Shipped::Md5(digest) => md5(bytes) == *digest,
        }
    }
}

/// Largest pacman `files` list read for one package.
const MAX_PACMAN_FILES: u64 = 32 << 20;
/// Largest decompressed pacman `mtree` read for one package.
const MAX_PACMAN_MTREE: u64 = 64 << 20;
/// Largest dpkg reply read.
const MAX_DPKG_REPLY: usize = 32 << 20;

/// The record pacman's local database keeps for `path`, an absolute path,
/// under `db_dir` (`pacman-conf DBPath`), every database file opened through
/// [`trusted_open`](crate::backend_receipt::trusted_open).
///
/// The owning package is the one whose `local/<package>/files` lists the
/// path under `%FILES%`; its `local/<package>/mtree`, gzip-compressed as
/// makepkg writes it (`bsdtar --format=mtree` with `sha256`), records the
/// file's `sha256digest`. pacman's own file check compares that digest
/// (`src/pacman/check.c`). The `%BACKUP%` MD5 is not used.
///
/// # Errors
/// A database file that cannot be opened or read, two owners, or an owner
/// whose mtree, entry for the file or digest is missing or malformed: the
/// record is not there to compare with. `Ok(None)` when no package owns the
/// path.
pub fn pacman_shipped(db_dir: &Path, path: &Path) -> io::Result<Option<Shipped>> {
    pacman_shipped_with(db_dir, path, &|file| {
        crate::backend_receipt::trusted_open(file)
    })
}

/// [`pacman_shipped`] with the opener given, so a test can lay a database
/// out in a directory it owns.
///
/// # Errors
/// As [`pacman_shipped`].
pub fn pacman_shipped_with(
    db_dir: &Path,
    path: &Path,
    open: &dyn Fn(&Path) -> io::Result<File>,
) -> io::Result<Option<Shipped>> {
    let invalid = |detail: String| io::Error::new(io::ErrorKind::InvalidData, detail);
    let relative = path
        .to_str()
        .and_then(|text| text.strip_prefix('/'))
        .filter(|text| !text.is_empty() && !text.ends_with('/'))
        .ok_or_else(|| invalid(format!("{}: not an absolute file path", path.display())))?;
    let local = db_dir.join("local");
    let mut owners = Vec::new();
    for entry in std::fs::read_dir(&local)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with('.') || !entry.file_type()?.is_dir() {
            continue;
        }
        let files = match open(&local.join(name).join("files")) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let mut text = Vec::new();
        files.take(MAX_PACMAN_FILES + 1).read_to_end(&mut text)?;
        if text.len() as u64 > MAX_PACMAN_FILES {
            return Err(invalid(format!(
                "local/{name}/files is larger than irlume reads"
            )));
        }
        if pacman_files_list(&text).any(|listed| listed == relative.as_bytes()) {
            owners.push(name.to_owned());
        }
    }
    let owner = match owners.as_slice() {
        [] => return Ok(None),
        [owner] => owner,
        _ => {
            return Err(invalid(format!(
                "package record: {} is listed by more than one package",
                path.display()
            )))
        }
    };
    let mtree = open(&local.join(owner).join("mtree")).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("package record: local/{owner}/mtree: {error}"),
        )
    })?;
    let mut text = Vec::new();
    flate2::read::GzDecoder::new(mtree)
        .take(MAX_PACMAN_MTREE + 1)
        .read_to_end(&mut text)
        .map_err(|error| invalid(format!("package record: local/{owner}/mtree: {error}")))?;
    if text.len() as u64 > MAX_PACMAN_MTREE {
        return Err(invalid(format!(
            "package record: local/{owner}/mtree is larger than irlume reads"
        )));
    }
    mtree_sha256(&text, relative)
        .map(|digest| Some(Shipped::Sha256(digest)))
        .ok_or_else(|| {
            invalid(format!(
                "package record: local/{owner}/mtree has no sha256digest for {}",
                path.display()
            ))
        })
}

/// The paths a pacman `files` list names under `%FILES%`, without their
/// leading `/`, as pacman writes them.
fn pacman_files_list(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut section = false;
    text.split(|byte| *byte == b'\n').filter(move |line| {
        if line.starts_with(b"%") && line.ends_with(b"%") && line.len() > 1 {
            section = *line == b"%FILES%";
            return false;
        }
        section && !line.is_empty()
    })
}

/// The `sha256digest` of the mtree entry for `relative` (no leading `/`):
/// the one line whose first field, with libarchive's `\ooo` escapes
/// decoded, is `./<relative>`. `None` when there is no such line, more than
/// one, or no well-formed digest on it.
fn mtree_sha256(text: &[u8], relative: &str) -> Option<[u8; 32]> {
    let wanted = format!("./{relative}");
    let mut found = None;
    for line in text.split(|byte| *byte == b'\n') {
        let line = std::str::from_utf8(line).ok()?;
        if line.starts_with('#') || line.starts_with('/') || line.trim().is_empty() {
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let name = mtree_unescape(fields.next()?)?;
        if name != wanted {
            continue;
        }
        if found.is_some() {
            return None;
        }
        let digest = fields.find_map(|field| field.strip_prefix("sha256digest="))?;
        found = Some(hex_digest::<32>(digest)?);
    }
    found
}

/// A libarchive mtree name with its `\ooo` octal escapes decoded.
fn mtree_unescape(name: &str) -> Option<String> {
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'\\' {
            let digits = bytes.get(at + 1..at + 4)?;
            if !digits.iter().all(|digit| (b'0'..=b'7').contains(digit)) {
                return None;
            }
            let value = digits
                .iter()
                .fold(0u16, |value, digit| value * 8 + u16::from(digit - b'0'));
            out.push(u8::try_from(value).ok()?);
            at += 4;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `N` bytes from exactly `2 * N` hexadecimal digits, either case.
fn hex_digest<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// The package `dpkg-query -S <path>` names as the one owner of `path`:
/// exactly one line `<package>: <path>`, the package name as dpkg spells
/// one, with an optional `:<architecture>`.
///
/// # Errors
/// `InvalidData` for any other reply, a diversion or several owners
/// included.
pub fn dpkg_owner(stdout: &[u8], path: &Path) -> io::Result<String> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "package record: dpkg-query -S answered another shape",
        )
    };
    let text = std::str::from_utf8(stdout).map_err(|_| invalid())?;
    let line = text.strip_suffix('\n').ok_or_else(invalid)?;
    if line.contains('\n') {
        return Err(invalid());
    }
    let (package, named) = line.split_once(": ").ok_or_else(invalid)?;
    if Path::new(named) != path {
        return Err(invalid());
    }
    let (name, architecture) = package.split_once(':').unwrap_or((package, ""));
    let valid_name = name.len() >= 2
        && name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b));
    let valid_architecture = architecture
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid_name || !valid_architecture {
        return Err(invalid());
    }
    Ok(package.to_owned())
}

/// The MD5 a package's `md5sums` control file records for `path`, read as
/// deb-md5sums(5) specifies it: one line per file, 32 hexadecimal digits of
/// either case, two spaces, then the path without its leading `/`, each
/// line ended by a newline, with no trailing whitespace and no empty line.
///
/// # Errors
/// `InvalidData` for a file that is not of that shape anywhere, and for a
/// file with no line, or more than one, for `path`.
pub fn md5sums_digest(md5sums: &[u8], path: &Path) -> io::Result<[u8; 16]> {
    let invalid = |detail: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("package record: {detail}"),
        )
    };
    let relative = path
        .to_str()
        .and_then(|text| text.strip_prefix('/'))
        .ok_or_else(|| invalid("not an absolute path"))?;
    let text = std::str::from_utf8(md5sums).map_err(|_| invalid("md5sums is not text"))?;
    let body = text
        .strip_suffix('\n')
        .ok_or_else(|| invalid("md5sums does not end with a newline"))?;
    let mut found = None;
    for line in body.split('\n') {
        let (digest, named) = line
            .split_at_checked(32)
            .ok_or_else(|| invalid("a malformed md5sums line"))?;
        let named = named
            .strip_prefix("  ")
            .filter(|named| {
                !named.is_empty()
                    && !named.starts_with(char::is_whitespace)
                    && !named.ends_with(char::is_whitespace)
            })
            .ok_or_else(|| invalid("a malformed md5sums line"))?;
        let digest = hex_digest::<16>(digest).ok_or_else(|| invalid("a malformed md5sums line"))?;
        if named == relative && found.replace(digest).is_some() {
            return Err(invalid("md5sums names the file twice"));
        }
    }
    found.ok_or_else(|| invalid(&format!("md5sums has no line for {}", path.display())))
}

/// The record dpkg keeps for `path`: the owner `dpkg-query -S` names and
/// the line `dpkg-query --control-show <owner> md5sums` has for the path,
/// dpkg-query(1)'s interface to its database. `query` runs `dpkg-query`
/// with the given arguments, at its packaged path.
///
/// # Errors
/// A query that could not run, a `dpkg-query -S` that failed other than by
/// exiting 1, a malformed reply, or an owner whose `md5sums` has no line
/// for the path. `Ok(None)` only when `dpkg-query -S` exits 1: no owner.
pub fn dpkg_shipped(
    path: &Path,
    query: &mut dyn FnMut(&[&str]) -> io::Result<std::process::Output>,
) -> io::Result<Option<Shipped>> {
    let text = path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "package record: a path that is not text",
        )
    })?;
    let owner = query(&["-S", text])?;
    // dpkg-query(1), "EXIT STATUS": 1 is "no file or package being found"
    // for `-S`; 2 is a fatal error, such as a database it could not read
    // (dpkg 1.21.22, `src/query/main.c`: `searchfiles` counts unmatched
    // patterns and `main` returns `!!ret`; `ohshit` exits 2).
    match owner.status.code() {
        Some(0) => {}
        Some(1) => return Ok(None),
        _ => {
            return Err(io::Error::other(format!(
                "package record: dpkg-query -S failed: {}",
                owner.status
            )))
        }
    }
    if owner.stdout.len() > MAX_DPKG_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "package record: oversized reply",
        ));
    }
    let package = dpkg_owner(&owner.stdout, path)?;
    let sums = query(&["--control-show", &package, "md5sums"])?;
    if !sums.status.success() || sums.stdout.len() > MAX_DPKG_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("package record: no md5sums for {package}"),
        ));
    }
    md5sums_digest(&sums.stdout, path).map(|digest| Some(Shipped::Md5(digest)))
}

/// RFC 1321 MD5, for comparing a file with dpkg's `md5sums` record; never
/// used to protect anything by itself.
fn md5(bytes: &[u8]) -> [u8; 16] {
    const SHIFT: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    // RFC 1321 section 3.4's table T[1..64], the integer part of
    // 2^32 * |sin(i)|, written out so that no floating-point library
    // computes it; `md5_matches_the_rfc_1321_test_suite` checks it.
    const TABLE: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];
    let mut state: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut message = bytes.to_vec();
    let bits = (bytes.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bits.to_le_bytes());
    for block in message.chunks_exact(64) {
        let words: Vec<u32> = block
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
            .collect();
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let rotated = a
                .wrapping_add(f)
                .wrapping_add(TABLE[i])
                .wrapping_add(words[g])
                .rotate_left(SHIFT[i]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(rotated);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 16];
    for (chunk, word) in out.chunks_exact_mut(4).zip(state) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// A package-database lock, held while the guard is live: a write lock on
/// one of dpkg's files, or pacman's lock file, which irlume created and
/// removes when it lets go.
#[derive(Debug)]
#[must_use = "the lock is held only while the guard is live"]
pub struct PackageLock {
    held: Held,
}

#[derive(Debug)]
enum Held {
    /// An `fcntl` write lock, released when the descriptor closes.
    Fcntl { _file: File },
    /// pacman's lock file; `None` once released.
    Pacman(Option<PacmanLock>),
}

/// pacman's lock as irlume holds it: `db.lck` and a private file beside it,
/// each a distinct inode irlume keeps a descriptor for.
#[derive(Debug)]
struct PacmanLock {
    /// The database directory, opened through the trusted walk.
    dir: File,
    /// The `db.lck` irlume created.
    lock: File,
    /// The private file, and its name in `dir`.
    private: File,
    private_name: CString,
    /// `<db_dir>/db.lck`, for refusals.
    path: PathBuf,
}

/// `renameat2(.., RENAME_EXCHANGE)` of two names in one directory. A test
/// supplies one that fails as a filesystem without the exchange does.
type Exchange = fn(&File, &CStr, &CStr) -> io::Result<()>;

/// `unlinkat(2)` of one name in a directory. A test supplies one that fails
/// for `db.lck`, as a filesystem remounted read-only does.
type Unlink = fn(&File, &CStr) -> io::Result<()>;

/// The steps of a pacman lock release a test can act between.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReleaseStep {
    /// Before the first exchange.
    Start,
    /// After the first exchange, before the identity check.
    Exchanged,
    /// After the exchange that puts a replacement back, before the private
    /// name is removed.
    PutBack,
}

impl PackageLock {
    /// Let the lock go, and say when it could not be let go as it was taken.
    ///
    /// A write lock on a dpkg file ends when its descriptor closes. pacman's
    /// `db.lck` is removed only while it is the file irlume created, and
    /// the name is never absent while irlume releases it: the lock and
    /// irlume's private file are exchanged atomically
    /// (`renameat2(RENAME_EXCHANGE)`), the private name is checked by
    /// `fstat` to hold the lock irlume created, and only then are both
    /// removed, `db.lck` after one more identity check. A file that replaced
    /// `db.lck` is put back by a second exchange and left. This is pacman's
    /// own contract, not an absolute guarantee: Linux has no unlink by
    /// descriptor, so an administrator who deletes `db.lck` between the last
    /// identity check and the unlink can make irlume remove a replacement,
    /// as pacman's own unlock, which checks nothing, can.
    ///
    /// Dropping the guard releases it the same way and discards the error.
    ///
    /// # Errors
    /// [`PackageLockError::Replaced`] when `db.lck` is no longer the file
    /// irlume created, [`PackageLockError::LeftInPlace`] when the filesystem
    /// refused the exchange and irlume's `db.lck` stays, and
    /// [`PackageLockError::Stranded`] when a step after the exchange failed
    /// with both names holding a file, [`PackageLockError::ReplacedAgain`]
    /// when `db.lck` changed again before a replacement was put back,
    /// [`PackageLockError::Leftover`] around any of these when irlume's
    /// private file could not be removed as well, and
    /// [`PackageLockError::NotReleased`] for another failure; each names
    /// `db.lck`, any other file left, and the recovery.
    pub fn release(self) -> Result<(), PackageLockError> {
        self.release_with(renameat2_exchange, &mut |_| {})
    }

    /// [`PackageLock::release`] with the exchange and a hook between its
    /// steps, which a test uses to race a replacement.
    fn release_with(
        self,
        exchange: Exchange,
        hook: &mut dyn FnMut(ReleaseStep),
    ) -> Result<(), PackageLockError> {
        self.release_using(exchange, unlink_at, hook)
    }

    /// [`PackageLock::release_with`] with the unlink as well, which a test
    /// makes fail.
    fn release_using(
        mut self,
        exchange: Exchange,
        unlink: Unlink,
        hook: &mut dyn FnMut(ReleaseStep),
    ) -> Result<(), PackageLockError> {
        match &mut self.held {
            Held::Fcntl { .. } => Ok(()),
            Held::Pacman(lock) => match lock.take() {
                Some(lock) => lock.release(exchange, unlink, hook),
                None => Ok(()),
            },
        }
    }
}

impl Drop for PackageLock {
    fn drop(&mut self) {
        if let Held::Pacman(lock) = &mut self.held {
            if let Some(lock) = lock.take() {
                let _ = lock.release(renameat2_exchange, unlink_at, &mut |_| {});
            }
        }
    }
}

impl PacmanLock {
    fn release(
        self,
        exchange: Exchange,
        unlink: Unlink,
        hook: &mut dyn FnMut(ReleaseStep),
    ) -> Result<(), PackageLockError> {
        // Any other failure can leave irlume's own `db.lck` in place, and
        // says how to recover.
        let io = |source| PackageLockError::NotReleased {
            path: self.path.clone(),
            source,
        };
        let scratch = self
            .path
            .with_file_name(std::ffi::OsStr::from_bytes(self.private_name.to_bytes()));
        // A diagnosis keeps its text; a private file that could not be
        // removed is added to it.
        let leftover = |error: PackageLockError, removed: io::Result<bool>| match removed {
            Err(source) => PackageLockError::Leftover {
                error: Box::new(error),
                scratch: scratch.clone(),
                source,
            },
            Ok(_) => error,
        };
        let lock = file_identity(&self.lock).map_err(io)?;
        let private = file_identity(&self.private).map_err(io)?;
        hook(ReleaseStep::Start);
        if let Err(error) = exchange(&self.dir, PACMAN_LOCK, &self.private_name) {
            // Nothing was renamed. Only irlume's own private file goes; the
            // error returned already says irlume's lock may remain.
            let removed = remove_if(&self.dir, &self.private_name, private, unlink);
            let error = if exchange_unsupported(&error) {
                PackageLockError::LeftInPlace {
                    path: self.path.clone(),
                }
            } else {
                io(error)
            };
            return Err(leftover(error, removed));
        }
        hook(ReleaseStep::Exchanged);
        // From here both names hold a file until a step completes, so a
        // failure names both.
        let stranded = |source| PackageLockError::Stranded {
            path: self.path.clone(),
            scratch: scratch.clone(),
            source,
        };
        let replaced_again = || PackageLockError::ReplacedAgain {
            path: self.path.clone(),
            scratch: scratch.clone(),
        };
        match identity_at(&self.dir, &self.private_name) {
            Ok(found) if found == lock => {
                // The private name holds the lock irlume created, and
                // `db.lck` holds irlume's private file: both are irlume's own.
                unlink(&self.dir, &self.private_name).map_err(stranded)?;
                // The documented residual: between this check and the
                // unlink, only an administrator deleting `db.lck` can put
                // another file there. A `db.lck` that is irlume's private
                // file and cannot be removed still blocks pacman, so that
                // failure is reported.
                remove_if(&self.dir, PACMAN_LOCK, private, unlink).map_err(io)?;
                Ok(())
            }
            Ok(_) => {
                // `db.lck` had been replaced: put the replacement back,
                // without the name ever being absent, and remove only
                // irlume's private file. The put back is made only over
                // irlume's own placeholder: a lock that took `db.lck` after
                // an administrator removed it is not displaced.
                match identity_at(&self.dir, PACMAN_LOCK) {
                    Ok(found) if found == private => {}
                    Ok(_) => return Err(replaced_again()),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        return Err(replaced_again())
                    }
                    Err(error) => return Err(stranded(error)),
                }
                exchange(&self.dir, PACMAN_LOCK, &self.private_name).map_err(stranded)?;
                hook(ReleaseStep::PutBack);
                // The exchange swaps names, not the files seen before it:
                // the private name holds the placeholder unless `db.lck`
                // changed in between, and then both are left.
                match identity_at(&self.dir, &self.private_name) {
                    Ok(found) if found == private => {}
                    Ok(_) => return Err(replaced_again()),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        return Err(replaced_again())
                    }
                    Err(error) => return Err(stranded(error)),
                }
                // `db.lck` is not irlume's either way, and the error says so.
                let removed = remove_if(&self.dir, &self.private_name, private, unlink);
                Err(leftover(
                    PackageLockError::Replaced {
                        path: self.path.clone(),
                    },
                    removed,
                ))
            }
            Err(error) => {
                // Unread, so nothing shows a replacement: put the names back
                // as they were, which leaves irlume's own lock at `db.lck`
                // unless it had been replaced, and say that it may remain.
                exchange(&self.dir, PACMAN_LOCK, &self.private_name).map_err(stranded)?;
                let removed = remove_if(&self.dir, &self.private_name, private, unlink);
                Err(leftover(io(error), removed))
            }
        }
    }
}

/// Why the package database could not be locked or let go.
#[derive(Debug, thiserror::Error)]
pub enum PackageLockError {
    /// Another process holds the file: a package operation is running.
    #[error("the package database lock {} is held by another process", path.display())]
    Busy {
        /// The lock file: one of [`PACKAGE_LOCKS`], or pacman's `db.lck`.
        path: PathBuf,
    },
    /// The file, or a directory on the way to it, is not root's alone.
    #[error("untrusted package database lock {}", path.display())]
    Untrusted {
        /// The lock file the walk had reached.
        path: PathBuf,
    },
    /// The lock could not be taken or let go for another filesystem reason,
    /// or the caller is not root.
    #[error("package database lock {}: {source}", path.display())]
    Io {
        /// The lock file the call had reached, or the database directory
        /// when the exchange probe failed there.
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// The filesystem of pacman's database directory cannot exchange two
    /// names atomically, so a pacman lock could not be let go safely. Found
    /// before any lock is created.
    #[error(
        "the filesystem of {} does not support an atomic exchange; irlume cannot release a pacman lock safely here",
        db_dir.display()
    )]
    ExchangeUnsupported {
        /// The database directory.
        db_dir: PathBuf,
    },
    /// At release, `db.lck` was no longer the file irlume created; the
    /// replacement was left in place.
    #[error(
        "pacman lock {} is no longer the one irlume created; remove it by hand once no package operation runs",
        path.display()
    )]
    Replaced {
        /// `<db_dir>/db.lck`.
        path: PathBuf,
    },
    /// At release, another failure stopped the release, so irlume's own
    /// `db.lck` may still be in place.
    #[error(
        "pacman lock {} could not be released ({source}); irlume's own lock may remain: remove it by hand once no package operation runs",
        path.display()
    )]
    NotReleased {
        /// `<db_dir>/db.lck`.
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// At release, `db.lck` had been replaced, and it changed again before
    /// or during the put back: irlume left `db.lck` and its private name as
    /// they were, and neither holds irlume's lock. Either name may be empty.
    #[error(
        "pacman lock {} had been replaced and changed again during the release; irlume left it and {} as they were, and neither holds irlume's lock: remove whichever remain by hand once no package operation runs",
        path.display(),
        scratch.display()
    )]
    ReplacedAgain {
        /// `<db_dir>/db.lck`.
        path: PathBuf,
        /// irlume's private name beside it.
        scratch: PathBuf,
    },
    /// A release failed as `error` says, and irlume's private file could
    /// not be removed either.
    #[error(
        "{error}; irlume's file {} could not be removed ({source}): remove it by hand too",
        scratch.display()
    )]
    Leftover {
        /// The release's own diagnosis.
        error: Box<PackageLockError>,
        /// irlume's private file beside `db.lck`.
        scratch: PathBuf,
        #[source]
        source: io::Error,
    },
    /// At release, a step after the first exchange failed while both
    /// `db.lck` and irlume's private name held a file: irlume's lock, or the
    /// file that had replaced it, at one, and irlume's private file at the
    /// other.
    #[error(
        "pacman lock {} could not be released ({source}); {} may remain beside it: remove both by hand once no package operation runs",
        path.display(),
        scratch.display()
    )]
    Stranded {
        /// `<db_dir>/db.lck`.
        path: PathBuf,
        /// irlume's private name beside it.
        scratch: PathBuf,
        #[source]
        source: io::Error,
    },
    /// At release, the filesystem refused the exchange, so irlume's own
    /// `db.lck` was left in place.
    #[error(
        "pacman lock {} was left in place because its filesystem refused an atomic exchange; remove it by hand once no package operation runs",
        path.display()
    )]
    LeftInPlace {
        /// `<db_dir>/db.lck`.
        path: PathBuf,
    },
}

/// Hold the package database's locks without waiting.
///
/// For dpkg, each of [`PACKAGE_LOCKS`] that exists is opened through
/// directories that are root-owned and not writable by group or others,
/// following no symlink, and locked for writing with `fcntl`: the lock dpkg
/// and a package manager take, so it conflicts with theirs. The lock covers
/// the whole file and the descriptor is close-on-exec. Nothing is created: an
/// absent file, or an absent directory on the way to it, is skipped. The
/// files are locked in dpkg's order, and a refusal at one releases those
/// before it.
///
/// For pacman, the database directory is opened through the same trusted
/// walk, and `db.lck` is created in it as libalpm creates it
/// (`_alpm_handle_lock` in `lib/libalpm/handle.c`: exclusive creation, mode
/// 0000), so it conflicts with pacman's own lock. Before that, two scratch
/// files are exchanged once to prove the filesystem can exchange names
/// atomically, which the release needs (see [`PackageLock::release`]); the
/// scratch files are removed again.
///
/// # Errors
/// [`PackageLockError::Busy`] for a file another process holds or an
/// existing `db.lck`, [`PackageLockError::Untrusted`] for an unsafe path or
/// file, [`PackageLockError::ExchangeUnsupported`] for a pacman database
/// directory whose filesystem cannot exchange names, and
/// [`PackageLockError::Io`] for any other failure, a caller who is not root
/// included. The error names the file it concerns, or, for a failed
/// exchange probe, the database directory.
pub fn try_package_locks(locks: &PackageLocks) -> Result<Vec<PackageLock>, PackageLockError> {
    let first = match locks {
        PackageLocks::Dpkg => PathBuf::from(PACKAGE_LOCKS[0]),
        PackageLocks::Pacman { db_dir } => db_dir.join(PACMAN_LOCK_NAME),
    };
    // SAFETY: geteuid has no pointer arguments and does not change privilege.
    if unsafe { libc::geteuid() } != ROOT_UID {
        return Err(PackageLockError::Io {
            path: first,
            source: io::Error::from(io::ErrorKind::PermissionDenied),
        });
    }
    let root = open_root(ROOT_UID).map_err(|error| match error {
        // `/` itself failed the check, so the first lock file is named.
        SelectionError::Untrusted => PackageLockError::Untrusted {
            path: first.clone(),
        },
        // Opening `/` cannot reach the record's own refusals.
        error => PackageLockError::Io {
            path: first.clone(),
            source: match error {
                SelectionError::Io(source) => source,
                _ => io::Error::new(io::ErrorKind::PermissionDenied, "untrusted root"),
            },
        },
    })?;
    match locks {
        PackageLocks::Dpkg => package_locks_from(&root, ROOT_UID, &PACKAGE_LOCKS),
        PackageLocks::Pacman { db_dir } => {
            pacman_lock_from(&root, ROOT_UID, db_dir, renameat2_exchange).map(|lock| vec![lock])
        }
    }
}

/// [`try_package_locks`] for dpkg below an opened root, where `owner` stands
/// in for root. `paths` are absolute and name the files in the order to take
/// them.
fn package_locks_from(
    base: &File,
    owner: u32,
    paths: &[&'static str],
) -> Result<Vec<PackageLock>, PackageLockError> {
    let mut held = Vec::with_capacity(paths.len());
    for &path in paths {
        let refused = |source| PackageLockError::Io {
            path: PathBuf::from(path),
            source,
        };
        let untrusted = || PackageLockError::Untrusted {
            path: PathBuf::from(path),
        };
        let relative = Path::new(path).strip_prefix("/").map_err(|_| untrusted())?;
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
            Err(error) if error.kind() == io::ErrorKind::InvalidData => return Err(untrusted()),
            Err(error) => return Err(refused(error)),
        };
        if let Err(error) = write_lock(&file, 0, 0) {
            return Err(match error.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::PermissionDenied => {
                    PackageLockError::Busy {
                        path: PathBuf::from(path),
                    }
                }
                _ => refused(error),
            });
        }
        held.push(PackageLock {
            held: Held::Fcntl { _file: file },
        });
    }
    Ok(held)
}

/// The flags libalpm creates `db.lck` with, plus `O_NOFOLLOW`; irlume's
/// private and scratch files are created the same way. `open_at` adds
/// `O_CLOEXEC`.
const CREATE_EXCLUSIVE: libc::c_int =
    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;

/// [`try_package_locks`] for pacman below an opened root, where `owner`
/// stands in for root. `db_dir` is absolute.
fn pacman_lock_from(
    base: &File,
    owner: u32,
    db_dir: &Path,
    exchange: Exchange,
) -> Result<PackageLock, PackageLockError> {
    // The private file's name is drawn before `db.lck` exists, so no step
    // that can fail on its own sits between the two creations.
    let private_name = scratch_name("").map_err(|source| PackageLockError::Io {
        path: db_dir.join(PACMAN_LOCK_NAME),
        source,
    })?;
    pacman_lock_named(base, owner, db_dir, exchange, private_name, &mut || {})
}

/// [`pacman_lock_from`] with the private file's name given, and a hook run
/// after `db.lck` is created and before the private file is. A test gives
/// a name that is taken, or replaces `db.lck` in the hook.
fn pacman_lock_named(
    base: &File,
    owner: u32,
    db_dir: &Path,
    exchange: Exchange,
    private_name: CString,
    created_hook: &mut dyn FnMut(),
) -> Result<PackageLock, PackageLockError> {
    let path = db_dir.join(PACMAN_LOCK_NAME);
    let untrusted = || PackageLockError::Untrusted { path: path.clone() };
    let io = |source| PackageLockError::Io {
        path: path.clone(),
        source,
    };
    let relative = db_dir.strip_prefix("/").map_err(|_| untrusted())?;
    let dir = open_trusted_dir(base, relative, owner).map_err(|error| match error {
        SelectionError::Io(source) => io(source),
        _ => untrusted(),
    })?;
    // The probe runs in the directory and never creates `db.lck`.
    probe_exchange(&dir, exchange, unlink_at).map_err(|error| match error {
        Some(source) => PackageLockError::Io {
            path: db_dir.to_path_buf(),
            source,
        },
        None => PackageLockError::ExchangeUnsupported {
            db_dir: db_dir.to_path_buf(),
        },
    })?;
    let lock = match open_at(&dir, PACMAN_LOCK, CREATE_EXCLUSIVE, 0) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(PackageLockError::Busy { path })
        }
        Err(error) => return Err(io(error)),
    };
    // From here on a refusal removes the `db.lck` irlume just created only
    // while the name still gives it: by identity once that is known (by
    // name in the one step before, when its identity cannot be read). A
    // name that changed is refused and left alone, as the check after the
    // private file does.
    let created = match file_identity(&lock) {
        Ok(created) => created,
        Err(error) => {
            let _ = unlink_at(&dir, PACMAN_LOCK);
            return Err(io(error));
        }
    };
    created_hook();
    let private = match open_at(&dir, &private_name, CREATE_EXCLUSIVE, 0) {
        Ok(file) => file,
        Err(error) => {
            // Without a private file the lock cannot be let go safely. The
            // refusal is returned whether or not the removal succeeds, as
            // after a failed `fstat` above.
            let _ = remove_if(&dir, PACMAN_LOCK, created, unlink_at);
            return Err(io(error));
        }
    };
    // The lock is pacman's only while `db.lck` still names the file irlume
    // created. A name that was removed and taken by another process in
    // between is refused as busy; only irlume's own private file, which it
    // created exclusively under its random name, is removed, and the file
    // now at `db.lck` is left.
    match identity_at(&dir, PACMAN_LOCK) {
        Ok(found) if found == created => {}
        named => {
            let _ = unlink_at(&dir, &private_name);
            return Err(match named {
                Ok(_) => PackageLockError::Busy { path },
                Err(error) => io(error),
            });
        }
    }
    Ok(PackageLock {
        held: Held::Pacman(Some(PacmanLock {
            dir,
            lock,
            private,
            private_name,
            path,
        })),
    })
}

/// A name for one of irlume's files beside `db.lck`:
/// `db.lck.irlume-<kind><pid>-<random>`.
fn scratch_name(kind: &str) -> io::Result<CString> {
    let mut random = [0_u8; 8];
    // SAFETY: the buffer is writable for its whole length, and getrandom
    // writes at most that many bytes.
    let filled = unsafe { libc::getrandom(random.as_mut_ptr().cast(), random.len(), 0) };
    if usize::try_from(filled).ok() != Some(random.len()) {
        return Err(io::Error::last_os_error());
    }
    CString::new(format!(
        "{PACMAN_LOCK_NAME}.irlume-{kind}{}-{:016x}",
        std::process::id(),
        u64::from_ne_bytes(random)
    ))
    .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// Exchange two scratch files once and check by identity that their names
/// swapped, then remove both. `Err(None)` when the filesystem cannot
/// exchange names (`EINVAL`, `ENOSYS`, or no swap seen), `Err(Some(_))` for
/// another failure, a scratch file that could not be removed included.
fn probe_exchange(dir: &File, exchange: Exchange, unlink: Unlink) -> Result<(), Option<io::Error>> {
    let stem = scratch_name("probe-").map_err(Some)?;
    probe_exchange_named(dir, &stem, exchange, unlink)
}

/// [`probe_exchange`] with the scratch files' stem given. A test gives one
/// whose second name is taken.
fn probe_exchange_named(
    dir: &File,
    stem: &CStr,
    exchange: Exchange,
    unlink: Unlink,
) -> Result<(), Option<io::Error>> {
    let named = |suffix: &str| {
        let mut name = stem.to_bytes().to_vec();
        name.extend_from_slice(suffix.as_bytes());
        CString::new(name).map_err(|_| Some(io::Error::from(io::ErrorKind::InvalidInput)))
    };
    let (a_name, b_name) = (named("-a")?, named("-b")?);
    let a = open_at(dir, &a_name, CREATE_EXCLUSIVE, 0).map_err(Some)?;
    let b = match open_at(dir, &b_name, CREATE_EXCLUSIVE, 0) {
        Ok(file) => file,
        Err(error) => {
            return Err(Some(match unlink(dir, &a_name) {
                Ok(()) => error,
                Err(cleanup) => io::Error::new(
                    error.kind(),
                    format!(
                        "{} could not be created ({error}); {} was left behind: {cleanup}",
                        b_name.to_string_lossy(),
                        a_name.to_string_lossy()
                    ),
                ),
            }));
        }
    };
    let exchanged = exchange(dir, &a_name, &b_name);
    let swapped = exchanged.is_ok()
        && identity_at(dir, &a_name).ok() == file_identity(&b).ok()
        && identity_at(dir, &b_name).ok() == file_identity(&a).ok();
    // Both names hold irlume's scratch files whether or not they swapped.
    // A file left behind means a release here could not remove `db.lck`
    // either, so the probe refuses before one exists, naming the file.
    let removed = [&a_name, &b_name].map(|name| {
        unlink(dir, name).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("{} was left behind: {error}", name.to_string_lossy()),
            )
        })
    });
    if let Some(Err(error)) = removed.into_iter().find(Result::is_err) {
        return Err(Some(error));
    }
    match exchanged {
        Err(error) if !exchange_unsupported(&error) => Err(Some(error)),
        _ if swapped => Ok(()),
        _ => Err(None),
    }
}

/// rename(2): `EINVAL` when the filesystem does not support a flag;
/// `ENOSYS` when the kernel has no `renameat2`.
fn exchange_unsupported(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS))
}

/// Exchange the names `from` and `to` in `dir` atomically. Both must exist;
/// both exist throughout.
fn renameat2_exchange(dir: &File, from: &CStr, to: &CStr) -> io::Result<()> {
    // SAFETY: `dir` is a live directory descriptor, both names are
    // NUL-terminated strings that outlive the call, and RENAME_EXCHANGE is a
    // flag the call only reads.
    let exchanged = unsafe {
        libc::renameat2(
            dir.as_raw_fd(),
            from.as_ptr(),
            dir.as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if exchanged != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The device and inode of what `name` in `dir` is, without following a
/// symlink.
fn identity_at(dir: &File, name: &CStr) -> io::Result<(u64, u64)> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir` is a live descriptor, `name` is NUL-terminated, and
    // `stat` is writable storage for one `struct stat`, which fstatat fills
    // on success.
    let found = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if found != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatat returned 0, so it initialized `stat`.
    let stat = unsafe { stat.assume_init() };
    Ok((stat.st_dev, stat.st_ino))
}

fn file_identity(file: &File) -> io::Result<(u64, u64)> {
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

fn unlink_at(dir: &File, name: &CStr) -> io::Result<()> {
    // SAFETY: only `name` in this live directory is unlinked; it is a
    // NUL-terminated string that outlives the call.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Unlink `name` in `dir` only while it is the file `expected` identifies.
/// `Ok(true)` when it was removed, `Ok(false)` when `name` is absent or
/// another file, and the error when `name` could not be looked at for
/// another reason or the unlink failed.
fn remove_if(dir: &File, name: &CStr, expected: (u64, u64), unlink: Unlink) -> io::Result<bool> {
    match identity_at(dir, name) {
        Ok(found) if found == expected => unlink(dir, name).map(|()| true),
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Open `relative` below `base` one directory at a time, each root's
/// (`owner`'s) alone and not a symlink.
fn open_trusted_dir(base: &File, relative: &Path, owner: u32) -> Result<File, SelectionError> {
    let mut dir = base.try_clone()?;
    for part in relative.components() {
        let Component::Normal(part) = part else {
            return Err(SelectionError::Untrusted);
        };
        let name = CString::new(part.as_bytes()).map_err(|_| SelectionError::Untrusted)?;
        let child = open_at(
            &dir,
            &name,
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        )
        .map_err(path_error)?;
        verify_owner(&child.metadata()?, owner)?;
        dir = child;
    }
    Ok(dir)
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

    const CHILD_EXIT_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

    /// Close `stdin` and wait up to `grace` for `child` to exit cleanly before
    /// falling back to `SIGKILL`.
    ///
    /// Under `-C instrument-coverage`, a helper child exits via
    /// `std::process::exit(0)` on stdin EOF and flushes its LLVM `.profraw`
    /// file from `atexit`; an immediate `SIGKILL` after closing stdin kills it
    /// mid-flush and leaves a truncated profile that breaks `llvm-profdata`.
    fn finish_child(
        stdin: Option<std::process::ChildStdin>,
        mut child: std::process::Child,
        grace: std::time::Duration,
    ) -> Option<std::process::ExitStatus> {
        drop(stdin);
        let deadline = std::time::Instant::now() + grace;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    if !remaining.is_zero() {
                        std::thread::sleep(remaining.min(std::time::Duration::from_millis(5)));
                        continue;
                    }
                }
                Err(_) => {}
            }
            let _ = child.kill();
            return child.wait().ok();
        }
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

        /// Close the request stream and wait for the child to exit cleanly.
        fn finish(mut self) -> std::process::ExitStatus {
            let child = self.child.take().expect("package lock child still owned");
            finish_child(self.stdin.take(), child, CHILD_EXIT_GRACE)
                .expect("reap package lock child")
        }
    }

    impl Drop for Child {
        fn drop(&mut self) {
            if let Some(child) = self.child.take() {
                let _ = finish_child(self.stdin.take(), child, CHILD_EXIT_GRACE);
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
            Err(PackageLockError::Busy { path }) if path == Path::new("/var/lib/dpkg/lock-frontend")
        ));
        holder.release(&frontend);
        assert!(attempter.free_at(&frontend, 0));
        assert!(matches!(
            take(),
            Err(PackageLockError::Busy { path }) if path == Path::new("/var/lib/dpkg/lock")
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
                    Err(PackageLockError::Untrusted { path })
                        if path == Path::new("/var/lib/dpkg/lock")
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
            Err(PackageLockError::Untrusted { path }) if path == Path::new("/var/lib/dpkg/lock")
        ));
        fs::remove_dir(&database).unwrap();

        // A directory that others can write: refused before anything in it
        // is opened.
        fs::set_permissions(&dpkg, Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            take(),
            Err(PackageLockError::Untrusted { path })
                if path == Path::new("/var/lib/dpkg/lock-frontend")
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
                try_package_locks(&PackageLocks::Dpkg),
                Err(PackageLockError::Io { source, .. })
                    if source.kind() == io::ErrorKind::PermissionDenied
            ));
        }

        // Both helper children must finish exiting cleanly on EOF rather than
        // being killed while flushing coverage or other exit hooks.
        let status = attempter.0.finish();
        assert!(
            status.success(),
            "attempter child should exit cleanly after EOF, got {status}"
        );
        let status = holder.0.finish();
        assert!(
            status.success(),
            "holder child should exit cleanly after EOF, got {status}"
        );
    }

    /// Dropping [`Child`] waits for post-EOF shutdown work (such as `atexit`
    /// coverage profile flushing) to finish before reaping, while
    /// [`finish_child`] still force-kills a child that ignores EOF once its
    /// grace window expires.
    #[test]
    fn finish_child_waits_for_post_eof_exit_and_kills_hung_children() {
        use std::io::BufRead as _;
        use std::os::unix::process::ExitStatusExt as _;

        let fixture = Fixture::new();
        let marker = fixture.path.join("post-eof-complete");
        let mut exiting = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "printf 'ready\\n'; cat >/dev/null; sleep 0.05; printf 'done' > \"$1\"",
                "sh",
            ])
            .arg(&marker)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut child = Child {
            stdin: exiting.stdin.take(),
            stdout: std::io::BufReader::new(exiting.stdout.take().unwrap()),
            child: Some(exiting),
        };
        let mut ready = String::new();
        assert!(child.stdout.read_line(&mut ready).unwrap() > 0);
        assert_eq!(ready.trim_end(), "ready");
        drop(child);
        assert_eq!(
            fs::read(&marker).unwrap(),
            b"done",
            "dropping Child must let post-EOF shutdown work finish before reaping"
        );

        let mut hung = std::process::Command::new("sleep")
            .arg("60")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = hung.stdin.take();
        let status = finish_child(stdin, hung, std::time::Duration::from_millis(50))
            .expect("reap hung child");
        assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "hung child must be force-killed once grace expires, got {status}"
        );
    }

    /// `relative` below the private tree as a database directory the
    /// caller owns, mode 0755 at every level whatever the umask, and its
    /// absolute name as `pacman-conf DBPath` would give it.
    fn pacman_dir(fixture: &Fixture, relative: &str) -> (PathBuf, PathBuf) {
        let dir = fixture.path.join(relative);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&dir)
            .unwrap();
        let mut level = fixture.path.clone();
        for part in Path::new(relative).components() {
            level.push(part);
            fs::set_permissions(&level, Permissions::from_mode(0o755)).unwrap();
        }
        (dir, Path::new("/").join(relative))
    }

    /// The names in `dir`, sorted.
    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn identity(path: &Path) -> (u64, u64) {
        let meta = fs::symlink_metadata(path).unwrap();
        (meta.dev(), meta.ino())
    }

    /// Put a new file at `path` in one step, as `rename(2)` replaces a name:
    /// the name never goes absent. Returns the new file's identity.
    fn replace_atomically(path: &Path, sequence: usize) -> (u64, u64) {
        let staged = path.with_file_name(format!("replacement-{sequence}"));
        fs::write(&staged, b"pacman").unwrap();
        let made = identity(&staged);
        fs::rename(&staged, path).unwrap();
        made
    }

    fn exchange_unsupported(_dir: &File, _from: &CStr, _to: &CStr) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(libc::EINVAL))
    }

    fn exchange_missing(_dir: &File, _from: &CStr, _to: &CStr) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(libc::ENOSYS))
    }

    /// Answers success and exchanges nothing.
    fn exchange_ignored(_dir: &File, _from: &CStr, _to: &CStr) -> io::Result<()> {
        Ok(())
    }

    #[test]
    fn package_lock_count_matches_the_manager() {
        use crate::backend_platform::PackageManager;
        assert_eq!(package_lock_count(PackageManager::Dpkg), 2);
        assert_eq!(package_lock_count(PackageManager::Pacman), 1);
        assert_eq!(
            package_lock_count(PackageManager::Dpkg),
            PACKAGE_LOCKS.len()
        );
    }

    #[test]
    fn pacman_lock_is_taken_by_exclusive_creation_and_removed_on_release() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = dir.join(PACMAN_LOCK_NAME);
        let take = || pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange);

        let held = take().unwrap();
        let meta = fs::symlink_metadata(&lock).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.mode() & 0o7777, 0, "created as libalpm creates it");
        let busy = take();
        assert!(
            matches!(&busy, Err(PackageLockError::Busy { path }) if *path == db_dir.join("db.lck")),
            "{busy:?}"
        );
        assert!(lock.exists(), "a refused second take leaves the lock");
        drop(held);
        assert!(!lock.exists(), "released with its guard");
        assert!(entries(&dir).is_empty(), "{:?}", entries(&dir));

        // The production entry: a caller who is not root is refused before
        // anything is looked at.
        // SAFETY: geteuid takes no arguments and does not change credentials.
        if unsafe { libc::geteuid() } != ROOT_UID {
            let refused = try_package_locks(&PackageLocks::Pacman {
                db_dir: PathBuf::from("/var/lib/pacman"),
            });
            assert!(
                matches!(&refused, Err(PackageLockError::Io { source, .. })
                    if source.kind() == io::ErrorKind::PermissionDenied),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_leftover_pacman_lock_refuses_and_is_never_removed() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = dir.join(PACMAN_LOCK_NAME);
        seed_record(&lock, b"");
        let before = identity(&lock);
        let refused = pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange);
        assert!(
            matches!(&refused, Err(PackageLockError::Busy { path }) if *path == db_dir.join("db.lck")),
            "{refused:?}"
        );
        assert_eq!(identity(&lock), before, "the leftover is never touched");
        assert_eq!(entries(&dir), ["db.lck"]);
    }

    #[test]
    fn the_pacman_lock_is_removed_only_while_it_is_the_file_irlume_created() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = dir.join(PACMAN_LOCK_NAME);
        let take = || pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange);

        // The lock and one private file, both gone after a normal release.
        let held = take().unwrap();
        let names = entries(&dir);
        assert_eq!(names.len(), 2, "{names:?}");
        assert_eq!(names[0], "db.lck");
        assert!(names[1].starts_with("db.lck.irlume-"), "{names:?}");
        held.release().unwrap();
        assert!(entries(&dir).is_empty(), "{:?}", entries(&dir));

        // A lock replaced while the guard lives stays, and the release says
        // how to recover.
        let held = take().unwrap();
        let replacement = replace_atomically(&lock, 0);
        let error = held.release().unwrap_err();
        assert!(
            matches!(&error, PackageLockError::Replaced { path } if *path == db_dir.join("db.lck")),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "pacman lock /var/lib/pacman/db.lck is no longer the one irlume created; \
             remove it by hand once no package operation runs"
        );
        assert_eq!(identity(&lock), replacement);
        assert_eq!(entries(&dir), ["db.lck"], "irlume's private file is gone");
    }

    /// The release against a racing replacement. A second thread replaces
    /// `db.lck` at one step of the release, by rename, as a package manager
    /// that found the name free would put its own lock there; a third thread
    /// looks at `db.lck` all through the release. The moment between the
    /// final identity check and the unlink is the documented residual and is
    /// not raced here.
    #[test]
    fn a_lock_replaced_between_the_check_and_the_cleanup_is_not_deleted() {
        use std::sync::atomic::AtomicBool;
        use std::sync::{mpsc, Arc, RwLock};

        const ITERATIONS: usize = 1000;
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = Arc::new(dir.join(PACMAN_LOCK_NAME));

        // Observer: counts the looks at `db.lck` while a lock is held, and
        // the looks that found it absent. The write side of `armed` waits
        // for any look in progress, so no look straddles the cleanup.
        let armed = Arc::new(RwLock::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let looks = Arc::new(AtomicU64::new(0));
        let absent = Arc::new(AtomicU64::new(0));
        let observer = {
            let (armed, done, looks, absent, lock) = (
                Arc::clone(&armed),
                Arc::clone(&done),
                Arc::clone(&looks),
                Arc::clone(&absent),
                Arc::clone(&lock),
            );
            std::thread::spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    let guard = armed.read().unwrap();
                    if *guard {
                        looks.fetch_add(1, Ordering::Relaxed);
                        if fs::symlink_metadata(&*lock).is_err() {
                            absent.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    drop(guard);
                }
            })
        };
        // Replacer: one replacement per request, answering its identity.
        let (request, requests) = mpsc::channel::<usize>();
        let (answer, answers) = mpsc::channel::<(u64, u64)>();
        let replacer = {
            let lock = Arc::clone(&lock);
            std::thread::spawn(move || {
                for sequence in requests {
                    answer.send(replace_atomically(&lock, sequence)).unwrap();
                }
            })
        };

        let mut sequence = 0;
        let mut report = Vec::new();
        for step in [
            ReleaseStep::Start,
            ReleaseStep::Exchanged,
            ReleaseStep::PutBack,
        ] {
            let looks_before = looks.load(Ordering::Relaxed);
            for iteration in 0..ITERATIONS {
                let held =
                    pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange)
                        .unwrap();
                *armed.write().unwrap() = true;
                let mut last = None;
                let mut hook = |at: ReleaseStep| {
                    // The step after the second exchange is reached only when
                    // the first check found a replacement, so that case also
                    // replaces before the exchange.
                    let wanted =
                        at == step || (step == ReleaseStep::PutBack && at == ReleaseStep::Start);
                    if wanted {
                        sequence += 1;
                        request.send(sequence).unwrap();
                        last = Some(answers.recv().unwrap());
                    }
                };
                let released = held.release_with(renameat2_exchange, &mut hook);
                *armed.write().unwrap() = false;
                let replacement = last.expect("the hook ran at its step");
                assert_eq!(
                    identity(&lock),
                    replacement,
                    "{step:?} {iteration}: the replacement is never deleted"
                );
                assert_eq!(
                    entries(&dir),
                    ["db.lck"],
                    "{step:?} {iteration}: no private name remains"
                );
                match step {
                    // irlume's own lock was released; the name now holds a
                    // file irlume did not create, which it leaves.
                    ReleaseStep::Exchanged => released.unwrap(),
                    _ => assert!(
                        matches!(released, Err(PackageLockError::Replaced { .. })),
                        "{step:?} {iteration}: {released:?}"
                    ),
                }
                fs::remove_file(&*lock).unwrap();
            }
            report.push((step, looks.load(Ordering::Relaxed) - looks_before));
        }
        done.store(true, Ordering::Relaxed);
        drop(request);
        observer.join().unwrap();
        replacer.join().unwrap();
        assert_eq!(
            absent.load(Ordering::Relaxed),
            0,
            "db.lck was observed absent while held"
        );
        for (step, seen) in &report {
            assert!(
                *seen > 0,
                "{step:?}: the observer looked during the releases"
            );
        }
        eprintln!("observations of db.lck while held, per step: {report:?}");
    }

    #[test]
    fn a_filesystem_without_the_exchange_leaves_the_lock_and_reports() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = dir.join(PACMAN_LOCK_NAME);
        for exchange in [exchange_unsupported as Exchange, exchange_missing] {
            let held =
                pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
            let created = identity(&lock);
            let error = held.release_with(exchange, &mut |_| {}).unwrap_err();
            assert!(
                matches!(&error, PackageLockError::LeftInPlace { path } if *path == db_dir.join("db.lck")),
                "{error:?}"
            );
            assert!(
                error
                    .to_string()
                    .contains("remove it by hand once no package operation runs"),
                "{error}"
            );
            assert_eq!(identity(&lock), created, "nothing was renamed");
            assert_eq!(entries(&dir), ["db.lck"], "the private file is gone");
            fs::remove_file(&lock).unwrap();
        }
    }

    /// `db.lck` replaced between its creation and the private file's (an
    /// administrator removed it and another process took the name): the
    /// lock irlume holds is no longer the one the name gives, so it refuses
    /// as busy, removes only its own private file and leaves the
    /// replacement.
    #[test]
    fn a_pacman_lock_replaced_before_its_private_file_refuses_and_keeps_the_replacement() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = dir.join(PACMAN_LOCK_NAME);
        let private_name = CString::new("db.lck.irlume-private-test").unwrap();
        let mut replacement = None;
        let refused = pacman_lock_named(
            &fixture.base,
            fixture.uid,
            &db_dir,
            renameat2_exchange,
            private_name,
            &mut || replacement = Some(replace_atomically(&lock, 1)),
        );
        assert!(
            matches!(&refused, Err(PackageLockError::Busy { path }) if *path == db_dir.join("db.lck")),
            "{refused:?}"
        );
        assert_eq!(Some(identity(&lock)), replacement, "the replacement stays");
        assert_eq!(entries(&dir), ["db.lck"], "the private file is gone");
        fs::remove_file(&lock).unwrap();
    }

    /// When the private file cannot be made, the `db.lck` just created is
    /// removed and the error returned.
    #[test]
    fn a_failed_pacman_private_file_removes_the_lock_it_created() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let taken = CString::new("db.lck.irlume-taken").unwrap();
        seed_record(&dir.join("db.lck.irlume-taken"), b"");
        let refused = pacman_lock_named(
            &fixture.base,
            fixture.uid,
            &db_dir,
            renameat2_exchange,
            taken,
            &mut || {},
        );
        assert!(
            matches!(&refused, Err(PackageLockError::Io { path, source })
                if *path == db_dir.join("db.lck")
                    && source.kind() == io::ErrorKind::AlreadyExists),
            "{refused:?}"
        );
        assert_eq!(
            entries(&dir),
            ["db.lck.irlume-taken"],
            "no db.lck is left behind"
        );
    }

    fn exchange_failing(_dir: &File, _from: &CStr, _to: &CStr) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(libc::EIO))
    }

    /// A release that fails for another reason says that irlume's own lock
    /// may remain and how to recover.
    #[test]
    fn a_pacman_release_that_fails_otherwise_names_the_recovery() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = dir.join(PACMAN_LOCK_NAME);
        let held =
            pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
        let created = identity(&lock);
        let error = held
            .release_with(exchange_failing, &mut |_| {})
            .unwrap_err();
        assert!(
            matches!(&error, PackageLockError::NotReleased { path, .. } if *path == db_dir.join("db.lck")),
            "{error:?}"
        );
        let text = error.to_string();
        assert!(
            text.contains("irlume's own lock may remain")
                && text.ends_with("remove it by hand once no package operation runs"),
            "{text}"
        );
        assert_eq!(identity(&lock), created);
        assert_eq!(entries(&dir), ["db.lck"], "the private file is gone");
    }

    /// Unlinks every name but `db.lck`, which it refuses as a filesystem
    /// remounted read-only would.
    fn unlink_lock_read_only(dir: &File, name: &CStr) -> io::Result<()> {
        if name == PACMAN_LOCK {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        unlink_at(dir, name)
    }

    /// After the exchange `db.lck` holds irlume's private file. When that
    /// file cannot be removed it still blocks pacman, so the release fails
    /// with the recovery instead of reporting success.
    #[test]
    fn a_pacman_release_whose_final_unlink_fails_names_the_recovery() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = dir.join(PACMAN_LOCK_NAME);
        let held =
            pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
        let names = entries(&dir);
        assert_eq!(names.len(), 2, "{names:?}");
        let private = identity(&dir.join(&names[1]));

        let error = held
            .release_using(renameat2_exchange, unlink_lock_read_only, &mut |_| {})
            .unwrap_err();
        assert!(
            matches!(&error, PackageLockError::NotReleased { path, source }
                if *path == db_dir.join("db.lck")
                    && source.raw_os_error() == Some(libc::EROFS)),
            "{error:?}"
        );
        let text = error.to_string();
        assert!(
            text.contains("irlume's own lock may remain")
                && text.ends_with("remove it by hand once no package operation runs"),
            "{text}"
        );
        assert_eq!(identity(&lock), private, "db.lck keeps irlume's file");
        assert_eq!(entries(&dir), ["db.lck"], "the private name is gone");
        fs::remove_file(&lock).unwrap();

        // The same seam with an unlink that works releases cleanly.
        let held =
            pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
        held.release_using(renameat2_exchange, unlink_at, &mut |_| {})
            .unwrap();
        assert!(entries(&dir).is_empty(), "{:?}", entries(&dir));
    }

    /// Unlinks `db.lck` and refuses every other name, as a filesystem
    /// remounted read-only would after the release's first exchange.
    fn unlink_private_read_only(dir: &File, name: &CStr) -> io::Result<()> {
        if name != PACMAN_LOCK {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        unlink_at(dir, name)
    }

    /// After the exchange the private name holds irlume's lock and `db.lck`
    /// its private file. When the first unlink fails both stay, and the
    /// recovery names both.
    #[test]
    fn a_pacman_release_whose_first_unlink_fails_names_both_files() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let held =
            pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
        let names = entries(&dir);
        assert_eq!(names.len(), 2, "{names:?}");
        let scratch = db_dir.join(&names[1]);

        let error = held
            .release_using(renameat2_exchange, unlink_private_read_only, &mut |_| {})
            .unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains("/var/lib/pacman/db.lck ")
                && text.contains(&scratch.display().to_string())
                && text.ends_with("remove both by hand once no package operation runs"),
            "{text}"
        );
        assert_eq!(entries(&dir), names, "both names stay");
        for name in &names {
            fs::remove_file(dir.join(name)).unwrap();
        }
    }

    thread_local! {
        static EXCHANGES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static MOVED_ASIDE: std::cell::RefCell<Option<(PathBuf, PathBuf)>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Exchanges once on this thread, then fails as an I/O error would.
    fn exchange_once(dir: &File, from: &CStr, to: &CStr) -> io::Result<()> {
        let call = EXCHANGES.with(|count| count.replace(count.get() + 1));
        if call == 0 {
            renameat2_exchange(dir, from, to)
        } else {
            Err(io::Error::from_raw_os_error(libc::EIO))
        }
    }

    /// Puts back a name a test moved aside, then exchanges.
    fn exchange_restoring(dir: &File, from: &CStr, to: &CStr) -> io::Result<()> {
        if let Some((aside, name)) = MOVED_ASIDE.with(std::cell::RefCell::take) {
            fs::rename(aside, name)?;
        }
        renameat2_exchange(dir, from, to)
    }

    /// The first exchange moved a replacement of `db.lck` to the private
    /// name. When the exchange that puts it back fails, the replacement
    /// stays there and `db.lck` holds irlume's private file: the recovery
    /// names both, never `db.lck` alone.
    #[test]
    fn a_pacman_release_whose_put_back_fails_names_both_files() {
        EXCHANGES.with(|count| count.set(0));
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = dir.join(PACMAN_LOCK_NAME);
        let held =
            pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
        let names = entries(&dir);
        let scratch = db_dir.join(&names[1]);
        let private = identity(&dir.join(&names[1]));
        let mut replacement = None;
        let mut hook = |at: ReleaseStep| {
            if at == ReleaseStep::Start {
                replacement = Some(replace_atomically(&lock, 1));
            }
        };

        let error = held.release_with(exchange_once, &mut hook).unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains("/var/lib/pacman/db.lck ")
                && text.contains(&scratch.display().to_string())
                && text.ends_with("remove both by hand once no package operation runs"),
            "{text}"
        );
        assert_eq!(identity(&lock), private, "db.lck keeps irlume's file");
        assert_eq!(
            Some(identity(&dir.join(&names[1]))),
            replacement,
            "the replacement is at the private name"
        );
        for name in &names {
            fs::remove_file(dir.join(name)).unwrap();
        }
    }

    /// When the private name cannot be read after the exchange, nothing says
    /// `db.lck` was replaced: the names are put back, so `db.lck` is again
    /// irlume's own lock, and the release fails with that recovery.
    #[test]
    fn a_pacman_release_that_cannot_read_the_private_name_reports_its_own_lock() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = dir.join(PACMAN_LOCK_NAME);
        let held =
            pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
        let created = identity(&lock);
        let private_path = dir.join(&entries(&dir)[1]);
        let aside = dir.join("aside");
        let mut hook = |at: ReleaseStep| {
            if at == ReleaseStep::Exchanged {
                fs::rename(&private_path, &aside).unwrap();
                MOVED_ASIDE.with(|moved| {
                    *moved.borrow_mut() = Some((aside.clone(), private_path.clone()))
                });
            }
        };

        let error = held
            .release_with(exchange_restoring, &mut hook)
            .unwrap_err();
        assert!(
            matches!(&error, PackageLockError::NotReleased { path, source }
                if *path == db_dir.join("db.lck") && source.kind() == io::ErrorKind::NotFound),
            "{error:?}"
        );
        assert!(
            error.to_string().contains("irlume's own lock may remain"),
            "{error}"
        );
        assert_eq!(identity(&lock), created, "db.lck is irlume's lock again");
        assert_eq!(entries(&dir), ["db.lck"], "the private file is gone");
        fs::remove_file(&lock).unwrap();
    }

    thread_local! {
        static REPLACE_BEFORE_SECOND: std::cell::RefCell<Option<(PathBuf, usize)>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Exchanges; before the second exchange on this thread, first puts a
    /// new file at the path a test named, as a package operation that took
    /// `db.lck` would.
    fn exchange_after_a_new_lock(dir: &File, from: &CStr, to: &CStr) -> io::Result<()> {
        let call = EXCHANGES.with(|count| count.replace(count.get() + 1));
        if call == 1 {
            if let Some((path, sequence)) = REPLACE_BEFORE_SECOND.with(std::cell::RefCell::take) {
                replace_atomically(&path, sequence);
            }
        }
        renameat2_exchange(dir, from, to)
    }

    /// The first exchange moved replacement A to the private name. When
    /// `db.lck`, irlume's placeholder then, is replaced again before the put
    /// back (an administrator removed it and B took the name), the put back
    /// is not made: both stay where they are and both names are reported.
    #[test]
    fn a_pacman_put_back_is_not_made_over_another_lock() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = dir.join(PACMAN_LOCK_NAME);
        let held =
            pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
        let names = entries(&dir);
        let scratch = dir.join(&names[1]);
        let (mut first, mut second) = (None, None);
        let mut hook = |at: ReleaseStep| match at {
            ReleaseStep::Start => first = Some(replace_atomically(&lock, 1)),
            ReleaseStep::Exchanged => second = Some(replace_atomically(&lock, 2)),
            ReleaseStep::PutBack => {}
        };

        let error = held
            .release_with(renameat2_exchange, &mut hook)
            .unwrap_err();
        assert!(
            matches!(&error, PackageLockError::ReplacedAgain { path, scratch: found }
                if *path == db_dir.join("db.lck") && *found == db_dir.join(&names[1])),
            "{error:?}"
        );
        assert_replaced_again_text(&error.to_string(), &db_dir.join(&names[1]));
        assert_eq!(Some(identity(&lock)), second, "the new lock keeps db.lck");
        assert_eq!(Some(identity(&scratch)), first, "the first stays put");
        for name in &names {
            fs::remove_file(dir.join(name)).unwrap();
        }
    }

    /// When `db.lck` changes between that check and the put back, the
    /// exchange displaces the new lock to the private name: that is seen
    /// after the exchange, both are left, and both names are reported.
    #[test]
    fn a_pacman_put_back_that_displaced_another_lock_reports_both() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = dir.join(PACMAN_LOCK_NAME);
        let held =
            pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
        let names = entries(&dir);
        let scratch = dir.join(&names[1]);
        EXCHANGES.with(|count| count.set(0));
        REPLACE_BEFORE_SECOND.with(|slot| *slot.borrow_mut() = Some((lock.clone(), 2)));
        let mut first = None;
        let mut hook = |at: ReleaseStep| {
            if at == ReleaseStep::Start {
                first = Some(replace_atomically(&lock, 1));
            }
        };

        let error = held
            .release_with(exchange_after_a_new_lock, &mut hook)
            .unwrap_err();
        assert!(
            matches!(&error, PackageLockError::ReplacedAgain { path, scratch: found }
                if *path == db_dir.join("db.lck") && *found == db_dir.join(&names[1])),
            "{error:?}"
        );
        assert_replaced_again_text(&error.to_string(), &db_dir.join(&names[1]));
        assert_eq!(Some(identity(&lock)), first, "the first is back at db.lck");
        assert_ne!(Some(identity(&scratch)), first, "the new lock is kept");
        for name in &names {
            fs::remove_file(dir.join(name)).unwrap();
        }
    }

    /// `ReplacedAgain` names both files and claims neither a put back nor
    /// what either name holds beyond that neither is irlume's lock, which
    /// holds in each of its arms.
    fn assert_replaced_again_text(text: &str, scratch: &Path) {
        assert_eq!(
            text,
            format!(
                "pacman lock /var/lib/pacman/db.lck had been replaced and changed again \
                 during the release; irlume left it and {} as they were, and neither \
                 holds irlume's lock: remove whichever remain by hand once no package \
                 operation runs",
                scratch.display()
            )
        );
    }

    /// A first exchange that fails, by refusal or by an I/O error, keeps
    /// its diagnosis when irlume's private file cannot be removed either,
    /// and adds that file.
    #[test]
    fn a_failed_first_exchange_whose_cleanup_fails_keeps_the_diagnosis() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        for (exchange, starts) in [
            (
                exchange_unsupported as Exchange,
                "pacman lock /var/lib/pacman/db.lck was left in place",
            ),
            (
                exchange_failing,
                "pacman lock /var/lib/pacman/db.lck could not be released",
            ),
        ] {
            let held =
                pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
            let names = entries(&dir);
            let error = held
                .release_using(exchange, unlink_private_read_only, &mut |_| {})
                .unwrap_err();
            assert!(
                matches!(&error, PackageLockError::Leftover { scratch, .. }
                    if *scratch == db_dir.join(&names[1])),
                "{error:?}"
            );
            let text = error.to_string();
            assert!(
                text.starts_with(starts) && text.contains("Read-only file system"),
                "{text}"
            );
            assert_eq!(entries(&dir), names, "both files stay");
            for name in &names {
                fs::remove_file(dir.join(name)).unwrap();
            }
        }
    }

    /// The unread private name puts the names back; when irlume's private
    /// file then cannot be removed, the diagnosis is kept and the file
    /// added.
    #[test]
    fn an_unread_private_name_whose_cleanup_fails_keeps_the_diagnosis() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = dir.join(PACMAN_LOCK_NAME);
        let held =
            pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
        let created = identity(&lock);
        let names = entries(&dir);
        let private_path = dir.join(&names[1]);
        let aside = dir.join("aside");
        let mut hook = |at: ReleaseStep| {
            if at == ReleaseStep::Exchanged {
                fs::rename(&private_path, &aside).unwrap();
                MOVED_ASIDE.with(|moved| {
                    *moved.borrow_mut() = Some((aside.clone(), private_path.clone()));
                });
            }
        };

        let error = held
            .release_using(exchange_restoring, unlink_private_read_only, &mut hook)
            .unwrap_err();
        assert!(
            matches!(&error, PackageLockError::Leftover { error: inner, scratch, .. }
                if matches!(**inner, PackageLockError::NotReleased { .. })
                    && *scratch == db_dir.join(&names[1])),
            "{error:?}"
        );
        assert!(
            error.to_string().contains("irlume's own lock may remain"),
            "{error}"
        );
        assert_eq!(identity(&lock), created, "db.lck is irlume's lock again");
        assert_eq!(entries(&dir), names, "irlume's private file stays");
        for name in &names {
            fs::remove_file(dir.join(name)).unwrap();
        }
    }

    /// A put back that succeeds while irlume's private file then cannot be
    /// removed keeps the replacement diagnosis and adds the file left.
    #[test]
    fn a_replaced_release_whose_cleanup_fails_keeps_the_diagnosis_and_names_the_file() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let lock = dir.join(PACMAN_LOCK_NAME);
        let held =
            pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
        let names = entries(&dir);
        let private = identity(&dir.join(&names[1]));
        let mut replacement = None;
        let mut hook = |at: ReleaseStep| {
            if at == ReleaseStep::Start {
                replacement = Some(replace_atomically(&lock, 1));
            }
        };

        let error = held
            .release_using(renameat2_exchange, unlink_private_read_only, &mut hook)
            .unwrap_err();
        let text = error.to_string();
        assert!(
            text.starts_with(
                "pacman lock /var/lib/pacman/db.lck is no longer the one irlume created; \
                 remove it by hand once no package operation runs"
            ) && text.contains(&db_dir.join(&names[1]).display().to_string())
                && text.contains("Read-only file system"),
            "{text}"
        );
        assert_eq!(Some(identity(&lock)), replacement);
        assert_eq!(
            identity(&dir.join(&names[1])),
            private,
            "irlume's file stays"
        );
        for name in &names {
            fs::remove_file(dir.join(name)).unwrap();
        }
    }

    /// When the probe's second file cannot be made and its first cannot be
    /// removed either, the error keeps the creation's kind and names the
    /// file left behind.
    #[test]
    fn an_aborted_probe_names_the_file_it_left() {
        let fixture = Fixture::new();
        let (dir, _) = pacman_dir(&fixture, "var/lib/pacman");
        let handle = File::open(&dir).unwrap();
        let stem = CString::new("db.lck.irlume-probe-test").unwrap();
        seed_record(&dir.join("db.lck.irlume-probe-test-b"), b"");
        let probed =
            probe_exchange_named(&handle, &stem, renameat2_exchange, unlink_probe_read_only);
        assert_eq!(
            entries(&dir),
            ["db.lck.irlume-probe-test-a", "db.lck.irlume-probe-test-b"]
        );
        match probed {
            Err(Some(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
                let text = error.to_string();
                assert!(
                    text.contains("db.lck.irlume-probe-test-a")
                        && text.contains("Read-only file system"),
                    "{text}"
                );
            }
            other => panic!("{other:?}"),
        }
    }

    /// A probe failure names the database directory the probe ran in, not
    /// `db.lck`, which the probe never creates.
    #[test]
    fn a_probe_failure_names_the_directory_not_the_lock() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let refused = pacman_lock_from(&fixture.base, fixture.uid, &db_dir, exchange_failing);
        assert!(
            matches!(&refused, Err(PackageLockError::Io { path, source })
                if *path == db_dir && source.raw_os_error() == Some(libc::EIO)),
            "{refused:?}"
        );
        assert!(entries(&dir).is_empty(), "{:?}", entries(&dir));
    }

    /// Unlinks every name but the probe's first scratch file.
    fn unlink_probe_read_only(dir: &File, name: &CStr) -> io::Result<()> {
        if name.to_bytes().ends_with(b"-a") {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        unlink_at(dir, name)
    }

    /// A probe whose scratch file cannot be removed refuses before any
    /// `db.lck` exists, naming the file it left: a release in that
    /// directory could not remove `db.lck` either.
    #[test]
    fn a_probe_whose_cleanup_fails_refuses_naming_the_file_left() {
        let fixture = Fixture::new();
        let (dir, _) = pacman_dir(&fixture, "var/lib/pacman");
        let handle = File::open(&dir).unwrap();
        let probed = probe_exchange(&handle, renameat2_exchange, unlink_probe_read_only);
        let left = entries(&dir);
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(left[0].ends_with("-a"), "{left:?}");
        match probed {
            Err(Some(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::ReadOnlyFilesystem, "{error}");
                assert!(error.to_string().contains(&left[0]), "{error}");
            }
            other => panic!("{other:?}"),
        }
        fs::remove_file(dir.join(&left[0])).unwrap();
    }

    #[test]
    fn pacman_exchange_probe_unsupported_refuses_before_any_lock() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        for exchange in [
            exchange_unsupported as Exchange,
            exchange_missing,
            exchange_ignored,
        ] {
            let refused = pacman_lock_from(&fixture.base, fixture.uid, &db_dir, exchange);
            assert!(
                matches!(&refused, Err(PackageLockError::ExchangeUnsupported { db_dir: found })
                    if *found == db_dir),
                "{refused:?}"
            );
            assert_eq!(
                refused.unwrap_err().to_string(),
                "the filesystem of /var/lib/pacman does not support an atomic exchange; \
                 irlume cannot release a pacman lock safely here"
            );
            assert!(entries(&dir).is_empty(), "{:?}", entries(&dir));
        }
    }

    #[test]
    fn pacman_exchange_probe_leaves_nothing_behind() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        let held =
            pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
        let names = entries(&dir);
        assert!(
            !names.iter().any(|name| name.contains("probe")),
            "{names:?}"
        );
        assert_eq!(names.len(), 2, "the lock and its private file: {names:?}");
        assert_eq!(names[0], "db.lck");
        held.release().unwrap();
        assert!(entries(&dir).is_empty(), "{:?}", entries(&dir));
    }

    #[test]
    fn an_untrusted_pacman_directory_refuses() {
        let fixture = Fixture::new();
        let (dir, db_dir) = pacman_dir(&fixture, "var/lib/pacman");
        fs::set_permissions(&dir, Permissions::from_mode(0o777)).unwrap();
        let refused = pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange);
        assert!(
            matches!(&refused, Err(PackageLockError::Untrusted { path }) if *path == db_dir.join("db.lck")),
            "{refused:?}"
        );
        assert!(entries(&dir).is_empty(), "{:?}", entries(&dir));
    }

    #[test]
    fn the_pacman_lock_follows_the_configured_dbpath() {
        assert_eq!(
            pacman_db_dir("/var/lib/pacman/\n"),
            Some(PathBuf::from("/var/lib/pacman"))
        );
        assert_eq!(
            pacman_db_dir("/opt/pacdb\n"),
            Some(PathBuf::from("/opt/pacdb"))
        );
        for reply in [
            "",
            "var/lib/pacman/\n",
            "/var/lib/../pacman/\n",
            "/var/lib/./pacman/\n",
            "/a/\n/b/\n",
            "/var/lib/pac\0man/\n",
        ] {
            assert_eq!(pacman_db_dir(reply), None, "{reply:?}");
        }

        let fixture = Fixture::new();
        let (standard, _) = pacman_dir(&fixture, "var/lib/pacman");
        let (configured, db_dir) = pacman_dir(&fixture, "opt/pacdb");
        let held =
            pacman_lock_from(&fixture.base, fixture.uid, &db_dir, renameat2_exchange).unwrap();
        assert!(configured.join(PACMAN_LOCK_NAME).exists());
        assert!(entries(&standard).is_empty(), "{:?}", entries(&standard));
        drop(held);
        assert!(entries(&configured).is_empty());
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

    // ---- package records ----------------------------------------------------

    #[test]
    fn md5_matches_the_rfc_1321_test_suite() {
        for (input, digest) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            assert_eq!(
                Some(md5(input.as_bytes())),
                hex_digest::<16>(digest),
                "{input:?}"
            );
        }
    }

    /// A pacman database with one package owning `owned`, its mtree written
    /// as makepkg writes it: gzip, a `/set` line, then one line per entry.
    fn pacman_db(dir: &Path, owned: &str, mtree_line: &str) {
        use std::io::Write as _;
        let package = dir.join("local/pambase-20260616-1");
        fs::create_dir_all(&package).unwrap();
        fs::create_dir_all(dir.join("local/other-1-1")).unwrap();
        fs::write(
            package.join("files"),
            format!("%FILES%\netc/\netc/pam.d/\n{owned}\n\n%BACKUP%\n{owned}\t0123\n\n"),
        )
        .unwrap();
        fs::write(
            dir.join("local/other-1-1/files"),
            "%FILES%\nusr/\nusr/bin/other\n\n",
        )
        .unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        write!(
            gz,
            "#mtree\n/set type=file uid=0 gid=0 mode=644\n./.PKGINFO time=1.0 size=1 sha256digest={}\n{mtree_line}\n",
            "0".repeat(64)
        )
        .unwrap();
        fs::write(package.join("mtree"), gz.finish().unwrap()).unwrap();
    }

    fn plain(path: &Path) -> io::Result<File> {
        File::open(path)
    }

    #[test]
    fn pacman_records_come_from_the_owners_mtree() {
        let fixture = Fixture::new();
        let dir = fixture.path.join("pacman");
        let digest = "ab".repeat(32);
        pacman_db(
            &dir,
            "etc/pam.d/system-login",
            &format!("./etc/pam.d/system-login time=1.0 size=9 sha256digest={digest}"),
        );
        let shipped =
            pacman_shipped_with(&dir, Path::new("/etc/pam.d/system-login"), &plain).unwrap();
        assert_eq!(shipped, Some(Shipped::Sha256([0xab; 32])));
        // No package lists the path: no record.
        assert_eq!(
            pacman_shipped_with(&dir, Path::new("/etc/pam.d/other"), &plain).unwrap(),
            None
        );
        // An owner whose mtree has no digest for it is not a record.
        pacman_db(
            &dir,
            "etc/pam.d/system-login",
            "./etc/pam.d/system-login time=1.0 size=9",
        );
        let error =
            pacman_shipped_with(&dir, Path::new("/etc/pam.d/system-login"), &plain).unwrap_err();
        assert!(error.to_string().contains("package record"), "{error}");
        // An escaped name is read as libarchive escapes it.
        pacman_db(
            &dir,
            "etc/pam.d/a b",
            &format!("./etc/pam.d/a\\040b sha256digest={digest}"),
        );
        assert_eq!(
            pacman_shipped_with(&dir, Path::new("/etc/pam.d/a b"), &plain).unwrap(),
            Some(Shipped::Sha256([0xab; 32]))
        );
    }

    #[test]
    fn a_shipped_digest_matches_only_the_shipped_bytes() {
        use sha2::Digest as _;
        let bytes = b"auth include system-auth\n";
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&sha2::Sha256::digest(bytes));
        assert!(Shipped::Sha256(sha).matches(bytes));
        assert!(!Shipped::Sha256(sha).matches(b"auth include system-auth \n"));
        assert!(Shipped::Md5(md5(bytes)).matches(bytes));
        assert!(!Shipped::Md5(md5(bytes)).matches(b""));
    }

    #[test]
    fn md5sums_lines_are_read_as_deb_md5sums_specifies() {
        let path = Path::new("/usr/lib/x86_64-linux-gnu/security/pam_irlume_view.so");
        let line = |digest: &str| {
            format!("{digest}  usr/lib/x86_64-linux-gnu/security/pam_irlume_view.so\n")
        };
        let digest = "0123456789abcdef0123456789abcdef";
        let expected = hex_digest::<16>(digest).unwrap();
        let other = "d41d8cd98f00b204e9800998ecf8427e  usr/bin/irlume\n";
        assert_eq!(
            md5sums_digest(format!("{other}{}", line(digest)).as_bytes(), path).unwrap(),
            expected
        );
        // Uppercase hex is the same digest.
        assert_eq!(
            md5sums_digest(line(&digest.to_uppercase()).as_bytes(), path).unwrap(),
            expected
        );
        for (case, text) in [
            ("missing line", other.to_owned()),
            (
                "single space",
                format!("{digest} usr/lib/x86_64-linux-gnu/security/pam_irlume_view.so\n"),
            ),
            (
                "trailing whitespace",
                format!("{digest}  usr/lib/x86_64-linux-gnu/security/pam_irlume_view.so \n"),
            ),
            ("empty line", format!("{}\n", line(digest))),
            ("no final newline", line(digest).trim_end().to_owned()),
            ("short digest", line(&digest[1..])),
            ("twice", format!("{}{}", line(digest), line(digest))),
        ] {
            let error = md5sums_digest(text.as_bytes(), path).unwrap_err();
            assert!(
                error.to_string().contains("package record"),
                "{case}: {error}"
            );
        }
    }

    #[test]
    fn dpkg_owner_takes_one_owner_of_exactly_the_path() {
        let path = Path::new("/usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf");
        let reply = |text: &str| dpkg_owner(text.as_bytes(), path);
        assert_eq!(
            reply("irlume: /usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf\n")
                .unwrap(),
            "irlume"
        );
        assert_eq!(
            reply("irlume:amd64: /usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf\n")
                .unwrap(),
            "irlume:amd64"
        );
        for refused in [
            "irlume, other: /usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf\n",
            "diversion by x from: /usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf\n",
            "irlume: /lib/systemd/system/lightdm.service.d/50-irlume-pam.conf\n",
            "irlume: /usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf",
            "",
        ] {
            assert!(reply(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn dpkg_records_take_the_owner_then_its_md5sums() {
        use std::os::unix::process::ExitStatusExt as _;
        let path = Path::new("/usr/lib/x86_64-linux-gnu/security/pam_irlume_view.so");
        let answer = |code: i32, stdout: &str| std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        };
        let mut asked = Vec::new();
        let shipped = dpkg_shipped(path, &mut |args| {
            asked.push(args.join(" "));
            Ok(match args {
                ["-S", _] => answer(0, &format!("irlume: {}\n", path.display())),
                ["--control-show", "irlume", "md5sums"] => answer(
                    0,
                    "0123456789abcdef0123456789abcdef  usr/lib/x86_64-linux-gnu/security/pam_irlume_view.so\n",
                ),
                other => panic!("{other:?}"),
            })
        })
        .unwrap();
        assert_eq!(
            shipped,
            Some(Shipped::Md5(
                hex_digest::<16>("0123456789abcdef0123456789abcdef").unwrap()
            ))
        );
        assert_eq!(asked.len(), 2, "{asked:?}");
        // No owner: no record.
        let none = dpkg_shipped(path, &mut |_| Ok(answer(1, ""))).unwrap();
        assert_eq!(none, None);
    }

    /// dpkg-query(1), bookworm's 1.21.22: `-S` exits 1 when no path matched
    /// and 2 on a fatal error, such as a database it cannot read. Only the
    /// first means no owner; any other failure, a signal included, is an
    /// error and never "no package record".
    #[test]
    fn only_dpkg_query_s_exit_1_means_no_owner() {
        use std::os::unix::process::ExitStatusExt as _;
        let path = Path::new("/usr/lib/x86_64-linux-gnu/security/pam_irlume_view.so");
        for (case, status) in [
            ("exit 2", std::process::ExitStatus::from_raw(2 << 8)),
            ("exit 3", std::process::ExitStatus::from_raw(3 << 8)),
            ("killed by SIGKILL", std::process::ExitStatus::from_raw(9)),
        ] {
            let error = dpkg_shipped(path, &mut |_| {
                Ok(std::process::Output {
                    status,
                    stdout: Vec::new(),
                    stderr: b"dpkg-query: error: cannot open the database\n".to_vec(),
                })
            })
            .expect_err(case);
            assert!(
                error.to_string().starts_with("package record: "),
                "{case}: {error}"
            );
        }
    }
}
