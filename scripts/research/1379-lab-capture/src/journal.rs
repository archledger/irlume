// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The worker's journal: the attempt, undo and per-arm records that make an
//! interrupted operation refuse to start again.
//!
//! Extends the Stage A intent marker (`1379-stage-a/fixture/src/journal.rs:9-26`):
//! a private directory, every record written with `create_new` and mode
//! `0600`, the file synced, then the held directory descriptor synced. No
//! function here clears a hold: a record left by an interrupted operation
//! stays until a person removes it.

use crate::operation::Route;
use crate::sha256::{self, hex};
use std::ffi::{CStr, CString};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

#[cfg(test)]
use crate::testing::Timeline;
#[cfg(test)]
use std::sync::Mutex;

/// The first line of every record file.
const VERSION: &str = "journal v1";
/// The cap on the bytes of one record that the journal reads back.
const MAX_RECORD: usize = 4096;
/// The attempt record while its operation runs.
const ATTEMPT: &str = "attempt.unresolved";
/// The attempt record after `resolve(Complete)`.
const COMPLETE: &str = "attempt.complete";
/// The attempt record after `resolve(Refused)`.
const REFUSED: &str = "attempt.refused";

/// A record that an earlier start left behind and that refuses the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unresolved {
    /// `attempt.unresolved`.
    Attempt,
    /// `undo.<ordinal>`.
    Undo(u8),
    /// `arm.<ordinal>`.
    Arm(u8),
}

/// How an operation's attempt record is resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Renamed to `attempt.complete`.
    Complete,
    /// Renamed to `attempt.refused`.
    Refused,
}

/// The `link` line of an undo record: the link and its flags before the
/// IR phase enables it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkState {
    /// Source entity id.
    pub source: u32,
    /// Source pad index.
    pub source_pad: u32,
    /// Sink entity id.
    pub sink: u32,
    /// Sink pad index.
    pub sink_pad: u32,
    /// `MEDIA_LNK_FL_*` flags.
    pub flags: u32,
}

/// The `sensor` or `receiver` line of an undo record: an ACTIVE subdevice
/// format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatState {
    /// Media bus code.
    pub code: u32,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

/// The `video` line of an undo record: the capture node's format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoState {
    /// The prior FourCC, as `G_FMT` returned it.
    pub fourcc: u32,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Bytes per line.
    pub bytes_per_line: u32,
    /// Image size in bytes.
    pub size_image: u32,
}

/// The state an IR phase restores: written before its `MEDIA_IOC_SETUP_LINK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UndoRecord {
    /// The `link` line.
    pub link: LinkState,
    /// The `sensor` line.
    pub sensor: FormatState,
    /// The `receiver` line.
    pub receiver: FormatState,
    /// The `video` line.
    pub video: VideoState,
    /// The `strobe` line.
    pub strobe: i32,
}

/// One operation's journal directory, held open. Every file operation goes
/// through this descriptor, never the path again, so a directory renamed or
/// replaced after `open` cannot split the records between two directories.
#[derive(Debug)]
pub struct Journal {
    dir: File,
    #[cfg(test)]
    tape: Mutex<Option<Timeline>>,
    /// The errno the next `begin` fails with before writing anything.
    #[cfg(test)]
    fail_begin: Mutex<Option<i32>>,
    /// The target of a symlink the next `create_dir` puts at its name in
    /// place of the directory `mkdirat` made, before the mode is set.
    #[cfg(test)]
    swap_after_mkdir: Mutex<Option<CString>>,
}

impl Journal {
    /// Opens `dir`, which must be a directory, not a symlink, with mode
    /// exactly `0700` and owned by the caller's effective uid.
    ///
    /// # Errors
    ///
    /// The `open` or `fstat` error, or `InvalidInput` when the directory is
    /// not private to the caller.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let held = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)?;
        let metadata = held.metadata()?;
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        if !metadata.is_dir() || metadata.mode() & 0o7777 != 0o700 || metadata.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal directory must be 0700 and owned by the caller",
            ));
        }
        Ok(Self {
            dir: held,
            #[cfg(test)]
            tape: Mutex::new(None),
            #[cfg(test)]
            fail_begin: Mutex::new(None),
            #[cfg(test)]
            swap_after_mkdir: Mutex::new(None),
        })
    }

    /// The record that refuses the next start, if any: the attempt record
    /// first, then the lowest undo ordinal, then the lowest arm ordinal.
    ///
    /// # Errors
    ///
    /// A directory read error, or `InvalidData` for a name that is not
    /// UTF-8 or an `undo.` or `arm.` name whose ordinal is not a canonical
    /// decimal `u8`.
    pub fn unresolved(&self) -> io::Result<Option<Unresolved>> {
        unresolved_in(&self.names()?)
    }

    /// Whether this directory already served an operation: any `attempt.*`
    /// or `arm.*` file is there.
    ///
    /// # Errors
    ///
    /// A directory read error, or `InvalidData` for a name that is not
    /// UTF-8.
    pub fn used(&self) -> io::Result<bool> {
        Ok(used_in(&self.names()?))
    }

    /// Writes and syncs `attempt.unresolved`, before the first device
    /// handle is opened.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a nonce that is not 32 lowercase hex digits,
    /// `AlreadyExists` when the directory holds an unresolved record or
    /// served an operation already, the `InvalidData` of
    /// [`Journal::unresolved`], or the write or sync error.
    pub fn begin(&self, nonce: &str, route: Route, digest: &[u8; 32]) -> io::Result<()> {
        #[cfg(test)]
        if let Some(errno) = self
            .fail_begin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            return Err(io::Error::from_raw_os_error(errno));
        }
        check_nonce(nonce)?;
        let names = self.names()?;
        if unresolved_in(&names)?.is_some() || used_in(&names) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "journal directory already holds an operation",
            ));
        }
        let route = match route {
            Route::RgbIrRgb => "rgb-ir-rgb",
            Route::IrRgbIr => "ir-rgb-ir",
        };
        let body = format!(
            "{VERSION}\nnonce {nonce}\nroute {route}\noperation {}\n",
            hex(digest)
        );
        self.write_record(ATTEMPT, "attempt", &body)
    }

    /// Writes and syncs `undo.<ordinal>`, before `MEDIA_IOC_SETUP_LINK` of
    /// an IR phase.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a nonce that is not 32 lowercase hex digits,
    /// `AlreadyExists` when the record is there, or the write or sync error.
    pub fn write_undo(&self, nonce: &str, ordinal: u8, record: &UndoRecord) -> io::Result<()> {
        check_nonce(nonce)?;
        let UndoRecord {
            link,
            sensor,
            receiver,
            video,
            strobe,
        } = record;
        let body = format!(
            "{VERSION}\nnonce {nonce}\nordinal {ordinal}\n\
             link {:#x}:{} {:#x}:{} {:#x}\n\
             sensor {:#x} {}x{}\n\
             receiver {:#x} {}x{}\n\
             video {:#x} {}x{} {} {}\n\
             strobe {strobe}\n",
            link.source,
            link.source_pad,
            link.sink,
            link.sink_pad,
            link.flags,
            sensor.code,
            sensor.width,
            sensor.height,
            receiver.code,
            receiver.width,
            receiver.height,
            video.fourcc,
            video.width,
            video.height,
            video.bytes_per_line,
            video.size_image,
        );
        let name = format!("undo.{ordinal}");
        self.write_record(&name, &name, &body)
    }

    /// Whether `token` is the clearance of any `arm.*` record.
    ///
    /// # Errors
    ///
    /// A read error, or `InvalidData` for an `arm.*` record that is not a
    /// regular file of fewer than 4096 bytes of UTF-8 with exactly
    /// one `clearance <16 hex>` line.
    pub fn clearance_used(&self, token: u64) -> io::Result<bool> {
        for name in self.names()? {
            if !name.starts_with("arm.") {
                continue;
            }
            if clearance_in(&self.read_record(&name)?)? == token {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Writes and syncs `arm.<ordinal>`, after clearance and before the
    /// strobe write of 1, and returns the SHA-256 of the exact bytes
    /// written, computed in memory over the same buffer: the digest
    /// `arm-recorded` carries.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a nonce that is not 32 lowercase hex digits,
    /// `AlreadyExists` when the record is there, or the write or sync error.
    pub fn write_arm(
        &self,
        ordinal: u8,
        nonce: &str,
        clearance: u64,
        digest: &[u8; 32],
    ) -> io::Result<[u8; 32]> {
        check_nonce(nonce)?;
        let body = format!(
            "{VERSION}\nnonce {nonce}\nordinal {ordinal}\nclearance {clearance:016x}\noperation {}\n",
            hex(digest)
        );
        let name = format!("arm.{ordinal}");
        self.write_record(&name, &name, &body)?;
        Ok(sha256::digest(body.as_bytes()))
    }

    /// Removes `undo.<ordinal>` and syncs the directory, after every
    /// readback of the finished phase matches.
    ///
    /// # Errors
    ///
    /// The unlink or sync error; `NotFound` when the record is not there.
    pub fn clear_undo(&self, ordinal: u8) -> io::Result<()> {
        let name = format!("undo.{ordinal}");
        let c = c_name(&name)?;
        // SAFETY: `self.dir` is an open directory descriptor this journal
        // owns, and `c` is a NUL-terminated string that outlives the call.
        if unsafe { libc::unlinkat(self.dir.as_raw_fd(), c.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.note(format_args!("jrn remove {name}"));
        self.dir.sync_all()
    }

    /// Renames `attempt.unresolved` to `attempt.complete` or
    /// `attempt.refused` without replacing anything, then syncs the
    /// directory. Never called on a hold.
    ///
    /// # Errors
    ///
    /// `AlreadyExists` when the attempt is already resolved either way, or
    /// the rename or sync error.
    pub fn resolve(&self, disposition: Disposition) -> io::Result<()> {
        let (target, other) = match disposition {
            Disposition::Complete => (COMPLETE, REFUSED),
            Disposition::Refused => (REFUSED, COMPLETE),
        };
        if self.exists(other)? {
            return Err(already_resolved());
        }
        let from = c_name(ATTEMPT)?;
        let to = c_name(target)?;
        let fd = self.dir.as_raw_fd();
        // SAFETY: `fd` is the open directory descriptor `self.dir` owns, and
        // both names are NUL-terminated strings that outlive the call.
        let rc =
            unsafe { libc::renameat2(fd, from.as_ptr(), fd, to.as_ptr(), libc::RENAME_NOREPLACE) };
        if rc != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound && self.exists(target)? {
                return Err(already_resolved());
            }
            return Err(error);
        }
        self.dir.sync_all()?;
        self.note(format_args!("jrn dirsync"));
        Ok(())
    }

    /// Whether `path` names the directory this journal holds: the device
    /// and inode of `fstatat(AT_SYMLINK_NOFOLLOW)` on `path` equal those of
    /// `fstat` on the held descriptor. A symlink, another directory or a
    /// missing path is not this journal.
    ///
    /// # Errors
    ///
    /// The `fstat` or `fstatat` error; `NotFound` for a missing path.
    pub fn is_dir_at(&self, path: &Path) -> io::Result<bool> {
        let mut held = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `self.dir` is an open descriptor this journal owns and
        // `held` is writable storage for one `struct stat`.
        if unsafe { libc::fstat(self.dir.as_raw_fd(), held.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstat succeeded, so it filled `held`.
        let held = unsafe { held.assume_init() };
        let name = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut named = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `name` is NUL-terminated and outlives the call, and
        // `named` is writable storage for one `struct stat`.
        let rc = unsafe {
            libc::fstatat(
                libc::AT_FDCWD,
                name.as_ptr(),
                named.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstatat succeeded, so it filled `named`.
        let named = unsafe { named.assume_init() };
        Ok(named.st_mode & libc::S_IFMT == libc::S_IFDIR
            && (named.st_dev, named.st_ino) == (held.st_dev, held.st_ino))
    }

    /// Creates `name` in the held directory with the journal's flags
    /// (`O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`) and mode exactly
    /// `0600`, writes `bytes`, syncs the file, then the directory: a file
    /// such as a receipt that must land beside the records whatever the
    /// journal's path names now.
    ///
    /// # Errors
    ///
    /// `AlreadyExists` when `name` is there, `InvalidInput` for a name
    /// that is not one path component (empty, `.`, `..`, or holding a `/`)
    /// or holds a NUL byte, or the open, write or sync error.
    pub fn create_file(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        component(name)?;
        self.write_synced(name, name, bytes)
    }

    /// Creates the directory `name` in the held directory with mode
    /// exactly `mode`: `mkdirat`, which fails on an existing name, then
    /// `fchmodat` of that name with `AT_SYMLINK_NOFOLLOW`, since the umask
    /// can only narrow the creation mode. The directory is never opened,
    /// so a umask that drops the owner's read bit cannot stop the mode
    /// being made exact; a symlink put at the name between the two calls is
    /// not followed, and the kernel refuses to change a symlink's mode
    /// (`EOPNOTSUPP`, fs/attr.c:457 at Linux `988117cc`).
    ///
    /// # Errors
    ///
    /// `AlreadyExists` when `name` is there, `InvalidInput` for a name
    /// that is not one path component (empty, `.`, `..`, or holding a `/`)
    /// or holds a NUL byte, or the `mkdirat` or `fchmodat` error.
    pub fn create_dir(&self, name: &str, mode: libc::mode_t) -> io::Result<()> {
        component(name)?;
        let c = c_name(name)?;
        // SAFETY: `self.dir` is an open directory descriptor this journal
        // owns and `c` is a NUL-terminated string that outlives the call.
        if unsafe { libc::mkdirat(self.dir.as_raw_fd(), c.as_ptr(), mode) } != 0 {
            return Err(io::Error::last_os_error());
        }
        #[cfg(test)]
        self.swap_in_symlink(&c)?;
        let flags = libc::AT_SYMLINK_NOFOLLOW;
        // SAFETY: as for `mkdirat`; `fchmodat` takes plain integer flags.
        if unsafe { libc::fchmodat(self.dir.as_raw_fd(), c.as_ptr(), mode, flags) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.note(format_args!("jrn mkdir {name}"));
        Ok(())
    }

    /// Makes the next `create_dir` find a symlink to `target` at its name
    /// once `mkdirat` has made the directory, as a rename racing the call
    /// would leave it, before the mode is set.
    #[cfg(test)]
    pub(crate) fn swap_next_mkdir(&self, target: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let target = CString::new(target.as_os_str().as_bytes()).expect("a path without NUL");
        *self
            .swap_after_mkdir
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(target);
    }

    /// The swap [`Journal::swap_next_mkdir`] asked for, if any.
    #[cfg(test)]
    fn swap_in_symlink(&self, name: &CStr) -> io::Result<()> {
        let target = self
            .swap_after_mkdir
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let Some(target) = target else {
            return Ok(());
        };
        let dir = self.dir.as_raw_fd();
        // SAFETY: `dir` is this journal's open directory and `name` is
        // NUL-terminated and outlives the call.
        if unsafe { libc::unlinkat(dir, name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: as for `unlinkat`; `target` is NUL-terminated too.
        if unsafe { libc::symlinkat(target.as_ptr(), dir, name.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Makes the next `begin` fail with `errno` before anything is written.
    #[cfg(test)]
    pub(crate) fn fail_next_begin(&self, errno: i32) {
        *self
            .fail_begin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(errno);
    }

    /// Appends this journal's `jrn` lines to `tape` from now on.
    #[cfg(test)]
    pub fn set_tape(&self, tape: Timeline) {
        *self
            .tape
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(tape);
    }

    #[cfg(test)]
    fn note(&self, line: fmt::Arguments<'_>) {
        let tape = self
            .tape
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(tape) = tape.as_ref() {
            tape.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(line.to_string());
        }
    }

    #[cfg(not(test))]
    #[expect(
        clippy::unused_self,
        reason = "the test build appends the line to the tape"
    )]
    fn note(&self, _line: fmt::Arguments<'_>) {}

    /// Creates the record `name` in the held directory and writes `body`
    /// as [`Journal::write_synced`] does. `label` names the record on the
    /// tape.
    fn write_record(&self, name: &str, label: &str, body: &str) -> io::Result<()> {
        self.write_synced(name, label, body.as_bytes())
    }

    /// The one synced writer of receipts and records: creates `name` in
    /// the held directory with `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`
    /// and mode exactly `0600`, writes `bytes`, syncs the file, then the
    /// directory. `label` names the file on the tape.
    fn write_synced(&self, name: &str, label: &str, bytes: &[u8]) -> io::Result<()> {
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let mut file = File::from(self.open_at(name, flags, 0o600)?);
        // The umask can only narrow the creation mode; make it exact.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        self.note(format_args!("jrn write {label}"));
        file.sync_all()?;
        self.note(format_args!("jrn sync {label}"));
        self.dir.sync_all()?;
        self.note(format_args!("jrn dirsync"));
        Ok(())
    }

    /// The text of record `name`, read within bounds: it is called while a
    /// stream is live and has no deadline. The open is nonblocking, so a
    /// FIFO in the record's place cannot stall it; the file must be regular
    /// by `fstat`; at most [`MAX_RECORD`] bytes are read, and a record that
    /// reaches the cap is `InvalidData`.
    fn read_record(&self, name: &str) -> io::Result<String> {
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
        let file = File::from(self.open_at(name, flags, 0)?);
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal record is not a regular file",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_RECORD as u64).read_to_end(&mut bytes)?;
        if bytes.len() >= MAX_RECORD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "journal record reaches the size cap",
            ));
        }
        String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    /// `openat` relative to the held directory.
    fn open_at(&self, name: &str, flags: libc::c_int, mode: libc::mode_t) -> io::Result<OwnedFd> {
        let c = c_name(name)?;
        // SAFETY: `self.dir` is an open directory descriptor this journal
        // owns, `c` is a NUL-terminated string that outlives the call, and
        // `mode` is the `mode_t` that `O_CREAT` reads.
        let fd = unsafe { libc::openat(self.dir.as_raw_fd(), c.as_ptr(), flags, mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `openat` just returned `fd` and nothing else owns it.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// The names in the held directory, sorted. A name that is not UTF-8 is
    /// `InvalidData`: it could be a record this journal cannot read, so it
    /// is never skipped.
    ///
    /// The listing reads a fresh descriptor opened as `.` relative to the
    /// held one: the same directory, with its own read offset, so listings
    /// never share or move the held descriptor's position.
    fn names(&self) -> io::Result<Vec<String>> {
        let fd = self
            .open_at(".", libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC, 0)?
            .into_raw_fd();
        // SAFETY: `fd` is an open directory descriptor this function owns;
        // on success the stream takes it over.
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so `fd` is still open and ours.
            unsafe { libc::close(fd) };
            return Err(error);
        }
        let stream = DirStream(stream);
        let mut names = Vec::new();
        loop {
            // SAFETY: `__errno_location` returns this thread's errno; it is
            // cleared so that the end of the stream and an error differ.
            unsafe { *libc::__errno_location() = 0 };
            // SAFETY: `stream.0` is an open stream owned by `stream` and used
            // only on this thread.
            let entry = unsafe { libc::readdir(stream.0) };
            if entry.is_null() {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(0) {
                    break;
                }
                return Err(error);
            }
            // SAFETY: `entry` is the dirent `readdir` just returned; its
            // `d_name` is NUL-terminated and valid until the next `readdir`
            // or `closedir` on this stream, and is copied before either.
            // `addr_of!` takes the field's address without forming a
            // reference to the whole array, which for the last entry of
            // glibc's buffer may extend past the record; only the bytes up
            // to the NUL are read.
            let name = unsafe {
                CStr::from_ptr(std::ptr::addr_of!((*entry).d_name).cast::<libc::c_char>())
            };
            let Ok(name) = name.to_str() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "journal entry name is not UTF-8",
                ));
            };
            if name != "." && name != ".." {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    /// Whether `name` exists in the held directory, without following a
    /// symlink.
    fn exists(&self, name: &str) -> io::Result<bool> {
        let c = c_name(name)?;
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `self.dir` is an open directory descriptor this journal
        // owns, `c` outlives the call, and `stat` is writable storage for
        // one `struct stat`.
        let rc = unsafe {
            libc::fstatat(
                self.dir.as_raw_fd(),
                c.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(error)
        }
    }
}

/// A `DIR` stream from `fdopendir`, closed on drop.
struct DirStream(*mut libc::DIR);

impl Drop for DirStream {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an open stream from `fdopendir` that nothing
        // else closes.
        unsafe { libc::closedir(self.0) };
    }
}

fn unresolved_in(names: &[String]) -> io::Result<Option<Unresolved>> {
    if names.iter().any(|name| name == ATTEMPT) {
        return Ok(Some(Unresolved::Attempt));
    }
    let mut undo: Option<u8> = None;
    let mut arm: Option<u8> = None;
    for name in names {
        if let Some(suffix) = name.strip_prefix("undo.") {
            let ordinal = ordinal(suffix)?;
            undo = Some(undo.map_or(ordinal, |low| low.min(ordinal)));
        } else if let Some(suffix) = name.strip_prefix("arm.") {
            let ordinal = ordinal(suffix)?;
            arm = Some(arm.map_or(ordinal, |low| low.min(ordinal)));
        }
    }
    Ok(undo.map(Unresolved::Undo).or(arm.map(Unresolved::Arm)))
}

fn used_in(names: &[String]) -> bool {
    names
        .iter()
        .any(|name| name.starts_with("attempt.") || name.starts_with("arm."))
}

/// A record name's ordinal: canonical decimal, so `undo.+2` and `undo.02`
/// are malformed rather than ordinal 2.
fn ordinal(suffix: &str) -> io::Result<u8> {
    suffix
        .parse::<u8>()
        .ok()
        .filter(|ordinal| ordinal.to_string() == suffix)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed record ordinal"))
}

/// The token of the one `clearance <16 hex>` line of an arm record.
fn clearance_in(text: &str) -> io::Result<u64> {
    let mut tokens = text
        .lines()
        .filter_map(|line| line.strip_prefix("clearance "));
    match (tokens.next(), tokens.next()) {
        (Some(token), None)
            if token.len() == 16
                && token
                    .bytes()
                    .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            u64::from_str_radix(token, 16)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "arm record without one clearance line",
        )),
    }
}

fn check_nonce(nonce: &str) -> io::Result<()> {
    if nonce.len() == 32
        && nonce
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "nonce must be 32 lowercase hex digits",
        ))
    }
}

/// Refuses a `name` that is not one path component of the held
/// directory: an empty name, `.`, `..`, or one holding a `/`, which
/// `openat` and `mkdirat` would resolve outside the directory or to it.
/// The two creators of caller-named files check it; [`c_name`] does not,
/// because the listing opens `.` through it.
fn component(name: &str) -> io::Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a journal name must be one path component",
        ));
    }
    Ok(())
}

fn c_name(name: &str) -> io::Result<CString> {
    CString::new(name).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

fn already_resolved() -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, "attempt already resolved")
}

#[cfg(test)]
mod tests {
    use super::{Disposition, FormatState, Journal, LinkState, UndoRecord, Unresolved, VideoState};
    use crate::operation::Route;
    use crate::sha256::{digest, hex};
    use crate::testing::{CaseDir, Timeline};
    use std::fs::{self, DirBuilder};
    use std::io::{self, Write};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::path::Path;
    use std::process::{self, Command, Output, Stdio};
    use std::time::{Duration, Instant};

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    fn operation() -> [u8; 32] {
        digest(b"operation v1 route=ir-rgb-ir")
    }

    fn taped(dir: &Path) -> (Journal, Timeline) {
        let journal = Journal::open(dir).unwrap();
        let tape = Timeline::default();
        journal.set_tape(tape.clone());
        (journal, tape)
    }

    fn lines(tape: &Timeline) -> Vec<String> {
        tape.lock().unwrap().clone()
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn undo_record() -> UndoRecord {
        UndoRecord {
            link: LinkState {
                source: 0x1d,
                source_pad: 0,
                sink: 0x20,
                sink_pad: 0,
                flags: 0x0,
            },
            sensor: FormatState {
                code: 0x2008,
                width: 640,
                height: 480,
            },
            receiver: FormatState {
                code: 0x300f,
                width: 640,
                height: 480,
            },
            video: VideoState {
                fourcc: crate::uapi::V4L2_PIX_FMT_IPU3_Y10,
                width: 640,
                height: 480,
                bytes_per_line: 832,
                size_image: 399_360,
            },
            strobe: 0,
        }
    }

    #[test]
    fn attempt_record_is_synced_before_begin_returns() {
        let case = CaseDir::new();
        let (journal, tape) = taped(&case);
        assert_eq!(journal.unresolved().unwrap(), None);
        assert!(!journal.used().unwrap());
        journal.begin(NONCE, Route::IrRgbIr, &operation()).unwrap();
        let path = case.join("attempt.unresolved");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            format!(
                "journal v1\nnonce {NONCE}\nroute ir-rgb-ir\noperation {}\n",
                hex(&operation())
            )
        );
        assert_eq!(
            lines(&tape),
            ["jrn write attempt", "jrn sync attempt", "jrn dirsync"]
        );
        assert_eq!(journal.unresolved().unwrap(), Some(Unresolved::Attempt));
        assert!(journal.used().unwrap());

        let other = CaseDir::new();
        let journal = Journal::open(&other).unwrap();
        journal.begin(NONCE, Route::RgbIrRgb, &operation()).unwrap();
        assert!(fs::read_to_string(other.join("attempt.unresolved"))
            .unwrap()
            .contains("\nroute rgb-ir-rgb\n"));
    }

    #[test]
    fn files_and_directories_are_made_in_the_held_directory() {
        let case = CaseDir::new();
        let aside = CaseDir::new();
        let (journal, tape) = taped(&case);
        let held = aside.join("held");
        fs::rename(&*case, &held).unwrap();
        DirBuilder::new().mode(0o700).create(&*case).unwrap();

        journal.create_file("receipt.1", b"receipt v1\n").unwrap();
        journal.create_dir("helper-home.1", 0o700).unwrap();
        assert_eq!(fs::read(held.join("receipt.1")).unwrap(), b"receipt v1\n");
        assert_eq!(mode(&held.join("receipt.1")), 0o600);
        assert!(held.join("helper-home.1").is_dir());
        assert_eq!(mode(&held.join("helper-home.1")), 0o700);
        assert_eq!(fs::read_dir(&*case).unwrap().count(), 0, "the replacement");
        assert_eq!(
            lines(&tape),
            [
                "jrn write receipt.1",
                "jrn sync receipt.1",
                "jrn dirsync",
                "jrn mkdir helper-home.1"
            ]
        );

        // Both refuse an existing name and leave it as it was.
        let err = journal.create_file("receipt.1", b"other").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(held.join("receipt.1")).unwrap(), b"receipt v1\n");
        let err = journal.create_dir("helper-home.1", 0o700).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        // A symlink in the name's place is not followed.
        std::os::unix::fs::symlink(aside.join("target"), held.join("receipt.2")).unwrap();
        let err = journal.create_file("receipt.2", b"x").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(!aside.join("target").exists());
    }

    #[test]
    fn a_name_other_than_one_path_component_is_refused() {
        // The journal sits in a case directory, which is its parent; `a`
        // exists in it, so `a/b` would otherwise be made below the
        // journal's own directory.
        let case = CaseDir::new();
        let dir = case.join("journal");
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        fs::create_dir(dir.join("a")).unwrap();
        let journal = Journal::open(&dir).unwrap();
        let names = |path: &Path| {
            let mut names: Vec<String> = fs::read_dir(path)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        for name in ["../receipt", "a/b", ".", "..", ""] {
            let err = journal.create_file(name, b"receipt v1\n").unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "file {name:?}: {err}"
            );
            let err = journal.create_dir(name, 0o700).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "dir {name:?}: {err}"
            );
            assert_eq!(names(&case), ["journal"], "{name:?}");
            assert_eq!(names(&dir), ["a"], "{name:?}");
            assert_eq!(names(&dir.join("a")), Vec::<String>::new(), "{name:?}");
        }
    }

    #[test]
    fn a_symlink_at_the_helper_home_name_is_left_untouched() {
        let case = CaseDir::new();
        let aside = CaseDir::new();
        let target = aside.join("target");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        let journal = Journal::open(&case).unwrap();

        // A symlink already at the name: mkdirat refuses it.
        std::os::unix::fs::symlink(&target, case.join("helper-home.1")).unwrap();
        let err = journal.create_dir("helper-home.1", 0o700).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(mode(&target), 0o755);

        // A symlink swapped in after mkdirat made the directory: the mode
        // change does not follow it (EOPNOTSUPP, fs/attr.c:457 at Linux
        // `988117cc`), and the target keeps its mode.
        journal.swap_next_mkdir(&target);
        let err = journal.create_dir("helper-home.2", 0o700).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EOPNOTSUPP), "{err}");
        assert_eq!(mode(&target), 0o755);
        let swapped = fs::symlink_metadata(case.join("helper-home.2")).unwrap();
        assert!(swapped.file_type().is_symlink());
    }

    #[test]
    fn occupied_or_unwritable_journal_never_begins() {
        let case = CaseDir::new();
        let attempt = case.join("attempt.unresolved");
        fs::write(&attempt, b"existing attempt").unwrap();
        let (journal, tape) = taped(&case);
        assert!(journal.begin(NONCE, Route::RgbIrRgb, &operation()).is_err());
        assert_eq!(fs::read(&attempt).unwrap(), b"existing attempt");
        assert!(lines(&tape).is_empty());

        let file = case.join("not-a-directory");
        fs::write(&file, b"not a directory").unwrap();
        let link = case.join("symlink");
        std::os::unix::fs::symlink(&*case, &link).unwrap();
        let open = case.join("open");
        DirBuilder::new().mode(0o700).create(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
        let read_only = case.join("read-only");
        DirBuilder::new().mode(0o700).create(&read_only).unwrap();
        fs::set_permissions(&read_only, fs::Permissions::from_mode(0o500)).unwrap();
        for dir in [&file, &link, &open, &read_only, &case.join("missing")] {
            assert!(Journal::open(dir).is_err(), "{}", dir.display());
        }
        assert_eq!(fs::read(&file).unwrap(), b"not a directory");
        assert_eq!(fs::read_dir(&open).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&read_only).unwrap().count(), 0);
        fs::set_permissions(&read_only, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn leftover_undo_or_arm_record_refuses_the_next_start() {
        for (name, want) in [
            ("undo.2", Unresolved::Undo(2)),
            ("arm.2", Unresolved::Arm(2)),
        ] {
            let case = CaseDir::new();
            let leftover = case.join(name);
            fs::write(&leftover, b"leftover record").unwrap();
            let (journal, tape) = taped(&case);
            assert_eq!(journal.unresolved().unwrap(), Some(want));
            assert!(journal.begin(NONCE, Route::IrRgbIr, &operation()).is_err());
            assert_eq!(fs::read(&leftover).unwrap(), b"leftover record");
            assert!(!case.join("attempt.unresolved").exists());
            assert_eq!(fs::read_dir(&*case).unwrap().count(), 1);
            assert!(lines(&tape).is_empty());
        }
    }

    #[test]
    fn records_follow_the_held_directory_after_its_path_is_replaced() {
        let case = CaseDir::new();
        let aside = CaseDir::new();
        let (journal, tape) = taped(&case);
        let held = aside.join("held");
        fs::rename(&*case, &held).unwrap();
        DirBuilder::new().mode(0o700).create(&*case).unwrap();
        fs::write(
            case.join("arm.1"),
            b"journal v1\nclearance 0000000000000007\n",
        )
        .unwrap();

        assert_eq!(journal.unresolved().unwrap(), None);
        assert!(!journal.used().unwrap());
        assert!(!journal.clearance_used(7).unwrap());
        journal.begin(NONCE, Route::IrRgbIr, &operation()).unwrap();
        journal.write_undo(NONCE, 2, &undo_record()).unwrap();
        journal.write_arm(3, NONCE, 9, &operation()).unwrap();
        assert!(held.join("attempt.unresolved").is_file());
        assert!(held.join("undo.2").is_file());
        assert!(held.join("arm.3").is_file());
        assert_eq!(journal.unresolved().unwrap(), Some(Unresolved::Attempt));
        assert!(journal.clearance_used(9).unwrap());
        journal.clear_undo(2).unwrap();
        assert!(!held.join("undo.2").exists());
        journal.resolve(Disposition::Complete).unwrap();
        assert!(held.join("attempt.complete").is_file());
        assert_eq!(journal.unresolved().unwrap(), Some(Unresolved::Arm(3)));
        let mut replaced: Vec<_> = fs::read_dir(&*case)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        replaced.sort();
        assert_eq!(replaced, ["arm.1"]);
        assert_eq!(
            lines(&tape)
                .iter()
                .filter(|line| *line == "jrn dirsync")
                .count(),
            4
        );
    }

    #[test]
    fn a_used_journal_directory_never_begins_again() {
        let case = CaseDir::new();
        let complete = case.join("attempt.complete");
        fs::write(&complete, b"an earlier operation").unwrap();
        let journal = Journal::open(&case).unwrap();
        assert!(journal.used().unwrap());
        assert_eq!(journal.unresolved().unwrap(), None);
        assert!(journal.begin(NONCE, Route::RgbIrRgb, &operation()).is_err());
        assert!(!case.join("attempt.unresolved").exists());
        assert_eq!(fs::read(&complete).unwrap(), b"an earlier operation");
    }

    #[test]
    fn undo_record_holds_its_lines_and_clears_with_a_remove() {
        let case = CaseDir::new();
        let (journal, tape) = taped(&case);
        journal.write_undo(NONCE, 2, &undo_record()).unwrap();
        let path = case.join("undo.2");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            format!(
                "journal v1\nnonce {NONCE}\nordinal 2\nlink 0x1d:0 0x20:0 0x0\n\
                 sensor 0x2008 640x480\nreceiver 0x300f 640x480\n\
                 video 0x79337069 640x480 832 399360\nstrobe 0\n"
            )
        );
        assert_eq!(
            lines(&tape),
            ["jrn write undo.2", "jrn sync undo.2", "jrn dirsync"]
        );
        let err = journal.write_undo(NONCE, 2, &undo_record()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        tape.lock().unwrap().clear();
        journal.clear_undo(2).unwrap();
        assert!(!path.exists());
        assert_eq!(lines(&tape), ["jrn remove undo.2"]);
        assert_eq!(journal.unresolved().unwrap(), None);
        let err = journal
            .write_undo("not-a-nonce", 2, &undo_record())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!path.exists());
    }

    #[test]
    fn second_arm_record_for_a_phase_is_refused() {
        let case = CaseDir::new();
        let journal = Journal::open(&case).unwrap();
        journal.write_arm(3, NONCE, 5, &operation()).unwrap();
        let first = fs::read(case.join("arm.3")).unwrap();
        let err = journal.write_arm(3, NONCE, 6, &operation()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(case.join("arm.3")).unwrap(), first);
    }

    #[test]
    fn arm_record_digest_is_the_sha256_of_the_bytes_written() {
        let case = CaseDir::new();
        let journal = Journal::open(&case).unwrap();
        let digest = journal.write_arm(2, NONCE, 7, &operation()).unwrap();
        let bytes = fs::read(case.join("arm.2")).unwrap();
        assert_eq!(digest, crate::sha256::digest(&bytes));
        assert_ne!(digest, operation());
    }

    #[test]
    fn clearance_token_cannot_be_reused() {
        let case = CaseDir::new();
        let journal = Journal::open(&case).unwrap();
        assert!(!journal.clearance_used(7).unwrap());
        journal.write_arm(2, NONCE, 7, &operation()).unwrap();
        assert!(journal.clearance_used(7).unwrap());
        assert!(!journal.clearance_used(8).unwrap());
        assert_eq!(journal.unresolved().unwrap(), Some(Unresolved::Arm(2)));
    }

    #[test]
    fn malformed_or_unreadable_record_names_are_invalid_data() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let names: [&[u8]; 4] = [b"undo.x", b"arm.02", b"undo.+2", b"undo.\xff"];
        for name in names {
            let case = CaseDir::new();
            let path = case.join(OsStr::from_bytes(name));
            fs::write(&path, b"leftover").unwrap();
            let (journal, tape) = taped(&case);
            let label = String::from_utf8_lossy(name);
            let err = journal.unresolved().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{label}");
            let err = journal
                .begin(NONCE, Route::IrRgbIr, &operation())
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{label}");
            assert!(!case.join("attempt.unresolved").exists(), "{label}");
            assert_eq!(fs::read(&path).unwrap(), b"leftover");
            assert!(lines(&tape).is_empty(), "{label}");
        }
    }

    #[test]
    fn arm_record_without_one_bounded_clearance_line_is_invalid_data() {
        let long = format!(
            "journal v1\nclearance 0000000000000007\n{}\n",
            "x".repeat(4096)
        );
        let bodies = [
            "journal v1\nordinal 1\n".to_string(),
            "journal v1\nclearance 0000000000000007\nclearance 0000000000000008\n".to_string(),
            long,
        ];
        for body in bodies {
            let case = CaseDir::new();
            fs::write(case.join("arm.1"), &body).unwrap();
            let journal = Journal::open(&case).unwrap();
            let err = journal.clearance_used(7).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{}", body.len());
        }
        assert!(super::clearance_in("journal v1\n").is_err());

        // A FIFO in a record's place is refused at once, not read.
        let case = CaseDir::new();
        let fifo = std::ffi::CString::new(case.join("arm.1").into_os_string().into_encoded_bytes())
            .unwrap();
        // SAFETY: `fifo` is a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let journal = Journal::open(&case).unwrap();
        let start = Instant::now();
        let err = journal.clearance_used(7).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn arm_record_tape_shows_sync_before_return() {
        let case = CaseDir::new();
        let (journal, tape) = taped(&case);
        journal.write_arm(2, NONCE, 0xfeed, &operation()).unwrap();
        assert_eq!(
            lines(&tape),
            ["jrn write arm.2", "jrn sync arm.2", "jrn dirsync"]
        );
        let path = case.join("arm.2");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            format!(
                "journal v1\nnonce {NONCE}\nordinal 2\nclearance 000000000000feed\noperation {}\n",
                hex(&operation())
            )
        );
    }

    #[test]
    fn resolve_renames_without_replacing_and_leaves_no_unresolved_record() {
        for (disposition, name) in [
            (Disposition::Complete, "attempt.complete"),
            (Disposition::Refused, "attempt.refused"),
        ] {
            let case = CaseDir::new();
            let (journal, tape) = taped(&case);
            journal.begin(NONCE, Route::RgbIrRgb, &operation()).unwrap();
            let body = fs::read(case.join("attempt.unresolved")).unwrap();
            tape.lock().unwrap().clear();
            journal.resolve(disposition).unwrap();
            assert_eq!(lines(&tape), ["jrn dirsync"]);
            assert_eq!(fs::read(case.join(name)).unwrap(), body);
            assert!(!case.join("attempt.unresolved").exists());
            assert_eq!(journal.unresolved().unwrap(), None);
            assert!(journal.used().unwrap());
            for again in [Disposition::Complete, Disposition::Refused] {
                let err = journal.resolve(again).unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
            }
            assert_eq!(fs::read_dir(&*case).unwrap().count(), 1);
            assert_eq!(fs::read(case.join(name)).unwrap(), body);
            assert_eq!(lines(&tape), ["jrn dirsync"]);
        }

        let case = CaseDir::new();
        fs::write(case.join("attempt.unresolved"), b"unresolved").unwrap();
        fs::write(case.join("attempt.complete"), b"complete").unwrap();
        let journal = Journal::open(&case).unwrap();
        for disposition in [Disposition::Complete, Disposition::Refused] {
            let err = journal.resolve(disposition).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        }
        assert_eq!(
            fs::read(case.join("attempt.unresolved")).unwrap(),
            b"unresolved"
        );
        assert_eq!(
            fs::read(case.join("attempt.complete")).unwrap(),
            b"complete"
        );
        assert!(!case.join("attempt.refused").exists());
    }

    #[test]
    fn helper_home_mode_is_exact_under_a_umask_without_owner_read() {
        // A umask is process-wide, so the umask runs only in a re-executed
        // copy of this test binary.
        if let Ok(instruction) = std::env::var("BOOK2_LAB_CHILD") {
            assert_eq!(instruction, "umask");
            let path = std::env::var_os("BOOK2_LAB_CASE").unwrap();
            let journal = Journal::open(Path::new(&path)).unwrap();
            // SAFETY: umask has no memory arguments and cannot fail.
            unsafe { libc::umask(0o577) };
            journal.create_dir("helper-home.1", 0o700).unwrap();
            println!("home made");
            return;
        }

        let _children = crate::testing::child_lock();
        let case = CaseDir::new();
        let child = run_test_child(
            "journal::tests::helper_home_mode_is_exact_under_a_umask_without_owner_read",
            "umask",
            &case,
        );
        let home = case.join("helper-home.1");
        let mode = fs::metadata(&home).map(|m| m.permissions().mode() & 0o7777);
        // A directory left without owner read would outlive the case
        // directory's removal; give it back before asserting.
        if mode.is_ok() {
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(child.status.success(), "{child:?}");
        assert!(String::from_utf8_lossy(&child.stdout).contains("home made"));
        assert_eq!(mode.unwrap(), 0o700);
    }

    fn run_child(instruction: &str, case_dir: &Path) -> Output {
        run_test_child(
            "journal::tests::child_exit_after_begin_keeps_the_attempt_closed",
            instruction,
            case_dir,
        )
    }

    /// Runs the test `test` of this test binary alone in a child process
    /// with `BOOK2_LAB_CHILD` set to `instruction` and `BOOK2_LAB_CASE` to
    /// `case_dir`, within three seconds.
    fn run_test_child(test: &str, instruction: &str, case_dir: &Path) -> Output {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env("BOOK2_LAB_CHILD", instruction)
            .env("BOOK2_LAB_CASE", case_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("journal subprocess timed out");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        child.wait_with_output().unwrap()
    }

    #[test]
    fn child_exit_after_begin_keeps_the_attempt_closed() {
        if let Ok(instruction) = std::env::var("BOOK2_LAB_CHILD") {
            let path = std::env::var_os("BOOK2_LAB_CASE").unwrap();
            let journal = Journal::open(Path::new(&path)).unwrap();
            if instruction == "interrupt" {
                journal.begin(NONCE, Route::IrRgbIr, &operation()).unwrap();
                println!("attempt synced");
                io::stdout().flush().unwrap();
                process::exit(73);
            }
            assert_eq!(instruction, "reopen");
            assert_eq!(journal.unresolved().unwrap(), Some(Unresolved::Attempt));
            assert!(journal.begin(NONCE, Route::IrRgbIr, &operation()).is_err());
            println!("reopen held");
            return;
        }

        let _children = crate::testing::child_lock();
        let case = CaseDir::new();
        let crashed = run_child("interrupt", &case);
        assert_eq!(crashed.status.code(), Some(73), "{crashed:?}");
        assert!(String::from_utf8_lossy(&crashed.stdout).contains("attempt synced"));
        let reopened = run_child("reopen", &case);
        assert!(reopened.status.success(), "{reopened:?}");
        assert!(String::from_utf8_lossy(&reopened.stdout).contains("reopen held"));
        assert_eq!(fs::read_dir(&*case).unwrap().count(), 1);
        assert!(case.join("attempt.unresolved").is_file());
    }
}
