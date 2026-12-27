// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Root-only trusted shared-library path validation for `dlopen` callers.
//!
//! When a process runs as root (`geteuid() == 0`), loading an arbitrary
//! `ORT_DYLIB_PATH` or `IRLUME_TFLITE_LIB` path via `dlopen` executes shared
//! object constructors with root privileges. This module walks the candidate
//! path from the filesystem root component-by-component with
//! `openat(..., O_PATH | O_NOFOLLOW | O_CLOEXEC)`, enforcing:
//!
//! - absolute path only (no relative paths or bare loader searches);
//! - every ancestor directory is owned by `expected_uid`, never world-writable
//!   (`(mode & 0o002) == 0`), and either non-group-writable or sticky
//!   (`(mode & 0o020) == 0 || (mode & 0o1000) != 0`, allowing NixOS
//!   `1775 root:nixbld` `/nix/store` as a strictly intermediate ancestor while
//!   rejecting non-sticky group-writable directories such as `2775 /usr/local`);
//! - the direct parent of every symlink hop and of the final shared object is
//!   strictly `uid == expected_uid && (mode & 0o022) == 0`;
//! - symlink hops are followed only when owned by `expected_uid` inside a
//!   strictly trusted parent, reading the target from the pinned `O_PATH`
//!   descriptor via `readlinkat(fd, "")` within a fixed hop cap (supporting
//!   distro soname chains like `/usr/lib/libonnxruntime.so ->
//!   libonnxruntime.so.1 -> libonnxruntime.so.1.32.0` and `/usr/lib64 -> lib`);
//! - the final file is opened with
//!   `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verified via `fstat` to
//!   be the same non-empty regular file (`(dev, ino)` match), owned by
//!   `expected_uid`, with `(mode & 0o022) == 0`.
//!
//! Callers pass [`TrustedLibrary::fd_path`] (`/proc/self/fd/<fd>`) to `dlopen`
//! while keeping the [`TrustedLibrary`] value alive so the opened inode cannot
//! be swapped between validation and loading.

use std::collections::VecDeque;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{File, Metadata};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};

const MAX_SYMLINK_HOPS: usize = 40;
const MAX_PENDING_STEPS: usize = 256;

/// Why a candidate library path was refused before `dlopen`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TrustedLibError {
    NotFound(String),
    Refused(String),
}

impl TrustedLibError {
    pub(crate) fn message(self) -> String {
        match self {
            Self::NotFound(msg) | Self::Refused(msg) => msg,
        }
    }
}

/// A verified regular-file descriptor ready to load via `/proc/self/fd/<fd>`.
///
/// Loading through `/proc/self/fd/<fd>` prevents path-swap TOCTOU races and is
/// safe for self-contained or system-linked ONNX Runtime and TFLite libraries
/// (whose `DT_NEEDED` entries resolve via standard system library paths, as
/// verified by `scripts/check-ort-runtime.sh`). Shared objects that depend on
/// `DT_RUNPATH`/`DT_RPATH` `$ORIGIN` to locate sibling DSOs outside standard
/// loader search paths will not resolve those siblings via `$ORIGIN` when
/// loaded from `/proc/self/fd/<fd>`.
#[derive(Debug)]
pub(crate) struct TrustedLibrary {
    file: File,
    #[cfg(feature = "onnx")]
    dev_ino: (u64, u64),
}

impl TrustedLibrary {
    /// `/proc/self/fd/<fd>` naming this verified, open library descriptor.
    /// The caller must keep `self` alive across the `dlopen` call (and for the
    /// lifetime of the process whenever the `dlopen` handle itself is retained).
    pub(crate) fn fd_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    /// NUL-terminated `/proc/self/fd/<fd>` path for `libc::dlopen`.
    #[cfg(feature = "onnx")]
    pub(crate) fn fd_cstr(&self) -> Result<CString, String> {
        let path = self.fd_path();
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| "invalid /proc/self/fd path".to_string())
    }

    /// `(st_dev, st_ino)` identity verified via `fstat` when opening this file.
    #[cfg(feature = "onnx")]
    pub(crate) fn dev_ino(&self) -> (u64, u64) {
        self.dev_ino
    }

    /// Raw file descriptor of the pinned library, for retention tests.
    #[cfg(all(test, feature = "onnx"))]
    pub(crate) fn raw_fd(&self) -> std::os::fd::RawFd {
        self.file.as_raw_fd()
    }
}

/// Whether a `/proc/self/uid_map` text describes a single-UID unprivileged
/// user namespace (such as `bwrap --unshare-user --uid 0 --gid 0`), where
/// virtual UID `0` maps strictly to one non-root host UID (`len == 1`).
///
/// Fails closed (`false`) on empty, multi-line, malformed, overflowing, or
/// zero-length maps, on host root (`0 0 4294967295`), on root-mapped
/// containers (`0 0 65536` or `0 0 1`), on multi-UID user namespaces
/// (`0 100000 65536`), and on nested mappings where `inside != 0`.
fn is_single_uid_unprivileged_userns_in_map(uid_map: &str) -> bool {
    let mut lines = uid_map.lines();
    let Some(line) = lines.next() else {
        return false;
    };
    if lines.next().is_some() {
        return false;
    }
    let mut fields = line.split_ascii_whitespace();
    let (Some(inside), Some(outside), Some(len), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return false;
    };
    if ![inside, outside, len]
        .iter()
        .all(|field| !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let (Ok(inside), Ok(outside), Ok(len)) = (
        inside.parse::<u32>(),
        outside.parse::<u32>(),
        len.parse::<u32>(),
    ) else {
        return false;
    };
    inside == 0 && outside > 0 && len == 1
}

/// Return `Some(0)` when the effective UID is root (`0`), enabling strict
/// root-only library trust checks; return `None` for unprivileged processes
/// and for single-UID unprivileged user namespaces (`0 <non-zero> 1`, where
/// the process holds no host root privilege and host root-owned paths appear
/// as `overflowuid`).
pub(crate) fn root_trust_uid() -> Option<u32> {
    // SAFETY: geteuid takes no arguments and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    if std::fs::read_to_string("/proc/self/uid_map")
        .is_ok_and(|uid_map| is_single_uid_unprivileged_userns_in_map(&uid_map))
    {
        return None;
    }
    Some(0)
}

enum PathStep {
    Parent,
    Normal(OsString),
}

fn parse_relative_steps(path: &Path) -> Option<Vec<PathStep>> {
    let mut steps = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => steps.push(PathStep::Parent),
            Component::Normal(part) => steps.push(PathStep::Normal(part.to_os_string())),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(steps)
}

fn openat_fd(dir: &File, name: &OsStr, flags: libc::c_int) -> std::io::Result<File> {
    let c_name = CString::new(name.as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path component contains a NUL byte",
        )
    })?;
    // SAFETY: `dir` is a live directory descriptor, `c_name` is NUL-terminated,
    // and no creation flag requiring a mode argument is passed.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c_name.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly opened non-negative descriptor owned exclusively here.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn readlink_pinned(link_fd: &File) -> std::io::Result<OsString> {
    const MAX_LINK_BYTES: usize = 65_536;
    let mut cap = 256usize;
    loop {
        let mut buf = vec![0u8; cap];
        // SAFETY: `link_fd` is an open `O_PATH | O_NOFOLLOW` symlink fd, `c""`
        // is a valid empty NUL-terminated string (Linux >= 2.6.39), and `buf`
        // has `buf.len()` writable bytes.
        let n = unsafe {
            libc::readlinkat(
                link_fd.as_raw_fd(),
                c"".as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let Ok(len) = usize::try_from(n) else {
            return Err(std::io::Error::other("readlinkat returned negative length"));
        };
        if len < buf.len() {
            buf.truncate(len);
            return Ok(OsString::from_vec(buf));
        }
        if cap >= MAX_LINK_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "symbolic link target exceeds maximum length",
            ));
        }
        cap = cap.saturating_mul(2).min(MAX_LINK_BYTES);
    }
}

fn check_dir_strict(
    meta: &Metadata,
    path: &Path,
    expected_uid: u32,
) -> Result<(), TrustedLibError> {
    if !meta.is_dir() {
        return Err(TrustedLibError::Refused(format!(
            "refusing to dlopen untrusted {}: not a directory",
            path.display()
        )));
    }
    if meta.uid() != expected_uid {
        return Err(TrustedLibError::Refused(format!(
            "refusing to dlopen untrusted {}: owner uid {} is not uid {expected_uid}",
            path.display(),
            meta.uid()
        )));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(TrustedLibError::Refused(format!(
            "refusing to dlopen untrusted {}: mode {:04o} is group/world-writable",
            path.display(),
            meta.mode() & 0o7777
        )));
    }
    Ok(())
}

fn check_dir_ancestor(
    meta: &Metadata,
    path: &Path,
    expected_uid: u32,
) -> Result<(), TrustedLibError> {
    if !meta.is_dir() {
        return Err(TrustedLibError::Refused(format!(
            "refusing to dlopen untrusted {}: not a directory",
            path.display()
        )));
    }
    if meta.uid() != expected_uid {
        return Err(TrustedLibError::Refused(format!(
            "refusing to dlopen untrusted {}: owner uid {} is not uid {expected_uid}",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.mode();
    if (mode & 0o002) != 0 {
        return Err(TrustedLibError::Refused(format!(
            "refusing to dlopen untrusted {}: mode {:04o} is group/world-writable",
            path.display(),
            mode & 0o7777
        )));
    }
    if (mode & 0o020) != 0 && (mode & 0o1000) == 0 {
        return Err(TrustedLibError::Refused(format!(
            "refusing to dlopen untrusted {}: mode {:04o} is group/world-writable",
            path.display(),
            mode & 0o7777
        )));
    }
    Ok(())
}

fn check_file_trust(
    meta: &Metadata,
    path: &Path,
    expected_uid: u32,
) -> Result<(), TrustedLibError> {
    if !meta.is_file() || meta.len() == 0 {
        return Err(TrustedLibError::Refused(format!(
            "refusing to dlopen {}: not a non-empty regular file",
            path.display()
        )));
    }
    if meta.uid() != expected_uid {
        return Err(TrustedLibError::Refused(format!(
            "refusing to dlopen untrusted {}: owner uid {} is not uid {expected_uid}",
            path.display(),
            meta.uid()
        )));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(TrustedLibError::Refused(format!(
            "refusing to dlopen untrusted {}: mode {:04o} is group/world-writable",
            path.display(),
            meta.mode() & 0o7777
        )));
    }
    Ok(())
}

fn has_trailing_dir_syntax(raw: &[u8]) -> bool {
    raw.ends_with(b"/") || raw.ends_with(b"/.") || raw == b"."
}

/// Root-confined trusted library resolver, parameterized by `root` and
/// `expected_uid` so unit tests can exercise every trust boundary unprivileged.
pub(crate) fn open_trusted_library_in(
    root: &Path,
    path: &Path,
    expected_uid: u32,
) -> Result<TrustedLibrary, TrustedLibError> {
    if !path.is_absolute() {
        return Err(TrustedLibError::Refused(format!(
            "refusing to dlopen {}: path must be absolute",
            path.display()
        )));
    }
    if has_trailing_dir_syntax(path.as_os_str().as_bytes()) {
        return Err(TrustedLibError::Refused(format!(
            "refusing to dlopen {}: path names a directory",
            path.display()
        )));
    }
    let rel = path.strip_prefix(root).map_err(|_| {
        TrustedLibError::Refused(format!(
            "refusing to dlopen {}: path is outside trusted root {}",
            path.display(),
            root.display()
        ))
    })?;
    let initial_steps = parse_relative_steps(rel).ok_or_else(|| {
        TrustedLibError::Refused(format!(
            "refusing to dlopen {}: invalid path",
            path.display()
        ))
    })?;
    if initial_steps.is_empty() {
        return Err(TrustedLibError::Refused(format!(
            "refusing to dlopen {}: path names a directory",
            path.display()
        )));
    }

    let root_c = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| TrustedLibError::Refused(format!("{} contains a NUL byte", root.display())))?;
    // SAFETY: `root_c` is a valid NUL-terminated path opened as a read-only
    // `O_PATH | O_DIRECTORY | O_NOFOLLOW` anchor descriptor.
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(TrustedLibError::Refused(format!(
            "cannot open {}: {err}",
            root.display()
        )));
    }
    // SAFETY: `root_fd` is a freshly opened non-negative file descriptor.
    let root_file = unsafe { File::from_raw_fd(root_fd) };
    let root_meta = root_file
        .metadata()
        .map_err(|e| TrustedLibError::Refused(format!("stat {}: {e}", root.display())))?;
    check_dir_ancestor(&root_meta, root, expected_uid)?;

    let mut dir_stack: Vec<(File, Metadata, PathBuf)> =
        vec![(root_file, root_meta, root.to_path_buf())];
    let mut pending: VecDeque<PathStep> = VecDeque::from(initial_steps);
    let mut hops: usize = 0;

    while let Some(step) = pending.pop_front() {
        match step {
            PathStep::Parent => {
                if dir_stack.len() <= 1 {
                    return Err(TrustedLibError::Refused(format!(
                        "refusing to dlopen {}: path escapes trusted root",
                        path.display()
                    )));
                }
                dir_stack.pop();
            }
            PathStep::Normal(part) => {
                let (parent_fd, parent_meta, parent_shown) = dir_stack.last().ok_or_else(|| {
                    TrustedLibError::Refused("trusted root stack exhausted".to_string())
                })?;
                let shown = parent_shown.join(&part);
                let next = match openat_fd(
                    parent_fd,
                    &part,
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                ) {
                    Ok(fd) => fd,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Err(TrustedLibError::NotFound(format!(
                            "cannot open {}: {err}",
                            shown.display()
                        )));
                    }
                    Err(err) => {
                        return Err(TrustedLibError::Refused(format!(
                            "refusing to dlopen {}: cannot open {} without following symlinks: {err}",
                            path.display(),
                            shown.display()
                        )));
                    }
                };
                let meta = next.metadata().map_err(|e| {
                    TrustedLibError::Refused(format!("stat {}: {e}", shown.display()))
                })?;
                let ft = meta.file_type();

                if ft.is_symlink() {
                    check_dir_strict(parent_meta, parent_shown, expected_uid)?;
                    if meta.uid() != expected_uid {
                        return Err(TrustedLibError::Refused(format!(
                            "refusing to dlopen untrusted {}: symlink owner uid {} is not uid {expected_uid}",
                            shown.display(),
                            meta.uid()
                        )));
                    }
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err(TrustedLibError::Refused(format!(
                            "refusing to dlopen {}: too many symbolic link hops",
                            path.display()
                        )));
                    }
                    let target = readlink_pinned(&next).map_err(|err| {
                        TrustedLibError::Refused(format!(
                            "refusing to dlopen {}: cannot read symlink {}: {err}",
                            path.display(),
                            shown.display()
                        ))
                    })?;
                    if target.is_empty() {
                        return Err(TrustedLibError::Refused(format!(
                            "refusing to dlopen {}: empty symlink target at {}",
                            path.display(),
                            shown.display()
                        )));
                    }
                    if pending.is_empty() && has_trailing_dir_syntax(target.as_bytes()) {
                        return Err(TrustedLibError::Refused(format!(
                            "refusing to dlopen {}: symlink {} targets a directory",
                            path.display(),
                            shown.display()
                        )));
                    }
                    let target_path = Path::new(&target);
                    let target_steps = if target_path.is_absolute() {
                        let stripped = target_path.strip_prefix(root).map_err(|_| {
                            TrustedLibError::Refused(format!(
                                "refusing to dlopen {}: symlink {} escapes trusted root",
                                path.display(),
                                shown.display()
                            ))
                        })?;
                        dir_stack.truncate(1);
                        parse_relative_steps(stripped)
                    } else {
                        parse_relative_steps(target_path)
                    }
                    .ok_or_else(|| {
                        TrustedLibError::Refused(format!(
                            "refusing to dlopen {}: invalid symlink target at {}",
                            path.display(),
                            shown.display()
                        ))
                    })?;
                    if pending.len().saturating_add(target_steps.len()) > MAX_PENDING_STEPS {
                        return Err(TrustedLibError::Refused(format!(
                            "refusing to dlopen {}: symbolic link expansion too deep",
                            path.display()
                        )));
                    }
                    for target_step in target_steps.into_iter().rev() {
                        pending.push_front(target_step);
                    }
                } else if ft.is_dir() {
                    if pending.is_empty() {
                        return Err(TrustedLibError::Refused(format!(
                            "refusing to dlopen {}: {} is a directory",
                            path.display(),
                            shown.display()
                        )));
                    }
                    // Re-verify the entry as an O_PATH | O_DIRECTORY | O_NOFOLLOW
                    // descriptor before descending into it.
                    let dir_fd = openat_fd(
                        parent_fd,
                        &part,
                        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                    .map_err(|err| {
                        TrustedLibError::Refused(format!(
                            "refusing to dlopen {}: cannot open directory {} without following symlinks: {err}",
                            path.display(),
                            shown.display()
                        ))
                    })?;
                    let dir_meta = dir_fd.metadata().map_err(|e| {
                        TrustedLibError::Refused(format!("stat {}: {e}", shown.display()))
                    })?;
                    check_dir_ancestor(&dir_meta, &shown, expected_uid)?;
                    dir_stack.push((dir_fd, dir_meta, shown));
                } else if ft.is_file() {
                    if !pending.is_empty() {
                        return Err(TrustedLibError::Refused(format!(
                            "refusing to dlopen {}: {} is not a directory",
                            path.display(),
                            shown.display()
                        )));
                    }
                    check_dir_strict(parent_meta, parent_shown, expected_uid)?;
                    check_file_trust(&meta, &shown, expected_uid)?;
                    let file = openat_fd(
                        parent_fd,
                        &part,
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    )
                    .map_err(|err| {
                        TrustedLibError::Refused(format!(
                            "refusing to dlopen {}: cannot open regular file without following symlinks: {err}",
                            shown.display()
                        ))
                    })?;
                    let actual = file.metadata().map_err(|e| {
                        TrustedLibError::Refused(format!("stat {}: {e}", shown.display()))
                    })?;
                    check_file_trust(&actual, &shown, expected_uid)?;
                    if (actual.dev(), actual.ino()) != (meta.dev(), meta.ino()) {
                        return Err(TrustedLibError::Refused(format!(
                            "refusing to dlopen {}: file changed while validating",
                            shown.display()
                        )));
                    }
                    return Ok(TrustedLibrary {
                        file,
                        #[cfg(feature = "onnx")]
                        dev_ino: (actual.dev(), actual.ino()),
                    });
                } else {
                    return Err(TrustedLibError::Refused(format!(
                        "refusing to dlopen {}: {} is not a regular file",
                        path.display(),
                        shown.display()
                    )));
                }
            }
        }
    }

    Err(TrustedLibError::Refused(format!(
        "refusing to dlopen {}: path did not resolve to a regular file",
        path.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    fn make_tree() -> (tempfile::TempDir, u32) {
        let dir = tempfile::tempdir().expect("tempdir");
        let uid = std::fs::metadata(dir.path()).unwrap().uid();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        (dir, uid)
    }

    fn mkdir_mode(path: &Path, mode: u32) {
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn write_so(path: &Path, mode: u32) {
        std::fs::write(path, b"\x7fELFstub-library").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn trusted_regular_file_and_root_owned_soname_symlink_chain_succeed() {
        let (tmp, uid) = make_tree();
        let root = tmp.path();
        let usr = root.join("usr");
        let lib_dir = usr.join("lib");
        mkdir_mode(&usr, 0o755);
        mkdir_mode(&lib_dir, 0o755);

        let real = lib_dir.join("libonnxruntime.so.1.32.0");
        write_so(&real, 0o755);
        let soname = lib_dir.join("libonnxruntime.so.1");
        let base = lib_dir.join("libonnxruntime.so");
        symlink("libonnxruntime.so.1.32.0", &soname).unwrap();
        symlink("libonnxruntime.so.1", &base).unwrap();

        let direct = open_trusted_library_in(root, &real, uid).expect("direct regular file");
        assert!(direct.fd_path().starts_with("/proc/self/fd/"));

        let chained =
            open_trusted_library_in(root, &base, uid).expect("trusted soname symlink chain");
        assert!(chained.fd_path().starts_with("/proc/self/fd/"));

        // `/usr/lib64 -> lib` style directory symlink inside a strict parent.
        let lib64 = usr.join("lib64");
        symlink("lib", &lib64).unwrap();
        open_trusted_library_in(root, &lib64.join("libonnxruntime.so"), uid)
            .expect("trusted dir symlink");
    }

    #[test]
    fn nix_store_sticky_intermediate_ancestor_is_allowed_but_direct_parent_is_strict() {
        let (tmp, uid) = make_tree();
        let root = tmp.path();
        let nix = root.join("nix");
        let store = nix.join("store");
        let pkg = store.join("hash-onnxruntime");
        let lib = pkg.join("lib");
        mkdir_mode(&nix, 0o755);
        mkdir_mode(&store, 0o755);
        mkdir_mode(&pkg, 0o755);
        mkdir_mode(&lib, 0o755);

        let real = lib.join("libonnxruntime.so.1.32.0");
        write_so(&real, 0o555);
        let link = lib.join("libonnxruntime.so");
        symlink("libonnxruntime.so.1.32.0", &link).unwrap();
        // Lock down to realistic NixOS modes bottom-up: 0555 package dirs under
        // 1775 sticky /nix/store.
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o1775)).unwrap();

        open_trusted_library_in(root, &link, uid).expect("NixOS /nix/store chain must succeed");

        // A sticky 1775 directory as the DIRECT parent of the library must be rejected.
        let direct_in_store = store.join("direct.so");
        write_so(&direct_in_store, 0o644);
        let err = open_trusted_library_in(root, &direct_in_store, uid)
            .expect_err("sticky group-writable direct parent must be refused")
            .message();
        assert!(err.contains("group/world-writable"), "{err}");

        // Restore write bit so tempdir cleanup succeeds.
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn rejects_wrong_owner_writable_file_writable_parent_untrusted_symlink_and_special_files() {
        let (tmp, uid) = make_tree();
        let root = tmp.path();
        let dir = root.join("usr/local/share/irlume/onnxruntime");
        for anc in [
            root.join("usr"),
            root.join("usr/local"),
            root.join("usr/local/share"),
            root.join("usr/local/share/irlume"),
            dir.clone(),
        ] {
            mkdir_mode(&anc, 0o755);
        }
        let lib = dir.join("libonnxruntime.so");
        write_so(&lib, 0o644);
        open_trusted_library_in(root, &lib, uid).expect("clean source layout");

        // 1. Wrong expected owner (e.g. non-root file when expecting uid 0).
        let other_uid = uid.wrapping_add(1);
        let err = open_trusted_library_in(root, &lib, other_uid)
            .expect_err("non-root owner must be refused")
            .message();
        assert!(err.contains("owner uid"), "{err}");

        // 2. 0666 world-writable library file.
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o666)).unwrap();
        let err = open_trusted_library_in(root, &lib, uid)
            .expect_err("0666 file must be refused")
            .message();
        assert!(err.contains("group/world-writable"), "{err}");
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o644)).unwrap();

        // 3. 0775 group-writable parent directory.
        let local_share = root.join("usr/local/share");
        std::fs::set_permissions(&local_share, std::fs::Permissions::from_mode(0o775)).unwrap();
        let err = open_trusted_library_in(root, &lib, uid)
            .expect_err("0775 ancestor dir must be refused")
            .message();
        assert!(err.contains("group/world-writable"), "{err}");
        std::fs::set_permissions(&local_share, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 4. Symlink inside a 0775 direct parent pointing to a clean file.
        let writable_dir = root.join("writable");
        mkdir_mode(&writable_dir, 0o775);
        let bad_link = writable_dir.join("libonnxruntime.so");
        symlink(&lib, &bad_link).unwrap();
        let err = open_trusted_library_in(root, &bad_link, uid)
            .expect_err("symlink inside 0775 dir must be refused")
            .message();
        assert!(err.contains("group/world-writable"), "{err}");

        // 5. Symlink in a clean dir pointing to a 0666 file or escaping root.
        let evil_file = dir.join("evil.so");
        write_so(&evil_file, 0o666);
        let link_to_evil = dir.join("link_to_evil.so");
        symlink("evil.so", &link_to_evil).unwrap();
        let err = open_trusted_library_in(root, &link_to_evil, uid)
            .expect_err("symlink to 0666 file must be refused")
            .message();
        assert!(err.contains("group/world-writable"), "{err}");

        let escaping = dir.join("escape.so");
        symlink("/tmp/outside.so", &escaping).unwrap();
        let err = open_trusted_library_in(root, &escaping, uid)
            .expect_err("symlink escaping root must be refused")
            .message();
        assert!(err.contains("escapes trusted root"), "{err}");

        // 6. Symlink loop.
        let loop_a = dir.join("loop_a.so");
        let loop_b = dir.join("loop_b.so");
        symlink("loop_b.so", &loop_a).unwrap();
        symlink("loop_a.so", &loop_b).unwrap();
        let err = open_trusted_library_in(root, &loop_a, uid)
            .expect_err("symlink loop must be refused")
            .message();
        assert!(err.contains("too many symbolic link hops"), "{err}");

        // 7. FIFO (non-regular file, must not block).
        let fifo = dir.join("fifo.so");
        let fifo_c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo_c` is a NUL-terminated path inside this test's tempdir.
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o644) }, 0);
        let err = open_trusted_library_in(root, &fifo, uid)
            .expect_err("FIFO must be refused without blocking")
            .message();
        assert!(err.contains("not a regular file"), "{err}");

        // 8. Relative path.
        let err = open_trusted_library_in(root, Path::new("libonnxruntime.so"), uid)
            .expect_err("relative path must be refused")
            .message();
        assert!(err.contains("must be absolute"), "{err}");

        // 9. Empty regular file.
        let empty = dir.join("empty.so");
        std::fs::write(&empty, b"").unwrap();
        std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = open_trusted_library_in(root, &empty, uid)
            .expect_err("empty file must be refused")
            .message();
        assert!(err.contains("non-empty regular file"), "{err}");

        // 10. Trailing "/" or "/." on a regular file path must be rejected.
        let trailing_slash = PathBuf::from(format!("{}/", lib.display()));
        let err = open_trusted_library_in(root, &trailing_slash, uid)
            .expect_err("trailing slash path must be refused")
            .message();
        assert!(err.contains("names a directory"), "{err}");

        let trailing_dot = PathBuf::from(format!("{}/.", lib.display()));
        let err = open_trusted_library_in(root, &trailing_dot, uid)
            .expect_err("trailing /. path must be refused")
            .message();
        assert!(err.contains("names a directory"), "{err}");

        // 11. Symlinked root anchor must be refused (O_NOFOLLOW).
        let link_root_holder = tempfile::tempdir().unwrap();
        let link_root = link_root_holder.path().join("root-link");
        symlink(root, &link_root).unwrap();
        let via_link_root = link_root.join("usr/local/share/irlume/onnxruntime/libonnxruntime.so");
        let err = open_trusted_library_in(&link_root, &via_link_root, uid)
            .expect_err("symlinked root anchor must be refused")
            .message();
        assert!(err.contains("cannot open"), "{err}");
    }

    #[test]
    fn rejects_sticky_world_writable_and_setgid_group_writable_ancestors() {
        let (tmp, uid) = make_tree();
        let root = tmp.path();

        // 1777 sticky world-writable intermediate ancestor (e.g. /tmp/pkg/lib.so).
        let sticky_world = root.join("tmp_like");
        let sub_a = sticky_world.join("pkg");
        mkdir_mode(&sticky_world, 0o755);
        mkdir_mode(&sub_a, 0o755);
        let lib_a = sub_a.join("libonnxruntime.so");
        write_so(&lib_a, 0o644);
        std::fs::set_permissions(&sticky_world, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let err = open_trusted_library_in(root, &lib_a, uid)
            .expect_err("1777 sticky world-writable ancestor must be refused")
            .message();
        assert!(err.contains("group/world-writable"), "{err}");

        // 2775 setgid non-sticky group-writable intermediate ancestor (e.g. /usr/local).
        let setgid_group = root.join("local_like");
        let sub_b = setgid_group.join("pkg");
        mkdir_mode(&setgid_group, 0o755);
        mkdir_mode(&sub_b, 0o755);
        let lib_b = sub_b.join("libonnxruntime.so");
        write_so(&lib_b, 0o644);
        std::fs::set_permissions(&setgid_group, std::fs::Permissions::from_mode(0o2775)).unwrap();
        let err = open_trusted_library_in(root, &lib_b, uid)
            .expect_err("2775 setgid group-writable ancestor must be refused")
            .message();
        assert!(err.contains("group/world-writable"), "{err}");
    }

    #[test]
    fn single_uid_unprivileged_userns_uid_map_detection_fails_closed() {
        // Exact single-UID unprivileged userns (bwrap --unshare-user --uid 0).
        assert!(is_single_uid_unprivileged_userns_in_map(
            "         0       1001          1\n"
        ));
        assert!(is_single_uid_unprivileged_userns_in_map("0 1000 1"));

        // Must fail closed (false -> keep strict root trust enforcement) for
        // host root, root-mapped containers, multi-UID userns, nested non-zero
        // mappings, and any empty/malformed/overflowing map.
        for must_enforce in [
            "         0          0 4294967295\n", // host root
            "0 0 65536\n",                        // root-mapped container
            "0 0 1\n",                            // single-UID mapped to host root
            "0 100000 65536\n",                   // multi-UID userns container
            "0 1001 2\n",                         // len > 1
            "0 1001 1\n1 100000 65535\n",         // multi-line map
            "\n0 1001 1\n",                       // leading blank line
            "0 1001 1\n\n",                       // trailing blank line
            "1000 0 1\n",                         // nested non-root mapping
            "1000 1001 1\n",                      // inside != 0
            "",                                   // empty
            "   \n",                              // whitespace only
            "0 1001 0\n",                         // zero length
            "0 4294967296 1\n",                   // u32 overflow
            "0 +1001 1\n",                        // non-digit sign prefix
            "0 -1 1\n",                           // negative number
            "0 1001\n",                           // too few fields
            "0 1001 1 extra\n",                   // too many fields
            "not a uid map\n",                    // garbage
        ] {
            assert!(
                !is_single_uid_unprivileged_userns_in_map(must_enforce),
                "expected fail-closed false for uid_map {must_enforce:?}"
            );
        }
    }
}
