// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Symlink-safe component-by-component directory walks via `openat(O_NOFOLLOW)`.
//!
//! Ancestor directories are opened with `O_PATH | O_DIRECTORY | O_NOFOLLOW |
//! O_CLOEXEC` so hardened search-only (`0711`) parent trees traverse cleanly
//! without requiring directory read permission.

use std::ffi::{CString, OsStr};
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

/// How the final directory segment of [`open_dir_nofollow_from`] is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeafMode {
    /// Open the final directory with `O_PATH` (metadata and `*at` anchor only).
    Path,
    /// Open the final directory with `O_RDONLY` (readable directory descriptor).
    ReadOnly,
}

impl LeafMode {
    /// Return the exact access-mode flag (`O_PATH` or `O_RDONLY`), making
    /// creation flags such as `O_CREAT` or `O_TMPFILE` unrepresentable.
    pub(crate) const fn open_flag(self) -> libc::c_int {
        match self {
            Self::Path => libc::O_PATH,
            Self::ReadOnly => libc::O_RDONLY,
        }
    }
}

/// Action taken when a directory segment is missing (`ENOENT`) during a walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MissingDir {
    /// Return the `ENOENT` error.
    Fail,
    /// Create the missing directory via `mkdirat(..., mode)` and reopen with
    /// `O_NOFOLLOW`.
    Create(libc::mode_t),
}

/// Metadata context passed to the per-step validation callback of
/// [`open_dir_nofollow_from`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct WalkStep<'a> {
    /// Segment just opened, or `None` for the starting anchor directory.
    pub segment: Option<&'a OsStr>,
    /// True when this step is the final segment of the walk (or the anchor
    /// when `segments` is empty).
    pub is_leaf: bool,
    /// True when this segment was opened after `mkdirat` (only possible under
    /// [`MissingDir::Create`]).
    pub created: bool,
}

/// Validate that `segment` is a single non-empty path component containing no
/// `/`, NUL, `.`, or `..` traversal, and convert it into a `CString`.
fn validate_single_segment(segment: &OsStr) -> io::Result<CString> {
    let bytes = segment.as_bytes();
    if bytes.is_empty()
        || bytes == b"."
        || bytes == b".."
        || bytes.contains(&b'/')
        || bytes.contains(&0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid single path segment",
        ));
    }
    CString::new(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid single path segment"))
}

/// Retry an fd-returning `open` / `openat` syscall while it fails with `EINTR`.
///
/// # Safety
/// The closure must only return a non-negative file descriptor when it has
/// freshly opened an owned descriptor.
unsafe fn retry_eintr(mut f: impl FnMut() -> libc::c_int) -> io::Result<OwnedFd> {
    loop {
        let fd = f();
        if fd >= 0 {
            // SAFETY: caller guarantees any non-negative `fd` is a freshly
            // opened, owned file descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Open an anchor directory `anchor` with `mode | O_DIRECTORY | O_CLOEXEC`.
fn open_anchor_dir(anchor: &Path, mode: LeafMode) -> io::Result<File> {
    let c_anchor = CString::new(anchor.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory path contains NUL byte",
        )
    })?;
    let flags = mode.open_flag() | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: `c_anchor` is a valid NUL-terminated path, `O_CREAT` is never
    // set (`LeafMode::open_flag` yields only `O_PATH` or `O_RDONLY`), and
    // `libc::open` returns a freshly opened owned fd on non-negative result.
    let owned = unsafe { retry_eintr(|| libc::open(c_anchor.as_ptr(), flags)) }?;
    Ok(File::from(owned))
}

/// Open one child directory `segment` relative to `parent` using `openat` with
/// `mode | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`. Returns `(dir, created)`
/// where `created` is true if `mkdirat` ran for a missing entry.
pub(crate) fn open_child_dir_nofollow(
    parent: &File,
    segment: &OsStr,
    mode: LeafMode,
    missing: MissingDir,
) -> io::Result<(File, bool)> {
    let c_seg = validate_single_segment(segment)?;
    let flags = mode.open_flag() | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `parent` is a live open directory fd, `c_seg` is a validated
    // NUL-terminated single segment, `O_CREAT` is never set, and `libc::openat`
    // returns a freshly opened owned fd on non-negative result.
    let open_res =
        unsafe { retry_eintr(|| libc::openat(parent.as_raw_fd(), c_seg.as_ptr(), flags)) };
    match open_res {
        Ok(owned) => return Ok((File::from(owned), false)),
        Err(open_err) => {
            let MissingDir::Create(dir_mode) = missing else {
                return Err(open_err);
            };
            if open_err.kind() != io::ErrorKind::NotFound {
                return Err(open_err);
            }
            // SAFETY: `parent` is a live open directory fd and `c_seg` is a
            // validated NUL-terminated single path segment.
            let mk_rc = unsafe { libc::mkdirat(parent.as_raw_fd(), c_seg.as_ptr(), dir_mode) };
            if mk_rc != 0 {
                let mk_err = io::Error::last_os_error();
                if mk_err.kind() != io::ErrorKind::AlreadyExists {
                    return Err(mk_err);
                }
            }
        }
    }
    // SAFETY: `parent` is a live open directory fd, `c_seg` is a validated
    // NUL-terminated single segment, `O_CREAT` is never set, and `libc::openat`
    // returns a freshly opened owned fd on non-negative result.
    let created =
        unsafe { retry_eintr(|| libc::openat(parent.as_raw_fd(), c_seg.as_ptr(), flags)) }?;
    Ok((File::from(created), true))
}

/// Open a regular file `name` relative to a verified directory descriptor
/// `parent` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
pub(crate) fn open_child_file_nofollow(parent: &File, name: &OsStr) -> io::Result<File> {
    let c_name = validate_single_segment(name)?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `parent` is a live open directory fd, `c_name` is a validated
    // NUL-terminated single segment, `O_CREAT` is never set, and `libc::openat`
    // returns a freshly opened owned fd on non-negative result.
    let owned =
        unsafe { retry_eintr(|| libc::openat(parent.as_raw_fd(), c_name.as_ptr(), flags)) }?;
    Ok(File::from(owned))
}

/// Walk `segments` from `anchor` using `openat` with `O_DIRECTORY | O_NOFOLLOW
/// | O_CLOEXEC`, opening every ancestor with `O_PATH` (so search-only `0711`
/// parents traverse cleanly) and the final segment (or `anchor` when `segments`
/// is empty) with `leaf_mode`.
///
/// `validate` runs on `anchor` first (`WalkStep.segment == None`), then on
/// every traversed segment. `map_open_err` maps OS open/stat failures.
pub(crate) fn open_dir_nofollow_from<S, E>(
    anchor: &Path,
    segments: &[S],
    leaf_mode: LeafMode,
    missing: MissingDir,
    mut map_open_err: impl FnMut(Option<&OsStr>, io::Error) -> E,
    mut validate: impl FnMut(WalkStep<'_>, &Metadata) -> Result<(), E>,
) -> Result<File, E>
where
    S: AsRef<OsStr>,
{
    let anchor_mode = if segments.is_empty() {
        leaf_mode
    } else {
        LeafMode::Path
    };
    let mut cur = open_anchor_dir(anchor, anchor_mode).map_err(|e| map_open_err(None, e))?;
    let anchor_meta = cur.metadata().map_err(|e| map_open_err(None, e))?;
    validate(
        WalkStep {
            segment: None,
            is_leaf: segments.is_empty(),
            created: false,
        },
        &anchor_meta,
    )?;

    let last_idx = segments.len().saturating_sub(1);
    for (idx, seg) in segments.iter().enumerate() {
        let seg = seg.as_ref();
        let is_leaf = idx == last_idx;
        let step_mode = if is_leaf { leaf_mode } else { LeafMode::Path };
        let (next, created) = open_child_dir_nofollow(&cur, seg, step_mode, missing)
            .map_err(|e| map_open_err(Some(seg), e))?;
        let meta = next.metadata().map_err(|e| map_open_err(Some(seg), e))?;
        validate(
            WalkStep {
                segment: Some(seg),
                is_leaf,
                created,
            },
            &meta,
        )?;
        cur = next;
    }
    Ok(cur)
}

/// Convenience wrapper for [`open_dir_nofollow_from`] anchored at `/`.
pub(crate) fn open_dir_nofollow<S, E>(
    segments: &[S],
    leaf_mode: LeafMode,
    missing: MissingDir,
    map_open_err: impl FnMut(Option<&OsStr>, io::Error) -> E,
    validate: impl FnMut(WalkStep<'_>, &Metadata) -> Result<(), E>,
) -> Result<File, E>
where
    S: AsRef<OsStr>,
{
    open_dir_nofollow_from(
        Path::new("/"),
        segments,
        leaf_mode,
        missing,
        map_open_err,
        validate,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;

    struct RestorePerm(PathBuf);
    impl Drop for RestorePerm {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }

    fn effective_uid() -> libc::uid_t {
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        unsafe { libc::geteuid() }
    }

    #[test]
    fn search_only_0111_ancestor_succeeds_while_0111_leaf_fails_readonly() {
        let (base, _scratch) = crate::testenv::scratch("fs-walk-0111");
        let ancestor = base.join("anc");
        let leaf = ancestor.join("leaf");
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o111)).unwrap();
        let _restore_anc = RestorePerm(ancestor.clone());

        // Search-only ancestor must traverse cleanly to a readable leaf.
        let opened = open_dir_nofollow_from(
            &base,
            &["anc", "leaf"],
            LeafMode::ReadOnly,
            MissingDir::Fail,
            |_, e| e,
            |_, _| Ok(()),
        );
        assert!(
            opened.is_ok(),
            "0111 ancestor traversal must succeed via O_PATH: {opened:?}"
        );

        // When non-root (no CAP_DAC_OVERRIDE), a 0111 leaf must fail under LeafMode::ReadOnly
        // while succeeding under LeafMode::Path.
        if effective_uid() != 0 {
            std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o111)).unwrap();
            let _restore_leaf = RestorePerm(leaf.clone());

            let ro_err = open_dir_nofollow_from(
                &base,
                &["anc", "leaf"],
                LeafMode::ReadOnly,
                MissingDir::Fail,
                |_, e| e,
                |_, _| Ok(()),
            )
            .expect_err("0111 leaf must fail under LeafMode::ReadOnly for non-root");
            assert_eq!(ro_err.kind(), io::ErrorKind::PermissionDenied);

            let path_ok = open_dir_nofollow_from(
                &base,
                &["anc", "leaf"],
                LeafMode::Path,
                MissingDir::Fail,
                |_, e| e,
                |_, _| Ok(()),
            );
            assert!(
                path_ok.is_ok(),
                "0111 leaf must succeed under LeafMode::Path: {path_ok:?}"
            );
        }
    }

    #[test]
    fn intermediate_and_leaf_symlinks_are_rejected() {
        let (base, _scratch) = crate::testenv::scratch("fs-walk-symlinks");
        let real_parent = base.join("real_parent");
        let real_leaf = real_parent.join("leaf");
        std::fs::create_dir_all(&real_leaf).unwrap();
        std::os::unix::fs::symlink(&real_parent, base.join("link_parent")).unwrap();
        std::os::unix::fs::symlink(&real_leaf, real_parent.join("link_leaf")).unwrap();

        let inter_err = open_dir_nofollow_from(
            &base,
            &["link_parent", "leaf"],
            LeafMode::ReadOnly,
            MissingDir::Fail,
            |_, e| e,
            |_, _| Ok(()),
        )
        .expect_err("intermediate symlink must be rejected");
        assert!(
            matches!(inter_err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)),
            "unexpected intermediate symlink errno: {inter_err:?}"
        );

        let leaf_err = open_dir_nofollow_from(
            &base,
            &["real_parent", "link_leaf"],
            LeafMode::ReadOnly,
            MissingDir::Fail,
            |_, e| e,
            |_, _| Ok(()),
        )
        .expect_err("leaf symlink must be rejected");
        assert!(
            matches!(leaf_err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)),
            "unexpected leaf symlink errno: {leaf_err:?}"
        );
    }

    #[test]
    fn fifo_does_not_block_dir_or_file_open() {
        let (base, _scratch) = crate::testenv::scratch("fs-walk-fifo");
        let fifo = base.join("pipe");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path in our private scratch dir.
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", io::Error::last_os_error());

        let dir_err = open_dir_nofollow_from(
            &base,
            &["pipe"],
            LeafMode::ReadOnly,
            MissingDir::Fail,
            |_, e| e,
            |_, _| Ok(()),
        )
        .expect_err("FIFO must fail directory walk without blocking");
        assert_eq!(dir_err.raw_os_error(), Some(libc::ENOTDIR));

        let parent = open_anchor_dir(&base, LeafMode::Path).unwrap();
        // O_RDONLY | O_NONBLOCK on a writerless FIFO opens immediately without blocking.
        let fifo_fd = open_child_file_nofollow(&parent, OsStr::new("pipe"))
            .expect("open_child_file_nofollow must open FIFO non-blocking");
        assert!(!fifo_fd.metadata().unwrap().is_file());
    }

    #[test]
    fn invalid_segments_return_invalid_input() {
        let (base, _scratch) = crate::testenv::scratch("fs-walk-invalid-seg");
        let parent = open_anchor_dir(&base, LeafMode::Path).unwrap();
        let bad_segments: [&OsStr; 5] = [
            OsStr::new(""),
            OsStr::new("."),
            OsStr::new(".."),
            OsStr::new("a/b"),
            OsStr::from_bytes(b"bad\0seg"),
        ];
        for seg in bad_segments {
            let dir_err = open_child_dir_nofollow(&parent, seg, LeafMode::Path, MissingDir::Fail)
                .expect_err("invalid dir segment must fail");
            assert_eq!(
                dir_err.kind(),
                io::ErrorKind::InvalidInput,
                "dir seg={seg:?}"
            );
            let file_err =
                open_child_file_nofollow(&parent, seg).expect_err("invalid file segment must fail");
            assert_eq!(
                file_err.kind(),
                io::ErrorKind::InvalidInput,
                "file seg={seg:?}"
            );
        }
    }

    #[test]
    fn missing_dir_create_tracks_created_flag_and_refuses_preexisting_symlink() {
        let (base, _scratch) = crate::testenv::scratch("fs-walk-create");
        let parent = open_anchor_dir(&base, LeafMode::Path).unwrap();

        let (fresh, created_fresh) = open_child_dir_nofollow(
            &parent,
            OsStr::new("fresh"),
            LeafMode::ReadOnly,
            MissingDir::Create(0o700),
        )
        .expect("fresh create must succeed");
        assert!(created_fresh, "fresh dir must report created == true");
        assert!(fresh.metadata().unwrap().is_dir());

        let (_existing, created_existing) = open_child_dir_nofollow(
            &parent,
            OsStr::new("fresh"),
            LeafMode::ReadOnly,
            MissingDir::Create(0o700),
        )
        .expect("existing open must succeed");
        assert!(
            !created_existing,
            "existing dir must report created == false"
        );

        let target = base.join("target");
        std::fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, base.join("sym")).unwrap();
        let sym_err = open_child_dir_nofollow(
            &parent,
            OsStr::new("sym"),
            LeafMode::ReadOnly,
            MissingDir::Create(0o700),
        )
        .expect_err("pre-existing symlink must be refused under MissingDir::Create");
        assert!(
            matches!(sym_err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)),
            "unexpected symlink error: {sym_err:?}"
        );
    }

    #[test]
    fn empty_segments_with_readonly_returns_readable_dir_fd() {
        let (base, _scratch) = crate::testenv::scratch("fs-walk-empty-ro");
        std::fs::write(base.join("marker"), b"ok").unwrap();

        let ro_dir = open_dir_nofollow_from(
            &base,
            &[] as &[&str],
            LeafMode::ReadOnly,
            MissingDir::Fail,
            |_, e| e,
            |step, meta| {
                assert!(step.segment.is_none() && step.is_leaf && !step.created);
                assert!(meta.is_dir());
                Ok(())
            },
        )
        .expect("empty segments with LeafMode::ReadOnly must succeed");

        // SAFETY: `ro_dir` is a live owned file descriptor; `F_GETFL` takes no extra args.
        let ro_flags = unsafe { libc::fcntl(ro_dir.as_raw_fd(), libc::F_GETFL) };
        assert!(ro_flags >= 0);
        assert_eq!(
            ro_flags & libc::O_PATH,
            0,
            "LeafMode::ReadOnly with empty segments must not return an O_PATH fd"
        );
        let entries: Vec<_> = std::fs::read_dir(format!("/proc/self/fd/{}", ro_dir.as_raw_fd()))
            .expect("readable dir fd must support read_dir")
            .collect();
        assert_eq!(entries.len(), 1);

        let path_dir = open_dir_nofollow_from(
            &base,
            &[] as &[&str],
            LeafMode::Path,
            MissingDir::Fail,
            |_, e| e,
            |_, _| Ok(()),
        )
        .expect("empty segments with LeafMode::Path must succeed");
        // SAFETY: `path_dir` is a live owned file descriptor; `F_GETFL` takes no extra args.
        let path_flags = unsafe { libc::fcntl(path_dir.as_raw_fd(), libc::F_GETFL) };
        assert!(path_flags >= 0);
        assert_ne!(
            path_flags & libc::O_PATH,
            0,
            "LeafMode::Path with empty segments must return an O_PATH fd"
        );
    }
}
