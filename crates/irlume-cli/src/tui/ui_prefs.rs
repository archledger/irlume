// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Per-user TUI display preferences (`$XDG_CONFIG_HOME/irlume/tui.toml`).
//!
//! Strictly visual UI preferences (`mode`, `checklist_dismissed`, and
//! `high_contrast`). Never read by `irlumed`, never holds security policy,
//! credentials, or biometric data, and fails open to Simple Mode defaults when
//! missing, oversized, non-regular, or malformed.

use std::io::{Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum file size accepted for `tui.toml` (prevents unbounded reads).
const MAX_PREFS_BYTES: u64 = 4096;
/// Safe lower bound for persisted wide master-detail split ratio percentage.
pub(super) const SPLIT_RATIO_MIN_PCT: u8 = 35;
/// Safe upper bound for persisted wide master-detail split ratio percentage.
pub(super) const SPLIT_RATIO_MAX_PCT: u8 = 70;

/// Persisted display preferences for `irlume tui`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct UiPrefs {
    /// `false` = Simple Mode (4 calm destinations), `true` = Advanced Mode (8-page cockpit).
    pub(super) advanced: bool,
    /// User dismissed the Overview Day-1 guided setup checklist.
    pub(super) checklist_dismissed: bool,
    /// Force bold/underline high-contrast rendering without hue (ADR-0030 §6).
    pub(super) high_contrast: bool,
    /// Persisted wide master-detail left pane width percentage (`35..=70`).
    pub(super) split_ratio_pct: Option<u8>,
}

/// Resolve the user's UI preference file path, or `None` when disabled or
/// running with elevated root privileges over another user's environment.
pub(super) fn resolve_path() -> Option<PathBuf> {
    // SAFETY: `libc::geteuid` is an infallible read-only syscall with no preconditions.
    let euid = unsafe { libc::geteuid() };
    resolve_path_for_euid(euid)
}

/// True only for clean absolute paths (leading `/`, at least one normal
/// component, and no `..` parent traversals or Windows-style prefixes).
fn is_clean_absolute_path(path: &Path) -> bool {
    let mut is_abs = false;
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => is_abs = true,
            Component::CurDir => {}
            Component::Normal(_) => has_normal = true,
            Component::ParentDir | Component::Prefix(_) => return false,
        }
    }
    is_abs && has_normal
}

/// Return `true` only when `target` is literally `<dir>/<leaf>` or
/// `/<dir>/<leaf>`.
///
/// Compares the two components separately so `.rodata` never contains an
/// unterminated `/var/home` literal that LLVM string placement can abut
/// against a `/`-prefixed string (forming `/home/` and tripping the release
/// ELF builder-path scanner).
fn matches_ostree_two_part_target(target: &[u8], dir: &[u8], leaf: &[u8]) -> bool {
    debug_assert!(!dir.is_empty() && !leaf.is_empty());
    let rel = target.strip_prefix(b"/").unwrap_or(target);
    let mut parts = rel.split(|&b| b == b'/');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), None) if a == dir && b == leaf
    )
}

/// Return `true` only when `root.join(alias)` is a symlink owned by
/// `expected_link_uid` whose literal link target matches `<target_dir>/<target_leaf>`
/// or `/<target_dir>/<target_leaf>` (never calling `canonicalize`).
fn is_verified_ostree_alias_link(
    root: &Path,
    alias: &str,
    target_dir: &str,
    target_leaf: &str,
    expected_link_uid: libc::uid_t,
) -> bool {
    let link_path = root.join(alias);
    let Ok(meta) = std::fs::symlink_metadata(&link_path) else {
        return false;
    };
    if !meta.file_type().is_symlink() || meta.uid() != expected_link_uid {
        return false;
    }
    let Ok(target) = std::fs::read_link(&link_path) else {
        return false;
    };
    matches_ostree_two_part_target(
        target.as_os_str().as_bytes(),
        target_dir.as_bytes(),
        target_leaf.as_bytes(),
    )
}

/// Rewrite canonical OSTree top-level home symlinks (`/home` -> `var/home` or
/// `/var/home`, and `/root` -> `var/roothome` or `/var/roothome`) when the
/// symlink under `root` is owned by `expected_link_uid` and points literally
/// to the canonical OSTree target. Never follows any other symlink and never
/// calls `canonicalize`.
fn resolve_ostree_home_alias_in(
    root: &Path,
    path: &Path,
    expected_link_uid: libc::uid_t,
) -> PathBuf {
    if !is_clean_absolute_path(path) {
        return path.to_path_buf();
    }
    let mut comps = path.components();
    if comps.next() != Some(Component::RootDir) {
        return path.to_path_buf();
    }
    let Some(Component::Normal(first)) = comps.next() else {
        return path.to_path_buf();
    };
    let target_leaf = if first == std::ffi::OsStr::new("home")
        && is_verified_ostree_alias_link(root, "home", "var", "home", expected_link_uid)
    {
        "home"
    } else if first == std::ffi::OsStr::new("root")
        && is_verified_ostree_alias_link(root, "root", "var", "roothome", expected_link_uid)
    {
        "roothome"
    } else {
        return path.to_path_buf();
    };
    let mut out = PathBuf::from("/");
    out.push("var");
    out.push(target_leaf);
    for rest in comps {
        out.push(rest.as_os_str());
    }
    out
}

fn resolve_ostree_home_alias(path: &Path) -> PathBuf {
    resolve_ostree_home_alias_in(Path::new("/"), path, 0)
}

fn resolve_path_for_euid(euid: libc::uid_t) -> Option<PathBuf> {
    resolve_path_for_euid_in(Path::new("/"), euid, 0)
}

fn resolve_path_for_euid_in(
    root: &Path,
    euid: libc::uid_t,
    expected_link_uid: libc::uid_t,
) -> Option<PathBuf> {
    if euid == 0 {
        // When running as root, never honor caller-supplied `IRLUME_TUI_CONFIG`
        // or arbitrary `XDG_CONFIG_HOME`/`HOME` values (e.g. `su` without `-`,
        // `cd /etc && IRLUME_TUI_CONFIG=hosts su`, or `sudo`), matching
        // `launch.rs`'s fail-closed root runtime policy.
        if running_elevated_for_other_user(0, None)
            || std::env::var_os("IRLUME_TUI_CONFIG").is_some()
            || std::env::var_os("XDG_CONFIG_HOME").is_some_and(|v| !v.is_empty())
        {
            return None;
        }
        return match std::env::var_os("HOME").as_deref() {
            Some(home) if home == std::ffi::OsStr::new("/root") => {
                Some(PathBuf::from("/root/.config/irlume/tui.toml"))
            }
            Some(home)
                if home == std::ffi::OsStr::new("/var/roothome")
                    && is_verified_ostree_alias_link(
                        root,
                        "root",
                        "var",
                        "roothome",
                        expected_link_uid,
                    ) =>
            {
                Some(PathBuf::from("/var/roothome/.config/irlume/tui.toml"))
            }
            _ => None,
        };
    }
    if let Some(explicit) = std::env::var_os("IRLUME_TUI_CONFIG") {
        if explicit.is_empty() {
            return None;
        }
        let target = PathBuf::from(explicit);
        if !is_clean_absolute_path(&target) {
            return None;
        }
        return Some(target);
    }
    let target = if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            PathBuf::from(xdg).join("irlume").join("tui.toml")
        } else {
            let home = PathBuf::from(std::env::var_os("HOME")?);
            if home.as_os_str().is_empty() {
                return None;
            }
            home.join(".config").join("irlume").join("tui.toml")
        }
    } else {
        let home = PathBuf::from(std::env::var_os("HOME")?);
        if home.as_os_str().is_empty() {
            return None;
        }
        home.join(".config").join("irlume").join("tui.toml")
    };
    if !is_clean_absolute_path(&target) {
        return None;
    }
    Some(target)
}

fn has_non_root_existing_ancestor(path: &Path) -> bool {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return true;
    }
    let mut cur = Some(path);
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        if let Ok(meta) = std::fs::symlink_metadata(dir) {
            if meta.uid() != 0 {
                return true;
            }
        }
        cur = dir.parent();
    }
    false
}

fn running_elevated_for_other_user(euid: libc::uid_t, base_dir: Option<&Path>) -> bool {
    if euid != 0 {
        return false;
    }
    if ["SUDO_USER", "DOAS_USER", "PKEXEC_UID"]
        .iter()
        .any(|var| std::env::var_os(var).is_some_and(|v| !v.is_empty()))
    {
        return true;
    }
    // Catch `su` (without `-`) or custom privilege wrappers where euid is 0
    // while `$XDG_CONFIG_HOME` / `$HOME` belongs to a non-root account.
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() && has_non_root_existing_ancestor(Path::new(&xdg)) {
            return true;
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() && has_non_root_existing_ancestor(Path::new(&home)) {
            return true;
        }
    }
    if let Some(dir) = base_dir {
        if has_non_root_existing_ancestor(dir) {
            return true;
        }
    }
    false
}

/// Load preferences from `path` via an `openat`/`O_NOFOLLOW` verified ancestor
/// walk; missing, relative, symlinked, foreign-owned, non-regular, oversized,
/// unreadable, or malformed inputs fail open to `UiPrefs::default()` (Simple Mode).
pub(super) fn load(path: &Path) -> UiPrefs {
    // SAFETY: `libc::geteuid` is an infallible read-only syscall with no preconditions.
    let euid = unsafe { libc::geteuid() };
    load_for_euid(path, euid)
}

fn load_for_euid(path: &Path, euid: libc::uid_t) -> UiPrefs {
    let Some(parent_path) = path.parent() else {
        return UiPrefs::default();
    };
    let Ok(parent_fd) = open_verified_parent(parent_path, euid) else {
        return UiPrefs::default();
    };
    load_from_parent_fd(&parent_fd, path, euid)
}

#[cfg(test)]
fn load_for_euid_in(
    root: &Path,
    path: &Path,
    euid: libc::uid_t,
    expected_link_uid: libc::uid_t,
) -> UiPrefs {
    let Some(parent_path) = path.parent() else {
        return UiPrefs::default();
    };
    let Ok(parent_fd) = walk_verified_parent_in(root, parent_path, euid, expected_link_uid, false)
    else {
        return UiPrefs::default();
    };
    load_from_parent_fd(&parent_fd, path, euid)
}

fn load_from_parent_fd(parent_fd: &std::fs::File, path: &Path, euid: libc::uid_t) -> UiPrefs {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    let Some(file_name) = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
    else {
        return UiPrefs::default();
    };
    let Ok(c_target) = CString::new(file_name) else {
        return UiPrefs::default();
    };
    // SAFETY: `parent_fd` is a live verified directory fd and `c_target` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            c_target.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return UiPrefs::default();
    }
    // SAFETY: `openat` returned a newly opened, owned descriptor.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let Ok(meta) = file.metadata() else {
        return UiPrefs::default();
    };
    if !meta.is_file() || meta.uid() != euid || meta.len() > MAX_PREFS_BYTES {
        return UiPrefs::default();
    }
    let mut raw = Vec::new();
    if file
        .take(MAX_PREFS_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .is_err()
    {
        return UiPrefs::default();
    }
    if raw.len() > MAX_PREFS_BYTES as usize {
        return UiPrefs::default();
    }
    let Ok(text) = String::from_utf8(raw) else {
        return UiPrefs::default();
    };
    parse(&text)
}

/// Parse the `key = value` TOML subset used by `tui.toml`.
pub(super) fn parse(raw: &str) -> UiPrefs {
    let mut prefs = UiPrefs::default();
    for line in raw.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let Some((key, val)) = stripped.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "mode" => {
                let unquoted = val
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                    .unwrap_or("")
                    .trim();
                if unquoted.eq_ignore_ascii_case("advanced") {
                    prefs.advanced = true;
                } else if unquoted.eq_ignore_ascii_case("simple") {
                    prefs.advanced = false;
                }
            }
            "checklist_dismissed" => {
                if val.eq_ignore_ascii_case("true") {
                    prefs.checklist_dismissed = true;
                } else if val.eq_ignore_ascii_case("false") {
                    prefs.checklist_dismissed = false;
                }
            }
            "high_contrast" => {
                if val.eq_ignore_ascii_case("true") {
                    prefs.high_contrast = true;
                } else if val.eq_ignore_ascii_case("false") {
                    prefs.high_contrast = false;
                }
            }
            "split_ratio_pct" => {
                if let Ok(pct) = val.parse::<u8>() {
                    prefs.split_ratio_pct =
                        Some(pct.clamp(SPLIT_RATIO_MIN_PCT, SPLIT_RATIO_MAX_PCT));
                }
            }
            _ => {}
        }
    }
    prefs
}

/// Serialize `prefs` into valid TOML.
pub(super) fn format(prefs: UiPrefs) -> String {
    let mode = if prefs.advanced { "advanced" } else { "simple" };
    let mut out = format!(
        "# irlume TUI display preferences (UI only; never read by irlumed).\n\
         mode = \"{mode}\"\n\
         checklist_dismissed = {}\n\
         high_contrast = {}\n",
        prefs.checklist_dismissed, prefs.high_contrast
    );
    if let Some(pct) = prefs.split_ratio_pct {
        let clamped = pct.clamp(SPLIT_RATIO_MIN_PCT, SPLIT_RATIO_MAX_PCT);
        out.push_str(&format!("split_ratio_pct = {clamped}\n"));
    }
    out
}

/// Verify an existing directory ancestor opened with `O_DIRECTORY | O_NOFOLLOW`.
/// For root (`euid == 0`), every existing ancestor must be owned by root and
/// must not be group- or world-writable. For non-root users, every existing
/// ancestor must be owned by either `euid` or root, and world-writable
/// directories without the sticky bit are rejected regardless of owner.
fn verify_ancestor_dir_meta(
    meta: &std::fs::Metadata,
    euid: libc::uid_t,
) -> std::io::Result<libc::uid_t> {
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "UI preferences ancestor is not a directory",
        ));
    }
    let uid = meta.uid();
    let mode = meta.mode();
    if euid == 0 {
        if uid != 0 || (mode & 0o022) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "UI preferences ancestor fails root ownership or mode check",
            ));
        }
    } else {
        if uid != euid && uid != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "UI preferences ancestor is owned by another user",
            ));
        }
        if (mode & 0o002) != 0 && (mode & 0o1000) == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "UI preferences ancestor is world-writable without sticky bit",
            ));
        }
    }
    Ok(uid)
}

/// Walk `parent` component-by-component with `openat(..., O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
/// (so search-only `0711` ancestors such as hardened `/home` traverse without
/// requiring read permission), verifying owner UID and mode on every existing
/// component, optionally creating missing leaf directories (`mkdirat(..., 0o700)`),
/// and returning an open fd to the verified parent directory owned by `euid`
/// and not world-writable (or group-writable when `euid == 0`).
///
/// Canonical OSTree top-level symlinks (`/home` -> `var/home`, `/root` ->
/// `var/roothome`) are rewritten before walking so every traversed component
/// still opens strictly with `O_NOFOLLOW`.
fn walk_verified_parent(
    parent: &Path,
    euid: libc::uid_t,
    create_missing: bool,
) -> std::io::Result<std::fs::File> {
    let resolved = resolve_ostree_home_alias(parent);
    walk_verified_parent_from(Path::new("/"), &resolved, euid, create_missing)
}

#[cfg(test)]
fn walk_verified_parent_in(
    root: &Path,
    parent: &Path,
    euid: libc::uid_t,
    expected_link_uid: libc::uid_t,
    create_missing: bool,
) -> std::io::Result<std::fs::File> {
    let resolved = resolve_ostree_home_alias_in(root, parent, expected_link_uid);
    walk_verified_parent_from(root, &resolved, euid, create_missing)
}

fn walk_verified_parent_from(
    root: &Path,
    parent: &Path,
    euid: libc::uid_t,
    create_missing: bool,
) -> std::io::Result<std::fs::File> {
    let mut normal_segments: Vec<&std::ffi::OsStr> = Vec::new();
    let mut is_absolute = false;
    for comp in parent.components() {
        match comp {
            Component::RootDir => is_absolute = true,
            Component::CurDir => {}
            Component::Normal(seg) => normal_segments.push(seg),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "UI preferences path must not contain parent-dir traversals",
                ));
            }
        }
    }
    if !is_absolute {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "UI preferences path must be absolute",
        ));
    }

    let missing = if create_missing {
        crate::fs_walk::MissingDir::Create(0o700)
    } else {
        crate::fs_walk::MissingDir::Fail
    };
    let mut cur_uid: libc::uid_t = 0;
    let cur = crate::fs_walk::open_dir_nofollow_from(
        root,
        &normal_segments,
        crate::fs_walk::LeafMode::Path,
        missing,
        |_, err| err,
        |step, meta| {
            let next_uid = verify_ancestor_dir_meta(meta, euid)?;
            if step.segment.is_some() {
                if step.created {
                    if next_uid != euid {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "created UI preferences directory is not owned by caller",
                        ));
                    }
                } else if cur_uid == euid && next_uid != euid {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "UI preferences child directory has unexpected owner",
                    ));
                }
            }
            cur_uid = next_uid;
            Ok(())
        },
    )?;

    let final_meta = cur.metadata()?;
    let forbidden_bits = if euid == 0 { 0o022 } else { 0o002 };
    if !final_meta.is_dir() || final_meta.uid() != euid || (final_meta.mode() & forbidden_bits) != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "UI preferences parent directory fails ownership or mode check",
        ));
    }
    Ok(cur)
}

fn open_verified_parent(parent: &Path, euid: libc::uid_t) -> std::io::Result<std::fs::File> {
    walk_verified_parent(parent, euid, false)
}

fn open_or_create_verified_parent(
    parent: &Path,
    euid: libc::uid_t,
) -> std::io::Result<std::fs::File> {
    walk_verified_parent(parent, euid, true)
}

/// Atomically persist `prefs` to `path` via an `openat`/`O_NOFOLLOW` ancestor
/// walk, an exclusively created (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0o600`)
/// sibling temp file, and `renameat`, cleaning up the temp file on failure.
pub(super) fn save(path: &Path, prefs: UiPrefs) -> std::io::Result<()> {
    // SAFETY: `libc::geteuid` is an infallible read-only syscall with no preconditions.
    let euid = unsafe { libc::geteuid() };
    save_for_euid(path, prefs, euid)
}

fn save_for_euid(path: &Path, prefs: UiPrefs, euid: libc::uid_t) -> std::io::Result<()> {
    let parent_path = path.parent().unwrap_or_else(|| Path::new(""));
    let parent_fd = open_or_create_verified_parent(parent_path, euid)?;
    save_to_parent_fd(&parent_fd, path, prefs)
}

#[cfg(test)]
fn save_for_euid_in(
    root: &Path,
    path: &Path,
    prefs: UiPrefs,
    euid: libc::uid_t,
    expected_link_uid: libc::uid_t,
) -> std::io::Result<()> {
    let parent_path = path.parent().unwrap_or_else(|| Path::new(""));
    let parent_fd = walk_verified_parent_in(root, parent_path, euid, expected_link_uid, true)?;
    save_to_parent_fd(&parent_fd, path, prefs)
}

fn save_to_parent_fd(
    parent_fd: &std::fs::File,
    path: &Path,
    prefs: UiPrefs,
) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    let Some(file_name) = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
    else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "UI preferences path must name a file",
        ));
    };
    let c_target = CString::new(file_name).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "UI preferences filename contains NUL byte",
        )
    })?;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let payload = format(prefs);
    let mut created = None;
    for _ in 0..16 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{file_name}.tmp.{pid}.{seq}");
        let c_tmp = CString::new(tmp_name).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid temporary UI preferences filename",
            )
        })?;
        // SAFETY: `parent_fd` is a live verified directory fd, `c_tmp` is NUL-terminated,
        // and mode `0o600` is supplied for `O_CREAT`.
        let fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd >= 0 {
            // SAFETY: `openat` returned a newly opened, owned descriptor.
            let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
            created = Some((c_tmp, file));
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            continue;
        }
        return Err(err);
    }
    let (c_tmp, mut file) = created.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate unique temp file for UI preferences",
        )
    })?;
    if let Err(err) = file.write_all(payload.as_bytes()) {
        drop(file);
        // SAFETY: `parent_fd` is a live directory fd and `c_tmp` is NUL-terminated.
        unsafe {
            libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
        return Err(err);
    }
    drop(file);
    // SAFETY: `parent_fd` is a live verified directory fd and both names are NUL-terminated.
    let rc = unsafe {
        libc::renameat(
            parent_fd.as_raw_fd(),
            c_tmp.as_ptr(),
            parent_fd.as_raw_fd(),
            c_target.as_ptr(),
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: `parent_fd` is a live directory fd and `c_tmp` is NUL-terminated.
        unsafe {
            libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_path_ignores_explicit_config_when_elevated_for_other_user() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let vars = [
            "IRLUME_TUI_CONFIG",
            "SUDO_USER",
            "DOAS_USER",
            "PKEXEC_UID",
            "HOME",
            "XDG_CONFIG_HOME",
        ];
        let saved: Vec<(&str, Option<std::ffi::OsString>)> = vars
            .iter()
            .map(|&name| (name, std::env::var_os(name)))
            .collect();
        for &name in &vars {
            std::env::remove_var(name);
        }

        let dir = std::env::temp_dir().join(format!(
            "irlume-ui-prefs-elev-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("custom.toml");

        // 1. SUDO_USER + IRLUME_TUI_CONFIG as root must return None.
        std::env::set_var("IRLUME_TUI_CONFIG", &cfg);
        std::env::set_var("SUDO_USER", "alice");
        assert_eq!(
            resolve_path_for_euid(0),
            None,
            "elevated root with SUDO_USER must ignore IRLUME_TUI_CONFIG"
        );
        std::env::remove_var("SUDO_USER");

        // 2. Non-root HOME (`su` without `-`) + IRLUME_TUI_CONFIG as root must return None.
        // SAFETY: geteuid is infallible and read-only.
        let current_uid = unsafe { libc::geteuid() };
        if current_uid != 0 {
            std::env::set_var("HOME", &dir);
            assert_eq!(
                resolve_path_for_euid(0),
                None,
                "root inheriting non-root HOME must ignore IRLUME_TUI_CONFIG"
            );
            std::env::remove_var("HOME");
        }

        // Even with root HOME, IRLUME_TUI_CONFIG must NEVER be honored as root
        // (blocks `su` without `-` targeting `/etc/hosts` or relative `hosts`).
        std::env::set_var("HOME", "/root");
        std::env::set_var("IRLUME_TUI_CONFIG", &cfg);
        assert_eq!(
            resolve_path_for_euid(0),
            None,
            "root with IRLUME_TUI_CONFIG must return None"
        );
        std::env::set_var("IRLUME_TUI_CONFIG", "/etc/hosts");
        assert_eq!(
            resolve_path_for_euid(0),
            None,
            "root with IRLUME_TUI_CONFIG=/etc/hosts must return None"
        );
        std::env::set_var("IRLUME_TUI_CONFIG", "hosts");
        assert_eq!(
            resolve_path_for_euid(0),
            None,
            "root with relative IRLUME_TUI_CONFIG=hosts must return None"
        );
        std::env::remove_var("IRLUME_TUI_CONFIG");
        std::env::set_var("XDG_CONFIG_HOME", "/etc");
        assert_eq!(
            resolve_path_for_euid(0),
            None,
            "root with arbitrary XDG_CONFIG_HOME must return None"
        );
        std::env::remove_var("XDG_CONFIG_HOME");
        assert_eq!(
            resolve_path_for_euid(0),
            Some(PathBuf::from("/root/.config/irlume/tui.toml")),
            "clean root login shell uses only /root/.config/irlume/tui.toml"
        );
        std::env::set_var("HOME", "/tmp");
        assert_eq!(
            resolve_path_for_euid(0),
            None,
            "root with non-/root HOME must return None"
        );
        std::env::set_var("IRLUME_TUI_CONFIG", &cfg);

        // 3. Ordinary non-root user honours clean absolute IRLUME_TUI_CONFIG,
        //    but rejects relative or parent-traversing paths (tested with an
        //    explicit non-root UID so `cargo test` as root also passes cleanly).
        let non_root_uid: libc::uid_t = if current_uid != 0 { current_uid } else { 1000 };
        assert_eq!(resolve_path_for_euid(non_root_uid), Some(cfg.clone()));
        std::env::set_var("IRLUME_TUI_CONFIG", "relative/tui.toml");
        assert_eq!(resolve_path_for_euid(non_root_uid), None);
        std::env::set_var("IRLUME_TUI_CONFIG", "/tmp/../etc/tui.toml");
        assert_eq!(resolve_path_for_euid(non_root_uid), None);
        assert!(has_non_root_existing_ancestor(Path::new("relative")));
        assert!(has_non_root_existing_ancestor(Path::new("")));

        for (name, val) in saved {
            match val {
                Some(v) => std::env::set_var(name, v),
                None => std::env::remove_var(name),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_rejects_symlink_ancestors_and_foreign_owners_without_creating_leaves() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        // SAFETY: geteuid is infallible and read-only.
        let current_uid = unsafe { libc::geteuid() };
        let unique = format!(
            "irlume-ui-prefs-walk-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        );

        // Keep all test fixtures strictly inside `std::env::temp_dir()` (never
        // touching real system paths like `/run`).
        let dir = std::env::temp_dir().join(&unique);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Explicit world-writable ancestor (`0o777`, overriding process umask) must
        // ALWAYS be refused for root (`euid == 0`) without creating any leaf dir,
        // even on a root test runner whose `TMPDIR` is `0700`.
        let ww_root = dir.join("root-ww-ancestor");
        std::fs::create_dir(&ww_root).unwrap();
        std::fs::set_permissions(&ww_root, std::fs::Permissions::from_mode(0o777)).unwrap();
        let under_ww_root = ww_root.join("root-must-not-create").join("tui.toml");
        let ww_root_res = save_for_euid(&under_ww_root, UiPrefs::default(), 0);
        let ww_root_created = ww_root.join("root-must-not-create").exists();
        let _ = std::fs::set_permissions(&ww_root, std::fs::Permissions::from_mode(0o700));
        assert!(
            ww_root_res.is_err(),
            "root save must refuse world-writable ancestor"
        );
        assert!(
            !ww_root_created,
            "root save must not create leaf under world-writable ancestor"
        );

        let dir_is_writable_by_euid = open_verified_parent(&dir, current_uid).is_ok();

        let target_dir = dir.join("real");
        std::fs::create_dir(&target_dir).unwrap();
        let link_dir = dir.join("link");
        symlink(&target_dir, &link_dir).unwrap();

        // 1. Symlinked ancestor must fail on both save AND load without creating nested leaf dirs.
        let via_link = link_dir.join("nested").join("tui.toml");
        assert!(
            save(&via_link, UiPrefs::default()).is_err(),
            "save must refuse symlink ancestor"
        );
        assert!(
            !target_dir.join("nested").exists(),
            "save must not create leaf dir through symlink ancestor"
        );

        // 2. Relative paths and parent traversal `..` must be rejected.
        assert!(
            save(Path::new("relative/tui.toml"), UiPrefs::default()).is_err(),
            "save must refuse relative path"
        );
        let traversal = dir.join("sub").join("..").join("tui.toml");
        assert!(
            save(&traversal, UiPrefs::default()).is_err(),
            "save must refuse parent-dir traversal"
        );

        // 3. World-writable non-sticky directory (even caller-owned) must be rejected on save and load.
        let ww_dir = dir.join("world-writable");
        std::fs::create_dir(&ww_dir).unwrap();
        std::fs::set_permissions(&ww_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let ww_cfg = ww_dir.join("tui.toml");
        assert!(
            save(&ww_cfg, UiPrefs::default()).is_err(),
            "save must refuse world-writable parent dir"
        );
        std::fs::write(&ww_cfg, "mode = \"advanced\"\n").unwrap();
        assert_eq!(
            load(&ww_cfg),
            UiPrefs::default(),
            "load must fail open for file in world-writable parent dir"
        );
        std::fs::set_permissions(&ww_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        if dir_is_writable_by_euid {
            let real_cfg = target_dir.join("tui.toml");
            save(
                &real_cfg,
                UiPrefs {
                    advanced: true,
                    ..UiPrefs::default()
                },
            )
            .expect("real save");
            assert_eq!(
                load(&link_dir.join("tui.toml")),
                UiPrefs::default(),
                "load must fail open through symlinked parent dir"
            );
            if current_uid != 0 {
                assert_eq!(
                    load_for_euid(&real_cfg, 0),
                    UiPrefs::default(),
                    "simulated root load must fail open on non-root file"
                );
            }

            // 4. Search-only (`0o111`, no read bit) ancestor must traverse cleanly via `O_PATH`
            //    for both save and load (supports hardened `0711` `/home` directories).
            let search_only = dir.join("search-only-home");
            let leaf_dir = search_only.join("alice").join("irlume");
            std::fs::create_dir_all(&leaf_dir).unwrap();
            std::fs::set_permissions(&search_only, std::fs::Permissions::from_mode(0o111)).unwrap();
            let search_cfg = leaf_dir.join("tui.toml");
            let search_prefs = UiPrefs {
                advanced: true,
                checklist_dismissed: false,
                high_contrast: true,
                split_ratio_pct: Some(45),
            };
            let save_res = save(&search_cfg, search_prefs);
            let loaded_res = load(&search_cfg);
            // Restore readable mode before asserting so cleanup always removes the tree.
            let _ = std::fs::set_permissions(&search_only, std::fs::Permissions::from_mode(0o700));
            save_res.expect("save must traverse search-only (0111) ancestor via O_PATH");
            assert_eq!(
                loaded_res, search_prefs,
                "load must traverse search-only (0111) ancestor via O_PATH"
            );

            // 5. Clean nested leaf creation succeeds with 0o600 file and 0o700 dir.
            let clean = dir.join("deep").join("irlume").join("tui.toml");
            let prefs = UiPrefs {
                advanced: true,
                checklist_dismissed: true,
                high_contrast: false,
                split_ratio_pct: Some(50),
            };
            save(&clean, prefs).expect("clean nested save succeeds");
            assert_eq!(load(&clean), prefs);
        } else {
            // Under UID 0 with a world-writable `temp_dir()` (e.g. 1777 `/tmp`),
            // verify root cleanly refuses saving under that ancestor.
            let refused = target_dir.join("tui.toml");
            assert!(
                save(&refused, UiPrefs::default()).is_err(),
                "root save must refuse unsafe temp_dir ancestor"
            );
            assert!(!refused.exists());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ostree_home_and_roothome_aliases_rewrite_safely_and_roundtrip() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        // SAFETY: `libc::geteuid` is infallible and read-only.
        let current_uid = unsafe { libc::geteuid() };
        let wrong_uid = current_uid.wrapping_add(1);
        let dir = std::env::temp_dir().join(format!(
            "irlume-ui-prefs-ostree-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let fake_root = dir.join("root");
        std::fs::create_dir_all(fake_root.join("var/home/alice")).unwrap();
        std::fs::create_dir_all(fake_root.join("var/roothome")).unwrap();
        std::fs::set_permissions(&fake_root, std::fs::Permissions::from_mode(0o700)).unwrap();

        // 1. `/home -> var/home` and `/home -> /var/home` rewrite cleanly.
        symlink("var/home", fake_root.join("home")).unwrap();
        assert_eq!(
            resolve_ostree_home_alias_in(
                &fake_root,
                Path::new("/home/alice/.config/irlume"),
                current_uid,
            ),
            PathBuf::from("/var/home/alice/.config/irlume")
        );
        assert_eq!(
            resolve_ostree_home_alias_in(&fake_root, Path::new("/home"), current_uid),
            PathBuf::from("/var/home")
        );
        // Wrong UID symlink is NOT rewritten.
        assert_eq!(
            resolve_ostree_home_alias_in(
                &fake_root,
                Path::new("/home/alice/.config/irlume"),
                wrong_uid,
            ),
            PathBuf::from("/home/alice/.config/irlume")
        );

        std::fs::remove_file(fake_root.join("home")).unwrap();
        symlink("/var/home", fake_root.join("home")).unwrap();
        assert_eq!(
            resolve_ostree_home_alias_in(
                &fake_root,
                Path::new("/home/alice/.config/irlume"),
                current_uid,
            ),
            PathBuf::from("/var/home/alice/.config/irlume")
        );

        // 2. `/root -> var/roothome` (and `/var/roothome`) rewrites cleanly.
        symlink("var/roothome", fake_root.join("root")).unwrap();
        assert_eq!(
            resolve_ostree_home_alias_in(
                &fake_root,
                Path::new("/root/.config/irlume"),
                current_uid
            ),
            PathBuf::from("/var/roothome/.config/irlume")
        );
        assert_eq!(
            resolve_ostree_home_alias_in(&fake_root, Path::new("/root"), current_uid),
            PathBuf::from("/var/roothome")
        );

        // 3. End-to-end `save` + `load` through the OSTree symlink alias round-trips
        //    UiPrefs cleanly while rejecting any symlink under `.config` or `tui.toml`.
        let prefs = UiPrefs {
            advanced: true,
            checklist_dismissed: true,
            high_contrast: true,
            split_ratio_pct: Some(55),
        };
        let home_cfg = Path::new("/home/alice/.config/irlume/tui.toml");
        save_for_euid_in(&fake_root, home_cfg, prefs, current_uid, current_uid)
            .expect("OSTree /home -> var/home save must succeed");
        assert!(
            fake_root
                .join("var/home/alice/.config/irlume/tui.toml")
                .is_file(),
            "save must land under var/home/alice/.config/irlume/tui.toml"
        );
        assert_eq!(
            load_for_euid_in(&fake_root, home_cfg, current_uid, current_uid),
            prefs,
            "OSTree /home -> var/home load must round-trip"
        );

        // Same round-trip for `/root -> var/roothome`.
        let root_cfg = Path::new("/root/.config/irlume/tui.toml");
        save_for_euid_in(&fake_root, root_cfg, prefs, current_uid, current_uid)
            .expect("OSTree /root -> var/roothome save must succeed");
        assert_eq!(
            load_for_euid_in(&fake_root, root_cfg, current_uid, current_uid),
            prefs
        );

        // Wrong link UID is refused by `O_NOFOLLOW` on both save and load.
        assert!(
            save_for_euid_in(&fake_root, home_cfg, prefs, current_uid, wrong_uid).is_err(),
            "wrong-UID /home symlink must not be rewritten and must fail O_NOFOLLOW"
        );
        assert_eq!(
            load_for_euid_in(&fake_root, home_cfg, current_uid, wrong_uid),
            UiPrefs::default()
        );

        // A symlinked `tui.toml` leaf under `.config/irlume` is rejected by `load`.
        let real_target = fake_root.join("var/home/alice/decoy.toml");
        std::fs::write(&real_target, format(prefs)).unwrap();
        let leaf_file = fake_root.join("var/home/alice/.config/irlume/tui.toml");
        std::fs::remove_file(&leaf_file).unwrap();
        symlink(&real_target, &leaf_file).unwrap();
        assert_eq!(
            load_for_euid_in(&fake_root, home_cfg, current_uid, current_uid),
            UiPrefs::default(),
            "load must still reject symlinked tui.toml leaf"
        );

        // A symlinked `.config` directory under `var/home/alice` is rejected by save AND load.
        let decoy_config = fake_root.join("var/home/alice/real-config");
        std::fs::create_dir_all(decoy_config.join("irlume")).unwrap();
        std::fs::write(decoy_config.join("irlume/tui.toml"), format(prefs)).unwrap();
        std::fs::remove_dir_all(fake_root.join("var/home/alice/.config")).unwrap();
        symlink(&decoy_config, fake_root.join("var/home/alice/.config")).unwrap();
        assert!(
            save_for_euid_in(&fake_root, home_cfg, prefs, current_uid, current_uid).is_err(),
            "save must reject symlinked .config under var/home"
        );
        assert_eq!(
            load_for_euid_in(&fake_root, home_cfg, current_uid, current_uid),
            UiPrefs::default(),
            "load must reject symlinked .config under var/home"
        );

        // 4. Non-canonical symlink targets are NEVER rewritten and remain rejected by O_NOFOLLOW.
        for bad_target in ["tmp/evil", "/etc", "../escape"] {
            std::fs::remove_file(fake_root.join("home")).unwrap();
            symlink(bad_target, fake_root.join("home")).unwrap();
            assert_eq!(
                resolve_ostree_home_alias_in(
                    &fake_root,
                    Path::new("/home/alice/.config/irlume"),
                    current_uid,
                ),
                PathBuf::from("/home/alice/.config/irlume"),
                "non-canonical /home -> {bad_target} must not rewrite"
            );
            assert!(
                save_for_euid_in(&fake_root, home_cfg, prefs, current_uid, current_uid).is_err(),
                "non-canonical /home -> {bad_target} must fail O_NOFOLLOW"
            );
        }

        // 5. `resolve_path_for_euid_in(0)` accepts `HOME=/var/roothome` ONLY when
        //    `/root` is a verified OSTree symlink to `var/roothome`.
        {
            let _env = crate::testenv::ENV_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let vars = [
                "IRLUME_TUI_CONFIG",
                "SUDO_USER",
                "DOAS_USER",
                "PKEXEC_UID",
                "HOME",
                "XDG_CONFIG_HOME",
            ];
            let saved: Vec<(&str, Option<std::ffi::OsString>)> = vars
                .iter()
                .map(|&name| (name, std::env::var_os(name)))
                .collect();
            for &name in &vars {
                std::env::remove_var(name);
            }

            std::env::set_var("HOME", "/var/roothome");
            assert_eq!(
                resolve_path_for_euid_in(&fake_root, 0, current_uid),
                Some(PathBuf::from("/var/roothome/.config/irlume/tui.toml")),
                "verified OSTree /root -> var/roothome must allow HOME=/var/roothome"
            );
            assert_eq!(
                resolve_path_for_euid_in(&fake_root, 0, wrong_uid),
                None,
                "wrong-UID /root symlink must reject HOME=/var/roothome"
            );

            // Non-canonical /root symlink or regular dir must reject HOME=/var/roothome.
            std::fs::remove_file(fake_root.join("root")).unwrap();
            symlink("/tmp", fake_root.join("root")).unwrap();
            assert_eq!(resolve_path_for_euid_in(&fake_root, 0, current_uid), None);
            std::fs::remove_file(fake_root.join("root")).unwrap();
            std::fs::create_dir(fake_root.join("root")).unwrap();
            assert_eq!(resolve_path_for_euid_in(&fake_root, 0, current_uid), None);

            // Arbitrary root HOME remains rejected even when OSTree symlink is valid.
            std::fs::remove_dir(fake_root.join("root")).unwrap();
            symlink("var/roothome", fake_root.join("root")).unwrap();
            std::env::set_var("HOME", "/tmp");
            assert_eq!(resolve_path_for_euid_in(&fake_root, 0, current_uid), None);

            for (name, val) in saved {
                match val {
                    Some(v) => std::env::set_var(name, v),
                    None => std::env::remove_var(name),
                }
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn matches_ostree_two_part_target_accepts_only_canonical_spellings() {
        assert!(matches_ostree_two_part_target(b"var/home", b"var", b"home"));
        assert!(matches_ostree_two_part_target(
            b"/var/home",
            b"var",
            b"home"
        ));
        assert!(matches_ostree_two_part_target(
            b"var/roothome",
            b"var",
            b"roothome"
        ));
        assert!(matches_ostree_two_part_target(
            b"/var/roothome",
            b"var",
            b"roothome"
        ));
        for rejected in [
            b"".as_slice(),
            b"/",
            b"//var/home",
            b"/var/home/",
            b"var/home/",
            b"var//home",
            b"./var/home",
            b"../var/home",
            b"tmp/home",
            b"/tmp/home",
            b"/var/home/extra",
            b"var/home\0",
            b"var/home\xff",
            b"var/roothome",
        ] {
            assert!(
                !matches_ostree_two_part_target(rejected, b"var", b"home"),
                "unexpected match for {rejected:?}"
            );
        }
    }
}
