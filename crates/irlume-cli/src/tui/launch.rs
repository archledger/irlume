// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Launch-time concerns of `irlume tui`: argument parsing for the start
//! page, and the single-instance guard.
//!
//! The guard exists so that launching the TUI repeatedly (from the
//! application menu, or from the System Settings module's buttons) cannot
//! pile up terminals: the first instance holds a kernel `flock` and a
//! handoff listener; later instances hand their start page to it and exit.
//! The channel is navigate-only by construction: the accepted message
//! vocabulary is `goto:<page>` and `focus:`, and nothing else.

use super::{
    SC_CAMERAS, SC_CAMERA_CONTROLS, SC_FINGERPRINT, SC_KEYRING, SC_PAM, SC_PROFILES, SC_RECOVERY,
    SC_REPAIR, SC_SETTINGS, SC_WELCOME,
};
use std::os::unix::net::UnixListener;

/// CLI page names, mapped to screen indices. The names the System Settings
/// module's launch buttons use (`faces`, `cameras`, `wallet`, `recovery`,
/// `diagnostics`) are the load-bearing subset; the rest complete the
/// registry so every screen is reachable. `identify` named the Test
/// Recognition page, which is now Faces' `i` (ADR-0030 §2): it still
/// resolves, to Faces, for launchers and handoffs written before, but no
/// longer appears in the usage text.
pub(crate) fn resolve_page(name: &str) -> Option<usize> {
    match name {
        "overview" => Some(SC_WELCOME),
        "diagnostics" => Some(SC_REPAIR),
        "cameras" => Some(SC_CAMERAS),
        "camera-controls" => Some(SC_CAMERA_CONTROLS),
        "faces" | "identify" => Some(SC_PROFILES),
        "wallet" => Some(SC_KEYRING),
        "recovery" => Some(SC_RECOVERY),
        "fingerprint" => Some(SC_FINGERPRINT),
        "login" => Some(SC_PAM),
        "settings" => Some(SC_SETTINGS),
        _ => None,
    }
}

/// Every accepted page name, for usage text and tests.
pub(crate) const PAGE_NAMES: [&str; 10] = [
    "overview",
    "diagnostics",
    "cameras",
    "camera-controls",
    "faces",
    "wallet",
    "recovery",
    "fingerprint",
    "login",
    "settings",
];

/// Parsed launch arguments.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LaunchOptions {
    /// Screen index to start on, from `--page`.
    pub(crate) page: Option<usize>,
    /// `--new`: skip the single-instance guard entirely.
    pub(crate) new_instance: bool,
    /// `--high-contrast`: force bold/underline high-contrast rendering without hue.
    pub(crate) high_contrast: bool,
}

fn usage() -> String {
    format!(
        "usage: irlume tui [--user NAME] [--page PAGE] [--new] [--high-contrast]\n  pages: {}",
        PAGE_NAMES.join(", ")
    )
}

/// Parses `irlume tui` arguments. `--user` is consumed elsewhere but must
/// be tolerated here so unknown-flag detection does not fire on it.
pub(crate) fn parse_launch(args: &[String]) -> Result<LaunchOptions, String> {
    let mut parsed = LaunchOptions::default();
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        let (flag, inline_value) = match arg.split_once('=') {
            Some((flag, value)) => (flag, Some(value)),
            None => (arg, None),
        };
        match flag {
            "--user" => {
                if inline_value.is_some() {
                    idx += 1;
                } else {
                    // Consume the value only when it cannot be a flag: an
                    // option-looking token stays for its own parsing, and a
                    // dangling `--user` is reported by the user-argument
                    // parser itself, not here.
                    match args.get(idx + 1) {
                        Some(value) if !value.starts_with('-') => idx += 2,
                        _ => idx += 1,
                    }
                }
            }
            "--page" => {
                let name = match inline_value {
                    Some(name) => {
                        idx += 1;
                        name
                    }
                    None => match args.get(idx + 1) {
                        Some(name) => {
                            idx += 2;
                            name
                        }
                        None => return Err(usage()),
                    },
                };
                let Some(page) = resolve_page(name) else {
                    return Err(format!("unknown page '{name}'\n{}", usage()));
                };
                parsed.page = Some(page);
            }
            "--new" if inline_value.is_none() => {
                parsed.new_instance = true;
                idx += 1;
            }
            "--high-contrast" if inline_value.is_none() => {
                parsed.high_contrast = true;
                idx += 1;
            }
            _ => return Err(format!("unknown argument '{arg}'\n{}", usage())),
        }
    }
    Ok(parsed)
}

/// The CLI name of a screen index, for handoff messages.
pub(crate) fn page_name(page: usize) -> Option<&'static str> {
    let name = match page {
        SC_WELCOME => "overview",
        SC_REPAIR => "diagnostics",
        SC_CAMERAS => "cameras",
        SC_CAMERA_CONTROLS => "camera-controls",
        SC_PROFILES => "faces",
        SC_KEYRING => "wallet",
        SC_RECOVERY => "recovery",
        SC_FINGERPRINT => "fingerprint",
        SC_PAM => "login",
        SC_SETTINGS => "settings",
        _ => return None,
    };
    Some(name)
}

/// The one-line handoff message for a start request.
pub(crate) fn handoff_message(page: Option<usize>) -> String {
    match page.and_then(page_name) {
        Some(name) => format!("goto:{name}\n"),
        None => "focus:\n".to_string(),
    }
}

/// What a received handoff message may do: navigate, or nothing.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Navigation {
    Goto(usize),
    Focus,
}

/// Parses a received handoff message. Anything outside the navigate-only
/// vocabulary is rejected (`None`): the channel must never grow abilities.
pub(crate) fn parse_handoff(msg: &str) -> Option<Navigation> {
    let line = msg.strip_suffix('\n')?;
    if line.contains('\n') || line.contains('\0') {
        return None;
    }
    let (verb, arg) = line.split_once(':')?;
    match verb {
        "goto" => resolve_page(arg).map(Navigation::Goto),
        "focus" if arg.is_empty() => Some(Navigation::Focus),
        _ => None,
    }
}

/// Outcome of trying to become the single TUI instance.
#[derive(Debug)]
pub(crate) enum GuardOutcome {
    /// We hold the lock and the handoff listener is bound. Dropping the
    /// returned guard releases both (kernel-owned lifetimes).
    Acquired(Guard),
    /// Another instance holds the lock and accepted the handoff; print the
    /// message and exit successfully without starting a TUI.
    HandedOff(String),
    /// The lock is held but no listener answered: proceed WITHOUT the guard
    /// (never refuse to start over a UX lock).
    ProceedWithoutLock(String),
    /// Guard disabled (`--new`, or no runtime directory).
    Disabled,
}

/// The held lock plus the bound pathname listener inside the verified `0700`
/// guard directory.
#[derive(Debug)]
pub(crate) struct Guard {
    // Field order matters: `Drop::drop` runs before fields drop, unlinking the
    // socket inside `guard_dir` while `_file` still holds `LOCK_EX`; then
    // `listener` closes, `guard_dir` closes, and `_file` releases the flock last.
    listener: UnixListener,
    guard_dir: std::fs::File,
    sock_name: String,
    _file: std::fs::File,
}

impl Guard {
    pub(crate) fn listener(&self) -> &UnixListener {
        &self.listener
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;
        if let Ok(cname) = CString::new(self.sock_name.as_str()) {
            // SAFETY: `self.guard_dir` is an open verified directory fd owned
            // by this guard and `cname` is a valid NUL-terminated leaf name.
            // `_file` still holds `LOCK_EX` until after `drop` finishes.
            unsafe {
                libc::unlinkat(self.guard_dir.as_raw_fd(), cname.as_ptr(), 0);
            }
        }
    }
}

/// Filesystem-safe encoding of the TARGET ACCOUNT the TUI manages. The
/// guard is keyed by it, not just the uid: `irlume tui --user bob` while a
/// TUI for alice runs is a separate instance, not a handoff to alice's
/// window.
fn target_key(user: &str) -> String {
    let mut key = String::with_capacity(user.len());
    for ch in user.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            key.push(ch);
        } else {
            key.push('_');
        }
    }
    if key.is_empty() {
        key.push('_');
    }
    key
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Lock file leaf name under `$XDG_RUNTIME_DIR/irlume`, keyed by the target
/// account.
fn lock_file_name(user: &str) -> String {
    format!("tui-{}.lock", target_key(user))
}

/// Pathname Unix socket leaf name inside the verified `0700` guard directory.
/// Bounded to keep `/proc/self/fd/<dirfd>/<name>` strictly below Linux's
/// 108-byte `sun_path` limit regardless of `TMPDIR` or username length.
fn socket_file_name(user: &str) -> String {
    let key = target_key(user);
    if key.len() <= 32 {
        format!("tui-{key}.sock")
    } else {
        let prefix = &key[..16];
        let digest = fnv1a_64(user.as_bytes());
        format!("tui-{prefix}-{digest:016x}.sock")
    }
}

/// Effective uid of this process, used for both directory/lock ownership
/// checks and `SO_PEERCRED` peer verification.
fn current_euid() -> libc::uid_t {
    // SAFETY: geteuid takes no arguments, reads only this process's own
    // credentials, and cannot fail.
    unsafe { libc::geteuid() }
}

fn connect_handoff_listener(
    guard_dir: &std::fs::File,
    sock_name: &str,
    euid: libc::uid_t,
) -> std::io::Result<std::os::unix::net::UnixStream> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;

    let cname = CString::new(sock_name).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid socket name")
    })?;
    // Open the socket leaf with O_PATH | O_NOFOLLOW inside the verified 0700
    // guard_dir so symlinks are never followed and deep runtime dirs never
    // overflow `sun_path`.
    // SAFETY: `guard_dir` is a live open directory fd and `cname` is NUL-terminated.
    let sfd = unsafe {
        libc::openat(
            guard_dir.as_raw_fd(),
            cname.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if sfd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `openat` succeeded and returned a newly opened, owned fd.
    let owned_sfd = unsafe { OwnedFd::from_raw_fd(sfd) };

    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `owned_sfd` is a live fd and `st` is valid writable storage for `libc::stat`.
    let rc = unsafe { libc::fstat(owned_sfd.as_raw_fd(), st.as_mut_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fstat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "handoff target is not a socket",
        ));
    }
    if st.st_uid != euid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "handoff socket is owned by a different uid",
        ));
    }

    let proc_path = format!("/proc/self/fd/{}", owned_sfd.as_raw_fd());
    let stream = UnixStream::connect(&proc_path)?;
    if !stream_peer_matches_uid(&stream, euid) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "handoff listener peer uid mismatch",
        ));
    }
    Ok(stream)
}

/// Sends the handoff message to the running instance for this same target
/// account, retrying briefly: the holder may be between taking the lock
/// and binding the listener.
fn try_handoff(
    guard_dir: &std::fs::File,
    sock_name: &str,
    euid: libc::uid_t,
    message: &str,
) -> Result<(), ()> {
    use std::io::Write;
    for attempt in 0..3 {
        if let Ok(mut stream) = connect_handoff_listener(guard_dir, sock_name, euid) {
            if stream.write_all(message.as_bytes()).is_ok() {
                let _ = stream.flush();
                return Ok(());
            }
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(60));
        }
    }
    Err(())
}

/// Validate that `$XDG_RUNTIME_DIR` is a clean absolute path naming a concrete
/// directory leaf: no empty string, no root `"/"`, no trailing `'/'`, and no
/// `.` or `..` or empty (`//`) segments that could force symlink traversal
/// past `O_NOFOLLOW`.
fn is_clean_absolute_runtime_dir(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.ends_with(b"/") {
        return false;
    }
    let Some(rest) = bytes.strip_prefix(b"/") else {
        return false;
    };
    if rest.is_empty()
        || rest
            .split(|&b| b == b'/')
            .any(|seg| seg.is_empty() || seg == b"." || seg == b"..")
    {
        return false;
    }
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return false;
    }
    let mut normal_count = 0usize;
    for component in components {
        match component {
            Component::Normal(_) => normal_count += 1,
            _ => return false,
        }
    }
    normal_count > 0
}

/// Mirror `tui/ui_prefs.rs`: detect privilege-elevation wrappers (`sudo`,
/// `doas`, `pkexec`) where an effective uid of 0 may inherit another user's
/// `$XDG_RUNTIME_DIR`.
fn has_elevated_invoker_env() -> bool {
    ["SUDO_USER", "DOAS_USER", "PKEXEC_UID"]
        .iter()
        .any(|var| std::env::var_os(var).is_some_and(|v| !v.is_empty()))
}

/// Walk `path` component-by-component from `/` with `openat(O_DIRECTORY |
/// O_NOFOLLOW | O_CLOEXEC)` so no intermediate or final symlink is ever
/// followed, verifying every ancestor's ownership/mode via `O_PATH` (allowing
/// search-only ancestors such as `0711` directories) and opening the final leaf
/// directory `O_RDONLY` owned by `euid` with `(mode & forbidden_bits) == 0`.
fn open_owned_dir(
    path: &std::path::Path,
    euid: libc::uid_t,
    forbidden_bits: u32,
) -> Result<std::fs::File, String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;

    let mut segments = Vec::new();
    let mut saw_root = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => saw_root = true,
            Component::Normal(seg) => segments.push(seg),
            _ => return Err("runtime directory path is not a clean absolute path".into()),
        }
    }
    if !saw_root || segments.is_empty() {
        return Err("runtime directory path is not a clean absolute path".into());
    }

    // SAFETY: `"/"` is a static NUL-terminated path; `O_PATH | O_DIRECTORY |
    // O_CLOEXEC` pins `/` for `fstat` and `openat` traversal without requiring
    // directory read permission.
    let root_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(format!("{}", std::io::Error::last_os_error()));
    }
    // SAFETY: `open` succeeded and returned a newly opened, owned fd.
    let mut cur = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(root_fd) });
    let root_meta = cur.metadata().map_err(|error| format!("{error}"))?;
    if !root_meta.is_dir() || root_meta.uid() != 0 {
        return Err("root directory failed ownership verification".into());
    }

    let last_idx = segments.len() - 1;
    for (idx, seg) in segments.into_iter().enumerate() {
        let cname = CString::new(seg.as_bytes())
            .map_err(|_| "invalid runtime directory segment".to_string())?;
        let access_flag = if idx == last_idx {
            libc::O_RDONLY
        } else {
            libc::O_PATH
        };
        // SAFETY: `cur` is a live open directory fd and `cname` is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                cname.as_ptr(),
                access_flag | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(format!("{}", std::io::Error::last_os_error()));
        }
        // SAFETY: `openat` succeeded and returned a newly opened, owned fd.
        let next = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        if idx == last_idx {
            verify_owned_dir(&next, euid, forbidden_bits)?;
        } else {
            let meta = next.metadata().map_err(|error| format!("{error}"))?;
            if !meta.is_dir() {
                return Err("runtime directory ancestor is not a directory".into());
            }
            let uid = meta.uid();
            let mode = meta.mode();
            if euid == 0 {
                if uid != 0 || (mode & 0o022) != 0 {
                    return Err(
                        "runtime directory ancestor fails root ownership or mode check".into(),
                    );
                }
            } else {
                if uid != euid && uid != 0 {
                    return Err(format!(
                        "runtime directory ancestor owned by uid {uid}, expected uid {euid} or 0"
                    ));
                }
                if (mode & 0o002) != 0 && (mode & 0o1000) == 0 {
                    return Err(
                        "runtime directory ancestor is world-writable without sticky bit".into(),
                    );
                }
            }
        }
        cur = next;
    }
    Ok(cur)
}

fn verify_owned_dir(
    dir: &std::fs::File,
    euid: libc::uid_t,
    forbidden_bits: u32,
) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = dir.metadata().map_err(|error| format!("{error}"))?;
    if !meta.is_dir() {
        return Err("not a directory".into());
    }
    if meta.uid() != euid {
        return Err(format!("owned by uid {}, expected uid {euid}", meta.uid()));
    }
    if meta.mode() & forbidden_bits != 0 {
        return Err(format!(
            "directory permissions {:04o} violate strict owner-only mode",
            meta.mode() & 0o7777
        ));
    }
    Ok(())
}

/// Create (if absent) and open `irlume` inside `runtime_dir` via `mkdirat` +
/// `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, verifying ownership and
/// strict `0700` (`(mode & 0o077) == 0`) permissions via `fstat`.
fn open_guard_subdir(
    runtime_dir: &std::fs::File,
    euid: libc::uid_t,
) -> Result<std::fs::File, String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let name = CString::new("irlume").map_err(|_| "invalid guard subdirectory name".to_string())?;
    // SAFETY: `runtime_dir` is an open directory descriptor owned by this scope
    // and `name` is a valid NUL-terminated C string.
    let mk_rc = unsafe { libc::mkdirat(runtime_dir.as_raw_fd(), name.as_ptr(), 0o700) };
    if mk_rc != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(format!("{error}"));
        }
    }
    // SAFETY: `runtime_dir` is an open directory descriptor, `name` is a valid
    // NUL-terminated C string, and `O_CREAT` is not set.
    let fd = unsafe {
        libc::openat(
            runtime_dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!("{}", std::io::Error::last_os_error()));
    }
    // SAFETY: `openat` succeeded and returned a newly created, owned fd.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let dir = std::fs::File::from(owned);
    verify_owned_dir(&dir, euid, 0o077)?;
    Ok(dir)
}

/// Open `lock_name` relative to `guard_dir` with `O_CREAT | O_WRONLY |
/// O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (mode `0o600`), verify via `fstat`
/// that it is a regular file owned by `euid`, and pin its mode via `fchmod`
/// (`file.set_permissions`), never via a path.
fn open_lock_file(
    guard_dir: &std::fs::File,
    lock_name: &str,
    euid: libc::uid_t,
) -> Result<std::fs::File, String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let cname = CString::new(lock_name).map_err(|_| "invalid lock filename".to_string())?;
    // SAFETY: `guard_dir` is an open directory descriptor, `cname` is a valid
    // NUL-terminated C string, and mode `0o600` is passed for `O_CREAT`.
    let fd = unsafe {
        libc::openat(
            guard_dir.as_raw_fd(),
            cname.as_ptr(),
            libc::O_CREAT | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(format!("{}", std::io::Error::last_os_error()));
    }
    // SAFETY: `openat` succeeded and returned a newly created, owned fd.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let file = std::fs::File::from(owned);
    let meta = file.metadata().map_err(|error| format!("{error}"))?;
    if !meta.is_file() {
        return Err("guard lock is not a regular file".into());
    }
    if meta.uid() != euid {
        return Err(format!(
            "guard lock owned by uid {}, expected uid {euid}",
            meta.uid()
        ));
    }
    // The lock file holds no secrets; pin its mode via fchmod on the verified
    // regular-file descriptor so a permissive umask cannot expose it.
    let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    Ok(file)
}

/// Tries to become the single TUI instance for `user` (the TARGET ACCOUNT
/// the TUI manages, not just the invoking uid) under
/// `$XDG_RUNTIME_DIR/irlume`.
pub(crate) fn acquire_guard(user: &str, page: Option<usize>, new_instance: bool) -> GuardOutcome {
    let euid = current_euid();
    let elevated_env = has_elevated_invoker_env();
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from);
    acquire_guard_with_elevation(
        runtime_dir.as_deref(),
        euid,
        elevated_env,
        user,
        page,
        new_instance,
    )
}

#[cfg(test)]
fn acquire_guard_in(
    runtime_dir: Option<&std::path::Path>,
    euid: libc::uid_t,
    user: &str,
    page: Option<usize>,
    new_instance: bool,
) -> GuardOutcome {
    let allowed_root = runtime_dir.unwrap_or_else(|| std::path::Path::new("/run/user/0"));
    acquire_guard_with_policy(
        runtime_dir,
        euid,
        false,
        allowed_root,
        user,
        page,
        new_instance,
    )
}

fn acquire_guard_with_elevation(
    runtime_dir: Option<&std::path::Path>,
    euid: libc::uid_t,
    elevated_env: bool,
    user: &str,
    page: Option<usize>,
    new_instance: bool,
) -> GuardOutcome {
    acquire_guard_with_policy(
        runtime_dir,
        euid,
        elevated_env,
        std::path::Path::new("/run/user/0"),
        user,
        page,
        new_instance,
    )
}

fn acquire_guard_with_policy(
    runtime_dir: Option<&std::path::Path>,
    euid: libc::uid_t,
    elevated_env: bool,
    allowed_root_runtime: &std::path::Path,
    user: &str,
    page: Option<usize>,
    new_instance: bool,
) -> GuardOutcome {
    use std::os::fd::AsRawFd;
    if new_instance {
        return GuardOutcome::Disabled;
    }
    if euid == 0 && elevated_env {
        return GuardOutcome::Disabled;
    }
    let Some(runtime_dir) = runtime_dir else {
        return GuardOutcome::Disabled;
    };
    // The XDG base directory specification requires a clean absolute directory
    // path; reject empty, root "/", trailing-slash, and `.`/`..` forms before
    // any syscall so trailing `/` or `/.` cannot bypass `O_NOFOLLOW`.
    if !is_clean_absolute_runtime_dir(runtime_dir) {
        return GuardOutcome::Disabled;
    }
    // When running as root (including `su` without `-`, where `SUDO_USER` is
    // absent), never honour an arbitrary `XDG_RUNTIME_DIR` such as `/root` or
    // `/var/lib/irlume`: production restricts strictly to `/run/user/0`, and
    // still verifies every ancestor component with `O_NOFOLLOW` below.
    if euid == 0 && runtime_dir != allowed_root_runtime {
        return GuardOutcome::Disabled;
    }

    let runtime_fd = match open_owned_dir(runtime_dir, euid, 0o077) {
        Ok(dir) => dir,
        Err(reason) => {
            return GuardOutcome::ProceedWithoutLock(format!(
                "runtime directory unavailable ({reason}); starting without the single-instance guard"
            ));
        }
    };

    let guard_dir = match open_guard_subdir(&runtime_fd, euid) {
        Ok(dir) => dir,
        Err(reason) => {
            return GuardOutcome::ProceedWithoutLock(format!(
                "guard directory unavailable ({reason}); starting without the single-instance guard"
            ));
        }
    };

    let lock_name = lock_file_name(user);
    let sock_name = socket_file_name(user);
    let file = match open_lock_file(&guard_dir, &lock_name, euid) {
        Ok(file) => file,
        Err(reason) => {
            return GuardOutcome::ProceedWithoutLock(format!(
                "guard lock unavailable ({reason}); starting without the single-instance guard"
            ));
        }
    };

    // SAFETY: fd is owned by `file` and outlives the call.
    let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if locked != 0 {
        // Someone else is (or was) the single instance for this target
        // account: hand off to it through the verified pathname socket inside
        // `guard_dir`.
        drop(file);
        let message = handoff_message(page);
        let handed = try_handoff(&guard_dir, &sock_name, euid, &message);
        let target = page.and_then(page_name).unwrap_or("the running instance");
        return match handed {
            Ok(()) => GuardOutcome::HandedOff(format!(
                "irlume TUI is already running; switching it to {target}"
            )),
            Err(()) => GuardOutcome::ProceedWithoutLock(
                "another irlume TUI holds the lock but did not answer; starting anyway".into(),
            ),
        };
    }

    match bind_listener(&guard_dir, &sock_name) {
        Ok(listener) => GuardOutcome::Acquired(Guard {
            listener,
            guard_dir,
            sock_name,
            _file: file,
        }),
        Err(error) => GuardOutcome::ProceedWithoutLock(format!(
            "handoff listener unavailable ({error}); starting without the single-instance guard"
        )),
    }
}

fn bind_listener(guard_dir: &std::fs::File, sock_name: &str) -> std::io::Result<UnixListener> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;

    let cname = CString::new(sock_name).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid socket name")
    })?;
    // Caller holds `LOCK_EX` on this account's lock file inside `guard_dir`, so
    // unlinking a leftover socket leaf from a crashed predecessor is exclusive.
    // SAFETY: `guard_dir` is a live verified directory fd and `cname` is NUL-terminated.
    let rc = unsafe { libc::unlinkat(guard_dir.as_raw_fd(), cname.as_ptr(), 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::NotFound {
            return Err(err);
        }
    }
    let proc_path = format!("/proc/self/fd/{}/{sock_name}", guard_dir.as_raw_fd());
    UnixListener::bind(&proc_path)
}

/// Whether a connecting peer's credentials match the given user.
pub(crate) fn peer_is_self(uid: libc::uid_t, creds_uid: libc::uid_t) -> bool {
    uid == creds_uid
}

fn stream_peer_matches_uid(
    stream: &std::os::unix::net::UnixStream,
    expected_uid: libc::uid_t,
) -> bool {
    use std::os::unix::io::AsRawFd;
    let mut ucred = libc::ucred {
        pid: -1,
        uid: libc::uid_t::MAX,
        gid: libc::gid_t::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid fd; ucred/len out-params are correctly sized.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut ucred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || (len as usize) != std::mem::size_of::<libc::ucred>() {
        return false;
    }
    peer_is_self(expected_uid, ucred.uid)
}

/// Reads a connected peer's uid with `SO_PEERCRED` (the same kernel answer
/// the daemon's socket authorization uses; std's `UCred` fields are not
/// stable) and reports whether it is the current effective user.
pub(crate) fn stream_peer_is_self(stream: &std::os::unix::net::UnixStream) -> bool {
    stream_peer_matches_uid(stream, current_euid())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(std::string::ToString::to_string).collect()
    }

    #[test]
    fn parse_launch_defaults_with_no_args() {
        let parsed = parse_launch(&[]).expect("no args parse");
        assert_eq!(
            parsed,
            LaunchOptions {
                page: None,
                new_instance: false,
                high_contrast: false,
            }
        );
    }

    #[test]
    fn parse_launch_reads_page_in_both_forms() {
        for form in [argv(&["--page", "faces"]), argv(&["--page=faces"])] {
            let parsed = parse_launch(&form).expect("page parses");
            assert_eq!(parsed.page, Some(SC_PROFILES), "{form:?}");
        }
    }

    #[test]
    fn parse_launch_rejects_unknown_page_by_name() {
        let err = parse_launch(&argv(&["--page", "bogus"])).expect_err("unknown page rejected");
        assert!(err.contains("faces"), "usage names valid pages: {err}");
    }

    #[test]
    fn parse_launch_rejects_dangling_page() {
        assert!(parse_launch(&argv(&["--page"])).is_err());
    }

    #[test]
    fn parse_launch_rejects_unknown_flags() {
        assert!(parse_launch(&argv(&["--rounds", "3"])).is_err());
    }

    #[test]
    fn parse_launch_tolerates_user_forms() {
        for form in [argv(&["--user", "carol"]), argv(&["--user=carol"])] {
            assert!(parse_launch(&form).is_ok(), "{form:?}");
        }
    }

    #[test]
    fn parse_launch_never_consumes_an_option_looking_user_value() {
        // `--user --new` must not swallow `--new` as the account name: the
        // flags still parse, and the dangling `--user` is reported by the
        // user-argument parser itself (same as every other subcommand).
        let parsed = parse_launch(&argv(&["--user", "--new"])).expect("flags parse");
        assert!(parsed.new_instance, "{parsed:?}");
        let parsed = parse_launch(&argv(&["--user", "--page=faces"])).expect("flags parse");
        assert_eq!(parsed.page, Some(SC_PROFILES), "{parsed:?}");
    }

    #[test]
    fn parse_launch_accepts_new() {
        let parsed = parse_launch(&argv(&["--new"])).expect("--new parses");
        assert!(parsed.new_instance);
        let parsed = parse_launch(&argv(&["--high-contrast"])).expect("--high-contrast parses");
        assert!(parsed.high_contrast);
        assert!(parse_launch(&argv(&["--high-contrast=yes"])).is_err());
    }

    #[test]
    fn resolve_page_maps_every_name_to_its_screen() {
        let expected = [
            ("overview", SC_WELCOME),
            ("diagnostics", SC_REPAIR),
            ("cameras", SC_CAMERAS),
            ("camera-controls", SC_CAMERA_CONTROLS),
            ("faces", SC_PROFILES),
            ("wallet", SC_KEYRING),
            ("recovery", SC_RECOVERY),
            ("fingerprint", SC_FINGERPRINT),
            ("login", SC_PAM),
            ("settings", SC_SETTINGS),
        ];
        for (name, screen) in expected {
            assert_eq!(resolve_page(name), Some(screen), "{name}");
            assert_eq!(page_name(screen), Some(name), "{name}");
        }
        assert_eq!(resolve_page("nope"), None);
        assert_eq!(PAGE_NAMES.len(), 10);
        assert_eq!(PAGE_NAMES, expected.map(|(name, _)| name));
    }

    /// The Test Recognition page is Faces' `i` now (ADR-0030 §2); its old
    /// name keeps working for launchers and handoffs in the wild, and lands
    /// on Faces, but is not advertised.
    #[test]
    fn the_retired_identify_page_name_lands_on_faces() {
        assert_eq!(resolve_page("identify"), Some(SC_PROFILES));
        assert_eq!(
            parse_launch(&argv(&["--page", "identify"]))
                .expect("identify still parses")
                .page,
            Some(SC_PROFILES)
        );
        assert_eq!(
            parse_handoff("goto:identify\n"),
            Some(Navigation::Goto(SC_PROFILES))
        );
        assert!(!PAGE_NAMES.contains(&"identify"));
        assert!(!usage().contains("identify"), "{}", usage());
        // A later launch hands the page off under its current name.
        assert_eq!(handoff_message(Some(SC_PROFILES)), "goto:faces\n");
    }

    #[test]
    fn handoff_message_names_the_page_or_focuses() {
        assert_eq!(handoff_message(Some(SC_PROFILES)), "goto:faces\n");
        assert_eq!(handoff_message(None), "focus:\n");
    }

    #[test]
    fn parse_handoff_accepts_only_navigation() {
        assert_eq!(
            parse_handoff("goto:cameras\n"),
            Some(Navigation::Goto(SC_CAMERAS))
        );
        assert_eq!(parse_handoff("focus:\n"), Some(Navigation::Focus));
        assert_eq!(parse_handoff("goto:bogus\n"), None);
        assert_eq!(parse_handoff("goto:\n"), None);
        assert_eq!(parse_handoff("enroll:faces\n"), None);
        assert_eq!(parse_handoff("goto:faces goto:cameras\n"), None);
        assert_eq!(parse_handoff(""), None);
        assert_eq!(parse_handoff("\u{0}goto:faces\n"), None);
    }

    #[test]
    fn peer_credentials_must_match_the_current_user() {
        let self_uid = current_euid();
        assert!(peer_is_self(self_uid, self_uid));
        assert!(!peer_is_self(self_uid, self_uid.wrapping_add(1)));
    }

    /// RAII guard restoring an environment variable even if a test panics.
    struct EnvVarGuard {
        name: &'static str,
        saved: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(name: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
            let saved = std::env::var_os(name);
            std::env::set_var(name, value);
            Self { name, saved }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.saved {
                Some(value) => std::env::set_var(self.name, value),
                None => std::env::remove_var(self.name),
            }
        }
    }

    fn private_runtime_dir(tag: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let unique = format!(
            "irlume-tui-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        );
        // When running `cargo test` as UID 0, `/tmp` is world-writable (1777)
        // and rejected by root's strict ancestor mode check; prefer a private
        // 0700 subdir under root-owned 0755 `/run` when writable so root runs
        // exercise the full guard/handoff paths.
        if current_euid() == 0 {
            let run_dir = std::path::Path::new("/run").join(&unique);
            let _ = std::fs::remove_dir_all(&run_dir);
            if std::fs::create_dir(&run_dir).is_ok() {
                std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
                return run_dir;
            }
        }
        let dir = std::env::temp_dir().join(&unique);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn guard_hands_off_to_the_running_instance() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = private_runtime_dir("guard");
        let _xdg = EnvVarGuard::set("XDG_RUNTIME_DIR", &dir);
        let euid = current_euid();

        let acquire = |user: &str, page: Option<usize>| {
            if euid == 0 {
                // Production `acquire_guard` must refuse non-/run/user/0 under UID 0.
                assert!(matches!(
                    acquire_guard(user, page, false),
                    GuardOutcome::Disabled
                ));
                acquire_guard_in(Some(&dir), euid, user, page, false)
            } else {
                acquire_guard(user, page, false)
            }
        };

        if euid == 0 && open_owned_dir(&dir, 0, 0o077).is_err() {
            // Read-only `/run` sandbox under root: production Disabled check already verified.
            assert!(matches!(
                acquire_guard("test-user", None, false),
                GuardOutcome::Disabled
            ));
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }

        let first = match acquire("test-user", None) {
            GuardOutcome::Acquired(g) => g,
            other => panic!("first acquire must succeed: {other:?}"),
        };

        // A TUI for a DIFFERENT target account is a separate instance: no
        // handoff, its own guard.
        assert!(matches!(
            acquire("other-user", Some(SC_PROFILES)),
            GuardOutcome::Acquired(_)
        ));

        // The second instance for the SAME account hands its page off.
        match acquire("test-user", Some(SC_PROFILES)) {
            GuardOutcome::HandedOff(msg) => {
                assert!(msg.contains("faces"), "{msg}");
            }
            other => panic!("second acquire must hand off: {other:?}"),
        }

        // The running instance received exactly the navigate-only message.
        use std::io::{Read, Write};
        let (mut client, _meta) = first.listener().accept().unwrap();
        assert!(stream_peer_is_self(&client));
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).unwrap();
        let msg = std::str::from_utf8(&buf[..n]).unwrap();
        assert_eq!(msg, "goto:faces\n");
        let _ = client.write_all(b"ok");

        drop(first);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_falls_back_when_the_lock_is_held_without_a_listener() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = private_runtime_dir("stale");
        let _xdg = EnvVarGuard::set("XDG_RUNTIME_DIR", &dir);
        let euid = current_euid();

        // Hold ONLY the flock (a predecessor that never bound a listener).
        let guard_dir = dir.join("irlume");
        std::fs::create_dir_all(&guard_dir).unwrap();
        std::fs::set_permissions(&guard_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(guard_dir.join("tui-test-user.lock"))
            .unwrap();
        assert_eq!(
            // SAFETY: fd is owned by `file` and outlives the call.
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );

        let outcome = if euid == 0 {
            assert!(matches!(
                acquire_guard("test-user", None, false),
                GuardOutcome::Disabled
            ));
            acquire_guard_in(Some(&dir), euid, "test-user", None, false)
        } else {
            acquire_guard("test-user", None, false)
        };
        match outcome {
            GuardOutcome::ProceedWithoutLock(msg) => {
                assert!(!msg.is_empty());
            }
            other => panic!("held lock without listener must fall back: {other:?}"),
        }

        drop(file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_disabled_by_new_or_missing_runtime_dir() {
        let _env = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = private_runtime_dir("off");
        // Restore whatever the runner had even on unwind.
        let _xdg = EnvVarGuard::set("XDG_RUNTIME_DIR", &dir);

        // --new never touches the filesystem.
        assert!(matches!(
            acquire_guard("test-user", None, true),
            GuardOutcome::Disabled
        ));
        assert!(
            !dir.join("irlume").exists(),
            "--new must not create the guard dir"
        );

        // No runtime directory: guard off, same behavior as before.
        std::env::remove_var("XDG_RUNTIME_DIR");
        assert!(matches!(
            acquire_guard("test-user", None, false),
            GuardOutcome::Disabled
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_rejects_relative_and_foreign_owner_runtime_dirs_without_touching_them() {
        let euid = current_euid();
        for invalid in [
            std::path::Path::new(""),
            std::path::Path::new("relative/runtime"),
        ] {
            assert!(
                matches!(
                    acquire_guard_in(Some(invalid), euid, "test-user", None, false),
                    GuardOutcome::Disabled
                ),
                "relative or empty XDG_RUNTIME_DIR must disable guard: {invalid:?}"
            );
        }

        // Foreign owner check (including simulated root over a non-root dir).
        let dir = private_runtime_dir("foreign-owner");
        let simulated_uid = if euid == 0 { 1000 } else { 0 };
        let outcome = acquire_guard_in(Some(&dir), simulated_uid, "test-user", None, false);
        assert!(
            matches!(
                outcome,
                GuardOutcome::Disabled | GuardOutcome::ProceedWithoutLock(_)
            ),
            "foreign-owned runtime dir must be refused: {outcome:?}"
        );
        assert!(
            !dir.join("irlume").exists(),
            "refused foreign runtime dir must not be mutated"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_rejects_symlink_runtime_and_guard_dirs() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let euid = current_euid();
        let base = private_runtime_dir("symlink-dir");
        let target = base.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        let rt_link = base.join("rt-link");
        symlink(&target, &rt_link).unwrap();

        assert!(matches!(
            acquire_guard_in(Some(&rt_link), euid, "test-user", None, false),
            GuardOutcome::ProceedWithoutLock(_)
        ));
        assert!(
            !target.join("irlume").exists(),
            "symlinked runtime dir must not be followed"
        );

        let real_rt = private_runtime_dir("symlink-guard-sub");
        let sub_target = base.join("sub-target");
        std::fs::create_dir(&sub_target).unwrap();
        std::fs::set_permissions(&sub_target, std::fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&sub_target, real_rt.join("irlume")).unwrap();
        assert!(matches!(
            acquire_guard_in(Some(&real_rt), euid, "test-user", None, false),
            GuardOutcome::ProceedWithoutLock(_)
        ));
        assert!(
            !sub_target.join("tui-test-user.lock").exists(),
            "symlinked irlume subdir must not be followed"
        );

        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&real_rt);
    }

    #[test]
    fn guard_rejects_group_or_world_writable_dirs() {
        use std::os::unix::fs::PermissionsExt;
        let euid = current_euid();
        let rt = private_runtime_dir("writable-rt");
        for mode in [0o720, 0o702, 0o777] {
            std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(
                    acquire_guard_in(Some(&rt), euid, "test-user", None, false),
                    GuardOutcome::ProceedWithoutLock(_)
                ),
                "runtime dir mode {mode:o} must be rejected"
            );
            assert!(
                !rt.join("irlume").exists(),
                "writable runtime dir must not be populated"
            );
        }

        // Strict runtime dir, but group/world-writable irlume subdir.
        std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sub = rt.join("irlume");
        std::fs::create_dir(&sub).unwrap();
        for mode in [0o720, 0o702, 0o777] {
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(
                    acquire_guard_in(Some(&rt), euid, "test-user", None, false),
                    GuardOutcome::ProceedWithoutLock(_)
                ),
                "guard subdir mode {mode:o} must be rejected"
            );
            assert!(
                !sub.join("tui-test-user.lock").exists(),
                "writable guard subdir must not get a lock file"
            );
        }
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&rt);
    }

    #[test]
    fn guard_rejects_symlink_lock_leaf_without_creating_or_chmodding_target() {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
        let euid = current_euid();
        let rt = private_runtime_dir("symlink-leaf");
        let sub = rt.join("irlume");
        std::fs::create_dir(&sub).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();

        // 1. Dangling symlink: target must not be created.
        let missing_target = rt.join("must-not-exist");
        let lock = sub.join("tui-dangling.lock");
        symlink(&missing_target, &lock).unwrap();
        assert!(matches!(
            acquire_guard_in(Some(&rt), euid, "dangling", None, false),
            GuardOutcome::ProceedWithoutLock(_)
        ));
        assert!(std::fs::symlink_metadata(&missing_target).is_err());

        // 2. Existing target file: permissions must remain unchanged (no chmod 0600).
        let victim = rt.join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        let victim_lock = sub.join("tui-existing.lock");
        symlink(&victim, &victim_lock).unwrap();
        assert!(matches!(
            acquire_guard_in(Some(&rt), euid, "existing", None, false),
            GuardOutcome::ProceedWithoutLock(_)
        ));
        let mode = std::fs::symlink_metadata(&victim).unwrap().mode() & 0o7777;
        assert_eq!(
            mode, 0o644,
            "symlink target permissions must never be altered"
        );
        let _ = std::fs::remove_dir_all(&rt);
    }

    #[test]
    fn guard_rejects_fifo_lock_leaf_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let euid = current_euid();
        let rt = private_runtime_dir("fifo-leaf");
        let sub = rt.join("irlume");
        std::fs::create_dir(&sub).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();

        let fifo = sub.join("tui-fifo-user.lock");
        let cfifo = CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: `cfifo` is a valid NUL-terminated path for creating a test FIFO.
        assert_eq!(unsafe { libc::mkfifo(cfifo.as_ptr(), 0o644) }, 0);
        let initial_mode = std::fs::symlink_metadata(&fifo).unwrap().mode() & 0o777;

        // 1. Without a reader: O_NONBLOCK must return ENXIO immediately instead of hanging.
        assert!(matches!(
            acquire_guard_in(Some(&rt), euid, "fifo-user", None, false),
            GuardOutcome::ProceedWithoutLock(_)
        ));
        assert_eq!(
            std::fs::symlink_metadata(&fifo).unwrap().mode() & 0o777,
            initial_mode,
            "FIFO permissions must remain untouched"
        );

        // 2. Even with a live reader open on the FIFO, fstat S_ISREG rejects it.
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        assert!(matches!(
            acquire_guard_in(Some(&rt), euid, "fifo-user", None, false),
            GuardOutcome::ProceedWithoutLock(_)
        ));
        assert_eq!(
            std::fs::symlink_metadata(&fifo).unwrap().mode() & 0o777,
            initial_mode,
            "FIFO permissions must remain untouched even when open succeeds"
        );
        drop(reader);
        let _ = std::fs::remove_dir_all(&rt);
    }

    #[test]
    fn guard_rejects_root_dir_mode_0755_and_trailing_slash_or_dot_symlink_bypasses() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let euid = current_euid();

        // 1. Root directory "/" is rejected without touching the filesystem.
        assert!(matches!(
            acquire_guard_in(
                Some(std::path::Path::new("/")),
                euid,
                "test-user",
                None,
                false
            ),
            GuardOutcome::Disabled
        ));

        // 2. Mode 0o755 on runtime_dir or guard subdir violates strict XDG 0700.
        let rt = private_runtime_dir("mode-0755");
        std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            acquire_guard_in(Some(&rt), euid, "test-user", None, false),
            GuardOutcome::ProceedWithoutLock(_)
        ));
        assert!(
            !rt.join("irlume").exists(),
            "0755 runtime dir must not be populated"
        );

        std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sub = rt.join("irlume");
        std::fs::create_dir(&sub).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            acquire_guard_in(Some(&rt), euid, "test-user", None, false),
            GuardOutcome::ProceedWithoutLock(_)
        ));
        assert!(
            !sub.join("tui-test-user.lock").exists(),
            "0755 guard subdir must not get a lock file"
        );
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();

        // 3. Trailing-slash `symlink/`, `symlink/.`, and `symlink/..` forms must
        // be rejected lexically before open(O_NOFOLLOW) so Linux never follows
        // the symlink prior to O_NOFOLLOW.
        let target = private_runtime_dir("symlink-suffix-target");
        let link = rt.join("link");
        symlink(&target, &link).unwrap();
        for suffix in ["/", "/.", "/.."] {
            let mut raw = link.as_os_str().to_os_string();
            raw.push(suffix);
            let candidate = std::path::PathBuf::from(raw);
            assert!(
                matches!(
                    acquire_guard_in(Some(&candidate), euid, "test-user", None, false),
                    GuardOutcome::Disabled
                ),
                "path suffix {suffix:?} must be refused: {candidate:?}"
            );
            assert!(
                !target.join("irlume").exists(),
                "suffix {suffix:?} must not traverse symlink into target"
            );
        }

        let _ = std::fs::remove_dir_all(&target);
        let _ = std::fs::remove_dir_all(&rt);
    }

    #[test]
    fn guard_refuses_elevated_root_with_sudo_doas_or_pkexec_env() {
        let _env = crate::testenv::ENV_LOCK.lock().unwrap();
        let vars = ["SUDO_USER", "DOAS_USER", "PKEXEC_UID"];
        let saved: Vec<(&str, Option<std::ffi::OsString>)> = vars
            .iter()
            .map(|&name| (name, std::env::var_os(name)))
            .collect();
        for &name in &vars {
            std::env::remove_var(name);
        }
        assert!(!has_elevated_invoker_env());

        let rt = private_runtime_dir("elevated-env");
        for (var, val) in [
            ("SUDO_USER", "alice"),
            ("DOAS_USER", "alice"),
            ("PKEXEC_UID", "1000"),
        ] {
            std::env::set_var(var, val);
            assert!(has_elevated_invoker_env(), "{var} must be detected");
            let outcome = acquire_guard_with_elevation(
                Some(&rt),
                0,
                has_elevated_invoker_env(),
                "test-user",
                None,
                false,
            );
            assert!(
                matches!(outcome, GuardOutcome::Disabled),
                "euid=0 with {var}={val} must disable guard: {outcome:?}"
            );
            assert!(
                !rt.join("irlume").exists(),
                "euid=0 with {var} must not touch XDG_RUNTIME_DIR"
            );
            std::env::remove_var(var);
        }

        for (name, value) in saved {
            match value {
                Some(v) => std::env::set_var(name, v),
                None => std::env::remove_var(name),
            }
        }
        let _ = std::fs::remove_dir_all(&rt);
    }

    #[test]
    fn guard_root_rejects_arbitrary_runtime_dir_even_without_sudo_env() {
        // Under `su` without `-`, `euid == 0` with no `SUDO_USER`/`DOAS_USER`
        // may still inherit `XDG_RUNTIME_DIR=/root` or `/var/lib/irlume`.
        let rt = private_runtime_dir("root-su");
        for candidate in [
            std::path::Path::new("/root"),
            std::path::Path::new("/var/lib/irlume"),
            rt.as_path(),
        ] {
            let outcome =
                acquire_guard_with_elevation(Some(candidate), 0, false, "root", None, false);
            assert!(
                matches!(outcome, GuardOutcome::Disabled),
                "euid=0 must refuse non-/run/user/0 runtime dir {candidate:?}: {outcome:?}"
            );
        }
        assert!(
            !rt.join("irlume").exists(),
            "refused root runtime dir must never be modified"
        );
        let _ = std::fs::remove_dir_all(&rt);
    }

    #[test]
    fn guard_rejects_intermediate_symlink_ancestor_in_runtime_dir() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let euid = current_euid();
        let base = private_runtime_dir("interm-sym");
        let real_parent = base.join("real-parent");
        let real_rt = real_parent.join("rt");
        std::fs::create_dir_all(&real_rt).unwrap();
        std::fs::set_permissions(&real_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&real_rt, std::fs::Permissions::from_mode(0o700)).unwrap();

        let link_parent = base.join("link-parent");
        symlink(&real_parent, &link_parent).unwrap();
        let via_link = link_parent.join("rt");

        assert!(
            matches!(
                acquire_guard_in(Some(&via_link), euid, "test-user", None, false),
                GuardOutcome::ProceedWithoutLock(_)
            ),
            "intermediate symlink component must be rejected by O_NOFOLLOW ancestor walk"
        );
        assert!(
            !real_rt.join("irlume").exists(),
            "target behind intermediate symlink must remain untouched"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn guard_pathname_socket_handles_deep_tmpdir_long_user_and_cleans_up_on_drop() {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        let euid = current_euid();
        let base = private_runtime_dir("deep");
        if euid == 0 && open_owned_dir(&base, 0, 0o077).is_err() {
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        // Exceed Linux's 108-byte `sun_path` limit cleanly; pin intermediate
        // segment permissions to 0700 so permissive umasks cannot fail root mode checks.
        let mut deep_rt = base.clone();
        for seg in [
            "segment-alpha-0123456789abcdef",
            "segment-beta-0123456789abcdef",
            "segment-gamma-0123456789abcdef",
            "rt",
        ] {
            deep_rt = deep_rt.join(seg);
            std::fs::create_dir(&deep_rt).unwrap();
            std::fs::set_permissions(&deep_rt, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(
            deep_rt.as_os_str().len() > 110,
            "test path must exceed sun_path limit: {deep_rt:?}"
        );

        let long_user = "very-long-account-name-exceeding-normal-limits-0123456789abcdef";
        let sock_path = deep_rt.join("irlume").join(socket_file_name(long_user));

        let first = match acquire_guard_in(Some(&deep_rt), euid, long_user, None, false) {
            GuardOutcome::Acquired(g) => g,
            other => panic!("deep runtime dir acquire must succeed: {other:?}"),
        };
        assert!(
            std::fs::symlink_metadata(&sock_path).is_ok(),
            "pathname socket must exist inside verified 0700 guard_dir"
        );

        match acquire_guard_in(Some(&deep_rt), euid, long_user, Some(SC_SETTINGS), false) {
            GuardOutcome::HandedOff(msg) => assert!(msg.contains("settings"), "{msg}"),
            other => panic!("handoff over deep pathname socket must succeed: {other:?}"),
        }

        let (mut client, _) = first.listener().accept().unwrap();
        assert!(stream_peer_is_self(&client));
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"goto:settings\n");

        drop(first);
        assert!(
            std::fs::symlink_metadata(&sock_path).is_err(),
            "dropping Guard must unlink pathname socket inside guard_dir"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn guard_handoff_refuses_non_socket_or_symlink_socket_leaf() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{symlink, PermissionsExt};
        let euid = current_euid();
        let rt = private_runtime_dir("non-sock-leaf");
        let sub = rt.join("irlume");
        std::fs::create_dir(&sub).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Hold the flock so the second caller attempts handoff to the socket leaf.
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(sub.join(lock_file_name("victim")))
            .unwrap();
        assert_eq!(
            // SAFETY: `lock_file` is owned and live for this flock call.
            unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );

        // 1. Regular file at socket leaf must be rejected cleanly.
        let sock_leaf = sub.join(socket_file_name("victim"));
        std::fs::write(&sock_leaf, b"not a socket").unwrap();
        assert!(matches!(
            acquire_guard_in(Some(&rt), euid, "victim", Some(SC_PROFILES), false),
            GuardOutcome::ProceedWithoutLock(_)
        ));
        std::fs::remove_file(&sock_leaf).unwrap();

        // 2. Symlink at socket leaf must be rejected cleanly via O_NOFOLLOW.
        let real_target = rt.join("real-target");
        std::fs::write(&real_target, b"target").unwrap();
        symlink(&real_target, &sock_leaf).unwrap();
        assert!(matches!(
            acquire_guard_in(Some(&rt), euid, "victim", Some(SC_PROFILES), false),
            GuardOutcome::ProceedWithoutLock(_)
        ));

        drop(lock_file);
        let _ = std::fs::remove_dir_all(&rt);
    }

    #[test]
    fn guard_accepts_search_only_ancestor_directory() {
        use std::os::unix::fs::PermissionsExt;
        struct RestoreMode(std::path::PathBuf);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
            }
        }

        let euid = current_euid();
        let base = private_runtime_dir("search-only-ancestor");
        if euid == 0 && open_owned_dir(&base, 0, 0o077).is_err() {
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        let ancestor = base.join("restricted-parent");
        let rt = ancestor.join("runtime");
        std::fs::create_dir_all(&rt).unwrap();
        std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Search-only (`0111`): simulates a `0711` ancestor where `openat(O_RDONLY)`
        // returns `EACCES` for non-root callers while `O_PATH` traversal succeeds.
        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o111)).unwrap();
        let _restore = RestoreMode(ancestor.clone());

        if euid != 0 {
            let err = std::fs::File::open(&ancestor)
                .expect_err("O_RDONLY on search-only ancestor must fail with EACCES");
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        }

        let first = match acquire_guard_in(Some(&rt), euid, "alice", None, false) {
            GuardOutcome::Acquired(g) => g,
            other => panic!("acquire under search-only ancestor must succeed: {other:?}"),
        };
        match acquire_guard_in(Some(&rt), euid, "alice", Some(SC_CAMERAS), false) {
            GuardOutcome::HandedOff(msg) => assert!(msg.contains("cameras"), "{msg}"),
            other => panic!("handoff under search-only ancestor must succeed: {other:?}"),
        }
        drop(first);
        drop(_restore);
        let _ = std::fs::remove_dir_all(&base);
    }
}
