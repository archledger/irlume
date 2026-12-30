// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Session-only cleanup of LightDM's private PAM view, after authentication.
//! No authentication or credential entry point is exported. LightDM 1.32's
//! session-child calls pam_open_session as root before forking/dropping uid.

use std::ffi::CString;
use std::io;
use std::os::unix::fs::MetadataExt as _;

const VIEW: &str = "/run/irlume-lightdm/pam.d";
const SOURCE: &str = "/run/irlume-lightdm-source/etc";
const PAM_SUCCESS: libc::c_int = 0;
const PAM_SESSION_ERR: libc::c_int = 14;

#[link(name = "pam")]
extern "C" {
    fn pam_syslog(pamh: *const libc::c_void, priority: libc::c_int, fmt: *const libc::c_char, ...);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DetachStage {
    ViewIdentity,
    ActiveIdentity,
    Privilege,
    SourceIdentity,
    MountNamespace,
    MakeSlave,
    UnmountActive,
    RestoredIdentity,
    RestoredMismatch,
    UnmountAlias,
    Panic,
}

impl DetachStage {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ViewIdentity => "view-identity",
            Self::ActiveIdentity => "active-identity",
            Self::Privilege => "privilege",
            Self::SourceIdentity => "source-identity",
            Self::MountNamespace => "mount-namespace",
            Self::MakeSlave => "make-slave",
            Self::UnmountActive => "unmount-active",
            Self::RestoredIdentity => "restored-identity",
            Self::RestoredMismatch => "restored-mismatch",
            Self::UnmountAlias => "unmount-alias",
            Self::Panic => "panic",
        }
    }
}

#[derive(Debug)]
struct DetachFailure {
    stage: DetachStage,
    error: io::Error,
}

impl DetachFailure {
    fn new(stage: DetachStage, error: io::Error) -> Self {
        Self { stage, error }
    }
}

fn format_diagnostic(stage: DetachStage, errno: Option<i32>) -> String {
    match errno {
        Some(code) => format!(
            "LightDM PAM view cleanup failed at stage {} (errno={code})",
            stage.as_str()
        ),
        None => format!(
            "LightDM PAM view cleanup failed at stage {}",
            stage.as_str()
        ),
    }
}

fn log_pam_error(handle: *mut libc::c_void, message: &str) {
    if handle.is_null() {
        return;
    }
    if let Ok(c_msg) = CString::new(message) {
        // SAFETY: `handle` is non-null from Linux-PAM's `pam_sm_open_session`,
        // `%s` consumes one NUL-terminated `const char *`, and both C strings
        // stay live and immutable until `pam_syslog` returns.
        unsafe {
            pam_syslog(
                handle.cast_const(),
                libc::LOG_ERR,
                c"%s".as_ptr(),
                c_msg.as_ptr(),
            );
        }
    }
}

fn identity(path: &str) -> io::Result<(u64, u64)> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted PAM view directory",
        ));
    }
    Ok((meta.dev(), meta.ino()))
}

fn detach_private_pam_view_staged() -> Result<bool, DetachFailure> {
    let view = identity(VIEW).map_err(|e| DetachFailure::new(DetachStage::ViewIdentity, e))?;
    if identity("/etc/pam.d").map_err(|e| DetachFailure::new(DetachStage::ActiveIdentity, e))?
        != view
    {
        return Ok(false);
    }
    // SAFETY: geteuid has no pointer arguments and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return Err(DetachFailure::new(
            DetachStage::Privilege,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "PAM view cleanup requires root",
            ),
        ));
    }
    let source =
        identity(SOURCE).map_err(|e| DetachFailure::new(DetachStage::SourceIdentity, e))?;
    // SAFETY: unshare takes flags only. The new namespace ensures that the
    // authentication daemon and other login children keep their protected view.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(DetachFailure::new(
            DetachStage::MountNamespace,
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: root is a static NUL-terminated path. A slave tree cannot
    // propagate this process's unmount back to its parent namespace.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_SLAVE | libc::MS_REC,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(DetachFailure::new(
            DetachStage::MakeSlave,
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: this static path was verified to be irlume's mounted directory.
    if unsafe { libc::umount2(c"/etc/pam.d".as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(DetachFailure::new(
            DetachStage::UnmountActive,
            io::Error::last_os_error(),
        ));
    }
    if identity("/etc/pam.d").map_err(|e| DetachFailure::new(DetachStage::RestoredIdentity, e))?
        != source
    {
        return Err(DetachFailure::new(
            DetachStage::RestoredMismatch,
            io::Error::other("PAM view did not restore the host directory"),
        ));
    }
    // Remove the unit's source aliases as well as retained-module storage.
    // Keep this list aligned with packaging/lightdm/50-irlume-pam.conf.
    // The canonical host PAM directory was verified before its alias is removed.
    for path in [
        c"/run/irlume-lightdm-source/vendor",
        c"/run/irlume-lightdm-source/etc",
        c"/run/irlume-lightdm",
    ] {
        // SAFETY: these fixed NUL-terminated paths are the unit's dedicated
        // bindings. Only this process's new, nonpropagating namespace changes.
        if unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH) } != 0 {
            let error = io::Error::last_os_error();
            // The vendor binding is optional; an already absent mount is clean.
            if !matches!(
                error.raw_os_error(),
                Some(libc::EINVAL) | Some(libc::ENOENT)
            ) {
                return Err(DetachFailure::new(DetachStage::UnmountAlias, error));
            }
        }
    }
    Ok(true)
}

/// Detach only irlume's PAM mount in a new namespace owned by this process.
/// Return false if this process is already outside the view.
///
/// # Errors
/// Refuses untrusted directories, missing privilege, failed namespace/mount
/// operations or a restored directory different from the host source bind.
pub fn detach_private_pam_view() -> io::Result<bool> {
    detach_private_pam_view_staged().map_err(|failure| failure.error)
}

fn open_session_with<F, L>(detach: F, mut emit_diagnostic: L) -> libc::c_int
where
    F: FnOnce() -> Result<bool, DetachFailure> + std::panic::UnwindSafe,
    L: FnMut(&str),
{
    match std::panic::catch_unwind(detach) {
        Ok(Ok(_)) => PAM_SUCCESS,
        Ok(Err(failure)) => {
            let message = format_diagnostic(failure.stage, failure.error.raw_os_error());
            emit_diagnostic(&message);
            PAM_SESSION_ERR
        }
        Err(_) => {
            let message = format_diagnostic(DetachStage::Panic, None);
            emit_diagnostic(&message);
            PAM_SESSION_ERR
        }
    }
}

// Linux-PAM's public _pam_types.h: SUCCESS=0, SESSION_ERR=14.
// The generated control is [success=ignore default=die]: this operation
// contributes no success to session policy, and failure cannot launch a
// desktop trapped in a read-only authentication view.
#[no_mangle]
pub extern "C" fn pam_sm_open_session(
    handle: *mut libc::c_void,
    _flags: libc::c_int,
    _argc: libc::c_int,
    _argv: *const *const libc::c_char,
) -> libc::c_int {
    open_session_with(detach_private_pam_view_staged, |message| {
        log_pam_error(handle, message);
    })
}

#[no_mangle]
pub extern "C" fn pam_sm_close_session(
    _handle: *mut libc::c_void,
    _flags: libc::c_int,
    _argc: libc::c_int,
    _argv: *const *const libc::c_char,
) -> libc::c_int {
    PAM_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_session_wrapper_reports_each_stage_returns_14_and_stays_quiet_on_success() {
        for detached in [true, false] {
            let mut logs = Vec::new();
            let rc = open_session_with(|| Ok(detached), |msg| logs.push(msg.to_owned()));
            assert_eq!(rc, PAM_SUCCESS);
            assert!(
                logs.is_empty(),
                "successful cleanup ({detached}) must stay quiet: {logs:?}"
            );
        }

        let error_cases = [
            (
                DetachStage::ViewIdentity,
                io::Error::from_raw_os_error(libc::ENOENT),
                Some(libc::ENOENT),
            ),
            (
                DetachStage::ActiveIdentity,
                io::Error::from_raw_os_error(libc::EACCES),
                Some(libc::EACCES),
            ),
            (
                DetachStage::Privilege,
                io::Error::new(io::ErrorKind::PermissionDenied, "/secret/path/alice"),
                None,
            ),
            (
                DetachStage::SourceIdentity,
                io::Error::from_raw_os_error(libc::ENOENT),
                Some(libc::ENOENT),
            ),
            (
                DetachStage::MountNamespace,
                io::Error::from_raw_os_error(libc::EPERM),
                Some(libc::EPERM),
            ),
            (
                DetachStage::MakeSlave,
                io::Error::from_raw_os_error(libc::EINVAL),
                Some(libc::EINVAL),
            ),
            (
                DetachStage::UnmountActive,
                io::Error::from_raw_os_error(libc::EBUSY),
                Some(libc::EBUSY),
            ),
            (
                DetachStage::RestoredIdentity,
                io::Error::from_raw_os_error(libc::ENOENT),
                Some(libc::ENOENT),
            ),
            (
                DetachStage::RestoredMismatch,
                io::Error::other("host directory mismatch /etc/pam.d alice"),
                None,
            ),
            (
                DetachStage::UnmountAlias,
                io::Error::from_raw_os_error(libc::EPERM),
                Some(libc::EPERM),
            ),
        ];

        for (stage, err, expected_errno) in error_cases {
            let mut logs = Vec::new();
            let rc = open_session_with(
                std::panic::AssertUnwindSafe(|| Err(DetachFailure::new(stage, err))),
                |msg| logs.push(msg.to_owned()),
            );
            assert_eq!(rc, PAM_SESSION_ERR, "stage={stage:?}");
            assert_eq!(logs.len(), 1, "stage={stage:?} logs={logs:?}");
            let line = &logs[0];
            assert!(line.contains(stage.as_str()), "{line}");
            match expected_errno {
                Some(code) => assert!(line.contains(&format!("errno={code}")), "{line}"),
                None => assert!(!line.contains("errno="), "{line}"),
            }
            assert!(!line.contains("/run/"), "must omit paths: {line}");
            assert!(!line.contains("/etc/"), "must omit paths: {line}");
            assert!(!line.contains("alice"), "must omit account data: {line}");
            assert!(
                !line.contains('%'),
                "must not carry format specifiers: {line}"
            );
        }

        // Caught unwind keeps exit code 14 and emits one fixed panic stage.
        let mut panic_logs = Vec::new();
        let rc = open_session_with(
            || -> Result<bool, DetachFailure> { panic!("synthetic unwind /etc/pam.d alice") },
            |msg| panic_logs.push(msg.to_owned()),
        );
        assert_eq!(rc, PAM_SESSION_ERR);
        assert_eq!(panic_logs.len(), 1);
        assert!(panic_logs[0].contains("stage panic"), "{}", panic_logs[0]);
        assert!(!panic_logs[0].contains("errno="), "{}", panic_logs[0]);
        assert!(!panic_logs[0].contains("/etc/"), "{}", panic_logs[0]);
        assert!(!panic_logs[0].contains("alice"), "{}", panic_logs[0]);
    }
}
