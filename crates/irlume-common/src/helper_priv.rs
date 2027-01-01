// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Process hardening, privilege inspection, and permanent privilege-drop
//! helpers shared by root-to-user login helpers (`irlume-kwallet-init`,
//! `irlume-gkr-unlock`).

use std::ffi::{CString, OsString};
use std::os::unix::ffi::OsStringExt as _;

/// Target account record resolved from NSS before dropping privileges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// Target numeric user ID (never 0 when constructed via [`lookup_user`]).
    pub uid: libc::uid_t,
    /// Target primary group ID.
    pub gid: libc::gid_t,
    /// NUL-terminated account name for `initgroups` / `getgrouplist` / `envp`.
    pub name: CString,
    /// Absolute home directory path from NSS, not from `$HOME`.
    pub home: OsString,
}

/// Decision for transitioning process credentials to a target user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnterUserAction {
    /// Running as root (`ruid == 0 && euid == 0`); drop groups, gid, and uid.
    DropPrivileges,
    /// Already running with exact target uid/euid/gid/egid.
    AlreadyTarget,
    /// Mixed or unexpected credentials; refuse to proceed.
    Reject,
}

/// Classify whether the process must drop root privileges, is already running
/// as the target user, or holds mixed/wrong credentials that must be rejected.
#[must_use]
pub fn classify_enter_user(
    ruid: libc::uid_t,
    euid: libc::uid_t,
    rgid: libc::gid_t,
    egid: libc::gid_t,
    target_uid: libc::uid_t,
    target_gid: libc::gid_t,
) -> EnterUserAction {
    if ruid == 0 && euid == 0 {
        EnterUserAction::DropPrivileges
    } else if ruid == target_uid && euid == target_uid && rgid == target_gid && egid == target_gid {
        EnterUserAction::AlreadyTarget
    } else {
        EnterUserAction::Reject
    }
}

/// Keep secrets out of core dumps and out of reach of same-uid `ptrace` or
/// `/proc/<pid>/mem` readers, whatever `fs.suid_dumpable` says.
///
/// Call this at the top of `main` before reading secrets from stdin.
/// [`enter_user`] also calls it immediately after dropping privileges so the
/// dumpable flag cannot remain reset across capability clearing or NSS lookups
/// under `fs.suid_dumpable`; calling it again after [`enter_user`] is safe and
/// idempotent.
///
/// # Errors
/// Returns an error if `prctl(PR_SET_DUMPABLE)` or `setrlimit(RLIMIT_CORE)`
/// fails.
pub fn harden_process() -> Result<(), String> {
    // Block ptrace and `/proc/<pid>/mem` first so any observer that later sees
    // `RLIMIT_CORE == 0` is guaranteed to observe `PR_SET_DUMPABLE == 0` too.
    // SAFETY: `PR_SET_DUMPABLE` takes one scalar argument (padded to 4 variadic
    // `c_ulong` args for `prctl(2)`) and updates only this process's dumpable flag.
    if unsafe {
        libc::prctl(
            libc::PR_SET_DUMPABLE,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } != 0
    {
        return Err(format!(
            "prctl(PR_SET_DUMPABLE): {}",
            std::io::Error::last_os_error()
        ));
    }
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `setrlimit` reads the initialized `rlimit` struct it is given;
    // lowering `RLIMIT_CORE` to zero requires no privilege.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } != 0 {
        return Err(format!(
            "setrlimit(RLIMIT_CORE): {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Validate that a raw NSS home directory is non-empty and absolute (`/`).
///
/// # Errors
/// Returns an error if `home` is empty or does not begin with `/`.
pub fn validate_home_dir(home: &[u8], user: &str) -> Result<OsString, String> {
    if home.is_empty() || home[0] != b'/' {
        return Err(format!("invalid home directory for {user}"));
    }
    Ok(OsString::from_vec(home.to_vec()))
}

/// Resolve a non-root local user account via thread-safe NSS (`getpwnam_r`).
///
/// # Errors
/// Returns an error if `user` contains a NUL byte, does not exist in NSS,
/// resolves to uid 0 (returning `uid0_refusal`), or has a missing or relative
/// home directory.
pub fn lookup_user(user: &str, uid0_refusal: &str) -> Result<User, String> {
    const INITIAL_BUF_LEN: usize = 4096;
    const MAX_BUF_LEN: usize = 1024 * 1024;
    let cname = CString::new(user).map_err(|_| "username contains a NUL".to_string())?;
    // SAFETY: `libc::passwd` is a C plain-old-data struct; all-zero bytes are
    // a valid initial representation overwritten by `getpwnam_r`.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0u8; INITIAL_BUF_LEN];
    loop {
        // SAFETY: `cname` is NUL-terminated, `pwd` and `result` are valid
        // writable out-parameters, and `buf` provides `buf.len()` writable
        // bytes cast to `*mut libc::c_char` (same 1-byte layout/alignment).
        let rc = unsafe {
            libc::getpwnam_r(
                cname.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::EINTR {
            continue;
        }
        if rc == libc::ERANGE {
            let Some(next_len) = buf.len().checked_mul(2).filter(|&n| n <= MAX_BUF_LEN) else {
                return Err(format!("no such user: {user}"));
            };
            buf.resize(next_len, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return Err(format!("no such user: {user}"));
        }
        break;
    }
    let dir = pwd.pw_dir;
    if dir.is_null() {
        return Err(format!("no home directory for {user}"));
    }
    // SAFETY: `getpwnam_r` returned 0 with non-null `result` pointing to `pwd`,
    // and `dir` is a non-null NUL-terminated string inside `buf` which stays
    // live until after `to_vec()`.
    let home = unsafe { std::ffi::CStr::from_ptr(dir).to_bytes().to_vec() };
    let uid = pwd.pw_uid;
    let gid = pwd.pw_gid;
    if uid == 0 {
        return Err(uid0_refusal.to_string());
    }
    let home = validate_home_dir(&home, user)?;
    Ok(User {
        uid,
        gid,
        name: cname,
        home,
    })
}

/// Become the target user permanently, immediately disable dumpability and
/// core dumps via [`harden_process`], clear all Linux capability sets, and
/// verify real/effective/saved/filesystem IDs, supplementary groups, and
/// capabilities.
///
/// Exact NSS supplementary-group equality is enforced only on the
/// [`EnterUserAction::DropPrivileges`] branch right after `initgroups`. When
/// the process is already running as the target user
/// ([`EnterUserAction::AlreadyTarget`]), supplementary groups may lag NSS or
/// include dynamic session groups, so only an unexpected `gid 0` supplementary
/// group is rejected while UID/GID/fsuid/fsgid and zero-capability checks stay
/// strict.
///
/// # Errors
/// Returns an error if credentials are mixed or mismatched, dropping
/// privileges fails, [`harden_process`] fails, clearing capabilities fails, or
/// post-drop verification detects any retained privilege or forbidden
/// supplementary group.
pub fn enter_user(pw: &User) -> Result<(), String> {
    // SAFETY: `getuid`, `geteuid`, `getgid`, and `getegid` take no arguments,
    // read only this process's own IDs, and always succeed.
    let (ruid, euid, rgid, egid) = unsafe {
        (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
        )
    };
    let action = classify_enter_user(ruid, euid, rgid, egid, pw.uid, pw.gid);
    enter_user_steps(
        action,
        || drop_privileges(pw),
        harden_process,
        clear_capabilities,
        |group_check| verify_credentials_with_groups(pw, group_check),
    )
}

fn enter_user_steps<DropFn, HardenFn, ClearCapsFn, VerifyFn>(
    action: EnterUserAction,
    drop_privs: DropFn,
    harden: HardenFn,
    clear_caps: ClearCapsFn,
    verify_creds: VerifyFn,
) -> Result<(), String>
where
    DropFn: FnOnce() -> Result<(), String>,
    HardenFn: FnOnce() -> Result<(), String>,
    ClearCapsFn: FnOnce() -> Result<(), String>,
    VerifyFn: FnOnce(GroupCheck) -> Result<(), String>,
{
    let group_check = match action {
        EnterUserAction::DropPrivileges => {
            drop_privs()?;
            // Disable dumpability immediately after setuid/setgid, before
            // clearing capabilities or running NSS `getgrouplist()`, closing
            // the `fs.suid_dumpable=1` exposure window across NSS lookup.
            harden()?;
            GroupCheck::ExactNss
        }
        EnterUserAction::AlreadyTarget => {
            harden()?;
            GroupCheck::NoUnexpectedRootGroup
        }
        EnterUserAction::Reject => return Err("mixed or wrong credentials".into()),
    };
    clear_caps()?;
    verify_creds(group_check)
}

/// Become the target user permanently: supplementary groups and gid before uid.
fn drop_privileges(pw: &User) -> Result<(), String> {
    // SAFETY: `pw.name` is a valid NUL-terminated C string and `pw.gid` is a scalar gid.
    if unsafe { libc::initgroups(pw.name.as_ptr(), pw.gid) } != 0 {
        return Err(format!("initgroups: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: `setgid` takes a scalar gid and mutates only this process's group IDs.
    if unsafe { libc::setgid(pw.gid) } != 0 {
        return Err(format!("setgid: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: `setuid` takes a scalar uid and mutates only this process's user IDs.
    if unsafe { libc::setuid(pw.uid) } != 0 {
        return Err(format!("setuid: {}", std::io::Error::last_os_error()));
    }
    // Checked rather than assumed: a drop that silently did not take would leave
    // every path below running as root.
    // SAFETY: `getuid`, `geteuid`, `getgid`, and `getegid` take no arguments,
    // read only this process's own credentials, and always succeed.
    let (ruid, euid, rgid, egid) = unsafe {
        (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
        )
    };
    if ruid != pw.uid || euid != pw.uid || rgid != pw.gid || egid != pw.gid {
        return Err("privilege drop did not take effect".into());
    }
    Ok(())
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// Clear effective, permitted, inheritable, and ambient Linux capability sets
/// for the current thread/process.
///
/// # Errors
/// Returns an error if `capset(2)` or `prctl(PR_CAP_AMBIENT_CLEAR_ALL)` fails.
pub fn clear_capabilities() -> Result<(), String> {
    let mut header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: `header` uses `_LINUX_CAPABILITY_VERSION_3` (`pid == 0` targets
    // the calling thread) and `data` has 2 initialized `CapData` elements as
    // required by `capset(2)`.
    let capset_rc = unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) };
    // SAFETY: `PR_CAP_AMBIENT_CLEAR_ALL` takes only zeroed scalar arguments
    // and clears this process's ambient capability set.
    let ambient_rc = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if capset_rc != 0 || ambient_rc != 0 {
        return Err("could not clear capabilities".into());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupCheck {
    /// Require the exact NSS supplementary group set (after `initgroups` on a
    /// root-to-user privilege drop).
    ExactNss,
    /// Already running as the target user without `initgroups`: tolerate
    /// drifted or dynamic non-root supplementary groups, rejecting only an
    /// unexpected `gid 0`.
    NoUnexpectedRootGroup,
}

/// Verify that real, effective, saved, and filesystem UIDs/GIDs and all Linux
/// capability sets match `pw` with zero retained privileges, and that no
/// unexpected `gid 0` supplementary group is held.
///
/// # Errors
/// Returns an error if any credential query fails, any UID/GID/fsuid/fsgid
/// differs from `pw`, an unexpected `gid 0` supplementary group is present, or
/// any effective, permitted, inheritable, or ambient capability remains set.
pub fn verify_credentials(pw: &User) -> Result<(), String> {
    verify_credentials_with_groups(pw, GroupCheck::NoUnexpectedRootGroup)
}

fn verify_credentials_with_groups(pw: &User, group_check: GroupCheck) -> Result<(), String> {
    let mut uids = [0 as libc::uid_t; 3];
    let mut gids = [0 as libc::gid_t; 3];
    // SAFETY: `uids` points to three writable `uid_t` slots for `getresuid`.
    let ruid_rc = unsafe { libc::getresuid(&mut uids[0], &mut uids[1], &mut uids[2]) };
    // SAFETY: `gids` points to three writable `gid_t` slots for `getresgid`.
    let rgid_rc = unsafe { libc::getresgid(&mut gids[0], &mut gids[1], &mut gids[2]) };
    if ruid_rc != 0 || rgid_rc != 0 || uids != [pw.uid; 3] || gids != [pw.gid; 3] {
        return Err("saved credentials retained".into());
    }
    // SAFETY: Passing `uid_t::MAX` / `gid_t::MAX` (-1) queries the current
    // filesystem UID/GID without modifying it.
    let fsuid = unsafe { libc::setfsuid(libc::uid_t::MAX) };
    // SAFETY: Passing `gid_t::MAX` (-1) queries the current fsgid without modifying it.
    let fsgid = unsafe { libc::setfsgid(libc::gid_t::MAX) };
    if fsuid as libc::uid_t != pw.uid || fsgid as libc::gid_t != pw.gid {
        return Err("filesystem credentials differ".into());
    }
    match group_check {
        GroupCheck::ExactNss => verify_groups(pw)?,
        GroupCheck::NoUnexpectedRootGroup => verify_no_unexpected_root_group(pw)?,
    }
    let mut header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: `header` uses `_LINUX_CAPABILITY_VERSION_3` and `data` provides
    // two writable `CapData` structs as required by `capget(2)`.
    let capget_rc = unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) };
    if capget_rc != 0
        || data
            .iter()
            .any(|x| x.effective != 0 || x.permitted != 0 || x.inheritable != 0)
    {
        return Err("capabilities retained".into());
    }
    for capability in 0..64u64 {
        // SAFETY: `PR_CAP_AMBIENT_IS_SET` inspects only this process's ambient
        // capability set for a scalar capability number.
        let held = unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_IS_SET as libc::c_ulong,
                capability as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if held > 0 {
            return Err("ambient capability retained".into());
        } else if held < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL) {
            return Err("could not inspect ambient capabilities".into());
        }
    }
    Ok(())
}

fn current_process_groups() -> Result<Vec<libc::gid_t>, String> {
    // SAFETY: a zero size queries the count and does not write through the null pointer.
    let actual_count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if actual_count < 0 {
        return Err("process groups unavailable".into());
    }
    let mut actual = vec![0; actual_count as usize];
    // SAFETY: `actual` has room for `actual_count` gids and stays live throughout the call.
    let n = unsafe { libc::getgroups(actual_count, actual.as_mut_ptr()) };
    if n < 0 {
        return Err("process groups unavailable".into());
    }
    actual.truncate(n as usize);
    Ok(actual)
}

fn account_nss_groups(pw: &User) -> Result<Vec<libc::gid_t>, String> {
    let mut count = 0;
    // SAFETY: `pw.name` is NUL-terminated; zero capacity asks for the group
    // count without writing through the null pointer.
    unsafe { libc::getgrouplist(pw.name.as_ptr(), pw.gid, std::ptr::null_mut(), &mut count) };
    if count <= 0 {
        return Err("account groups unavailable".into());
    }
    let mut expected = vec![0; count as usize];
    // SAFETY: `expected` has room for `count` gids and remains live throughout the call.
    if unsafe { libc::getgrouplist(pw.name.as_ptr(), pw.gid, expected.as_mut_ptr(), &mut count) }
        < 0
    {
        return Err("account groups changed".into());
    }
    expected.truncate(count as usize);
    Ok(expected)
}

fn check_group_lists(
    actual: &[libc::gid_t],
    expected: &[libc::gid_t],
    mode: GroupCheck,
) -> Result<(), String> {
    match mode {
        GroupCheck::ExactNss => {
            let mut actual_sorted = actual.to_vec();
            let mut expected_sorted = expected.to_vec();
            actual_sorted.sort_unstable();
            actual_sorted.dedup();
            expected_sorted.sort_unstable();
            expected_sorted.dedup();
            if actual_sorted != expected_sorted {
                return Err("supplementary groups differ".into());
            }
            Ok(())
        }
        GroupCheck::NoUnexpectedRootGroup => {
            if actual.contains(&0) && !expected.contains(&0) {
                return Err("unexpected root supplementary group".into());
            }
            Ok(())
        }
    }
}

fn verify_groups(pw: &User) -> Result<(), String> {
    let expected = account_nss_groups(pw)?;
    let actual = current_process_groups()?;
    check_group_lists(&actual, &expected, GroupCheck::ExactNss)
}

fn verify_no_unexpected_root_group(pw: &User) -> Result<(), String> {
    let actual = current_process_groups()?;
    if !actual.contains(&0) {
        return Ok(());
    }
    let expected = account_nss_groups(pw)?;
    check_group_lists(&actual, &expected, GroupCheck::NoUnexpectedRootGroup)
}

/// Snapshot of credentials and Linux capability masks used to decide whether a
/// process is privileged (and must therefore ignore environment overrides).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessPrivilege {
    /// Real, effective, and saved UIDs (`getresuid`).
    pub uids: [libc::uid_t; 3],
    /// Real, effective, and saved GIDs (`getresgid`).
    pub gids: [libc::gid_t; 3],
    /// `getauxval(AT_SECURE)` value.
    pub at_secure: libc::c_ulong,
    /// Effective Linux capability bitmask.
    pub cap_eff: u64,
    /// Permitted Linux capability bitmask.
    pub cap_prm: u64,
    /// Ambient Linux capability bitmask.
    pub cap_amb: u64,
}

/// Pure classifier for [`ProcessPrivilege`]: returns `true` if any UID/GID is
/// 0 or mismatched across real/effective/saved, if `AT_SECURE` is nonzero, or
/// if any effective, permitted, or ambient capability is present.
#[must_use]
pub fn is_privileged_state(state: &ProcessPrivilege) -> bool {
    state.uids.contains(&0)
        || state.uids[0] != state.uids[1]
        || state.uids[0] != state.uids[2]
        || state.gids.contains(&0)
        || state.gids[0] != state.gids[1]
        || state.gids[0] != state.gids[2]
        || state.at_secure != 0
        || state.cap_eff != 0
        || state.cap_prm != 0
        || state.cap_amb != 0
}

/// Inspect the current process's real/effective/saved IDs, `AT_SECURE`, and
/// effective/permitted/ambient capabilities. Returns `None` if any probe fails.
#[must_use]
pub fn current_process_privilege() -> Option<ProcessPrivilege> {
    let mut uids = [0 as libc::uid_t; 3];
    let mut gids = [0 as libc::gid_t; 3];
    // SAFETY: `uids` points to three valid writable `uid_t` slots for `getresuid`.
    if unsafe { libc::getresuid(&mut uids[0], &mut uids[1], &mut uids[2]) } != 0 {
        return None;
    }
    // SAFETY: `gids` points to three valid writable `gid_t` slots for `getresgid`.
    if unsafe { libc::getresgid(&mut gids[0], &mut gids[1], &mut gids[2]) } != 0 {
        return None;
    }
    // SAFETY: `getauxval` takes a scalar auxv key and returns 0 when absent.
    let at_secure = unsafe { libc::getauxval(libc::AT_SECURE) };

    let mut header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: `header` uses `_LINUX_CAPABILITY_VERSION_3` and `data` has 2
    // `CapData` elements as required by `capget(2)`.
    if unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } != 0 {
        return None;
    }
    let cap_eff = u64::from(data[0].effective) | (u64::from(data[1].effective) << 32);
    let cap_prm = u64::from(data[0].permitted) | (u64::from(data[1].permitted) << 32);

    let mut cap_amb = 0u64;
    for capability in 0..64u64 {
        // SAFETY: `PR_CAP_AMBIENT_IS_SET` inspects only this process's ambient
        // set for a scalar capability number.
        let held = unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_IS_SET as libc::c_ulong,
                capability as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if held > 0 {
            cap_amb |= 1u64 << capability;
        } else if held < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL) {
            return None;
        }
    }

    Some(ProcessPrivilege {
        uids,
        gids,
        at_secure,
        cap_eff,
        cap_prm,
        cap_amb,
    })
}

/// Whether this process holds privilege that the environment must not steer.
/// Fails closed (`true`) if credentials or capabilities cannot be inspected.
#[must_use]
pub fn privileged() -> bool {
    current_process_privilege().is_none_or(|state| is_privileged_state(&state))
}

/// Verified read-only directory walker for a user's `~/.local/share/keyrings`.
///
/// Walks `/` -> `home` -> `.local` -> `share` -> `keyrings` component by
/// component with `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, with one
/// narrow verified exception for OSTree's root-owned top-level `/home` symlink
/// targeting `var/home` or `/var/home`.
pub mod home_keyrings {
    use std::ffi::{CStr, CString, OsStr};
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Component, Path};

    /// Outcome of opening and verifying `<home>/.local/share/keyrings`.
    pub enum KeyringsDir {
        /// Every ancestor, `home`, and `.local/share/keyrings` passed verification.
        Verified(OwnedFd, libc::uid_t),
        /// Every existing ancestor (and `home` once reached) passed verification,
        /// and a subsequent component failed with `ENOENT`.
        Absent,
        /// Verification rejected a symlink, owner, mode, file type, path shape,
        /// or non-`ENOENT` I/O error.
        Rejected,
    }

    /// Outcome of inspecting one direct child inside a verified `keyrings` directory.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum EntryCheck {
        /// Entry exists with the expected file type and owner UID.
        Present,
        /// Entry failed with `ENOENT`.
        Absent,
        /// Entry is a symlink, wrong type, wrong owner, or hit another I/O error.
        Rejected,
    }

    /// Summary of legacy GNOME `login.keyring` vs oo7 markers under a user's home.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum HomeKeyringProbe {
        /// Verified walk found `login.keyring` and confirmed oo7 markers are absent.
        LegacyGnome,
        /// Verified walk found oo7 (`v1/` directory or `login.keyring.migrated`).
        Oo7,
        /// Verified walk confirmed neither `login.keyring` nor oo7 markers exist
        /// (including an absent `.local/share/keyrings`).
        Absent,
        /// Walk or entry check failed verification (symlink, wrong owner/mode,
        /// `EACCES` on root-squashed NFS, or other I/O error).
        Rejected,
    }

    fn fstat_fd(fd: libc::c_int) -> Option<libc::stat> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `st` provides writable storage for `fstat` and is assumed
        // initialized only when `fstat` returns 0.
        if unsafe { libc::fstat(fd, st.as_mut_ptr()) } != 0 {
            return None;
        }
        // SAFETY: `fstat` returned 0 and initialized `st`.
        Some(unsafe { st.assume_init() })
    }

    /// Parse `/proc/self/uid_map` and return true ONLY when `uid` is unmapped in
    /// the current user namespace AND identity-mapped root (`inside == 0` mapped to
    /// `outside == 0`) is absent. Fails closed (`false`) on empty, malformed,
    /// zero-length, or overflowing maps, so `nobody` (65534) is never trusted on
    /// normal hosts (`0 0 4294967295`) or root-mapped containers (`0 0 65536`),
    /// while allowing unmapped host `/` in both 1-level (`0 1000 1`) and 2-level
    /// nested non-root user namespaces (`1000 0 1`, where `outside == 0` is the
    /// intermediate setup userns rather than `init_user_ns`).
    #[must_use]
    pub fn is_unmapped_userns_root_in_map(uid: u32, uid_map: &str) -> bool {
        let mut saw_entry = false;
        let mut uid_is_mapped = false;
        let mut identity_root_is_mapped = false;
        for line in uid_map.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut fields = trimmed.split_whitespace();
            let (Some(inside), Some(outside), Some(len), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return false;
            };
            let (Ok(inside), Ok(outside), Ok(len)) = (
                inside.parse::<u32>(),
                outside.parse::<u32>(),
                len.parse::<u32>(),
            ) else {
                return false;
            };
            if len == 0 {
                return false;
            }
            let inside_end = u64::from(inside) + u64::from(len);
            let outside_end = u64::from(outside) + u64::from(len);
            if inside_end > u64::from(u32::MAX) + 1 || outside_end > u64::from(u32::MAX) + 1 {
                return false;
            }
            saw_entry = true;
            let uid64 = u64::from(uid);
            if uid64 >= u64::from(inside) && uid64 < inside_end {
                uid_is_mapped = true;
            }
            if inside == 0 && outside == 0 {
                identity_root_is_mapped = true;
            }
        }
        saw_entry && !uid_is_mapped && !identity_root_is_mapped
    }

    fn is_unmapped_userns_root(uid: libc::uid_t) -> bool {
        let Ok(uid_map) = std::fs::read_to_string("/proc/self/uid_map") else {
            return false;
        };
        is_unmapped_userns_root_in_map(uid, &uid_map)
    }

    fn verify_ancestors(
        ancestors: &[(libc::uid_t, libc::mode_t)],
        owner_uid: Option<libc::uid_t>,
        accepted_root_uid: libc::uid_t,
    ) -> bool {
        for &(anc_uid, anc_mode) in ancestors {
            let sticky = (anc_mode & libc::S_ISVTX) != 0;
            if owner_uid == Some(anc_uid) {
                if (anc_mode & 0o002) != 0 && !sticky {
                    return false;
                }
            } else if anc_uid == accepted_root_uid {
                if (anc_mode & 0o022) != 0 && !sticky {
                    return false;
                }
            } else {
                return false;
            }
        }
        true
    }

    /// Verify and traverse an OSTree top-level `/home -> var/home` (or
    /// `/var/home`) symlink relative to `root_fd`.
    ///
    /// Opens the symlink inode itself (`O_PATH | O_NOFOLLOW | O_CLOEXEC`),
    /// checks `S_IFLNK`, root ownership (`accepted_root_uid`), and exact
    /// canonical target (`var/home` or `/var/home`) via `readlinkat(link_fd, "")`,
    /// then walks `var` and `var/home` under `root_fd` with
    /// `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, root ownership, and
    /// non-group/world-writable mode (`(mode & 0o022) == 0`).
    fn open_verified_ostree_home(
        root_fd: &OwnedFd,
        accepted_root_uid: libc::uid_t,
    ) -> Option<OwnedFd> {
        // SAFETY: `root_fd` is an open directory fd and `c"home"` is a static
        // NUL-terminated single filename. `O_PATH | O_NOFOLLOW` opens the
        // symlink inode itself without dereferencing it.
        let raw_link = unsafe {
            libc::openat(
                root_fd.as_raw_fd(),
                c"home".as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_link < 0 {
            return None;
        }
        // SAFETY: `raw_link` is a newly created descriptor owned exclusively here.
        let link_fd = unsafe { OwnedFd::from_raw_fd(raw_link) };
        let link_st = fstat_fd(link_fd.as_raw_fd())?;
        if (link_st.st_mode & libc::S_IFMT) != libc::S_IFLNK || link_st.st_uid != accepted_root_uid
        {
            return None;
        }
        let mut target_buf = [0u8; 32];
        // SAFETY: `link_fd` is an `O_PATH | O_NOFOLLOW` symlink fd; Linux
        // `readlinkat(fd, "", buf, len)` reads that exact symlink inode's target
        // into `target_buf` without TOCTOU.
        let len = unsafe {
            libc::readlinkat(
                link_fd.as_raw_fd(),
                c"".as_ptr(),
                target_buf.as_mut_ptr().cast::<libc::c_char>(),
                target_buf.len(),
            )
        };
        if len < 0 {
            return None;
        }
        let len = usize::try_from(len).ok()?;
        if len >= target_buf.len() || !super::is_ostree_var_home_target(&target_buf[..len]) {
            return None;
        }
        let mut cur_raw_dir = root_fd.as_raw_fd();
        let mut owned_dir: Option<OwnedFd> = None;
        for comp in [c"var", c"home"] {
            // SAFETY: `cur_raw_dir` is an open directory fd (either `root_fd` or
            // `owned_dir`, both live across the call) and `comp` is a static
            // NUL-terminated single filename.
            let raw_next = unsafe {
                libc::openat(
                    cur_raw_dir,
                    comp.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw_next < 0 {
                return None;
            }
            // SAFETY: `raw_next` is a newly created descriptor owned exclusively here.
            let next_fd = unsafe { OwnedFd::from_raw_fd(raw_next) };
            let st = fstat_fd(next_fd.as_raw_fd())?;
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                || st.st_uid != accepted_root_uid
                || (st.st_mode & 0o022) != 0
            {
                return None;
            }
            cur_raw_dir = next_fd.as_raw_fd();
            owned_dir = Some(next_fd);
        }
        owned_dir
    }

    /// Walk `/` -> `home` -> `.local` -> `share` -> `keyrings` component by
    /// component without following symlinks, except a verified root-owned
    /// top-level OSTree `/home -> var/home` (or `/var/home`) symlink whose
    /// `var` and `var/home` directories are non-symlink, root-owned, and not
    /// group/world-writable.
    #[must_use]
    pub fn open_verified_keyrings_dir(home: &Path, expected_uid: Option<u32>) -> KeyringsDir {
        // SAFETY: `c"/"` is a static NUL-terminated path and `O_PATH` takes no mode.
        let raw_root = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_root < 0 {
            return KeyringsDir::Rejected;
        }
        // SAFETY: `raw_root` is a newly created descriptor owned exclusively here.
        let root_fd = unsafe { OwnedFd::from_raw_fd(raw_root) };
        let Some(root_st) = fstat_fd(root_fd.as_raw_fd()) else {
            return KeyringsDir::Rejected;
        };
        let accepted_root_uid = if root_st.st_uid == 0 {
            0
        } else if is_unmapped_userns_root(root_st.st_uid) {
            root_st.st_uid
        } else {
            return KeyringsDir::Rejected;
        };
        open_verified_keyrings_dir_from_root(root_fd, accepted_root_uid, home, expected_uid)
    }

    /// Root-parameterized core of [`open_verified_keyrings_dir`].
    ///
    /// Walks `home` (which must be absolute without `..`) starting from
    /// `root_fd`, treating `accepted_root_uid` as the trusted system/root owner
    /// for root-owned ancestors and the OSTree `/home -> var/home` symlink.
    ///
    /// Callers MUST verify `root_fd`'s owner UID before calling this helper
    /// (as [`open_verified_keyrings_dir`] does for `/`); this function checks
    /// only `root_fd`'s directory type and non-group/world-writable mode so
    /// tests can pass a synthetic unprivileged root directory.
    #[doc(hidden)]
    #[must_use]
    pub fn open_verified_keyrings_dir_from_root(
        root_fd: OwnedFd,
        accepted_root_uid: libc::uid_t,
        home: &Path,
        expected_uid: Option<u32>,
    ) -> KeyringsDir {
        if !home.is_absolute() {
            return KeyringsDir::Rejected;
        }
        let mut parts = Vec::new();
        for component in home.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(part) => parts.push(part),
                Component::ParentDir | Component::Prefix(_) => return KeyringsDir::Rejected,
            }
        }
        if parts.is_empty() {
            return KeyringsDir::Rejected;
        }

        let Some(root_st) = fstat_fd(root_fd.as_raw_fd()) else {
            return KeyringsDir::Rejected;
        };
        if (root_st.st_mode & libc::S_IFMT) != libc::S_IFDIR || (root_st.st_mode & 0o022) != 0 {
            return KeyringsDir::Rejected;
        }

        let mut cur_fd = root_fd;
        let last_idx = parts.len() - 1;
        let mut ancestors = Vec::with_capacity(last_idx);
        let mut home_st = None;
        for (idx, part) in parts.into_iter().enumerate() {
            let Ok(comp_c) = CString::new(part.as_bytes()) else {
                return KeyringsDir::Rejected;
            };
            // SAFETY: `cur_fd` is an open directory fd and `comp_c` is a valid
            // NUL-terminated single filename (no slashes or `..`).
            let raw_next = unsafe {
                libc::openat(
                    cur_fd.as_raw_fd(),
                    comp_c.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw_next < 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if idx == 0
                    && idx < last_idx
                    && part == OsStr::new("home")
                    && matches!(err, Some(libc::ELOOP | libc::ENOTDIR))
                {
                    let Some(ostree_home_fd) =
                        open_verified_ostree_home(&cur_fd, accepted_root_uid)
                    else {
                        return KeyringsDir::Rejected;
                    };
                    cur_fd = ostree_home_fd;
                    continue;
                }
                if err == Some(libc::ENOENT)
                    && verify_ancestors(&ancestors, expected_uid, accepted_root_uid)
                {
                    return KeyringsDir::Absent;
                }
                return KeyringsDir::Rejected;
            }
            // SAFETY: `raw_next` is a newly created descriptor owned exclusively here.
            let next_fd = unsafe { OwnedFd::from_raw_fd(raw_next) };
            let Some(st) = fstat_fd(next_fd.as_raw_fd()) else {
                return KeyringsDir::Rejected;
            };
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return KeyringsDir::Rejected;
            }
            if idx == last_idx {
                home_st = Some(st);
            } else {
                ancestors.push((st.st_uid, st.st_mode));
            }
            cur_fd = next_fd;
        }

        let Some(home_st) = home_st else {
            return KeyringsDir::Rejected;
        };
        let owner_uid = match expected_uid {
            Some(uid) => {
                if home_st.st_uid != uid {
                    return KeyringsDir::Rejected;
                }
                uid
            }
            None => home_st.st_uid,
        };
        if (home_st.st_mode & 0o002) != 0 {
            return KeyringsDir::Rejected;
        }
        if !verify_ancestors(&ancestors, Some(owner_uid), accepted_root_uid) {
            return KeyringsDir::Rejected;
        }

        for comp in [c".local", c"share", c"keyrings"] {
            // SAFETY: `cur_fd` is an open directory fd and `comp` is a static
            // NUL-terminated single filename.
            let raw_next = unsafe {
                libc::openat(
                    cur_fd.as_raw_fd(),
                    comp.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw_next < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                    return KeyringsDir::Absent;
                }
                return KeyringsDir::Rejected;
            }
            // SAFETY: `raw_next` is a newly created descriptor owned exclusively here.
            let next_fd = unsafe { OwnedFd::from_raw_fd(raw_next) };
            let Some(st) = fstat_fd(next_fd.as_raw_fd()) else {
                return KeyringsDir::Rejected;
            };
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                || st.st_uid != owner_uid
                || (st.st_mode & 0o002) != 0
            {
                return KeyringsDir::Rejected;
            }
            cur_fd = next_fd;
        }

        KeyringsDir::Verified(cur_fd, owner_uid)
    }

    /// Inspect one direct child of a verified `keyrings` directory fd using
    /// `O_PATH | O_NOFOLLOW | O_CLOEXEC`, so symlinks are never traversed and
    /// FIFOs/devices are never opened, and confirm exact file type and owner UID.
    #[must_use]
    pub fn verified_keyring_entry(
        keyrings_fd: &OwnedFd,
        leaf: &CStr,
        owner_uid: libc::uid_t,
        want_type: libc::mode_t,
    ) -> EntryCheck {
        // SAFETY: `keyrings_fd` is a verified open directory fd and `leaf` is a
        // NUL-terminated single filename.
        let raw = unsafe {
            libc::openat(
                keyrings_fd.as_raw_fd(),
                leaf.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                return EntryCheck::Absent;
            }
            return EntryCheck::Rejected;
        }
        // SAFETY: `raw` is a newly created descriptor owned exclusively here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let Some(st) = fstat_fd(fd.as_raw_fd()) else {
            return EntryCheck::Rejected;
        };
        if (st.st_mode & libc::S_IFMT) == want_type && st.st_uid == owner_uid {
            EntryCheck::Present
        } else {
            EntryCheck::Rejected
        }
    }

    /// Classify a verified [`KeyringsDir`] into legacy GNOME `login.keyring`,
    /// oo7 (`v1/` or `login.keyring.migrated`), genuinely absent, or rejected.
    #[must_use]
    pub fn probe_home_keyrings_in_dir(dir: KeyringsDir) -> HomeKeyringProbe {
        let (dir_fd, owner_uid) = match dir {
            KeyringsDir::Verified(dir_fd, owner_uid) => (dir_fd, owner_uid),
            KeyringsDir::Absent => return HomeKeyringProbe::Absent,
            KeyringsDir::Rejected => return HomeKeyringProbe::Rejected,
        };
        let v1 = verified_keyring_entry(&dir_fd, c"v1", owner_uid, libc::S_IFDIR);
        let migrated =
            verified_keyring_entry(&dir_fd, c"login.keyring.migrated", owner_uid, libc::S_IFREG);
        if v1 == EntryCheck::Present || migrated == EntryCheck::Present {
            return HomeKeyringProbe::Oo7;
        }
        let login = verified_keyring_entry(&dir_fd, c"login.keyring", owner_uid, libc::S_IFREG);
        if login == EntryCheck::Rejected
            || v1 == EntryCheck::Rejected
            || migrated == EntryCheck::Rejected
        {
            return HomeKeyringProbe::Rejected;
        }
        if login == EntryCheck::Present {
            HomeKeyringProbe::LegacyGnome
        } else {
            HomeKeyringProbe::Absent
        }
    }

    /// Probe whether `home` (owned by `uid`) holds a legacy GNOME
    /// `login.keyring`, an oo7 keyring, neither, or an unverifiable path.
    #[must_use]
    pub fn probe_home_keyrings_for_uid(home: &Path, uid: u32) -> HomeKeyringProbe {
        probe_home_keyrings_in_dir(open_verified_keyrings_dir(home, Some(uid)))
    }
}

/// Return `true` only when `target` is literally `var/home` or `/var/home`.
///
/// Compares the two path components separately so `.rodata` never contains an
/// unterminated `/var/home` byte sequence that LLVM string placement can abut
/// against a `/`-prefixed literal (forming `/home/` and tripping the release
/// ELF builder-path scanner).
fn is_ostree_var_home_target(target: &[u8]) -> bool {
    let rel = target.strip_prefix(b"/").unwrap_or(target);
    let mut parts = rel.split(|&b| b == b'/');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(b"var"), Some(b"home"), None)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_enter_user_covers_root_target_and_mixed_credentials() {
        assert_eq!(
            classify_enter_user(0, 0, 0, 0, 1000, 1000),
            EnterUserAction::DropPrivileges
        );
        assert_eq!(
            classify_enter_user(0, 0, 1000, 1000, 1000, 1000),
            EnterUserAction::DropPrivileges
        );
        assert_eq!(
            classify_enter_user(1000, 1000, 1000, 1000, 1000, 1000),
            EnterUserAction::AlreadyTarget
        );
        for (ruid, euid, rgid, egid) in [
            (0, 1000, 1000, 1000),
            (1000, 0, 1000, 1000),
            (1000, 1000, 0, 1000),
            (1001, 1001, 1000, 1000),
        ] {
            assert_eq!(
                classify_enter_user(ruid, euid, rgid, egid, 1000, 1000),
                EnterUserAction::Reject
            );
        }
    }

    #[test]
    fn privilege_detection_catches_saved_ids_at_secure_and_capabilities() {
        let base = ProcessPrivilege {
            uids: [1000, 1000, 1000],
            gids: [1000, 1000, 1000],
            at_secure: 0,
            cap_eff: 0,
            cap_prm: 0,
            cap_amb: 0,
        };
        assert!(!is_privileged_state(&base));
        for case in [
            ProcessPrivilege {
                uids: [0, 1000, 1000],
                ..base
            },
            ProcessPrivilege {
                uids: [1000, 0, 1000],
                ..base
            },
            ProcessPrivilege {
                uids: [1000, 1000, 0],
                ..base
            },
            ProcessPrivilege {
                uids: [1000, 1001, 1001],
                ..base
            },
            ProcessPrivilege {
                gids: [1000, 1000, 0],
                ..base
            },
            ProcessPrivilege {
                gids: [1000, 1001, 1000],
                ..base
            },
            ProcessPrivilege {
                at_secure: 1,
                ..base
            },
            ProcessPrivilege { cap_eff: 1, ..base },
            ProcessPrivilege { cap_prm: 2, ..base },
            ProcessPrivilege { cap_amb: 4, ..base },
        ] {
            assert!(is_privileged_state(&case));
        }
    }

    #[test]
    fn ostree_var_home_target_matches_only_canonical_spellings() {
        assert!(is_ostree_var_home_target(b"var/home"));
        assert!(is_ostree_var_home_target(b"/var/home"));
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
            b"/home",
        ] {
            assert!(
                !is_ostree_var_home_target(rejected),
                "unexpected match for {rejected:?}"
            );
        }
    }

    #[test]
    fn lookup_user_rejects_root_and_nul_and_validates_home_dir() {
        assert!(lookup_user("bad\0name", "no root").is_err());
        let err = lookup_user("root", "refusing uid 0").unwrap_err();
        assert_eq!(err, "refusing uid 0");
        assert!(validate_home_dir(b"", "alice").is_err());
        assert!(validate_home_dir(b"relative/home", "alice").is_err());
        assert_eq!(
            validate_home_dir(b"/home/alice", "alice").unwrap(),
            OsString::from("/home/alice")
        );
    }

    #[test]
    fn harden_process_disables_dumpable_and_core_dumps_in_child() {
        const ENV_KEY: &str = "IRLUME_TEST_HELPER_PRIV_HARDEN";
        if std::env::var_os(ENV_KEY).is_some() {
            harden_process().expect("harden_process");
            // SAFETY: `PR_GET_DUMPABLE` reads only this process's own flag.
            let dumpable = unsafe {
                libc::prctl(
                    libc::PR_GET_DUMPABLE,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
            assert_eq!(dumpable, 0);
            let mut limit = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            // SAFETY: `limit` is valid writable storage for `getrlimit`.
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
            assert_eq!(limit.rlim_cur, 0);
            assert_eq!(limit.rlim_max, 0);
            println!("helper-priv-harden-passed");
            return;
        }
        let exe = std::env::current_exe().expect("current test binary");
        let out = std::process::Command::new(&exe)
            .args([
                "helper_priv::tests::harden_process_disables_dumpable_and_core_dumps_in_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ENV_KEY, "1")
            .output()
            .expect("spawn child test");
        assert!(
            out.status.success(),
            "child failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("helper-priv-harden-passed"));
    }

    #[test]
    fn already_target_allows_drifted_non_root_groups_and_rejects_unexpected_gid_zero() {
        // Exact NSS mode (used after root->user `initgroups`) requires an exact match.
        assert!(check_group_lists(&[1000, 100], &[100, 1000], GroupCheck::ExactNss).is_ok());
        assert!(check_group_lists(&[1000, 100, 100], &[100, 1000], GroupCheck::ExactNss).is_ok());
        assert!(check_group_lists(&[1000], &[1000, 44], GroupCheck::ExactNss).is_err());
        assert!(check_group_lists(&[1000, 999], &[1000], GroupCheck::ExactNss).is_err());
        assert!(check_group_lists(&[1000, 0], &[1000], GroupCheck::ExactNss).is_err());

        // AlreadyTarget mode tolerates newly added NSS groups not yet in the
        // session and dynamic non-root supplementary groups, while rejecting
        // unexpected gid 0.
        assert!(
            check_group_lists(&[1000], &[1000, 44], GroupCheck::NoUnexpectedRootGroup).is_ok(),
            "newly added NSS group must not block unprivileged self-mode"
        );
        assert!(
            check_group_lists(
                &[1000, 999, 1050],
                &[1000],
                GroupCheck::NoUnexpectedRootGroup
            )
            .is_ok(),
            "dynamic non-root supplementary groups must not block unprivileged self-mode"
        );
        assert!(
            check_group_lists(&[1000, 0], &[1000, 0], GroupCheck::NoUnexpectedRootGroup).is_ok(),
            "gid 0 explicitly in NSS list is permitted"
        );
        let err = check_group_lists(&[1000, 0], &[1000, 44], GroupCheck::NoUnexpectedRootGroup)
            .expect_err("unexpected gid 0 must be rejected");
        assert!(err.contains("root supplementary group"), "{err}");
    }

    #[test]
    fn enter_user_steps_hardens_immediately_after_drop_before_caps_and_verify() {
        use std::cell::RefCell;

        let trace = RefCell::new(Vec::new());
        enter_user_steps(
            EnterUserAction::DropPrivileges,
            || {
                trace.borrow_mut().push("drop");
                Ok(())
            },
            || {
                trace.borrow_mut().push("harden");
                Ok(())
            },
            || {
                trace.borrow_mut().push("clear_caps");
                Ok(())
            },
            |mode| {
                assert_eq!(mode, GroupCheck::ExactNss);
                trace.borrow_mut().push("verify");
                Ok(())
            },
        )
        .expect("drop sequence succeeds");
        assert_eq!(
            trace.into_inner(),
            vec!["drop", "harden", "clear_caps", "verify"]
        );

        // Failure in harden_process stops before capability clearing and NSS verification.
        let halted = RefCell::new(Vec::new());
        let err = enter_user_steps(
            EnterUserAction::DropPrivileges,
            || {
                halted.borrow_mut().push("drop");
                Ok(())
            },
            || {
                halted.borrow_mut().push("harden");
                Err("prctl failed".into())
            },
            || {
                halted.borrow_mut().push("clear_caps");
                Ok(())
            },
            |_| {
                halted.borrow_mut().push("verify");
                Ok(())
            },
        )
        .expect_err("harden failure must propagate");
        assert_eq!(err, "prctl failed");
        assert_eq!(halted.into_inner(), vec!["drop", "harden"]);

        // Self-mode also hardens before clearing capabilities and verifying credentials.
        let self_trace = RefCell::new(Vec::new());
        enter_user_steps(
            EnterUserAction::AlreadyTarget,
            || {
                self_trace.borrow_mut().push("drop");
                Ok(())
            },
            || {
                self_trace.borrow_mut().push("harden");
                Ok(())
            },
            || {
                self_trace.borrow_mut().push("clear_caps");
                Ok(())
            },
            |mode| {
                assert_eq!(mode, GroupCheck::NoUnexpectedRootGroup);
                self_trace.borrow_mut().push("verify");
                Ok(())
            },
        )
        .expect("already-target sequence succeeds");
        assert_eq!(
            self_trace.into_inner(),
            vec!["harden", "clear_caps", "verify"]
        );

        // Reject stops before running any step.
        let rejected_trace = RefCell::new(Vec::new());
        assert!(enter_user_steps(
            EnterUserAction::Reject,
            || {
                rejected_trace.borrow_mut().push("drop");
                Ok(())
            },
            || {
                rejected_trace.borrow_mut().push("harden");
                Ok(())
            },
            || {
                rejected_trace.borrow_mut().push("clear_caps");
                Ok(())
            },
            |_| {
                rejected_trace.borrow_mut().push("verify");
                Ok(())
            },
        )
        .is_err());
        assert!(rejected_trace.into_inner().is_empty());
    }

    #[test]
    fn enter_user_disables_dumpable_in_child() {
        const ENV_KEY: &str = "IRLUME_TEST_HELPER_PRIV_ENTER_USER_DUMPABLE";
        if std::env::var_os(ENV_KEY).is_some() {
            // SAFETY: `getuid` reads only this process's own uid.
            let uid = unsafe { libc::getuid() };
            if uid == 0 {
                println!("helper-priv-enter-user-skipped-root");
                return;
            }
            // Resolve the current user via getpwuid_r.
            // SAFETY: `libc::passwd` is C POD initialized by `getpwuid_r`.
            let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            let mut buf = vec![0u8; 4096];
            loop {
                // SAFETY: `pwd`, `result`, and `buf` are valid writable buffers.
                let rc = unsafe {
                    libc::getpwuid_r(
                        uid,
                        &mut pwd,
                        buf.as_mut_ptr().cast::<libc::c_char>(),
                        buf.len(),
                        &mut result,
                    )
                };
                if rc == libc::EINTR {
                    continue;
                }
                if rc == libc::ERANGE {
                    assert!(
                        buf.len() < 1024 * 1024,
                        "getpwuid_r ERANGE buffer exceeded 1 MiB cap"
                    );
                    buf.resize(buf.len() * 2, 0);
                    continue;
                }
                assert_eq!(rc, 0, "getpwuid_r failed: {rc}");
                assert!(!result.is_null(), "current uid {uid} not found");
                assert!(!pwd.pw_name.is_null(), "current uid {uid} has null pw_name");
                break;
            }
            // SAFETY: `pwd.pw_name` is NUL-terminated inside `buf`.
            let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }
                .to_str()
                .expect("UTF-8 username")
                .to_owned();
            let current = lookup_user(&name, "uid 0").expect("lookup current user");

            // Start with dumpable=1 to verify `enter_user` explicitly clears it.
            // SAFETY: `PR_SET_DUMPABLE` takes scalar arguments for this process.
            let set_rc = unsafe {
                libc::prctl(
                    libc::PR_SET_DUMPABLE,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
            assert_eq!(set_rc, 0);
            // SAFETY: `PR_GET_DUMPABLE` reads only this process's own flag.
            let before = unsafe {
                libc::prctl(
                    libc::PR_GET_DUMPABLE,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
            assert_eq!(before, 1);

            enter_user(&current).expect("enter_user");

            // SAFETY: `PR_GET_DUMPABLE` reads only this process's own flag.
            let dumpable = unsafe {
                libc::prctl(
                    libc::PR_GET_DUMPABLE,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
            assert_eq!(dumpable, 0, "enter_user must disable PR_GET_DUMPABLE");
            let mut rlim = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            // SAFETY: `rlim` is a valid writable `libc::rlimit` struct.
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut rlim) }, 0);
            assert_eq!(rlim.rlim_cur, 0, "enter_user must zero RLIMIT_CORE soft");
            assert_eq!(rlim.rlim_max, 0, "enter_user must zero RLIMIT_CORE hard");

            // A follow-up `harden_process()` (as callers keep) must remain idempotent.
            harden_process().expect("follow-up harden_process");
            // SAFETY: `PR_GET_DUMPABLE` reads only this process's own flag.
            let dumpable_after = unsafe {
                libc::prctl(
                    libc::PR_GET_DUMPABLE,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
            assert_eq!(dumpable_after, 0);
            println!("helper-priv-enter-user-passed");
            return;
        }
        let exe = std::env::current_exe().expect("current test binary");
        let out = std::process::Command::new(&exe)
            .args([
                "helper_priv::tests::enter_user_disables_dumpable_in_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(ENV_KEY, "1")
            .output()
            .expect("spawn child test");
        assert!(
            out.status.success(),
            "child failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("helper-priv-enter-user-passed")
                || stdout.contains("helper-priv-enter-user-skipped-root"),
            "unexpected child output: {stdout}"
        );
    }
}
