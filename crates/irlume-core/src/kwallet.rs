// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The KDE wallet key: what `ksecretd` actually accepts, and how to derive it.
//!
//! KDE's secret store never sees the login password. `pam_kwallet5` runs the
//! password through PBKDF2 and hands `ksecretd` the resulting bytes over a
//! pipe; `ksecretd`'s `waitForHash()` reads exactly [`KEY_LEN`] of them and
//! opens the wallet with that. The password is only the KDF input, and it is
//! discarded before the daemon is reached.
//!
//! That is why this module exists. Sealing the derived key instead of the login
//! password removes the password from the sealed envelope entirely, with no
//! wallet re-key and no migration of the wallet itself: the wallet stays keyed
//! to the same bytes it always was, and a typed password still opens it through
//! the normal `pam_kwallet5` path because the KDF input is unchanged. A leaked
//! envelope then yields a wallet key, which is useless anywhere else, instead of
//! a Unix password that is not.
//!
//! GNOME has no equivalent. `pam_gnome_keyring` passes the password string
//! itself and `gkd_login_unlock()` builds the credential from that string, so
//! there is no derived intermediate for us to seal in its place. See #250.
//!
//! Every constant here is a wire-format constant shared with software we do not
//! ship. Changing one silently produces a key that `ksecretd` rejects, so each
//! cites its source.

use irlume_common::{Error, Result};
use std::path::Path;
use zeroize::Zeroizing;

// The wire constants live in irlume-common so the handoff helper can use them
// without this crate's TPM and inference dependencies, and so both sides of the
// handoff read one definition.
pub use irlume_common::kwallet_wire::{ITERATIONS, KEY_LEN, SALT_LEN};

/// Derive the wallet key `ksecretd` expects from `secret` and `salt`.
///
/// PBKDF2-HMAC-SHA512, [`ITERATIONS`] rounds, [`KEY_LEN`] output. This is
/// `kwallet_hash()` in `pam_kwallet.c`, which calls `gcry_kdf_derive` with
/// `GCRY_KDF_PBKDF2` and `GCRY_MD_SHA512`.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn derive_key(secret: &[u8], salt: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if salt.len() != SALT_LEN {
        return Err(Error::Protocol(format!(
            "wallet salt must be exactly {SALT_LEN} bytes, got {}",
            salt.len()
        )));
    }
    let mut out = Zeroizing::new(vec![0u8; KEY_LEN]);
    // Protect the allocation before PBKDF2 writes the derived secret into it;
    // locking only after the KDF would leave the most sensitive window open.
    irlume_common::memlock::lock_slice(&out);
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(secret, salt, ITERATIONS, &mut out);
    Ok(out)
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
fn is_unmapped_userns_root_in_map(uid: u32, uid_map: &str) -> bool {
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

enum KeyringsDir {
    Verified(std::os::fd::OwnedFd, libc::uid_t),
    Absent,
    Rejected,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryCheck {
    Present,
    Absent,
    Rejected,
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

/// Walk `/` -> `home` -> `.local` -> `share` -> `keyrings` component-by-component
/// without following any symlink (including trailing-slash symlinks on `home`):
/// - `/` and root-owned system ancestors above `home` must be owned by root
///   (or unmapped host root in an unprivileged user namespace) and not
///   group/world-writable unless sticky (e.g. `/tmp`);
/// - user-owned ancestors above `home` (e.g. UPG test sandboxes), `home`, and
///   `.local` / `share` / `keyrings` below `home` must be owned by `owner_uid`
///   and not world-writable (allowing UPG `0775`).
///
/// Returns `KeyringsDir::Absent` only when every existing ancestor (and `home`
/// itself once reached) passed verification and a subsequent component failed
/// with `ENOENT`. Any symlink, bad owner/mode/type, relative or `..` path, or
/// non-`ENOENT` error returns `KeyringsDir::Rejected`.
fn open_verified_keyrings_dir(home: &Path, expected_uid: Option<u32>) -> KeyringsDir {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Component;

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
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(raw_root) };
    let Some(root_st) = fstat_fd(cur_fd.as_raw_fd()) else {
        return KeyringsDir::Rejected;
    };
    let accepted_root_uid = if root_st.st_uid == 0 {
        0
    } else if is_unmapped_userns_root(root_st.st_uid) {
        root_st.st_uid
    } else {
        return KeyringsDir::Rejected;
    };
    if (root_st.st_mode & libc::S_IFMT) != libc::S_IFDIR || (root_st.st_mode & 0o022) != 0 {
        return KeyringsDir::Rejected;
    }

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
            let is_not_found = std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT);
            if is_not_found && verify_ancestors(&ancestors, expected_uid, accepted_root_uid) {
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
///
/// Distinguishes genuine absence (`ENOENT`) from rejected entries (symlinks,
/// wrong file type, wrong owner UID, or other errors) so callers can fail
/// closed on ambiguity.
fn verified_keyring_entry(
    keyrings_fd: &std::os::fd::OwnedFd,
    leaf: &std::ffi::CStr,
    owner_uid: libc::uid_t,
    want_type: libc::mode_t,
) -> EntryCheck {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    // SAFETY: `keyrings_fd` is a verified open directory fd and `leaf` is a
    // static NUL-terminated single filename.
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

fn has_gnome_login_keyring_owned(home: &Path, expected_uid: Option<u32>) -> bool {
    let KeyringsDir::Verified(dir_fd, owner_uid) = open_verified_keyrings_dir(home, expected_uid)
    else {
        return false;
    };
    verified_keyring_entry(&dir_fd, c"login.keyring", owner_uid, libc::S_IFREG)
        == EntryCheck::Present
}

/// Outcome of verifying whether oo7 keeps a user's keyrings below `home`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Oo7KeyringStatus {
    /// Verified walk confirmed neither `v1/` nor `login.keyring.migrated` is
    /// present (or `.local/share/keyrings` itself does not exist).
    Absent,
    /// Verified walk found a real, owner-matched `v1/` directory or
    /// `login.keyring.migrated` regular file.
    Present,
    /// Verification rejected the keyrings path or an oo7 marker (symlink,
    /// wrong type, wrong owner UID, unsafe mode, or I/O error) without
    /// following symlinks.
    Rejected,
}

fn oo7_status_owned(home: &Path, expected_uid: Option<u32>) -> Oo7KeyringStatus {
    let (dir_fd, owner_uid) = match open_verified_keyrings_dir(home, expected_uid) {
        KeyringsDir::Verified(dir_fd, owner_uid) => (dir_fd, owner_uid),
        KeyringsDir::Absent => return Oo7KeyringStatus::Absent,
        KeyringsDir::Rejected => return Oo7KeyringStatus::Rejected,
    };
    let v1 = verified_keyring_entry(&dir_fd, c"v1", owner_uid, libc::S_IFDIR);
    let migrated =
        verified_keyring_entry(&dir_fd, c"login.keyring.migrated", owner_uid, libc::S_IFREG);
    if v1 == EntryCheck::Present || migrated == EntryCheck::Present {
        Oo7KeyringStatus::Present
    } else if v1 == EntryCheck::Rejected || migrated == EntryCheck::Rejected {
        Oo7KeyringStatus::Rejected
    } else {
        Oo7KeyringStatus::Absent
    }
}

fn oo7_keeps_keyrings_owned(home: &Path, expected_uid: Option<u32>) -> bool {
    oo7_status_owned(home, expected_uid) == Oo7KeyringStatus::Present
}

fn detect_kind_owned(
    home: &Path,
    expected_uid: Option<u32>,
    has_kde_salt: bool,
) -> crate::envelope::SecretKind {
    use crate::envelope::SecretKind;
    let (dir_fd, owner_uid) = match open_verified_keyrings_dir(home, expected_uid) {
        KeyringsDir::Verified(dir_fd, owner_uid) => (dir_fd, owner_uid),
        KeyringsDir::Absent => {
            return if has_kde_salt {
                SecretKind::KdeWalletKey
            } else {
                SecretKind::LoginPassword
            };
        }
        KeyringsDir::Rejected => return SecretKind::LoginPassword,
    };
    let login = verified_keyring_entry(&dir_fd, c"login.keyring", owner_uid, libc::S_IFREG);
    let v1 = verified_keyring_entry(&dir_fd, c"v1", owner_uid, libc::S_IFDIR);
    let migrated =
        verified_keyring_entry(&dir_fd, c"login.keyring.migrated", owner_uid, libc::S_IFREG);
    if login == EntryCheck::Rejected
        || v1 == EntryCheck::Rejected
        || migrated == EntryCheck::Rejected
    {
        return SecretKind::LoginPassword;
    }
    let has_gnome_keyring = login == EntryCheck::Present;
    let has_oo7 = v1 == EntryCheck::Present || migrated == EntryCheck::Present;
    match (has_kde_salt, has_gnome_keyring, has_oo7) {
        (true, false, false) => SecretKind::KdeWalletKey,
        (false, true, false) => SecretKind::GnomeKeyringToken,
        _ => SecretKind::LoginPassword,
    }
}

/// Which secret to seal for a user, combining the caller's account-scoped KDE
/// salt result with the GNOME keyrings visible below `home`.
///
/// Walks `.local/share/keyrings` with `openat(..., O_PATH | O_NOFOLLOW | O_CLOEXEC)`
/// and verifies every component is owned by `home`'s owner, so a symlink cannot
/// probe paths outside the account's home directory.
pub fn detect_kind(home: &Path, has_kde_salt: bool) -> crate::envelope::SecretKind {
    detect_kind_owned(home, None, has_kde_salt)
}

/// As [`detect_kind`], additionally requiring `home` and every component down
/// to the keyring leaf to be owned by `uid`.
#[must_use]
pub fn detect_kind_for_uid(
    home: &Path,
    uid: u32,
    has_kde_salt: bool,
) -> crate::envelope::SecretKind {
    detect_kind_owned(home, Some(uid), has_kde_salt)
}

/// Whether oo7, the Secret Service GDM 51 unlocks through `pam_oo7`, keeps
/// the keyrings below `home`.
///
/// oo7 stores keyrings under `keyrings/v1/`. When it copies a gnome-keyring
/// file there it writes a `.migrated` stamp beside the original and leaves
/// the original in place, so a home upgraded from gnome-keyring still has
/// `login.keyring` and is told apart by the stamp or the directory.
pub fn oo7_keeps_keyrings(home: &Path) -> bool {
    oo7_keeps_keyrings_owned(home, None)
}

/// As [`oo7_keeps_keyrings`], additionally requiring `home` and every component
/// down to the oo7 marker to be real non-symlink entries owned by `uid`.
#[must_use]
pub fn oo7_keeps_keyrings_for_uid(home: &Path, uid: u32) -> bool {
    oo7_keeps_keyrings_owned(home, Some(uid))
}

/// As [`oo7_keeps_keyrings_for_uid`], distinguishing genuinely absent oo7
/// markers from rejected paths or symlinked/invalid markers so callers that
/// enforce fail-closed guards do not treat rejected oo7 markers as absent.
#[must_use]
pub fn oo7_status_for_uid(home: &Path, uid: u32) -> Oo7KeyringStatus {
    oo7_status_owned(home, Some(uid))
}

/// Whether `home/.local/share/keyrings/login.keyring` is a real regular file
/// owned by `uid` reached without following any symlink below `home`.
#[must_use]
pub fn has_gnome_login_keyring_for_uid(home: &Path, uid: u32) -> bool {
    has_gnome_login_keyring_owned(home, Some(uid))
}

#[cfg(test)]
mod tests {

    fn locked_kb_of(addr: usize) -> Option<u64> {
        let smaps = std::fs::read_to_string("/proc/self/smaps").ok()?;
        let mut in_range = false;
        for line in smaps.lines() {
            if let Some((range, _)) = line.split_once(' ') {
                if let Some((start, end)) = range.split_once('-') {
                    if let (Ok(start), Ok(end)) = (
                        usize::from_str_radix(start, 16),
                        usize::from_str_radix(end, 16),
                    ) {
                        in_range = start <= addr && addr < end;
                        continue;
                    }
                }
            }
            if in_range {
                if let Some(rest) = line.strip_prefix("Locked:") {
                    return rest.trim().trim_end_matches("kB").trim().parse().ok();
                }
            }
        }
        None
    }

    use super::*;

    #[test]
    fn derived_key_is_the_length_ksecretd_reads() {
        let salt = vec![0x5a; SALT_LEN];
        let key = derive_key(b"hunter2", &salt).expect("derive");
        assert_eq!(
            key.len(),
            KEY_LEN,
            "ksecretd's waitForHash() reads exactly {KEY_LEN} bytes; a shorter \
             key leaves it blocking and a longer one silently truncates"
        );
    }

    #[test]
    fn derived_wallet_key_is_memlocked() {
        let key = derive_key(b"synthetic password", &[0x5a; SALT_LEN]).expect("derive");
        let key_locked = locked_kb_of(key.as_ptr() as usize).unwrap_or(0);

        // Control: stand down when best-effort mlock is unavailable in this
        // environment, rather than changing the authentication contract.
        let control = irlume_common::SecretBytes::new(vec![0x71; 16 * 1024]);
        let control_mid = control.expose().as_ptr() as usize + 8 * 1024;
        match locked_kb_of(control_mid) {
            Some(kb) if kb > 0 => {}
            _ => {
                eprintln!("skipping: environment cannot mlock (RLIMIT_MEMLOCK?)");
                return;
            }
        }

        assert!(
            key_locked > 0,
            "PBKDF2 output must be protected while and after it is derived"
        );
    }

    #[test]
    fn a_wrong_length_salt_is_refused_rather_than_padded() {
        // Silently accepting a short salt would derive a key that opens nothing,
        // which surfaces as a wallet prompt at login with no error anywhere.
        assert!(derive_key(b"hunter2", &[0x5a; SALT_LEN - 1]).is_err());
        assert!(derive_key(b"hunter2", &[0x5a; SALT_LEN + 1]).is_err());
    }

    #[test]
    fn the_same_password_and_salt_give_the_same_key() {
        let salt = vec![0x11; SALT_LEN];
        assert_eq!(
            derive_key(b"pw", &salt).unwrap().to_vec(),
            derive_key(b"pw", &salt).unwrap().to_vec()
        );
    }

    #[test]
    fn a_different_salt_gives_a_different_key() {
        // The salt is per-user and regenerated when a home directory is reset,
        // which is the case that would otherwise produce a stale sealed key.
        let a = derive_key(b"pw", &[0x11; SALT_LEN]).unwrap().to_vec();
        let b = derive_key(b"pw", &[0x22; SALT_LEN]).unwrap().to_vec();
        assert_ne!(a, b);
    }

    /// The derivation must agree with the one `pam_kwallet5` performs, byte for
    /// byte, or the sealed key opens nothing.
    ///
    /// This vector was produced independently of this code, from libgcrypt's own
    /// PBKDF2 via Python's `hashlib.pbkdf2_hmac("sha512", ...)`, using the same
    /// parameters `kwallet_hash()` passes to `gcry_kdf_derive`. It pins the
    /// three constants that have no in-tree definition to check against.
    #[test]
    fn derivation_matches_an_independently_computed_vector() {
        let salt: Vec<u8> = (0..SALT_LEN as u8).collect();
        let key = derive_key(b"kw-orig-pass-5518", &salt).expect("derive");
        assert_eq!(
            hex(&key),
            "f96e0dc4f5b8558f05adbad5ecb040b9cc16573cd2395e0162f0e2597ee3946c\
             e596adeff3a0956bd442250e7149e1cec92269cf93057462",
            "PBKDF2-HMAC-SHA512 / {ITERATIONS} rounds / {KEY_LEN} bytes"
        );
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Detection has to be conservative in every ambiguous direction: a home
    /// with neither backend has nothing to unlock, and a machine running both
    /// backends must keep the password, or whichever backend the arm did not
    /// pick is stranded. Only an unambiguous single-backend home gets that
    /// backend's dedicated secret.
    #[test]
    fn detect_kind_only_picks_the_wallet_key_on_a_kde_only_home() {
        use crate::envelope::SecretKind;
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!("irlume-detect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mk = |name: &str, gnome: bool| {
            let h = base.join(name);
            if gnome {
                let g = h.join(".local/share/keyrings");
                std::fs::create_dir_all(&g).unwrap();
                std::fs::write(g.join("login.keyring"), b"x").unwrap();
            }
            std::fs::create_dir_all(&h).unwrap();
            h
        };

        assert_eq!(
            detect_kind(&mk("neither", false), false),
            SecretKind::LoginPassword
        );
        assert_eq!(
            detect_kind(&mk("gnome", true), false),
            SecretKind::GnomeKeyringToken
        );
        assert_eq!(
            detect_kind(&mk("both", true), true),
            SecretKind::LoginPassword
        );
        assert_eq!(
            detect_kind(&mk("kde", false), true),
            SecretKind::KdeWalletKey
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// oo7 opens the login keyring with the login password and cannot open
    /// one keyed to a token, so a home oo7 has written to never gets a token.
    /// Its markers: the `keyrings/v1/` directory it keeps keyrings in, and the
    /// `.migrated` stamp it leaves beside a gnome-keyring file it has copied
    /// (the file itself stays). A home upgraded from gnome-keyring has all
    /// three. oo7 counts as a second backend next to a KDE wallet, so that
    /// home also keeps the password.
    #[test]
    fn detect_kind_declines_a_token_where_oo7_keeps_the_keyring() {
        use crate::envelope::SecretKind;
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!("irlume-detect-oo7-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mk = |name: &str, files: &[&str], dirs: &[&str]| {
            let h = base.join(name);
            let keyrings = h.join(".local/share/keyrings");
            std::fs::create_dir_all(&keyrings).unwrap();
            for d in dirs {
                std::fs::create_dir_all(keyrings.join(d)).unwrap();
            }
            for f in files {
                std::fs::write(keyrings.join(f), b"x").unwrap();
            }
            h
        };

        let upgraded = mk(
            "upgraded",
            &[
                "login.keyring",
                "login.keyring.migrated",
                "v1/login.keyring",
            ],
            &["v1"],
        );
        assert_eq!(
            detect_kind(&upgraded, false),
            SecretKind::LoginPassword,
            "an upgraded home keeps the gnome-keyring file beside oo7's copy"
        );
        for (name, files, dirs) in [
            (
                "stamp-only",
                &["login.keyring", "login.keyring.migrated"][..],
                &[][..],
            ),
            ("v1-beside-v0", &["login.keyring"][..], &["v1"][..]),
            ("fresh-oo7", &["v1/login.keyring"][..], &["v1"][..]),
            ("empty-v1", &[][..], &["v1"][..]),
        ] {
            assert_eq!(
                detect_kind(&mk(name, files, dirs), false),
                SecretKind::LoginPassword,
                "{name}"
            );
        }
        assert_eq!(
            detect_kind(&mk("kde-and-oo7", &[], &["v1"]), true),
            SecretKind::LoginPassword,
            "a KDE wallet beside an oo7 keyring is two backends"
        );
        // The stamp belongs to the file it names: another keyring's stamp
        // says nothing about the login keyring.
        assert_eq!(
            detect_kind(
                &mk(
                    "other-stamp",
                    &["login.keyring", "Default.keyring.migrated"],
                    &[]
                ),
                false
            ),
            SecretKind::GnomeKeyringToken
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn keyring_probes_refuse_symlinks_at_every_component_and_wrong_uid() {
        use crate::envelope::SecretKind;
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let base = std::path::PathBuf::from(crate::test_tmp_dir("kwallet-symlink-oracle"));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let target_file = base.join("outside-secret-file");
        let target_dir = base.join("outside-secret-dir");
        std::fs::write(&target_file, b"secret").unwrap();
        std::fs::create_dir_all(&target_dir).unwrap();
        // SAFETY: `geteuid` reads this process's own credentials and cannot fail.
        let my_uid = unsafe { libc::geteuid() };
        let other_uid = my_uid.wrapping_add(1);

        // 1. Symlink at leaf `login.keyring` must not be followed.
        let h_leaf = base.join("leaf-link");
        std::fs::create_dir_all(h_leaf.join(".local/share/keyrings")).unwrap();
        symlink(
            &target_file,
            h_leaf.join(".local/share/keyrings/login.keyring"),
        )
        .unwrap();
        assert!(!has_gnome_login_keyring_for_uid(&h_leaf, my_uid));
        assert_eq!(
            detect_kind_for_uid(&h_leaf, my_uid, false),
            SecretKind::LoginPassword
        );

        // 2. Symlink at `v1` or `login.keyring.migrated` must not trigger oo7.
        let h_oo7 = base.join("oo7-link");
        let kr = h_oo7.join(".local/share/keyrings");
        std::fs::create_dir_all(&kr).unwrap();
        symlink(&target_dir, kr.join("v1")).unwrap();
        symlink(&target_file, kr.join("login.keyring.migrated")).unwrap();
        assert!(!oo7_keeps_keyrings_for_uid(&h_oo7, my_uid));
        assert!(!oo7_keeps_keyrings(&h_oo7));

        // 3. Symlink at intermediate `keyrings` directory must not be traversed.
        let h_mid = base.join("mid-link");
        std::fs::create_dir_all(h_mid.join(".local/share")).unwrap();
        let decoy_kr = base.join("decoy-keyrings");
        std::fs::create_dir_all(decoy_kr.join("v1")).unwrap();
        std::fs::write(decoy_kr.join("login.keyring"), b"x").unwrap();
        symlink(&decoy_kr, h_mid.join(".local/share/keyrings")).unwrap();
        assert!(!has_gnome_login_keyring_for_uid(&h_mid, my_uid));
        assert!(!oo7_keeps_keyrings_for_uid(&h_mid, my_uid));
        assert_eq!(
            detect_kind_for_uid(&h_mid, my_uid, false),
            SecretKind::LoginPassword
        );

        // 4. Symlink at `.local` must not be traversed.
        let h_local = base.join("local-link");
        std::fs::create_dir_all(&h_local).unwrap();
        let decoy_local = base.join("decoy-local");
        std::fs::create_dir_all(decoy_local.join("share/keyrings")).unwrap();
        std::fs::write(decoy_local.join("share/keyrings/login.keyring"), b"x").unwrap();
        symlink(&decoy_local, h_local.join(".local")).unwrap();
        assert!(!has_gnome_login_keyring_for_uid(&h_local, my_uid));

        // 5. Real hierarchy owned by my_uid succeeds for my_uid, fails for wrong UID.
        let h_real = base.join("real-home");
        let real_kr = h_real.join(".local/share/keyrings");
        std::fs::create_dir_all(&real_kr).unwrap();
        std::fs::write(real_kr.join("login.keyring"), b"x").unwrap();
        assert!(has_gnome_login_keyring_for_uid(&h_real, my_uid));
        assert_eq!(
            detect_kind_for_uid(&h_real, my_uid, false),
            SecretKind::GnomeKeyringToken
        );
        assert!(!has_gnome_login_keyring_for_uid(&h_real, other_uid));
        assert_eq!(
            detect_kind_for_uid(&h_real, other_uid, false),
            SecretKind::LoginPassword
        );

        // 6. Symlinked `home` (with or without trailing slash) must be refused.
        let home_link = base.join("home-link");
        symlink(&h_real, &home_link).unwrap();
        assert!(!has_gnome_login_keyring_for_uid(&home_link, my_uid));
        let trailing_home_link = std::path::PathBuf::from(format!("{}/", home_link.display()));
        assert!(!has_gnome_login_keyring_for_uid(
            &trailing_home_link,
            my_uid
        ));
        assert_eq!(
            detect_kind_for_uid(&trailing_home_link, my_uid, false),
            SecretKind::LoginPassword
        );

        // 7. Symlinked ancestor above `home`, world-writable user dirs/ancestors,
        //    and relative / `..` paths must be refused, while UPG `0775` on
        //    user-owned directories (Ubuntu/Fedora `umask 0002`) is accepted.
        let ancestor_real = base.join("ancestor-real");
        let nested_home = ancestor_real.join("nested-home");
        let nested_kr = nested_home.join(".local/share/keyrings");
        std::fs::create_dir_all(&nested_kr).unwrap();
        std::fs::write(nested_kr.join("login.keyring"), b"x").unwrap();
        for dir in [
            &ancestor_real,
            &nested_home,
            &nested_home.join(".local"),
            &nested_home.join(".local/share"),
            &nested_kr,
        ] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        }
        assert!(
            has_gnome_login_keyring_for_uid(&nested_home, my_uid),
            "UPG 0775 user-owned directories must be accepted"
        );

        let ancestor_link = base.join("ancestor-link");
        symlink(&ancestor_real, &ancestor_link).unwrap();
        assert!(!has_gnome_login_keyring_for_uid(
            &ancestor_link.join("nested-home"),
            my_uid
        ));
        // World-writable (non-sticky) ancestor, home, or keyrings dir must be refused.
        for target in [&ancestor_real, &nested_home, &nested_kr] {
            std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(
                !has_gnome_login_keyring_for_uid(&nested_home, my_uid),
                "world-writable {} must be refused",
                target.display()
            );
            std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o775)).unwrap();
        }

        assert!(!has_gnome_login_keyring_for_uid(
            Path::new("relative-home"),
            my_uid
        ));
        assert!(!has_gnome_login_keyring_for_uid(
            &h_real.join("../real-home"),
            my_uid
        ));

        // 8. When `has_kde_salt` is true, any rejected keyring walk or entry
        //    (symlinked keyrings dir, symlinked/wrong-type leaf, wrong UID,
        //    world-writable dir) must conservatively fall back to LoginPassword
        //    instead of selecting KdeWalletKey; only a genuinely absent
        //    `.local/share/keyrings` selects KdeWalletKey.
        assert_eq!(
            detect_kind_for_uid(&h_mid, my_uid, true),
            SecretKind::LoginPassword,
            "symlinked .local/share/keyrings with KDE salt must fall back to LoginPassword"
        );
        assert_eq!(
            detect_kind_for_uid(&h_leaf, my_uid, true),
            SecretKind::LoginPassword,
            "symlinked login.keyring with KDE salt must fall back to LoginPassword"
        );
        assert_eq!(
            detect_kind_for_uid(&h_oo7, my_uid, true),
            SecretKind::LoginPassword,
            "symlinked v1/migrated with KDE salt must fall back to LoginPassword"
        );
        assert_eq!(
            detect_kind_for_uid(&h_real, other_uid, true),
            SecretKind::LoginPassword,
            "wrong-UID home/keyrings with KDE salt must fall back to LoginPassword"
        );
        // Directly verify that a wrong-UID entry inside a verified keyrings dir
        // classifies as Rejected (not Absent).
        match open_verified_keyrings_dir(&h_real, Some(my_uid)) {
            KeyringsDir::Verified(dir_fd, _) => {
                assert!(
                    verified_keyring_entry(&dir_fd, c"login.keyring", other_uid, libc::S_IFREG)
                        == EntryCheck::Rejected,
                    "wrong-UID login.keyring must be Rejected, not Absent"
                );
            }
            _ => panic!("expected verified keyrings dir for h_real"),
        }
        // Wrong-type login.keyring (directory instead of regular file) with KDE salt.
        let h_wrong_type = base.join("wrong-type-leaf");
        std::fs::create_dir_all(h_wrong_type.join(".local/share/keyrings/login.keyring")).unwrap();
        assert_eq!(
            detect_kind_for_uid(&h_wrong_type, my_uid, true),
            SecretKind::LoginPassword,
            "non-regular login.keyring with KDE salt must fall back to LoginPassword"
        );
        // Genuinely absent `.local/share/keyrings` under a verified home still
        // selects KdeWalletKey when KDE salt is present.
        let h_kde_only = base.join("kde-only-home");
        std::fs::create_dir_all(&h_kde_only).unwrap();
        assert_eq!(
            detect_kind_for_uid(&h_kde_only, my_uid, true),
            SecretKind::KdeWalletKey,
            "genuinely absent .local/share/keyrings with KDE salt must select KdeWalletKey"
        );
        assert_eq!(
            detect_kind_for_uid(&h_kde_only, other_uid, true),
            SecretKind::LoginPassword,
            "wrong-UID home even without .local/share/keyrings must be Rejected"
        );
        // 9. `oo7_status_for_uid` distinguishes genuinely absent markers from
        //    symlinked/rejected oo7 markers without following symlinks.
        assert_eq!(
            oo7_status_for_uid(&h_real, my_uid),
            Oo7KeyringStatus::Absent,
            "verified keyrings dir with only login.keyring must report Absent oo7 status"
        );
        assert_eq!(
            oo7_status_for_uid(&h_kde_only, my_uid),
            Oo7KeyringStatus::Absent,
            "genuinely absent .local/share/keyrings must report Absent oo7 status"
        );
        assert_eq!(
            oo7_status_for_uid(&h_oo7, my_uid),
            Oo7KeyringStatus::Rejected,
            "symlinked v1/migrated markers must report Rejected oo7 status"
        );
        assert_eq!(
            oo7_status_for_uid(&h_mid, my_uid),
            Oo7KeyringStatus::Rejected,
            "symlinked .local/share/keyrings must report Rejected oo7 status"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn unmapped_userns_root_parser_fails_closed_on_normal_hosts_and_malformed_maps() {
        // Normal host mapping: host root (0) is mapped, so 65534 (nobody) is never trusted.
        assert!(!is_unmapped_userns_root_in_map(65534, "0 0 4294967295\n"));
        // Container/userns with identity-mapped root: never trust unmapped UIDs.
        assert!(!is_unmapped_userns_root_in_map(65534, "0 0 65536\n"));
        assert!(!is_unmapped_userns_root_in_map(65534, "0 0 1000\n"));
        // Unprivileged single-UID userns (bwrap --unshare-user --uid 0):
        // host root (outside 0) is unmapped, so overflowuid (65534) is accepted
        // while mapped UID 0 is not considered unmapped.
        assert!(is_unmapped_userns_root_in_map(
            65534,
            "         0       1000          1\n"
        ));
        assert!(!is_unmapped_userns_root_in_map(
            0,
            "         0       1000          1\n"
        ));
        // 2-level nested non-root bwrap userns (`bwrap --unshare-user --dev /dev`):
        // outside 0 refers to the intermediate setup userns, not init_user_ns, so
        // unmapped 65534 is accepted while mapped 1000 is rejected.
        assert!(is_unmapped_userns_root_in_map(
            65534,
            "      1000          0          1\n"
        ));
        assert!(!is_unmapped_userns_root_in_map(
            1000,
            "      1000          0          1\n"
        ));
        // Multi-UID unprivileged userns: mapped UID 500 is rejected, unmapped 65534 accepted.
        assert!(!is_unmapped_userns_root_in_map(500, "0 100000 1000\n"));
        assert!(is_unmapped_userns_root_in_map(65534, "0 100000 1000\n"));
        // Empty, malformed, zero-length, or overflowing maps must fail closed.
        for bad in [
            "",
            "   \n",
            "0 1000\n",
            "0 1000 1 extra\n",
            "0 1000 0\n",
            "abc 1000 1\n",
            "4294967295 1000 2\n",
        ] {
            assert!(
                !is_unmapped_userns_root_in_map(65534, bad),
                "malformed uid_map {bad:?} must fail closed"
            );
        }
    }
}
