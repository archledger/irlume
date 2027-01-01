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

use irlume_common::helper_priv::home_keyrings::{
    open_verified_keyrings_dir, probe_home_keyrings_in_dir, verified_keyring_entry, EntryCheck,
    HomeKeyringProbe, KeyringsDir,
};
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

fn has_gnome_login_keyring_in_dir(dir: KeyringsDir) -> bool {
    let KeyringsDir::Verified(dir_fd, owner_uid) = dir else {
        return false;
    };
    verified_keyring_entry(&dir_fd, c"login.keyring", owner_uid, libc::S_IFREG)
        == EntryCheck::Present
}

fn has_gnome_login_keyring_owned(home: &Path, expected_uid: Option<u32>) -> bool {
    has_gnome_login_keyring_in_dir(open_verified_keyrings_dir(home, expected_uid))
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

fn oo7_status_in_dir(dir: KeyringsDir) -> Oo7KeyringStatus {
    let (dir_fd, owner_uid) = match dir {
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

fn oo7_status_owned(home: &Path, expected_uid: Option<u32>) -> Oo7KeyringStatus {
    oo7_status_in_dir(open_verified_keyrings_dir(home, expected_uid))
}

fn detect_kind_in_dir(dir: KeyringsDir, has_kde_salt: bool) -> crate::envelope::SecretKind {
    use crate::envelope::SecretKind;
    match (has_kde_salt, probe_home_keyrings_in_dir(dir)) {
        (true, HomeKeyringProbe::Absent) => SecretKind::KdeWalletKey,
        (false, HomeKeyringProbe::LegacyGnome) => SecretKind::GnomeKeyringToken,
        _ => SecretKind::LoginPassword,
    }
}

fn detect_kind_owned(
    home: &Path,
    expected_uid: Option<u32>,
    has_kde_salt: bool,
) -> crate::envelope::SecretKind {
    detect_kind_in_dir(open_verified_keyrings_dir(home, expected_uid), has_kde_salt)
}

/// Which secret to seal for a user, combining the caller's account-scoped KDE
/// salt result with the GNOME keyrings visible below `home`.
///
/// Walks `.local/share/keyrings` with `openat(..., O_PATH | O_NOFOLLOW | O_CLOEXEC)`
/// (with the verified OSTree `/home -> var/home` exception) and verifies every
/// component is owned by `home`'s owner, so a symlink cannot probe paths
/// outside the account's home directory.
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
/// the keyrings below `home` owned by `uid`.
///
/// oo7 stores keyrings under `keyrings/v1/`. When it copies a gnome-keyring
/// file there it writes a `.migrated` stamp beside the original and leaves
/// the original in place, so a home upgraded from gnome-keyring still has
/// `login.keyring` and is told apart by the stamp or the directory.
///
/// Distinguishes genuinely absent oo7 markers from rejected paths or
/// symlinked/invalid markers so callers that enforce fail-closed guards do not
/// treat rejected oo7 markers as absent.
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

    #[test]
    fn common_kwallet_key_derivation_matches_core_across_secret_lengths() {
        let salt: Vec<u8> = (0..SALT_LEN as u8).collect();
        let len_128 = vec![b'a'; 128];
        let len_200 = vec![b'k'; 200];
        for (label, secret) in [
            ("empty", &b""[..]),
            ("short", &b"kw-orig-pass-5518"[..]),
            ("block-128", len_128.as_slice()),
            ("over-block-200", len_200.as_slice()),
        ] {
            let core_key = derive_key(secret, &salt).expect("core derive");
            let common_key =
                irlume_common::client::derive_kwallet_key(secret, &salt).expect("common derive");
            assert_eq!(
                common_key.as_slice(),
                core_key.as_slice(),
                "derive_kwallet_key parity mismatch for {label}"
            );
        }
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
        assert_eq!(
            oo7_status_for_uid(&h_oo7, my_uid),
            Oo7KeyringStatus::Rejected
        );

        // 3. Symlink at intermediate `keyrings` directory must not be traversed.
        let h_mid = base.join("mid-link");
        std::fs::create_dir_all(h_mid.join(".local/share")).unwrap();
        let decoy_kr = base.join("decoy-keyrings");
        std::fs::create_dir_all(decoy_kr.join("v1")).unwrap();
        std::fs::write(decoy_kr.join("login.keyring"), b"x").unwrap();
        symlink(&decoy_kr, h_mid.join(".local/share/keyrings")).unwrap();
        assert!(!has_gnome_login_keyring_for_uid(&h_mid, my_uid));
        assert_eq!(
            oo7_status_for_uid(&h_mid, my_uid),
            Oo7KeyringStatus::Rejected
        );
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
        use irlume_common::helper_priv::home_keyrings::is_unmapped_userns_root_in_map;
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

    #[test]
    fn ostree_home_symlink_supports_all_backends_and_rejects_untrusted_links() {
        use crate::envelope::SecretKind;
        use irlume_common::helper_priv::home_keyrings::open_verified_keyrings_dir_from_root;
        use std::ffi::CString;
        use std::os::fd::{FromRawFd as _, OwnedFd};
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let open_dir_fd = |path: &Path| -> OwnedFd {
            let c = CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: `c` is a valid NUL-terminated path and `O_PATH` takes no mode.
            let raw = unsafe {
                libc::open(
                    c.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            assert!(raw >= 0, "open {}", path.display());
            // SAFETY: `raw` is a newly created descriptor owned exclusively here.
            unsafe { OwnedFd::from_raw_fd(raw) }
        };

        // SAFETY: `geteuid` reads this process's own credentials and cannot fail.
        let my_uid = unsafe { libc::geteuid() };
        let other_uid = my_uid.wrapping_add(1);

        let base = std::path::PathBuf::from(crate::test_tmp_dir("kwallet-ostree-home"));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();

        for (case_name, link_target) in [("rel", "var/home"), ("abs", "/var/home")] {
            let root = base.join(format!("root-{case_name}"));
            let var_dir = root.join("var");
            let var_home = var_dir.join("home");
            std::fs::create_dir_all(&var_home).unwrap();
            for sys_dir in [&root, &var_dir, &var_home] {
                std::fs::set_permissions(sys_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            symlink(link_target, root.join("home")).unwrap();

            // 1. KDE-only home (no `.local/share/keyrings`).
            std::fs::create_dir_all(var_home.join("kde")).unwrap();
            std::fs::set_permissions(var_home.join("kde"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            let dir = |user: &str, root_uid: libc::uid_t| {
                open_verified_keyrings_dir_from_root(
                    open_dir_fd(&root),
                    root_uid,
                    Path::new(&format!("/home/{user}")),
                    Some(my_uid),
                )
            };
            assert_eq!(
                detect_kind_in_dir(dir("kde", my_uid), true),
                SecretKind::KdeWalletKey,
                "{case_name}: KDE-only home under OSTree /home -> {link_target}"
            );
            assert_eq!(
                oo7_status_in_dir(dir("kde", my_uid)),
                Oo7KeyringStatus::Absent
            );
            assert!(!has_gnome_login_keyring_in_dir(dir("kde", my_uid)));

            // 2. Legacy GNOME `login.keyring`.
            let gnome_kr = var_home.join("gnome/.local/share/keyrings");
            std::fs::create_dir_all(&gnome_kr).unwrap();
            std::fs::write(gnome_kr.join("login.keyring"), b"x").unwrap();
            assert!(has_gnome_login_keyring_in_dir(dir("gnome", my_uid)));
            assert_eq!(
                oo7_status_in_dir(dir("gnome", my_uid)),
                Oo7KeyringStatus::Absent
            );
            assert_eq!(
                detect_kind_in_dir(dir("gnome", my_uid), false),
                SecretKind::GnomeKeyringToken,
                "{case_name}: GNOME login.keyring under OSTree /home -> {link_target}"
            );
            assert_eq!(
                detect_kind_in_dir(dir("gnome", my_uid), true),
                SecretKind::LoginPassword,
                "{case_name}: dual KDE+GNOME keeps LoginPassword"
            );

            // 3. oo7 `v1/` directory.
            let oo7_v1 = var_home.join("oo7/.local/share/keyrings/v1");
            std::fs::create_dir_all(&oo7_v1).unwrap();
            assert_eq!(
                oo7_status_in_dir(dir("oo7", my_uid)),
                Oo7KeyringStatus::Present,
                "{case_name}: oo7 v1/ under OSTree /home -> {link_target}"
            );
            assert!(!has_gnome_login_keyring_in_dir(dir("oo7", my_uid)));
            assert_eq!(
                detect_kind_in_dir(dir("oo7", my_uid), false),
                SecretKind::LoginPassword
            );
            assert_eq!(
                detect_kind_in_dir(dir("oo7", my_uid), true),
                SecretKind::LoginPassword
            );

            // 4. Reject non-root-owned `/home` symlink (`accepted_root_uid != link owner`).
            assert_eq!(
                oo7_status_in_dir(dir("gnome", other_uid)),
                Oo7KeyringStatus::Rejected,
                "{case_name}: non-root /home symlink must be rejected"
            );
            assert!(!has_gnome_login_keyring_in_dir(dir("gnome", other_uid)));
            assert_eq!(
                detect_kind_in_dir(dir("kde", other_uid), true),
                SecretKind::LoginPassword
            );

            // 5. Reject symlinked `<user>` beneath verified OSTree `/home`.
            symlink(var_home.join("gnome"), var_home.join("link-user")).unwrap();
            assert_eq!(
                oo7_status_in_dir(dir("link-user", my_uid)),
                Oo7KeyringStatus::Rejected,
                "{case_name}: symlinked user dir under OSTree /home must be rejected"
            );

            // 6. Reject group-writable or world-writable `var` or `var/home`.
            for target in [&var_dir, &var_home] {
                for bad_mode in [0o775, 0o777] {
                    std::fs::set_permissions(target, std::fs::Permissions::from_mode(bad_mode))
                        .unwrap();
                    assert_eq!(
                        oo7_status_in_dir(dir("gnome", my_uid)),
                        Oo7KeyringStatus::Rejected,
                        "{case_name}: mode {bad_mode:o} on {} must be rejected",
                        target.display()
                    );
                }
                std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }

        // 7. Reject non-canonical `/home` symlink targets.
        for (idx, bad_target) in [
            "var/home/",
            "/var/home/",
            "./var/home",
            "../var/home",
            "var/other",
            "/tmp/home",
        ]
        .into_iter()
        .enumerate()
        {
            let root = base.join(format!("bad-target-{idx}"));
            let var_home = root.join("var/home/alice/.local/share/keyrings");
            std::fs::create_dir_all(&var_home).unwrap();
            std::fs::write(var_home.join("login.keyring"), b"x").unwrap();
            for d in [&root, &root.join("var"), &root.join("var/home")] {
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            symlink(bad_target, root.join("home")).unwrap();
            let res = open_verified_keyrings_dir_from_root(
                open_dir_fd(&root),
                my_uid,
                Path::new("/home/alice"),
                Some(my_uid),
            );
            assert!(
                matches!(res, KeyringsDir::Rejected),
                "non-canonical /home -> {bad_target:?} must be rejected"
            );
        }

        // 8. Reject symlinked `var` or `var/home`, and non-top-level `sub/home`.
        {
            let root = base.join("symlink-var-home");
            std::fs::create_dir_all(root.join("real-var/real-home/alice/.local/share/keyrings"))
                .unwrap();
            std::fs::write(
                root.join("real-var/real-home/alice/.local/share/keyrings/login.keyring"),
                b"x",
            )
            .unwrap();
            std::fs::create_dir_all(root.join("var")).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(root.join("var"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            symlink(root.join("real-var/real-home"), root.join("var/home")).unwrap();
            symlink("var/home", root.join("home")).unwrap();
            let res = open_verified_keyrings_dir_from_root(
                open_dir_fd(&root),
                my_uid,
                Path::new("/home/alice"),
                Some(my_uid),
            );
            assert!(
                matches!(res, KeyringsDir::Rejected),
                "symlinked var/home must be rejected"
            );

            let nested = base.join("nested-home-link");
            std::fs::create_dir_all(nested.join("var/home/alice/.local/share/keyrings")).unwrap();
            std::fs::write(
                nested.join("var/home/alice/.local/share/keyrings/login.keyring"),
                b"x",
            )
            .unwrap();
            std::fs::create_dir_all(nested.join("sub")).unwrap();
            for d in [
                &nested,
                &nested.join("var"),
                &nested.join("var/home"),
                &nested.join("sub"),
            ] {
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            symlink("../var/home", nested.join("sub/home")).unwrap();
            let res = open_verified_keyrings_dir_from_root(
                open_dir_fd(&nested),
                my_uid,
                Path::new("/sub/home/alice"),
                Some(my_uid),
            );
            assert!(
                matches!(res, KeyringsDir::Rejected),
                "non-top-level /sub/home symlink must be rejected"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn detect_kind_in_dir_matches_home_keyring_probe_across_all_54_combinations() {
        use crate::envelope::SecretKind;
        use std::os::unix::fs::symlink;

        #[derive(Clone, Copy, Debug)]
        enum State {
            Absent,
            Present,
            Rejected,
        }

        // Absent and Rejected directory states.
        assert_eq!(
            detect_kind_in_dir(KeyringsDir::Absent, false),
            SecretKind::LoginPassword
        );
        assert_eq!(
            detect_kind_in_dir(KeyringsDir::Absent, true),
            SecretKind::KdeWalletKey
        );
        assert_eq!(
            detect_kind_in_dir(KeyringsDir::Rejected, false),
            SecretKind::LoginPassword
        );
        assert_eq!(
            detect_kind_in_dir(KeyringsDir::Rejected, true),
            SecretKind::LoginPassword
        );

        let base = std::path::PathBuf::from(crate::test_tmp_dir("kwallet-54-combos"));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let states = [State::Absent, State::Present, State::Rejected];
        let mut count = 0usize;

        for has_kde_salt in [false, true] {
            for login in states {
                for v1 in states {
                    for migrated in states {
                        let home = base.join(format!("case-{count}"));
                        let keyrings = home.join(".local/share/keyrings");
                        std::fs::create_dir_all(&keyrings).unwrap();

                        match login {
                            State::Absent => {}
                            State::Present => {
                                std::fs::write(keyrings.join("login.keyring"), b"x").unwrap();
                            }
                            State::Rejected => {
                                symlink("/etc/passwd", keyrings.join("login.keyring")).unwrap();
                            }
                        }
                        match v1 {
                            State::Absent => {}
                            State::Present => {
                                std::fs::create_dir(keyrings.join("v1")).unwrap();
                            }
                            State::Rejected => {
                                std::fs::write(keyrings.join("v1"), b"not-a-dir").unwrap();
                            }
                        }
                        match migrated {
                            State::Absent => {}
                            State::Present => {
                                std::fs::write(keyrings.join("login.keyring.migrated"), b"")
                                    .unwrap();
                            }
                            State::Rejected => {
                                std::fs::create_dir(keyrings.join("login.keyring.migrated"))
                                    .unwrap();
                            }
                        }

                        // Reference table matching the pre-delegation classification rules.
                        let any_rejected = matches!(login, State::Rejected)
                            || matches!(v1, State::Rejected)
                            || matches!(migrated, State::Rejected);
                        let has_gnome = matches!(login, State::Present);
                        let has_oo7 =
                            matches!(v1, State::Present) || matches!(migrated, State::Present);
                        let expected = if any_rejected {
                            SecretKind::LoginPassword
                        } else {
                            match (has_kde_salt, has_gnome, has_oo7) {
                                (true, false, false) => SecretKind::KdeWalletKey,
                                (false, true, false) => SecretKind::GnomeKeyringToken,
                                _ => SecretKind::LoginPassword,
                            }
                        };

                        let actual = detect_kind(&home, has_kde_salt);
                        assert_eq!(
                            actual, expected,
                            "mismatch for has_kde_salt={has_kde_salt}, login={login:?}, v1={v1:?}, migrated={migrated:?}"
                        );
                        count += 1;
                    }
                }
            }
        }
        assert_eq!(count, 54);
        let _ = std::fs::remove_dir_all(&base);
    }
}
