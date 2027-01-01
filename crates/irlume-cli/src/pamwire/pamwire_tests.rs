// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Shared fixtures, umask child-process helpers, and submodule roots for `pamwire` tests.

use super::*;

#[path = "pamwire_tests/core_wiring_tests.rs"]
mod core_wiring_tests;
#[path = "pamwire_tests/keyring_handoff_tests.rs"]
mod keyring_handoff_tests;
#[path = "pamwire_tests/reconcile_matrices_tests.rs"]
mod reconcile_matrices_tests;
#[path = "pamwire_tests/vendor_overrides_tests.rs"]
mod vendor_overrides_tests;

use crate::testenv::{file_at, names_in, scratch};

// Reached through the submodule because the parent has no production use
// for it; `use super::*` only carries what the parent itself imports.
use super::report::label_of;

// Fedora gdm-password layout (real /etc file, the GDM greeter).
const GDM: &str = "#%PAM-1.0\nauth     [success=done ignore=ignore default=bad] pam_selinux_permit.so\nauth     substack      password-auth\nauth     optional      pam_gnome_keyring.so\naccount  include       password-auth\nsession  include       password-auth\nsession  optional      pam_gnome_keyring.so auto_start\n";

fn scratch_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("irlume-pamfile-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn strays(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp"))
        .collect()
}

/// Printed by a child test below as its last statement, once every check
/// has passed.
const CHILD_CHECKED: &str = "IRLUME_PAMWIRE_CHILD_CHECKED";

/// Run the ignored test `pamwire::tests::{child}` alone, in a child
/// process of this test binary whose umask, set only there, is 000, with
/// `dir` in `IRLUME_TEST_SCRATCH_DIR`. There a file created with the
/// default mode gets 0666 whatever the umask of the test run, so the mode
/// a file is created with shows as it is. Fails unless the child ran that
/// one test to its end.
fn run_with_umask_000(child: &str, dir: &Path) {
    use std::os::unix::process::CommandExt as _;
    let name = format!("pamwire::tests::{child}");
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--ignored", "--exact", name.as_str(), "--nocapture"])
        .env("IRLUME_TEST_SCRATCH_DIR", dir);
    // SAFETY: umask(2) is async-signal-safe and always succeeds. It runs
    // in the forked child just before exec and sets only that process's
    // umask.
    unsafe {
        command.pre_exec(|| {
            libc::umask(0);
            Ok(())
        });
    }
    let output = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{child} failed:\n{stdout}\n{stderr}"
    );
    // A name that matches no test, or an ignored test left out, also
    // exits 0; a child that returns early prints no marker.
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "{child} ran no test:\n{stdout}\n{stderr}"
    );
    assert!(
        stdout.contains(CHILD_CHECKED),
        "{child} did not finish its checks:\n{stdout}\n{stderr}"
    );
}

/// The directory a child test below works in, which its parent names.
fn child_dir(parent: &str) -> PathBuf {
    std::env::var_os("IRLUME_TEST_SCRATCH_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("set by {parent}"))
}

/// The mode a file created with the default mode gets in `dir`. A default
/// ACL on the directory replaces the umask; when it makes such a file
/// 0600, a file created at 0600 cannot be told apart from it, so the
/// caller fails here instead of passing.
fn default_mode_in(dir: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    let file = std::fs::File::create_new(dir.join("default-mode")).unwrap();
    let mode = file.metadata().unwrap().mode() & 0o7777;
    assert_ne!(
        mode, 0o600,
        "precondition: a file created with the default mode gets 0600 here, so the \
         umask 000 did not apply or a default ACL sets the mode"
    );
    mode
}

/// The mode recorded in [`SCRATCH_FILLED_MODES`] for the scratch file
/// published at `at`.
fn filled_mode(at: &Path) -> u32 {
    SCRATCH_FILLED_MODES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .find(|(path, _)| path == at)
        .map(|(_, mode)| *mode)
        .expect("the hook ran")
        .expect("the scratch file could be read")
}

/// The check of the test above, run only as its child process.
#[test]
#[ignore = "fresh-exec child of a_backup_is_owner_only_until_it_takes_the_original_mode"]
fn backup_scratch_mode_child() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = child_dir("a_backup_is_owner_only_until_it_takes_the_original_mode");
    let plain = default_mode_in(&dir);
    // A file a killed run left at the scratch name is not written into:
    // the scratch file is a new one, created owner-only.
    let tmp = dir.join("scratch");
    file_at(&tmp, "a killed run's bytes\n", 0o644);
    let other = dir.join("other-name");
    std::fs::hard_link(&tmp, &other).unwrap();
    let created = create_scratch_mode(&tmp, 0o600)
        .unwrap()
        .metadata()
        .unwrap();
    assert_eq!(created.mode() & 0o7777, 0o600, "as created");
    assert_eq!(created.len(), 0, "the file already there was opened");
    assert_eq!(
        std::fs::read_to_string(&other).unwrap(),
        "a killed run's bytes\n"
    );
    assert_eq!(std::fs::metadata(&other).unwrap().nlink(), 1);
    // The scratch file of a write with nothing to carry keeps the default.
    let fresh = create_scratch(&dir.join("fresh")).unwrap();
    assert_eq!(fresh.metadata().unwrap().mode() & 0o7777, plain);
    let check = |name: &str, copy: fn(&Path) -> Result<(), String>| {
        let target = dir.join(name);
        file_at(&target, &format!("{name} stack\n"), 0o644);
        let bak = dir.join(format!("{name}{BACKUP}"));
        arm(&SCRATCH_FILLED, &bak);
        copy(&target).expect(name);
        assert_eq!(filled_mode(&bak), 0o600, "{name}: holding the bytes");
        assert_eq!(
            std::fs::symlink_metadata(&bak).unwrap().mode() & 0o7777,
            0o644,
            "{name}: then the original's mode"
        );
    };
    check("sudo", backup);
    check("lightdm", keep_copy);
    println!("{CHILD_CHECKED}");
}

/// The check of the test above, run only as its child process.
#[test]
#[ignore = "fresh-exec child of a_write_with_known_attributes_starts_owner_only"]
fn write_scratch_mode_child() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = child_dir("a_write_with_known_attributes_starts_owner_only");
    let plain = default_mode_in(&dir);
    let mode_of = |path: &Path| std::fs::symlink_metadata(path).unwrap().mode() & 0o7777;
    let replaced = dir.join("sudo");
    file_at(&replaced, "old\n", 0o644);
    arm(&SCRATCH_FILLED, &replaced);
    write_atomic(&replaced, "new\n").expect("write");
    assert_eq!(filled_mode(&replaced), 0o600, "a replacement");
    assert_eq!(mode_of(&replaced), 0o644, "the replaced file's mode");
    // Recorded as this account: a change of owner needs root.
    let owner = std::fs::metadata(&replaced).unwrap();
    let restored = dir.join("kde-fingerprint");
    arm(&SCRATCH_FILLED, &restored);
    restore_surface(
        &restored,
        Some("restored\n"),
        Some((0o644, owner.uid(), owner.gid())),
        None,
    )
    .expect("restore");
    assert_eq!(filled_mode(&restored), 0o600, "a restore");
    assert_eq!(mode_of(&restored), 0o644, "the recorded mode");
    let created = dir.join("polkit-1");
    arm(&SCRATCH_FILLED, &created);
    write_atomic(&created, "created\n").expect("create");
    assert_eq!(filled_mode(&created), plain, "a new file");
    println!("{CHILD_CHECKED}");
}

// Debian/Ubuntu cosmic-greeter layout (@include-based; one service drives
// both the login and the lock screen).
const COSMIC: &str = "#%PAM-1.0\nauth    requisite    pam_nologin.so\n@include common-auth\nauth    optional    pam_gnome_keyring.so\n@include common-account\n@include common-session\n@include common-password\n";

// greetd layout: `@include login` (which itself pulls in common-auth) plus its
// own keyring modules after, NOT a direct `@include common-auth`.
const GREETD: &str = "#%PAM-1.0\n@include login\n-auth        optional        pam_gnome_keyring.so\n-auth        optional        pam_kwallet5.so\n-session     optional        pam_gnome_keyring.so auto_start\n-session     optional        pam_kwallet5.so auto_start\n";

// Fedora KDE lock service `kde` (substack layout), the real file we validated.
const KDE_LOCK: &str = "auth        substack      password-auth\nauth        include       postlogin\naccount     required      pam_nologin.so\npassword    include       password-auth\nsession     required      pam_selinux.so close\n";

/// A stack irlume edits in place whose numeric jump counts irlume's
/// line, for each verify recipe: the jump skips the line and
/// `pam_unix.so` and lands on `pam_deny.so`.
fn counted_verify_stack(stanza: &str) -> String {
    format!(
        "auth [success=2 default=ignore] pam_succeed_if.so user ingroup fast\n\
         {stanza}\n\
         auth required pam_unix.so\n\
         auth required pam_deny.so\n\
         auth required pam_permit.so\n"
    )
}

// ---- vendor-only services ------------------------------------------------
//
// Some distributions ship a service ONLY under /usr/lib/pam.d, so there is
// no /etc/pam.d file to edit and wiring must materialize an /etc override
// from the vendor copy. Fixture provenance, byte for byte:
// - fedora-45/greetd: Fedora dist-git rpms/greetd, branch f45 at fe1afafe
//   (greetd.pam, installed as %{_prefix}/lib/pam.d/greetd). f44 and
//   earlier install it to /etc/pam.d.
// - fedora-45/gdm-password: GNOME/gdm tag 51.0,
//   data/pam-redhat/gdm-password.pam, which Fedora 45's gdm-51.0 installs
//   unpatched under %{_prefix}/lib/pam.d.
// - opensuse/sudo: openSUSE pool/sudo, branch factory (sudo.pamd,
//   installed to %{_pam_vendordir} where %{_distconfdir} is defined, as on
//   Tumbleweed).

/// A declared surface moved under `root`, keeping its shape: its /etc path
/// and, when it declares one, its vendor path.
pub(super) fn under_root(root: &Path, declared: &Svc) -> Svc {
    Svc {
        etc: leak(&root.join(declared.etc.trim_start_matches('/'))),
        vendor: declared
            .vendor
            .map(|v| leak(&root.join(v.trim_start_matches('/')))),
    }
}

/// Lay out a service the way a vendor-only distribution ships it: the file
/// under `root/usr/lib/pam.d`, and nothing for it under `root/etc/pam.d`.
pub(super) fn ship_vendor_only(root: &Path, service: &str, content: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    let vendor = root.join("usr/lib/pam.d").join(service);
    std::fs::create_dir_all(vendor.parent().unwrap()).unwrap();
    std::fs::create_dir_all(root.join("etc/pam.d")).unwrap();
    std::fs::write(&vendor, content).unwrap();
    std::fs::set_permissions(&vendor, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// Supply the shared Fedora PAM files a service fixture refers to. Their
/// auth and jump behavior is part of a file-level wiring test's setup.
pub(super) fn ship_fedora_stacks(pam_d: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(pam_d).unwrap();
    for (name, text) in [
        ("password-auth", FEDORA_PASSWORD_AUTH),
        ("system-auth", FEDORA_PASSWORD_AUTH),
        ("gdm-password-auth-substack", FEDORA_PASSWORD_AUTH),
        ("postlogin", FEDORA_POSTLOGIN),
    ] {
        let path = pam_d.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
}

pub(super) fn ship_opensuse_stacks(pam_d: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(pam_d).unwrap();
    let path = pam_d.join("common-auth");
    std::fs::write(&path, fixture("opensuse", "common-auth")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

pub(super) fn greeter(etc: &str) -> &'static Svc {
    GREETERS
        .iter()
        .find(|s| s.etc == etc)
        .unwrap_or_else(|| panic!("{etc} is not a declared greeter"))
}

/// The on-demand jump shape around the password carrier: the face line
/// directly above it and irlume's permit landing directly below, so
/// `success=1` skips exactly the carrier.
fn assert_jump_around_carrier(wired: &str, carrier: &str) {
    let lines: Vec<&str> = wired.lines().collect();
    let at = lines
        .iter()
        .position(|l| directive(l).contains(carrier))
        .unwrap_or_else(|| panic!("the vendor carrier line is gone: {wired}"));
    assert!(at > 0, "nothing above the carrier: {wired}");
    assert_eq!(
        lines[at - 1],
        GREETER_UNSEAL_COSMIC_JUMP,
        "the face line sits directly above the carrier: {wired}"
    );
    assert_eq!(
        lines.get(at + 1).copied(),
        Some(PERMIT_LANDING),
        "the landing sits directly below the carrier: {wired}"
    );
}

/// Self-cleaning scratch dir for the wire_service file tests.
pub(super) struct TestDir(pub(super) PathBuf);
impl TestDir {
    pub(super) fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("irlume-pamwire-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        TestDir(d)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `Svc.etc` is `&'static str`; leak the tempdir path to satisfy it.
fn leak(p: &Path) -> &'static str {
    Box::leak(p.to_string_lossy().into_owned().into_boxed_str())
}

const SUDO_STOCK: &str = "#%PAM-1.0\nauth required pam_unix.so\nsession required pam_unix.so\n";

/// Debian's `sudo` stack, which irlume edits in place.
const DEBIAN_SUDO: &str = "#%PAM-1.0\n\n\
    session    required   pam_limits.so\n\n\
    @include common-auth\n\
    @include common-account\n\
    @include common-session-noninteractive\n";

/// A rule that ends in `\`: PAM joins it with the next line.
const CONTINUED_RULE: &str = "auth       required   pam_faillock.so preauth \\";

/// `DEBIAN_SUDO` wired by `wire`, with `CONTINUED_RULE` directly above
/// irlume's line (`stanza`), so PAM joins the two. Without irlume's line
/// the rule would take in the next one, `@include common-auth`.
fn continued_above_irlume(stanza: &str, wire: &dyn Fn(&str) -> (String, bool)) -> String {
    let (wired, changed) = wire(DEBIAN_SUDO);
    assert!(changed);
    continue_into_irlume(&wired, stanza)
}

/// `wired` with `CONTINUED_RULE` put directly above irlume's line.
fn continue_into_irlume(wired: &str, stanza: &str) -> String {
    let text = wired.replacen(stanza, &format!("{CONTINUED_RULE}\n{stanza}"), 1);
    assert!(has_line_continuation(&text), "{text}");
    assert_eq!(
        text.lines()
            .skip_while(|l| *l != CONTINUED_RULE)
            .nth(1)
            .map(|l| l.contains(MODULE)),
        Some(true),
        "{text}"
    );
    text
}

/// The outcome for a stack irlume edits in place and keeps as it is
/// because a line in it ends in `\`: the kept, unmet outcome and the line
/// an override without a vendor copy gets, so the run exits 1.
fn assert_kept_continued(outcome: &WireOutcome, enable: bool) {
    assert_eq!(
        outcome.change,
        PlannedChange::KeepEditedOverride,
        "{outcome}"
    );
    assert!(outcome.unmet, "{outcome}");
    assert!(
        outcome
            .message
            .contains(": kept as it is: a line in it ends in `\\`, which PAM joins"),
        "{outcome}"
    );
    let way = if enable {
        "; join those lines by hand and run this again"
    } else {
        "; join those lines or take irlume's lines out by hand"
    };
    assert!(outcome.message.ends_with(way), "{outcome}");
}

/// A rule whose type PAM does not know: PAM runs it as an auth line that
/// always fails, in the auth chain of the file it reads for a service.
const UNREAD_RULE: &str = "auht       required   pam_faillock.so preauth";

/// `text` with `UNREAD_RULE` directly above `@include common-auth`.
fn unread_above_include(text: &str) -> String {
    let out = text.replacen(
        "@include common-auth",
        &format!("{UNREAD_RULE}\n@include common-auth"),
        1,
    );
    assert_ne!(out, text, "{text}");
    out
}

/// The outcome for a stack irlume edits in place and keeps as it is
/// because PAM reads a line of it differently from irlume: the kept,
/// unmet outcome an override in that state gets, with the line named.
fn assert_kept_unread(outcome: &WireOutcome, text: &str, enable: bool) {
    assert_eq!(
        outcome.change,
        PlannedChange::KeepEditedOverride,
        "{outcome}"
    );
    assert!(outcome.unmet, "{outcome}");
    let number = text.lines().position(|l| l == UNREAD_RULE).unwrap() + 1;
    assert!(
        outcome.message.contains(&format!(
            ": kept as it is: irlume does not read line {number} as PAM does (PAM does \
             not know its type and runs it as an auth line that always \
             fails), and it changes no file it cannot read as PAM does; "
        )),
        "{outcome}"
    );
    let way = if enable {
        "correct that line and run this again"
    } else {
        "correct that line or take irlume's lines out by hand"
    };
    assert!(outcome.message.ends_with(way), "{outcome}");
}

fn assert_nested_auth_syntax_refused(tag: &str, nested: &str) {
    for (kind, original) in [
        ("include", "auth include common-auth\n"),
        ("substack", "auth substack common-auth\n"),
        ("at-include", "@include common-auth\n"),
    ] {
        for indirect in [false, true] {
            let dir = TestDir::new(&format!("nested-{tag}-{kind}-{indirect}"));
            let etc = dir.0.join("kde");
            let shared = dir.0.join("common-auth");
            let leaf = dir.0.join("common-auth-leaf");
            let shared_text = if indirect {
                "auth include common-auth-leaf\n"
            } else {
                nested
            };
            std::fs::write(&etc, original).unwrap();
            std::fs::write(&shared, shared_text).unwrap();
            if indirect {
                std::fs::write(&leaf, nested).unwrap();
            }
            let svc = Svc {
                etc: leak(&etc),
                vendor: None,
            };
            for apply in [false, true] {
                let result = wire_service(&svc, true, apply, &wire_lock).unwrap();
                assert_eq!(
                    result.change,
                    PlannedChange::NoAnchor,
                    "{tag}/{kind}/indirect={indirect}/apply={apply}: {result}"
                );
                assert_eq!(std::fs::read_to_string(&etc).unwrap(), original);
                assert_eq!(std::fs::read_to_string(&shared).unwrap(), shared_text);
                if indirect {
                    assert_eq!(std::fs::read_to_string(&leaf).unwrap(), nested);
                }
                assert!(!dir.0.join(format!("kde{BACKUP}")).exists());
            }
        }
    }
}

// ---- keyring hand-off (KWallet / gnome-keyring) --------------------------
// A greeter can be wired perfectly and still leave the wallet locked, which
// reaches the user as "KWallet asks for its password even though face login
// worked". These pin the detection of that state.

// The four `plasmalogin` stacks Plasma Login Manager actually ships.
//
// Source: KDE/plasma-login-manager @ master, `data/pam/<os>/plasmalogin`.
// Its CMake installs them to `${prefix}/lib/pam.d`, which is the vendor path
// irlume materializes its /etc override from.
//
// BYTE-FOR-BYTE, comments and blank lines included. That is load-bearing, not
// tidiness: these pin what irlume's wiring is checked against, so a fixture
// that has been "cleaned up" is a fixture that no longer describes any real
// machine. An earlier revision of these constants had the comments stripped
// and, in the Debian file, had silently lost a `session required pam_env.so`
// directive along with them. Re-check with a diff against upstream rather
// than by eye.

pub(super) const UPSTREAM_FEDORA: &str = r#"auth     [success=done ignore=ignore default=bad] pam_selinux_permit.so
auth        substack      password-auth
-auth        optional      pam_gnome_keyring.so
-auth        optional      pam_kwallet5.so
-auth        optional      pam_kwallet.so
auth        include       postlogin

account     required      pam_nologin.so
account     include       password-auth

password    include       password-auth

session     required      pam_selinux.so close
session     required      pam_loginuid.so
-session    optional    pam_ck_connector.so
session     required      pam_selinux.so open
session     optional      pam_keyinit.so force revoke
session     required      pam_namespace.so
session     include       password-auth
-session     optional      pam_gnome_keyring.so auto_start
-session     optional      pam_kwallet5.so auto_start
-session     optional      pam_kwallet.so auto_start
session     include       postlogin
"#;

/// Fedora's authselect `password-auth`, as the stack an `include` of it
/// reads: its jumps land inside it.
pub(super) const FEDORA_PASSWORD_AUTH: &str = "\
auth        required      pam_env.so
auth        required      pam_faildelay.so delay=2000000
auth        [default=1 ignore=ignore success=ok] pam_usertype.so isregular
auth        [default=1 ignore=ignore success=ok] pam_localuser.so
auth        sufficient    pam_unix.so nullok
auth        [default=1 ignore=ignore success=ok] pam_usertype.so isregular
auth        sufficient    pam_sss.so forward_pass
auth        required      pam_deny.so

account     required      pam_unix.so

password    requisite     pam_pwquality.so local_users_only
password    sufficient    pam_unix.so yescrypt shadow nullok use_authtok
password    required      pam_deny.so

session     optional      pam_keyinit.so revoke
session     required      pam_limits.so
-session    optional      pam_systemd.so
session     [success=1 default=ignore] pam_succeed_if.so service in crond quiet use_uid
session     required      pam_unix.so
";

/// Fedora's authselect `postlogin`: its jumps land inside it too.
pub(super) const FEDORA_POSTLOGIN: &str = "\
session     optional                   pam_umask.so silent
session     [success=1 default=ignore] pam_succeed_if.so service !~ gdm* service !~ su* quiet
session     [default=1]                pam_lastlog2.so silent
session     optional                   pam_lastlog2.so silent
";

pub(super) const UPSTREAM_ARCH: &str = r#"#%PAM-1.0

# SPDX-License-Identifier: CC0-1.0
# SPDX-FileCopyrightText: none

auth        include     system-login
-auth       optional    pam_gnome_keyring.so
-auth       optional    pam_kwallet5.so

account     include     system-login

password    include     system-login
-password   optional    pam_gnome_keyring.so    use_authtok

session     optional    pam_keyinit.so          force revoke
session     include     system-login
-session    optional    pam_gnome_keyring.so    auto_start
-session    optional    pam_kwallet5.so         auto_start
"#;

const UPSTREAM_DEBIAN: &str = r#"#%PAM-1.0

# Block login if they are globally disabled
auth    requisite       pam_nologin.so
auth    required        pam_succeed_if.so user != root quiet_success

# auth    sufficient      pam_succeed_if.so user ingroup nopasswdlogin
@include common-auth

# gnome_keyring breaks QProcess
-auth   optional        pam_gnome_keyring.so
-auth   optional        pam_kwallet5.so

@include common-account

# SELinux needs to be the first session rule.  This ensures that any
# lingering context has been cleared.  Without this it is possible that a
# module could execute code in the wrong domain.
session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so close

# Create a new session keyring.
session optional        pam_keyinit.so force revoke
session required        pam_limits.so
session required        pam_loginuid.so

@include common-session

# SELinux needs to intervene at login time to ensure that the process starts
# in the proper default security context.  Only sessions which are intended
# to run in the user's context should be run after this.
session [success=ok ignore=ignore module_unknown=ignore default=bad] pam_selinux.so open
-session optional       pam_gnome_keyring.so auto_start
-session optional       pam_kwallet5.so auto_start

@include common-password

# From the pam_env man page
# Since setting of PAM environment variables can have side effects to other modules, this module should be the last one on the stack.

# Load environment from /etc/environment
session required        pam_env.so

# Load environment from /etc/default/locale and ~/.pam_environment
session required        pam_env.so envfile=/etc/default/locale user_readenv=1
"#;

/// openSUSE's upstream `plasmalogin` carries NO keyring module at all.
const UPSTREAM_SUSE: &str = r#"#%PAM-1.0
auth     requisite      pam_nologin.so
auth     substack       common-auth
account  substack       common-account
account  include        postlogin-account
password substack       common-password
password include        postlogin-password
session  required       pam_loginuid.so
session  optional       pam_keyinit.so revoke force
session  substack       common-session
session  include        postlogin-session

"#;

// GDM's shipped stacks, byte-for-byte from GNOME/gdm @ tag 50.0 (the latest
// release), `data/pam-<os>/gdm-password.pam`. Red Hat is the substack layout,
// Arch the include layout.
//
// gnome-keyring's module needs the same two halves kwallet does: its
// `pam_sm_authenticate` reads PAM_AUTHTOK and stashes it under
// "gkr_system_authtok", and `pam_sm_open_session` is what acts on it.

const UPSTREAM_GDM_REDHAT: &str = r#"auth     [success=done ignore=ignore default=bad] pam_selinux_permit.so
auth        substack      password-auth
auth        optional      pam_gnome_keyring.so
auth        include       postlogin

account     required      pam_nologin.so
account     include       password-auth

password    substack       password-auth
-password   optional       pam_gnome_keyring.so use_authtok

session     required      pam_selinux.so close
session     required      pam_loginuid.so
session     required      pam_selinux.so open
session     optional      pam_keyinit.so force revoke
session     required      pam_namespace.so
session     include       password-auth
session     optional      pam_gnome_keyring.so auto_start
session     include       postlogin
"#;

const UPSTREAM_GDM_ARCH: &str = r#"#%PAM-1.0

auth       include                     system-local-login
auth       optional                    pam_gnome_keyring.so

account    include                     system-local-login

password   include                     system-local-login
password   optional                    pam_gnome_keyring.so use_authtok

session    include                     system-local-login
session    optional                    pam_gnome_keyring.so auto_start
"#;

/// GDM `main`'s `data/pam-redhat/gdm-password.pam`, byte-for-byte: the shared
/// stack is renamed to `gdm-password-auth-substack`, a file GDM does not itself
/// ship. No release carries this: 45.0 through 50.1 and 51.alpha all still say
/// `password-auth`. It is latent, and would arrive with an upgrade.
const UPSTREAM_GDM_RENAMED_SUBSTACK: &str = r#"auth     [success=done ignore=ignore default=bad] pam_selinux_permit.so
auth        substack      gdm-password-auth-substack
auth        optional      pam_gnome_keyring.so
auth        include       postlogin

account     required      pam_nologin.so
account     include       password-auth

password    substack       gdm-password-auth-substack
-password   optional       pam_gnome_keyring.so use_authtok

session     required      pam_selinux.so close
session     required      pam_loginuid.so
session     required      pam_selinux.so open
session     optional      pam_keyinit.so force revoke
session     required      pam_namespace.so
session     include       password-auth
session     optional      pam_gnome_keyring.so auto_start
session     include       postlogin
"#;

/// GDM's shipped `gdm-fingerprint.pam` (upstream `data/pam-redhat`, released
/// 50.0). It names neither `pam_fprintd.so` nor any keyring module.
const UPSTREAM_GDM_FINGERPRINT: &str = r#"auth        substack      fingerprint-auth
auth        include       postlogin

account     required      pam_nologin.so
account     include       fingerprint-auth

password    include       fingerprint-auth

session     required      pam_selinux.so close
session     required      pam_loginuid.so
session     required      pam_selinux.so open
session     optional      pam_keyinit.so force revoke
session     required      pam_namespace.so
session     include       fingerprint-auth
session     include       postlogin
"#;

/// A reader of the stacks `stacks` names, for a test: no file is read.
fn stacks_of(stacks: &[(&str, &str)]) -> StackReader {
    let stacks: Vec<(String, String)> = stacks
        .iter()
        .map(|(name, text)| ((*name).to_string(), (*text).to_string()))
        .collect();
    std::rc::Rc::new(move |name: &str| {
        stacks
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, text)| text.clone())
    })
}

/// Stacks a first auth `include` names on real systems, as their
/// packages installed them on 2026-09-28: openSUSE Tumbleweed's
/// `/usr/lib/pam.d/xdm` (package xdm, which its lightdm includes), Arch's
/// `/etc/pam.d/login` (util-linux, which ly and cinnamon-screensaver
/// include) and `system-local-login` (pambase), and Alpine's
/// `/usr/lib/pam.d/base-auth` (linux-pam, which its lightdm includes).
const OPENSUSE_XDM: &str = "#%PAM-1.0\nauth     substack       common-auth\n\
     auth     include        postlogin-auth\naccount  substack       common-account\n\
     account  include        postlogin-account\npassword substack       common-password\n\
     password include        postlogin-password\nsession  required       pam_loginuid.so\n\
     session  substack       common-session\nsession  include        postlogin-session\n\
     session  optional       pam_keyinit.so revoke force\n";

const ARCH_LOGIN: &str = "#%PAM-1.0\n\nauth       requisite    pam_nologin.so\n\
     auth       include      system-local-login\naccount    include      system-local-login\n\
     session    include      system-local-login\npassword   include      system-local-login\n";

const ARCH_SYSTEM_LOCAL_LOGIN: &str = "#%PAM-1.0\n\nauth      include   system-login\n\
     account   include   system-login\npassword  include   system-login\n\
     session   include   system-login\n";

/// A `postlogin-auth` for `xdm` to include that holds only an optional
/// keyring line, which a face match may skip. The real file is read
/// where it is, and its lines decide.
const OPENSUSE_POSTLOGIN_AUTH: &str = "#%PAM-1.0\nauth     optional       pam_gnome_keyring.so\n";

const ALPINE_BASE_AUTH: &str = "# basic PAM configuration for Alpine.\n\n\
     auth required pam_unix.so nullok\nauth required pam_nologin.so\n\
     auth required pam_env.so\n\n-auth optional pam_gnome_keyring.so\n\
     -auth optional pam_kwallet5.so\n";

/// The stacks the reviewer's layouts include: a password line whose
/// failure the stack ignores, and a fingerprint line alone.
const MY_SUFF: &str = "auth sufficient pam_unix.so\n";

const MY_FP: &str = "auth sufficient pam_fprintd.so\n";

/// Fedora KDE `plasmalogin` (substack layout) AFTER irlume wires it, with
/// the vendor kwallet lines in their shipped positions.
const PLASMA_WIRED: &str = "#%PAM-1.0\n\
auth       [success=1 default=ignore]   pam_irlume.so unseal ondemand\n\
auth       substack      password-auth\n\
auth       optional                     pam_permit.so   # irlume-landing\n\
auth       optional                     pam_irlume.so reseal\n\
-auth      optional      pam_kwallet5.so\n\
auth       include       postlogin\n\
account    include       password-auth\n\
session    include       password-auth\n\
-session   optional      pam_kwallet5.so auto_start\n\
session    optional                     pam_irlume.so reseal\n";

/// The Fedora KDE vendor `plasmalogin` as shipped: kwallet lines in place,
/// irlume not yet wired.
const PLASMA_VENDOR: &str = "#%PAM-1.0\n\
auth       substack      password-auth\n\
-auth      optional      pam_kwallet5.so\n\
auth       include       postlogin\n\
account    include       password-auth\n\
session    include       password-auth\n\
-session   optional      pam_kwallet5.so auto_start\n";

// gdm-fingerprint: the keyring unseal must land right AFTER pam_fprintd's
// auth line and BEFORE pam_gnome_keyring's auth line, so the sealed password
// is set before the keyring module reads it.
const GDM_FP: &str = "#%PAM-1.0\nauth       required      pam_env.so\nauth       required      pam_fprintd.so\nauth       optional      pam_gnome_keyring.so\nsession    optional      pam_gnome_keyring.so auto_start\n";

// A vendor-shipped greeter (Fedora substack layout), the kind plasmalogin/kde
// materialize an /etc override from.
const VENDOR_GREETER: &str = "#%PAM-1.0\nauth       substack      password-auth\nauth       optional      pam_gnome_keyring.so\naccount    include       password-auth\nsession    include       password-auth\n";

// ---- distro-PAM layout matrix (2026-08-30 survey) ----------------------
//
// The fixtures under tests/fixtures/pam/<distro>/ are the REAL shipped
// service files, extracted from each family's container image with the
// display managers installed (see docs/research/2026-08-30-distro-pam-
// matrix.md for provenance). The survey question: does the wiring recipe
// place its line on every dialect a user can actually meet?

pub(super) fn fixture(distro: &str, service: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/pam")
        .join(distro)
        .join(service);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn opensuse_usr_etc_pamd_fallback_materializes_reports_and_disables_cleanly() {
    let (root, _guard) = crate::testenv::scratch("usr-etc-pamd");
    let etc_dir = root.join("etc/pam.d");
    let usr_lib_dir = root.join("usr/lib/pam.d");
    let usr_etc_dir = root.join("usr/etc/pam.d");
    std::fs::create_dir_all(&etc_dir).unwrap();
    std::fs::create_dir_all(&usr_etc_dir).unwrap();

    // openSUSE MicroOS / Aeon / Kalpa hermetic-/usr layout:
    // /etc/pam.d/sddm and /usr/lib/pam.d/sddm are absent; /usr/etc/pam.d/sddm
    // and its included /usr/etc/pam.d/common-auth provide the vendor stack.
    let vendor_sddm = "#%PAM-1.0\n\
auth     include        common-auth\n\
account  include        common-account\n\
password include        common-password\n\
session  include        common-session\n";
    let common_auth = "#%PAM-1.0\nauth required pam_unix.so\n";
    let usr_etc_sddm = usr_etc_dir.join("sddm");
    std::fs::write(&usr_etc_sddm, vendor_sddm).unwrap();
    std::fs::write(usr_etc_dir.join("common-auth"), common_auth).unwrap();

    let etc_sddm = etc_dir.join("sddm");
    let usr_lib_sddm = usr_lib_dir.join("sddm");
    let etc_str = etc_sddm.to_str().unwrap();
    let usr_lib_str = usr_lib_sddm.to_str().unwrap();
    let usr_etc_str = usr_etc_sddm.to_str().unwrap();

    // 1. Before enable: login status observes /usr/etc/pam.d/sddm as present,
    // readable, and unwired.
    let before = report::surface_fact_from_sources(
        "/etc/pam.d/sddm",
        ROLE_LOGIN,
        etc_str,
        Some(usr_lib_str),
    );
    assert!(before.present);
    assert_eq!(before.read_state, SurfaceReadState::Readable);
    assert!(!before.wired);
    assert!(!vendor_gone_in(&[(etc_str, usr_lib_str)], &etc_sddm));

    // 2. Enable materializes /etc/pam.d/sddm from /usr/etc/pam.d/sddm with the
    // materialized-override header and wires pam_irlume.so.
    let wire_fn = |c: &str| wire_greeter_impl(c, true, false, true);
    let enabled = wire_service_paths(etc_str, Some(usr_lib_str), true, true, &wire_fn).unwrap();
    assert_eq!(enabled.change, PlannedChange::MaterializeOverride);
    assert!(etc_sddm.exists(), "override must be materialized");
    let materialized = std::fs::read_to_string(&etc_sddm).unwrap();
    assert!(
        materialized.starts_with(&format!("# irlume: created from {usr_etc_str};")),
        "header must cite /usr/etc/pam.d/sddm: {materialized}"
    );
    assert!(materialized.contains("pam_irlume.so"), "{materialized}");

    // 3. login status reports the materialized override as wired and readable.
    let wired_fact = report::surface_fact_from_sources(
        "/etc/pam.d/sddm",
        ROLE_LOGIN,
        etc_str,
        Some(usr_lib_str),
    );
    assert!(wired_fact.present);
    assert_eq!(wired_fact.read_state, SurfaceReadState::Readable);
    assert!(wired_fact.wired);

    // 4. Disable removes /etc/pam.d/sddm cleanly back to /usr/etc/pam.d/sddm
    // with zero .pre-irlume residue in /etc/pam.d.
    let disabled = wire_service_paths(etc_str, Some(usr_lib_str), false, true, &wire_fn).unwrap();
    assert_eq!(disabled.change, PlannedChange::RemoveOverride);
    assert!(
        !etc_sddm.exists(),
        "materialized override must be removed on disable"
    );
    assert!(
        crate::testenv::names_in(&etc_dir).is_empty(),
        "no .pre-irlume or scratch residue may remain in /etc/pam.d"
    );

    // 5. Precedence: when BOTH /usr/lib/pam.d/sddm and /usr/etc/pam.d/sddm
    // exist, /usr/lib/pam.d/sddm strictly wins.
    std::fs::create_dir_all(&usr_lib_dir).unwrap();
    let usr_lib_body = "#%PAM-1.0\n# from usr-lib\nauth     include        common-auth\n\
account  include        common-account\n\
session  include        common-session\n";
    std::fs::write(&usr_lib_sddm, usr_lib_body).unwrap();
    assert_eq!(resolve_vendor_path(usr_lib_str), usr_lib_str);
    let enabled_lib = wire_service_paths(etc_str, Some(usr_lib_str), true, true, &wire_fn).unwrap();
    assert_eq!(enabled_lib.change, PlannedChange::MaterializeOverride);
    let materialized_lib = std::fs::read_to_string(&etc_sddm).unwrap();
    assert!(
        materialized_lib.starts_with(&format!("# irlume: created from {usr_lib_str};")),
        "/usr/lib/pam.d must strictly outrank /usr/etc/pam.d: {materialized_lib}"
    );
    assert!(materialized_lib.contains("# from usr-lib"));

    // 6. Once both vendor copies vanish, vendor_gone_in detects orphan risk.
    std::fs::remove_file(&usr_lib_sddm).unwrap();
    assert!(!vendor_gone_in(&[(etc_str, usr_lib_str)], &etc_sddm));
    std::fs::remove_file(&usr_etc_sddm).unwrap();
    assert!(vendor_gone_in(&[(etc_str, usr_lib_str)], &etc_sddm));

    // 7. Fail closed: a directory or dangling symlink at /usr/lib/pam.d/sddm
    // MUST NOT fall back to /usr/etc/pam.d/sddm.
    use std::os::unix::fs::symlink;
    std::fs::write(&usr_etc_sddm, vendor_sddm).unwrap();
    let _ = std::fs::remove_file(&etc_sddm);

    // 7a. Directory at /usr/lib/pam.d/sddm stays primary and fails closed.
    std::fs::create_dir(&usr_lib_sddm).unwrap();
    assert_eq!(resolve_vendor_path(usr_lib_str), usr_lib_str);
    assert!(wire_service_paths(etc_str, Some(usr_lib_str), true, false, &wire_fn).is_err());
    let dir_fact = report::surface_fact_from_sources(
        "/etc/pam.d/sddm",
        ROLE_LOGIN,
        etc_str,
        Some(usr_lib_str),
    );
    assert_eq!(dir_fact.read_state, SurfaceReadState::Unreadable);
    std::fs::remove_dir(&usr_lib_sddm).unwrap();

    // 7b. Dangling symlink at /usr/lib/pam.d/sddm stays primary and fails closed.
    symlink(root.join("missing-vendor-target"), &usr_lib_sddm).unwrap();
    assert_eq!(resolve_vendor_path(usr_lib_str), usr_lib_str);
    assert!(wire_service_paths(etc_str, Some(usr_lib_str), true, false, &wire_fn).is_err());
    let link_fact = report::surface_fact_from_sources(
        "/etc/pam.d/sddm",
        ROLE_LOGIN,
        etc_str,
        Some(usr_lib_str),
    );
    assert_eq!(link_fact.read_state, SurfaceReadState::Unreadable);
}

#[test]
fn opensuse_vendor_precedence_race_and_bounded_fifo_reads_fail_closed() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;

    let make_fifo = |path: &Path| {
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated path in our scratch dir.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(
            rc,
            0,
            "mkfifo {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    };

    let (root, _guard) = crate::testenv::scratch("usr-etc-race-fifo");
    let etc_dir = root.join("etc/pam.d");
    let usr_lib_dir = root.join("usr/lib/pam.d");
    let usr_etc_dir = root.join("usr/etc/pam.d");
    std::fs::create_dir_all(&etc_dir).unwrap();
    std::fs::create_dir_all(&usr_etc_dir).unwrap();

    let vendor_sddm = "#%PAM-1.0\n\
auth     include        common-auth\n\
account  include        common-account\n\
password include        common-password\n\
session  include        common-session\n";
    let common_auth = "#%PAM-1.0\nauth required pam_unix.so\n";

    let etc_sddm = etc_dir.join("sddm");
    let usr_lib_sddm = usr_lib_dir.join("sddm");
    let usr_etc_sddm = usr_etc_dir.join("sddm");
    let etc_static: &'static str =
        Box::leak(etc_sddm.to_string_lossy().into_owned().into_boxed_str());
    let usr_lib_static: &'static str =
        Box::leak(usr_lib_sddm.to_string_lossy().into_owned().into_boxed_str());
    let svc = Svc {
        etc: etc_static,
        vendor: Some(usr_lib_static),
    };
    let wire_fn = |c: &str| wire_greeter_impl(c, true, false, true);

    // 1. Writerless FIFO at /usr/etc/pam.d/common-auth does NOT hang `stack_reader`,
    //    and a FIFO at /usr/lib/pam.d/common-auth fails closed without falling
    //    through to a readable /usr/etc/pam.d/common-auth.
    let usr_etc_common = usr_etc_dir.join("common-auth");
    make_fifo(&usr_etc_common);
    let reader = stack_reader(etc_static);
    assert_eq!(reader("common-auth"), None);
    std::fs::remove_file(&usr_etc_common).unwrap();
    std::fs::write(&usr_etc_common, common_auth).unwrap();
    assert_eq!(reader("common-auth").as_deref(), Some(common_auth));

    std::fs::create_dir_all(&usr_lib_dir).unwrap();
    let usr_lib_common = usr_lib_dir.join("common-auth");
    make_fifo(&usr_lib_common);
    assert_eq!(
        reader("common-auth"),
        None,
        "unreadable FIFO in /usr/lib/pam.d must not fall through to /usr/etc/pam.d"
    );
    std::fs::remove_file(&usr_lib_common).unwrap();

    // 2. Writerless FIFO at fallback vendor /usr/etc/pam.d/sddm does NOT hang
    //    `surface_digest` or `plan_surface`, and reports UNREADABLE.
    make_fifo(&usr_etc_sddm);
    assert_eq!(surface_digest(&usr_etc_sddm), UNREADABLE);
    let planned = plan_surface(&svc, ROLE_LOGIN, &wire_fn, true, false);
    assert_eq!(planned.state.split(' ').nth(2), Some(UNREADABLE));
    std::fs::remove_file(&usr_etc_sddm).unwrap();

    // 3. Publication race: `/usr/lib/pam.d/sddm` appears mid-operation while
    //    `/usr/etc/pam.d/sddm` bytes stay unchanged.
    std::fs::write(&usr_etc_sddm, vendor_sddm).unwrap();

    // 3a. `wire_override` enable (`Write::Replace`) rolls back the created override.
    arm(&PRIMARY_VENDOR_APPEARS, &usr_lib_sddm);
    let err = wire_service_paths(etc_static, Some(usr_lib_static), true, true, &wire_fn)
        .err()
        .expect("appearing primary vendor must abort enable");
    disarm(&PRIMARY_VENDOR_APPEARS, &usr_lib_sddm);
    assert!(err.contains("changed while irlume was writing"), "{err}");
    assert!(!etc_sddm.exists(), "created override must be rolled back");
    assert!(usr_lib_sddm.exists());
    std::fs::remove_file(&usr_lib_sddm).unwrap();

    // Materialize cleanly from /usr/etc/pam.d/sddm for the next two race checks.
    wire_service_paths(etc_static, Some(usr_lib_static), true, true, &wire_fn).unwrap();
    let materialized = std::fs::read_to_string(&etc_sddm).unwrap();

    // 3b. `wire_override` disable (`Write::Remove`) keeps the override intact.
    arm(&PRIMARY_VENDOR_APPEARS, &usr_lib_sddm);
    let err = wire_service_paths(etc_static, Some(usr_lib_static), false, true, &wire_fn)
        .err()
        .expect("appearing primary vendor must abort disable");
    disarm(&PRIMARY_VENDOR_APPEARS, &usr_lib_sddm);
    assert!(err.contains("changed while irlume was removing"), "{err}");
    assert_eq!(
        std::fs::read_to_string(&etc_sddm).unwrap(),
        materialized,
        "override must be preserved when primary vendor appears mid-disable"
    );
    std::fs::remove_file(&usr_lib_sddm).unwrap();

    // 3c. `maintain_override` (reconcile) aborts refresh and leaves override untouched.
    let updated_usr_etc = format!("{vendor_sddm}# vendor update\n");
    std::fs::write(&usr_etc_sddm, &updated_usr_etc).unwrap();
    arm(&PRIMARY_VENDOR_APPEARS, &usr_lib_sddm);
    let logged = maintain_override(&svc, overrides::Recipe::Greeter)
        .unwrap()
        .expect("race refusal should be logged");
    disarm(&PRIMARY_VENDOR_APPEARS, &usr_lib_sddm);
    assert!(
        logged.contains("left as it is") && logged.contains("changed while irlume was writing"),
        "{logged}"
    );
    assert_eq!(
        std::fs::read_to_string(&etc_sddm).unwrap(),
        materialized,
        "override must stay unchanged when primary vendor appears mid-maintenance"
    );
}

#[test]
fn wait_for_daemon_start_exits_immediately_on_pong_or_absent_socket() {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    let base = Instant::now();
    for outcome in [
        Ok(irlume_common::Response::Pong),
        Err(std::io::ErrorKind::NotFound),
        Err(std::io::ErrorKind::ConnectionRefused),
        Err(std::io::ErrorKind::PermissionDenied),
    ] {
        let clock = Cell::new(base);
        let mut pings = 0usize;
        let mut sleeps = 0usize;
        wait_for_daemon_start_with(
            Duration::from_secs(60),
            Duration::from_secs(10),
            Duration::from_millis(500),
            || clock.get(),
            |d| {
                sleeps += 1;
                clock.set(clock.get() + d);
            },
            || {
                pings += 1;
                match &outcome {
                    Ok(irlume_common::Response::Pong) => Ok(irlume_common::Response::Pong),
                    Err(kind) => Err(std::io::Error::new(*kind, "test")),
                    _ => unreachable!(),
                }
            },
        );
        assert_eq!(pings, 1);
        assert_eq!(sleeps, 0);
    }
}

#[test]
fn wait_for_daemon_start_bridges_transient_socket_timeout_into_starting_until_pong() {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    let base = Instant::now();
    let clock = Cell::new(base);
    let mut pings = 0usize;
    let mut sleeps = 0usize;
    wait_for_daemon_start_with(
        Duration::from_secs(60),
        Duration::from_secs(10),
        Duration::from_millis(500),
        || clock.get(),
        |d| {
            sleeps += 1;
            clock.set(clock.get() + d);
        },
        || {
            pings += 1;
            match pings {
                // Early-boot socket-activation race before irlumed enters accept().
                1 | 2 => {
                    clock.set(clock.get() + Duration::from_millis(1500));
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "read timed out",
                    ))
                }
                // Daemon enters accept() and answers Ok("starting") across >30s model load.
                3 | 4 => {
                    clock.set(clock.get() + Duration::from_secs(18));
                    Ok(irlume_common::Response::Ok("starting".into()))
                }
                // Transient blip mid-load recovers cleanly on the next poll.
                5 => {
                    clock.set(clock.get() + Duration::from_millis(1500));
                    Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "would block",
                    ))
                }
                6 => Ok(irlume_common::Response::Pong),
                _ => panic!("unexpected ping #{pings}"),
            }
        },
    );
    assert_eq!(pings, 6);
    assert_eq!(sleeps, 5);
}

#[test]
fn wait_for_daemon_start_bounds_persistent_timeout_separately_from_starting_budget() {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    let base = Instant::now();
    let clock = Cell::new(base);
    let mut pings = 0usize;
    wait_for_daemon_start_with(
        Duration::from_secs(60),
        Duration::from_secs(10),
        Duration::from_millis(500),
        || clock.get(),
        |d| clock.set(clock.get() + d),
        || {
            pings += 1;
            clock.set(clock.get() + Duration::from_millis(1500));
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "wedged socket",
            ))
        },
    );
    let elapsed = clock.get().duration_since(base);
    assert_eq!(pings, 5, "must stop before launching a post-budget poll");
    assert!(
        elapsed <= Duration::from_secs(10) && elapsed >= Duration::from_secs(9),
        "persistent timeout must stop at or before transient_budget (10s), got {elapsed:?} after {pings} pings"
    );
}

#[test]
fn wait_for_daemon_start_caps_starting_budget_and_exits_when_timeout_becomes_absent() {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    let base = Instant::now();

    // 1. Perpetual Ok("starting") stops cleanly without overshooting starting_budget.
    let clock = Cell::new(base);
    let mut pings = 0usize;
    wait_for_daemon_start_with(
        Duration::from_secs(60),
        Duration::from_secs(10),
        Duration::from_millis(500),
        || clock.get(),
        |d| clock.set(clock.get() + d),
        || {
            pings += 1;
            clock.set(clock.get() + Duration::from_secs(15));
            Ok(irlume_common::Response::Ok("starting".into()))
        },
    );
    assert_eq!(pings, 4);
    assert!(clock.get().duration_since(base) <= Duration::from_secs(62));

    // 2. Transient timeout burst near the end of starting_budget is capped by starting_budget.
    let clock = Cell::new(base);
    let mut pings = 0usize;
    wait_for_daemon_start_with(
        Duration::from_secs(60),
        Duration::from_secs(10),
        Duration::from_millis(500),
        || clock.get(),
        |d| clock.set(clock.get() + d),
        || {
            pings += 1;
            if pings == 1 {
                clock.set(clock.get() + Duration::from_secs(56));
                Ok(irlume_common::Response::Ok("starting".into()))
            } else {
                clock.set(clock.get() + Duration::from_millis(1500));
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "late timeout",
                ))
            }
        },
    );
    assert_eq!(pings, 3);
    assert!(
        clock.get().duration_since(base) <= Duration::from_secs(60),
        "starting_budget must cap late transient timeouts, got {:?}",
        clock.get().duration_since(base)
    );

    // 3. Transient timeout transitioning to ConnectionRefused/NotFound/PermissionDenied exits immediately.
    for kind in [
        std::io::ErrorKind::ConnectionRefused,
        std::io::ErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied,
    ] {
        let clock = Cell::new(base);
        let mut pings = 0usize;
        let mut sleeps = 0usize;
        wait_for_daemon_start_with(
            Duration::from_secs(60),
            Duration::from_secs(10),
            Duration::from_millis(500),
            || clock.get(),
            |d| {
                sleeps += 1;
                clock.set(clock.get() + d);
            },
            || {
                pings += 1;
                if pings == 1 {
                    clock.set(clock.get() + Duration::from_millis(1500));
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "early timeout",
                    ))
                } else {
                    Err(std::io::Error::new(kind, "terminal"))
                }
            },
        );
        assert_eq!(pings, 2);
        assert_eq!(sleeps, 1);
    }
}
