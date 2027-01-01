// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! `irlume login <status|enable|disable>`: wire face auth into the login
//! greeters (GDM/SDDM/LightDM/plasmalogin), the KDE lock screen, and (opt-in)
//! sudo and polkit. The Rust replacement for scripts/deploy-keyring-unlock.sh.
//! Ported from
//! linhello's pamwire framework, adapted to irlume's keyring-unlock greeter
//! BLOCK (unseal + a pam_permit landing for the success=1 jump + a reseal
//! self-heal) and the `wait` lock stanza.
//!
//! FAIL-SAFE: every face line is `[success=1 default=ignore]` or `sufficient`,
//! so the password is always the floor; wiring cannot lock the user out.
//!
//! Two file strategies: real `/etc/pam.d` files are backed up to `*.pre-irlume`
//! and edited in place (restore = move the backup back). A service a
//! distribution ships only in `/usr/lib/pam.d` (plasmalogin and polkit-1 on
//! Fedora, kde on Arch, sudo on openSUSE Tumbleweed, and others) gets an `/etc`
//! override made from the vendor copy. Its header records the vendor file and
//! the lines irlume wrote (`pamwire/overrides.rs`), so an override nobody
//! edited follows vendor updates and is deleted on disable, while one with an
//! administrator's lines keeps them: irlume then changes only its own lines.

use irlume_common::platform::{distro_family, DistroFamily, SystemCommand};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

// Horizontal split by responsibility, innermost first: the bytes we write
// (`stanzas`), reading a stack (`grammar`), rewriting one (`transform`). All
// three are pure (no filesystem, no policy), which is what keeps this module's
// file handling and the wiring decisions testable apart from each other. The
// one stack they read beyond the file they are given, the one a first auth
// `include` names, comes through the reader this module sets
// (`with_stack_reader`, `stack_reader`).
//
// Deliberately NOT split by modality: face and fingerprint lines share the same
// greeter files (a GDM box gets the face `unseal` line and the fingerprint
// keyring line in one `/etc/pam.d/gdm-password`, in a required order), so a
// face/fingerprint split would put one ordering invariant under two owners.
mod autologin;
mod files;
mod grammar;
mod lightdm_view;
mod lock;
mod overrides;
mod recipe;
mod remote_seats;
mod report;
mod stanzas;
mod token;
mod transform;

#[cfg(test)]
mod override_tests;

use files::*;
use grammar::*;
use report::{report_keyring_handoff, status};
use stanzas::*;
use transform::*;

// Re-exported for the rest of the CLI, which reaches these as `pamwire::…`.
// A glob `use` binds names privately, so the public surface is listed here
// rather than inherited, which also keeps that surface visible in one place.
#[cfg(test)]
pub(crate) use files::{restore_surface_with, write_atomic};
// `fingerprint.rs` keeps its `.pre-irlume` copies of sudo and polkit-1
// through `backup`, under the names this module restores from.
pub(crate) use files::{
    backup, inspect_target, is_managed_path, remove_checked, renameat2_noreplace, restore_surface,
    write_atomic_checked, UNREADABLE,
};
pub(crate) use lock::lock_pam;
// The PAM-grammar items shared outside this module: `fingerprint.rs` and the
// TUI must read stack lines with the same comment and rule-field semantics
// the wiring uses, or the two would disagree about what a file configures.
pub(crate) use grammar::{
    auth_control, auth_stack_target, directive, directive_has_auth_module, has_line_continuation,
    rule, unreadable_line,
};
pub(crate) use lightdm_view::host_view_walk;
pub(crate) use overrides::Level as OverrideLevel;
pub(crate) use recipe::{
    greeter_stack_evidence, remove_login_recipes, RecordedRecipe, LOGIN_RECIPES,
};
#[cfg(test)]
pub(crate) use report::LockSurfaceState;
pub(crate) use report::{
    active_surface_decision, active_surface_trigger_lines, face_login_wired_by_mode,
    keyring_handoff_warnings, login_manager_fact, login_wired_by_mode, status_report_with_modes,
    surface_facts, trigger_hint_for_surface, ActiveLoginWiring, ActiveSurfaceDecision,
    HandoffWarning, SurfaceReadState,
};
pub(crate) use stanzas::BACKUP;
pub(crate) use token::{
    token_delivery_refusal, tokens_a_disable_strands, tokens_a_restore_strands,
};

/// A PAM service to wire. With `vendor` set and no administrator's `/etc` file,
/// irlume keeps an `/etc` override made from the vendor copy; otherwise it
/// backs up and edits the real `/etc` file.
struct Svc {
    etc: &'static str,
    vendor: Option<&'static str>,
}

/// Borrowed view of a [`Svc`], allowing tests and internal wiring helpers to
/// pass stack-allocated paths without leaking memory via `Box::leak`.
#[derive(Clone, Copy)]
struct SvcRef<'a> {
    etc: &'a str,
    vendor: Option<&'a str>,
}

impl Svc {
    fn as_ref(&self) -> SvcRef<'_> {
        SvcRef {
            etc: self.etc,
            vendor: self.vendor,
        }
    }
}

/// Alternate vendor PAM path under `/usr/etc/pam.d/<name>` (openSUSE
/// MicroOS/Aeon/Kalpa hermetic-`/usr` layout) for a `/usr/lib/pam.d/<name>`
/// vendor path, preserving any leading fixture-root prefix.
pub(super) fn vendor_fallback_path(primary: &str) -> Option<String> {
    let primary_path = Path::new(primary);
    let name = primary_path.file_name()?.to_str()?;
    let parent = primary_path.parent()?;
    if !parent.ends_with("usr/lib/pam.d") {
        return None;
    }
    let usr_dir = parent.ancestors().nth(2)?;
    Some(
        usr_dir
            .join("etc/pam.d")
            .join(name)
            .to_string_lossy()
            .into_owned(),
    )
}

/// Resolve the effective vendor PAM file in Linux-PAM / openSUSE search order:
/// `/usr/lib/pam.d/<name>` first, falling back to `/usr/etc/pam.d/<name>` ONLY
/// when the primary path reports `NotFound` (never masking an unreadable or
/// dangling `/usr/lib/pam.d/<name>` entry).
pub(super) fn resolve_vendor_path(primary: &str) -> String {
    match std::fs::symlink_metadata(primary) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return primary.to_owned(),
    }
    if let Some(fallback) = vendor_fallback_path(primary) {
        match std::fs::symlink_metadata(&fallback) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return fallback,
        }
    }
    primary.to_owned()
}

const GREETERS: &[Svc] = &[
    Svc {
        etc: "/etc/pam.d/gdm-password",
        vendor: Some("/usr/lib/pam.d/gdm-password"),
    }, // GNOME / GDM
    Svc {
        etc: "/etc/pam.d/sddm",
        // openSUSE ships this only in the vendor dir (2026-08-30 survey);
        // families with a real /etc file never consult the vendor path.
        vendor: Some("/usr/lib/pam.d/sddm"),
    },
    Svc {
        etc: "/etc/pam.d/lightdm",
        vendor: Some("/usr/lib/pam.d/lightdm"),
    },
    Svc {
        etc: "/etc/pam.d/plasmalogin",
        vendor: Some("/usr/lib/pam.d/plasmalogin"),
    }, // Plasma 6
    Svc {
        etc: "/etc/pam.d/cosmic-greeter",
        vendor: Some("/usr/lib/pam.d/cosmic-greeter"),
    }, // COSMIC (Pop!_OS / System76)
    Svc {
        etc: "/etc/pam.d/greetd",
        // Fedora 45 ships greetd's service only in the vendor dir; f44 and
        // earlier ship /etc/pam.d/greetd.
        vendor: Some("/usr/lib/pam.d/greetd"),
    }, // greetd (sway / wayland / tuigreet)
    Svc {
        etc: "/etc/pam.d/ly",
        vendor: None,
    }, // ly (TUI display manager; `auth include login`, unit is ly@<tty>)
];
// KDE lock: wire the submit-driven `kde` password service with the on-demand
// face block, NOT KDE's ambient `kde-fingerprint` parallel-biometric slot, so
// face engages only on an empty-field Enter (never continuously scanning). The
// `kde` service classifies as ScreenUnlock, so `ondemand` verifies identity and
// releases no credential.
const LOCKSCREEN: Svc = Svc {
    etc: "/etc/pam.d/kde",
    // Arch/Plasma ships the locker service only in the vendor dir; materialize
    // an /etc override from it (like plasmalogin) instead of skipping the lock
    // screen because /etc/pam.d/kde doesn't exist yet.
    vendor: Some("/usr/lib/pam.d/kde"),
};

/// The stock Omarchy lock's password lane. Face rides the polkit-style
/// verify line, NOT the KDE on-demand block: the Omarchy lock dialog submits
/// a typed value (the same type-`yes` consent its polkit agent already
/// carries), and that exact line was live-validated on Omarchy 4.0.1. Its
/// fingerprint sibling lane (`omarchy-lock-fingerprint`) belongs to
/// `irlume fingerprint`, never to this wiring.
const OMARCHY_LOCKSCREEN: Svc = Svc {
    etc: "/etc/pam.d/omarchy-lock-password",
    vendor: None,
};

/// The lock surface for THIS machine. Omarchy's stock lock replaces KDE's:
/// with the distro's autologin default, the lock is where a cold boot
/// actually prompts, so wiring it is not optional there.
type LockSurface = (&'static Svc, fn(&str) -> (String, bool));

fn lock_surface() -> LockSurface {
    lock_surface_for(
        irlume_common::platform::omarchy_present(),
        std::path::Path::new(CINNAMON_LOCKSCREEN.etc).exists(),
    )
}

/// Testable core of [`lock_surface`].
/// The stock Cinnamon screensaver's service (Linux Mint, and any Cinnamon
/// desktop): Debian include-layout, so the KDE on-demand recipe applies, and
/// live-validated on Mint 22.3 the dialog DOES submit empty fields, which is
/// what the on-demand empty-Enter camera arm needs. Typed input never reaches
/// the camera here (by design); it goes to whatever the includes carry, which
/// on Mint is pam_fprintd then the password.
const CINNAMON_LOCKSCREEN: Svc = Svc {
    etc: "/etc/pam.d/cinnamon-screensaver",
    vendor: None,
};

/// Every supported desktop lock surface. `enable` wires the active desktop's
/// chosen surface via [`lock_surface`]; `disable`, rollback path validation,
/// and uninstall verification inspect every supported lock surface so a
/// desktop transition never leaves an earlier lock stack wired.
const ALL_LOCK_SURFACES: &[LockSurface] = &[
    (&LOCKSCREEN, wire_lock),
    (&CINNAMON_LOCKSCREEN, wire_lock),
    (&OMARCHY_LOCKSCREEN, wire_omarchy_lock),
];

fn lock_surface_for(omarchy: bool, cinnamon: bool) -> LockSurface {
    if omarchy {
        (&OMARCHY_LOCKSCREEN, wire_omarchy_lock)
    } else if cinnamon {
        (&CINNAMON_LOCKSCREEN, wire_lock)
    } else {
        (&LOCKSCREEN, wire_lock)
    }
}

/// Omarchy's dedicated face lock lane: created by
/// `omarchy-setup-security-face`, deleted by `omarchy-remove-security-face`,
/// and wired by Omarchy itself. While it exists it owns face-on-lock, and the
/// stock password lane below must not ALSO carry the face line: a face miss
/// there spends a real `pam_faillock` strike (deny=10) on a surface the
/// operator did not choose, the #584 collision arriving uninvited (#607).
const OMARCHY_FACE_LANE: &str = "/etc/pam.d/omarchy-lock-face";

/// Testable core of [`stock_lane_yielded`]: both facts, nothing else.
fn stock_lane_yielded_for(omarchy: bool, face_lane_present: bool) -> bool {
    omarchy && face_lane_present
}

/// Whether the dedicated Omarchy face lane exists and therefore owns
/// face-on-lock for this machine right now.
fn stock_lane_yielded() -> bool {
    stock_lane_yielded_for(
        irlume_common::platform::omarchy_present(),
        std::path::Path::new(OMARCHY_FACE_LANE).exists(),
    )
}

/// The yield fact the marker records (#607): an enable WANTED face-on-lock and
/// the dedicated lane suppressed the wiring. Testable core so the complement
/// property with the effective want stays pinned.
fn marker_face_lock_intent_for(want_face_lock: bool, yielded: bool) -> bool {
    want_face_lock && yielded
}

/// Whether THIS apply should record the yield intent.
pub(crate) fn marker_face_lock_intent(want_face_lock: bool) -> bool {
    marker_face_lock_intent_for(want_face_lock, stock_lane_yielded())
}

/// The reclaim read, as posted on #607: intent recorded, omarchy, the
/// dedicated lane gone, the stock lane not wired. Testable core; the caller
/// supplies "marker present" by having read one at all.
fn lane_reclaim_for(
    face_lock_intent: bool,
    omarchy: bool,
    face_lane_present: bool,
    stock_lane_wired: bool,
) -> bool {
    face_lock_intent && omarchy && !face_lane_present && !stock_lane_wired
}

/// The reverse regression: the dedicated lane APPEARED while our face line
/// still sits in the stock lane. Reconcile then re-applies, and the apply's
/// own yield removes the stock line. Only for a lane the marker says is ours
/// (`with_lock`) and a face want that still holds; testable core. The want is
/// a closure so production can keep the daemon roundtrip (`wants()`) off the
/// common path: `&&` short-circuits and never calls it unless the four cheap
/// facts already demand a decision.
fn lane_yield_for<F: FnOnce() -> bool>(
    omarchy: bool,
    face_lane_present: bool,
    stock_lane_wired: bool,
    with_lock: bool,
    face_lock_wanted: F,
) -> bool {
    omarchy && face_lane_present && stock_lane_wired && with_lock && face_lock_wanted()
}
/// GDM uses a SEPARATE PAM service for fingerprint logins (`gdm-fingerprint`),
/// distinct from `gdm-password` (password/face). It runs pam_fprintd then
/// pam_gnome_keyring, which finds no password and leaves the wallet locked. We
/// slot the `keyring` unseal line between them (ADR-0003) so a fingerprint login
/// opens the wallet. Only present on GNOME/GDM systems; skipped elsewhere.
const FP_GREETERS: &[Svc] = &[Svc {
    etc: "/etc/pam.d/gdm-fingerprint",
    vendor: Some("/usr/lib/pam.d/gdm-fingerprint"),
}];
/// Opt-in via `--with-sudo`. openSUSE Tumbleweed ships sudo's service only in
/// the vendor dir; most families ship a real /etc file.
const SUDO: Svc = Svc {
    etc: "/etc/pam.d/sudo",
    vendor: Some("/usr/lib/pam.d/sudo"),
};
/// polkit's agent helper always authenticates through the `polkit-1` PAM
/// service. Debian/Arch ship a real /etc file (edit-in-place with backup);
/// Fedora ships only the vendor copy (materialize an /etc override from it,
/// like plasmalogin). Opt-in via `--with-polkit`; this is what lets a face
/// match satisfy app prompts such as Bitwarden's biometric unlock.
const POLKIT: Svc = Svc {
    etc: "/etc/pam.d/polkit-1",
    vendor: Some("/usr/lib/pam.d/polkit-1"),
};

// ---- CLI entry ---------------------------------------------------------------

const LOGIN_USAGE: &str = "usage: irlume login <status|enable|disable|reconcile> [--with-sudo] \
     [--with-polkit] [--apply] [--force] [--adjust-jumps]";

/// Parsed human `irlume login` subcommand and validated options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoginCommand {
    Status,
    Enable {
        apply: bool,
        with_sudo: bool,
        with_polkit: bool,
        flags: RunFlags,
    },
    Disable {
        apply: bool,
        with_sudo: bool,
        with_polkit: bool,
        flags: RunFlags,
    },
    Reconcile,
}

/// Parse and validate the complete human `irlume login` argument list before
/// dispatch. Rejects unknown, positional, or out-of-scope flags with a usage
/// hint so contradictory invocations never silently apply changes.
fn parse_login_args(action: Option<&str>, args: &[String]) -> Result<LoginCommand, String> {
    let mut rest = args;
    if rest.first().is_some_and(|a| a == "login") {
        rest = &rest[1..];
    }
    if let Some(act) = action {
        if rest.first().is_some_and(|a| a == act) {
            rest = &rest[1..];
        }
    }
    match action {
        Some("--force") => Err("  (--force applies to login enable and disable only)".into()),
        Some("--adjust-jumps") => {
            Err("  (--adjust-jumps applies to login enable and disable only)".into())
        }
        None | Some("status") => {
            if let Some(arg) = rest.first() {
                if arg == "--force" {
                    return Err("  (--force applies to login enable and disable only)".into());
                }
                if arg == "--adjust-jumps" {
                    return Err(
                        "  (--adjust-jumps applies to login enable and disable only)".into(),
                    );
                }
                return Err(format!("  (unexpected option for login status: {arg})"));
            }
            Ok(LoginCommand::Status)
        }
        Some("reconcile") => {
            if let Some(arg) = rest.first() {
                if arg == "--force" {
                    return Err("  (--force applies to login enable and disable only)".into());
                }
                if arg == "--adjust-jumps" {
                    return Err(
                        "  (--adjust-jumps applies to login enable and disable only)".into(),
                    );
                }
                return Err(format!("  (unexpected option for login reconcile: {arg})"));
            }
            Ok(LoginCommand::Reconcile)
        }
        Some(act @ ("enable" | "disable")) => {
            let (mut apply, mut with_sudo, mut with_polkit, mut force, mut adjust_jumps) =
                (false, false, false, false, false);
            for arg in rest {
                match arg.as_str() {
                    "--apply" => apply = true,
                    "--with-sudo" => with_sudo = true,
                    "--with-polkit" => with_polkit = true,
                    "--force" => force = true,
                    "--adjust-jumps" => adjust_jumps = true,
                    other => {
                        return Err(format!("  (unknown option for login {act}: {other})"));
                    }
                }
            }
            let flags = RunFlags {
                force,
                adjust_jumps,
            };
            if act == "enable" {
                Ok(LoginCommand::Enable {
                    apply,
                    with_sudo,
                    with_polkit,
                    flags,
                })
            } else {
                Ok(LoginCommand::Disable {
                    apply,
                    with_sudo,
                    with_polkit,
                    flags,
                })
            }
        }
        Some(_) => Err("  (without --apply, prints what it WOULD change: a dry run)".into()),
    }
}

pub fn run(action: Option<&str>, args: &[String]) -> ExitCode {
    if let Some(action @ ("lightdm-prestart" | "lightdm-refresh" | "lightdm-view-check")) = action {
        return lightdm_view::run(action, args);
    }
    if let Some(action @ ("lightdm-managed-prepare" | "lightdm-managed-commit")) = action {
        return remote_seats::run_managed_start(action, args);
    }
    let command = match parse_login_args(action, args) {
        Ok(command) => command,
        Err(detail) => {
            eprintln!("{LOGIN_USAGE}");
            eprintln!("{detail}");
            return ExitCode::from(2);
        }
    };
    // On NixOS the system configuration generates the stacks, and the flake
    // module writes irlume's rules. Refused ahead of the root check, the PAM
    // lock and the capability reading, so nothing is asked for or touched.
    let nixos = !matches!(command, LoginCommand::Status) && crate::nixos::host_is_nixos();
    match command {
        LoginCommand::Status => status(),
        LoginCommand::Reconcile if nixos => {
            eprintln!("{}", crate::nixos::RECONCILE_NOTICE);
            ExitCode::SUCCESS
        }
        LoginCommand::Enable { .. } | LoginCommand::Disable { .. } if nixos => {
            eprintln!("{}", crate::nixos::LOGIN_REFUSAL);
            ExitCode::FAILURE
        }
        LoginCommand::Enable {
            apply,
            with_sudo,
            with_polkit,
            flags,
        } => act(true, apply, with_sudo, with_polkit, flags),
        LoginCommand::Disable {
            apply,
            with_sudo,
            with_polkit,
            flags,
        } => act(false, apply, with_sudo, with_polkit, flags),
        LoginCommand::Reconcile => reconcile(),
    }
}

/// True when any greeter or the lock screen carries the irlume wiring; the
/// "is face login actually wired" probe for the TUI dashboard (sudo excluded:
/// face-sudo alone doesn't make the login screen work).
/// Path of the marker recording that `login enable` was applied, and with which
/// flags. Its existence is the signal that irlume login *should* be wired; a
/// distro update that strips our PAM lines does not touch this file.
fn wired_marker_path() -> std::path::PathBuf {
    irlume_common::state_dir().join("login.wired")
}

/// Standard system PAM security directories for the compiled target
/// architecture where Linux-PAM's compiled `DEFAULT_MODULE_PATH` resolves bare
/// module names such as `pam_irlume.so`. Excludes `/usr/local/lib*` and
/// foreign-architecture directories that the active `libpam` cannot load.
fn arch_pam_security_dirs() -> &'static [&'static str] {
    #[cfg(target_arch = "x86_64")]
    {
        &[
            "usr/lib/x86_64-linux-gnu/security",
            "lib/x86_64-linux-gnu/security",
            "usr/lib64/security",
            "lib64/security",
            "usr/lib/security",
            "lib/security",
            "run/current-system/sw/lib/security",
        ]
    }
    #[cfg(target_arch = "aarch64")]
    {
        &[
            "usr/lib/aarch64-linux-gnu/security",
            "lib/aarch64-linux-gnu/security",
            "usr/lib64/security",
            "lib64/security",
            "usr/lib/security",
            "lib/security",
            "run/current-system/sw/lib/security",
        ]
    }
    #[cfg(target_arch = "x86")]
    {
        &[
            "usr/lib/i386-linux-gnu/security",
            "lib/i386-linux-gnu/security",
            "usr/lib/security",
            "lib/security",
            "run/current-system/sw/lib/security",
        ]
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")))]
    {
        &[
            "usr/lib64/security",
            "lib64/security",
            "usr/lib/security",
            "lib/security",
            "run/current-system/sw/lib/security",
        ]
    }
}

/// Core Linux-PAM modules always installed in the active distro's
/// `DEFAULT_MODULE_PATH`. Used to bind the module check to the directory the
/// host's active native-architecture `libpam` actually loads from.
const CORE_PAM_MODULES: &[&str] = &["pam_unix.so", "pam_deny.so", "pam_permit.so"];

/// Maximum symlink hops allowed while verifying the PAM module ancestor chain.
const MAX_PAM_MODULE_SYMLINKS: usize = 32;

/// True only inside a single-UID unprivileged user namespace (such as
/// `bwrap --unshare-user --uid 0 --gid 0`), where `/proc/self/uid_map` maps
/// uid 0 to a single non-zero host uid. Always false on real hosts.
fn in_single_uid_userns() -> bool {
    let Ok(map) = std::fs::read_to_string("/proc/self/uid_map") else {
        return false;
    };
    let mut lines = map.lines().filter(|l| !l.trim().is_empty());
    let Some(first) = lines.next() else {
        return false;
    };
    if lines.next().is_some() {
        return false;
    }
    let mut parts = first.split_whitespace();
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some("0"), Some(host), Some("1")) if host != "0"
    )
}

fn overflow_uid() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(65534)
}

fn fd_is_rdonly(file: &std::fs::File) -> bool {
    use std::os::unix::io::AsRawFd as _;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `file` is a valid open descriptor and `stat` points to valid
    // writable storage for `libc::statvfs`.
    let rc = unsafe { libc::fstatvfs(file.as_raw_fd(), stat.as_mut_ptr()) };
    if rc != 0 {
        return false;
    }
    // SAFETY: `fstatvfs` succeeded and initialized `stat`.
    let stat = unsafe { stat.assume_init() };
    (stat.f_flag & libc::ST_RDONLY) != 0
}

fn trusted_owner(
    meta: &std::fs::Metadata,
    entry_fd: &std::fs::File,
    expected_uid: Option<u32>,
    userns: bool,
) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let Some(uid) = expected_uid else {
        return true;
    };
    if meta.uid() == uid {
        return true;
    }
    // Inside a single-UID bubblewrap sandbox (`--ro-bind / /`), real host root
    // directories appear read-only with the kernel overflow uid.
    userns && uid == 0 && meta.uid() == overflow_uid() && fd_is_rdonly(entry_fd)
}

fn trusted_dir_meta(
    meta: &std::fs::Metadata,
    entry_fd: &std::fs::File,
    is_nix_store_dir: bool,
    expected_uid: Option<u32>,
    userns: bool,
) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    if !meta.is_dir() || !trusted_owner(meta, entry_fd, expected_uid, userns) {
        return false;
    }
    let mode = meta.mode();
    if (mode & 0o002) != 0 {
        return false;
    }
    if (mode & 0o020) != 0 {
        if is_nix_store_dir && (mode & 0o1000) != 0 {
            return true;
        }
        // In a single-UID bwrap userns, only gid 0 exists, so a 0:0 0775 bind
        // mount from a test runner with umask 0002 grants no non-root access.
        if userns && expected_uid == Some(0) && meta.uid() == 0 && meta.gid() == 0 {
            return true;
        }
        return false;
    }
    true
}

fn openat_opath_nofollow(dir: &std::fs::File, comp: &std::ffi::OsStr) -> Option<std::fs::File> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::{AsRawFd as _, FromRawFd as _, OwnedFd};
    let c_comp = CString::new(comp.as_bytes()).ok()?;
    // SAFETY: `dir` is an open directory fd and `c_comp` is NUL-terminated.
    let raw = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c_comp.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw` is a freshly opened non-negative file descriptor.
    Some(std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) }))
}

fn readlinkat_os(dir: &std::fs::File, comp: &std::ffi::OsStr) -> Option<PathBuf> {
    use std::ffi::{CString, OsString};
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    use std::os::unix::io::AsRawFd as _;
    let c_comp = CString::new(comp.as_bytes()).ok()?;
    let mut buf = vec![0u8; 4096];
    // SAFETY: `dir` is open, `c_comp` is NUL-terminated, and `buf` is valid
    // writable storage of length `buf.len()`.
    let n = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            c_comp.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n <= 0 || usize::try_from(n).ok()? >= buf.len() {
        return None;
    }
    buf.truncate(usize::try_from(n).ok()?);
    Some(PathBuf::from(OsString::from_vec(buf)))
}

/// Walk `root/<rel_dir>/<file_name>` component-by-component with
/// `openat(O_PATH | O_NOFOLLOW)`, verifying every symlink owner, every
/// non-`/nix/store` ancestor directory (owner and `(mode & 0o022) == 0`), and
/// the final regular file (non-empty, owner, and `(mode & 0o022) == 0`).
/// Returns the opened regular file descriptor on success.
fn open_trusted_pam_file(
    root: &Path,
    rel_dir: &str,
    file_name: &str,
    expected_uid: Option<u32>,
    allow_userns_ro_leaf: bool,
) -> Option<std::fs::File> {
    use std::collections::VecDeque;
    use std::ffi::{CString, OsString};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::os::unix::io::{AsRawFd as _, FromRawFd as _, OwnedFd};

    let userns = root == Path::new("/") && in_single_uid_userns();
    let root_c = CString::new(root.as_os_str().as_bytes()).ok()?;
    // SAFETY: `root_c` is NUL-terminated.
    let raw_root = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_root < 0 {
        return None;
    }
    // SAFETY: `raw_root` is a freshly opened non-negative file descriptor.
    let root_fd = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw_root) });
    if root == Path::new("/") {
        let root_meta = root_fd.metadata().ok()?;
        if !trusted_dir_meta(&root_meta, &root_fd, false, expected_uid, userns) {
            return None;
        }
    }

    let mut pending: VecDeque<OsString> = Path::new(rel_dir)
        .join(file_name)
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    if pending.is_empty() {
        return None;
    }
    let mut trail: Vec<(OsString, std::fs::File)> = Vec::new();
    let mut hops = 0usize;

    while let Some(comp) = pending.pop_front() {
        if comp == "." {
            continue;
        }
        if comp == ".." {
            if trail.pop().is_none() && root != Path::new("/") {
                return None;
            }
            continue;
        }
        let parent_fd = trail.last().map_or(&root_fd, |(_, fd)| fd);
        let entry_fd = openat_opath_nofollow(parent_fd, &comp)?;
        let meta = entry_fd.metadata().ok()?;
        if meta.file_type().is_symlink() {
            if !trusted_owner(&meta, &entry_fd, expected_uid, userns) {
                return None;
            }
            hops += 1;
            if hops > MAX_PAM_MODULE_SYMLINKS {
                return None;
            }
            let target = readlinkat_os(parent_fd, &comp)?;
            let mut next_parts: Vec<OsString> = Vec::new();
            let rel_target = if target.is_absolute() {
                trail.clear();
                if root == Path::new("/") {
                    target.strip_prefix("/").ok()?
                } else {
                    target.strip_prefix(root).ok()?
                }
            } else {
                target.as_path()
            };
            for part in rel_target.components() {
                match part {
                    std::path::Component::Normal(s) => next_parts.push(s.to_os_string()),
                    std::path::Component::ParentDir => next_parts.push(OsString::from("..")),
                    std::path::Component::CurDir => {}
                    std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                        return None;
                    }
                }
            }
            for part in next_parts.into_iter().rev() {
                pending.push_front(part);
            }
            continue;
        }
        if !pending.is_empty() {
            let is_nix_store_dir =
                trail.len() == 1 && trail[0].0 == "nix" && comp == std::ffi::OsStr::new("store");
            if !trusted_dir_meta(&meta, &entry_fd, is_nix_store_dir, expected_uid, userns) {
                return None;
            }
            trail.push((comp, entry_fd));
            continue;
        }
        let leaf_owner_ok = if allow_userns_ro_leaf {
            trusted_owner(&meta, &entry_fd, expected_uid, userns)
        } else {
            expected_uid.is_none_or(|uid| meta.uid() == uid)
        };
        if !(meta.is_file() && meta.len() > 0 && (meta.mode() & 0o022) == 0 && leaf_owner_ok) {
            return None;
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(format!("/proc/self/fd/{}", entry_fd.as_raw_fd()))
            .ok()?;
        let reopen_meta = file.metadata().ok()?;
        if reopen_meta.is_file()
            && reopen_meta.dev() == meta.dev()
            && reopen_meta.ino() == meta.ino()
        {
            return Some(file);
        }
        return None;
    }
    None
}

fn is_native_elf_file(file: &mut std::fs::File) -> bool {
    use std::io::Read as _;
    let mut hdr = [0u8; 20];
    if file.read_exact(&mut hdr).is_err() || &hdr[0..4] != b"\x7fELF" {
        return false;
    }
    let expected_class: u8 = if cfg!(target_pointer_width = "64") {
        2
    } else {
        1
    };
    if hdr[4] != expected_class {
        return false;
    }
    let machine = match hdr[5] {
        1 => u16::from_le_bytes([hdr[18], hdr[19]]),
        2 => u16::from_be_bytes([hdr[18], hdr[19]]),
        _ => return false,
    };
    let expected_machine: Option<u16> = if cfg!(target_arch = "x86_64") {
        Some(62)
    } else if cfg!(target_arch = "aarch64") {
        Some(183)
    } else if cfg!(target_arch = "x86") {
        Some(3)
    } else if cfg!(target_arch = "riscv64") {
        Some(243)
    } else {
        None
    };
    expected_machine.is_none_or(|want| machine == want)
}

/// Effective Linux-PAM security directories under `root`: when one or more
/// candidate system directories already hold a trusted native-architecture
/// core Linux-PAM module (`pam_unix.so`, `pam_deny.so`, `pam_permit.so`),
/// restrict checks to those active directories so a module dropped in an
/// unrelated distro prefix cannot pass preflight. When none exist (such as in
/// a minimal synthetic test root or masked bwrap sandbox), check all standard
/// target-architecture system directories.
fn effective_pam_security_dirs(root: &Path, expected_uid: Option<u32>) -> Vec<&'static str> {
    let candidates = arch_pam_security_dirs();
    let active: Vec<&'static str> = candidates
        .iter()
        .copied()
        .filter(|rel| {
            CORE_PAM_MODULES.iter().any(|core| {
                open_trusted_pam_file(root, rel, core, expected_uid, true)
                    .is_some_and(|mut f| is_native_elf_file(&mut f))
            })
        })
        .collect();
    if active.is_empty() {
        candidates.to_vec()
    } else {
        active
    }
}

/// Whether `pam_irlume.so` is installed as a non-empty, non-group/world-writable
/// regular file (with trusted non-NixOS ancestors and `expected_uid` ownership
/// when specified) in the effective Linux-PAM module directory under `root`.
/// Follows symlinks safely to preserve NixOS `/nix/store` links.
pub(crate) fn pam_module_installed_in_for_uid(root: &Path, expected_uid: Option<u32>) -> bool {
    effective_pam_security_dirs(root, expected_uid)
        .into_iter()
        .any(|rel| open_trusted_pam_file(root, rel, MODULE, expected_uid, false).is_some())
}

/// Whether `pam_irlume.so` is installed as a valid regular file in the
/// effective PAM security directory under `root` (owner check omitted for
/// non-root fixtures).
#[cfg(test)]
pub(crate) fn pam_module_installed_in(root: &Path) -> bool {
    pam_module_installed_in_for_uid(root, None)
}

/// Whether `pam_irlume.so` is installed on the host in the effective Linux-PAM
/// module directory as a root-owned, non-group/world-writable, non-empty
/// regular file under a trusted ancestor chain.
pub(crate) fn pam_module_installed() -> bool {
    pam_module_installed_in_for_uid(Path::new("/"), Some(0))
}

/// The facts the self-heal marker records (#607 grew `face_lock_intent`;
/// `login` decouples greeter maintenance from opt-in `sudo`/`polkit` scopes so
/// rolling back a greeter enable never causes `reconcile` to re-wire it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WiredMarker {
    /// Whether login greeters (`GREETERS`/`FP_GREETERS`) are under reconcile
    /// maintenance. Defaults to `true` when absent from legacy markers.
    pub(crate) login: bool,
    pub(crate) sudo: bool,
    pub(crate) polkit: bool,
    /// Whether the lock surface is OBSERVED wired. Stays an observation: the
    /// invariant `with_lock=true` implies a surface irlume really wired is
    /// what keeps reconcile from chasing a lock screen that was never ours.
    pub(crate) lock: bool,
    /// Whether an enable WANTED face-on-lock and the wiring was suppressed
    /// because Omarchy's dedicated face lane exists (#607). The recorded
    /// intent reconcile replays when that lane later disappears; absent in
    /// markers written before #607, defaulting false.
    pub(crate) face_lock_intent: bool,
}

impl Default for WiredMarker {
    fn default() -> Self {
        Self {
            login: true,
            sudo: false,
            polkit: false,
            lock: false,
            face_lock_intent: false,
        }
    }
}

/// Persist (on enable) or remove (on disable) the wiring marker. The body is a
/// tiny stable key=value record of the scopes so reconcile re-applies the
/// recorded maintenance choices.
#[cfg(test)]
pub(crate) fn write_wired_marker(enable: bool, marker: &WiredMarker) {
    if let Err(e) = write_wired_marker_checked(enable, marker) {
        if enable {
            eprintln!(
                "[login] warning: could not write the self-heal marker {}: {e}\n\
                 [login] automatic re-wiring after a distro PAM update will not run.",
                wired_marker_path().display()
            );
        }
    }
}

/// Checked, stderr-free variant of `write_wired_marker` for the machine API
/// and rollback paths.
///
/// # Errors
/// The marker file could not be created, written, or removed.
pub(crate) fn write_wired_marker_checked(enable: bool, marker: &WiredMarker) -> Result<(), String> {
    let path = wired_marker_path();
    if !enable {
        return match std::fs::remove_file(&path) {
            Ok(()) => sync_after_change(&path).map_err(String::from),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("could not remove {}: {e}", path.display())),
        };
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    }
    let WiredMarker {
        login: with_login,
        sudo: with_sudo,
        polkit: with_polkit,
        lock: with_lock,
        face_lock_intent,
    } = marker;
    // with_lock records whether we actually wired the lock screen, so a later
    // absence of /etc/pam.d/kde is only a regression when it was ours to maintain
    // (a Plasma package's vendor /usr/lib/pam.d/kde on a GNOME box must not read
    // as a regression and loop reconcile forever).
    let body = format!(
        "with_login={with_login}\nwith_sudo={with_sudo}\nwith_polkit={with_polkit}\nwith_lock={with_lock}\nface_lock_intent={face_lock_intent}\n"
    );
    // 0600, root-owned (enable/reconcile run as root): the marker must not be
    // plantable by a non-root user, since reconcile trusts its with_sudo flag.
    // Atomic: a short write here reads back as all-false (see
    // `read_wired_marker`), which silently drops the sudo, polkit and lock
    // scopes from the self-heal. Reproduced on a full filesystem, where the
    // truncating helper left 4096 bytes of a partial marker while the atomic
    // one left the previous marker intact.
    irlume_common::write_0600_atomic(&path, body.as_bytes()).map_err(|e| e.to_string())
}

/// Re-read the marker's recorded facts. Returns `None` when login was never
/// enabled (no marker), so reconcile does nothing on machines that opted out.
pub(crate) fn read_wired_marker() -> Option<WiredMarker> {
    read_wired_marker_with(true)
}

/// Stderr-free variant of [`read_wired_marker`] for the machine API.
pub(crate) fn read_wired_marker_silent() -> Option<WiredMarker> {
    read_wired_marker_with(false)
}

fn read_wired_marker_with(warn: bool) -> Option<WiredMarker> {
    let path = wired_marker_path();
    // In production (default state dir) the marker must be root-owned: reconcile
    // acts on its sudo flag as root, so a marker a non-root user could plant
    // (were /var/lib/irlume perms ever to slip) must not drive wiring. Skipped
    // under an IRLUME_STATE_DIR sandbox (tests/dev), where it is user-owned and
    // reconcile never runs from the system path unit anyway.
    if std::env::var_os("IRLUME_STATE_DIR").is_none() {
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata(&path).ok()?.uid();
        if uid != 0 {
            if warn {
                eprintln!(
                    "[login] ignoring self-heal marker not owned by root (uid {uid}): {}",
                    path.display()
                );
            }
            return None;
        }
    }
    let body = std::fs::read_to_string(&path).ok()?;
    let flag_or = |key: &str, default: bool| {
        body.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .map(|v| v.trim() == "true")
            .unwrap_or(default)
    };
    // with_login absent in legacy markers defaults to true (all pre-decoupling
    // markers implied greeter maintenance). with_lock and face_lock_intent
    // default to false so legacy markers never trigger false lock regressions
    // or reclaims.
    Some(WiredMarker {
        login: flag_or("with_login", true),
        sudo: flag_or("with_sudo", false),
        polkit: flag_or("with_polkit", false),
        lock: flag_or("with_lock", false),
        face_lock_intent: flag_or("face_lock_intent", false),
    })
}

/// Capture the self-heal marker state before a machine apply so rollback can
/// restore whether `login.wired` existed and what scopes it recorded.
pub(crate) fn snapshot_wired_marker() -> crate::logintx::WiredMarkerBefore {
    match read_wired_marker_silent() {
        Some(marker) => crate::logintx::WiredMarkerBefore::Present {
            login: marker.login,
            sudo: marker.sudo,
            polkit: marker.polkit,
            lock: marker.lock,
            face_lock_intent: marker.face_lock_intent,
        },
        None => crate::logintx::WiredMarkerBefore::Absent,
    }
}

/// Restore the self-heal marker to the state captured before a machine apply.
///
/// # Errors
/// The marker file could not be written or removed.
pub(crate) fn restore_wired_marker(
    before: &crate::logintx::WiredMarkerBefore,
) -> Result<(), String> {
    match *before {
        crate::logintx::WiredMarkerBefore::Absent => {
            write_wired_marker_checked(false, &WiredMarker::default())
        }
        crate::logintx::WiredMarkerBefore::Present {
            login,
            sudo,
            polkit,
            lock,
            face_lock_intent,
        } => write_wired_marker_checked(
            true,
            &WiredMarker {
                login,
                sudo,
                polkit,
                lock,
                face_lock_intent,
            },
        ),
    }
}

/// Persist `marker` during reconcile adoption and report success ONLY when the
/// atomic publish succeeded (`R2-BACK-BUG-001`). Returns `(published_ok, line)`
/// so both production `reconcile` and deterministic unit tests exercise the
/// exact same warning/confirmation decision.
fn adopt_wired_marker_with(
    marker: &WiredMarker,
    marker_path: &Path,
    confirmation: &str,
    writer: impl FnOnce(&WiredMarker) -> Result<(), String>,
) -> (bool, String) {
    match writer(marker) {
        Ok(()) => (true, confirmation.to_owned()),
        Err(error) => (
            false,
            format!(
                "[login] warning: could not write the self-heal marker {}: {error}\n\
                 [login] automatic re-wiring after a distro PAM update will not run.",
                marker_path.display()
            ),
        ),
    }
}

/// Idempotent repair entry point, meant to run unattended from a systemd path
/// unit watching the greeter PAM files. If login was enabled (marker present),
/// first remove blocked remote-seat authentication authority, then establish
/// capabilities before maintaining overrides and re-applying the recorded
/// configuration. Always root (the path unit's service runs as root).
fn reconcile() -> ExitCode {
    // This unit fires when a PAM file changes, which is exactly what every other
    // irlume path does, so without the lock reconcile is the most likely thing
    // to be writing a stack somebody else is halfway through writing.
    let _lock = match lock_pam() {
        Ok(lock) => lock,
        Err(message) => {
            eprintln!("[login] reconcile cannot serialise: {message}");
            return ExitCode::FAILURE;
        }
    };
    let Some(WiredMarker {
        login: with_login,
        sudo: with_sudo,
        polkit: with_polkit,
        lock: with_lock,
        face_lock_intent,
    }) = read_wired_marker()
    else {
        // No marker. Two sub-cases:
        //  - Login IS currently wired (an upgrade from a pre-marker version, or
        //    a hand-wired install): ADOPT the existing wiring into a marker so a
        //    FUTURE distro strip self-heals. This is what the marker migration
        //    covers; without it an upgrader stays un-self-healing until they
        //    happen to re-run `login enable` (the exact gap issue #93 hit).
        //  - Login was never wired: nothing to maintain.
        if !login_wired() {
            return ExitCode::SUCCESS;
        }
        if effective_uid() != 0 {
            // The root-owned marker can't be written as a normal user; the boot
            // service / path unit run as root, so this is only a manual-run edge.
            return ExitCode::SUCCESS;
        }
        let with_sudo = sudo_wired();
        let with_polkit = polkit_wired() == Some(true);
        // Record the lock screen as ours only if the /etc override actually
        // carries the module now (it was wired), not merely because the vendor
        // file exists.
        let (lock_svc, _) = lock_surface();
        let with_lock =
            Path::new(lock_svc.etc).exists() && file_has_module(Path::new(lock_svc.etc));
        let adopted_marker = WiredMarker {
            login: true,
            sudo: with_sudo,
            polkit: with_polkit,
            lock: with_lock,
            face_lock_intent: false,
        };
        let (adopted_ok, notice) = adopt_wired_marker_with(
            &adopted_marker,
            &wired_marker_path(),
            &format!(
                "[login] adopted the existing face-login wiring into the self-heal marker \
                 (sudo={with_sudo}, polkit={with_polkit}, lock={with_lock}); a future distro PAM \
                 update will now re-apply it automatically"
            ),
            |marker| write_wired_marker_checked(true, marker),
        );
        eprintln!("{notice}");
        // The override maintenance a marked run does, on this run too: an
        // upgrade or a state-directory recovery lands here, and its legacy
        // overrides get their tracking line and a changed vendor copy is
        // followed now rather than on the next reconcile.
        // Even if marker publication failed, still run required safety cleanup
        // and maintenance, while retaining failure for the final exit status.
        if !prepare_reconcile() {
            return ExitCode::FAILURE;
        }
        let maintained = maintain_overrides(true, with_sudo, with_polkit, with_lock);
        // Package upgrades start this run, so the face lines of a LightDM
        // that serves remote login screens come out here, not on a later one.
        // Safety removal can erase the last module before the remote-seat
        // classifier runs. Still perform normal regression detection so a
        // legacy adopted stack receives its reseal-only recipe when possible.
        let code = reconcile_wiring(true, with_sudo, with_polkit, with_lock, false);
        return if adopted_ok && maintained {
            code
        } else {
            ExitCode::FAILURE
        };
    };
    // The marker records what `login enable` wired, and it can drift: a real
    // install was found with an irlume-created /etc/pam.d/polkit-1 while its
    // marker said with_polkit=false, so reconcile never maintained polkit and
    // the pre-abort=die stanza would have survived every upgrade unmigrated.
    // The FILE is the ground truth for "is this surface ours": adopt a wired
    // surface the marker missed, the same reasoning as the no-marker adoption
    // above, and record it so the next run agrees.
    let file_sudo = sudo_wired();
    let file_polkit = polkit_wired() == Some(true);
    let adopted = (file_sudo && !with_sudo) || (file_polkit && !with_polkit);
    let with_sudo = with_sudo || file_sudo;
    let with_polkit = with_polkit || file_polkit;
    let adopted_ok = if adopted && effective_uid() == 0 {
        let adopted_marker = WiredMarker {
            login: with_login,
            sudo: with_sudo,
            polkit: with_polkit,
            lock: with_lock,
            face_lock_intent,
        };
        let (ok, notice) = adopt_wired_marker_with(
            &adopted_marker,
            &wired_marker_path(),
            &format!(
                "[login] adopted wired surfaces the marker missed \
                 (sudo={with_sudo}, polkit={with_polkit})"
            ),
            |marker| write_wired_marker_checked(true, marker),
        );
        eprintln!("{notice}");
        ok
    } else {
        true
    };
    // After safety removal and capability establishment, overrides irlume
    // created from vendor files are kept in step before the regression checks:
    // a matching file written by an older release gets its tracking line, and
    // one nobody edited is rebuilt from a changed vendor copy with the settings
    // its irlume lines already have. An override with lines irlume did not
    // write is never written here. None of this starts a re-apply.
    if !prepare_reconcile() {
        return ExitCode::FAILURE;
    }
    let maintained =
        effective_uid() != 0 || maintain_overrides(with_login, with_sudo, with_polkit, with_lock);
    let code = reconcile_wiring(
        with_login,
        with_sudo,
        with_polkit,
        with_lock,
        face_lock_intent,
    );
    if adopted_ok && maintained {
        code
    } else {
        ExitCode::FAILURE
    }
}

/// Remove remote-seat authority before any capability query, camera fallback,
/// or override refresh. Repair can add authentication rules and must wait for
/// established capabilities; removing an existing grant path must not.
/// Called with the PAM lock held, including on the marker-adoption path.
fn prepare_reconcile() -> bool {
    for svc in GREETERS {
        if !remote_seats::governs(service_name(svc.etc)) {
            continue;
        }
        let Some(why) = remote_seats::face_blocked(service_name(svc.etc)) else {
            continue;
        };
        match strip_remote_auth(svc.etc) {
            Ok(true) => eprintln!(
                "[login] {why}; removing LightDM's face and fingerprint lines (pam_irlume only)"
            ),
            Ok(false) => {}
            Err(e) => {
                eprintln!("[login] cannot remove LightDM authentication authority: {e}");
                return false;
            }
        }
    }
    wait_for_daemon_start();
    if !crate::caps_established() {
        eprintln!("[login] cannot assess PAM repair until daemon capabilities are established");
        return false;
    }
    true
}

/// Replace only credential/face auth rules with the existing inert-slot form.
/// No insertion, backup restoration, include rewrite, or session change is
/// permitted here. Keeping one slot per rule also preserves jumps arriving
/// from included stacks; the reseal hand-off and password path stay in place.
fn strip_remote_auth(etc: &str) -> Result<bool, String> {
    let path = Path::new(etc);
    let current = match token::read_stack_file(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("{etc}: {error}")),
    };
    if !current.lines().any(irlume_auth_rule_beyond_reseal) {
        return Ok(false);
    }
    // Linked password/reseal-only stacks need no write and must not prevent
    // unrelated repairs. Validate replacement authority only after the bounded
    // pinned read establishes that an authentication rule needs removal.
    inspect_target(path)?;
    if effective_uid() != 0 {
        return Err("safety removal needs root; run: sudo irlume login reconcile".into());
    }
    // A physical-line replacement cannot safely reason about a continued or
    // unrecognized directive. Report failure without changing its bytes.
    if has_line_continuation(&current) || unreadable_line(&current).is_some() {
        return Err(format!(
            "{etc} contains a PAM line that cannot be safely rewritten"
        ));
    }
    if current
        .lines()
        .filter(|line| irlume_auth_rule_beyond_reseal(line))
        .filter_map(irlume_rule)
        .any(|rule| !control_ignores_module_ignore(rule.control))
    {
        return Err(format!(
            "{etc} gives PAM_IGNORE a non-inert control action; keeping the file"
        ));
    }
    let mut next = String::with_capacity(current.len());
    for line in current.split_inclusive('\n') {
        if irlume_auth_rule_beyond_reseal(line) {
            let inert = overrides::neutralize(line);
            next.push_str(inert.trim_end_matches('\n'));
            if line.ends_with('\n') {
                next.push('\n');
            }
        } else {
            next.push_str(line);
        }
    }
    write_atomic_checked_if(path, &next, Some(&current), &|| Ok(()))?;
    Ok(true)
}

/// Private daemon helper. No socket request or capability probe occurs here.
pub(crate) fn token_lock_helper() -> ExitCode {
    use std::io::Read as _;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    let serve = || -> Result<(), String> {
        if effective_uid() != 0 {
            return Err("token delivery lock helper requires root".into());
        }
        // SAFETY: fcntl validates stdin and creates a new owned descriptor.
        let descriptor = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
        if descriptor < 0 {
            return Err("private helper socket unavailable".into());
        }
        // SAFETY: descriptor was successfully duplicated and is uniquely owned.
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        let mut socket = UnixStream::from(descriptor);
        socket
            .peer_addr()
            .map_err(|_| "helper stdin is not a Unix socket")?;
        // SAFETY: ucred contains plain integers; getsockopt fills the checked buffer.
        let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
        let mut size = std::mem::size_of_val(&peer) as libc::socklen_t;
        // SAFETY: peer and size are live writable buffers with their actual extent.
        if unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                std::ptr::addr_of_mut!(peer).cast(),
                &mut size,
            )
        } != 0
            || size as usize != std::mem::size_of_val(&peer)
            || peer.uid != 0
        {
            return Err("helper socket must originate from root".into());
        }
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        (&mut socket)
            .take(4097)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.is_empty() || bytes.len() > 4096 {
            return Err("invalid helper account".into());
        }
        let user = std::str::from_utf8(&bytes).map_err(|_| "invalid helper account")?;
        if user.contains(['\0', '\n', '\r']) {
            return Err("invalid helper account".into());
        }
        // Reuse the exact lock/recovery and delivery parser, including every
        // legacy exclusion descriptor. The parent bounds this whole process.
        let guard = lock_pam()?;
        if let Some(reason) = token::token_delivery_refusal(user) {
            return Err(reason);
        }
        guard
            .handoff(&socket, Instant::now() + Duration::from_secs(1))
            .map_err(|e| e.to_string())
    };
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// Every surface with a vendor path, with the recipe its override takes.
fn override_surfaces() -> Vec<(&'static Svc, overrides::Recipe)> {
    GREETERS
        .iter()
        .filter(|s| s.vendor.is_some())
        .map(|s| (s, overrides::Recipe::Greeter))
        .chain(
            FP_GREETERS
                .iter()
                .filter(|s| s.vendor.is_some())
                .map(|s| (s, overrides::Recipe::FpGreeter(service_name(s.etc)))),
        )
        .chain([
            (&LOCKSCREEN, overrides::Recipe::Lock),
            (&SUDO, overrides::Recipe::Verify),
            (&POLKIT, overrides::Recipe::Polkit),
        ])
        .collect()
}

/// Reconcile's maintenance step over overrides in the marker's maintained
/// scopes. Returns false when a write failed, which fails the run.
fn maintain_overrides(
    with_login: bool,
    with_sudo: bool,
    with_polkit: bool,
    with_lock: bool,
) -> bool {
    let mut ok = true;
    for (svc, recipe) in override_surfaces() {
        let in_scope = match recipe {
            overrides::Recipe::Greeter | overrides::Recipe::FpGreeter(_) => with_login,
            overrides::Recipe::Lock => with_login || with_lock,
            overrides::Recipe::Verify => with_sudo,
            overrides::Recipe::Polkit => with_polkit,
        };
        if !in_scope {
            continue;
        }
        match maintain_override(svc, recipe) {
            Ok(Some(line)) => eprintln!("{line}"),
            Ok(None) => {}
            Err(e) => {
                eprintln!("[login] ✗ {e}");
                ok = false;
            }
        }
    }
    ok
}

/// Whether a failed write is the administrator's choice rather than a fault:
/// a file made immutable (`chattr +i`, EPERM) or a read-only mount (EROFS).
/// Reconcile then leaves the file alone and says so, instead of failing the
/// unit at every timer run; doctor keeps reporting the pending update.
fn write_refused_by_admin(error: &str) -> bool {
    [
        std::io::Error::from_raw_os_error(1).to_string(),
        std::io::Error::from_raw_os_error(30).to_string(),
    ]
    .iter()
    .any(|reason| error.ends_with(reason.as_str()))
}

/// The maintenance step for one surface: the line to log when it wrote.
fn maintain_override(svc: &Svc, recipe: overrides::Recipe) -> Result<Option<String>, String> {
    let (etc, Some(configured_vendor)) = (Path::new(svc.etc), svc.vendor) else {
        return Ok(None);
    };
    let vendor_owned = resolve_vendor_path(configured_vendor);
    let vendor_path = vendor_owned.as_str();
    // A symlink or a file with several names is refused by every write here;
    // skipping it keeps the unit from failing every half hour over a file
    // doctor already reports.
    if !file_is_created_override(etc) || inspect_target(etc).is_err() {
        return Ok(None);
    }
    let Some(current) = read_optional(etc)? else {
        return Ok(None);
    };
    let vendor = match read_optional(Path::new(vendor_path)) {
        Ok(vendor) => vendor,
        // Unreadable is not absent; leave the file for doctor to report.
        Err(_) => return Ok(None),
    };
    let decided = vendor
        .as_deref()
        .map(|v| crate::logintx::sha256_hex(v.as_bytes()));
    let maintenance = with_stack_reader(stack_reader(svc.etc), || {
        overrides::maintenance(recipe, &current, vendor_path, vendor.as_deref())
    });
    let (content, done) = match maintenance {
        overrides::Maintenance::Record(content) => (
            content,
            format!("recorded {vendor_path} in the override header; no PAM line changed"),
        ),
        overrides::Maintenance::Refresh(content) => (
            content,
            format!(
                "rebuilt from {vendor_path}, which changed since irlume created this override; \
                 irlume's lines keep their settings"
            ),
        ),
        overrides::Maintenance::Blocked(overrides::Hold::Unreadable) => {
            let why = overrides::maintenance_unread(&current, vendor_path, vendor.as_deref());
            return Ok(why.map(|why| {
                format!(
                    "[login] ⚠ {}: left as it is: {why}, and reconcile changes no file it \
                     cannot read as PAM does",
                    svc.etc
                )
            }));
        }
        overrides::Maintenance::Nothing | overrides::Maintenance::Blocked(_) => return Ok(None),
    };
    let content = scope_attempt_markers(&content, service_name(svc.etc));
    // The maintenance owner infers the reseal-only recipe from the reduced
    // stack. Let that recipe propagate vendor policy updates while remote
    // seats remain enabled, but never publish a result that restores their
    // authentication authority. Check again at publication if policy changes
    // after the first check; the PAM lock does not lock LightDM configuration.
    let check_remote = || {
        if (has_line_continuation(&content)
            || unreadable_line(&content).is_some()
            || content.lines().any(irlume_auth_rule_beyond_reseal))
            && remote_seats::face_blocked(service_name(svc.etc)).is_some()
        {
            Err(format!(
                "{}: override maintenance cannot prove remote-seat authentication stays disabled",
                svc.etc
            ))
        } else {
            Ok(())
        }
    };
    check_remote()?;
    // Made from the vendor copy read above, so kept only while that copy is
    // still the same once the file is in place, as in `wire_override`. A
    // package that changed it meanwhile starts another reconcile, which
    // decides afresh.
    let vendor_moved = std::cell::Cell::new(false);
    let still = || -> Result<(), String> {
        #[cfg(test)]
        {
            change_vendor_for_test(Path::new(vendor_path));
            appear_primary_vendor_for_test(Path::new(configured_vendor));
        }
        if resolve_vendor_path(configured_vendor) == vendor_path
            && vendor_digest_now(vendor_path) == decided
        {
            check_remote()
        } else {
            vendor_moved.set(true);
            Err(format!(
                "{vendor_path} changed while irlume was writing {}",
                svc.etc
            ))
        }
    };
    match write_atomic_checked_if(etc, &content, Some(&current), &still) {
        Ok(()) => Ok(Some(format!("[login] {}: {done}", svc.etc))),
        Err(e) if write_refused_by_admin(&e.message) => Ok(Some(format!(
            "[login] ⚠ {}: left as it is, since it cannot be written ({e})",
            svc.etc
        ))),
        Err(e) if vendor_moved.get() && !e.landed => Ok(Some(format!(
            "[login] ⚠ {}: left as it is: {e}; the next reconcile decides again",
            svc.etc
        ))),
        Err(e) => Err(e.into()),
    }
}

/// Whether reconcile's maintenance step would rebuild an override from a
/// changed vendor copy: the TUI offers the reconcile for it. Kept apart from
/// [`reconcile_needed`], which means the wiring was lost and logins fall back
/// to the password; here the wiring works and only a vendor update waits.
/// Recording a tracking line is not offered (it changes no PAM line), nor is an
/// edited override (reconcile never writes one, so offering it would loop).
pub(crate) fn override_refresh_due() -> bool {
    if crate::nixos::host_is_nixos() {
        return false;
    }
    let stat = std::fs::symlink_metadata(wired_marker_path())
        .map(|_| ())
        .map_err(|e| e.kind());
    if !marked_for_maintenance(stat, || read_wired_marker().is_some(), login_wired) {
        return false;
    }
    override_surfaces()
        .into_iter()
        .any(|(svc, recipe)| refresh_due_for(svc, recipe))
}

/// Whether reconcile would run its maintenance step, as far as this process
/// can tell. Reconcile maintains overrides only with a marker, which lives in
/// the root-only state directory: the TUI runs as the person and usually
/// cannot even see whether it exists (`stat` is refused). The wiring itself
/// is readable, and a rebuild needs irlume's lines in the file anyway, so a
/// marker that cannot be looked at is judged by that.
fn marked_for_maintenance(
    stat: Result<(), std::io::ErrorKind>,
    marker: impl FnOnce() -> bool,
    wired: impl FnOnce() -> bool,
) -> bool {
    match stat {
        Ok(()) => marker(),
        Err(std::io::ErrorKind::NotFound) => false,
        Err(_) => wired(),
    }
}

/// [`override_refresh_due`] for one surface: the same reads and the same pure
/// decision [`maintain_override`] takes, so the offer and the repair agree.
fn refresh_due_for(svc: &Svc, recipe: overrides::Recipe) -> bool {
    let etc = Path::new(svc.etc);
    let Some(configured_vendor) = svc.vendor else {
        return false;
    };
    let vendor_owned = resolve_vendor_path(configured_vendor);
    let vendor_path = vendor_owned.as_str();
    if !file_is_created_override(etc) || inspect_target(etc).is_err() {
        return false;
    }
    let (Ok(Some(current)), Ok(vendor)) =
        (read_optional(etc), read_optional(Path::new(vendor_path)))
    else {
        return false;
    };
    matches!(
        with_stack_reader(stack_reader(svc.etc), || {
            overrides::maintenance(recipe, &current, vendor_path, vendor.as_deref())
        }),
        overrides::Maintenance::Refresh(_)
    )
}

/// Aggregate read-only drift state across all irlume-created `/etc/pam.d`
/// vendor overrides, without exposing file paths or PAM lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OverrideDriftSummary {
    /// Every vendor-backed service either has no `/etc/pam.d` file or holds a
    /// non-override file, and all inspected files were readable.
    None,
    /// At least one irlume-created override exists, all present overrides match
    /// their current vendor copy (`U1`, `L1`, `E1`), and none were unreadable.
    InSync,
    /// At least one irlume-created override diverged from its vendor copy (the
    /// vendor copy changed or disappeared, or a legacy override differs).
    Drifted,
    /// No confirmed drift was observed, but at least one surface or override
    /// vendor copy was unreadable or unmaintained (e.g., symlink or hardlink).
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SurfaceOverrideState {
    AbsentOrNotOverride,
    InSync,
    Drifted,
    Unknown,
}

fn classify_override_surface(
    etc: Result<Option<&str>, ()>,
    etc_inspected: impl FnOnce() -> bool,
    vendor: impl FnOnce() -> Result<Option<String>, ()>,
) -> SurfaceOverrideState {
    let current = match etc {
        Ok(Some(text)) => text,
        Ok(None) => return SurfaceOverrideState::AbsentOrNotOverride,
        Err(()) => return SurfaceOverrideState::Unknown,
    };
    let Some(parsed) = overrides::parse(current) else {
        return SurfaceOverrideState::AbsentOrNotOverride;
    };
    if !etc_inspected() {
        return SurfaceOverrideState::Unknown;
    }
    let vendor_text = match vendor() {
        Ok(text) => text,
        Err(()) => return SurfaceOverrideState::Unknown,
    };
    match overrides::classify(&parsed, vendor_text.as_deref()) {
        overrides::Class::U1 | overrides::Class::L1 | overrides::Class::E1 => {
            SurfaceOverrideState::InSync
        }
        overrides::Class::U2
        | overrides::Class::E2
        | overrides::Class::L2
        | overrides::Class::U3
        | overrides::Class::E3
        | overrides::Class::L3 => SurfaceOverrideState::Drifted,
    }
}

fn summarize_override_states(
    states: impl IntoIterator<Item = SurfaceOverrideState>,
) -> OverrideDriftSummary {
    let mut saw_in_sync = false;
    let mut saw_unknown = false;
    for state in states {
        match state {
            SurfaceOverrideState::Drifted => return OverrideDriftSummary::Drifted,
            SurfaceOverrideState::Unknown => saw_unknown = true,
            SurfaceOverrideState::InSync => saw_in_sync = true,
            SurfaceOverrideState::AbsentOrNotOverride => {}
        }
    }
    if saw_unknown {
        OverrideDriftSummary::Unknown
    } else if saw_in_sync {
        OverrideDriftSummary::InSync
    } else {
        OverrideDriftSummary::None
    }
}

/// Read-only aggregate override drift check across every vendor-backed PAM
/// surface, distinguishing absent overrides, in-sync overrides, vendor-changed
/// or edited drift, and unreadable or unmaintained files.
pub(crate) fn override_drift_summary() -> OverrideDriftSummary {
    let states = override_surfaces().into_iter().filter_map(|(svc, _)| {
        let etc_path = Path::new(svc.etc);
        let configured_vendor = svc.vendor?;
        let vendor_path = resolve_vendor_path(configured_vendor);
        let etc_read = read_optional(etc_path).map_err(|_| ());
        Some(classify_override_surface(
            etc_read.as_ref().map(|opt| opt.as_deref()).map_err(|_| ()),
            || inspect_target(etc_path).is_ok(),
            || read_optional(Path::new(&vendor_path)).map_err(|_| ()),
        ))
    });
    summarize_override_states(states)
}

#[cfg(test)]
pub(crate) fn render_test_override(vendor_path: &str, vendor: &str, wired: &str) -> String {
    overrides::render(vendor_path, vendor, wired)
}

#[cfg(test)]
pub(crate) fn override_drift_summary_for_test<'a>(
    entries: impl IntoIterator<
        Item = (
            bool,
            Result<Option<&'a str>, ()>,
            Result<Option<&'a str>, ()>,
        ),
    >,
) -> OverrideDriftSummary {
    let states = entries.into_iter().map(|(inspected, etc, vendor)| {
        classify_override_surface(
            etc,
            || inspected,
            || vendor.map(|opt| opt.map(str::to_owned)),
        )
    });
    summarize_override_states(states)
}

/// One override that needs attention, for doctor and `login status`.
pub(crate) struct OverrideReport {
    /// The PAM service name. Never a path: doctor's detail is machine output.
    pub(crate) service: &'static str,
    /// The `/etc` path, for the human `login status` report only.
    pub(crate) path: &'static str,
    pub(crate) level: overrides::Level,
    pub(crate) note: String,
}

/// Every irlume-created override that is not simply in step with its vendor
/// copy, and why.
pub(crate) fn override_reports() -> Vec<OverrideReport> {
    override_surfaces()
        .into_iter()
        .filter_map(|(svc, recipe)| {
            let etc = Path::new(svc.etc);
            let configured_vendor = svc.vendor?;
            let vendor_owned = resolve_vendor_path(configured_vendor);
            let vendor_path = vendor_owned.as_str();
            if !file_is_created_override(etc) {
                return None;
            }
            let service = service_name(svc.etc);
            let report = |level, note: String| {
                Some(OverrideReport {
                    service,
                    path: svc.etc,
                    level,
                    note,
                })
            };
            if let Err(why) = inspect_target(etc) {
                return report(
                    overrides::Level::Info,
                    format!("not maintained: {}", why.replace(svc.etc, "the file")),
                );
            }
            let current = match read_optional(etc) {
                Ok(Some(current)) => current,
                Ok(None) => return None,
                // Informational: an unprivileged doctor may simply lack the
                // permission, which is no fault of the file.
                Err(_) => {
                    return report(overrides::Level::Info, "cannot be read here".to_string());
                }
            };
            let vendor = match read_optional(Path::new(vendor_path)) {
                Ok(vendor) => vendor,
                Err(_) => {
                    return report(
                        overrides::Level::Info,
                        "its vendor copy cannot be read here".to_string(),
                    );
                }
            };
            let siblings: Vec<String> = [".rpmnew", ".pacnew", ".dpkg-dist"]
                .iter()
                .map(|suffix| format!("{service}{suffix}"))
                .filter(|name| etc.with_file_name(name).exists())
                .collect();
            // A `.pre-irlume` holding another file stops `--force`, so the
            // note that suggests it says to move that file first.
            let backup_name = format!("{service}{BACKUP}");
            let stale_backup = matches!(
                read_optional(&etc.with_file_name(&backup_name)),
                Ok(Some(backup)) if backup != current
            );
            let assessed = with_stack_reader(stack_reader(svc.etc), || {
                overrides::assess(
                    recipe,
                    &current,
                    vendor_path,
                    vendor.as_deref(),
                    &siblings,
                    stale_backup.then_some(backup_name.as_str()),
                    scope_flag(svc.etc),
                )
            });
            match assessed {
                (overrides::Level::Pass, _) | (_, None) => None,
                (level, Some(note)) => report(level, note),
            }
        })
        .collect()
}

/// Whether deleting `path` would leave its service with no PAM configuration:
/// the file is a surface's `/etc` copy and that surface's vendor file is gone
/// (or cannot be seen). PAM then falls back to `other`, which denies, so every
/// login through that service fails, the password included. Verify and the
/// rollback precheck ask this before a rollback would remove a file apply
/// created; the removal itself asks [`vendor_gone_service`].
pub(crate) fn removal_orphans_service(path: &Path) -> bool {
    removal_orphans_in(&override_pairs(), path)
}

/// [`removal_orphans_service`] over a given list of `(etc, vendor)` paths, so
/// a test can name surfaces under a temporary root.
pub(crate) fn removal_orphans_in(surfaces: &[(&str, &str)], path: &Path) -> bool {
    surfaces.iter().any(|(etc, _)| Path::new(etc) == path)
        && removal_orphans_for(path.exists(), !vendor_gone_in(surfaces, path))
}

/// Whether `path` is a surface's `/etc` copy whose vendor file is gone, or is
/// not one PAM can use (see [`vendor_usable`]), whatever is at `path` now.
/// The removal a rollback makes asks this again once the file it removes is
/// out of the way, where [`removal_orphans_service`], which needs the file
/// there, says no.
pub(crate) fn vendor_gone_service(path: &Path) -> bool {
    vendor_gone_in(&override_pairs(), path)
}

/// [`vendor_gone_service`] over a given list of `(etc, vendor)` paths.
pub(crate) fn vendor_gone_in(surfaces: &[(&str, &str)], path: &Path) -> bool {
    surfaces
        .iter()
        .find(|(etc, _)| Path::new(etc) == path)
        .is_some_and(|(_, vendor)| !vendor_usable(&resolve_vendor_path(vendor)))
}

/// Whether PAM can use the vendor file at `vendor_path` as the service's
/// stack: a regular file (through a symlink too, as PAM follows one) that can
/// be opened. Something else at that path, such as a directory or a FIFO a
/// package transaction leaves there for a moment, is not one, and a service
/// whose `/etc` override is removed then has no configuration. A FIFO is never
/// opened: its type is checked first.
fn vendor_usable(vendor_path: &str) -> bool {
    std::fs::metadata(vendor_path).is_ok_and(|meta| meta.is_file())
        && std::fs::File::open(vendor_path).is_ok()
}

/// The `(etc, vendor)` paths of the surfaces irlume may create overrides for.
fn override_pairs() -> Vec<(&'static str, &'static str)> {
    override_surfaces()
        .iter()
        .filter_map(|(svc, _)| Some((svc.etc, svc.vendor?)))
        .collect()
}

/// Testable core of [`removal_orphans_in`].
fn removal_orphans_for(file_exists: bool, vendor_exists: bool) -> bool {
    file_exists && !vendor_exists
}

/// The rest of reconcile: the regression checks and, when one fires, the
/// re-apply of the recorded wiring.
/// Whether this surface counts for [`anchor_gone_regression`]: a surface
/// this configuration wants its recipe to land in, the active display
/// manager's own greeter among them. A remote-seat greeter is governed by
/// [`remote_seat_change`]; a surface nothing wants is unwired by any apply,
/// which reconcile's other checks scope as ever.
fn anchor_gone_counts(
    role: &str,
    want: bool,
    blocked: bool,
    primary: Option<&str>,
    svc: &str,
) -> bool {
    (role == ROLE_LOGIN && !blocked && want && primary == Some(svc))
        || (want
            && (role == ROLE_SUDO
                || role == ROLE_POLKIT
                || role == ROLE_LOCK
                || role == ROLE_LOGIN_FP))
}

/// Whether a wired surface's recipe can no longer land: the surface holds
/// irlume's lines, and the enable for it would only take them out, because
/// no anchor qualifies anymore (#932). The stale layout still answers every
/// presence check (the module is in the file), so reconcile re-applies the
/// wiring, which performs that removal, instead of fast-pathing over it:
/// every surface this configuration wants wired, the active login greeter
/// among them, the opt-in surfaces as [`wired_surface_regressed`] scopes
/// them.
fn anchor_gone_regression(
    with_login: bool,
    with_sudo: bool,
    with_polkit: bool,
    with_lock: bool,
) -> bool {
    // `(unknown)` and no display manager at all name no greeter, so the
    // greeter leg of the walk never counts; the lock, fingerprint and
    // opt-in surfaces do not depend on the active display manager and are
    // probed as ever. When `with_login` is false (greeter rollback preserved
    // only opt-in sudo/polkit scopes), greeter and unmaintained lock anchors
    // are excluded.
    let primary = active_display_manager()
        .map(|dm| dm_pam_services(&dm).0)
        .filter(|primary| *primary != "(unknown)");
    let mut gone = false;
    walk_surfaces(
        true,
        with_sudo,
        with_polkit,
        &mut |svc, role, wire, want, blocked, _| {
            let role_in_scope = match role {
                ROLE_LOGIN | ROLE_LOGIN_FP => with_login,
                ROLE_LOCK => with_login || with_lock,
                ROLE_SUDO | ROLE_POLKIT => true,
                _ => false,
            };
            if gone
                || !role_in_scope
                || !anchor_gone_counts(role, want, blocked, primary, service_name(svc.etc))
            {
                return;
            }
            gone = wire_service_probe(svc, true, wire)
                .is_ok_and(|o| enable_drops(true, false, Some(&o)));
        },
    );
    gone
}

fn reconcile_wiring(
    with_login: bool,
    with_sudo: bool,
    with_polkit: bool,
    with_lock: bool,
    face_lock_intent: bool,
) -> ExitCode {
    // prepare_reconcile established capabilities before override maintenance
    // and this repair pass. Its safety-only removal ran before that query.
    // #607: the Omarchy lane pair is its own regression shape. The lane facts
    // are read once here and given to both pure cores, so this check and
    // `reconcile_needed` cannot disagree about them.
    let omarchy = irlume_common::platform::omarchy_present();
    let face_lane_present = Path::new(OMARCHY_FACE_LANE).exists();
    let stock_wired = lock_wired();
    let reclaim = lane_reclaim_for(face_lock_intent, omarchy, face_lane_present, stock_wired);
    let lane_yield = lane_yield_for(omarchy, face_lane_present, stock_wired, with_lock, || {
        wants().face_lock
    });
    // A greeter `remote_seats` governs can need its face lines stripped or
    // put back while the module stays in its stack.
    let remote_seat = if with_login {
        remote_seat_change()
    } else {
        None
    };
    let login_regressed = with_login && active_login_regressed();
    let recipe_stale = with_login && login_recipe_stale();
    if !login_regressed
        && !recipe_stale
        && remote_seat.is_none()
        && !lockscreen_regressed(with_lock)
        && !wired_surface_regressed(with_login, with_sudo, with_polkit)
        && !anchor_gone_regression(with_login, with_sudo, with_polkit, with_lock)
        && !reclaim
        && !lane_yield
    {
        // Still intact; the common case after a spurious file-change event.
        // Every surface the marker claims must be checked, not just the login
        // greeter: sudo, polkit and the fingerprint-keyring service can be
        // stripped on their own while the greeter stays wired.
        return ExitCode::SUCCESS;
    }
    if effective_uid() != 0 {
        eprintln!("[login] reconcile needs root; run: sudo irlume login reconcile");
        return ExitCode::FAILURE;
    }
    if reclaim {
        eprintln!("[login] the dedicated Omarchy face lane is gone; restoring the stock lock lane");
    } else if lane_yield {
        eprintln!("[login] the dedicated Omarchy face lane exists; yielding the stock lock lane");
    } else if let Some(RemoteSeat::Strip(why)) = &remote_seat {
        eprintln!("[login] {why}; removing LightDM's face and fingerprint lines");
    } else if let Some(RemoteSeat::Restore) = &remote_seat {
        eprintln!(
            "[login] LightDM no longer serves remote login screens; restoring its face lines"
        );
    } else if let Some(RemoteSeat::Unwire) = &remote_seat {
        eprintln!("[login] LightDM's reseal lines lost their anchor; removing them");
    } else if recipe_stale && !login_regressed {
        eprintln!(
            "[login] a login stack holds an earlier irlume recipe; re-applying irlume wiring"
        );
    } else if with_login {
        eprintln!("[login] greeter PAM configuration changed; re-applying irlume wiring");
    } else {
        eprintln!("[login] maintained PAM scope changed; re-applying irlume wiring");
    }
    // The lock is already held above; taking it again would deadlock.
    act_holding_lock(
        true,
        true,
        with_sudo,
        with_polkit,
        with_login,
        with_login || with_lock || face_lock_intent,
        ScopeOrigin::Marker,
        RunFlags::default(),
    )
}

/// Whether the ACTIVE display manager's own greeter service carries the module.
/// [`login_wired`] is any-of (true if any greeter/lock file has the line), which
/// gives reconcile a blind spot: a distro update that strips only the active
/// greeter while a stale/inactive greeter file keeps the line would leave
/// `login_wired()` true and the real login broken. This checks the greeter the
/// active DM actually consults, so reconcile repairs the login that matters. An
/// absent active-greeter file counts as not-wired too (a deleted /etc override).
/// Falls back to `login_wired()` when the active DM is unknown/absent.
/// Does the KDE lock-screen override actually carry the module right now?
///
/// The self-heal marker records this so a later absence is only a regression
/// when the line was ours to maintain. Both apply paths must record what is
/// WIRED rather than what was asked for: writing `with_lock=true` on a host that
/// wires no lock screen makes reconcile chase a surface that was never there.
pub(crate) fn lock_wired() -> bool {
    let (svc, _) = lock_surface();
    Path::new(svc.etc).exists() && file_has_module(Path::new(svc.etc))
}

/// Does the sudo stack carry the module right now? irlume's line always lives
/// in the /etc file, whether it edited that file or materialized it from the
/// vendor copy.
fn sudo_wired() -> bool {
    let etc = Path::new(SUDO.etc);
    etc.exists() && file_has_module(etc)
}

/// Whether the active greeter's stack carries irlume's module, whatever its
/// lines do: reconcile's intactness rule, under which a greeter left with
/// only its reseal lines (`remote_seats`) is intact. Doctor reports face
/// login from [`active_surface_decision`] instead.
pub(crate) fn active_login_wired() -> bool {
    let Some(dm) = active_display_manager() else {
        return login_wired();
    };
    let (primary, _fp) = dm_pam_services(&dm);
    if primary == "(unknown)" {
        return login_wired();
    }
    let etc = PathBuf::from(format!("/etc/pam.d/{primary}"));
    etc.exists() && file_has_module(&etc)
}

/// A missing active greeter is repairable only when today's recipe can land.
/// This also handles old markers: no new marker field is needed, and a later
/// PAM update that restores the anchor makes the greeter eligible again.
fn active_login_regressed() -> bool {
    if active_login_wired() {
        return false;
    }
    missing_greeter_regressed(crate::caps_established(), || {
        let Some(dm) = active_display_manager() else {
            return true;
        };
        let (primary, _) = dm_pam_services(&dm);
        if primary == "(unknown)" {
            return true;
        }
        let mut repairable = false;
        walk_surfaces(true, false, false, &mut |svc, role, wire, want, _, _| {
            if role == ROLE_LOGIN && service_name(svc.etc) == primary {
                repairable = greeter_repairable(svc, want, wire);
            }
        });
        repairable
    })
}

fn missing_greeter_regressed(ready: bool, probe: impl FnOnce() -> bool) -> bool {
    !ready || probe()
}

fn greeter_repairable(svc: &Svc, want: bool, wire: &dyn Fn(&str) -> (String, bool)) -> bool {
    want && wire_service_probe(svc, true, wire).is_ok_and(|o| recipe_lands(&o))
}

/// Whether the KDE lock-screen face wiring regressed. Two shapes, both of which
/// `active_login_wired` (login greeter only) misses while the DM greeter stays
/// intact: a pambase / pam-auth-update regeneration STRIPS the module from the
/// /etc/pam.d/kde override, OR a package update DELETES the override entirely
/// (reverting to the vendor-only service). On a non-KDE box the vendor file is
/// absent, so a missing override is not a regression — there is nothing to
/// maintain there. reconcile re-materializes/re-wires in either case.
fn lockscreen_regressed(with_lock: bool) -> bool {
    // Only maintain the lock screen if we actually wired it (marker with_lock).
    // Otherwise a Plasma vendor file present on a non-KDE box, or a box that
    // chose fingerprint/RGB-less (no face lock), would read as a permanent
    // regression and loop reconcile.
    if !with_lock {
        return false;
    }
    let (svc, _) = lock_surface();
    let vendor_owned = svc.vendor.map(resolve_vendor_path);
    lock_regressed(Path::new(svc.etc), vendor_owned.as_deref().map(Path::new))
}

/// Testable core of [`lockscreen_regressed`]: the /etc override was stripped in
/// place (still there, lost the module), or it was deleted while a `vendor`
/// service remains (a KDE box `login enable` had materialized and a package
/// removed). A path taken from a real Svc so a temp path can drive it in tests.
fn lock_regressed(etc: &Path, vendor: Option<&Path>) -> bool {
    if etc.exists() {
        return !file_has_module(etc); // stripped in place
    }
    vendor.is_some_and(|v| v.exists()) // deleted, but re-materializable from vendor
}

#[cfg(test)]
fn path_regressed(etc: &Path) -> bool {
    etc.exists() && !file_has_module(etc)
}

/// Whether a surface we RECORDED as wired has since lost the module.
///
/// The login greeter and the KDE lock screen were checked; `sudo`, polkit and
/// the fingerprint-keyring service were not. That left the self-heal half open:
/// a distro update that rewrote only one of those healed nothing, because
/// reconcile saw the login greeter intact and returned "still intact" without
/// looking further. The feature then stopped working silently, which is the
/// exact failure mode the self-heal exists to prevent (issue #93).
///
/// Found on hardware: stripping `/etc/pam.d/gdm-fingerprint` on a wired box left
/// it stripped through both a manual `login reconcile` and the path unit's
/// automatic run.
///
/// Each surface is only maintained if the marker says we wired it, so a file
/// that was never ours cannot make reconcile loop forever.
/// Whether the polkit file carries the module on an OLD control that ignores
/// PAM_ABORT. The current stanza is `[success=done new_authtok_reqd=done
/// abort=die default=ignore]`; anything else with the module is a pre-#424
/// wiring under which a module decline is silently ignored.
fn polkit_stanza_stale(etc: &Path) -> bool {
    std::fs::read_to_string(etc).is_ok_and(|c| {
        c.lines()
            .filter_map(irlume_rule)
            .any(|r| !r.control.contains("abort=die"))
    })
}

/// Whether one login service carries a pre-deferral, pre-attempt-reset, or
/// pre-`ondemand` `ly` (`facefirst`) recipe that reconcile must refresh even
/// when its vendor files did not change. Reuse the normal writer's gate/jump
/// checks rather than editing a possibly administrator-customized PAM rule.
/// The answer comes from the file alone, as [`polkit_stanza_stale`]'s does: a
/// stack the writer declines to change stays stale, and each reconcile run
/// examines it again and says so.
fn login_service_recipe_stale(svc: &Svc) -> bool {
    let Some(path) = service_present(svc) else {
        return false;
    };
    let Ok(content) = token::read_stack_file(&path) else {
        return false;
    };
    let service = service_name(svc.etc);
    let old_face = content.lines().filter_map(irlume_rule).any(|rule| {
        if rule.phase != "auth" || !rule.args.contains(&"unseal") {
            return false;
        }
        let pre_defer = !rule.args.contains(&"defer_wallet")
            && rule
                .args
                .iter()
                .all(|arg| matches!(*arg, "unseal" | "ondemand" | "facefirst" | "kr"));
        let old_ly_facefirst = service == "ly"
            && rule.args.contains(&"facefirst")
            && !rule.args.contains(&"ondemand")
            && rule
                .args
                .iter()
                .all(|arg| matches!(*arg, "unseal" | "facefirst" | "kr" | "defer_wallet"));
        pre_defer || old_ly_facefirst
    });
    let has_begin = content
        .lines()
        .find(|line| is_auth_directive(line) || is_at_include(line))
        .and_then(irlume_rule)
        .is_some_and(|rule| {
            rule.args.contains(&"begin")
                && rule.args.contains(&"reseal")
                && rule.args.contains(&format!("service={service}").as_str())
        });
    (old_face || !has_begin)
        && with_stack_reader(stack_reader(&path.to_string_lossy()), || {
            session_reaches_reseal(&content, &grammar::read_stack)
        })
}

/// Whether any installed login greeter carries an earlier irlume recipe that
/// `irlume login reconcile` should upgrade.
fn login_recipe_stale() -> bool {
    GREETERS
        .iter()
        .chain(FP_GREETERS.iter())
        .any(login_service_recipe_stale)
}

fn wired_surface_regressed(with_login: bool, with_sudo: bool, with_polkit: bool) -> bool {
    let fp_vendors: Vec<Option<String>> = if with_login {
        FP_GREETERS
            .iter()
            .map(|s| s.vendor.map(resolve_vendor_path))
            .collect()
    } else {
        Vec::new()
    };
    let fp: Vec<(&Path, Option<&Path>)> = if with_login {
        FP_GREETERS
            .iter()
            .zip(&fp_vendors)
            .map(|(s, v)| (Path::new(s.etc), v.as_deref().map(Path::new)))
            .collect()
    } else {
        Vec::new()
    };
    let sudo_vendor = SUDO.vendor.map(resolve_vendor_path);
    let polkit_vendor = POLKIT.vendor.map(resolve_vendor_path);
    surfaces_regressed(
        with_sudo.then(|| (Path::new(SUDO.etc), sudo_vendor.as_deref().map(Path::new))),
        with_polkit.then(|| {
            (
                Path::new(POLKIT.etc),
                polkit_vendor.as_deref().map(Path::new),
            )
        }),
        &fp,
    )
}

/// Testable core of [`wired_surface_regressed`], taking the paths so a temp
/// directory can drive it. `sudo`/`polkit` are `None` when the marker says we
/// never wired them; each carries its vendor path when it has one.
fn surfaces_regressed(
    sudo: Option<(&Path, Option<&Path>)>,
    polkit: Option<(&Path, Option<&Path>)>,
    fp_services: &[(&Path, Option<&Path>)],
) -> bool {
    // sudo is materialized from a vendor copy where the distribution ships it
    // only there (openSUSE Tumbleweed), so a deleted /etc override is a
    // regression the same way it is for polkit below. Elsewhere there is no
    // vendor copy and only a stripped file counts.
    if sudo.is_some_and(|(etc, vendor)| lock_regressed(etc, vendor)) {
        return true;
    }
    // polkit is materialized from a vendor copy on Fedora, so a DELETED /etc
    // override is a regression there exactly as it is for the lock screen.
    // A STALE stanza shape counts as regressed too: an older irlume wired
    // polkit with a plain `sufficient` line, under which the module's
    // PAM_ABORT (a decline; historically a head shake) is `default=ignore`d
    // and the decline does nothing, while the
    // line still contains the module so the presence test alone said "not
    // regressed" and every packaging lane's post-upgrade `login reconcile`
    // no-opped. Treating the old shape as a regression is what makes the
    // upgrade migrate it automatically (wire_service strips first, then
    // rewires with the abort=die control).
    if polkit.is_some_and(|(etc, vendor)| lock_regressed(etc, vendor) || polkit_stanza_stale(etc)) {
        return true;
    }
    // Fingerprint login services (`gdm-fingerprint`) can be either an in-place
    // `/etc` file or an `/etc` override materialized from a vendor copy.
    fp_services
        .iter()
        .copied()
        .any(|(etc, vendor)| lock_regressed(etc, vendor))
}

/// Whether the self-heal marker says login WAS wired but the wiring no longer
/// holds: either the active greeter's stack lost the module (a distro PAM
/// regeneration stripped it) OR the KDE lock screen regressed. Exactly the
/// condition `login reconcile` repairs. The TUI's Repair tab uses this to offer
/// the fix.
pub(crate) fn reconcile_needed() -> bool {
    // `login reconcile` changes nothing on NixOS, so there is no repair to offer.
    if crate::nixos::host_is_nixos() {
        return false;
    }
    let Some(WiredMarker {
        login: with_login,
        sudo: with_sudo,
        polkit: with_polkit,
        lock: with_lock,
        face_lock_intent,
    }) = read_wired_marker()
    else {
        return false;
    };
    // The same #607 lane facts reconcile reads, so the TUI Repair offer and
    // the self-heal itself cannot disagree.
    let omarchy = irlume_common::platform::omarchy_present();
    let face_lane_present = Path::new(OMARCHY_FACE_LANE).exists();
    let stock_wired = lock_wired();
    (with_login
        && (active_login_regressed() || login_recipe_stale() || remote_seat_change().is_some()))
        || lockscreen_regressed(with_lock)
        || wired_surface_regressed(with_login, with_sudo, with_polkit)
        || anchor_gone_regression(with_login, with_sudo, with_polkit, with_lock)
        || lane_reclaim_for(face_lock_intent, omarchy, face_lane_present, stock_wired)
        || lane_yield_for(omarchy, face_lane_present, stock_wired, with_lock, || {
            wants().face_lock
        })
}

/// Whether any login greeter (`GREETERS` or `FP_GREETERS`) still carries
/// `pam_irlume`. Used during rollback marker reconciliation to determine
/// whether greeter maintenance (`with_login`) can be cleared safely while
/// retaining opt-in `sudo`/`polkit` maintenance.
pub(crate) fn login_greeters_wired() -> bool {
    GREETERS
        .iter()
        .chain(FP_GREETERS.iter())
        .any(svc_has_module_fail_closed)
}

/// Whether any supported desktop lock screen (`ALL_LOCK_SURFACES`: `kde`,
/// `cinnamon-screensaver`, `omarchy-lock-password`) still carries
/// `pam_irlume`. Used during rollback marker reconciliation so an
/// independently added lock-screen wiring surviving rollback keeps its
/// `lock` and `face_lock_intent` maintenance flags intact, while a rollback
/// that unwired every lock stack clears them.
pub(crate) fn lock_screens_wired() -> bool {
    ALL_LOCK_SURFACES
        .iter()
        .map(|(svc, _)| *svc)
        .any(svc_has_module_fail_closed)
}

/// Fail-closed module presence check for one PAM service: inspects `/etc` when
/// present according to `lstat` (treating unreadable or dangling entries as
/// wired so `uninstall` never removes `pam_irlume.so` blindly), falling back to
/// `vendor` only when `/etc` is genuinely `NotFound`.
fn svc_has_module_fail_closed(s: &Svc) -> bool {
    path_has_module_fail_closed(Path::new(s.etc)).unwrap_or_else(|| {
        s.vendor.is_some_and(|v| {
            let resolved = resolve_vendor_path(v);
            path_has_module_fail_closed(Path::new(&resolved)).unwrap_or(false)
        })
    })
}

/// Returns `None` only when `lstat` reports `NotFound`; otherwise returns
/// `Some(true)` if `pam_irlume.so` is referenced (using bounded `O_PATH` /
/// `O_NONBLOCK` raw-byte reads) or if reading fails (dangling symlink, FIFO,
/// oversized stack, or I/O error -> fail-closed), and `Some(false)` only when
/// cleanly read with no reference.
fn path_has_module_fail_closed(path: &Path) -> Option<bool> {
    match files::read_pam_bytes_bounded(path) {
        Ok(None) => None,
        Ok(Some(bytes)) => Some(bytes_have_module(&bytes)),
        Err(_) => Some(true),
    }
}

/// System PAM service directories scanned host-wide before uninstall removes
/// `pam_irlume.so`, catching custom services, subdirectories, `include` /
/// `substack` / `@include` targets, SUSE `/usr/etc/pam.d`, and
/// deployment-created stacks such as `/etc/pam.d/kde-fingerprint`.
const HOST_PAM_DIRS: &[&str] = &["etc/pam.d", "usr/lib/pam.d", "lib/pam.d", "usr/etc/pam.d"];

/// Legacy single-file PAM configuration path checked alongside [`HOST_PAM_DIRS`].
const HOST_PAM_CONF: &str = "etc/pam.conf";

/// Upper bounds for recursive directory scanning and include following in
/// [`wired_host_pam_paths_in`] so pathological graphs fail closed cleanly.
const MAX_PAM_DIR_DEPTH: usize = 16;
const MAX_PAM_INCLUDE_DEPTH: usize = 16;
const MAX_PAM_FILES_SCANNED: usize = 4096;

/// Whether any login surface's stack (a greeter, the fingerprint-keyring
/// service or the lock screen) carries irlume's module, whatever its lines
/// do, so a greeter holding only the reseal lines counts. What reconcile and
/// doctor's regeneration guard go by; reports of face login use
/// [`login_wired_by_mode`], machine rollback uses [`any_stack_wired`], and
/// uninstall uses [`wired_host_pam_paths`].
pub(crate) fn login_wired() -> bool {
    let (lock_svc, _) = lock_surface();
    for s in GREETERS
        .iter()
        .chain(FP_GREETERS.iter())
        .chain(std::iter::once(lock_svc))
    {
        if let Some(p) = service_present(s) {
            if file_has_module(&p) {
                return true;
            }
        }
    }
    false
}

/// Whether any stack `login disable` unwires still carries irlume's module (or
/// cannot be read to verify it is free of `pam_irlume`): every greeter, every
/// supported desktop lock service (`kde`, `cinnamon-screensaver`,
/// `omarchy-lock-password`), `sudo`, and `polkit-1`.
///
/// Fails closed on unreadable or dangling entries and inspects raw bytes so
/// non-UTF-8 PAM comments can never mask a `pam_irlume.so` reference.
pub(crate) fn any_stack_wired() -> bool {
    GREETERS
        .iter()
        .chain(FP_GREETERS.iter())
        .chain(ALL_LOCK_SURFACES.iter().map(|(svc, _)| *svc))
        .chain([&SUDO, &POLKIT])
        .any(svc_has_module_fail_closed)
}

/// Host-wide fail-closed scan for any PAM file that still references
/// `pam_irlume.so` (or cannot be read to prove it does not).
///
/// Scans every non-directory entry under `/etc/pam.d`, `/usr/lib/pam.d`, and
/// `/lib/pam.d` (deduplicating merged-usr directories by `(dev, ino)`),
/// `/etc/pam.conf`, and every managed stack path so custom PAM stacks,
/// `include`/`substack` targets, and `/etc/pam.d/kde-fingerprint` can never be
/// left referencing a deleted `pam_irlume.so` (`rc=28` lockout). Ignores the
/// `pam_irlume_view.so` sibling module.
pub(crate) fn wired_host_pam_paths() -> Vec<PathBuf> {
    wired_host_pam_paths_in(Path::new("/"))
}

/// Whether [`wired_host_pam_paths`] found any PAM path referencing
/// `pam_irlume.so` (or unreadable).
#[cfg(test)]
pub(crate) fn any_host_pam_stack_wired_in(root: &Path) -> bool {
    !wired_host_pam_paths_in(root).is_empty()
}

/// Resolve `rel_or_abs` relative to `root`, lexically normalizing `.` and `..`
/// so parent traversals clamp at `root` (matching `/` on the live host and
/// never escaping a test sandbox root).
fn join_under_root(root: &Path, rel_or_abs: &Path) -> PathBuf {
    use std::path::Component;
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in rel_or_abs.components() {
        match comp {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(name) => parts.push(name),
        }
    }
    let mut out = root.to_path_buf();
    for part in parts {
        out.push(part);
    }
    out
}

/// Testable implementation of [`wired_host_pam_paths`] rooted at `root`.
///
/// Recursively walks real subdirectories under `/etc/pam.d`, `/usr/lib/pam.d`,
/// `/lib/pam.d`, and `/usr/etc/pam.d` (deduplicating merged-usr directories by
/// `(dev, ino)` while keeping symlinked directories fail-closed), scans
/// `/etc/pam.conf`, and follows `include`, `substack`, and `@include` targets
/// (both relative and absolute paths outside `HOST_PAM_DIRS`) up to bounded
/// depth and file limits, failing closed on any unreadable, dangling, FIFO,
/// oversized, or excessively deep entry.
pub(crate) fn wired_host_pam_paths_in(root: &Path) -> Vec<PathBuf> {
    use std::collections::{BTreeSet, VecDeque};
    use std::os::unix::fs::MetadataExt as _;

    let mut offending: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_dirs: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut active_pam_dirs: Vec<PathBuf> = Vec::new();
    let mut dir_queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    let mut file_queue: VecDeque<(PathBuf, bool, usize)> = VecDeque::new();

    // 1. Seed the top-level PAM service directories, deduplicating merged-usr
    //    aliases (such as `/lib/pam.d` -> `/usr/lib/pam.d`) by `(dev, ino)`.
    for rel_dir in HOST_PAM_DIRS {
        let dir = root.join(rel_dir);
        match std::fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                offending.insert(dir);
                continue;
            }
            Ok(_) => {}
        }
        let dir_meta = match std::fs::metadata(&dir) {
            Ok(meta) if meta.is_dir() => meta,
            _ => {
                offending.insert(dir);
                continue;
            }
        };
        if !seen_dirs.insert((dir_meta.dev(), dir_meta.ino())) {
            continue;
        }
        active_pam_dirs.push(dir.clone());
        dir_queue.push_back((dir, 0));
    }

    // 2. Recursively walk real subdirectories under active PAM dirs (never
    //    following symlinked subdirectories; symlinks are enqueued as files so
    //    symlinked directories fail closed in `read_pam_bytes_bounded`).
    while let Some((dir, depth)) = dir_queue.pop_front() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => {
                offending.insert(dir);
                continue;
            }
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                offending.insert(dir.clone());
                continue;
            };
            let path = entry.path();
            match std::fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    offending.insert(path);
                    continue;
                }
                Ok(meta) if meta.file_type().is_dir() => {
                    if depth >= MAX_PAM_DIR_DEPTH {
                        offending.insert(path);
                        continue;
                    }
                    if seen_dirs.insert((meta.dev(), meta.ino())) {
                        dir_queue.push_back((path, depth + 1));
                    }
                }
                Ok(_) => {
                    file_queue.push_back((path, false, 0));
                }
            }
        }
    }

    // 3. Seed legacy /etc/pam.conf and every managed stack path (plus
    //    kde-fingerprint) so managed paths outside HOST_PAM_DIRS are covered.
    file_queue.push_back((root.join(HOST_PAM_CONF), true, 0));
    let join_abs = |abs: &str| join_under_root(root, Path::new(abs));
    for svc in GREETERS
        .iter()
        .chain(FP_GREETERS.iter())
        .chain(ALL_LOCK_SURFACES.iter().map(|(s, _)| *s))
        .chain([&SUDO, &POLKIT])
    {
        let etc = join_abs(svc.etc);
        let etc_absent = matches!(
            std::fs::symlink_metadata(&etc),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        );
        if !etc_absent {
            file_queue.push_back((etc, false, 0));
        } else if let Some(vendor) = svc.vendor {
            file_queue.push_back((join_abs(vendor), false, 0));
            if let Some(fallback) = vendor_fallback_path(vendor) {
                file_queue.push_back((join_abs(&fallback), false, 0));
            }
        }
    }
    for kde_fp in [
        "/etc/pam.d/kde-fingerprint",
        "/usr/lib/pam.d/kde-fingerprint",
        "/usr/etc/pam.d/kde-fingerprint",
    ] {
        file_queue.push_back((join_abs(kde_fp), false, 0));
    }

    // 4. Bounded BFS over all discovered PAM files, following `include`,
    //    `substack`, and `@include` targets (both relative and absolute).
    let mut visited_files: BTreeSet<(PathBuf, bool)> = BTreeSet::new();
    let mut scanned_files: usize = 0;
    while let Some((path, is_pam_conf, inc_depth)) = file_queue.pop_front() {
        if !visited_files.insert((path.clone(), is_pam_conf)) {
            continue;
        }
        if inc_depth > MAX_PAM_INCLUDE_DEPTH || scanned_files >= MAX_PAM_FILES_SCANNED {
            offending.insert(path);
            continue;
        }
        let bytes = match files::read_pam_bytes_bounded(&path) {
            Ok(None) => continue,
            Ok(Some(bytes)) => bytes,
            Err(_) => {
                offending.insert(path);
                continue;
            }
        };
        scanned_files += 1;
        let scan = files::scan_pam_bytes(&bytes, is_pam_conf);
        if scan.has_module || scan.malformed_include {
            offending.insert(path.clone());
        }
        for target in scan.includes {
            if inc_depth >= MAX_PAM_INCLUDE_DEPTH {
                offending.insert(path.clone());
                continue;
            }
            if target.is_absolute() {
                let candidate = join_under_root(root, &target);
                file_queue.push_back((candidate, false, inc_depth + 1));
            } else {
                // Resolve relative include targets across every active PAM dir
                // (or default HOST_PAM_DIRS if none existed yet, e.g. pam.conf).
                if active_pam_dirs.is_empty() {
                    for rel_dir in HOST_PAM_DIRS {
                        let candidate = join_under_root(root, &Path::new(rel_dir).join(&target));
                        file_queue.push_back((candidate, false, inc_depth + 1));
                    }
                } else {
                    for base_dir in &active_pam_dirs {
                        let rel_base = base_dir.strip_prefix(root).unwrap_or(base_dir);
                        let candidate = join_under_root(root, &rel_base.join(&target));
                        file_queue.push_back((candidate, false, inc_depth + 1));
                    }
                }
            }
        }
    }

    offending.into_iter().collect()
}

/// polkit-1 wiring state for doctor and bitwarden status: derived from the
/// same effective-source observation used by [`surface_facts`] (including
/// vendor-only `/usr/lib/pam.d/polkit-1` when `/etc/pam.d/polkit-1` is absent).
/// Returns `None` when the service is absent or unreadable (e.g. a FIFO or
/// permission fault), else whether it carries active irlume wiring.
pub(crate) fn polkit_wired() -> Option<bool> {
    polkit_wired_from_fact(&report::surface_fact(
        POLKIT.etc,
        POLKIT.vendor,
        ROLE_POLKIT,
    ))
}

fn polkit_wired_from_fact(fact: &report::SurfaceFact) -> Option<bool> {
    if !fact.present || fact.read_state == SurfaceReadState::Unreadable {
        return None;
    }
    Some(fact.wired)
}

/// The PAM service name in an /etc/pam.d path (e.g. "/etc/pam.d/gdm-password" →
/// "gdm-password"). Borrows, so a `&'static str` path yields a `&'static str`
/// name the machine output can publish as a stable id.
fn service_name(etc: &str) -> &str {
    etc.rsplit('/').next().unwrap_or(etc)
}

/// The active login manager, from the `display-manager.service` symlink
/// (`gdm`, `gdm3`, `sddm`, `lightdm`, `greetd`, `ly`, …). None on a
/// non-graphical / greeter-less host.
/// Login managers that never create the `display-manager.service` symlink, so
/// the mechanism every other DM is found by does not apply to them.
///
/// `ly` is the case that motivated this. Measured on Arch's `ly` 1.4.1: the unit
/// is TEMPLATED (`ly@.service`, one instance per TTY) and carries no
/// `Alias=display-manager.service`, only `WantedBy=multi-user.target`. Enabling
/// it creates exactly one link, `multi-user.target.wants/ly@tty2.service`, so
/// `read_link` on the usual path fails and irlume reported "no display manager"
/// on a host that plainly has one.
const WANTS_ONLY_DMS: &[&str] = &["ly"];

/// `display-manager.service` unit locations in systemd priority order.
const DISPLAY_MANAGER_UNITS: &[&str] = &[
    "etc/systemd/system/display-manager.service",
    "run/systemd/system/display-manager.service",
    "usr/lib/systemd/system/display-manager.service",
];

/// The `.wants` directories an enabled display manager can land in, in
/// systemd priority order.
const WANTS_DIRS: &[&str] = &[
    "etc/systemd/system/multi-user.target.wants",
    "etc/systemd/system/graphical.target.wants",
    "run/systemd/system/multi-user.target.wants",
    "run/systemd/system/graphical.target.wants",
    "usr/lib/systemd/system/multi-user.target.wants",
    "usr/lib/systemd/system/graphical.target.wants",
];

/// Result of resolving a systemd unit path under a root directory.
enum UnitTarget {
    /// Entry does not exist, is a dangling symlink, or is not a regular file.
    Absent,
    /// Unit is explicitly masked (`/dev/null` symlink or zero-byte regular file).
    Masked,
    /// Resolved non-empty regular unit file path under the root.
    File(PathBuf),
}

/// Normalize `path` under `root`, stripping a leading `root` prefix when
/// `root != "/"` before collapsing `.` and `..` via [`join_under_root`].
fn clamp_under_root(root: &Path, path: &Path) -> PathBuf {
    let under = if root != Path::new("/") {
        path.strip_prefix(root).unwrap_or(path)
    } else {
        path
    };
    join_under_root(root, under)
}

/// Follow up to 16 symlink hops from `path` under `root`, distinguishing
/// masked units (`/dev/null` or empty files), dangling/absent entries, and
/// live regular unit files without escaping a test fixture root.
fn resolve_unit_under_root(root: &Path, path: &Path) -> UnitTarget {
    let null_dev = root.join("dev/null");
    let mut cur = clamp_under_root(root, path);
    for _ in 0..=16 {
        if cur == null_dev {
            return UnitTarget::Masked;
        }
        let meta = match std::fs::symlink_metadata(&cur) {
            Ok(meta) => meta,
            Err(_) => return UnitTarget::Absent,
        };
        if meta.file_type().is_symlink() {
            let Ok(target) = std::fs::read_link(&cur) else {
                return UnitTarget::Absent;
            };
            cur = if target.is_absolute() {
                clamp_under_root(root, &target)
            } else {
                let parent = cur.parent().unwrap_or(root);
                let rel_parent = parent.strip_prefix(root).unwrap_or(Path::new(""));
                join_under_root(root, &rel_parent.join(&target))
            };
            if cur == null_dev {
                return UnitTarget::Masked;
            }
            continue;
        }
        if meta.file_type().is_file() {
            if meta.len() == 0 {
                return UnitTarget::Masked;
            }
            return UnitTarget::File(cur);
        }
        return UnitTarget::Absent;
    }
    UnitTarget::Absent
}

/// Map a display-manager executable basename from `ExecStart=` to its base
/// display-manager name in [`DM_PAM_SERVICES`].
fn known_dm_from_binary(binary: &str) -> Option<&'static str> {
    match binary {
        "gdm" | "gdm-binary" => Some("gdm"),
        "gdm3" => Some("gdm3"),
        "sddm" => Some("sddm"),
        "plasmalogin" => Some("plasmalogin"),
        "lightdm" => Some("lightdm"),
        "cosmic-greeter" => Some("cosmic-greeter"),
        "greetd" => Some("greetd"),
        "ly" | "ly-dm" => Some("ly"),
        _ => None,
    }
}

/// Extract the first command token from a systemd `ExecStart=` value,
/// stripping leading systemd modifiers (`-`, `@`, `+`, `!`, `:`) and quotes.
fn exec_start_command(value: &str) -> Option<&str> {
    let rest = value
        .trim_start()
        .trim_start_matches(['-', '@', '+', '!', ':'])
        .trim_start();
    if rest.is_empty() {
        return None;
    }
    if let Some(quoted) = rest.strip_prefix('"') {
        quoted.split('"').next().filter(|s| !s.is_empty())
    } else if let Some(quoted) = rest.strip_prefix('\'') {
        quoted.split('\'').next().filter(|s| !s.is_empty())
    } else {
        rest.split_whitespace().next()
    }
}

/// Inspect a NixOS `display-manager-start` wrapper script (bounded regular
/// text file starting with `#!`) for an `exec <path>` invocation of a known DM.
fn dm_from_wrapper_script(root: &Path, script_cmd: &str) -> Option<String> {
    let raw_path = Path::new(script_cmd);
    if !raw_path.is_absolute() {
        return None;
    }
    let script_path = clamp_under_root(root, raw_path);
    let UnitTarget::File(resolved) = resolve_unit_under_root(root, &script_path) else {
        return None;
    };
    let (bytes, _) =
        files::read_regular_file_bounded(&resolved, PAM_STACK_MAX_BYTES as u64).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    if !text.starts_with("#!") {
        return None;
    }
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(after_exec) = trimmed.strip_prefix("exec") else {
            continue;
        };
        if !after_exec.starts_with(char::is_whitespace) {
            continue;
        }
        let Some(cmd) = exec_start_command(after_exec) else {
            continue;
        };
        let basename = cmd.rsplit('/').next().unwrap_or(cmd);
        if let Some(dm) = known_dm_from_binary(basename) {
            return Some(dm.to_owned());
        }
    }
    None
}

/// Identify the real display manager from a generic `display-manager.service`
/// (NixOS `/nix/store/<hash>-unit-display-manager.service/display-manager.service`)
/// or openSUSE `display-manager-legacy.service` unit file via `ExecStart=`.
fn dm_from_unit_file(root: &Path, unit_path: &Path) -> Option<String> {
    let (bytes, _) =
        files::read_regular_file_bounded(unit_path, PAM_STACK_MAX_BYTES as u64).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let mut section: Option<&str> = None;
    let mut exec_starts: Vec<&str> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = Some(trimmed);
            continue;
        }
        if section != Some("[Service]") {
            continue;
        }
        if let Some((key, val)) = trimmed.split_once('=') {
            if key.trim_end() == "ExecStart" {
                let val = val.trim();
                if val.is_empty() {
                    exec_starts.clear();
                } else {
                    exec_starts.push(val);
                }
            }
        }
    }
    for val in exec_starts.into_iter().rev() {
        let Some(cmd) = exec_start_command(val) else {
            continue;
        };
        let basename = cmd.rsplit('/').next().unwrap_or(cmd);
        if let Some(dm) = known_dm_from_binary(basename) {
            return Some(dm.to_owned());
        }
        if let Some(dm) = dm_from_wrapper_script(root, cmd) {
            return Some(dm);
        }
    }
    None
}

/// Whether a unit named in a `.wants` directory is masked in systemd priority
/// order.
///
/// Systemd resolves a literal instance (`ly@tty2.service`) across `/etc`,
/// `/run`, and `/usr/lib` before falling back to its template (`ly@.service`).
/// A live literal instance therefore takes precedence over a masked template.
fn wants_unit_is_masked_in(root: &Path, name: &str, base: &str) -> bool {
    for dir in [
        "etc/systemd/system",
        "run/systemd/system",
        "usr/lib/systemd/system",
    ] {
        match resolve_unit_under_root(root, &root.join(dir).join(name)) {
            UnitTarget::Absent => continue,
            UnitTarget::Masked => return true,
            UnitTarget::File(_) => return false,
        }
    }
    if name.contains('@') {
        let template = format!("{base}@.service");
        for dir in ["etc/systemd/system", "run/systemd/system"] {
            match resolve_unit_under_root(root, &root.join(dir).join(&template)) {
                UnitTarget::Absent => continue,
                UnitTarget::Masked => return true,
                UnitTarget::File(_) => return false,
            }
        }
    }
    false
}

/// A display manager enabled without a `display-manager.service` symlink under
/// `root`.
///
/// Deliberately narrow: it matches only names in [`WANTS_ONLY_DMS`], so this
/// cannot start reporting arbitrary enabled units as the login manager. Returns
/// the BASE name (`ly@tty2.service` → `ly`), which is what the PAM service and
/// the rest of the wiring are keyed on.
fn display_manager_from_wants_in(root: &Path) -> Option<String> {
    for rel_dir in WANTS_DIRS {
        let dir = root.join(rel_dir);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut names: Vec<(String, PathBuf)> = entries
            .flatten()
            .map(|entry| {
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    entry.path(),
                )
            })
            .collect();
        names.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path) in names {
            let Some(stem) = name.strip_suffix(".service") else {
                continue;
            };
            // Templated or plain: `ly@tty2` and `ly` both answer `ly`.
            let base = stem.split('@').next().unwrap_or(stem);
            if !WANTS_ONLY_DMS.contains(&base) {
                continue;
            }
            if !matches!(resolve_unit_under_root(root, &path), UnitTarget::File(_)) {
                continue;
            }
            if wants_unit_is_masked_in(root, &name, base) {
                continue;
            }
            return Some(base.to_string());
        }
    }
    None
}

/// Root-parameterized implementation of [`active_display_manager`].
///
/// Checks `etc/systemd/system/display-manager.service`,
/// `run/systemd/system/display-manager.service`, and
/// `usr/lib/systemd/system/display-manager.service` in systemd priority order.
/// A highest-priority mask (`/dev/null` or empty file) stops lower-priority
/// lookup and falls back to `.wants`; a dangling symlink is treated as absent
/// and continues to lower-priority entries and `.wants`. Generic unit names
/// (`display-manager` on NixOS, `display-manager-legacy` on openSUSE) inspect
/// `ExecStart=` via a bounded regular-file read to recover the real DM name.
fn active_display_manager_in(root: &Path) -> Option<String> {
    for rel in DISPLAY_MANAGER_UNITS {
        let candidate = root.join(rel);
        match resolve_unit_under_root(root, &candidate) {
            UnitTarget::Absent => continue,
            UnitTarget::Masked => break,
            UnitTarget::File(resolved) => {
                let stem = resolved
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())?;
                let base = stem.split('@').next().unwrap_or(&stem).to_string();
                if matches!(base.as_str(), "display-manager" | "display-manager-legacy") {
                    if let Some(dm) = dm_from_unit_file(root, &resolved) {
                        return Some(dm);
                    }
                }
                return Some(base);
            }
        }
    }
    display_manager_from_wants_in(root)
}

/// The active login manager's base name.
///
/// The `display-manager.service` unit first (in systemd priority order across
/// `/etc`, `/run`, and `/usr/lib`), then the `.wants` fallback for DMs that do
/// not alias `display-manager.service`. A template instance reduces to its
/// base name (`ly@tty2` -> `ly`).
fn active_display_manager() -> Option<String> {
    active_display_manager_in(Path::new("/"))
}

/// Minimum GNOME Shell major version that wires GDM with the consent-driven
/// `ondemand` face mode instead of `facefirst`. Hardware-validated on GNOME 50
/// (its gnome-shell greeter/lock submit an empty field to PAM); 46–49 are
/// inferred (same gnome-shell architecture) and degrade gracefully if wrong
/// (face just falls back to the password). Below this, GDM keeps `facefirst`
/// (older gnome-shell blocked the active probe, so ambient scan is the only
/// working face path). Lower as older versions are validated.
const GDM_ONDEMAND_MIN_GNOME: u32 = 46;

/// GNOME Shell major version via `gnome-shell --version` ("GNOME Shell 50.1" →
/// 50). None when gnome-shell is absent/unparseable (→ conservative facefirst).
fn gnome_shell_major() -> Option<u32> {
    let out = std::process::Command::new(SystemCommand::GnomeShell.path()?)
        .arg("--version")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .find_map(|tok| tok.split('.').next().and_then(|n| n.parse::<u32>().ok()))
}

/// Whether GDM should wire the consent-driven `ondemand` mode for this GNOME
/// version. `None` (undetected) → false, so an unknown GDM keeps facefirst.
fn gdm_uses_ondemand(gnome_major: Option<u32>) -> bool {
    gnome_major.is_some_and(|v| v >= GDM_ONDEMAND_MIN_GNOME)
}

/// Per-login-manager face-auth policy: irlume tailors the greeter PAM wiring to
/// the DETECTED login manager's greeter AND locker behaviour, instead of a
/// global one-size-fits-all control. Resolved from a greeter's PAM service path,
/// which identifies the DM. Different DMs answer the password probe and drive
/// their lock screens differently, and those differences we've validated on
/// hardware live here rather than scattered across the wiring code.
struct DmProfile {
    /// Face engages on explicit input (`ondemand`: yes on COSMIC, empty Enter
    /// on other supported frontends) vs GDM's
    /// scan-immediately (`facefirst`). For GDM this is gated by GNOME version.
    /// The cold-login-vs-warm-lock control tension (keyring unlock) is handled
    /// uniformly by the module's `kr` arg, so it needs no per-DM field here.
    ondemand: bool,
}

/// Resolve the [`DmProfile`] for a greeter PAM service path. `gnome` is the
/// detected GNOME Shell major (for GDM's version gate).
fn dm_profile(greeter_etc: &str, gnome: Option<u32>) -> DmProfile {
    match greeter_etc.rsplit('/').next().unwrap_or("") {
        // COSMIC drops empty submits. The PAM module's service-specific hidden
        // prompt accepts an explicit nonempty yes; no ambient face-first switch.
        "cosmic-greeter" => DmProfile { ondemand: true },
        // GDM (GNOME): modern gnome-shell submits the empty field (ondemand);
        // older gnome-shell blocked the probe → facefirst.
        "gdm-password" => DmProfile {
            ondemand: gdm_uses_ondemand(gnome),
        },
        // LightDM (lightdm-gtk-greeter) and SDDM: both validated on Ubuntu 26.04;
        // they answer the active probe on submit and auto-log-in on face
        // success, so `ondemand` gives a clean empty-Enter→face with no spurious
        // "incorrect password" that facefirst caused.
        "lightdm" | "sddm" => DmProfile { ondemand: true },
        // greetd (agreety / tuigreet / sway sessions) and ly (TUI display
        // manager): submit-driven greeters that read a password line then hand
        // it to PAM; same on-demand family as lightdm/sddm and nix/module.nix.
        // (cosmic-greeter, itself an ondemand greetd greeter, is the System76
        // case handled above.)
        "greetd" | "ly" => DmProfile { ondemand: true },
        // plasmalogin (KDE's Plasma Login Manager, an SDDM fork): submit-driven,
        // answers the empty-field probe like sddm → ondemand. Validated live on
        // Fedora 44 KDE (the [success=1] substack layout).
        "plasmalogin" => DmProfile { ondemand: true },
        // other/unknown submit-driven greeters: default to the safe facefirst
        // until each is validated for the on-demand probe.
        _ => DmProfile { ondemand: false },
    }
}

/// Whether a greeter's wiring has something to do: a factor this run wants,
/// or, on a greeter whose face lines are kept out (`remote_seats`), a face or
/// fingerprint line an earlier enable left there. That line comes off even
/// while nothing wants a factor (the camera away for a moment): left there,
/// it serves the remote screens again once the camera is back.
fn greeter_wanted(s: &Svc, factors: bool, face_blocked: bool) -> bool {
    factors || (face_blocked && carries_face_lines(s.etc))
}

/// Whether a greeter gets irlume's lines. One whose face lines are kept out
/// (`remote_seats`) gets the reseal lines alone, but where that recipe cannot
/// land (no anchor, a continued line, lines irlume keeps as they are, or an
/// enable that would only take an earlier release's lines out because no
/// anchor qualifies anymore) it is unwired whole instead, so no face line
/// stays behind; the token guard then refuses a run that would strand a
/// keyring token that way.
fn greeter_want(
    s: &Svc,
    want: bool,
    face_blocked: bool,
    wire: &dyn Fn(&str) -> (String, bool),
) -> bool {
    if !(want && face_blocked) {
        return want;
    }
    // The recipe must land, not merely succeed: an enable that finds no
    // anchor in a file that holds irlume's lines takes them out, which
    // leaves the greeter with none of them, the outcome unwiring it whole
    // exists for. A kept override whose lines are the recipe's is landed:
    // the enable keeps them where they are.
    wire_service_probe(s, true, wire).is_ok_and(|outcome| recipe_lands(&outcome))
}

fn recipe_lands(outcome: &WireOutcome) -> bool {
    !outcome.unmet
        && matches!(
            outcome.change,
            PlannedChange::Wire
                | PlannedChange::AlreadyCorrect
                | PlannedChange::MaterializeOverride
                | PlannedChange::RewireOverride
                | PlannedChange::KeepEditedOverride
        )
}

/// Every login manager irlume knows, and the PAM services it consults.
///
/// A table rather than a `match` so a test can walk it: each entry claims irlume
/// understands that login manager, and a claim nothing can wire is exactly the
/// bug this shape prevents. Adding a row here without adding the matching `Svc`
/// fails `a_login_manager_is_recognized_only_when_something_can_wire_it`.
const DM_PAM_SERVICES: &[(&str, &str, Option<&str>)] = &[
    // GDM drives the password/face path and a SEPARATE fingerprint service.
    ("gdm", "gdm-password", Some("gdm-fingerprint")),
    ("gdm3", "gdm-password", Some("gdm-fingerprint")),
    // SDDM / Plasma: one greeter; KDE's fingerprint is the lock screen
    // (kde-fingerprint), wired separately as the lock service.
    ("sddm", "sddm", None),
    // Plasma 6 renamed the SDDM greeter service to `plasmalogin`; the
    // display-manager.service symlink resolves to it. Same shape as SDDM:
    // one greeter, KDE's fingerprint lives on the lock screen (kde-fingerprint).
    ("plasmalogin", "plasmalogin", None),
    ("lightdm", "lightdm", None),
    ("greetd", "greetd", None),
    // ly: a TUI display manager whose `/etc/pam.d/ly` is `auth include login`,
    // so irlume's line goes in that file like any other greeter. Found via
    // `display_manager_from_wants`, since ly sets no display-manager.service.
    ("ly", "ly", None),
    // COSMIC (System76 / Pop!_OS): cosmic-greeter drives BOTH the cold login
    // and the live lock screen through the SAME `cosmic-greeter` PAM service;
    // the SessionState in biopolicy::classify distinguishes them. No
    // separate fingerprint service.
    ("cosmic-greeter", "cosmic-greeter", None),
];

/// The active login manager and why irlume keeps face and fingerprint off
/// its greeter whatever the configuration wants (a LightDM that serves remote
/// login screens, see `remote_seats`), or `None`.
pub(crate) fn active_dm_face_blocked() -> Option<(String, String)> {
    let dm = active_display_manager()?;
    let (greeter, _) = dm_pam_services(&dm);
    remote_seats::face_blocked(greeter).map(|why| (dm, why))
}

/// Whether the recognized greeter `service`'s current on-disk PAM stack has no
/// safe anchor for `irlume login enable` (for example Arch's `/etc/pam.d/ly`
/// delegating `auth include login`, where `login` begins with `pam_nologin.so`).
///
/// Read-only, never writes, and never probes cameras or daemon capabilities.
pub(crate) fn greeter_has_no_anchor(service: &str) -> bool {
    greeter_has_no_anchor_in(Path::new("/"), service)
}

/// Root-parameterized core of [`greeter_has_no_anchor`].
pub(crate) fn greeter_has_no_anchor_in(root: &Path, service: &str) -> bool {
    let Some(svc) = GREETERS.iter().find(|s| service_name(s.etc) == service) else {
        return false;
    };
    let etc_buf = join_under_root(root, Path::new(svc.etc));
    let vendor_buf = svc.vendor.map(|v| join_under_root(root, Path::new(v)));
    let etc_str = etc_buf.to_string_lossy();
    let vendor_str = vendor_buf.as_ref().map(|p| p.to_string_lossy());
    let svc_ref = SvcRef {
        etc: etc_str.as_ref(),
        vendor: vendor_str.as_deref(),
    };
    let ondemand = dm_profile(svc.etc, None).ondemand;
    let wire = |content: &str| wire_greeter_impl(content, true, false, ondemand);
    wire_service_with_ref(
        svc_ref,
        true,
        &WireOpts {
            apply: false,
            silent: true,
            ..WireOpts::default()
        },
        &wire,
    )
    .is_ok_and(|outcome| outcome.change == PlannedChange::NoAnchor)
}

/// Whether `service` (for example `"lightdm"`) is currently excluded from face
/// authentication by remote-seat policy (`remote_seats::face_blocked`).
pub(crate) fn service_remote_seat_blocked(service: &str) -> bool {
    remote_seats::face_blocked(service).is_some()
}

/// Whether the active login manager's greeter stack carries irlume's `reseal`
/// session line, which hands a GNOME keyring token over.
pub(crate) fn active_greeter_hands_tokens_over() -> bool {
    active_display_manager().is_some_and(|dm| {
        let (greeter, _) = dm_pam_services(&dm);
        let etc = format!("/etc/pam.d/{greeter}");
        let vendor = resolve_vendor_path(&format!("/usr/lib/pam.d/{greeter}"));
        let bytes = match read_pam_bytes_bounded(Path::new(&etc)) {
            Ok(Some(bytes)) => Some(bytes),
            Ok(None) => read_pam_bytes_bounded(Path::new(&vendor)).ok().flatten(),
            Err(_) => None,
        };
        bytes
            .and_then(|b| String::from_utf8(b).ok())
            .is_some_and(|text| token::delivers_tokens(&text))
    })
}

/// Whether the file at `etc` carries one of irlume's lines that reach the
/// camera or release a secret on their own: any irlume `auth` rule but the
/// `reseal` line.
fn carries_face_lines(etc: &str) -> bool {
    read_pam_bytes_bounded(Path::new(etc))
        .ok()
        .flatten()
        .and_then(|b| String::from_utf8(b).ok())
        .is_some_and(|text| text.lines().any(irlume_auth_rule_beyond_reseal))
}

/// What reconcile has to change on a greeter `remote_seats` governs: strip
/// the face lines from one that is blocked (after an upgrade into this rule,
/// once XDMCP or VNC was turned on, or once LightDM's configuration changed
/// under a running LightDM), or put them back on one left with only its
/// `reseal` lines once nothing blocks it.
enum RemoteSeat {
    Strip(String),
    Restore,
    Unwire,
}

fn remote_seat_change() -> Option<RemoteSeat> {
    GREETERS.iter().find_map(|s| {
        let path = Path::new(s.etc);
        if !path.exists() || !file_has_module(path) {
            return None;
        }
        remote_seat_change_for(s, remote_seats::face_blocked(service_name(s.etc)))
    })
}

fn remote_seat_change_for(s: &Svc, blocked: Option<String>) -> Option<RemoteSeat> {
    match (blocked, carries_face_lines(s.etc)) {
        (Some(why), true) => Some(RemoteSeat::Strip(why)),
        (Some(_), false) => {
            let ondemand = dm_profile(s.etc, gnome_shell_major()).ondemand;
            let reseal_only = |c: &str| wire_greeter_impl(c, false, false, ondemand);
            (!greeter_want(s, true, true, &reseal_only)).then_some(RemoteSeat::Unwire)
        }
        // Only this rule leaves a greeter with irlume's module and no
        // face or keyring line: a greeter nothing wants is unwired whole.
        (None, false) if remote_seats::governs(service_name(s.etc)) => Some(RemoteSeat::Restore),
        _ => None,
    }
}

/// Login managers verified not to display PAM informational messages.
const DM_HIDES_PAM_TEXT_INFO: &[&str] = &["plasmalogin"];

/// The active login manager, when it is one known to drop `PAM_TEXT_INFO`.
///
/// `None` covers both "no display manager" and "not known to drop it", because
/// doctor treats them the same: it warns only on a positive finding.
pub(crate) fn active_dm_hides_pam_instructions() -> Option<String> {
    let dm = active_display_manager()?;
    DM_HIDES_PAM_TEXT_INFO
        .iter()
        .any(|known| *known == dm)
        .then_some(dm)
}

/// The PAM services THIS login manager actually uses, so wiring targets what the
/// DM will really consult (and, above all, its separate FINGERPRINT service).
/// Returns `(greeter_label, fingerprint_label_or_none)`.
fn dm_pam_services(dm: &str) -> (&'static str, Option<&'static str>) {
    DM_PAM_SERVICES
        .iter()
        .find(|(name, _, _)| *name == dm)
        .map_or(("(unknown)", None), |(_, greeter, fp)| (greeter, *fp))
}

/// Whether `login enable` can actually wire this PAM service, i.e. whether one
/// of the `Svc` tables names it. Having a NAME for a service is not the same as
/// having a recipe for it: `dm_pam_services` maps `ly` to a `ly` service that no
/// `Svc` covers, so the wiring loop never touches it.
fn service_wirable(service: &str) -> bool {
    GREETERS
        .iter()
        .chain(FP_GREETERS.iter())
        .any(|s| service_name(s.etc) == service)
}

/// Whether irlume can wire face login for this login manager: it maps to a PAM
/// service, and that service is one the wiring loop writes.
fn dm_wirable(dm: &str) -> bool {
    let (greeter, _) = dm_pam_services(dm);
    greeter != "(unknown)" && service_wirable(greeter)
}

/// SELinux module load state for the TUI (None = can't tell without root).
pub(crate) fn selinux_state() -> Option<bool> {
    selinux_loaded()
}

/// Inspect one PAM service's effective stack (`/etc/pam.d`, else resolved
/// vendor copy) for an active `pam_irlume.so ... keyring` rule. Returns `None`
/// only when neither path exists; present-but-unreadable or non-UTF-8 files
/// return `Some(false)` so they are never silently dropped as absent.
fn service_has_keyring(etc: &Path, vendor: &Path) -> Option<bool> {
    let raw = match read_pam_bytes_bounded(etc) {
        Ok(Some(bytes)) => Ok(bytes),
        Ok(None) => match read_pam_bytes_bounded(vendor) {
            Ok(Some(bytes)) => Ok(bytes),
            Ok(None) => return None,
            Err(e) => Err(e),
        },
        Err(e) => Err(e),
    };
    let Ok(bytes) = raw else {
        return Some(false);
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return Some(false);
    };
    // Match the module-path field and arguments like every other PAM read here:
    // a trailing comment or another module's argument is not wiring.
    Some(text.lines().any(|l| irlume_rule_has_arg(l, "keyring")))
}

fn fp_keyring_wired_in(services: &[(PathBuf, PathBuf)]) -> bool {
    let present: Vec<bool> = services
        .iter()
        .filter_map(|(etc, vendor)| service_has_keyring(etc, vendor))
        .collect();
    !present.is_empty() && present.iter().all(|&b| b)
}

/// True when the fingerprint keyring-unlock (`keyring`) line is present in EVERY
/// login service the active login manager consults that exists: for GDM that is
/// BOTH gdm-password AND gdm-fingerprint (the session opens via gdm-password even
/// on a fingerprint login), for KDE/others the single greeter. Used by the TUI
/// Repair tab to tell "fully wired" from "partially/not wired". Returns false if
/// no relevant service exists (nothing to unlock), or if any present service is
/// unreadable, non-UTF-8, or vendor-only and unwired.
pub(crate) fn fp_keyring_wired() -> bool {
    let mut names: Vec<&str> = Vec::new();
    if let Some(dm) = active_display_manager() {
        let (greeter, fp) = dm_pam_services(&dm);
        names.push(greeter);
        if let Some(fp) = fp {
            names.push(fp);
        }
    }
    if names.is_empty() {
        names.extend(["gdm-password", "sddm", "plasmalogin", "lightdm"]);
    }
    let services: Vec<(PathBuf, PathBuf)> = names
        .into_iter()
        .map(|name| {
            let etc = PathBuf::from(format!("/etc/pam.d/{name}"));
            let vendor = PathBuf::from(resolve_vendor_path(&format!("/usr/lib/pam.d/{name}")));
            (etc, vendor)
        })
        .collect();
    fp_keyring_wired_in(&services)
}

// ---- Wiring facts (shared by the human report and `login status --json`) -----

/// What a PAM surface is for. These strings are published by
/// `login status --json`, so they are public API: a role may be added, never
/// renamed and never repurposed.
pub(crate) const ROLE_LOGIN: &str = "login-screen";
pub(crate) const ROLE_LOGIN_FP: &str = "login-screen-fingerprint";
pub(crate) const ROLE_LOCK: &str = "lock-screen";
pub(crate) const ROLE_SUDO: &str = "sudo";
pub(crate) const ROLE_POLKIT: &str = "polkit";

/// Which factors this machine's hardware and configured method call for.
///
/// Extracted so the human `login enable` report and the machine plan derive
/// their intent from one place. Two copies of this rule drifting apart would
/// have the plan promise one thing and the apply do another.
#[derive(Clone, Copy)]
pub(crate) struct Wants {
    /// Face releases the login credential only on the Secure (IR) tier.
    pub(crate) face_login: bool,
    /// Face verifies the lock screen on any camera.
    pub(crate) face_lock: bool,
    /// Fingerprint drives the keyring unlock.
    pub(crate) fp_keyring: bool,
}

/// `Auto` follows the hardware; an explicit method overrides it.
///
/// Read once per process, as the capabilities it starts from are
/// (`crate::caps`): the token guard, the plan and the writes of one run then
/// decide from the same method setting and fingerprint availability, instead
/// of each reading its own, which a method change or a reader coming and
/// going between them could make disagree.
pub(crate) fn wants() -> Wants {
    static WANTS: std::sync::OnceLock<Wants> = std::sync::OnceLock::new();
    *WANTS.get_or_init(read_wants)
}

fn read_wants() -> Wants {
    let caps = crate::caps();
    let method = irlume_core::policy::method();
    let is_fp_method = method.face_disabled(); // Method::Fingerprint
    let is_face_method = matches!(method, irlume_core::policy::Method::Face);
    Wants {
        face_login: caps.ir_pair && !is_fp_method,
        face_lock: caps.rgb && !is_fp_method,
        fp_keyring: irlume_fingerprint::available() && !is_face_method,
    }
}

/// One surface's planned change, for machine output.
#[derive(Clone, Debug)]
pub(crate) struct PlannedSurface {
    pub(crate) id: &'static str,
    pub(crate) role: &'static str,
    pub(crate) change: PlannedChange,
    /// Digest of the file this decision was made against, or `ABSENT`.
    ///
    /// The outcome NAME is not enough to identify what was planned. An admin can
    /// rewrite a stack and leave a valid anchor in place: the outcome stays
    /// `wire`, so a plan id built from names alone is unchanged, and an apply
    /// carrying that id would overwrite a stack the consumer was never shown.
    /// The digest is what makes the id describe a state rather than an intent.
    pub(crate) state: String,
    /// Whether the plan wanted irlume's lines here. Not only the files decide
    /// it: LightDM's remote-login settings do too (`remote_seats`), so an
    /// apply compares it as well as the state before writing.
    pub(crate) want: bool,
    /// Whether the plan kept the surface's face and fingerprint lines out
    /// (`remote_seats`), which the files it digests do not show either.
    pub(crate) face_blocked: bool,
    /// Whether the apply keeps the surface as it is although irlume's lines
    /// there are not the ones this run wants ([`WireOutcome`]'s `unmet`),
    /// which fails the apply. `keep-edited-override` covers that and an
    /// edited file whose irlume lines are already right, and the same file
    /// can be either, depending on the lines the configuration wants.
    pub(crate) kept: bool,
    /// Whether the person's `--adjust-jumps` would handle the surface
    /// differently because of an administrator's numeric jump
    /// ([`WireOutcome`]'s `adjustable`): an enable kept only because the
    /// update would move that jump, or a surface the run takes irlume's
    /// lines out of (every surface of a disable, and one an enable no longer
    /// wants wired) that keeps inactive lines where the flag removes them.
    /// The machine apply never changes such a line.
    pub(crate) adjustable: bool,
}

/// What `login enable`/`login disable` would change, computed without writing.
///
/// This runs the identical decision the apply path runs, with `apply` false, so
/// the plan cannot describe an outcome the apply would not produce. It reads
/// PAM files and needs no privilege; only applying does.
/// Called once per surface: the service, its role, the wiring recipe for it,
/// and whether this configuration wants it wired.
/// Called once per surface: the service, its role, the wiring recipe for it,
/// whether this configuration wants it wired, and whether its face and
/// fingerprint lines are kept out whatever the configuration wants
/// (`remote_seats`).
type SurfaceVisitor<'a> = dyn FnMut(&Svc, &'static str, &dyn Fn(&str) -> (String, bool), bool, bool, Option<recipe::Flags>)
    + 'a;

/// Whether a greeter carries the face line for this configuration:
/// cosmic-greeter and gdm-password each drive both the cold login and the
/// live lock screen through one service, so they carry it whenever face
/// login or face lock is wanted.
fn greeter_face(s: &Svc, wants: Wants) -> bool {
    let unified_login_lock = s.etc.ends_with("/cosmic-greeter") || s.etc.ends_with("/gdm-password");
    wants.face_login || (unified_login_lock && wants.face_lock)
}

/// Whether a separate fingerprint login service (`gdm-fingerprint`) wants
/// wiring: whenever fingerprint keyring unlock is wanted OR GDM login wiring
/// is enabled (`face_login || face_lock`). On GDM, `token_delivery_refusal`
/// requires a provably reached `session optional pam_irlume.so reseal` line on
/// both `gdm-password` and `gdm-fingerprint`, so keeping `gdm-fingerprint`
/// wired with `reseal` when `fp_keyring` is false prevents deadlocking GNOME
/// keyring arming without a reader and prevents unplugging a USB reader from
/// tripping the token-stranding guard.
fn fp_greeter_want(wants: Wants) -> bool {
    wants.fp_keyring || wants.face_login || wants.face_lock
}

/// The recipe `login enable` wires a greeter with, `(face_line,
/// keyring_line, ondemand)`, for these wants, the GNOME Shell major and
/// whether `remote_seats` keeps its face lines out. Pure: the caller
/// supplies the wants, so nothing here asks the daemon or a camera.
fn greeter_recipe_for(
    s: &Svc,
    wants: Wants,
    gnome: Option<u32>,
    blocked: bool,
) -> (bool, bool, bool) {
    let ondemand = dm_profile(s.etc, gnome).ondemand;
    if blocked {
        (false, false, ondemand)
    } else {
        (greeter_face(s, wants), wants.fp_keyring, ondemand)
    }
}

/// Walk every surface an enable/disable would touch, calling `visit` for each.
///
/// One list, walked by both `plan` and `apply`. Deciding which surfaces are in
/// scope, and with which wiring recipe, is the part that must not exist twice:
/// a plan that walked a different set than the apply would describe changes
/// that never happen, or miss ones that do.
fn walk_surfaces(enable: bool, with_sudo: bool, with_polkit: bool, visit: &mut SurfaceVisitor<'_>) {
    walk_surfaces_with_wants(enable, with_sudo, with_polkit, wants(), visit);
}

fn walk_surfaces_with_wants(
    enable: bool,
    with_sudo: bool,
    with_polkit: bool,
    wanted_now: Wants,
    visit: &mut SurfaceVisitor<'_>,
) {
    let Wants {
        face_lock,
        fp_keyring,
        ..
    } = wanted_now;
    let gnome = gnome_shell_major();
    for s in GREETERS {
        // A login screen remote users reach keeps only irlume's `reseal`
        // lines, the keyring hand-off, which never reaches the camera
        // (`remote_seats`).
        let blocked = remote_seats::face_blocked(service_name(s.etc)).is_some();
        let flags = greeter_recipe_for(s, wanted_now, gnome, blocked);
        let (face_line, keyring_line, ondemand) = flags;
        let face = greeter_face(s, wanted_now);
        let greeter_wire = |c: &str| wire_greeter_impl(c, face_line, keyring_line, ondemand);
        let wanted = greeter_wanted(s, face || fp_keyring, blocked);
        let want = greeter_want(s, wanted, blocked, &greeter_wire);
        // The flag says face and fingerprint are kept out of a stack that
        // would carry them; a greeter nothing wants is unwired as ever, and
        // the token guard treats it as ever.
        visit(
            s,
            ROLE_LOGIN,
            &greeter_wire,
            want,
            blocked && wanted,
            Some(flags),
        );
    }
    for s in FP_GREETERS {
        let fp_wire = |c: &str| wire_fp_greeter(c, service_name(s.etc), fp_keyring);
        visit(
            s,
            ROLE_LOGIN_FP,
            &fp_wire,
            fp_greeter_want(wanted_now),
            false,
            None,
        );
    }
    let (lock_svc, lock_wire) = lock_surface();
    // #607: the dedicated Omarchy face lane owns face-on-lock when it exists,
    // so the stock lane neither gains nor keeps our line (want=false unwires).
    visit(
        lock_svc,
        ROLE_LOCK,
        &lock_wire,
        face_lock && !stock_lane_yielded(),
        false,
        None,
    );
    if !enable {
        for &(other_svc, other_wire) in ALL_LOCK_SURFACES {
            if other_svc.etc == lock_svc.etc {
                continue;
            }
            if secondary_lock_needs_disable(other_svc) {
                visit(other_svc, ROLE_LOCK, &other_wire, false, false, None);
            }
        }
    }
    if sudo_in_scope(enable, with_sudo) {
        visit(&SUDO, ROLE_SUDO, &wire_verify_service, true, false, None);
    }
    if polkit_in_scope(enable, with_polkit) {
        visit(
            &POLKIT,
            ROLE_POLKIT,
            &wire_polkit_service,
            true,
            false,
            None,
        );
    }
}

/// Whether an enable leaves this surface without irlume's lines: it is not
/// wanted, or its recipe cannot land and the enable would only take the
/// lines an earlier release wired out (#932), which drops the delivery line
/// a keyring token needs with the rest. `probed` is the enable's own
/// decision for the surface ([`wire_service_probe`], nothing applied); a
/// remote-seat greeter is never counted here, as ever.
fn enable_drops(want: bool, blocked: bool, probed: Option<&WireOutcome>) -> bool {
    if !want {
        return !blocked;
    }
    !blocked
        && probed.is_some_and(|o| {
            matches!(
                o.change,
                PlannedChange::StripInPlace
                    | PlannedChange::RestoreBackup
                    | PlannedChange::RemoveOverride
            )
        })
}

/// The accounts whose GNOME keyring token this login run would leave with
/// no delivery: every token holder when the run leaves a login stack that
/// carries irlume's `reseal` line without irlume's lines. A disable leaves
/// every one so, without asking what the configuration wants; an enable
/// leaves those the configuration no longer wants wired, and those whose
/// lines come out because no anchor qualifies anymore (#932).
pub(crate) fn tokens_a_run_strands(enable: bool) -> Result<Vec<String>, String> {
    if !enable {
        return tokens_a_disable_strands();
    }
    let mut dropping: Vec<&'static str> = Vec::new();
    walk_surfaces(
        true,
        false,
        false,
        &mut |svc, role, wire, want, blocked, _| {
            if role != ROLE_LOGIN && role != ROLE_LOGIN_FP {
                return;
            }
            // A login screen remote users reach loses its lines whatever a
            // token needs: leaving a face line there is the worse failure,
            // and the token's envelope stays for recovery. Token disarm is not
            // available (`greeter_want`, `remote_seats`).
            let probed = (want && !blocked)
                .then(|| wire_service_probe(svc, true, wire).ok())
                .flatten();
            if enable_drops(want, blocked, probed.as_ref()) {
                dropping.push(svc.etc);
            }
        },
    );
    token::tokens_stranded_by(&dropping)
}

/// TUI read-only PAM plan preview with explicit NixOS and unreadable-stack
/// reporting. Computed from caller-supplied [`Wants`] so it never reads the
/// process-global `WANTS` / `CAPS` `OnceLock` or probes `/dev/video*`.
#[derive(Clone, Debug, Default)]
pub(crate) struct PamPlanPreview {
    pub(crate) surfaces: Vec<PlannedSurface>,
    pub(crate) unreadable: Vec<&'static str>,
    pub(crate) is_nixos: bool,
}

pub(crate) fn plan(enable: bool, with_sudo: bool, with_polkit: bool) -> Vec<PlannedSurface> {
    plan_with_wants(enable, with_sudo, with_polkit, wants())
}

/// State digest of `svc` combined with the effective greeter recipe flags
/// (`(face, keyring, ondemand)`) when present. Keeping the vendor digest at
/// whitespace token index 2 preserves `expect_vendor` extraction while making
/// machine plan IDs and per-surface apply checks detect recipe changes such as
/// GNOME Shell crossing the on-demand threshold.
fn planned_surface_state(svc: &Svc, recipe_flags: Option<recipe::Flags>) -> String {
    let mut state = surface_state_for(svc);
    if let Some((face, keyring, ondemand)) = recipe_flags {
        state.push_str(&format!(
            " recipe={},{},{}",
            u8::from(face),
            u8::from(keyring),
            u8::from(ondemand)
        ));
    }
    state
}

/// Pure/parameterized PAM wiring plan driven strictly by caller-supplied
/// [`Wants`] (never consults process-global `WANTS`/`CAPS` `OnceLock` or opens
/// camera nodes).
pub(crate) fn plan_with_wants(
    enable: bool,
    with_sudo: bool,
    with_polkit: bool,
    wanted_now: Wants,
) -> Vec<PlannedSurface> {
    let mut out = Vec::new();
    walk_surfaces_with_wants(
        enable,
        with_sudo,
        with_polkit,
        wanted_now,
        &mut |svc, role, wire, want, blocked, recipe_flags| {
            out.push(plan_surface_with_recipe(
                svc,
                role,
                wire,
                enable && want,
                blocked,
                recipe_flags,
            ));
        },
    );
    out
}

/// Read-only PAM plan preview for the TUI Login & Apps Inspector.
///
/// Honors NixOS declarative PAM management, surfaces unreadable `/etc/pam.d`
/// stacks distinctly from `NotInstalled`, and uses only the caller's
/// [`Wants`] without touching process-global `WANTS`/`CAPS` or camera nodes.
pub(crate) fn preview_plan_with_wants(
    enable: bool,
    with_sudo: bool,
    with_polkit: bool,
    wanted_now: Wants,
) -> PamPlanPreview {
    if crate::nixos::host_is_nixos() {
        return PamPlanPreview {
            surfaces: Vec::new(),
            unreadable: Vec::new(),
            is_nixos: true,
        };
    }
    let mut surfaces = Vec::new();
    let mut unreadable = Vec::new();
    walk_surfaces_with_wants(
        enable,
        with_sudo,
        with_polkit,
        wanted_now,
        &mut |svc, role, wire, want, blocked, recipe_flags| match wire_service_with(
            svc,
            enable && want,
            &WireOpts {
                apply: false,
                silent: true,
                ..WireOpts::default()
            },
            wire,
        ) {
            Ok(outcome) => surfaces.push(PlannedSurface {
                id: service_name(svc.etc),
                role,
                change: outcome.change,
                state: planned_surface_state(svc, recipe_flags),
                want: enable && want,
                face_blocked: blocked,
                kept: outcome.unmet,
                adjustable: outcome.adjustable,
            }),
            Err(_) => {
                unreadable.push(service_name(svc.etc));
            }
        },
    );
    PamPlanPreview {
        surfaces,
        unreadable,
        is_nixos: false,
    }
}

/// One surface of a plan. `want` is whether this run wants irlume's lines in
/// it (the action and the configuration together).
#[cfg(test)]
fn plan_surface(
    svc: &Svc,
    role: &'static str,
    wire: &dyn Fn(&str) -> (String, bool),
    want: bool,
    face_blocked: bool,
) -> PlannedSurface {
    plan_surface_with_recipe(svc, role, wire, want, face_blocked, None)
}

fn plan_surface_with_recipe(
    svc: &Svc,
    role: &'static str,
    wire: &dyn Fn(&str) -> (String, bool),
    want: bool,
    face_blocked: bool,
    recipe_flags: Option<recipe::Flags>,
) -> PlannedSurface {
    // A service whose decision cannot even be computed (an unreadable file)
    // is reported as not-installed rather than omitted: a surface silently
    // missing from a plan is how a consumer comes to believe it was covered.
    let (change, kept, adjustable) = wire_service_probe(svc, want, wire)
        .map(|outcome| (outcome.change, outcome.unmet, outcome.adjustable))
        .unwrap_or((PlannedChange::NotInstalled, false, false));
    PlannedSurface {
        id: service_name(svc.etc),
        role,
        change,
        // The vendor file and effective greeter recipe flags too: a vendor
        // update or a greeter recipe change (e.g. GNOME Shell crossing the
        // on-demand threshold) makes an earlier plan stale.
        state: planned_surface_state(svc, recipe_flags),
        want,
        face_blocked,
        kept,
        adjustable,
    }
}

/// Pre-change state of a surface's `.pre-irlume` backup.
///
/// Distinguishes a genuinely absent backup from one that existed on disk but
/// could not be captured losslessly as UTF-8, so a rollback can never treat an
/// uncaptured pre-existing backup as one this run created and delete it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SidecarBefore {
    Absent,
    Captured(String),
    Unreadable,
}

/// One surface after an apply, with what it took to undo it.
pub(crate) struct AppliedSurface {
    pub(crate) id: &'static str,
    pub(crate) role: &'static str,
    /// The `/etc` path. Needed to restore; never published in machine output.
    pub(crate) path: String,
    pub(crate) change: PlannedChange,
    /// Content before the change; `None` when the file did not exist, so a
    /// rollback removes it rather than writing an empty file.
    pub(crate) before: Option<String>,
    /// Mode, uid and gid before the change. Content alone does not describe a
    /// file, and these cannot be recovered later once it has been rewritten.
    pub(crate) before_metadata: Option<(u32, u32, u32)>,
    /// The `.pre-irlume` backup as it stood before the change, since wiring
    /// creates one and unwiring consumes one.
    pub(crate) sidecar_before: SidecarBefore,
    pub(crate) sidecar_metadata: Option<(u32, u32, u32)>,
    pub(crate) after_sha256: String,
    /// The backup's digest as apply left it, so a rollback can tell whether the
    /// backup it is about to overwrite is still the one it created.
    pub(crate) sidecar_after_sha256: Option<String>,
    /// Set when this surface failed. The apply as a whole is reported as failed,
    /// and the surfaces that DID change are still recorded, so a rollback can
    /// undo a partial run.
    pub(crate) error: Option<String>,
    /// The failure is only that irlume kept the file as it was rather than
    /// change it as asked (see [`WireOutcome`]'s `unmet`): nothing went wrong
    /// with the machine, so the self-heal marker still follows the apply.
    pub(crate) kept: bool,
    /// Recorded greeter recipe update produced by this surface, if any:
    /// `Some(Some(flags))` sets the greeter's recipe, `Some(None)` removes it,
    /// and `None` leaves any prior entry untouched.
    pub(crate) recipe_update: Option<Option<recipe::Flags>>,
}

/// Read every surface's pre-change state, writing nothing.
///
/// Exists so a record can be persisted BEFORE the first PAM write. Without that
/// ordering, a crash or a full disk between the writes and the record leaves a
/// changed login stack with nothing describing how to undo it, which is worse
/// than not having run at all.
pub(crate) fn prepare(enable: bool, with_sudo: bool, with_polkit: bool) -> Vec<AppliedSurface> {
    let mut out = Vec::new();
    walk_surfaces(
        enable,
        with_sudo,
        with_polkit,
        &mut |svc, role, wire, want, _blocked, _| {
            out.push(prepare_surface(svc, role, wire, enable && want));
        },
    );
    out
}

/// Capture one surface's pre-change state without writing anything.
fn prepare_surface(
    svc: &Svc,
    role: &'static str,
    wire: &dyn Fn(&str) -> (String, bool),
    enable_want: bool,
) -> AppliedSurface {
    let path = Path::new(svc.etc);
    let before_metadata = crate::logintx::file_metadata(path);
    // Wiring creates this and unwiring renames it away, so it is part of
    // what the transaction changed. Refusing a pre-existing backup that cannot
    // be captured losslessly stops rollback from ever deleting it.
    let sidecar_path = PathBuf::from(format!("{}{BACKUP}", svc.etc));
    let (sidecar_before, sidecar_metadata, sidecar_error) =
        match Sidecar::before_write(&sidecar_path) {
            Ok(sidecar) => (sidecar.before, sidecar.metadata, None),
            Err(message) => (SidecarBefore::Unreadable, None, Some(message)),
        };
    let (before, read_error) = match std::fs::read_to_string(path) {
        Ok(content) => (Some(content), None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (None, None),
        Err(error) => (
            None,
            Some(format!(
                "read {} before changing it: {error}",
                path.display()
            )),
        ),
    };
    let error = read_error.or(sidecar_error);
    // The outcome this surface is expected to reach, so a record written
    // now already says what was intended. Computed with writing off.
    let change = wire_service_probe(svc, enable_want, wire)
        .map(|outcome| outcome.change)
        .unwrap_or(PlannedChange::NotInstalled);
    AppliedSurface {
        id: service_name(svc.etc),
        role,
        path: svc.etc.to_string(),
        change,
        before,
        before_metadata,
        sidecar_before,
        sidecar_metadata,
        // Not written yet, so there is no after-state. A record in this
        // condition is recognisable by its `prepared` status.
        after_sha256: crate::logintx::ABSENT.to_string(),
        sidecar_after_sha256: None,
        error,
        kept: false,
        recipe_update: None,
    }
}

/// Carry out an enable/disable, recording what each surface looked like first.
///
/// The before-content is read BEFORE `wire_service` runs, because that is the
/// only moment it exists to be read; afterwards the file has already changed.
/// Every surface is recorded even when a later one fails, since a partial apply
/// is exactly the case a rollback has to be able to undo.
pub(crate) fn apply(
    enable: bool,
    with_sudo: bool,
    with_polkit: bool,
    expected: &[PlannedSurface],
) -> Vec<AppliedSurface> {
    let mut out = Vec::new();
    walk_surfaces(
        enable,
        with_sudo,
        with_polkit,
        &mut |svc, role, wire, want, blocked, recipe_flags| {
            out.push(apply_surface_with_recipe(
                svc,
                role,
                wire,
                enable && want,
                blocked,
                expected,
                recipe_flags,
            ));
        },
    );
    out
}

/// Persist recorded greeter recipes collected during a machine apply.
///
/// # Errors
/// The recipe file could not be written or removed.
pub(crate) fn record_applied_recipes(applied: &[AppliedSurface]) -> Result<(), String> {
    let updates: Vec<(&str, Option<recipe::Flags>)> = applied
        .iter()
        .filter_map(|surface| surface.recipe_update.map(|update| (surface.id, update)))
        .collect();
    recipe::record_recipes(Path::new(recipe::LOGIN_RECIPES), &updates)
}

/// Whether a non-active desktop lock service still holds irlume lines, a
/// `.pre-irlume` backup, or an unreadable/non-UTF-8 stack that `login disable`
/// must unwire or report.
fn secondary_lock_needs_disable(svc: &Svc) -> bool {
    let etc = Path::new(svc.etc);
    let bak = PathBuf::from(format!("{}{BACKUP}", svc.etc));
    svc_has_module_fail_closed(svc)
        || read_optional(etc)
            .ok()
            .flatten()
            .is_some_and(|text| holds_irlume_line(&text))
        || std::fs::symlink_metadata(&bak).is_ok()
}

/// Capture the currently recorded greeter recipes before a machine apply,
/// distinguishing absent, valid, malformed (`Invalid`), and unreadable I/O
/// states.
pub(crate) fn snapshot_login_recipes() -> crate::logintx::LoginRecipesBefore {
    recipe::snapshot_recipes_state(Path::new(recipe::LOGIN_RECIPES))
}

/// Restore the recorded greeter recipes with drift awareness so independent
/// newer entries added after apply are preserved while transaction-owned
/// changes are undone.
///
/// # Errors
/// The current recipe file is unreadable or modified to invalid JSON after
/// apply, the pre-transaction state was unreadable, or the file could not be
/// written or removed.
pub(crate) fn restore_login_recipes_with_drift(
    before: &crate::logintx::LoginRecipesBefore,
    expected_after: Option<&crate::logintx::LoginRecipesBefore>,
    unconfirmed: bool,
    touched_surfaces: &[&str],
) -> Result<(), String> {
    restore_login_recipes_at(
        Path::new(recipe::LOGIN_RECIPES),
        before,
        expected_after,
        unconfirmed,
        touched_surfaces,
    )
}

/// Restore `/etc/irlume/login-recipes.json` at `path` from a transaction's
/// pre-apply snapshot while preserving independent newer entries written after
/// `expected_after`.
///
/// # Errors
/// Returns an error if `path` is unreadable, was unreadable before the
/// transaction, drifted to invalid JSON after the transaction, or cannot be
/// written or removed cleanly.
pub(crate) fn restore_login_recipes_at(
    path: &Path,
    before: &crate::logintx::LoginRecipesBefore,
    expected_after: Option<&crate::logintx::LoginRecipesBefore>,
    unconfirmed: bool,
    touched_surfaces: &[&str],
) -> Result<(), String> {
    use crate::logintx::LoginRecipesBefore;
    let current = recipe::snapshot_recipes_state(path);
    if current == LoginRecipesBefore::Unreadable {
        return Err(format!(
            "cannot read {}: file is unreadable",
            path.display()
        ));
    }
    if &current == before {
        return Ok(());
    }
    let before_entries: Option<&[recipe::RecordedRecipe]> = match before {
        LoginRecipesBefore::Absent => Some(&[]),
        LoginRecipesBefore::Present { entries } => Some(entries.as_slice()),
        LoginRecipesBefore::Invalid => None,
        LoginRecipesBefore::Unreadable => {
            return Err(format!(
                "{} was unreadable before the transaction; leaving current recipes untouched",
                path.display()
            ));
        }
    };
    let drifted = !unconfirmed && expected_after.is_some_and(|after| &current != after);
    if drifted {
        let current_entries = match &current {
            LoginRecipesBefore::Absent => &[][..],
            LoginRecipesBefore::Present { entries } => entries.as_slice(),
            LoginRecipesBefore::Invalid => {
                return Err(format!(
                    "{} was modified to invalid JSON after the transaction; leaving untouched",
                    path.display()
                ));
            }
            LoginRecipesBefore::Unreadable => unreachable!("handled above"),
        };
        let after_entries = match expected_after {
            Some(LoginRecipesBefore::Present { entries }) => entries.as_slice(),
            _ => &[][..],
        };
        let mut merged: std::collections::BTreeMap<String, recipe::RecordedRecipe> =
            current_entries
                .iter()
                .map(|entry| (entry.service.clone(), entry.clone()))
                .collect();
        let before_slice = before_entries.unwrap_or(&[]);
        let mut candidates: std::collections::BTreeSet<&str> = touched_surfaces
            .iter()
            .copied()
            .chain(before_slice.iter().map(|e| e.service.as_str()))
            .chain(after_entries.iter().map(|e| e.service.as_str()))
            .collect();
        if before_entries.is_none() {
            // Pre-transaction file was malformed; only undo entries for
            // surfaces this transaction actually touched, never wiping valid
            // entries when no surfaces were touched.
            if touched_surfaces.is_empty() {
                return Ok(());
            }
            candidates = after_entries
                .iter()
                .map(|e| e.service.as_str())
                .filter(|svc| touched_surfaces.contains(svc))
                .collect();
        }
        for svc in candidates {
            let prev = before_slice.iter().find(|e| e.service == svc);
            let after = after_entries.iter().find(|e| e.service == svc);
            if prev == after {
                continue;
            }
            if merged.get(svc) == after {
                match prev {
                    Some(entry) => {
                        merged.insert(entry.service.clone(), entry.clone());
                    }
                    None => {
                        merged.remove(svc);
                    }
                }
            }
        }
        let next: Vec<recipe::RecordedRecipe> = merged.into_values().collect();
        return recipe::restore_recipes(path, Some(&next));
    }
    match before_entries {
        Some(entries) if unconfirmed && !touched_surfaces.is_empty() => {
            if let LoginRecipesBefore::Present {
                entries: current_entries,
            } = &current
            {
                let mut merged: std::collections::BTreeMap<String, recipe::RecordedRecipe> =
                    current_entries
                        .iter()
                        .map(|entry| (entry.service.clone(), entry.clone()))
                        .collect();
                for svc in touched_surfaces {
                    match entries.iter().find(|e| e.service == *svc) {
                        Some(entry) => {
                            merged.insert(entry.service.clone(), entry.clone());
                        }
                        None => {
                            merged.remove(*svc);
                        }
                    }
                }
                let next: Vec<recipe::RecordedRecipe> = merged.into_values().collect();
                return recipe::restore_recipes(path, Some(&next));
            }
            recipe::restore_recipes(path, Some(entries))
        }
        Some(entries) => recipe::restore_recipes(path, Some(entries)),
        None => {
            // `before` was Invalid and no post-apply drift occurred; remove
            // entries created by this transaction without fabricating invalid
            // JSON or wiping valid entries when no surfaces were touched.
            if touched_surfaces.is_empty() {
                return Ok(());
            }
            let current_entries = match &current {
                LoginRecipesBefore::Present { entries } => entries.as_slice(),
                _ => return Ok(()),
            };
            let next: Vec<recipe::RecordedRecipe> = current_entries
                .iter()
                .filter(|entry| !touched_surfaces.contains(&entry.service.as_str()))
                .cloned()
                .collect();
            recipe::restore_recipes(path, Some(&next))
        }
    }
}

/// A file's text and its digest, from one read. `(None, ABSENT)` when it is
/// absent, and also when it cannot be read or is not UTF-8, since then there
/// is no before-image a rollback could write back.
fn captured(path: &Path) -> (Option<String>, String) {
    match std::fs::read(path).map(String::from_utf8) {
        Ok(Ok(text)) => {
            let digest = crate::logintx::sha256_hex(text.as_bytes());
            (Some(text), digest)
        }
        _ => (None, crate::logintx::ABSENT.to_string()),
    }
}

/// The record for a surface this run did not write, with the reason: one
/// irlume refused (a symlink, or a file with more than one name), one that
/// changed between the plan and the write (its vendor copy included), or one
/// it could not read.
///
/// It records what is on disk, not "absent": the file's content and
/// attributes as the before-image and its digest as the after-state, and the
/// same for its `.pre-irlume` backup. The rollback precheck compares each
/// recorded after-digest with the live file, so claiming absence about a file
/// that exists made the whole transaction read as drift and refuse to roll
/// back, which is exactly when a partly applied run needs undoing. `before:
/// None` also means "remove it" to a restore, the opposite of leaving it
/// alone. A rollback leaves such a surface as it is: its file already holds
/// the recorded bytes, and a restore writes nothing over a file that does
/// (see [`restore_surface_with`]), so a link irlume refused stays a link and
/// an attribute changed since stays changed.
///
/// A file whose bytes cannot be captured is still recorded as absent: with no
/// before-image, a digest that matched the file would let a rollback delete
/// it, so it reads as drift instead. The backup is recorded only when a
/// restore of it could not fail: a regular file with one name, read as text.
fn untouched_record(svc: &Svc, role: &'static str, error: String) -> AppliedSurface {
    let path = Path::new(svc.etc);
    let (before, after_sha256) = captured(path);
    let sidecar = Sidecar::as_it_stands(&PathBuf::from(format!("{}{BACKUP}", svc.etc)));
    AppliedSurface {
        id: service_name(svc.etc),
        role,
        path: svc.etc.to_string(),
        change: PlannedChange::NotInstalled,
        before,
        before_metadata: crate::logintx::file_metadata(path),
        sidecar_before: sidecar.before,
        sidecar_metadata: sidecar.metadata,
        sidecar_after_sha256: sidecar.after_sha256,
        // The digest shape the applied path records and the precheck
        // compares: the live file alone, not the live+backup pair
        // `surface_state` makes.
        after_sha256,
        error: Some(error),
        kept: false,
        recipe_update: None,
    }
}

/// A surface's `.pre-irlume` backup, as its record describes it (see the
/// fields of the same names in [`AppliedSurface`]).
struct Sidecar {
    before: SidecarBefore,
    metadata: Option<(u32, u32, u32)>,
    after_sha256: Option<String>,
}

impl Sidecar {
    /// The backup before a write, with no after-state yet. Refuses any
    /// pre-existing backup that cannot be captured losslessly as UTF-8 text or
    /// is not a regular single-link file, so a rollback can never mistake an
    /// uncaptured pre-existing backup for one this run created and delete it.
    fn before_write(path: &Path) -> Result<Self, String> {
        match inspect_target(path)? {
            None => Ok(Self {
                before: SidecarBefore::Absent,
                metadata: None,
                after_sha256: None,
            }),
            Some(_) => match std::fs::read_to_string(path) {
                Ok(content) => Ok(Self {
                    before: SidecarBefore::Captured(content),
                    metadata: crate::logintx::file_metadata(path),
                    after_sha256: None,
                }),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                    before: SidecarBefore::Absent,
                    metadata: None,
                    after_sha256: None,
                }),
                Err(error) => Err(format!(
                    "read {} before changing it: {error}",
                    path.display()
                )),
            },
        }
    }

    /// The backup as it stands, recorded as a surface left alone records
    /// it: its text as the before-image and its digest as the after-state, so
    /// a rollback leaves it as it is. Recorded only when a restore of it
    /// could not fail: a regular file with one name, read as text.
    fn as_it_stands(path: &Path) -> Self {
        match inspect_target(path) {
            Ok(None) => Self {
                before: SidecarBefore::Absent,
                metadata: None,
                after_sha256: None,
            },
            Ok(Some(_)) => match captured(path) {
                (Some(text), digest) => Self {
                    before: SidecarBefore::Captured(text),
                    metadata: crate::logintx::file_metadata(path),
                    after_sha256: Some(digest),
                },
                (None, _) => Self {
                    before: SidecarBefore::Unreadable,
                    metadata: None,
                    after_sha256: None,
                },
            },
            Err(_) => Self {
                before: SidecarBefore::Unreadable,
                metadata: None,
                after_sha256: None,
            },
        }
    }

    /// The backup after this run's write, with the digest it has now. One
    /// that was absent before the write and is there now is the run's own
    /// only when this process published that very file (see
    /// [`published_here`]): one another writer put there meanwhile is
    /// recorded as it stands, so a rollback keeps it rather than deleting it
    /// as the run's.
    fn after_write(self, path: &Path) -> Self {
        let after = surface_digest(path);
        let appeared = matches!(self.before, SidecarBefore::Absent)
            && after != crate::logintx::ABSENT
            && after != UNREADABLE;
        if appeared && !published_here(path) {
            return Self::as_it_stands(path);
        }
        Self {
            after_sha256: Some(after),
            ..self
        }
    }
}

/// Apply one surface of a machine transaction. `want` is whether this run
/// wants irlume's lines in it (the action and the configuration together).
#[cfg(test)]
fn apply_surface(
    svc: &Svc,
    role: &'static str,
    wire: &dyn Fn(&str) -> (String, bool),
    want: bool,
    face_blocked: bool,
    expected: &[PlannedSurface],
) -> AppliedSurface {
    apply_surface_with_recipe(svc, role, wire, want, face_blocked, expected, None)
}

fn apply_surface_with_recipe(
    svc: &Svc,
    role: &'static str,
    wire: &dyn Fn(&str) -> (String, bool),
    want: bool,
    face_blocked: bool,
    expected: &[PlannedSurface],
    recipe_flags: Option<recipe::Flags>,
) -> AppliedSurface {
    let path = Path::new(svc.etc);
    // Re-check the state THIS surface was planned against, immediately
    // before writing it. Comparing plan ids once up front leaves a
    // window: `plan` and `apply` are separate filesystem walks, so a
    // change landing between them is never compared to anything. Doing
    // it per surface narrows that window to the gap between this check
    // and this write, which is as tight as it gets without holding a
    // lock nothing else in the system takes.
    // A symlinked surface is refused rather than written. write_atomic
    // renames over the path, which REPLACES the link with a regular
    // file, and a rollback restores content rather than the link, so the
    // conversion is silent and permanent. Writing through the link
    // instead is no better: on Fedora these point into /etc/authselect
    // and on Debian into /etc/alternatives, both shared targets that
    // other tooling owns. Neither choice is irlume's to make quietly.
    // Asked here as well as inside the write, so the refusal reaches the
    // consumer as a per-surface state with a reason rather than as one
    // failed operation. `inspect_target` also covers hard links, which
    // this check did not: a rename replaces one directory entry and
    // leaves every other name for the inode on the old content.
    if let Err(message) = inspect_target(path) {
        return untouched_record(svc, role, message);
    }
    let planned = expected
        .iter()
        .find(|candidate| candidate.id == service_name(svc.etc));
    // What this run wants here can change without any file it digests
    // changing: LightDM's remote-login settings live elsewhere.
    if planned
        .is_some_and(|candidate| candidate.want != want || candidate.face_blocked != face_blocked)
    {
        return untouched_record(
            svc,
            role,
            format!(
                "{}: how it should be wired changed between the plan and the write \
                 (LightDM's remote login settings, say); not touched",
                svc.etc
            ),
        );
    }
    let planned_state = planned.map(|candidate| candidate.state.as_str());
    // The state covers the vendor file too: it decides what an override
    // becomes. The planned vendor digest is also handed to the write, which
    // compares it with the bytes it actually reads, so the check and the use
    // cannot see two versions of the vendor file.
    if let Some(planned_state) = planned_state {
        if planned_state != planned_surface_state(svc, recipe_flags) {
            return untouched_record(svc, role, drift_message(svc));
        }
    }
    // A file that exists but cannot be read is NOT the same as an
    // absent one. Collapsing the two with `.ok()` would record
    // `before: None`, and a later rollback would then DELETE a file it
    // never captured. Only a genuine NotFound may become None.
    let before_metadata = crate::logintx::file_metadata(path);
    // Wiring creates this and unwiring renames it away, so it is part of
    // what the transaction changed. Same rule as the live file: refuse before
    // writing when an existing backup cannot be captured losslessly, so a
    // rollback can never delete an uncaptured pre-existing backup.
    let sidecar_path = PathBuf::from(format!("{}{BACKUP}", svc.etc));
    let sidecar = match Sidecar::before_write(&sidecar_path) {
        Ok(sidecar) => sidecar,
        Err(message) => return untouched_record(svc, role, message),
    };
    let (before, mut read_error) = match std::fs::read_to_string(path) {
        Ok(content) => (Some(content), None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (None, None),
        Err(error) => (
            None,
            Some(format!(
                "read {} before changing it: {error}",
                path.display()
            )),
        ),
    };
    if let Some(message) = read_error {
        // Not touched at all: without a usable before-state there is
        // nothing to roll back to, so writing would be irreversible.
        return untouched_record(svc, role, message);
    }
    // Neither `--force` nor `--adjust-jumps`: the machine API never rebuilds
    // an edited override or changes a line irlume did not write. Machine mode
    // also keeps stderr empty (`silent: true`).
    let opts = WireOpts {
        apply: true,
        force: false,
        adjust_jumps: false,
        enabling: false,
        expect_vendor: planned_state
            .filter(|_| svc.vendor.is_some())
            .and_then(|state| state.split(' ').nth(2))
            .map(str::to_string),
        silent: true,
    };
    let (change, error, kept, wire_outcome) = match wire_service_with(svc, want, &opts, wire) {
        // Kept rather than changed as asked: updating irlume's lines would
        // move a jump or one of them past an administrator's line, or the
        // file has a continued line. Nothing was written, and irlume's lines
        // are not the ones this run wanted, so the surface fails, as the
        // human command fails the run (`kept_unmet`), and the marker is not
        // written as if it had succeeded.
        Ok(outcome) if outcome.unmet => {
            let change = outcome.change;
            let message = outcome.message.clone();
            (change, Some(message), true, Some(outcome))
        }
        Ok(outcome) => {
            let change = outcome.change;
            (change, None, false, Some(outcome))
        }
        // Refused, or failed before anything was written: irlume changed
        // nothing at the path. What is there is the file this run read, or
        // one another writer put there meanwhile, which the checked write
        // refused to replace or remove. Recording the file this run read as
        // the before-image turned that refusal into a change a rollback
        // undid: it wrote the old bytes over the other writer's file, or
        // deleted a file created where there was none. So the file is
        // recorded as it stands, as a surface left alone is. The backup
        // keeps its own before and after, since the run may have made one
        // before the write was refused.
        Err(e) if !e.landed => {
            let (before, after_sha256) = captured(path);
            let sidecar = sidecar.after_write(&sidecar_path);
            return AppliedSurface {
                id: service_name(svc.etc),
                role,
                path: svc.etc.to_string(),
                change: PlannedChange::NotInstalled,
                before,
                before_metadata: crate::logintx::file_metadata(path),
                sidecar_before: sidecar.before,
                sidecar_metadata: sidecar.metadata,
                after_sha256,
                sidecar_after_sha256: sidecar.after_sha256,
                error: Some(e.message),
                kept: false,
                recipe_update: None,
            };
        }
        Err(e) => (PlannedChange::NotInstalled, Some(e.message), false, None),
    };
    // Same rule after the write: only a real NotFound is ABSENT. An
    // unreadable file would otherwise record a digest
    // `unchanged_since_apply` can never match, so rollback would report
    // drift forever instead of the read problem it actually has.
    let after_sha256 = match std::fs::read(path) {
        Ok(bytes) => crate::logintx::sha256_hex(&bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::logintx::ABSENT.to_string()
        }
        Err(error) => {
            read_error = Some(format!(
                "read {} after changing it: {error}",
                path.display()
            ));
            crate::logintx::ABSENT.to_string()
        }
    };
    // Kept means this run wrote nothing there. A file that no longer reads as
    // it did before (another writer replaced or removed it meanwhile) is not
    // this run's to record as kept: it is recorded as it stands, untouched,
    // so neither the marker nor a rollback takes that other change for ours.
    if kept && read_error.is_none() && changed_since_read(before.as_deref(), &after_sha256) {
        return untouched_record(
            svc,
            role,
            format!(
                "{} changed while this run kept it as it was; recorded as it stands",
                svc.etc
            ),
        );
    }
    let recipe_update = if read_error.is_none() {
        recipe_flags.and_then(|flags| {
            recipe::recipe_update(
                want,
                wire_outcome.as_ref(),
                || {
                    read_optional(path)
                        .ok()
                        .map(|text| text.is_some_and(|text| grammar::content_has_module(&text)))
                },
                flags,
            )
        })
    } else {
        None
    };
    let (error, kept) = settle_surface(error, read_error, kept);
    // The same question for the backup: what did apply leave there. A
    // rollback that overwrites a backup somebody replaced afterwards is
    // the same defect as one that overwrites a stack.
    let sidecar = sidecar.after_write(&sidecar_path);
    AppliedSurface {
        id: service_name(svc.etc),
        role,
        path: svc.etc.to_string(),
        change,
        before,
        before_metadata,
        sidecar_before: sidecar.before,
        sidecar_metadata: sidecar.metadata,
        after_sha256,
        sidecar_after_sha256: sidecar.after_sha256,
        error,
        kept,
        recipe_update,
    }
}

/// Whether the file at a surface now differs from what this run read before
/// deciding: `before` is that content (`None` when absent), `after_sha256`
/// the digest read afterwards (`ABSENT` when gone).
fn changed_since_read(before: Option<&str>, after_sha256: &str) -> bool {
    let before_sha256 = before.map_or_else(
        || crate::logintx::ABSENT.to_string(),
        |text| crate::logintx::sha256_hex(text.as_bytes()),
    );
    before_sha256 != after_sha256
}

/// A surface's error and whether it was kept, once its after-state has been
/// read. A kept surface (irlume left it as it was rather than update it)
/// counts as kept only when that read succeeded: a file another writer made
/// unreadable meanwhile is an I/O failure, so the read error leads and the
/// surface is not kept, and `marker_follows` does not take it for a plain
/// refusal. Otherwise the write's error leads, as before.
fn settle_surface(
    error: Option<String>,
    read_error: Option<String>,
    kept: bool,
) -> (Option<String>, bool) {
    match (error, read_error) {
        (error, None) => (error, kept),
        (Some(refusal), Some(io)) if kept => (Some(format!("{io} (after: {refusal})")), false),
        (error, io) => (error.or(io), false),
    }
}

/// The flags of `login enable` and `login disable` that let a person past a
/// refusal. Reconcile passes neither.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RunFlags {
    /// `--force`.
    force: bool,
    /// `--adjust-jumps`.
    adjust_jumps: bool,
}

/// The command a person without root is told to run: the same action and
/// flags, with `--apply`, so following it literally does what they asked.
fn sudo_rerun_hint(enable: bool, with_sudo: bool, with_polkit: bool, flags: RunFlags) -> String {
    format!(
        "sudo irlume login {}{}{} --apply{}{}",
        if enable { "enable" } else { "disable" },
        if with_sudo { " --with-sudo" } else { "" },
        if with_polkit { " --with-polkit" } else { "" },
        if flags.force { " --force" } else { "" },
        if flags.adjust_jumps {
            " --adjust-jumps"
        } else {
            ""
        }
    )
}

fn act(enable: bool, apply: bool, with_sudo: bool, with_polkit: bool, flags: RunFlags) -> ExitCode {
    if apply && effective_uid() != 0 {
        eprintln!(
            "[login] applying changes needs root; run: {}",
            sudo_rerun_hint(enable, with_sudo, with_polkit, flags)
        );
        return ExitCode::FAILURE;
    }
    // Held for the whole run, so a machine transaction or the reconcile unit
    // cannot be writing the same stacks at the same time. A dry run changes
    // nothing and does not take it.
    let _lock = if apply {
        match lock_pam() {
            Ok(lock) => Some(lock),
            Err(message) => {
                eprintln!("[login] cannot serialise this change: {message}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    act_holding_lock(
        enable,
        apply,
        with_sudo,
        with_polkit,
        true,
        true,
        ScopeOrigin::Command,
        flags,
    )
}

/// The body of [`act`], for a caller that ALREADY holds the PAM lock.
///
/// `flock` is per open file description, so a second `lock_pam()` from the same
/// process blocks on the first one forever. `reconcile` took the lock, found a
/// regression, and called `act`, which took it again: the self-heal deadlocked
/// on exactly the condition it exists to repair, so it had never once worked.
/// The hung process is root and holds the lock exclusively, so every other
/// irlume PAM operation blocked behind it too, and the unit's `Type=oneshot`
/// default of `TimeoutStartUSec=infinity` meant systemd never killed it.
/// Whether a wiring run may proceed on this capability reading.
///
/// Pure, so both directions are tested without a daemon. See the comment at
/// the call site for why an unestablished reading must stop an ENABLE.
pub(crate) fn enable_permitted(enable: bool, caps_established: bool) -> Result<(), &'static str> {
    if enable && !caps_established {
        return Err(
            "[login] refusing: this machine's camera capabilities could not be \
             established (the daemon did not answer and the failure does not \
             prove it is absent), and enabling UNWIRES the surfaces that read \
             as unsupported. Nothing was changed.",
        );
    }
    Ok(())
}

/// Who chose the opt-in scopes (`with_sudo`, `with_polkit`) of a run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ScopeOrigin {
    /// The command line: `--with-sudo` and `--with-polkit` are requests.
    Command,
    /// `reconcile` replaying the marker, which records what WAS wired.
    Marker,
}

/// Whether an opt-in surface asked for on the command line came to nothing:
/// no stack for it on this machine, no line irlume can wire next to, or an
/// anchor gone from a file an earlier release wired, whose lines an enable
/// then takes out, an unedited override removed with the vendor copy
/// restored among them. In each the surface ends the run unwired, which must
/// fail rather than report success. Reconcile only replays what an earlier
/// run observed, and a disable delivers nothing, so neither counts.
fn requested_scope_unmet(
    origin: ScopeOrigin,
    enable: bool,
    requested: bool,
    change: PlannedChange,
) -> bool {
    origin == ScopeOrigin::Command
        && enable
        && requested
        && matches!(
            change,
            PlannedChange::NotInstalled
                | PlannedChange::NoAnchor
                | PlannedChange::RestoreBackup
                | PlannedChange::StripInPlace
                | PlannedChange::RemoveOverride
        )
}

/// The line that names a requested opt-in surface this run did not wire, and
/// why. Printed after the per-file lines, so it is the last thing a reader
/// sees before the non-zero exit.
fn unmet_scope_line(flag: &str, service: &str, change: PlannedChange) -> String {
    let why = if change == PlannedChange::NotInstalled {
        format!("this machine has no {service} PAM service")
    } else {
        format!("irlume finds no line in the {service} PAM service to wire next to")
    };
    format!("[login] {flag}: not wired ({why})")
}

/// The lines one surface prints: its line and, for a person at the terminal,
/// its detail. Reconcile's output goes to the journal, which gets the line
/// only.
fn outcome_lines(outcome: &WireOutcome, origin: ScopeOrigin) -> Vec<String> {
    let mut lines = vec![format!("  {}", outcome.message)];
    if origin == ScopeOrigin::Command {
        if let Some(detail) = &outcome.detail {
            lines.push(detail.clone());
        }
    }
    lines
}

fn print_outcome(outcome: &WireOutcome, origin: ScopeOrigin) {
    for line in outcome_lines(outcome, origin) {
        println!("{line}");
    }
}

/// Whether a surface's irlume lines are not what a person asked for, because
/// updating or adding them was refused (a method switch refused in an
/// administrator's override, say): such a run fails, so face that was turned
/// off does not silently stay on, and a file left unwired is not reported as
/// done.
/// Reconcile only replays what an earlier run observed, so it does not count.
fn kept_unmet(origin: ScopeOrigin, outcome: &WireOutcome) -> bool {
    origin == ScopeOrigin::Command && outcome.unmet
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal lock-held wiring entrypoint preserving explicit login/lock maintenance flags"
)]
fn act_holding_lock(
    enable: bool,
    apply: bool,
    with_sudo: bool,
    with_polkit: bool,
    maintain_login: bool,
    maintain_lock: bool,
    origin: ScopeOrigin,
    flags: RunFlags,
) -> ExitCode {
    let RunFlags {
        force,
        adjust_jumps,
    } = flags;
    let opts = WireOpts {
        apply,
        force: force && enable && origin == ScopeOrigin::Command,
        // A person's run only: reconcile never changes a line irlume did not
        // write.
        adjust_jumps: adjust_jumps && origin == ScopeOrigin::Command,
        enabling: enable,
        expect_vendor: None,
        silent: false,
    };
    if !apply {
        println!("[login] DRY RUN: showing what `--apply` would change (nothing is written):");
    }
    // An enable UNWIRES what the hardware does not support, so it must not run
    // on a capability answer nothing established. `caps()` falls back to
    // `{ir_pair: false, rgb: false}` when the daemon cannot be reached and the
    // failure does not prove it absent, which on a packaged install is the
    // ORDINARY shape of a dead daemon: socket activation keeps the socket
    // present, so the request times out rather than being refused. Acting on
    // that guess removed the face line from every greeter and the lock screen
    // and reported success, and the Repair row offering the fix sits on the
    // screen the TUI drops you on when the daemon is down. A disable is the
    // user asking for exactly that removal, so it needs no capabilities.
    // The packaging scriptlets run reconcile right after `try-restart`, which
    // lands inside the daemon's model-loading window (Ping answers
    // Ok("starting"); 21s measured exec-to-serving on a ThinkPad X13). In that
    // window capabilities cannot be established on a machine with no
    // configured pair, and the guard below would refuse the very migration
    // the scriptlet exists to run. A starting daemon is worth waiting for (up
    // to 60s), and early-boot `irlumed.socket` activation can briefly time out
    // before `irlumed` enters its accept loop (bounded to 10s of consecutive
    // timeouts); a missing, refused, or denied socket exits immediately.
    if enable {
        wait_for_daemon_start();
    }
    if let Err(why) = enable_permitted(enable, crate::caps_established()) {
        eprintln!("{why}");
        eprintln!(
            "        start the daemon and retry: sudo systemctl start irlumed   \
             (or, if it will not start, `irlume doctor` says why)"
        );
        return ExitCode::FAILURE;
    }
    // Preflight: never write `pam_irlume.so` into `/etc/pam.d/*` unless the
    // shared object is actually installed as a readable regular file in a host
    // PAM security directory.
    if enable && !pam_module_installed() {
        if apply {
            eprintln!(
                "[login] refusing: {MODULE} was not found in any host PAM security directory; \
                 wiring /etc/pam.d without the installed module would leave broken PAM \
                 references. Install {MODULE} first, then re-run."
            );
            return ExitCode::FAILURE;
        }
        println!(
            "  ⚠ {MODULE} was not found in any host PAM security directory; \
             `--apply` will refuse until it is installed"
        );
    }
    // A run that leaves a login stack without the session line delivering a
    // GNOME keyring token (every disable, and an enable whose configuration
    // no longer wants that stack wired) leaves that keyring locked at every
    // login under a secret nobody has seen. Refused while any account holds
    // one, unless the person says otherwise; `irlume uninstall` refuses the
    // same way first, and reconcile has no override. Asked after the
    // capability check, so an enable decides from established capabilities.
    // A dry run names the refusal the apply would make; unprivileged, it may
    // be unable to read the envelope store, and then only says the apply
    // will check.
    if !(origin == ScopeOrigin::Command && force) {
        match tokens_a_run_strands(enable) {
            Ok(users) if users.is_empty() => {}
            Ok(users) => {
                for line in token::stranded_lines(&users) {
                    eprintln!("{line}");
                }
                return ExitCode::FAILURE;
            }
            Err(store) if apply => {
                eprintln!(
                    "[login] refusing: could not read the sealed-envelope store ({store}), so \
                     irlume cannot tell whether a login keyring depends on the session line \
                     this run removes. Fix the store, or re-run with --force."
                );
                return ExitCode::FAILURE;
            }
            Err(store) => println!(
                "  (could not check for GNOME keyring tokens here: {store}; `--apply` checks \
                 as root)"
            ),
        }
    }
    // Method + tier aware plan: wire exactly what the chosen method needs on
    // this hardware, and (on enable) UNWIRE what it doesn't, so switching method
    // re-configures cleanly instead of leaving stale lines. `want_*` gate each
    // factor; on disable everything is unwired.
    let caps = crate::caps();
    let method = irlume_core::policy::method();
    let Wants {
        face_login: want_face_login,
        face_lock: raw_face_lock,
        fp_keyring: want_fp_keyring,
    } = wants();
    let want_face_lock = enable && maintain_lock && raw_face_lock;
    if enable {
        match active_display_manager() {
            Some(dm) => println!(
                "  login manager: {dm}   ·   method: {}   ·   {}",
                method.as_str(),
                if caps.ir_pair {
                    "IR/Secure tier"
                } else if caps.rgb {
                    "RGB/Convenience tier"
                } else {
                    "no camera"
                }
            ),
            None => println!(
                "  no active login manager (headless?)   ·   method: {}",
                method.as_str()
            ),
        }
        let onoff = |b: bool| if b { "on" } else { "off" };
        println!(
            "  plan → face login: {}   face lock: {}   fingerprint keyring: {}",
            onoff(want_face_login),
            onoff(want_face_lock),
            onoff(want_fp_keyring)
        );
        if caps.rgb && !caps.ir_pair && want_face_lock {
            println!(
                "  (RGB-only: face satisfies the LOCK SCREEN only; login/sudo keep the password)"
            );
        }
        // Tell the user HOW face will fire at their greeter; on-demand (the
        // consent model) is not discoverable from the greeter UI itself.
        if want_face_login {
            if let Some(dm) = active_display_manager() {
                let (greeter, _) = dm_pam_services(&dm);
                println!(
                    "  face trigger: {}",
                    if dm_profile(&format!("/etc/pam.d/{greeter}"), gnome_shell_major()).ondemand {
                        format!("on-demand; {}", ondemand_hint(greeter))
                    } else {
                        "face-first; the camera verifies as soon as your account is selected"
                            .to_string()
                    }
                );
            }
        }
    }
    let mut errs = 0;
    let mut kept: Vec<&'static str> = Vec::new();
    let mut do_svc =
        |s: &Svc, wire: &dyn Fn(&str) -> (String, bool), want: bool| -> Option<WireOutcome> {
            // On enable, wire wanted factors and unwire unwanted ones; on disable,
            // unwire everything (want is ANDed with `enable`).
            match wire_service_with(s, enable && want, &opts, wire) {
                Ok(outcome) => {
                    print_outcome(&outcome, origin);
                    if kept_unmet(origin, &outcome) {
                        kept.push(s.etc);
                    }
                    Some(outcome)
                }
                Err(e) => {
                    eprintln!("  ✗ {e}");
                    errs += 1;
                    None
                }
            }
        };
    // Greeters (gdm-password etc.) carry the FACE lines (only Secure-tier face
    // login) AND the KEYRING line (fingerprint keyring unlock); independent, so
    // an RGB+fingerprint box gets keyring-only here, while GDM's session keyring
    // unlock (which runs through gdm-password) still finds the password.
    let gnome = gnome_shell_major();
    let all_wants = Wants {
        face_login: want_face_login,
        face_lock: want_face_lock,
        fp_keyring: want_fp_keyring,
    };
    // The recipe each greeter ends up wired with, for LiteRT admission
    // (`recipe`): `Some` for one whose requested recipe landed, `None` for
    // one confirmed without irlume's module. A greeter whose write failed,
    // that kept its earlier lines, or whose file cannot be read afterwards
    // is not listed: its entry stays, and admission re-verifies it.
    let mut recipes: Vec<(&'static str, Option<recipe::Flags>)> = Vec::new();
    if !enable || maintain_login {
        for s in GREETERS {
            // DM-aware: apply the wiring this login manager's greeter + locker want.
            // cosmic-greeter and gdm-password each drive BOTH the cold login and the
            // live lock screen through ONE service, so they carry the face line
            // whenever face login OR face lock is wanted; an RGB (convenience) box
            // still gets a face line there. Credential release alone cannot enforce
            // cold-login policy because PAM can fall back to identity verification.
            // The daemon separately admits only request-bound RGB unlock contexts;
            // ambiguous shared-greeter requests use the password.
            let face = greeter_face(s, all_wants);
            // A login screen remote users reach keeps only irlume's `reseal`
            // lines, the keyring hand-off, which never reaches the camera
            // (`remote_seats`); said wherever the service exists.
            let blocked = remote_seats::face_blocked(service_name(s.etc));
            if let Some(why) = &blocked {
                if enable && service_present(s).is_some() {
                    println!("  {}: face and fingerprint left out: {why}", s.etc);
                }
            }
            let flags = greeter_recipe_for(s, all_wants, gnome, blocked.is_some());
            let (face_line, keyring_line, ondemand) = flags;
            let greeter_wire = |c: &str| wire_greeter_impl(c, face_line, keyring_line, ondemand);
            let wanted = greeter_wanted(s, face || want_fp_keyring, blocked.is_some());
            let want = greeter_want(s, wanted, blocked.is_some(), &greeter_wire);
            if enable && blocked.is_some() && wanted && !want {
                println!(
                    "  {}: irlume's reseal lines cannot be placed here, so every irlume line \
                     comes out; a GNOME keyring token armed for an account is no longer \
                     delivered at this login screen. Retain its envelope; token disarm \
                     is unavailable",
                    s.etc
                );
            }
            let outcome = do_svc(s, &greeter_wire, want);
            let update = recipe::recipe_update(
                enable && want,
                outcome.as_ref(),
                // Unreadable is unknown, not unwired (`read_optional`).
                || {
                    read_optional(Path::new(s.etc))
                        .ok()
                        .map(|text| text.is_some_and(|text| grammar::content_has_module(&text)))
                },
                flags,
            );
            if let Some(entry) = update {
                recipes.push((service_name(s.etc), entry));
            }
        }
        for s in FP_GREETERS {
            let fp_wire = |c: &str| wire_fp_greeter(c, service_name(s.etc), want_fp_keyring);
            do_svc(s, &fp_wire, fp_greeter_want(all_wants));
        }
    }
    // A separate lock service (KDE `kde`) is a WARM screen unlock: the module
    // short-circuits (no `kr`), so the keyring (already open) isn't re-touched.
    if !enable || maintain_lock {
        let (lock_svc, lock_wire) = lock_surface();
        // #607: with Omarchy's dedicated face lane present, the stock password lane
        // yields: want=false means unwire, which also removes our line if an older
        // enable had put it there.
        let lock_lane_yielded = want_face_lock && stock_lane_yielded();
        do_svc(
            lock_svc,
            &lock_wire,
            want_face_lock && !stock_lane_yielded(),
        );
        if lock_lane_yielded {
            println!(
                "  omarchy: the dedicated face lane ({OMARCHY_FACE_LANE}) owns the lock screen;\n  \
                 leaving the stock password lane untouched; removing the dedicated lane restores it"
            );
        }
        // On disable, also unwire any other supported desktop lock service that
        // was wired before a desktop switch (e.g. KDE lock left wired after
        // installing cinnamon-screensaver).
        if !enable {
            for &(other_svc, other_wire) in ALL_LOCK_SURFACES {
                if other_svc.etc == lock_svc.etc {
                    continue;
                }
                if secondary_lock_needs_disable(other_svc) {
                    do_svc(other_svc, &other_wire, false);
                }
            }
        }
    }
    // The opt-in scopes the command line asked for that came to nothing. They
    // fail the run, but unlike an error they still let the marker be written:
    // every other surface was handled, and the marker records what is wired.
    let mut unmet: Vec<(&str, &str, PlannedChange)> = Vec::new();
    if sudo_in_scope(enable, with_sudo) {
        match wire_service_with(&SUDO, enable, &opts, &wire_verify_service) {
            Ok(msg) => {
                print_outcome(&msg, origin);
                if kept_unmet(origin, &msg) {
                    kept.push(SUDO.etc);
                }
                if requested_scope_unmet(origin, enable, with_sudo, msg.change) {
                    unmet.push(("--with-sudo", "sudo", msg.change));
                }
            }
            Err(e) => {
                eprintln!("  ✗ {e}");
                errs += 1;
            }
        }
    }
    if polkit_in_scope(enable, with_polkit) {
        match wire_service_with(&POLKIT, enable, &opts, &wire_polkit_service) {
            Ok(msg) => {
                print_outcome(&msg, origin);
                if kept_unmet(origin, &msg) {
                    kept.push(POLKIT.etc);
                }
                if requested_scope_unmet(origin, enable, with_polkit, msg.change) {
                    unmet.push(("--with-polkit", "polkit-1", msg.change));
                } else if enable && apply && !msg.unmet {
                    // A kept stack (an override or in-place refusal) was
                    // left as it is, so its prompts did not change.
                    println!(
                        "    polkit prompts (Bitwarden unlock, pkexec) now take your face.\n    \
                         Type yes for one face attempt, or use your password."
                    );
                }
            }
            Err(e) => {
                eprintln!("  ✗ {e}");
                errs += 1;
            }
        }
    }
    // SELinux (Fedora): the confined GDM/greeter needs the policy to reach the socket.
    if matches!(distro_family(), DistroFamily::Fedora) {
        match selinux(enable, apply) {
            Ok(msg) => println!("  {msg}"),
            Err(e) => {
                eprintln!("  ✗ {e}");
                errs += 1;
            }
        }
    }
    let recipe_error = if apply {
        // What LiteRT admission compares a shared stack with: the variant
        // each greeter was wired with, and none for one that was not.
        recipe::record_recipes(Path::new(recipe::LOGIN_RECIPES), &recipes).err()
    } else {
        None
    };
    let mut marker_error: Option<String> = None;
    if !apply {
        println!("[login] re-run with --apply (as root) to perform these changes.");
    } else if errs == 0 {
        // The marker follows PAM, even if recipe persistence fails. In
        // particular, a completed disable must stop automatic re-wiring.
        // Record the wiring intent so `irlume login reconcile` can re-apply it
        // after a distro update rewrites a greeter's PAM file out from under us
        // (authselect, pam-auth-update, or a package upgrade shipping a fresh
        // vendor copy). On disable we clear the marker so reconcile stays quiet.
        // Record what is WIRED, not what this invocation asked for. The scopes are
        // opt-in and independent: `login enable --with-polkit --apply` followed by
        // `login enable --with-sudo --apply` leaves polkit's stack wired (the
        // second run does not touch it, `polkit_in_scope` is false without the
        // flag) while the marker from that run said `with_polkit=false`. Reconcile
        // reads the marker, so the surface silently dropped out of the self-heal
        // and a later distro PAM rewrite would strip irlume from it for good.
        // Observed the same way `reconcile`'s adopt path already does it.
        if enable {
            let obs_sudo = sudo_wired();
            let obs_polkit = polkit_wired() == Some(true);
            let obs_lock = lock_wired();
            // #607: alongside the observed facts, record the yield intent when
            // this apply wanted face-on-lock and the dedicated Omarchy lane
            // suppressed it, so a later lane removal can reclaim. Everywhere
            // else the marker stays purely observational.
            if let Err(e) = write_wired_marker_checked(
                true,
                &WiredMarker {
                    login: maintain_login || login_greeters_wired(),
                    sudo: obs_sudo,
                    polkit: obs_polkit,
                    lock: obs_lock,
                    face_lock_intent: marker_face_lock_intent(want_face_lock),
                },
            ) {
                eprintln!(
                    "[login] ✗ could not write the self-heal marker {}: {e}\n\
                     [login] automatic re-wiring after a distro PAM update will not run.",
                    wired_marker_path().display()
                );
                marker_error = Some(e);
            }
        } else if let Err(e) = write_wired_marker_checked(false, &WiredMarker::default()) {
            eprintln!(
                "[login] ✗ could not remove the self-heal marker {}: {e}\n\
                 [login] automatic re-wiring may restore the PAM stacks you just disabled.",
                wired_marker_path().display()
            );
            marker_error = Some(e);
        }
        // Say it at the moment the user wired it, not only when they next run
        // `login status`: a wallet that still prompts after `enable --apply`
        // otherwise reads as irlume having failed.
        if enable {
            report_keyring_handoff();
        }
        if recipe_error.is_some() || marker_error.is_some() {
            eprintln!("[login] Password remains the fallback everywhere.");
        } else if unmet.is_empty() && kept.is_empty() {
            println!("[login] done. Password remains the fallback everywhere.");
        } else {
            let mut except: Vec<&str> = unmet.iter().map(|(flag, _, _)| *flag).collect();
            except.extend(kept.iter().copied());
            println!(
                "[login] done, except {}. Password remains the fallback everywhere.",
                except.join(" and ")
            );
        }
    }
    for (flag, service, change) in &unmet {
        eprintln!("{}", unmet_scope_line(flag, service, *change));
    }
    for etc in &kept {
        eprintln!("[login] {etc}: not updated (see the ⚠ line above)");
    }
    if let Some(error) = &recipe_error {
        eprintln!(
            "[login] {error}; PAM changes already applied were not rolled back. \
             LiteRT admission may refuse shared login stacks until the recipe record is fixed."
        );
    }
    if errs == 0
        && recipe_error.is_none()
        && marker_error.is_none()
        && unmet.is_empty()
        && kept.is_empty()
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Bounded wait for a starting `irlumed` during boot or package upgrades.
const DAEMON_START_WAIT_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

/// Bounded grace for consecutive transient socket timeouts before `irlumed`
/// enters its early accept loop under `irlumed.socket` activation (or during a
/// brief boot I/O spike), without making a wedged socket hang for the full
/// startup budget.
const DAEMON_START_TRANSIENT_TIMEOUT_BUDGET: std::time::Duration =
    std::time::Duration::from_secs(10);

const DAEMON_START_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

fn wait_for_daemon_start() {
    wait_for_daemon_start_with(
        DAEMON_START_WAIT_BUDGET,
        DAEMON_START_TRANSIENT_TIMEOUT_BUDGET,
        DAEMON_START_POLL_INTERVAL,
        std::time::Instant::now,
        std::thread::sleep,
        || irlume_common::client::request_poll(&irlume_common::Request::Ping),
    );
}

fn wait_for_daemon_start_with<FNow, FSleep, FPing>(
    starting_budget: std::time::Duration,
    transient_budget: std::time::Duration,
    poll_interval: std::time::Duration,
    mut now: FNow,
    mut sleep: FSleep,
    mut ping: FPing,
) where
    FNow: FnMut() -> std::time::Instant,
    FSleep: FnMut(std::time::Duration),
    FPing: FnMut() -> std::io::Result<irlume_common::Response>,
{
    let start = now();
    let mut transient_since: Option<std::time::Instant> = None;
    loop {
        let attempt_at = now();
        let reply = ping();
        let after = now();
        let starting_rem = starting_budget.saturating_sub(after.saturating_duration_since(start));
        let transient_timeout = matches!(
            &reply,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                )
        );
        if crate::commands::classify_reach(reply) == crate::commands::DaemonReach::Starting {
            transient_since = None;
            if starting_rem <= poll_interval {
                break;
            }
            sleep(poll_interval);
            continue;
        }
        if transient_timeout {
            let since = *transient_since.get_or_insert(attempt_at);
            let transient_rem =
                transient_budget.saturating_sub(after.saturating_duration_since(since));
            if starting_rem.min(transient_rem) <= poll_interval {
                break;
            }
            sleep(poll_interval);
            continue;
        }
        break;
    }
}

/// Whether this invocation touches the sudo stack. face-sudo is opt-in on
/// enable (--with-sudo), but disable must ALWAYS unwire it: "disable --apply
/// undoes everything" is a documented promise, and a stale sudo line would
/// point at a module the user may remove next. Kept as a named seam (not
/// inline in `act`) so the promise stays unit-testable.
fn sudo_in_scope(enable: bool, with_sudo: bool) -> bool {
    with_sudo || !enable
}

/// Same promise for the polkit stack: opt-in on enable (`--with-polkit`),
/// always unwired on disable.
fn polkit_in_scope(enable: bool, with_polkit: bool) -> bool {
    with_polkit || !enable
}

/// Wire (or unwire) one service, choosing override-materialize vs edit-in-place.
/// What wiring a service would do, decided before anything is written.
///
/// Named outcomes rather than a rendered sentence, so the human report, the
/// machine plan and the decision that actually writes all come from one pass.
/// The alternative is a second implementation of the same rules for machine
/// callers, and two copies of this logic disagreeing is how a PAM stack ends up
/// in a state nobody chose.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PlannedChange {
    /// Create an irlume-owned /etc override from the vendor copy, or rebuild
    /// one nobody edited (after a vendor change, or when irlume's lines change).
    MaterializeOverride,
    /// Write irlume lines into the admin's file, taking a backup first.
    Wire,
    /// Remove the irlume-owned override, restoring the vendor copy.
    RemoveOverride,
    /// Update irlume's lines in an override in place, keeping every other line:
    /// one with lines irlume did not write, or one whose vendor copy is gone.
    RewireOverride,
    /// Leave an override as it is: it has lines irlume did not write and its
    /// vendor copy moved on, or a write would change where one of its numeric
    /// jumps lands. Also a stack irlume edits in place whose inactive lines,
    /// which a disable left where a numeric jump counts them, irlume's lines
    /// do not fit. Writes nothing.
    KeepEditedOverride,
    /// Rename the backup back over the live file.
    RestoreBackup,
    /// Strip irlume lines in place, preserving edits made since wiring.
    StripInPlace,
    /// The file is already exactly as wiring would leave it.
    AlreadyCorrect,
    /// This service is not installed on this machine.
    NotInstalled,
    /// The file has no anchor line to wire against.
    NoAnchor,
    /// Not wired, and unwiring was asked for.
    NotWired,
}

impl PlannedChange {
    /// Whether applying this outcome would write to disk. The plan reports it
    /// so a consumer can say "3 files change" without interpreting outcome
    /// names it may not know.
    pub(crate) fn writes(self) -> bool {
        matches!(
            self,
            Self::MaterializeOverride
                | Self::Wire
                | Self::RemoveOverride
                | Self::RewireOverride
                | Self::RestoreBackup
                | Self::StripInPlace
        )
    }

    /// A stable identifier for machine output. Kebab-case, never derived from
    /// the human sentence.
    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::MaterializeOverride => "materialize-override",
            Self::Wire => "wire",
            Self::RemoveOverride => "remove-override",
            Self::RewireOverride => "rewire-override",
            Self::KeepEditedOverride => "keep-edited-override",
            Self::RestoreBackup => "restore-backup",
            Self::StripInPlace => "strip-in-place",
            Self::AlreadyCorrect => "already-correct",
            Self::NotInstalled => "not-installed",
            Self::NoAnchor => "no-anchor",
            Self::NotWired => "not-wired",
        }
    }
}

/// The decision plus the sentence the human report prints for it.
pub(crate) struct WireOutcome {
    pub(crate) change: PlannedChange,
    pub(crate) message: String,
    /// More for a person at the terminal: how a kept override differs from
    /// its vendor copy, and the command that rebuilds it. Never printed by
    /// reconcile, whose output goes to the journal.
    pub(crate) detail: Option<String>,
    /// irlume's lines in the file are not the ones this run wanted: updating
    /// them was refused (it would have moved a jump or one of irlume's lines
    /// past an administrator's line), so the file keeps its earlier ones.
    pub(crate) unmet: bool,
    /// `--adjust-jumps` would handle the file differently because of a
    /// numeric jump: an enable refused (`unmet`) only because the update
    /// would move that jump, or a run taking irlume's lines out that leaves
    /// inactive lines where the flag removes them, lowering a jump that
    /// counts them or moving a landing off one of them.
    pub(crate) adjustable: bool,
}

/// How a `wire_service` call may act.
#[derive(Default)]
struct WireOpts {
    /// Write, rather than only decide.
    apply: bool,
    /// `login enable --force`: rebuild an override with lines irlume did not
    /// write from the vendor copy, keeping the old file as `.pre-irlume`.
    force: bool,
    /// `login enable --adjust-jumps` or `login disable --adjust-jumps`: in an
    /// override, change the value of a numeric jump irlume's lines would
    /// move, so it lands where it did, rather than keep the file.
    adjust_jumps: bool,
    /// The person's run is a `login enable`, which also takes irlume's lines
    /// out of a surface its configuration no longer wants them in: a message
    /// then offers `enable`, the command they ran, not `disable`.
    enabling: bool,
    /// The vendor file's digest the machine plan was computed against. A
    /// different one at the moment of reading refuses the surface, so the
    /// vendor copy a plan showed is the one the write uses.
    expect_vendor: Option<String>,
    /// Suppress diagnostic stderr notes (used by background TUI read-only PAM
    /// previews so stderr writes never corrupt the raw alternate screen).
    silent: bool,
}

impl std::fmt::Display for WireOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Read-only, stderr-free probe of one service's wiring decision.
fn wire_service_probe(
    s: &Svc,
    enable: bool,
    wire: &dyn Fn(&str) -> (String, bool),
) -> Result<WireOutcome, String> {
    wire_service_with(
        s,
        enable,
        &WireOpts {
            apply: false,
            silent: true,
            ..WireOpts::default()
        },
        wire,
    )
    .map_err(String::from)
}

/// Decide, and with `apply` write, one service. Tests call this directly;
/// plan/prepare probes go through [`wire_service_probe`] and apply/human runs
/// go through [`wire_service_with`].
#[cfg(test)]
fn wire_service_paths(
    etc: &str,
    vendor: Option<&str>,
    enable: bool,
    apply: bool,
    wire: &dyn Fn(&str) -> (String, bool),
) -> Result<WireOutcome, String> {
    wire_service_with_ref(
        SvcRef { etc, vendor },
        enable,
        &WireOpts {
            apply,
            ..WireOpts::default()
        },
        wire,
    )
    .map_err(String::from)
}

#[cfg(test)]
fn wire_service(
    s: &Svc,
    enable: bool,
    apply: bool,
    wire: &dyn Fn(&str) -> (String, bool),
) -> Result<WireOutcome, String> {
    wire_service_paths(s.etc, s.vendor, enable, apply, wire)
}

/// The opt-in flag that names a surface on the command line, for hints.
fn scope_flag(etc: &str) -> &'static str {
    match service_name(etc) {
        "sudo" => " --with-sudo",
        "polkit-1" => " --with-polkit",
        _ => "",
    }
}

/// Whether libpam loads the stack file `name` a `substack` line names as one
/// stack, as far as irlume can tell: `reader` ([`stack_reader`], the reader
/// the recipe uses for the file) finds it where libpam finds it and reads it,
/// and irlume reads every line of it as libpam does ([`unreadable_line`]),
/// none of them continued. libpam adds a module that always fails after a
/// substack whose file it cannot open or load, one with a module path it
/// takes no name from among its lines, so a jump over such a line skips two
/// modules. Anything else irlume cannot read, a name with a `/` in it among
/// them, reads as not loaded, which only keeps `--adjust-jumps` from changing
/// a jump.
fn substack_loads(reader: &StackReader, name: &str) -> bool {
    reader(name)
        .is_some_and(|text| !has_line_continuation(&text) && unreadable_line(&text).is_none())
}

/// The override strategy: an irlume-created `/etc` copy of a vendor file, or
/// none yet. Every decision is [`overrides::decide`]'s; this reads its inputs
/// and carries out what it chose.
fn wire_override(
    s: SvcRef<'_>,
    vendor_path: &str,
    enable: bool,
    opts: &WireOpts,
    wire: &dyn Fn(&str) -> (String, bool),
) -> Result<WireOutcome, WriteError> {
    let etc = Path::new(s.etc);
    let current = read_optional(etc)?;
    if current.is_none() && !enable {
        let vendor_missing = matches!(
            std::fs::symlink_metadata(vendor_path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        );
        let (change, message) = if vendor_missing {
            (
                PlannedChange::NotInstalled,
                format!("· {}: not installed (skipped)", s.etc),
            )
        } else {
            (PlannedChange::NotWired, format!("· {}: not wired", s.etc))
        };
        return Ok(WireOutcome {
            change,
            message,
            detail: None,
            unmet: false,
            adjustable: false,
        });
    }
    // Read once via `read_pam_bytes_bounded`, and compare with the plan's
    // digest when there is one, so the bytes decided on are the bytes the plan
    // showed. An unreadable vendor file (including a directory or dangling
    // symlink) is an error, never "removed": treating it as gone would wire
    // the override as the service's only configuration.
    let vendor = match read_pam_bytes_bounded(Path::new(vendor_path)) {
        Ok(Some(bytes)) => {
            let digest = crate::logintx::sha256_hex(&bytes);
            if opts.expect_vendor.as_ref().is_some_and(|e| *e != digest) {
                return Err(drift_message_ref(s).into());
            }
            Some(String::from_utf8(bytes).map_err(|e| format!("read {vendor_path}: {e}"))?)
        }
        Ok(None) => {
            if opts
                .expect_vendor
                .as_ref()
                .is_some_and(|e| e != crate::logintx::ABSENT)
            {
                return Err(drift_message_ref(s).into());
            }
            None
        }
        Err(e) => return Err(format!("read {vendor_path}: {e}").into()),
    };
    // `--force` compares it, so there it must be readable. Otherwise it only
    // lets the hint for a kept file say to move a different one away first.
    let backup_path = format!("{}{BACKUP}", s.etc);
    let backup = if opts.force && enable {
        read_optional(Path::new(&backup_path))?
    } else if enable {
        read_optional(Path::new(&backup_path)).ok().flatten()
    } else {
        None
    };
    // The stacks an include or a substack names are read where libpam finds
    // them for this file, as the recipe reads them.
    let reader = stack_reader(s.etc);
    let decision = with_stack_reader(reader.clone(), || {
        overrides::decide(&overrides::Input {
            etc: s.etc,
            vendor_path,
            current: current.as_deref(),
            vendor: vendor.as_deref(),
            backup: backup.as_deref(),
            enable,
            force: opts.force,
            adjust_jumps: opts.adjust_jumps,
            command: if enable || opts.enabling {
                "enable"
            } else {
                "disable"
            },
            scope_flag: scope_flag(s.etc),
            wire,
            opens: &|name| substack_loads(&reader, name),
        })
    })?;
    if opts.apply {
        // The vendor copy as decided on above, and as it is now. A package can
        // replace or remove it at any moment without taking irlume's lock.
        let decided = vendor
            .as_deref()
            .map(|v| crate::logintx::sha256_hex(v.as_bytes()));
        let vendor_now = || vendor_digest_now(vendor_path);
        // Re-check vendor search precedence too: if `/usr/lib/pam.d/<svc>`
        // appears above `/usr/etc/pam.d/<svc>` mid-operation, the fallback copy
        // we read is no longer the active vendor file even if its own bytes
        // stayed unchanged.
        let vendor_path_still_active = || {
            s.vendor
                .is_none_or(|configured| resolve_vendor_path(configured) == vendor_path)
        };
        match &decision.write {
            overrides::Write::Nothing => {}
            overrides::Write::Replace(content) => {
                if decision.keep_copy {
                    // Checked before the copy, as the write below checks it, so
                    // a symlink or a file with a second hard link, which the
                    // write refuses to replace, gets no copy beside it.
                    inspect_target(etc)?;
                    keep_copy(etc)?;
                }
                // Checked against the bytes decided on, immediately before the
                // rename: an editor saving in place in between is not
                // overwritten. And made from the vendor copy decided on, so it
                // stays only while that copy is still the same once it is in
                // place: an override made from a vendor copy a package has
                // since replaced would shadow the new one, with modules the
                // package may have removed. The file then goes back as it was.
                let still = || -> Result<(), String> {
                    #[cfg(test)]
                    {
                        change_vendor_for_test(Path::new(vendor_path));
                        if let Some(configured) = s.vendor {
                            appear_primary_vendor_for_test(Path::new(configured));
                        }
                    }
                    if vendor_path_still_active() && vendor_now() == decided {
                        Ok(())
                    } else {
                        Err(format!(
                            "{vendor_path} changed while irlume was writing {}; the file was \
                             left as it was, run again to decide afresh",
                            s.etc
                        ))
                    }
                };
                if let Err(e) = write_atomic_checked_if(etc, content, current.as_deref(), &still) {
                    return header_write_refused(s.etc, decision.header_only, e);
                }
            }
            overrides::Write::Remove => {
                // Deleting the override hands the service back to the vendor
                // copy decided on above. A package can remove or change that
                // copy meanwhile without taking irlume's lock, and a service
                // with neither file falls through to `other`, which refuses
                // every login, passwords included. So the vendor copy is
                // checked again once the override is out of the way, and the
                // override goes back if it is no longer the same.
                let still = || -> Result<(), String> {
                    #[cfg(test)]
                    {
                        remove_vendor_for_test(Path::new(vendor_path));
                        if let Some(configured) = s.vendor {
                            appear_primary_vendor_for_test(Path::new(configured));
                        }
                    }
                    let now = vendor_now();
                    if vendor_path_still_active() && now.is_some() && now == decided {
                        Ok(())
                    } else {
                        Err(format!(
                            "{vendor_path} changed while irlume was removing {}; the override \
                             was kept, run again to decide afresh",
                            s.etc
                        ))
                    }
                };
                remove_checked_if(etc, current.as_deref().map(str::as_bytes), &still)?;
            }
        }
    }
    Ok(WireOutcome {
        change: decision.change,
        message: decision.message,
        detail: decision.detail,
        unmet: decision.unmet,
        adjustable: decision.adjustable,
    })
}

/// The digest of the vendor file at `vendor_path` now, `None` when it is absent
/// or not a bounded readable regular file (following symlinks, matching
/// [`wire_override`] and [`vendor_usable`]).
fn vendor_digest_now(vendor_path: &str) -> Option<String> {
    read_pam_bytes_bounded(Path::new(vendor_path))
        .ok()
        .flatten()
        .map(|bytes| crate::logintx::sha256_hex(&bytes))
}

/// A failed write. One that would only have added the tracking line to a
/// file an administrator made immutable or put on a read-only mount changes
/// nothing PAM reads, so it is reported and skipped, as reconcile's
/// maintenance step does; any other is an error.
fn header_write_refused(
    etc: &str,
    header_only: bool,
    error: WriteError,
) -> Result<WireOutcome, WriteError> {
    if !(header_only && write_refused_by_admin(&error.message)) {
        return Err(error);
    }
    Ok(WireOutcome {
        change: PlannedChange::AlreadyCorrect,
        message: format!(
            "⚠ {etc}: left as it is, since it cannot be written ({error}); its PAM lines are \
             already right"
        ),
        detail: None,
        unmet: false,
        adjustable: false,
    })
}

/// The refusal for a surface whose files moved after the plan was made.
fn drift_message(s: &Svc) -> String {
    drift_message_ref(s.as_ref())
}

fn drift_message_ref(s: SvcRef<'_>) -> String {
    match s.vendor {
        Some(_) => format!(
            "{} or its vendor copy changed between the plan and the write; not touched",
            s.etc
        ),
        None => format!(
            "{} changed between the plan and the write; not touched",
            s.etc
        ),
    }
}

/// Decide, and with `opts.apply` write, one service: the override strategy for
/// an irlume-created copy of a vendor file (or none yet), or the in-place one
/// for an administrator's `/etc` file.
fn wire_service_with(
    s: &Svc,
    enable: bool,
    opts: &WireOpts,
    wire: &dyn Fn(&str) -> (String, bool),
) -> Result<WireOutcome, WriteError> {
    wire_service_with_ref(s.as_ref(), enable, opts, wire)
}

fn wire_service_with_ref(
    s: SvcRef<'_>,
    enable: bool,
    opts: &WireOpts,
    wire: &dyn Fn(&str) -> (String, bool),
) -> Result<WireOutcome, WriteError> {
    // The stack a first auth `include` names is read where libpam finds it
    // for this file.
    let reader = stack_reader(s.etc);
    let wire = &|c: &str| {
        with_stack_reader(reader.clone(), || {
            let (content, changed) = wire(c);
            (
                scope_attempt_markers(&content, service_name(s.etc)),
                changed,
            )
        })
    };
    let apply = opts.apply;
    let out = |change: PlannedChange, message: String| {
        Ok(WireOutcome {
            change,
            message,
            detail: None,
            unmet: false,
            adjustable: false,
        })
    };
    let etc = Path::new(s.etc);
    // vendor-only service with no admin /etc copy → override strategy.
    let use_override = s.vendor.is_some() && (!etc.exists() || file_is_created_override(etc));
    if enable {
        // RECONCILE, don't skip-if-present: re-wire always rebuilds the desired
        // line set from the current stack with irlume's lines stripped, so a
        // method switch (which changes which lines are wanted) actually takes
        // effect instead of being a silent no-op when any pam_irlume line exists.
        if let (true, Some(configured_vendor)) = (use_override, s.vendor) {
            let vendor_path = resolve_vendor_path(configured_vendor);
            wire_override(s, &vendor_path, true, opts, wire)
        } else {
            match std::fs::symlink_metadata(etc) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return out(
                        PlannedChange::NotInstalled,
                        format!("· {}: not installed (skipped)", s.etc),
                    );
                }
                Err(e) => return Err(format!("stat {}: {e}", s.etc).into()),
                Ok(_) => {}
            }
            let current = read_optional(etc)?
                .ok_or_else(|| format!("read {}: dangling or vanished PAM stack", s.etc))?;
            // Rebuild from the CURRENT file with irlume's own lines stripped,
            // not from the backup.
            //
            // Taking the backup as origin discarded every change made to the
            // stack after irlume first wired it. A distro update that adds
            // `pam_faillock` lines is the ordinary case, and re-running
            // `login enable --apply` deleted them: a security control removed
            // with no mention, from a command whose stated job is to add a
            // line. The tail risk is worse than that, since a months-old backup
            // can name a module the system no longer ships, which is a stack
            // that denies every login.
            //
            // Stripping is a complete inverse: `unwire_lines` matches irlume's
            // module on the PAM directive and its landing lines on irlume's own
            // comment tags, so it removes what irlume added and nothing else.
            // The disable path already refuses to restore a backup that no
            // longer matches the stripped current file, for this same reason.
            let bak = PathBuf::from(format!("{}{BACKUP}", s.etc));
            let (base, _) = unwire_lines(&current);
            // Say so when the stack has moved since irlume wired it. Not a
            // failure: the rebuild above already keeps the change. The operator
            // should know their backup no longer describes the file.
            if let Ok(Some(bak_content)) = read_checked_backup(&bak) {
                if bak_content.trim() != base.trim() && !opts.silent {
                    eprintln!(
                        "[login] note: {} changed since irlume first wired it; keeping \
                         those changes and re-applying irlume's lines on top",
                        s.etc
                    );
                }
            }
            let (wired, changed) = wire(&base);
            if !changed {
                // #932: the recipe cannot land, and a file that still holds
                // lines an earlier release wired around an anchor that no
                // longer qualifies would keep wiring that no longer works
                // (a face match there skips the included stack's first line
                // only, the password still asked). They come out, as a
                // disable takes them out, which restores a matching backup
                // whatever else the file carries, before any refusal holds;
                // a file without irlume's lines has nothing to take out and
                // is judged as ever.
                if holds_irlume_line(&current) {
                    let matching_backup = match read_checked_backup(&bak)? {
                        Some(saved) => {
                            if current.contains('\r') {
                                without_irlume_lines(&current) == saved
                            } else {
                                base == saved
                            }
                        }
                        None => false,
                    };
                    if matching_backup || recipe_has_no_anchor(&base, wire) {
                        return with_stack_reader(reader.clone(), || {
                            unwire_no_anchor(s.etc, etc, &current, &base, apply)
                        });
                    }
                    if continued_with_irlume_lines(&current) {
                        return Ok(kept_continued(s.etc, true));
                    }
                    if let Some(line) = unreadable_line(&current) {
                        return Ok(kept_unreadable(s.etc, true, &line));
                    }
                }
                if let Some(line) = unreadable_line(&current) {
                    return Ok(kept_unreadable(s.etc, true, &line));
                }
                return out(
                    PlannedChange::NoAnchor,
                    format!("· {}: no anchor to wire (skipped)", s.etc),
                );
            }
            // The recipes refuse a continued line in the lines irlume did not
            // write, but a `\` added to one of irlume's own lines is gone once
            // they are taken out, so the whole file is checked, as for an
            // override. A line irlume does not read as PAM does leaves it
            // unable to tell where a jump lands or which chain a line is in.
            if continued_with_irlume_lines(&current) {
                return Ok(kept_continued(s.etc, true));
            }
            if let Some(line) = unreadable_line(&current) {
                return Ok(kept_unreadable(s.etc, true, &line));
            }
            let already = || {
                out(
                    PlannedChange::AlreadyCorrect,
                    format!("· {}: already correctly wired", s.etc),
                )
            };
            // A numeric jump that counts irlume's lines, or the inactive lines
            // a disable left in their places, keeps its landing only while
            // they stay in those places.
            let (wired, note) =
                match with_stack_reader(reader.clone(), || keep_places(s.etc, &current, &wired)) {
                    None => (wired, String::new()),
                    Some(KeptPlaces::Unchanged) => return already(),
                    Some(KeptPlaces::Filled(text)) => {
                        let unused = if text.contains(INERT_TAG) {
                            "; an inactive line still holds the place of each of irlume's lines \
                         this configuration does not use"
                        } else {
                            ""
                        };
                        (
                            text,
                            format!(
                                "; irlume's lines take the places inactive lines held, so every \
                             jump lands where it did{unused}"
                            ),
                        )
                    }
                    Some(KeptPlaces::Refused(message)) => {
                        return Ok(WireOutcome {
                            change: PlannedChange::KeepEditedOverride,
                            message,
                            detail: None,
                            unmet: true,
                            adjustable: false,
                        });
                    }
                };
            if wired == current {
                return already();
            }
            if apply {
                // Checked before the copy, as the write below checks it, so a
                // symlink or a file with a second hard link, which the write
                // refuses to replace, gets no copy beside it.
                inspect_target(etc)?;
                backup(etc)?;
                write_atomic_checked_if(etc, &wired, Some(&current), &|| Ok(()))?;
            }
            out(
                PlannedChange::Wire,
                format!("✓ {}: wired (backup {}{}){note}", s.etc, s.etc, BACKUP),
            )
        }
    } else {
        // disable / unwire
        if let (true, Some(configured_vendor)) = (use_override, s.vendor) {
            let vendor_path = resolve_vendor_path(configured_vendor);
            wire_override(s, &vendor_path, false, opts, wire)
        } else {
            let etc_present = match std::fs::symlink_metadata(etc) {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => return Err(format!("stat {}: {e}", s.etc).into()),
            };
            if etc_present {
                let current = read_optional(etc)?
                    .ok_or_else(|| format!("read {}: dangling or vanished PAM stack", s.etc))?;
                let bak = PathBuf::from(format!("{}{BACKUP}", s.etc));
                if let Some(bak_content) = read_checked_backup(&bak)? {
                    // Restore the backup ONLY when it equals the current file minus
                    // our lines, i.e. nothing else changed since we wired. If an
                    // admin (or another package) edited the file after wiring,
                    // restoring the stale snapshot would silently revert their
                    // change (e.g. a faillock line added to sudo): strip in place
                    // instead and keep the backup for inspection.
                    let (stripped, _) = unwire_lines(&current);
                    // `unwire_lines` ends every line in LF. A carriage return is
                    // part of a line to PAM, so with one in the file only the
                    // same bytes count: putting back an LF backup of a file since
                    // saved with CRLF endings would change which lines PAM runs.
                    let same = if current.contains('\r') {
                        without_irlume_lines(&current) == bak_content
                    } else {
                        stripped == bak_content
                    };
                    if same {
                        if apply {
                            restore_checked_backup(&bak, etc, &current, &bak_content)?;
                        }
                        out(
                            PlannedChange::RestoreBackup,
                            format!("✓ {}: restored from backup", s.etc),
                        )
                    } else if continued_with_irlume_lines(&current) {
                        // Stripping takes out single physical lines, which a line
                        // that ends in `\` makes unsafe. Restoring the backup above
                        // puts back the whole file irlume first read, as deleting
                        // an override nobody edited does.
                        Ok(kept_continued(s.etc, false))
                    } else if let Some(line) = unreadable_line(&current) {
                        // Likewise a line PAM reads differently from irlume.
                        if holds_irlume_line(&current) {
                            let note = format!(
                                " (file changed since wiring; backup kept at {}{})",
                                s.etc, BACKUP
                            );
                            disable_unread(s.etc, &current, &line, apply, &note)
                        } else {
                            out(PlannedChange::NotWired, format!("· {}: not wired", s.etc))
                        }
                    } else {
                        let (body, change, message) = with_stack_reader(reader.clone(), || {
                            strip_in_place(s.etc, &current, false)
                        });
                        if let (true, Some(body)) = (apply, &body) {
                            write_atomic_checked_if(etc, body, Some(&current), &|| Ok(()))?;
                        }
                        out(
                            change,
                            format!(
                                "{message} (file changed since wiring; backup kept at {}{})",
                                s.etc, BACKUP
                            ),
                        )
                    }
                } else if holds_irlume_line(&current) {
                    // The module, or only inactive lines a disable left holding
                    // irlume's places: either way there are lines of irlume's to
                    // take out once no jump counts them, unless a line ends in `\`.
                    if continued_with_irlume_lines(&current) {
                        return Ok(kept_continued(s.etc, false));
                    }
                    if let Some(line) = unreadable_line(&current) {
                        return disable_unread(s.etc, &current, &line, apply, "");
                    }
                    let (body, change, message) = with_stack_reader(reader.clone(), || {
                        strip_in_place(s.etc, &current, false)
                    });
                    if let (true, Some(body)) = (apply, &body) {
                        write_atomic_checked_if(etc, body, Some(&current), &|| Ok(()))?;
                    }
                    out(change, message)
                } else {
                    out(PlannedChange::NotWired, format!("· {}: not wired", s.etc))
                }
            } else {
                out(
                    PlannedChange::NotInstalled,
                    format!("· {}: not installed (skipped)", s.etc),
                )
            }
        }
    }
}

/// A stack irlume edits in place, kept as it is because it holds irlume's
/// lines and a line that ends in `\` ([`continued_with_irlume_lines`]): the
/// outcome and line an override in the same state gets, so `login enable`
/// and `login disable` exit 1 and a machine apply fails the surface.
fn kept_continued(etc: &str, enable: bool) -> WireOutcome {
    WireOutcome {
        change: PlannedChange::KeepEditedOverride,
        message: overrides::continued_message(etc, enable, None),
        detail: None,
        unmet: true,
        adjustable: false,
    }
}

/// A stack irlume edits in place, kept as it is because PAM reads one of its
/// lines differently from irlume ([`unreadable_line`]): the outcome and line
/// an override in the same state gets, so `login enable` and `login disable`
/// exit 1 and a machine apply fails the surface.
fn kept_unreadable(etc: &str, enable: bool, line: &UnreadLine<'_>) -> WireOutcome {
    WireOutcome {
        change: PlannedChange::KeepEditedOverride,
        message: overrides::unreadable_message(etc, enable, None, line),
        detail: None,
        unmet: true,
        adjustable: false,
    }
}

/// A disable of a stack irlume edits in place that holds irlume's lines and
/// a line irlume does not read as PAM does ([`unreadable_line`]). When no
/// numeric jump could count irlume's lines
/// ([`jump_could_count_irlume_lines`], the stacks an include names read
/// where libpam finds them for this file), they come out and every other byte
/// stays as it is ([`without_irlume_lines`]), so PAM reads each other line
/// as before. Otherwise the file is kept as it is ([`kept_unreadable`]).
/// `note` ends the line that reports a write.
fn disable_unread(
    etc: &str,
    current: &str,
    line: &UnreadLine<'_>,
    apply: bool,
    note: &str,
) -> Result<WireOutcome, WriteError> {
    if with_stack_reader(stack_reader(etc), || jump_could_count_irlume_lines(current)) {
        return Ok(kept_unreadable(etc, false, line));
    }
    if apply {
        write_atomic_checked_if(
            Path::new(etc),
            &without_irlume_lines(current),
            Some(current),
            &|| Ok(()),
        )?;
    }
    Ok(WireOutcome {
        change: PlannedChange::StripInPlace,
        message: format!(
            "✓ {etc}: removed irlume's lines and kept every other byte as it is, since {}{note}",
            overrides::unread_sentence(line, None)
        ),
        detail: None,
        unmet: false,
        adjustable: false,
    })
}

/// An enable or reconcile that finds no anchor in a file that holds lines an
/// earlier release wired ([`wire_service_with`]): they come out, as a
/// disable takes them out, in the disable's order. A backup that is the
/// current file without irlume's lines is restored and consumed first,
/// whatever else the file carries, as a disable restores it. An unreadable
/// or continued line permits byte-exact removal only when no jump counts the
/// removed lines and no continuation touches them; otherwise the file stays.
/// Readable files use the disable's in-place jump checks
/// ([`strip_in_place`]). Both facts are reported: no anchor, and what came
/// out. When the lines cannot come out because a jump another line carries
/// counts them, and inactive lines already hold their places, nothing is
/// written and the outcome is the no-anchor skip naming why they stay.
fn unwire_no_anchor(
    etc: &str,
    path: &Path,
    current: &str,
    stripped: &str,
    apply: bool,
) -> Result<WireOutcome, WriteError> {
    let bak = PathBuf::from(format!("{etc}{BACKUP}"));
    if let Some(bak_content) = read_checked_backup(&bak)? {
        // The same comparison a disable makes, for the same reason: a
        // carriage return is part of a line to PAM, so with one in the file
        // only the same bytes count.
        let same = if current.contains('\r') {
            without_irlume_lines(current) == bak_content
        } else {
            stripped == bak_content
        };
        if same {
            if apply {
                restore_checked_backup(&bak, path, current, &bak_content)?;
            }
            return Ok(WireOutcome {
                change: PlannedChange::RestoreBackup,
                message: format!(
                    "✓ {etc}: no anchor to wire, so the lines an earlier release wired came \
                     out (restored from backup)"
                ),
                detail: None,
                unmet: false,
                adjustable: false,
            });
        }
    }
    // A line that ends in `\` joins lines PAM runs as one, and one irlume
    // does not read as PAM does hides where a jump lands: taking single
    // lines out of such a file can change another rule, so the file is kept
    // as it is, as the disable keeps it.
    if continued_with_irlume_lines(current) && !removal_preserves_continuations(current) {
        return Ok(kept_continued(etc, true));
    }
    if let Some(line) = unreadable_line(current) {
        return disable_unread(etc, current, &line, apply, "; no anchor to wire");
    }
    if has_line_continuation(current) {
        if with_stack_reader(stack_reader(etc), || jump_could_count_irlume_lines(current)) {
            return Ok(kept_continued(etc, true));
        }
        if apply {
            write_atomic_checked_if(path, &without_irlume_lines(current), Some(current), &|| {
                Ok(())
            })?;
        }
        return Ok(WireOutcome {
            change: PlannedChange::StripInPlace,
            message: format!(
                "✓ {etc}: no anchor to wire, so irlume's lines came out; every other byte was kept"
            ),
            detail: None,
            unmet: false,
            adjustable: false,
        });
    }
    let (body, change, message) = strip_in_place(etc, current, true);
    let change = match body {
        Some(body) => {
            if apply {
                write_atomic_checked_if(path, &body, Some(current), &|| Ok(()))?;
            }
            change
        }
        None => PlannedChange::NoAnchor,
    };
    Ok(WireOutcome {
        change,
        message,
        detail: None,
        unmet: false,
        adjustable: false,
    })
}

/// Reads the stacks an include in the file at `path` names where libpam
/// finds them for that file: under the root the file sits in, in `etc/pam.d`,
/// `usr/lib/pam.d`, and `usr/etc/pam.d` (openSUSE hermetic-`/usr` fallback),
/// the directories irlume reads a service from; for a file anywhere else, in
/// the directory it is in. A name with a `/` in it, and a stack that is there
/// but cannot be read, read as none.
fn stack_reader(path: &str) -> StackReader {
    let dir = Path::new(path).parent().unwrap_or_else(|| Path::new("/"));
    let root = if dir.ends_with("usr/lib/pam.d") || dir.ends_with("usr/etc/pam.d") {
        dir.ancestors().nth(3)
    } else if dir.ends_with("etc/pam.d") {
        dir.ancestors().nth(2)
    } else {
        None
    };
    let dirs = match root {
        Some(root) => vec![
            root.join("etc/pam.d"),
            root.join("usr/lib/pam.d"),
            root.join("usr/etc/pam.d"),
        ],
        None => vec![dir.to_path_buf()],
    };
    std::rc::Rc::new(move |name: &str| {
        if name.is_empty() || name.contains('/') {
            return None;
        }
        for dir in &dirs {
            match files::read_pam_bytes_follow_bounded(&dir.join(name)) {
                Ok(Some(bytes)) => return String::from_utf8(bytes).ok(),
                Ok(None) => {}
                Err(_) => return None,
            }
        }
        None
    })
}

// ---- pure PAM-text mechanics (unit-tested) -----------------------------------

/// Whether a stack irlume edits in place is left as it is: it holds lines of
/// irlume's and a line that ends in `\`. PAM joins such a line with the next
/// one into one rule, so taking out or rewriting one physical line can change
/// another rule: remove irlume's line after a continued one and that rule
/// takes in the next line instead, the password line included. A stack
/// without irlume's lines has nothing to take out and is judged as ever.
fn continued_with_irlume_lines(current: &str) -> bool {
    has_line_continuation(current) && holds_irlume_line(current)
}

/// irlume's lines taken out of a stack irlume edits in place, for a disable
/// (`no_anchor` false) and for an enable that found no anchor in a file
/// holding them ([`unwire_no_anchor`], `no_anchor` true): removed, unless
/// that moves a numeric jump another line carries (an administrator who
/// wrote one counted irlume's lines as they stand). Then, as for an
/// override, each of irlume's rules becomes an inactive pam_permit.so line
/// in its place, so every jump lands where it does now. The text to write
/// (`None` when the file stays as it is), the change, and the line that
/// reports it; `no_anchor` words the report as the reason the lines come
/// out. A later disable takes the inactive lines out once no jump counts
/// them.
fn strip_in_place(
    etc: &str,
    current: &str,
    no_anchor: bool,
) -> (Option<String>, PlannedChange, String) {
    let (stripped, _) = unwire_lines(current);
    let shifts = overrides::jump_shifts(current, &stripped);
    if shifts.is_empty() {
        return (
            Some(stripped),
            PlannedChange::StripInPlace,
            if no_anchor {
                format!(
                    "✓ {etc}: no anchor to wire, so the lines an earlier release wired came out"
                )
            } else {
                format!("✓ {etc}: stripped irlume lines")
            },
        );
    }
    let why = overrides::shift_reason(&shifts, &[overrides::Names::whole(current)]).replacen(
        "would then land on",
        "would land on",
        1,
    );
    let inert = overrides::neutralize(current);
    if inert == overrides::normalize(current) {
        return (
            None,
            PlannedChange::NotWired,
            if no_anchor {
                format!(
                    "· {etc}: no anchor to wire; inactive lines hold the places of irlume's \
                     earlier lines, because without them {why}"
                )
            } else {
                format!(
                    "· {etc}: not wired; inactive lines hold the places of irlume's lines, \
                     because without them {why}"
                )
            },
        );
    }
    (
        Some(inert),
        PlannedChange::StripInPlace,
        if no_anchor {
            format!(
                "✓ {etc}: no anchor to wire, so the lines an earlier release wired turned into \
                 inactive pam_permit.so lines; removing them would change a jump: without them \
                 {why}"
            )
        } else {
            format!(
                "✓ {etc}: turned irlume's lines into inactive pam_permit.so lines; removing them \
                 would change a jump: without them {why}"
            )
        },
    )
}

/// What an enable does with a stack irlume edits in place when the stack the
/// recipe makes would move a numeric jump another line carries (see
/// [`keep_places`]).
#[derive(Debug, PartialEq, Eq)]
enum KeptPlaces {
    /// irlume's lines are already the recipe's, in the places the jump
    /// counts: nothing to write.
    Unchanged,
    /// The stack to write: irlume's lines in the places the inactive lines
    /// held.
    Filled(String),
    /// Nothing is written: irlume's lines do not fit those places. The line
    /// that says why.
    Refused(String),
}

/// irlume's lines for an enable of a stack irlume edits in place. `wired` is
/// what the recipe makes of the stack without irlume's lines. `None` when the
/// caller writes `wired`: its new lines do not move a readable included
/// stack's jump, or the stack holds no inactive line (see [`strip_in_place`])
/// and its irlume lines are not already the recipe's.
///
/// Otherwise a jump another line carries counts irlume's lines or the
/// inactive lines a disable left in their places, and writing `wired` would
/// move it. Each of irlume's lines, an inactive line included, then takes the
/// line `wired` has for the same job in its own place, so every jump lands
/// where it does now ([`overrides::refill`]). When irlume's lines do not fit
/// the places the inactive lines hold, nothing is written: a jump is never
/// moved to make room.
fn keep_places(etc: &str, current: &str, wired: &str) -> Option<KeptPlaces> {
    if !holds_irlume_line(current) {
        let shifts = overrides::included_jumps_moved_by_irlume(current, wired);
        return (!shifts.is_empty()).then(|| {
            KeptPlaces::Refused(format!(
                "⚠ {etc}: not wired, left as it is: wiring would move a jump: {}; a jump in an \
                 included stack cannot be adjusted from this file",
                overrides::shift_reason(&shifts, &[overrides::Names::whole(current)])
            ))
        });
    }
    let shifts = overrides::jump_shifts(current, wired);
    if shifts.is_empty() {
        return None;
    }
    let holds_places = current
        .lines()
        .any(|l| is_irlume_line(l) && l.contains(INERT_TAG));
    match overrides::refill(current, wired) {
        // Byte for byte, so a file whose comments end in a carriage return
        // is still rewritten. One with a carriage return PAM reads never
        // gets here: `unreadable_line` refuses it first.
        Some(filled) if filled == current => Some(KeptPlaces::Unchanged),
        Some(filled) if holds_places => Some(KeptPlaces::Filled(filled)),
        None if holds_places => {
            let state = if content_has_module(current) {
                "left as it is"
            } else {
                "not wired, left as it is"
            };
            Some(KeptPlaces::Refused(format!(
                "⚠ {etc}: {state}: irlume's lines do not fit the places its inactive lines \
                 hold, and wiring them without those places would move a jump: {}; adjust that \
                 line",
                overrides::shift_reason(&shifts, &[overrides::Names::whole(current)])
            )))
        }
        _ => None,
    }
}

/// Host-aware SELinux module status for human `login status` reporting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SelinuxModuleState {
    NotPresent,
    Loaded,
    NotLoaded,
    NeedsRoot,
    Unknown,
}

pub(super) fn selinux_module_state() -> SelinuxModuleState {
    selinux_module_state_for(
        crate::commands::selinux_present(),
        effective_uid() == 0,
        selinux_loaded(),
    )
}

fn selinux_module_state_for(
    selinux_present: bool,
    is_root: bool,
    loaded: Option<bool>,
) -> SelinuxModuleState {
    if !selinux_present {
        return SelinuxModuleState::NotPresent;
    }
    match loaded {
        Some(true) => SelinuxModuleState::Loaded,
        Some(false) => SelinuxModuleState::NotLoaded,
        None if !is_root => SelinuxModuleState::NeedsRoot,
        None => SelinuxModuleState::Unknown,
    }
}

/// `Some(true/false)` when semodule could be queried (root), `None` otherwise.
fn selinux_loaded() -> Option<bool> {
    let out = Command::new(SystemCommand::Semodule.path()?)
        .arg("-l")
        .output()
        .ok()?;
    if !out.status.success() {
        return None; // needs root to read the policy store
    }
    Some(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|l| l.split_whitespace().next() == Some("irlume")),
    )
}
/// Candidate paths searched by `selinux_pp` when `IRLUME_SELINUX_PP` is unset
/// or points at a missing file. Release builds search only installed system
/// locations so packaged binaries never embed the builder's absolute source
/// path; debug builds keep the compile-time source-tree fallback instead of a
/// CWD-relative path.
fn selinux_pp_candidates() -> &'static [&'static str] {
    &[
        // Where the irlume-selinux rpm actually installs it (the standard
        // SELinux packages dir). Missing here meant a Copr install could
        // never re-load the module after `login disable` removed it; the
        // rpm's own %post load at install time had masked the gap.
        "/usr/share/selinux/packages/irlume.pp",
        "/usr/share/irlume/selinux/irlume.pp",
        "/usr/lib/irlume/selinux/irlume.pp",
        // Debug builds only: kept out of release builds so packaged binaries
        // never embed the builder's absolute path (#1509). Never use a bare
        // relative path ("packaging/selinux/irlume.pp").
        #[cfg(debug_assertions)]
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/selinux/irlume.pp"
        ),
    ]
}

/// Locate the compiled SELinux policy module. Packaged installs ship it under
/// /usr/share/selinux/packages or /usr/share/irlume/selinux; an env override
/// and (in debug builds) the in-repo build dir cover dev/source builds.
fn selinux_pp() -> Option<String> {
    if let Some(p) = std::env::var_os("IRLUME_SELINUX_PP") {
        let p = p.to_string_lossy().into_owned();
        if Path::new(&p).exists() {
            return Some(p);
        }
    }
    for p in selinux_pp_candidates() {
        if Path::new(p).exists() {
            return Some((*p).to_string());
        }
    }
    None
}

/// Settle `/run/irlume.sock`'s label after the policy module changes.
///
/// The already-bound socket keeps its pre-policy label; the greeter stays
/// blocked until the daemon rebinds. Restart it now so face login works at
/// the very next lock/login, not the next reboot. The restart alone is not
/// enough under socket activation, where systemd owns the socket file and a
/// service restart never recreates it, so the boot-time label survives;
/// `restorecon` (backed by the irlume.fc entry) settles the label in that
/// case and whenever the bind raced the policy commit. This lived only on
/// the `login enable` path while the TUI Repair fix and `selinux load` each
/// carried half of it, and the halves reported done for a relabel that had
/// not happened; one function so the sequence cannot drift apart again.
pub(crate) fn relabel_daemon_socket() -> Result<(), String> {
    // Statuses are CHECKED, not discarded: this function exists because two
    // surfaces reported a relabel they had not performed, and swallowing a
    // missing restorecon or a failed restart would be the same false success
    // one level down.
    let run = |what: &str, cmd: &mut Command| match cmd.status() {
        Ok(st) if st.success() => Ok(()),
        Ok(st) => Err(format!("{what} exited {st}")),
        Err(e) => Err(format!("could not run {what}: {e}")),
    };
    let systemctl = SystemCommand::Systemctl
        .path()
        .ok_or_else(|| "could not run systemctl: trusted executable not found".to_string())?;
    let restorecon = SystemCommand::Restorecon
        .path()
        .ok_or_else(|| "could not run restorecon: trusted executable not found".to_string())?;
    run(
        "systemctl try-restart irlumed.service",
        Command::new(systemctl).args(["try-restart", "irlumed.service"]),
    )?;
    run(
        "restorecon /run/irlume.sock",
        Command::new(restorecon).arg("/run/irlume.sock"),
    )
}

fn selinux(enable: bool, apply: bool) -> Result<String, String> {
    if enable {
        if selinux_loaded() == Some(true) {
            return Ok("· SELinux module already loaded".into());
        }
        let Some(pp) = selinux_pp() else {
            return Ok(
                "· SELinux: irlume.pp not found (install the selinux subpackage); skipped".into(),
            );
        };
        if apply {
            let ok = SystemCommand::Semodule.path().is_some_and(|semodule| {
                Command::new(semodule)
                    .args(["-i", pp.as_str()])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            });
            if !ok {
                return Err("semodule -i irlume.pp failed".into());
            }
            relabel_daemon_socket().map_err(|e| {
                format!("SELinux module loaded, but the socket relabel FAILED: {e}")
            })?;
            Ok("✓ SELinux module loaded (daemon restarted to relabel its socket)".into())
        } else {
            Ok("→ would load the SELinux module (greeter→daemon socket)".into())
        }
    } else {
        if selinux_loaded() == Some(false) {
            return Ok("· SELinux module not loaded".into());
        }
        if apply {
            // Checked, like the install side a few lines above. Discarding the
            // status and printing the tick regardless told the operator the
            // module was gone whenever `semodule -r` failed (policy busy, an
            // selinux-policy version that refuses, no semodule at all), and the
            // next `login status` would then disagree with the line they had
            // just been shown.
            let Some(semodule) = SystemCommand::Semodule.path() else {
                return Err(
                    "could not run semodule (trusted executable not found); the module is still loaded"
                        .into(),
                );
            };
            match Command::new(semodule).args(["-r", "irlume"]).status() {
                Ok(st) if st.success() => Ok("✓ SELinux module removed".into()),
                Ok(st) => Err(format!(
                    "semodule -r irlume failed ({st}); the module is still loaded"
                )),
                Err(e) => Err(format!(
                    "could not run semodule ({e}); the module is still loaded"
                )),
            }
        } else {
            Ok("→ would remove the SELinux module (if loaded)".into())
        }
    }
}

pub(crate) use crate::daemon_client::effective_uid;

#[cfg(test)]
#[path = "pamwire/pamwire_tests.rs"]
mod tests;
