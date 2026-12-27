// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Per-distro abstraction. A minimal port of linhello's platform layer: just
//! the distro-family detection that the fingerprint (and, later, login) wiring
//! needs to pick the right mechanism (authselect vs pam-auth-update vs direct).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// System tools invoked from code that can run with elevated privilege.
///
/// Resolution deliberately ignores `PATH`: PAM and CLI apply/reconcile callers
/// may be uid 0 while retaining an invoking process's environment. The fixed
/// prefixes are an administrator-owned trust boundary, not inode attestation;
/// symlinks remain valid for usr-merge and Nix system profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemCommand {
    Loginctl,
    GnomeShell,
    Semodule,
    Systemctl,
    Restorecon,
    /// The typed D-Bus client a backend transaction reads the loaded units
    /// with.
    Busctl,
    /// The package database's own tool, asked for its architecture.
    Dpkg,
    /// pacman's configuration reader, asked for the architecture and the
    /// database directory pacman uses.
    PacmanConf,
    /// dpkg's database query tool, asked who owns a file and for that
    /// package's `md5sums` record.
    DpkgQuery,
    /// Fedora/RHEL PAM profile manager.
    Authselect,
    /// Debian/Ubuntu PAM profile manager.
    PamAuthUpdate,
    /// AppArmor status query tool.
    ApparmorStatus,
    /// AppArmor policy loader/remover.
    ApparmorParser,
    /// Fedora/RHEL package manager.
    Dnf,
    /// Debian/Ubuntu interactive package manager.
    Apt,
    /// Debian/Ubuntu scriptable package manager.
    AptGet,
    /// Ubuntu PPA management helper.
    AddAptRepository,
    /// Arch package manager.
    Pacman,
    /// RPM database query tool.
    Rpm,
    /// Debian/Ubuntu APT cache query tool.
    AptCache,
    /// `pam_faillock` tally query/reset tool.
    Faillock,
    /// NSS database query tool (`getent passwd`).
    Getent,
    /// Polkit registered-action query tool.
    Pkaction,
    /// Systemd journal reader.
    Journalctl,
    /// Systemd TPM2 pcrlock policy manager.
    SystemdPcrlock,
    /// Process signaling helper used as fprintd restart fallback.
    Pkill,
    /// Privilege elevation wrapper.
    Sudo,
    /// HTTP client used by update/PPA release checks.
    Curl,
    /// Gzip decompressor used by PPA index checks.
    Gzip,
    /// Directory listing tool used to inspect SELinux labels (`ls -Z`).
    Ls,
}

impl SystemCommand {
    const ALL: [Self; 30] = [
        Self::Loginctl,
        Self::GnomeShell,
        Self::Semodule,
        Self::Systemctl,
        Self::Restorecon,
        Self::Busctl,
        Self::Dpkg,
        Self::PacmanConf,
        Self::DpkgQuery,
        Self::Authselect,
        Self::PamAuthUpdate,
        Self::ApparmorStatus,
        Self::ApparmorParser,
        Self::Dnf,
        Self::Apt,
        Self::AptGet,
        Self::AddAptRepository,
        Self::Pacman,
        Self::Rpm,
        Self::AptCache,
        Self::Faillock,
        Self::Getent,
        Self::Pkaction,
        Self::Journalctl,
        Self::SystemdPcrlock,
        Self::Pkill,
        Self::Sudo,
        Self::Curl,
        Self::Gzip,
        Self::Ls,
    ];

    /// The tool's file name, as a refusal names it.
    #[must_use]
    pub const fn basename(self) -> &'static str {
        match self {
            Self::Loginctl => "loginctl",
            Self::GnomeShell => "gnome-shell",
            Self::Semodule => "semodule",
            Self::Systemctl => "systemctl",
            Self::Restorecon => "restorecon",
            Self::Busctl => "busctl",
            Self::Dpkg => "dpkg",
            Self::PacmanConf => "pacman-conf",
            Self::DpkgQuery => "dpkg-query",
            Self::Authselect => "authselect",
            Self::PamAuthUpdate => "pam-auth-update",
            Self::ApparmorStatus => "apparmor_status",
            Self::ApparmorParser => "apparmor_parser",
            Self::Dnf => "dnf",
            Self::Apt => "apt",
            Self::AptGet => "apt-get",
            Self::AddAptRepository => "add-apt-repository",
            Self::Pacman => "pacman",
            Self::Rpm => "rpm",
            Self::AptCache => "apt-cache",
            Self::Faillock => "faillock",
            Self::Getent => "getent",
            Self::Pkaction => "pkaction",
            Self::Journalctl => "journalctl",
            Self::SystemdPcrlock => "systemd-pcrlock",
            Self::Pkill => "pkill",
            Self::Sudo => "sudo",
            Self::Curl => "curl",
            Self::Gzip => "gzip",
            Self::Ls => "ls",
        }
    }

    /// Locate this tool under a fixed system prefix, never through `PATH`.
    #[must_use]
    pub fn path(self) -> Option<PathBuf> {
        self.path_in(Path::new("/"))
    }

    /// Build a [`std::process::Command`] targeting this tool at its fixed
    /// system prefix, never through `PATH`.
    ///
    /// # Errors
    ///
    /// Returns [`std::io::ErrorKind::NotFound`] when the tool is absent from
    /// every fixed system prefix.
    pub fn command(self) -> std::io::Result<std::process::Command> {
        let path = self.path().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("trusted {} executable not found", self.basename()),
            )
        })?;
        Ok(std::process::Command::new(path))
    }

    fn path_in(self, root: &Path) -> Option<PathBuf> {
        system_command_path_in(root, self.basename())
    }
}

fn system_command_path_in(root: &Path, basename: &str) -> Option<PathBuf> {
    let command = SystemCommand::ALL
        .iter()
        .copied()
        .find(|command| command.basename() == basename)?;
    // On NixOS, `/run/current-system/sw/bin/sudo` is non-setuid; the setuid
    // wrapper lives at `/run/wrappers/bin/sudo` and must take precedence.
    const NIXOS_WRAPPER_PREFIXES: [&str; 1] = ["run/wrappers/bin"];
    const STANDARD_PREFIXES: [&str; 7] = [
        "usr/bin",
        "usr/sbin",
        "bin",
        "sbin",
        "usr/local/bin",
        "usr/local/sbin",
        "run/current-system/sw/bin",
    ];
    const SYSTEMD_LIB_PREFIXES: [&str; 3] = [
        "usr/lib/systemd",
        "lib/systemd",
        "run/current-system/sw/lib/systemd",
    ];
    let leading: &[&str] = match command {
        SystemCommand::Sudo => &NIXOS_WRAPPER_PREFIXES,
        _ => &[],
    };
    let trailing: &[&str] = match command {
        SystemCommand::SystemdPcrlock => &SYSTEMD_LIB_PREFIXES,
        _ => &[],
    };
    leading
        .iter()
        .chain(STANDARD_PREFIXES.iter())
        .chain(trailing.iter())
        .find_map(|prefix| {
            let path = root.join(prefix).join(basename);
            let metadata = std::fs::metadata(&path).ok()?;
            (metadata.is_file() && metadata.permissions().mode() & 0o111 != 0).then_some(path)
        })
}

/// Distro family, for choosing the PAM-wiring mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistroFamily {
    /// Debian/Ubuntu/Mint: `pam-auth-update` + `/usr/share/pam-configs`.
    Debian,
    /// Fedora/RHEL/derivatives: `authselect` custom profiles.
    Fedora,
    /// Arch/Manjaro/EndeavourOS: edit `/etc/pam.d` services directly.
    Arch,
    /// Anything else: direct `/etc/pam.d` edits, best-effort.
    Other,
}

impl DistroFamily {
    pub fn as_str(&self) -> &'static str {
        match self {
            DistroFamily::Debian => "Debian-family",
            DistroFamily::Fedora => "Fedora-family",
            DistroFamily::Arch => "Arch-family",
            DistroFamily::Other => "other/unknown",
        }
    }
}

/// Detect the distro family from `/etc/os-release` (`ID` + `ID_LIKE`).
pub fn distro_family() -> DistroFamily {
    let os = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    distro_family_from(&os)
}

/// Whether this machine runs Omarchy (the Arch-based distro from the omarchy
/// package). Omarchy is `DistroFamily::Arch` for every general purpose, but
/// it owns opinionated PAM layouts of its own (a fingerprint lock lane,
/// clamshell-gated pam_fprintd in sudo and polkit), so features that touch
/// PAM branch on this probe rather than on the family. Keyed on
/// `/usr/share/omarchy`, which the omarchy package always installs and
/// nothing else does; a directory probe, not a database read, so it works
/// in fixture trees and chroots alike.
#[must_use]
pub fn omarchy_present() -> bool {
    omarchy_present_in(std::path::Path::new("/"))
}

/// [`omarchy_present`] against a root, so a fixture tree can decide it.
#[must_use]
pub fn omarchy_present_in(root: &std::path::Path) -> bool {
    root.join("usr/share/omarchy").is_dir()
}

/// Classify raw `os-release` contents. [`distro_family`] reads
/// `/etc/os-release` itself; a caller holding os-release text from elsewhere
/// (the CLI's reader, which falls back to `/usr/lib/os-release` as
/// os-release(5) describes) classifies it here, and the tests exercise the
/// parse against fixture strings without touching the host's file.
#[must_use]
pub fn distro_family_from(os: &str) -> DistroFamily {
    let field = |key: &str| -> String {
        os.lines()
            .find_map(|l| l.strip_prefix(key))
            .map(|v| v.trim().trim_matches('"').to_lowercase())
            .unwrap_or_default()
    };
    let id = field("ID=");
    let like = field("ID_LIKE=");
    let hay = format!("{id} {like}");
    if ["debian", "ubuntu", "mint", "pop", "raspbian"]
        .iter()
        .any(|d| hay.contains(d))
    {
        DistroFamily::Debian
    } else if ["fedora", "rhel", "centos", "rocky", "alma"]
        .iter()
        .any(|d| hay.contains(d))
    {
        DistroFamily::Fedora
    } else if ["arch", "manjaro", "endeavouros", "garuda"]
        .iter()
        .any(|d| hay.contains(d))
    {
        DistroFamily::Arch
    } else {
        DistroFamily::Other
    }
}

/// Best-effort "does this user already have a live local graphical session":
/// the desktop a lock screen would unlock. The PAM module uses it to
/// distinguish a COLD login (unlock the login keyring: let the auth stack
/// continue so pam_gnome_keyring runs) from a WARM lock-screen unlock (keyring
/// already open: short-circuit).
///
/// An SSH login, a text console or a remote desktop is not that session, and
/// counting one made a graphical login by someone who was also logged in over
/// SSH look warm, so it skipped the keyring unlock the login needed.
pub fn user_has_live_session(user: &str) -> bool {
    // Prefer logind (see [`is_local_graphical_user`]). Unlike a bare
    // `/run/user/<uid>` check, this is NOT fooled by a runtime dir that lingers
    // after logout, or by one an SSH session or a lingering user manager
    // keeps, which otherwise makes a login look "warm" and skip the cold-login
    // keyring unlock. Fall back to `/run/user/<uid>` if logind is
    // unavailable.
    if let Some(active) = active_graphical_session(user) {
        return active;
    }
    uid_for_name(user)
        .map(|uid| std::path::Path::new(&format!("/run/user/{uid}")).exists())
        .unwrap_or(false)
}

/// `Some(live?)` from logind: does `user` own a live local graphical session
/// right now (see [`is_local_graphical_user`])? `None` if `loginctl` is
/// missing/unparsable (→ caller falls back to the runtime-dir heuristic).
fn active_graphical_session(user: &str) -> Option<bool> {
    let out = std::process::Command::new(SystemCommand::Loginctl.path()?)
        .args(["list-sessions", "--no-legend"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        // columns: SESSION  UID  USER  SEAT  [TTY…]
        let mut cols = line.split_whitespace();
        let Some(session) = cols.next() else { continue };
        let _uid = cols.next();
        if cols.next() != Some(user) {
            continue;
        }
        if session_is_local_graphical_user(session) {
            return Some(true);
        }
    }
    Some(false)
}

/// Whether logind's `session` is a live local graphical session of a user
/// (see [`is_local_graphical_user`]). Fails closed: a session `loginctl`
/// cannot describe is not one.
fn session_is_local_graphical_user(session: &str) -> bool {
    let Some(loginctl) = SystemCommand::Loginctl.path() else {
        return false;
    };
    let Ok(out) = std::process::Command::new(loginctl)
        .args([
            "show-session",
            session,
            "-p",
            "Class",
            "-p",
            "State",
            "-p",
            "Type",
            "-p",
            "Remote",
        ])
        .output()
    else {
        return false;
    };
    is_local_graphical_user(&String::from_utf8_lossy(&out.stdout))
}

/// Whether `loginctl show-session -p Class -p State -p Type -p Remote` output
/// describes a live local graphical session of a user: `Class=user` (a
/// greeter session is `Class=greeter`), `State` active or online (a logout
/// leaves the session gone or `closing`, so only a live desktop or its lock
/// screen qualifies), `Type` x11, wayland or mir (an SSH login or a text
/// console is `tty`), and `Remote=no` (a remote desktop is not the seat a
/// lock screen or login screen runs on).
fn is_local_graphical_user(properties: &str) -> bool {
    let val = |k: &str| {
        properties
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .unwrap_or("")
            .trim()
    };
    val("Class=") == "user"
        && matches!(val("State="), "active" | "online")
        && matches!(val("Type="), "x11" | "wayland" | "mir")
        && val("Remote=") == "no"
}

/// Does this name resolve to a real account on this system (via NSS, so
/// LDAP/SSSD/systemd-homed count, not just `/etc/passwd`)?
///
/// For the CLI's typed `--user`: a name that resolves to nothing is a typo, and
/// every per-user command answers a typo with the same empty state a real but
/// unenrolled user produces ("none enrolled", "not armed"), so the operator
/// cannot tell the two apart. The daemon deliberately does NOT gate on this,
/// because PAM authenticates as root and must keep working through an NSS
/// outage; this is the human-input check, not an authorization one.
pub fn user_exists(name: &str) -> bool {
    uid_for_name(name).is_some()
}

/// Resolve a user name to its uid via NSS (`getpwnam_r`). `None` if absent.
fn uid_for_name(name: &str) -> Option<u32> {
    let cname = std::ffi::CString::new(name).ok()?;
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the call; `buf` is sized and owned here;
    // on success `result` points into `pwd`, from which we copy the uid out.
    let rc = unsafe {
        libc::getpwnam_r(
            cname.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        )
    };
    if rc != 0 || result.is_null() {
        return None;
    }
    Some(pwd.pw_uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omarchy_detection_keys_on_the_share_directory() {
        let root = std::env::temp_dir().join(format!("irlume-omarchy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // No omarchy tree: plain Arch must NOT match.
        std::fs::create_dir_all(root.join("usr/share")).unwrap();
        assert!(!omarchy_present_in(&root));
        // The omarchy package installs /usr/share/omarchy; that directory is
        // the stable signal (present on every omarchy install, absent
        // elsewhere, no reading of pacman databases).
        std::fs::create_dir_all(root.join("usr/share/omarchy")).unwrap();
        assert!(omarchy_present_in(&root));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn distro_family_classifies_real_os_release_shapes() {
        // Shapes lifted from real distro os-release files: bare vs quoted
        // values, ID_LIKE chains, derivative IDs.
        let cases: &[(&str, DistroFamily)] = &[
            // Fedora: bare ID, no ID_LIKE.
            (
                "NAME=\"Fedora Linux\"\nVERSION=\"44 (KDE Plasma)\"\nID=fedora\nVERSION_ID=44\n",
                DistroFamily::Fedora,
            ),
            // RHEL and clones: quoted ID, ID_LIKE chain back to fedora.
            (
                "NAME=\"Red Hat Enterprise Linux\"\nID=\"rhel\"\nID_LIKE=\"fedora\"\n",
                DistroFamily::Fedora,
            ),
            (
                "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n",
                DistroFamily::Fedora,
            ),
            (
                "ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n",
                DistroFamily::Fedora,
            ),
            // Debian family: Debian itself, Ubuntu (ID_LIKE=debian), Mint
            // (ID=linuxmint, ID_LIKE chains through ubuntu), Pop, Raspbian.
            (
                "PRETTY_NAME=\"Debian GNU/Linux 12\"\nID=debian\n",
                DistroFamily::Debian,
            ),
            (
                "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"26.04\"\n",
                DistroFamily::Debian,
            ),
            (
                "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n",
                DistroFamily::Debian,
            ),
            ("ID=pop\nID_LIKE=\"ubuntu debian\"\n", DistroFamily::Debian),
            ("ID=raspbian\nID_LIKE=debian\n", DistroFamily::Debian),
            // Arch family.
            (
                "NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n",
                DistroFamily::Arch,
            ),
            ("ID=manjaro\nID_LIKE=arch\n", DistroFamily::Arch),
            ("ID=endeavouros\nID_LIKE=arch\n", DistroFamily::Arch),
            ("ID=garuda\nID_LIKE=arch\n", DistroFamily::Arch),
            // Unmatched distros and degenerate input fall through to Other.
            ("NAME=NixOS\nID=nixos\n", DistroFamily::Other),
            (
                "ID=opensuse-tumbleweed\nID_LIKE=\"opensuse suse\"\n",
                DistroFamily::Other,
            ),
            ("", DistroFamily::Other),
            ("NAME=\"Something\"\nVERSION_ID=1\n", DistroFamily::Other),
        ];
        for (os, want) in cases {
            assert_eq!(distro_family_from(os), *want, "input: {os:?}");
        }
    }

    #[test]
    fn distro_family_field_parsing_details() {
        // Uppercase inside a quoted value is lowercased before matching.
        assert_eq!(distro_family_from("ID=\"Ubuntu\"\n"), DistroFamily::Debian);
        // Surrounding whitespace on the value is trimmed.
        assert_eq!(distro_family_from("ID= fedora \n"), DistroFamily::Fedora);
        // ID_LIKE alone (no ID line) still classifies.
        assert_eq!(
            distro_family_from("NAME=Derived\nID_LIKE=debian\n"),
            DistroFamily::Debian
        );
        // `VERSION_ID=` must not be mistaken for `ID=`: a numeric VERSION_ID
        // with an unmatched ID stays Other.
        assert_eq!(
            distro_family_from("VERSION_ID=12\nID=slackware\n"),
            DistroFamily::Other
        );
        // Debian is checked before Fedora/Arch: a hybrid ID_LIKE mentioning
        // both classifies as Debian (pam-auth-update wiring wins).
        assert_eq!(
            distro_family_from("ID=weird\nID_LIKE=\"debian fedora arch\"\n"),
            DistroFamily::Debian
        );
    }

    #[test]
    fn distro_family_as_str_names_each_family() {
        assert_eq!(DistroFamily::Debian.as_str(), "Debian-family");
        assert_eq!(DistroFamily::Fedora.as_str(), "Fedora-family");
        assert_eq!(DistroFamily::Arch.as_str(), "Arch-family");
        assert_eq!(DistroFamily::Other.as_str(), "other/unknown");
    }

    #[test]
    fn distro_family_reads_the_host_os_release() {
        // On any Linux box /etc/os-release (or its absence) must classify
        // without panicking, and agree with feeding the same bytes through the
        // parse seam.
        let host = distro_family();
        let os = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
        assert_eq!(host, distro_family_from(&os));
    }

    #[test]
    fn uid_for_name_resolves_root_and_rejects_garbage() {
        assert_eq!(uid_for_name("root"), Some(0));
        assert_eq!(uid_for_name("no-such-user-irlume-test"), None);
        // Interior NUL cannot become a C string; must be None, not a panic.
        assert_eq!(uid_for_name("a\0b"), None);
    }

    #[test]
    fn user_exists_separates_a_real_account_from_a_typo() {
        // What the CLI's typed `--user` is checked against. Without it a
        // mistyped name reads exactly like a real user with nothing set up, so
        // the operator is told "none enrolled" about an account that does not
        // exist. Root is the one name guaranteed present on every host.
        assert!(user_exists("root"));
        assert!(!user_exists("no-such-user-irlume-test"));
        // Neither a name NSS cannot even be asked about (interior NUL) nor an
        // empty name may pass as real.
        assert!(!user_exists("a\0b"));
        assert!(!user_exists(""));
    }

    #[test]
    fn nonexistent_user_never_has_a_live_session() {
        // Deterministic on every box: with logind present the bogus user owns
        // no session (Some(false)); without logind the uid lookup fails and the
        // /run/user fallback cannot fire either.
        assert!(!user_has_live_session("no-such-user-irlume-test"));
    }

    #[test]
    fn unknown_session_id_is_not_an_active_user_session() {
        // `loginctl show-session` on a bogus id prints nothing usable; the
        // parser must fail closed (false), never treat it as active.
        assert!(!session_is_local_graphical_user(
            "irlume-test-no-such-session"
        ));
    }

    /// Only a live local desktop (or its lock screen) is warm. An SSH login
    /// or a text console used to count, so a graphical login by someone also
    /// logged in over SSH skipped the keyring unlock it needed.
    #[test]
    fn only_a_live_local_graphical_session_is_warm() {
        let props = |class: &str, state: &str, kind: &str, remote: &str| {
            format!("Class={class}\nState={state}\nType={kind}\nRemote={remote}\n")
        };
        for (class, state, kind, remote) in [
            ("user", "active", "wayland", "no"),
            ("user", "online", "wayland", "no"),
            ("user", "active", "x11", "no"),
            ("user", "online", "mir", "no"),
        ] {
            assert!(
                is_local_graphical_user(&props(class, state, kind, remote)),
                "{class} {state} {kind} {remote}"
            );
        }
        for (class, state, kind, remote) in [
            // An SSH login.
            ("user", "active", "tty", "yes"),
            ("user", "online", "tty", "yes"),
            // A text console.
            ("user", "active", "tty", "no"),
            // A remote desktop.
            ("user", "active", "wayland", "yes"),
            // A greeter, a closing session, a background one.
            ("greeter", "active", "wayland", "no"),
            ("user", "closing", "wayland", "no"),
            ("user", "active", "unspecified", "no"),
            ("background", "active", "unspecified", "no"),
        ] {
            assert!(
                !is_local_graphical_user(&props(class, state, kind, remote)),
                "{class} {state} {kind} {remote}"
            );
        }
        // An older logind without Type or Remote gives no answer to trust.
        assert!(!is_local_graphical_user("Class=user\nState=active\n"));
        assert!(!is_local_graphical_user(""));
    }

    #[test]
    fn system_commands_resolve_only_from_fixed_executable_locations() {
        use std::os::unix::fs::PermissionsExt;

        let root =
            std::env::temp_dir().join(format!("irlume-system-command-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for command in SystemCommand::ALL {
            let path = root.join("usr/bin").join(command.basename());
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"fixture").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(command.path_in(&root), Some(path));
        }

        // A PATH-shaped writable directory is deliberately outside the fixed
        // roots. Its executable must never participate in resolution.
        let foreign = root.join("tmp/user-bin/loginctl");
        std::fs::create_dir_all(foreign.parent().unwrap()).unwrap();
        std::fs::write(&foreign, b"foreign").unwrap();
        std::fs::set_permissions(&foreign, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_ne!(SystemCommand::Loginctl.path_in(&root), Some(foreign));

        for malformed in ["../loginctl", "/tmp/loginctl", "loginctl/other", ""] {
            assert_eq!(system_command_path_in(&root, malformed), None);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn busctl_and_dpkg_are_fixed_location_tools_named_by_their_binary() {
        // The backend transaction runs both as root. They resolve like the
        // other tools, from the fixed prefixes and never from PATH, and
        // `/usr/bin` is the first of those: where the packaged file exists it
        // is the one that runs.
        for (command, name) in [
            (SystemCommand::Busctl, "busctl"),
            (SystemCommand::Dpkg, "dpkg"),
            (SystemCommand::PacmanConf, "pacman-conf"),
            (SystemCommand::DpkgQuery, "dpkg-query"),
        ] {
            assert_eq!(command.basename(), name);
            assert!(SystemCommand::ALL.contains(&command));
            let root = std::env::temp_dir().join(format!(
                "irlume-system-command-{name}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            let packaged = root.join("usr/bin").join(name);
            std::fs::create_dir_all(packaged.parent().unwrap()).unwrap();
            std::fs::write(&packaged, b"fixture").unwrap();
            std::fs::set_permissions(&packaged, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(command.path_in(&root), Some(packaged.clone()), "{name}");
            // A later prefix with the same name never wins.
            let later = root.join("usr/local/bin").join(name);
            std::fs::create_dir_all(later.parent().unwrap()).unwrap();
            std::fs::write(&later, b"fixture").unwrap();
            std::fs::set_permissions(&later, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(command.path_in(&root), Some(packaged), "{name}");
            let _ = std::fs::remove_dir_all(&root);
        }
        assert_eq!(
            SystemCommand::ALL.len(),
            30,
            "each fixed-location tool is listed once"
        );
    }

    #[test]
    fn added_system_commands_match_their_exact_basenames_and_systemd_pcrlock_lib_prefix() {
        let expected = [
            (SystemCommand::Authselect, "authselect"),
            (SystemCommand::PamAuthUpdate, "pam-auth-update"),
            (SystemCommand::ApparmorStatus, "apparmor_status"),
            (SystemCommand::ApparmorParser, "apparmor_parser"),
            (SystemCommand::Dnf, "dnf"),
            (SystemCommand::Apt, "apt"),
            (SystemCommand::AptGet, "apt-get"),
            (SystemCommand::AddAptRepository, "add-apt-repository"),
            (SystemCommand::Pacman, "pacman"),
            (SystemCommand::Rpm, "rpm"),
            (SystemCommand::AptCache, "apt-cache"),
            (SystemCommand::Faillock, "faillock"),
            (SystemCommand::Getent, "getent"),
            (SystemCommand::Pkaction, "pkaction"),
            (SystemCommand::Journalctl, "journalctl"),
            (SystemCommand::SystemdPcrlock, "systemd-pcrlock"),
            (SystemCommand::Pkill, "pkill"),
            (SystemCommand::Sudo, "sudo"),
            (SystemCommand::Curl, "curl"),
            (SystemCommand::Gzip, "gzip"),
            (SystemCommand::Ls, "ls"),
        ];
        for (command, name) in expected {
            assert_eq!(command.basename(), name);
            assert!(SystemCommand::ALL.contains(&command), "{name}");
        }

        // Distinct basenames across ALL.
        let mut names: Vec<&str> = SystemCommand::ALL.iter().map(|c| c.basename()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), SystemCommand::ALL.len());

        // systemd-pcrlock lives in /usr/lib/systemd on Arch/Fedora/Debian when
        // not symlinked into /usr/bin, while ordinary tools never resolve from
        // /usr/lib/systemd.
        let root = std::env::temp_dir().join(format!(
            "irlume-system-command-pcrlock-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let pcrlock = root.join("usr/lib/systemd/systemd-pcrlock");
        std::fs::create_dir_all(pcrlock.parent().unwrap()).unwrap();
        std::fs::write(&pcrlock, b"fixture").unwrap();
        std::fs::set_permissions(&pcrlock, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(SystemCommand::SystemdPcrlock.path_in(&root), Some(pcrlock));

        let stray_ls = root.join("usr/lib/systemd/ls");
        std::fs::write(&stray_ls, b"fixture").unwrap();
        std::fs::set_permissions(&stray_ls, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(SystemCommand::Ls.path_in(&root), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn system_command_skips_non_executable_and_supports_nix_profile_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root =
            std::env::temp_dir().join(format!("irlume-system-command-nix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let non_executable = root.join("usr/bin/systemctl");
        std::fs::create_dir_all(non_executable.parent().unwrap()).unwrap();
        std::fs::write(&non_executable, b"fixture").unwrap();
        std::fs::set_permissions(&non_executable, std::fs::Permissions::from_mode(0o644)).unwrap();

        let store = root.join("nix/store/test-systemd/bin/systemctl");
        std::fs::create_dir_all(store.parent().unwrap()).unwrap();
        std::fs::write(&store, b"fixture").unwrap();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
        let profile = root.join("run/current-system/sw/bin/systemctl");
        std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
        symlink(&store, &profile).unwrap();

        assert_eq!(SystemCommand::Systemctl.path_in(&root), Some(profile));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sudo_prefers_nixos_wrapper_prefix_and_other_commands_ignore_it() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "irlume-system-command-nixos-sudo-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);

        let wrapper_sudo = root.join("run/wrappers/bin/sudo");
        let sw_sudo = root.join("run/current-system/sw/bin/sudo");
        let usr_sudo = root.join("usr/bin/sudo");
        for path in [&wrapper_sudo, &sw_sudo, &usr_sudo] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"fixture").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(
            SystemCommand::Sudo.path_in(&root),
            Some(wrapper_sudo.clone()),
            "NixOS setuid wrapper /run/wrappers/bin/sudo must beat standard prefixes"
        );

        // A non-executable wrapper entry is ignored and falls through to standard prefixes.
        std::fs::set_permissions(&wrapper_sudo, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(SystemCommand::Sudo.path_in(&root), Some(usr_sudo));

        // Non-sudo commands must never resolve from /run/wrappers/bin.
        for command in [SystemCommand::Systemctl, SystemCommand::Pkill] {
            let wrapper_tool = root.join("run/wrappers/bin").join(command.basename());
            std::fs::write(&wrapper_tool, b"fixture").unwrap();
            std::fs::set_permissions(&wrapper_tool, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            assert_eq!(
                command.path_in(&root),
                None,
                "{} must not search run/wrappers/bin",
                command.basename()
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
