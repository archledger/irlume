// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Per-distro abstraction. A minimal port of linhello's platform layer: just
//! the distro-family detection that the fingerprint (and, later, login) wiring
//! needs to pick the right mechanism (authselect vs pam-auth-update vs direct).

use std::io::Read as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt};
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
    /// OSTree / Fedora Atomic package layering tool.
    RpmOstree,
    /// Bootable container (`bootc`) image management tool.
    Bootc,
    /// openSUSE Atomic / MicroOS transactional root update tool.
    TransactionalUpdate,
    /// systemd system extension (`systemd-sysext`) image management tool.
    SystemdSysext,
    /// Vanilla OS A/B root transaction tool.
    Abroot,
    /// udev control tool (`udevadm control --reload-rules`).
    Udevadm,
}

impl SystemCommand {
    const ALL: [Self; 36] = [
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
        Self::RpmOstree,
        Self::Bootc,
        Self::TransactionalUpdate,
        Self::SystemdSysext,
        Self::Abroot,
        Self::Udevadm,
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
            Self::RpmOstree => "rpm-ostree",
            Self::Bootc => "bootc",
            Self::TransactionalUpdate => "transactional-update",
            Self::SystemdSysext => "systemd-sysext",
            Self::Abroot => "abroot",
            Self::Udevadm => "udevadm",
        }
    }

    /// Locate this tool under a fixed system prefix, never through `PATH`.
    #[must_use]
    pub fn path(self) -> Option<PathBuf> {
        self.path_in_with_owner(Path::new("/"), expected_owner_uid())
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

    #[cfg(test)]
    fn path_in(self, root: &Path) -> Option<PathBuf> {
        self.path_in_with_owner(root, expected_owner_uid())
    }

    fn path_in_with_owner(self, root: &Path, expected_owner_uid: Option<u32>) -> Option<PathBuf> {
        system_command_path_in_with_owner(root, self.basename(), expected_owner_uid)
    }
}

/// Parse `/proc/self/uid_map` and return `true` ONLY for a strict single-UID
/// unprivileged user namespace mapping `0 <outside> 1` with `outside > 0`
/// (such as `bwrap --unshare-user --uid 0 --gid 0`). Fails closed on host root
/// (`outside == 0`), multi-UID userns (`len > 1`), multi-line maps, nested
/// non-zero inside mappings (`1000 0 1`), or malformed input.
fn is_single_uid_unprivileged_userns_in_map(uid_map: &str) -> bool {
    let mut lines = uid_map
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let Some(first) = lines.next() else {
        return false;
    };
    if lines.next().is_some() {
        return false;
    }
    let mut fields = first.split_ascii_whitespace();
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
    inside == 0 && outside > 0 && len == 1
}

fn is_single_uid_unprivileged_userns() -> bool {
    let Ok(uid_map) = std::fs::read_to_string("/proc/self/uid_map") else {
        return false;
    };
    is_single_uid_unprivileged_userns_in_map(&uid_map)
}

fn expected_owner_uid() -> Option<u32> {
    // SAFETY: `geteuid` takes no arguments and always succeeds.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    // In a strict single-UID unprivileged user namespace (e.g. `bwrap
    // --unshare-user --uid 0 --gid 0`), the process holds zero host root
    // privileges and host-owned `/usr/bin/*` appears as `overflowuid` (65534).
    if is_single_uid_unprivileged_userns() {
        return None;
    }
    Some(0)
}

#[cfg(test)]
fn system_command_path_in(root: &Path, basename: &str) -> Option<PathBuf> {
    system_command_path_in_with_owner(root, basename, expected_owner_uid())
}

fn system_command_path_in_with_owner(
    root: &Path,
    basename: &str,
    expected_owner_uid: Option<u32>,
) -> Option<PathBuf> {
    let command = SystemCommand::ALL
        .iter()
        .copied()
        .find(|command| command.basename() == basename)?;
    // On NixOS, `/run/current-system/sw/bin/sudo` is non-setuid; the setuid
    // wrapper lives at `/run/wrappers/bin/sudo` and must take precedence.
    const NIXOS_WRAPPER_PREFIXES: [&str; 1] = ["run/wrappers/bin"];
    // Distro-managed prefixes only. `/usr/local/{bin,sbin}` are intentionally
    // excluded because local admins/packages may delegate or loosen them.
    const STANDARD_PREFIXES: [&str; 5] = [
        "usr/bin",
        "usr/sbin",
        "bin",
        "sbin",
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
            let rel = Path::new(prefix).join(basename);
            let path = root.join(&rel);
            if let Some(uid) = expected_owner_uid {
                verify_trusted_executable(root, &rel, uid).then_some(path)
            } else {
                let metadata = std::fs::metadata(&path).ok()?;
                (metadata.is_file() && metadata.permissions().mode() & 0o111 != 0).then_some(path)
            }
        })
}

/// Walk `rel` beneath `root` using `O_PATH | O_NOFOLLOW | O_CLOEXEC`, checking
/// that every non-symlink ancestor directory and the final executable target
/// are owned by `expected_uid` and not group- or world-writable (`mode & 0o022 == 0`),
/// and that every symlink along the path is owned by `expected_uid`.
fn verify_trusted_executable(root: &Path, rel: &Path, expected_uid: u32) -> bool {
    use std::collections::VecDeque;
    use std::ffi::{CString, OsStr, OsString};
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Component;

    enum Step {
        Root,
        FixtureRoot,
        Parent,
        Normal(OsString),
    }

    fn trusted_leaf_or_parent(meta: &std::fs::Metadata, expected_uid: u32) -> bool {
        meta.uid() == expected_uid && (meta.mode() & 0o022) == 0
    }

    // NixOS ships `/nix/store` as `root:nixbld` mode `0o1775` (sticky +
    // group-writable). Allow sticky group-writable directories ONLY for
    // intermediate ancestors (`queue.len() > 1`), never for the direct parent
    // of the executable, non-sticky group-writable dirs (e.g. `2775`), or
    // world-writable dirs (e.g. `1777`).
    fn trusted_intermediate_dir(meta: &std::fs::Metadata, expected_uid: u32) -> bool {
        meta.uid() == expected_uid
            && (meta.mode() & 0o002) == 0
            && ((meta.mode() & 0o020) == 0 || (meta.mode() & 0o1000) != 0)
    }

    fn trusted_dir(meta: &std::fs::Metadata, expected_uid: u32, intermediate: bool) -> bool {
        if intermediate {
            trusted_intermediate_dir(meta, expected_uid)
        } else {
            trusted_leaf_or_parent(meta, expected_uid)
        }
    }

    fn open_dir_opath(path: &Path) -> Option<std::fs::File> {
        let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: `c_path` is NUL-terminated and no `O_CREAT` flag is set.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: `fd` is a newly created descriptor returned by `open`.
        Some(unsafe { std::fs::File::from_raw_fd(fd) })
    }

    fn openat_opath(
        dir: &std::fs::File,
        name: &OsStr,
        flags: libc::c_int,
    ) -> Option<std::fs::File> {
        let c_name = CString::new(name.as_bytes()).ok()?;
        // SAFETY: `dir` is open, `c_name` is NUL-terminated, and no `O_CREAT` flag is set.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), c_name.as_ptr(), flags) };
        if fd < 0 {
            return None;
        }
        // SAFETY: `fd` is a newly created descriptor returned by `openat`.
        Some(unsafe { std::fs::File::from_raw_fd(fd) })
    }

    fn readlink_pinned(link_fd: &std::fs::File) -> Option<OsString> {
        const MAX_LINK_BYTES: usize = 65_536;
        let mut cap = 256usize;
        loop {
            let mut buf = vec![0u8; cap];
            // SAFETY: `link_fd` is an open `O_PATH | O_NOFOLLOW` symlink fd,
            // `c""` is NUL-terminated, and `buf` has `buf.len()` writable bytes.
            let n = unsafe {
                libc::readlinkat(
                    link_fd.as_raw_fd(),
                    c"".as_ptr(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if n < 0 {
                return None;
            }
            let len = usize::try_from(n).ok()?;
            if len < buf.len() {
                buf.truncate(len);
                return Some(OsString::from_vec(buf));
            }
            if cap >= MAX_LINK_BYTES {
                return None;
            }
            cap = cap.saturating_mul(2).min(MAX_LINK_BYTES);
        }
    }

    fn push_front_components(queue: &mut VecDeque<Step>, path: &Path, root: &Path) {
        let mut steps = Vec::new();
        if root != Path::new("/") {
            if let Ok(stripped) = path.strip_prefix(root) {
                steps.push(Step::FixtureRoot);
                for comp in stripped.components() {
                    match comp {
                        Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                        Component::ParentDir => steps.push(Step::Parent),
                        Component::Normal(name) => steps.push(Step::Normal(name.to_os_string())),
                    }
                }
                for step in steps.into_iter().rev() {
                    queue.push_front(step);
                }
                return;
            }
        }
        for comp in path.components() {
            match comp {
                Component::RootDir => steps.push(Step::Root),
                Component::CurDir | Component::Prefix(_) => {}
                Component::ParentDir => steps.push(Step::Parent),
                Component::Normal(name) => steps.push(Step::Normal(name.to_os_string())),
            }
        }
        for step in steps.into_iter().rev() {
            queue.push_front(step);
        }
    }

    const MAX_SYMLINK_HOPS: usize = 40;
    let Some(root_fd) = open_dir_opath(root) else {
        return false;
    };
    let Ok(root_meta) = root_fd.metadata() else {
        return false;
    };
    if !root_meta.is_dir() || !trusted_leaf_or_parent(&root_meta, expected_uid) {
        return false;
    }

    let mut queue = VecDeque::new();
    push_front_components(&mut queue, rel, root);
    let mut current = root_fd;
    let mut hops = 0usize;

    while let Some(step) = queue.pop_front() {
        match step {
            Step::Root => {
                let Some(next) = open_dir_opath(Path::new("/")) else {
                    return false;
                };
                let Ok(meta) = next.metadata() else {
                    return false;
                };
                if !meta.is_dir() || !trusted_leaf_or_parent(&meta, expected_uid) {
                    return false;
                }
                current = next;
            }
            Step::FixtureRoot => {
                let Some(next) = open_dir_opath(root) else {
                    return false;
                };
                let Ok(meta) = next.metadata() else {
                    return false;
                };
                if !meta.is_dir() || !trusted_leaf_or_parent(&meta, expected_uid) {
                    return false;
                }
                current = next;
            }
            Step::Parent => {
                let Some(next) = openat_opath(
                    &current,
                    OsStr::new(".."),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                ) else {
                    return false;
                };
                let Ok(meta) = next.metadata() else {
                    return false;
                };
                if !meta.is_dir() || !trusted_dir(&meta, expected_uid, queue.len() > 1) {
                    return false;
                }
                current = next;
            }
            Step::Normal(name) => {
                let Some(next) = openat_opath(
                    &current,
                    &name,
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                ) else {
                    return false;
                };
                let Ok(meta) = next.metadata() else {
                    return false;
                };
                if meta.file_type().is_symlink() {
                    if meta.uid() != expected_uid {
                        return false;
                    }
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return false;
                    }
                    let Some(target) = readlink_pinned(&next) else {
                        return false;
                    };
                    if target.is_empty() {
                        return false;
                    }
                    push_front_components(&mut queue, Path::new(&target), root);
                } else if queue.is_empty() {
                    return meta.is_file()
                        && (meta.mode() & 0o111) != 0
                        && trusted_leaf_or_parent(&meta, expected_uid);
                } else if meta.is_dir() {
                    if !trusted_dir(&meta, expected_uid, queue.len() > 1) {
                        return false;
                    }
                    current = next;
                } else {
                    return false;
                }
            }
        }
    }
    false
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

/// Class of immutable or image-based Linux host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImmutableKind {
    /// OSTree-based system (`/run/ostree-booted`: Fedora Atomic, Universal Blue, `bootc`).
    Ostree,
    /// NixOS (`ID=nixos`, declarative system profile and read-only `/nix/store`).
    NixOs,
    /// openSUSE Atomic / MicroOS / Aeon / Kalpa (`transactional-update`).
    TransactionalUpdate,
    /// SteamOS (`ID=steamos` or `steamos-readonly` A/B root).
    SteamOs,
    /// Vanilla OS (`ID=vanilla` or `abroot` A/B root).
    AbRoot,
    /// Generic host whose `/usr` filesystem is mounted read-only.
    ReadOnlyUsr,
}

impl ImmutableKind {
    /// Stable identifier string for diagnostics and logs.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ostree => "ostree",
            Self::NixOs => "nixos",
            Self::TransactionalUpdate => "transactional-update",
            Self::SteamOs => "steamos",
            Self::AbRoot => "abroot",
            Self::ReadOnlyUsr => "read-only-usr",
        }
    }

    /// Human-readable label for CLI guidance.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Ostree => "ostree / bootc immutable Linux",
            Self::NixOs => "NixOS",
            Self::TransactionalUpdate => "openSUSE transactional-update (immutable)",
            Self::SteamOs => "SteamOS (A/B immutable root)",
            Self::AbRoot => "Vanilla OS (ABRoot immutable)",
            Self::ReadOnlyUsr => "read-only /usr immutable Linux",
        }
    }
}

/// Whether the filesystem backing `path` is mounted read-only (`ST_RDONLY`).
///
/// Fails safe as `false` when `path` contains an interior NUL byte or when
/// `statvfs(3)` fails (for example `ENOENT` or `EACCES`).
#[must_use]
pub fn path_is_read_only(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut buf = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    loop {
        // SAFETY: `c_path` is a valid NUL-terminated path and `buf` points to
        // writable, properly aligned storage for a `libc::statvfs` struct.
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), buf.as_mut_ptr()) };
        if rc == 0 {
            break;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
    // SAFETY: `statvfs` returned 0, so `buf` is fully initialized.
    let stat = unsafe { buf.assume_init() };
    (stat.f_flag & libc::ST_RDONLY) != 0
}

/// Extract the exact `ID` value from `os-release` text (last assignment wins,
/// unbalanced quotes or empty values fail closed as `None`). Never inspects
/// `ID_LIKE`.
fn os_release_id(os_release: &str) -> Option<String> {
    os_release.lines().rev().find_map(|line| {
        let (name, raw) = line.trim().split_once('=')?;
        if name != "ID" {
            return None;
        }
        let val = raw.trim();
        let unquoted = val
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| val.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
            .unwrap_or(val);
        let quotes: &[char] = &['"', '\''];
        if unquoted.is_empty() || unquoted.starts_with(quotes) || unquoted.ends_with(quotes) {
            Some(None)
        } else {
            Some(Some(unquoted.to_ascii_lowercase()))
        }
    })?
}

/// Detect whether the running host is an immutable or image-based Linux
/// distribution. Returns `None` on mutable systems.
#[must_use]
pub fn detect_immutable_host() -> Option<ImmutableKind> {
    let os = std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .unwrap_or_default();
    detect_immutable_host_in(Path::new("/"), &os, path_is_read_only(Path::new("/usr")))
}

/// Pure, root-parameterized core of [`detect_immutable_host`] for deterministic
/// fixture tests.
///
/// Detection priority avoids false positives on mutable hosts that merely have
/// `bootc`, `transactional-update`, `abroot`, or `nix` binaries installed:
/// 1. Exact `os-release` `ID=nixos` -> [`ImmutableKind::NixOs`]
/// 2. `<root>/run/ostree-booted` exists -> [`ImmutableKind::Ostree`]
/// 3. Exact `ID=steamos` or `<root>/usr/bin/steamos-readonly` exists -> [`ImmutableKind::SteamOs`]
/// 4. Exact `ID` in `opensuse-microos`, `opensuse-aeon`, `opensuse-kalpa`,
///    `aeon`, `kalpa`, or (`usr_readonly` with `transactional-update` under
///    `usr/sbin` or `usr/bin`) -> [`ImmutableKind::TransactionalUpdate`]
/// 5. Exact `ID=vanilla`, or (`usr_readonly` with `abroot` under `usr/bin` or
///    `usr/sbin`) -> [`ImmutableKind::AbRoot`]
/// 6. `usr_readonly` -> [`ImmutableKind::ReadOnlyUsr`]
/// 7. Otherwise `None` (mutable host).
#[must_use]
pub fn detect_immutable_host_in(
    root: &Path,
    os_release: &str,
    usr_readonly: bool,
) -> Option<ImmutableKind> {
    let id = os_release_id(os_release);
    let id_str = id.as_deref();

    if id_str == Some("nixos") {
        return Some(ImmutableKind::NixOs);
    }
    if root.join("run/ostree-booted").exists() {
        return Some(ImmutableKind::Ostree);
    }
    if id_str == Some("steamos") || root.join("usr/bin/steamos-readonly").exists() {
        return Some(ImmutableKind::SteamOs);
    }
    if matches!(
        id_str,
        Some("opensuse-microos" | "opensuse-aeon" | "opensuse-kalpa" | "aeon" | "kalpa")
    ) || (usr_readonly
        && (root.join("usr/sbin/transactional-update").exists()
            || root.join("usr/bin/transactional-update").exists()))
    {
        return Some(ImmutableKind::TransactionalUpdate);
    }
    if id_str == Some("vanilla")
        || (usr_readonly
            && (root.join("usr/bin/abroot").exists() || root.join("usr/sbin/abroot").exists()))
    {
        return Some(ImmutableKind::AbRoot);
    }
    if usr_readonly {
        return Some(ImmutableKind::ReadOnlyUsr);
    }
    None
}

/// Upper bound for reading one logind state file (`/run/systemd/sessions/<id>`
/// or `/run/systemd/seats/<seat>`). Real logind files are a few hundred bytes;
/// capping reads prevents a pathological or corrupted entry from exhausting
/// memory inside a PAM or daemon thread.
const MAX_LOGIND_STATE_BYTES: u64 = 64 * 1024;

/// Whether any regular file in one of logind's state directories (`sessions`,
/// `seats`) satisfies `matches`.
///
/// Reads regular files directly with zero subprocesses: FIFOs (such as
/// logind's per-session `<id>.ref`), directories, and symlinks are skipped
/// without blocking, and each open uses `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
/// with a bounded read. Returns `None` when the directory or a regular file in
/// it cannot be read and none matched; a match found anywhere is conclusive. A
/// file that disappears while scanning belongs to a session or seat that just
/// ended and does not count.
#[must_use]
pub fn scan_logind_dir(root: &Path, matches: impl Fn(&str) -> bool) -> Option<bool> {
    let entries = std::fs::read_dir(root).ok()?;
    let (mut found, mut unknown) = (false, false);
    for entry in entries {
        let Ok(entry) = entry else {
            unknown = true;
            continue;
        };
        // Regular files only: logind keeps a FIFO per session (`<id>.ref`)
        // in the same directory, and reading one blocks.
        match entry.file_type() {
            Ok(kind) if kind.is_file() => {}
            Ok(_) => continue,
            Err(_) => {
                unknown = true;
                continue;
            }
        }
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(entry.path())
        {
            Ok(file) => file,
            // The session or seat ended while the directory was read.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                unknown = true;
                continue;
            }
        };
        match file.metadata() {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => continue,
            Err(_) => {
                unknown = true;
                continue;
            }
        }
        let mut bytes = Vec::new();
        match (&file)
            .take(MAX_LOGIND_STATE_BYTES + 1)
            .read_to_end(&mut bytes)
        {
            Ok(_) if (bytes.len() as u64) <= MAX_LOGIND_STATE_BYTES => {
                match String::from_utf8(bytes) {
                    Ok(facts) => found |= matches(&facts),
                    Err(_) => unknown = true,
                }
            }
            Ok(_) => unknown = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => unknown = true,
        }
    }
    if found {
        Some(true)
    } else if unknown {
        None
    } else {
        Some(false)
    }
}

/// Whether one logind session state file describes a live local graphical
/// session of `uid`: `CLASS=user` (a greeter session is `CLASS=greeter`),
/// `STATE` active or online (a logout leaves the session gone or `closing`),
/// `TYPE` x11, wayland or mir (an SSH login or text console is `tty`), and
/// `REMOTE=0` (a remote desktop is not the local seat).
#[must_use]
pub fn local_graphical_session_of(facts: &str, uid: u32) -> bool {
    let val = |key: &str| {
        facts
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map_or("", str::trim)
    };
    val("UID=").parse::<u32>().ok() == Some(uid)
        && val("CLASS=") == "user"
        && matches!(val("STATE="), "active" | "online")
        && matches!(val("TYPE="), "x11" | "wayland" | "mir")
        && val("REMOTE=") == "0"
}

/// Whether `uid` has a live local graphical session recorded in `sessions_root`
/// (typically `/run/systemd/sessions`). Returns `None` when the directory or a
/// session file cannot be read and no live local graphical session matched.
#[must_use]
pub fn local_graphical_session_in(sessions_root: &Path, uid: u32) -> Option<bool> {
    scan_logind_dir(sessions_root, |facts| {
        local_graphical_session_of(facts, uid)
    })
}

fn logind_sessions_root() -> PathBuf {
    crate::client::secure_env("IRLUME_LOGIND_DIR").map_or_else(
        || PathBuf::from("/run/systemd/sessions"),
        |dir| PathBuf::from(dir).join("sessions"),
    )
}

/// Whether `uid` currently owns a live local graphical session recorded in
/// `sessions_root`: the desktop a lock screen would unlock. Fails closed to
/// `false` (cold login) if `sessions_root` is missing or unreadable.
#[must_use]
pub fn user_has_live_session_for_uid_in(sessions_root: &Path, uid: u32) -> bool {
    local_graphical_session_in(sessions_root, uid) == Some(true)
}

/// Whether `uid` already has a live local graphical session: the desktop a
/// lock screen would unlock. Same regular-file logind check as
/// [`user_has_live_session`], taking a pre-resolved numeric UID so `pam_irlume`
/// never performs an NSS lookup on the `kr` hot path when the daemon already
/// supplied the account UID.
#[must_use]
pub fn user_has_live_session_for_uid(uid: u32) -> bool {
    user_has_live_session_for_uid_in(&logind_sessions_root(), uid)
}

/// Whether `user` currently owns a live local graphical session recorded in
/// `sessions_root`: the desktop a lock screen would unlock. Fails closed to
/// `false` (cold login) if `user` cannot be resolved or `sessions_root` is
/// missing or unreadable.
#[must_use]
pub fn user_has_live_session_in(sessions_root: &Path, user: &str) -> bool {
    let Some(uid) = uid_for_name(user) else {
        return false;
    };
    user_has_live_session_for_uid_in(sessions_root, uid)
}

/// Does `user` already have a live local graphical session: the desktop a lock
/// screen would unlock? The PAM module uses this on `kr` face lines when
/// talking to an older daemon that omitted the account UID (newer daemons
/// supply `uid`, letting PAM call [`user_has_live_session_for_uid`] with zero
/// NSS lookups) to distinguish a COLD login (let the auth stack continue so
/// `pam_gnome_keyring` or `pam_kwallet5` unlocks the login keyring) from a
/// WARM lock-screen unlock (keyring already open: short-circuit).
///
/// Reads logind's regular session files under `/run/systemd/sessions` (or
/// `$IRLUME_LOGIND_DIR/sessions` via [`crate::client::secure_env`] in
/// unprivileged test fixtures) directly with zero subprocesses and no
/// `/run/user/<uid>` fallback. An SSH login, a lingering user manager, a text
/// console, a remote desktop (`REMOTE=1`), or an absent/unreadable session
/// directory all fail closed to `false` (cold login).
#[must_use]
pub fn user_has_live_session(user: &str) -> bool {
    user_has_live_session_in(&logind_sessions_root(), user)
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

const PASSWD_INITIAL_BUF_LEN: usize = 4096;
const PASSWD_MAX_BUF_LEN: usize = 65536;

/// Resolve a user name to its uid via a `getpwnam_r`-shaped probe, retrying on
/// `EINTR` and doubling the scratch buffer on `ERANGE` up to
/// `PASSWD_MAX_BUF_LEN`.
fn uid_for_name_with<F>(mut probe: F) -> Option<u32>
where
    F: FnMut(&mut libc::passwd, &mut [libc::c_char], &mut *mut libc::passwd) -> libc::c_int,
{
    // SAFETY: `libc::passwd` is a C plain-old-data struct; all-zero bytes are
    // a valid initial representation overwritten by `getpwnam_r`.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; PASSWD_INITIAL_BUF_LEN];
    loop {
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = probe(&mut pwd, &mut buf, &mut result);
        if rc == libc::EINTR {
            continue;
        }
        if rc == libc::ERANGE {
            let next_len = buf
                .len()
                .checked_mul(2)
                .filter(|&n| n <= PASSWD_MAX_BUF_LEN)?;
            buf.resize(next_len, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        return Some(pwd.pw_uid);
    }
}

/// Resolve a user name to its uid via NSS (`getpwnam_r`). `None` if absent.
fn uid_for_name(name: &str) -> Option<u32> {
    let cname = std::ffi::CString::new(name).ok()?;
    uid_for_name_with(|pwd, buf, result| {
        // SAFETY: `cname` is NUL-terminated, `pwd` and `result` are valid
        // writable out-parameters, and `buf` provides `buf.len()` writable
        // `c_char` elements for the duration of the call.
        unsafe { libc::getpwnam_r(cname.as_ptr(), pwd, buf.as_mut_ptr(), buf.len(), result) }
    })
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
        let _g = crate::testenv::lock();
        assert!(!user_has_live_session("no-such-user-irlume-test"));
    }

    /// Only a live local desktop (or its lock screen) is warm. An SSH login,
    /// a text console, a lingering user manager, or a remote graphical session
    /// does not count.
    #[test]
    fn only_a_live_local_graphical_session_is_warm() {
        let facts = |uid: u32, class: &str, state: &str, kind: &str, remote: &str| {
            format!("UID={uid}\nCLASS={class}\nSTATE={state}\nTYPE={kind}\nREMOTE={remote}\n")
        };
        for (class, state, kind, remote) in [
            ("user", "active", "wayland", "0"),
            ("user", "online", "wayland", "0"),
            ("user", "active", "x11", "0"),
            ("user", "online", "mir", "0"),
        ] {
            assert!(
                local_graphical_session_of(&facts(1000, class, state, kind, remote), 1000),
                "{class} {state} {kind} {remote}"
            );
        }
        for (uid, class, state, kind, remote) in [
            // An SSH login.
            (1000, "user", "active", "tty", "1"),
            (1000, "user", "online", "tty", "1"),
            // A text console.
            (1000, "user", "active", "tty", "0"),
            // A remote graphical desktop (xrdp / VNC / headless RDP).
            (1000, "user", "active", "wayland", "1"),
            (1000, "user", "active", "x11", "1"),
            // A greeter, a closing session, a lingering user manager, another uid.
            (1000, "greeter", "active", "wayland", "0"),
            (1000, "user", "closing", "wayland", "0"),
            (1000, "manager", "active", "unspecified", "0"),
            (1000, "user", "active", "unspecified", "0"),
            (1000, "background", "active", "unspecified", "0"),
            (1001, "user", "active", "wayland", "0"),
        ] {
            assert!(
                !local_graphical_session_of(&facts(uid, class, state, kind, remote), 1000),
                "{uid} {class} {state} {kind} {remote}"
            );
        }
        // Missing TYPE or REMOTE fields fail closed.
        assert!(!local_graphical_session_of(
            "UID=1000\nCLASS=user\nSTATE=active\n",
            1000
        ));
        assert!(!local_graphical_session_of("", 1000));
    }

    fn current_user_name_and_uid() -> Option<(String, u32)> {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        // SAFETY: libc::passwd is a plain C struct safe to zero-initialize.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut buf = vec![0 as libc::c_char; 4096];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: all pointers are valid and owned here; result points into pwd on success.
        let rc =
            unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
        if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
            return None;
        }
        // SAFETY: pw_name is a valid NUL-terminated C string inside buf.
        let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }
            .to_str()
            .ok()?
            .to_owned();
        Some((name, uid))
    }

    #[test]
    fn user_has_live_session_reads_logind_files_without_run_user_fallback() {
        let _g = crate::testenv::lock();
        let prev = std::env::var_os("IRLUME_LOGIND_DIR");
        let root = std::env::temp_dir().join(format!(
            "irlume-live-session-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let sessions = root.join("sessions");

        // (d) Missing /run/systemd/sessions fails closed to false (cold login),
        // even for the running user whose /run/user/<uid> directory may exist.
        std::env::set_var("IRLUME_LOGIND_DIR", &root);
        assert!(
            !user_has_live_session("root"),
            "missing sessions dir must fail closed to cold login"
        );
        if let Some((ref me, _)) = current_user_name_and_uid() {
            assert!(
                !user_has_live_session(me),
                "missing sessions dir must not fall back to /run/user/<uid>"
            );
        }

        std::fs::create_dir_all(&sessions).unwrap();

        // (b) Linger / manager + SSH-only sessions without an active local
        // graphical session must return false, even if /run/user/<uid> exists.
        std::fs::write(
            sessions.join("c1"),
            "UID=0\nCLASS=manager\nSTATE=active\nTYPE=unspecified\nREMOTE=0\n",
        )
        .unwrap();
        std::fs::write(
            sessions.join("c2"),
            "UID=0\nCLASS=user\nSTATE=active\nTYPE=tty\nREMOTE=1\n",
        )
        .unwrap();
        assert!(!user_has_live_session("root"));
        if let Some((ref me, uid)) = current_user_name_and_uid() {
            std::fs::write(
                sessions.join("c3"),
                format!("UID={uid}\nCLASS=manager\nSTATE=active\nTYPE=unspecified\nREMOTE=0\n"),
            )
            .unwrap();
            std::fs::write(
                sessions.join("c4"),
                format!("UID={uid}\nCLASS=user\nSTATE=active\nTYPE=tty\nREMOTE=1\n"),
            )
            .unwrap();
            assert!(
                !user_has_live_session(me),
                "linger/SSH-only session must stay cold even with /run/user/<uid>"
            );
        }

        // (c) Remote graphical session (REMOTE=1) must return false.
        std::fs::write(
            sessions.join("r1"),
            "UID=0\nCLASS=user\nSTATE=active\nTYPE=wayland\nREMOTE=1\n",
        )
        .unwrap();
        assert!(
            !user_has_live_session("root"),
            "remote graphical session must return false"
        );

        // Symlinks, FIFOs, and oversized/invalid files do not spoof or hang;
        // an unreadable regular file alone fails closed to false.
        let outside = root.join("outside-session");
        std::fs::write(
            &outside,
            "UID=0\nCLASS=user\nSTATE=active\nTYPE=wayland\nREMOTE=0\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, sessions.join("sym")).unwrap();
        assert!(
            !user_has_live_session("root"),
            "symlinked session file must be skipped"
        );
        std::fs::write(
            sessions.join("oversized"),
            vec![b'x'; (MAX_LOGIND_STATE_BYTES as usize) + 16],
        )
        .unwrap();
        assert_eq!(local_graphical_session_in(&sessions, 0), None);
        assert!(
            !user_has_live_session("root"),
            "oversized unreadable session file must fail closed to false"
        );

        // (a) Active local graphical session returns true (even beside a
        // malformed file, because a matching local desktop is conclusive).
        std::fs::write(
            sessions.join("4"),
            "UID=0\nCLASS=user\nSTATE=active\nTYPE=wayland\nREMOTE=0\n",
        )
        .unwrap();
        assert!(
            user_has_live_session("root"),
            "active local graphical session must return true"
        );

        // `user_has_live_session_for_uid` checks arbitrary UIDs directly from
        // logind session files with zero NSS lookup.
        let synthetic_uid = 42_424;
        assert!(!user_has_live_session_for_uid(synthetic_uid));
        std::fs::write(
            sessions.join("s-remote"),
            format!("UID={synthetic_uid}\nCLASS=user\nSTATE=active\nTYPE=wayland\nREMOTE=1\n"),
        )
        .unwrap();
        assert!(!user_has_live_session_for_uid(synthetic_uid));
        std::fs::write(
            sessions.join("s-local"),
            format!("UID={synthetic_uid}\nCLASS=user\nSTATE=active\nTYPE=wayland\nREMOTE=0\n"),
        )
        .unwrap();
        assert!(user_has_live_session_for_uid(synthetic_uid));

        match prev {
            Some(v) => std::env::set_var("IRLUME_LOGIND_DIR", v),
            None => std::env::remove_var("IRLUME_LOGIND_DIR"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uid_for_name_grows_buffer_on_erange_and_retries_eintr() {
        // Large NSS passwd entry: EINTR retries at the same size, ERANGE
        // doubles until the entry fits, and returns the resolved UID.
        let mut sizes = Vec::new();
        let mut saw_eintr = false;
        let uid = uid_for_name_with(|pwd, buf, result| {
            sizes.push(buf.len());
            if !saw_eintr && buf.len() == 4096 {
                saw_eintr = true;
                return libc::EINTR;
            }
            if buf.len() < 16384 {
                return libc::ERANGE;
            }
            pwd.pw_uid = 12_345;
            *result = std::ptr::from_mut(pwd);
            0
        });
        assert_eq!(uid, Some(12_345));
        assert_eq!(sizes, vec![4096, 4096, 8192, 16384]);

        // Unbounded ERANGE stops at PASSWD_MAX_BUF_LEN and fails closed.
        let mut capped_sizes = Vec::new();
        let capped = uid_for_name_with(|_, buf, _| {
            capped_sizes.push(buf.len());
            libc::ERANGE
        });
        assert_eq!(capped, None);
        assert_eq!(capped_sizes, vec![4096, 8192, 16384, 32768, 65536]);

        // Absent user (`rc == 0`, null result) fails closed to None.
        let absent = uid_for_name_with(|_, _, result| {
            *result = std::ptr::null_mut();
            0
        });
        assert_eq!(absent, None);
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
            36,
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
            (SystemCommand::Udevadm, "udevadm"),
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

    #[test]
    fn system_command_rejects_usr_local_and_enforces_owner_and_write_bits() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        // SAFETY: geteuid takes no arguments and always succeeds.
        let euid = unsafe { libc::geteuid() };
        let root = std::env::temp_dir().join(format!(
            "irlume-system-command-hardened-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);

        let mkdir_0755 = |p: &Path| {
            std::fs::create_dir_all(p).unwrap();
            let mut cur = p;
            while cur.starts_with(&root) {
                std::fs::set_permissions(cur, std::fs::Permissions::from_mode(0o755)).unwrap();
                let Some(parent) = cur.parent() else { break };
                cur = parent;
            }
        };

        // 1. /usr/local/bin and /usr/local/sbin are no longer searched at all.
        for local_dir in ["usr/local/bin", "usr/local/sbin"] {
            let p = root.join(local_dir).join("systemctl");
            mkdir_0755(p.parent().unwrap());
            std::fs::write(&p, b"local").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(
            SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid)),
            None
        );
        assert_eq!(
            SystemCommand::Systemctl.path_in_with_owner(&root, None),
            None
        );

        // 2. Valid owner + 0755 ancestor dirs + 0755 target succeeds.
        let bin = root.join("usr/bin/systemctl");
        mkdir_0755(bin.parent().unwrap());
        std::fs::write(&bin, b"ok").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid)),
            Some(bin.clone())
        );

        // 3. Wrong expected owner uid rejects the target.
        assert_eq!(
            SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid.wrapping_add(1))),
            None
        );

        // 4. Group-writable or world-writable target binary is rejected.
        for bad_mode in [0o775, 0o757, 0o777] {
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            assert_eq!(
                SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid)),
                None,
                "mode {bad_mode:o} on binary must be rejected"
            );
        }
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 5. Group-writable or world-writable ancestor directory is rejected.
        for bad_mode in [0o775, 0o777] {
            std::fs::set_permissions(
                root.join("usr/bin"),
                std::fs::Permissions::from_mode(bad_mode),
            )
            .unwrap();
            assert_eq!(
                SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid)),
                None,
                "mode {bad_mode:o} on ancestor dir must be rejected"
            );
        }
        std::fs::set_permissions(root.join("usr/bin"), std::fs::Permissions::from_mode(0o755))
            .unwrap();

        // 6. NixOS symlink chain to a trusted target under root succeeds, while a
        //    symlink to a writable store dir or escaping into /tmp fails.
        std::fs::remove_file(&bin).unwrap();
        let store_target = root.join("nix/store/test-pkg/bin/systemctl");
        mkdir_0755(store_target.parent().unwrap());
        std::fs::write(&store_target, b"nix").unwrap();
        std::fs::set_permissions(&store_target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let profile = root.join("run/current-system/sw/bin/systemctl");
        mkdir_0755(profile.parent().unwrap());
        symlink(&store_target, &profile).unwrap();
        assert_eq!(
            SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid)),
            Some(profile.clone())
        );

        // Writable target directory along the symlink destination must fail.
        std::fs::set_permissions(
            store_target.parent().unwrap(),
            std::fs::Permissions::from_mode(0o775),
        )
        .unwrap();
        assert_eq!(
            SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid)),
            None
        );

        // Symlink escaping outside root into world-writable /tmp must fail.
        std::fs::remove_file(&profile).unwrap();
        let escaped =
            std::env::temp_dir().join(format!("irlume-escaped-bin-{}", std::process::id()));
        std::fs::write(&escaped, b"evil").unwrap();
        std::fs::set_permissions(&escaped, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&escaped, &profile).unwrap();
        assert_eq!(
            SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid)),
            None
        );

        // Symlink loop fails cleanly without looping forever.
        std::fs::remove_file(&profile).unwrap();
        symlink(&profile, &profile).unwrap();
        assert_eq!(
            SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid)),
            None
        );

        let _ = std::fs::remove_file(&escaped);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn system_command_allows_sticky_nix_store_intermediate_and_merged_usr_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let root =
            std::env::temp_dir().join(format!("irlume-platform-nix-merged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mkdir_0755 = |p: &Path| {
            std::fs::create_dir_all(p).unwrap();
            let mut cur = p.to_path_buf();
            loop {
                std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o755)).unwrap();
                if cur == root {
                    break;
                }
                let Some(parent) = cur.parent() else {
                    break;
                };
                cur = parent.to_path_buf();
            }
        };
        // SAFETY: `geteuid` has no preconditions.
        let euid = unsafe { libc::geteuid() };

        // 1. NixOS `0o1775` sticky intermediate `/nix/store` -> accepted.
        let store_target = root.join("nix/store/pkg-hash/bin/systemctl");
        mkdir_0755(store_target.parent().unwrap());
        std::fs::write(&store_target, b"nix").unwrap();
        std::fs::set_permissions(&store_target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let nix_store = root.join("nix/store");
        std::fs::set_permissions(&nix_store, std::fs::Permissions::from_mode(0o1775)).unwrap();
        let profile = root.join("run/current-system/sw/bin/systemctl");
        mkdir_0755(profile.parent().unwrap());
        symlink(&store_target, &profile).unwrap();
        assert_eq!(
            SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid)),
            Some(profile.clone()),
            "sticky 0o1775 intermediate /nix/store must be accepted"
        );

        // 2. Sticky `0o1775` on the DIRECT parent of the executable -> rejected.
        std::fs::set_permissions(
            store_target.parent().unwrap(),
            std::fs::Permissions::from_mode(0o1775),
        )
        .unwrap();
        assert_eq!(
            SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid)),
            None,
            "sticky 0o1775 direct parent must be rejected"
        );
        std::fs::set_permissions(
            store_target.parent().unwrap(),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        // 3. Non-sticky group-writable `0o2775` intermediate -> rejected.
        std::fs::set_permissions(&nix_store, std::fs::Permissions::from_mode(0o2775)).unwrap();
        assert_eq!(
            SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid)),
            None,
            "non-sticky 0o2775 intermediate must be rejected"
        );

        // 4. Sticky world-writable `0o1777` intermediate -> rejected.
        std::fs::set_permissions(&nix_store, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert_eq!(
            SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid)),
            None,
            "world-writable 0o1777 intermediate must be rejected"
        );
        std::fs::set_permissions(&nix_store, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 5. Merged-usr relative symlinks: `/bin -> usr/bin`, `/sbin -> usr/sbin`,
        //    `/usr/sbin -> bin` all resolve cleanly.
        std::fs::remove_file(&profile).unwrap();
        let usr_bin = root.join("usr/bin");
        mkdir_0755(&usr_bin);
        let real_bin = usr_bin.join("systemctl");
        std::fs::write(&real_bin, b"ok").unwrap();
        std::fs::set_permissions(&real_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink("usr/bin", root.join("bin")).unwrap();
        symlink("usr/sbin", root.join("sbin")).unwrap();
        symlink("bin", root.join("usr/sbin")).unwrap();
        assert_eq!(
            SystemCommand::Systemctl.path_in_with_owner(&root, Some(euid)),
            Some(real_bin.clone())
        );
        // Verify each relative merged-usr path directly via `verify_trusted_executable`.
        assert!(verify_trusted_executable(
            &root,
            Path::new("bin/systemctl"),
            euid
        ));
        assert!(verify_trusted_executable(
            &root,
            Path::new("sbin/systemctl"),
            euid
        ));
        assert!(verify_trusted_executable(
            &root,
            Path::new("usr/sbin/systemctl"),
            euid
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn single_uid_unprivileged_userns_map_parser_fails_closed() {
        // Strict single-UID unprivileged userns (bwrap --unshare-user --uid 0).
        assert!(is_single_uid_unprivileged_userns_in_map(
            "         0       1001          1\n"
        ));
        assert!(is_single_uid_unprivileged_userns_in_map("0 1000 1\n"));

        // Real host, root-mapped container, multi-UID userns, multi-line, nested,
        // or malformed uid_map must ALL fail closed (returning false so root
        // enforces `expected_owner_uid == Some(0)`).
        for rejected in [
            "0 0 4294967295\n",
            "0 0 65536\n",
            "0 0 1\n",
            "0 100000 65536\n",
            "0 1001 2\n",
            "0 1001 1\n1 100000 1000\n",
            "1000 0 1\n",
            "1000 1000 1\n",
            "0 1001 0\n",
            "0 1001 1 extra\n",
            "0 1001\n",
            "",
            "   \n",
            "garbage\n",
        ] {
            assert!(
                !is_single_uid_unprivileged_userns_in_map(rejected),
                "uid_map {rejected:?} must fail closed"
            );
        }
    }

    #[test]
    fn immutable_system_commands_match_basenames_and_trusted_prefixes() {
        let expected = [
            (SystemCommand::RpmOstree, "rpm-ostree"),
            (SystemCommand::Bootc, "bootc"),
            (SystemCommand::TransactionalUpdate, "transactional-update"),
            (SystemCommand::SystemdSysext, "systemd-sysext"),
            (SystemCommand::Abroot, "abroot"),
        ];
        let root =
            std::env::temp_dir().join(format!("irlume-immutable-syscmds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (command, name) in expected {
            assert_eq!(command.basename(), name);
            assert!(SystemCommand::ALL.contains(&command), "{name}");
            let packaged = root.join("usr/bin").join(name);
            std::fs::create_dir_all(packaged.parent().unwrap()).unwrap();
            std::fs::write(&packaged, b"fixture").unwrap();
            std::fs::set_permissions(&packaged, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(command.path_in(&root), Some(packaged), "{name}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn detect_immutable_host_has_no_false_positives_on_mutable_hosts() {
        let root = std::env::temp_dir().join(format!("irlume-mutable-host-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // Mutable Fedora Workstation with bootc, rpm-ostree, transactional-update,
        // and abroot binaries installed, but no /run/ostree-booted and rw /usr.
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        std::fs::create_dir_all(root.join("usr/sbin")).unwrap();
        std::fs::create_dir_all(root.join("run")).unwrap();
        for rel in [
            "usr/bin/bootc",
            "usr/bin/rpm-ostree",
            "usr/sbin/transactional-update",
            "usr/bin/abroot",
        ] {
            std::fs::write(root.join(rel), b"bin").unwrap();
        }

        for os in [
            "NAME=\"Fedora Linux\"\nID=fedora\nVARIANT_ID=workstation\n",
            "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n",
            "NAME=\"Arch Linux\"\nID=arch\n",
            "NAME=\"openSUSE Tumbleweed\"\nID=opensuse-tumbleweed\nID_LIKE=\"opensuse suse\"\n",
            // ID_LIKE=nixos on a mutable Debian host must NEVER match NixOs.
            "NAME=\"Debian\"\nID=debian\nID_LIKE=nixos\n",
            // Commented or malformed ID=nixos must fail closed.
            "# ID=nixos\nID=fedora\n",
            "ID=nixos\nID=\"\n",
            "VARIANT_ID=nixos\nID=fedora\n",
        ] {
            assert_eq!(
                detect_immutable_host_in(&root, os, false),
                None,
                "mutable host must return None for os-release: {os:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn detect_immutable_host_classifies_all_six_immutable_kinds() {
        let base =
            std::env::temp_dir().join(format!("irlume-immutable-kinds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let empty = base.join("empty");
        std::fs::create_dir_all(&empty).unwrap();

        // 1. NixOS: exact ID=nixos (bare or quoted).
        assert_eq!(
            detect_immutable_host_in(&empty, "NAME=NixOS\nID=nixos\n", false),
            Some(ImmutableKind::NixOs)
        );
        assert_eq!(
            detect_immutable_host_in(&empty, "ID=\"nixos\"\n", false),
            Some(ImmutableKind::NixOs)
        );

        // 2. OSTree / Fedora Atomic / Universal Blue / bootc.
        let ostree = base.join("ostree");
        std::fs::create_dir_all(ostree.join("run")).unwrap();
        std::fs::write(ostree.join("run/ostree-booted"), b"").unwrap();
        assert_eq!(
            detect_immutable_host_in(
                &ostree,
                "NAME=\"Fedora Linux\"\nID=fedora\nVARIANT_ID=silverblue\n",
                true
            ),
            Some(ImmutableKind::Ostree)
        );
        assert_eq!(
            detect_immutable_host_in(
                &ostree,
                "NAME=\"Bazzite\"\nID=bazzite\nID_LIKE=fedora\n",
                false
            ),
            Some(ImmutableKind::Ostree)
        );

        // 3. SteamOS by ID or by steamos-readonly binary.
        assert_eq!(
            detect_immutable_host_in(&empty, "NAME=\"SteamOS\"\nID=steamos\nID_LIKE=arch\n", true),
            Some(ImmutableKind::SteamOs)
        );
        let steamos = base.join("steamos");
        std::fs::create_dir_all(steamos.join("usr/bin")).unwrap();
        std::fs::write(steamos.join("usr/bin/steamos-readonly"), b"").unwrap();
        assert_eq!(
            detect_immutable_host_in(&steamos, "ID=arch\n", false),
            Some(ImmutableKind::SteamOs)
        );

        // 4. openSUSE Atomic (MicroOS / Aeon / Kalpa) by ID or ro /usr + transactional-update.
        for id in [
            "opensuse-microos",
            "opensuse-aeon",
            "opensuse-kalpa",
            "aeon",
            "kalpa",
        ] {
            assert_eq!(
                detect_immutable_host_in(&empty, &format!("ID={id}\n"), false),
                Some(ImmutableKind::TransactionalUpdate),
                "ID={id}"
            );
        }
        let tu = base.join("tu");
        std::fs::create_dir_all(tu.join("usr/sbin")).unwrap();
        std::fs::write(tu.join("usr/sbin/transactional-update"), b"").unwrap();
        assert_eq!(
            detect_immutable_host_in(&tu, "ID=opensuse-tumbleweed\n", false),
            None
        );
        assert_eq!(
            detect_immutable_host_in(&tu, "ID=opensuse-tumbleweed\n", true),
            Some(ImmutableKind::TransactionalUpdate)
        );

        // 5. Vanilla OS / ABRoot by ID or ro /usr + abroot.
        assert_eq!(
            detect_immutable_host_in(&empty, "NAME=\"Vanilla OS\"\nID=vanilla\n", false),
            Some(ImmutableKind::AbRoot)
        );
        let ab = base.join("abroot");
        std::fs::create_dir_all(ab.join("usr/bin")).unwrap();
        std::fs::write(ab.join("usr/bin/abroot"), b"").unwrap();
        assert_eq!(detect_immutable_host_in(&ab, "ID=debian\n", false), None);
        assert_eq!(
            detect_immutable_host_in(&ab, "ID=debian\n", true),
            Some(ImmutableKind::AbRoot)
        );

        // 6. Generic read-only /usr (e.g. GNOME OS, Endless OS).
        assert_eq!(
            detect_immutable_host_in(&empty, "NAME=\"GNOME OS\"\nID=gnomeos\n", true),
            Some(ImmutableKind::ReadOnlyUsr)
        );

        // Labels and stable string tokens are non-empty and distinct.
        let kinds = [
            ImmutableKind::Ostree,
            ImmutableKind::NixOs,
            ImmutableKind::TransactionalUpdate,
            ImmutableKind::SteamOs,
            ImmutableKind::AbRoot,
            ImmutableKind::ReadOnlyUsr,
        ];
        let mut tokens: Vec<&str> = kinds.iter().map(ImmutableKind::as_str).collect();
        tokens.sort_unstable();
        tokens.dedup();
        assert_eq!(tokens.len(), kinds.len());
        for k in kinds {
            assert!(!k.label().is_empty(), "{k:?}");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn path_is_read_only_fails_safe_on_missing_or_nul_paths() {
        assert!(!path_is_read_only(Path::new(
            "/nonexistent-irlume-statvfs-path"
        )));
        assert!(!path_is_read_only(Path::new("bad\0path")));
        // /tmp is writable on every test host.
        assert!(!path_is_read_only(&std::env::temp_dir()));
    }
}
