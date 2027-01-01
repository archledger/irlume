// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const COVERAGE_DIR: &str = "llvm-profiles";

fn coverage_output_path(root: &Path, profile: &Path) -> std::io::Result<PathBuf> {
    let name = profile.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "missing LLVM profile filename",
        )
    })?;
    let directory = root.join(COVERAGE_DIR);
    std::fs::create_dir_all(&directory)?;
    // Separate test processes can also live in separate PID namespaces, with
    // identical PIDs. A nonce distinguishes every invocation while retaining
    // LLVM's %p/%m merge patterns. Collection refuses any accidental collision.
    let mut unique =
        std::ffi::OsString::from(format!("namespace-{:032x}-", rand::random::<u128>()));
    unique.push(name);
    Ok(directory.join(unique))
}

fn collect_coverage(root: &Path, profile: &Path) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let open_directory = |path: &Path| {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
    };
    let root_fd = open_directory(root)?;
    let directory = PathBuf::from(format!(
        "/proc/self/fd/{}/{}",
        root_fd.as_raw_fd(),
        COVERAGE_DIR
    ));
    let directory_fd = match open_directory(&directory) {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    // Keep reads and unlinks anchored to the validated directory, even if its
    // child-visible name is replaced. Never follow child-provided symlinks.
    let entries = std::fs::read_dir(format!("/proc/self/fd/{}", directory_fd.as_raw_fd()))?;
    let destination = profile
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(destination)?;
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "LLVM profile is not a regular file",
            ));
        }
        let mut source = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(entry.path())?;
        if !source.metadata()?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "LLVM profile changed to a non-regular file",
            ));
        }
        let mut target = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination.join(entry.file_name()))?;
        // The fixture and coverage target may be on different filesystems.
        // Never overwrite another invocation's counters or delete the source
        // until its complete copy succeeded.
        std::io::copy(&mut source, &mut target)?;
        target.flush()?;
        std::fs::remove_file(entry.path())?;
    }
    std::fs::remove_dir(directory)
}

/// Preserve namespace profiles before deleting a completed fixture. The test
/// process keeps its inherited LLVM_PROFILE_FILE; only child commands override
/// it. cargo-llvm-cov collects *.profraw directly in that original directory.
pub(crate) fn remove_sandbox(root: &Path) -> std::io::Result<()> {
    let profiles_exist = match std::fs::symlink_metadata(root.join(COVERAGE_DIR)) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error),
    };
    if profiles_exist {
        let profile = std::env::var_os("LLVM_PROFILE_FILE").ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "LLVM_PROFILE_FILE removed before fixture cleanup",
            )
        })?;
        collect_coverage(root, Path::new(&profile))?;
    }
    std::fs::remove_dir_all(root)
}

/// Fail a successful test on cleanup errors, but preserve an existing panic
/// rather than aborting the test process with a second panic from Drop.
pub(crate) fn cleanup_sandbox(root: &Path) {
    if let Err(error) = remove_sandbox(root) {
        let message = format!("retained fixture {}: {error}", root.display());
        if std::thread::panicking() {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr().lock(), "{message}");
        } else {
            panic!("{message}");
        }
    }
}

/// Run the CLI as namespace-root with a private fixed `/usr/bin`, so code that
/// deliberately ignores PATH cannot reach the host's privileged tools. Each
/// directory in `hidden` that exists on the host is covered by an empty tmpfs,
/// so a test can present a machine without what the host ships there (a PAM
/// service, say); installed host irlume directories are hidden the same way
/// when present. Each `(source, destination)` in `binds` puts a test's own
/// directory at a fixed system path, writable, so the CLI works on fixture
/// PAM files where it looks for the real ones, even on top of a hidden path.
pub(crate) fn isolated_root_command(
    root: &Path,
    bin: &str,
    args: &[&str],
    tools: &[&str],
    hidden: &[&str],
    binds: &[(&Path, &str)],
) -> Command {
    namespace_command(root, bin, args, tools, hidden, binds, Namespace::Private)
}

/// Private namespace with CAP_SYS_ADMIN in its own user namespace only, for
/// executing the session view-detachment module. The host root stays read-only.
#[allow(
    dead_code,
    reason = "only LightDM namespace tests use the mount capability"
)]
pub(crate) fn isolated_mount_root_command(
    root: &Path,
    bin: &str,
    args: &[&str],
    tools: &[&str],
    hidden: &[&str],
    binds: &[(&Path, &str)],
) -> Command {
    namespace_command(root, bin, args, tools, hidden, binds, Namespace::Mount)
}

/// Like [`isolated_root_command`], but preserves the invoking user's UID/GID
/// inside the user namespace (no `--uid 0`) while still supplying private fixed
/// `/usr/bin/<tool>` binds so non-root tests can mock fixed-prefix tools like
/// `busctl` without relying on `PATH`.
#[allow(
    dead_code,
    reason = "used by non-root Secret Service integration tests only"
)]
pub(crate) fn isolated_user_command(
    root: &Path,
    bin: &str,
    args: &[&str],
    tools: &[&str],
    hidden: &[&str],
    binds: &[(&Path, &str)],
) -> Command {
    namespace_command(root, bin, args, tools, hidden, binds, Namespace::User)
}

/// [`isolated_user_command`] in the host's PID namespace, for non-root session
/// tests that inspect `/proc/<pid>/cmdline` of a host fixture process via
/// `SO_PEERCRED`.
#[allow(
    dead_code,
    reason = "used by non-root GNOME keyring session integration test only"
)]
pub(crate) fn isolated_user_command_with_host_pids(
    root: &Path,
    bin: &str,
    args: &[&str],
    tools: &[&str],
    hidden: &[&str],
    binds: &[(&Path, &str)],
) -> Command {
    namespace_command(
        root,
        bin,
        args,
        tools,
        hidden,
        binds,
        Namespace::UserHostPids,
    )
}

/// Where the namespace sees the whole host root, read-only, while a missing
/// destination's parent is rebuilt ([`rebuild_parent`]).
const HOST_VIEW: &str = "/run/irlume-test-host";

/// Host directories owned by an installed irlume package. Covered by an empty
/// tmpfs when present on the host so an installed receipt, backend selection,
/// payload or login recipe does not leak through `--ro-bind / /`.
const HOST_INSTALL_DIRS: [&str; 4] = [
    "/usr/share/irlume",
    "/usr/local/share/irlume",
    "/usr/lib/irlume",
    "/etc/irlume",
];

/// Host PAM security directories that may carry a real `pam_irlume.so` on the
/// machine running tests. Hiding them lets isolated login tests control
/// whether `pam_irlume.so` is present hermetically across Arch and Ubuntu CI.
#[allow(
    dead_code,
    reason = "used by login wiring integration test binaries only"
)]
pub(crate) const PAM_SECURITY_DIRS: [&str; 8] = [
    "/usr/lib/security",
    "/usr/lib64/security",
    "/lib/security",
    "/lib64/security",
    "/usr/lib/x86_64-linux-gnu/security",
    "/lib/x86_64-linux-gnu/security",
    "/usr/lib/aarch64-linux-gnu/security",
    "/lib/aarch64-linux-gnu/security",
];

/// Create a fixture security directory holding a stub regular `pam_irlume.so`
/// so isolated `login enable` / `login reconcile` tests pass even when the
/// host running tests does not have `pam_irlume.so` installed.
#[allow(
    dead_code,
    reason = "used by login wiring integration test binaries only"
)]
pub(crate) fn stub_pam_security_dir(root: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = root.join("pam-security");
    std::fs::create_dir_all(&dir).expect("create stub pam security dir");
    let module = dir.join("pam_irlume.so");
    std::fs::write(&module, b"\x7fELFstub-pam-irlume").expect("write stub pam_irlume.so");
    std::fs::set_permissions(&module, std::fs::Permissions::from_mode(0o644))
        .expect("chmod stub pam_irlume.so");
    dir
}

/// Canonicalize each existing directory to hide, dropping absent paths (which
/// stay absent under the read-only root and cannot be tmpfs mount points) and
/// collapsing duplicates or nested subdirectories already covered by an outer
/// hidden tmpfs.
fn resolve_hidden_dirs(dirs: &[&str], extra: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = dirs
        .iter()
        .filter_map(|dir| std::fs::canonicalize(dir).ok())
        .filter(|canonical| canonical.is_dir())
        .chain(extra)
        .collect();
    candidates.sort_by(|a, b| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then(a.cmp(b))
    });
    let mut resolved: Vec<PathBuf> = Vec::new();
    for dir in candidates {
        if !resolved.iter().any(|outer| dir.starts_with(outer)) {
            resolved.push(dir);
        }
    }
    resolved
}

/// Whether `path` lies inside `/run` or a hidden directory, which are mounted
/// as writable tmpfs layers before `binds` run.
fn covered_by_tmpfs(path: &Path, hidden: &[PathBuf]) -> bool {
    if path.starts_with("/run") || hidden.iter().any(|dir| path.starts_with(dir)) {
        return true;
    }
    path.ancestors()
        .find_map(|ancestor| std::fs::canonicalize(ancestor).ok())
        .is_some_and(|canonical| hidden.iter().any(|dir| canonical.starts_with(dir)))
}

/// Give the missing destinations under one host `parent` somewhere to be
/// created, without hiding anything else there.
///
/// A destination the host lacks (Debian and Ubuntu have no `/usr/lib/pam.d`)
/// cannot become a mount point under the read-only root. A directory built in
/// the sandbox is mounted over `parent`: one symlink per host entry, pointing
/// into the read-only view of the whole host root at [`HOST_VIEW`] (a host
/// symlink is copied with its own target, so a relative one such as
/// `../lib32/ld-linux.so.2` still resolves from `parent`, and a relative link
/// deeper in a host directory, which is reached through the view, climbs
/// within the view as it does on the host), a real
/// directory for each missing destination, and a real directory for each
/// later mount directly below `parent`, including a rebuilt parent nested in
/// this one, so that mount lands in the rebuilt parent rather than through a
/// symlink into the read-only host view. Re-binding every host entry instead
/// took three arguments per entry and exceeded bubblewrap's 9000 on hosts
/// whose `/usr/lib` holds thousands of entries (Arch, CachyOS).
fn rebuild_parent(
    command: &mut Command,
    root: &Path,
    parent: &Path,
    missing: &[&str],
    later: &[PathBuf],
    file_destinations: &[PathBuf],
) {
    assert!(parent != Path::new("/"), "a destination below a directory");
    let below_root = parent.strip_prefix("/").expect("an absolute destination");
    // The view reached from inside `parent`: bubblewrap 0.9 (Ubuntu 24.04)
    // creates later mount points before it pivots into the new root, where an
    // absolute link into /run resolves on the host and fails; a relative one
    // resolves inside the new root either way.
    let up: PathBuf = below_root.components().map(|_| "..").collect();
    let relative_view = up
        .join(HOST_VIEW.strip_prefix('/').expect("an absolute view"))
        .join(below_root);
    let built = root.join("namespace-parents").join(below_root);
    let _ = std::fs::remove_dir_all(&built);
    std::fs::create_dir_all(&built).expect("create the rebuilt parent");
    let mut real_entries: Vec<std::ffi::OsString> = Vec::new();
    for destination in missing {
        let name = Path::new(destination)
            .file_name()
            .expect("a named destination")
            .to_owned();
        if !real_entries.contains(&name) {
            real_entries.push(name);
        }
    }
    for mount in later {
        if mount.parent() == Some(parent) {
            let name = mount.file_name().expect("a named mount").to_owned();
            if !real_entries.contains(&name) {
                real_entries.push(name);
            }
        }
    }
    let entries = match std::fs::read_dir(parent) {
        Ok(entries) => Some(entries),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // A wholly absent parent has no host entries to preserve. A
            // dangling link, including an ancestor, must not become empty.
            for ancestor in parent.ancestors() {
                match std::fs::symlink_metadata(ancestor) {
                    Ok(_) => {
                        assert!(
                            ancestor.is_dir(),
                            "a directory ancestor, not a dangling link"
                        );
                        break;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => panic!("read the destination's ancestor: {error}"),
                }
            }
            None
        }
        Err(error) => panic!("read the destination's parent: {error}"),
    };
    for entry in entries.into_iter().flatten() {
        let entry = entry.expect("a directory entry");
        let name = entry.file_name();
        if !real_entries.contains(&name) {
            let target =
                std::fs::read_link(entry.path()).unwrap_or_else(|_| relative_view.join(&name));
            std::os::unix::fs::symlink(target, built.join(&name))
                .expect("link a host entry into the rebuilt parent");
        }
    }
    for name in &real_entries {
        let mount_target = parent.join(name);
        if file_destinations.iter().any(|p| p == &mount_target) {
            std::fs::File::create(built.join(name)).expect("create a file mount point");
        } else {
            std::fs::create_dir_all(built.join(name)).expect("create a mount point");
        }
    }
    command.args([
        "--ro-bind",
        built.to_str().unwrap(),
        parent.to_str().unwrap(),
    ]);
}

enum Namespace {
    Private,
    HostPids,
    Mount,
    User,
    UserHostPids,
}

fn namespace_command(
    root: &Path,
    bin: &str,
    args: &[&str],
    tools: &[&str],
    hidden: &[&str],
    binds: &[(&Path, &str)],
    mode: Namespace,
) -> Command {
    let unshare_pid = !matches!(mode, Namespace::HostPids | Namespace::UserHostPids);
    let as_root = !matches!(mode, Namespace::User | Namespace::UserHostPids);
    let shell = std::fs::canonicalize("/bin/sh").expect("resolve /bin/sh for sandbox");
    let usr_bin = std::fs::canonicalize("/usr/bin").expect("resolve /usr/bin for sandbox");
    let bin_dir = std::fs::canonicalize("/bin").expect("resolve /bin for sandbox");
    let mut masked = Vec::new();
    for prefix in [
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
    ] {
        // Bubblewrap refuses a mount whose destination spelling is a symlink.
        // Canonicalising also deduplicates usr-merge aliases onto the directory
        // they share. An absent optional prefix stays absent under the read-only
        // root and therefore needs no mount.
        if let Ok(canonical) = std::fs::canonicalize(prefix) {
            if canonical.is_dir() && !masked.contains(&canonical) {
                masked.push(canonical);
            }
        }
    }
    let mut command = Command::new("/usr/bin/bwrap");
    command.args(["--die-with-parent", "--unshare-user"]);
    if as_root {
        command.args(["--uid", "0", "--gid", "0"]);
    }
    command
        .args([
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup-try",
            "--ro-bind",
            "/",
            "/",
        ])
        .args(["--tmpfs", "/run"]);
    // The namespace's root gets an empty home of its own. The host's /root
    // belongs to a uid outside the namespace, so a command that looks for
    // per-account state there (uninstall and the login guards read every
    // account's ~/.local/share/irlume) would otherwise meet a permission
    // error no real root does, and refuse.
    if Path::new("/root").is_dir() {
        command.args(["--tmpfs", "/root"]);
    }
    if unshare_pid {
        command.arg("--unshare-pid");
    }
    // A bind to a destination the host lacks rebuilds its parent
    // (`rebuild_parent`), which would cover a hidden directory or an earlier
    // bind below that parent. Those parents go first, then hidden tmpfs
    // layers, then all explicit binds so a caller's bind onto or inside a
    // hidden directory always lands on top.
    let (missing, present): (Vec<_>, Vec<_>) = binds.iter().partition(|(source, destination)| {
        if source.is_file() {
            !Path::new(destination).is_file()
        } else {
            !Path::new(destination).is_dir()
        }
    });
    // Same canonical spelling rule as the tool prefixes below; a directory the
    // host lacks is already absent under the read-only root. Installed host
    // irlume directories and unreadable account homes (whose owners sit outside
    // the namespace, like /root) are emptied alongside caller-requested hides.
    let mut all_hidden = Vec::with_capacity(hidden.len() + HOST_INSTALL_DIRS.len());
    all_hidden.extend_from_slice(hidden);
    all_hidden.extend_from_slice(&HOST_INSTALL_DIRS);
    let hidden = resolve_hidden_dirs(&all_hidden, unreadable_account_homes());
    let mut parents: Vec<(PathBuf, Vec<&str>)> = Vec::new();
    for (_, destination) in &missing {
        let parent = Path::new(destination)
            .parent()
            .expect("a destination below /");
        // /run and hidden directories are fresh writable tmpfs layers.
        // Rebuilding them from host entries would expose host files behind a
        // read-only parent bind instead of mounting inside the tmpfs.
        if covered_by_tmpfs(parent, &hidden) {
            continue;
        }
        match parents.iter_mut().find(|(p, _)| p == parent) {
            Some((_, names)) => names.push(destination),
            None => parents.push((parent.to_path_buf(), vec![destination])),
        }
    }
    // If a rebuilt parent is an ancestor of any later mount (hidden, present,
    // masked, or another rebuilt parent), also rebuild every intermediate
    // directory between them so the later mount lands on a real directory
    // rather than through a symlink into HOST_VIEW.
    let initial_parents: Vec<PathBuf> = parents
        .iter()
        .map(|(p, _)| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();
    let descendants: Vec<PathBuf> = hidden
        .iter()
        .cloned()
        .chain(
            present
                .iter()
                .map(|(_, destination)| PathBuf::from(destination)),
        )
        .chain(masked.iter().cloned())
        .chain(parents.iter().map(|(parent, _)| parent.clone()))
        .collect();
    for mount in &descendants {
        let mut cursor = mount.parent();
        let mut intermediates = Vec::new();
        while let Some(ancestor) = cursor {
            if initial_parents.iter().any(|p| p == ancestor) {
                for dir in intermediates {
                    if !parents.iter().any(|(p, _)| p == &dir) {
                        parents.push((dir, Vec::new()));
                    }
                }
                break;
            }
            intermediates.push(ancestor.to_path_buf());
            cursor = ancestor.parent();
        }
    }
    // An ancestor is rebuilt before a parent nested in it, and keeps a real
    // directory for it (`/etc` before `/etc/systemd` when both `/etc/pam.d`
    // and `/etc/systemd/system` are missing).
    parents.sort_by_key(|(parent, _)| parent.components().count());
    let later: Vec<PathBuf> = hidden
        .iter()
        .cloned()
        .chain(
            present
                .iter()
                .map(|(_, destination)| PathBuf::from(destination)),
        )
        .chain(masked.iter().cloned())
        .chain(parents.iter().map(|(parent, _)| parent.clone()))
        .collect();
    let file_destinations: Vec<PathBuf> = binds
        .iter()
        .filter(|(source, _)| source.is_file())
        .map(|(_, destination)| PathBuf::from(destination))
        .collect();
    if !parents.is_empty() {
        command.args(["--ro-bind", "/", HOST_VIEW]);
    }
    for (parent, names) in &parents {
        rebuild_parent(
            &mut command,
            root,
            parent,
            names,
            &later,
            &file_destinations,
        );
    }
    for dir in &hidden {
        command.args(["--tmpfs", dir.to_str().unwrap()]);
    }
    for (source, destination) in binds {
        let parent = Path::new(destination)
            .parent()
            .expect("a destination below /");
        if covered_by_tmpfs(parent, &hidden) {
            command.args(["--dir", parent.to_str().unwrap()]);
        }
        command.args(["--bind", source.to_str().unwrap(), destination]);
    }
    for prefix in masked {
        command.args(["--tmpfs", prefix.to_str().unwrap()]);
    }
    for destination in shell_bind_destinations(&usr_bin, &bin_dir) {
        command.args(["--ro-bind", shell.to_str().unwrap(), destination]);
    }
    for tool in tools {
        let fake = root.join("bin").join(tool);
        assert!(fake.is_file(), "missing sandbox fake: {}", fake.display());
        command
            .args(["--ro-bind", fake.to_str().unwrap()])
            .arg(format!("/usr/bin/{tool}"));
    }
    command.args(["--dev", "/dev"]);
    // A fresh procfs needs a PID namespace of its own; otherwise the host's
    // `/proc`, read-only under the root bind, stays in place.
    if unshare_pid {
        command.args(["--proc", "/proc"]);
    }
    if matches!(mode, Namespace::Mount) {
        command.args(["--cap-add", "CAP_SYS_ADMIN"]);
    }
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env(
            "LLVM_PROFILE_FILE",
            coverage_output_path(root, Path::new(&profile))
                .expect("prepare private LLVM profile output"),
        );
    }
    command
        .args(["--bind", root.to_str().unwrap(), root.to_str().unwrap()])
        .args(["--chdir", root.join("work").to_str().unwrap(), "--", bin])
        .args(args)
        .env("PATH", "/usr/bin")
        .env("IRLUME_SOCKET", root.join("no-daemon.sock"))
        .env("IRLUME_CONFIG_DIR", root.join("cfg"))
        .env("IRLUME_STATE_DIR", root.join("state"))
        .env("IRLUME_KEYRING_DIR", root.join("keyring"))
        .env(
            "IRLUME_TEMPLATE_KEY_DIR",
            root.join("state").join("template-keys"),
        )
        .env("IRLUME_METHOD_CONF", root.join("cfg").join("method"))
        .env_remove("IRLUME_DEV")
        .env_remove("IRLUME_CONSENT_GESTURE")
        .env_remove("ORT_DYLIB_PATH")
        .env_remove("IRLUME_MODEL")
        .env_remove("IRLUME_DET_MODEL")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// The homes of the accounts uninstall sweeps (uid 1000 to 60000, as
/// `human_accounts_in` reads `/etc/passwd`) that this process cannot list.
fn unreadable_account_homes() -> Vec<PathBuf> {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let mut homes: Vec<PathBuf> = Vec::new();
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        let (Some(uid), Some(home)) = (fields.get(2), fields.get(5)) else {
            continue;
        };
        if !uid
            .parse::<u32>()
            .is_ok_and(|uid| (1000..=60000).contains(&uid))
        {
            continue;
        }
        let Ok(canonical) = std::fs::canonicalize(home) else {
            continue;
        };
        if canonical.is_dir()
            && canonical != Path::new("/")
            && std::fs::read_dir(&canonical)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
            && !homes.contains(&canonical)
        {
            homes.push(canonical);
        }
    }
    homes
}

/// Fixture scripts use `#!/bin/sh`. A split `/bin` needs its own restored
/// interpreter; usr-merge reaches the `/usr/bin/sh` bind through the alias.
pub(crate) fn shell_bind_destinations(usr_bin: &Path, bin: &Path) -> &'static [&'static str] {
    if usr_bin == bin {
        &["/usr/bin/sh"]
    } else {
        &["/usr/bin/sh", "/bin/sh"]
    }
}

/// Prove the namespace contains none of the resolver's closed command set when
/// no fixtures are supplied, and only fixture aliases when they are supplied.
pub(crate) fn assert_system_command_isolation(root: &Path, tools: &[&str]) {
    const CLOSED: [&str; 5] = [
        "loginctl",
        "gnome-shell",
        "semodule",
        "systemctl",
        "restorecon",
    ];
    let supplied = tools.join(" ");
    let script = format!(
        r#"
set -eu
for name in {}; do
    expected=0
    case " {} " in *" $name "*) expected=1;; esac
    found=0
    for dir in /usr/bin /usr/sbin /bin /sbin /usr/local/bin /usr/local/sbin /run/current-system/sw/bin; do
        candidate="$dir/$name"
        if [ -e "$candidate" ]; then
            [ "$expected" -eq 1 ]
            [ "$candidate" -ef "/usr/bin/$name" ]
            found=1
        fi
    done
    [ "$found" -eq "$expected" ]
done
for name in {}; do
    "/usr/bin/$name" >/dev/null
done
"#,
        CLOSED.join(" "),
        supplied,
        supplied,
    );
    let output = namespace_command(
        root,
        "/usr/bin/sh",
        &["-c", &script],
        tools,
        &[],
        &[],
        Namespace::Private,
    )
    .output()
    .expect("spawn isolated command-path assertion");
    assert!(
        output.status.success(),
        "isolated command-path assertion failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(test)]
mod parent_tests {
    use super::*;

    #[test]
    fn coverage_names_do_not_collide_between_pid_namespaces() {
        const CHILD: &str = "IRLUME_TEST_COVERAGE_NAME_CHILD";
        if let Some(root) = std::env::var_os(CHILD) {
            let profile =
                coverage_output_path(Path::new(&root), Path::new("probe.profraw")).unwrap();
            println!(
                "profile-name:{}",
                profile.file_name().unwrap().to_str().unwrap()
            );
            println!("profile-pid:{}", std::process::id());
            return;
        }
        let fixture = Fixture::new();
        std::fs::create_dir(fixture.0.join("work")).unwrap();
        let binary = std::env::current_exe().unwrap();
        let test = format!(
            "{}::coverage_names_do_not_collide_between_pid_namespaces",
            module_path!().split_once("::").unwrap().1
        );
        let mut names = Vec::new();
        let mut pids = Vec::new();
        for _ in 0..2 {
            let output = isolated_root_command(
                &fixture.0,
                binary.to_str().unwrap(),
                &["--exact", &test, "--nocapture"],
                &[],
                &[],
                &[],
            )
            .env(CHILD, fixture.0.join("names"))
            .output()
            .unwrap();
            assert!(output.status.success(), "{output:?}");
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("1 passed; 0 failed; 0 ignored"), "{text}");
            names.push(
                text.lines()
                    .find_map(|line| line.strip_prefix("profile-name:"))
                    .unwrap()
                    .to_owned(),
            );
            pids.push(
                text.lines()
                    .find_map(|line| line.strip_prefix("profile-pid:"))
                    .unwrap()
                    .to_owned(),
            );
        }
        assert_eq!(pids[0], pids[1], "the two namespaces must reuse their PID");
        assert_ne!(
            names[0], names[1],
            "different test processes need distinct profile names"
        );
    }

    #[test]
    fn instrumented_namespaces_keep_profiles_and_the_host_read_only() {
        let fixture = Fixture::new();
        let sandbox = fixture.0.join("sandbox");
        let destination = fixture.0.join("profiles");
        std::fs::create_dir_all(sandbox.join("work")).unwrap();
        std::fs::create_dir(&destination).unwrap();
        let source = fixture.0.join("probe.rs");
        let binary = fixture.0.join("probe");
        let outside = fixture.0.join("host-file");
        std::fs::write(&outside, "unchanged").unwrap();
        std::fs::write(
            &source,
            r#"
            fn main() {
                assert!(std::fs::write(std::env::args().nth(1).unwrap(), "changed").is_err());
                println!("instrumented child");
            }
        "#,
        )
        .unwrap();
        let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args(["-C", "instrument-coverage"])
            .arg(&source)
            .arg("-o")
            .arg(&binary)
            .output()
            .unwrap();
        assert!(built.status.success(), "{built:?}");
        let profile = destination.join("probe-%p-%m.profraw");
        for mode in [Namespace::Private, Namespace::HostPids, Namespace::Mount] {
            let output_path = coverage_output_path(&sandbox, &profile).unwrap();
            let output = namespace_command(
                &sandbox,
                binary.to_str().unwrap(),
                &[outside.to_str().unwrap()],
                &[],
                &[],
                &[],
                mode,
            )
            .env("LLVM_PROFILE_FILE", output_path)
            .output()
            .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(output.stderr.is_empty(), "{output:?}");
            assert_eq!(output.stdout, b"instrumented child\n");
        }
        collect_coverage(&sandbox, &profile).unwrap();
        std::fs::remove_dir_all(&sandbox).unwrap();
        let profiles: Vec<_> = std::fs::read_dir(&destination).unwrap().collect();
        assert_eq!(profiles.len(), 3, "each invocation keeps its own counters");
        for profile in profiles {
            let profile = profile.unwrap();
            assert_eq!(profile.path().extension().unwrap(), "profraw");
            assert!(profile.metadata().unwrap().len() > 0);
        }
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "unchanged");
    }

    #[test]
    fn coverage_collection_refuses_collisions_and_keeps_source_bytes() {
        let fixture = Fixture::new();
        let sandbox = fixture.0.join("sandbox");
        let destination = fixture.0.join("profiles");
        std::fs::create_dir(&destination).unwrap();
        let profile = destination.join("probe.profraw");
        let source = coverage_output_path(&sandbox, &profile).unwrap();
        std::fs::write(&source, "new counters").unwrap();
        let existing = destination.join(source.file_name().unwrap());
        std::fs::write(&existing, "old counters").unwrap();
        assert!(collect_coverage(&sandbox, &profile).is_err());
        assert_eq!(std::fs::read_to_string(&source).unwrap(), "new counters");
        assert_eq!(std::fs::read_to_string(&existing).unwrap(), "old counters");
    }

    #[test]
    fn coverage_collection_refuses_non_regular_profiles() {
        let fixture = Fixture::new();
        let sandbox = fixture.0.join("sandbox");
        let profile = fixture.0.join("probe.profraw");
        let source = coverage_output_path(&sandbox, &profile).unwrap();
        let outside = fixture.0.join("outside");
        std::fs::write(&outside, "bounded fixture").unwrap();
        std::os::unix::fs::symlink(&outside, &source).unwrap();
        assert!(collect_coverage(&sandbox, &profile).is_err());
        assert!(source.is_symlink());
    }

    #[test]
    fn coverage_collection_never_follows_a_replaced_directory() {
        let fixture = Fixture::new();
        let sandbox = fixture.0.join("sandbox");
        let sibling = fixture.0.join("sibling");
        std::fs::create_dir(&sandbox).unwrap();
        std::fs::create_dir(&sibling).unwrap();
        let counters = sibling.join("other.profraw");
        std::fs::write(&counters, "unrelated counters").unwrap();
        std::os::unix::fs::symlink(&sibling, sandbox.join(COVERAGE_DIR)).unwrap();
        assert!(collect_coverage(&sandbox, &fixture.0.join("report/probe.profraw")).is_err());
        assert_eq!(
            std::fs::read_to_string(counters).unwrap(),
            "unrelated counters"
        );
        assert!(!fixture.0.join("report/other.profraw").exists());
        assert!(sandbox.join(COVERAGE_DIR).is_symlink());
    }

    #[test]
    fn cleanup_failure_preserves_the_fixture_without_double_panic() {
        const CHILD: &str = "IRLUME_TEST_COVERAGE_CLEANUP_CHILD";
        const ROOT: &str = "IRLUME_TEST_COVERAGE_CLEANUP_ROOT";
        if let Some(mode) = std::env::var_os(CHILD) {
            struct Cleanup(PathBuf);
            impl Drop for Cleanup {
                fn drop(&mut self) {
                    cleanup_sandbox(&self.0);
                }
            }
            let _cleanup = Cleanup(PathBuf::from(std::env::var_os(ROOT).unwrap()));
            if mode == "unwinding" {
                panic!("original assertion failure");
            }
            return;
        }
        let fixture = Fixture::new();
        let sandbox = fixture.0.join("sandbox");
        std::fs::create_dir_all(sandbox.join(COVERAGE_DIR)).unwrap();
        let counters = sandbox.join("retained.profraw");
        std::fs::write(&counters, "retained counters").unwrap();
        // A bounded, non-regular entry forces collection to fail. No global
        // environment mutation and no disk-filling or permission tricks.
        std::os::unix::fs::symlink(&counters, sandbox.join(COVERAGE_DIR).join("bad.profraw"))
            .unwrap();
        let test = format!(
            "{}::cleanup_failure_preserves_the_fixture_without_double_panic",
            module_path!().split_once("::").unwrap().1
        );
        for mode in ["normal", "unwinding"] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test, "--nocapture"])
                .env(CHILD, mode)
                .env(ROOT, &sandbox)
                .env(
                    "LLVM_PROFILE_FILE",
                    std::env::var_os("LLVM_PROFILE_FILE")
                        .unwrap_or_else(|| fixture.0.join("report/probe-%p-%m.profraw").into()),
                )
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(101),
                "test failure, not process abort: {output:?}"
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("0 passed; 1 failed"),
                "{output:?}"
            );
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(error.contains("retained fixture"), "{error}");
            if mode == "unwinding" {
                assert!(error.contains("original assertion failure"), "{error}");
            }
            assert_eq!(
                std::fs::read_to_string(&counters).unwrap(),
                "retained counters"
            );
        }
    }

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "irlume-parent-fixture-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn build(&self, parent: &Path) -> PathBuf {
            let destination = parent.join("child");
            rebuild_parent(
                &mut Command::new("/usr/bin/bwrap"),
                &self.0,
                parent,
                &[destination.to_str().unwrap()],
                &[],
                &[],
            );
            self.0
                .join("namespace-parents")
                .join(parent.strip_prefix("/").unwrap())
        }
        fn refuses(&self, parent: &Path) {
            assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.build(parent)
            }))
            .is_err());
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            cleanup_sandbox(&self.0);
        }
    }

    #[test]
    fn missing_parent_builds_a_real_destination_directory() {
        let fixture = Fixture::new();
        let built = fixture.build(&fixture.0.join("absent/deeper"));
        assert!(built.join("child").is_dir());
        assert!(!built.join("child").is_symlink());
    }

    #[test]
    fn rebuild_parent_creates_file_mount_points_for_file_binds() {
        let fixture = Fixture::new();
        let parent = fixture.0.join("etc-like");
        std::fs::create_dir(&parent).unwrap();
        let missing_dir = parent.join("pam.d");
        let missing_file = parent.join("custom.conf");
        let present_file = parent.join("passwd");
        std::fs::write(&present_file, "root:x:0:0::/root:/bin/sh\n").unwrap();

        rebuild_parent(
            &mut Command::new("/usr/bin/bwrap"),
            &fixture.0,
            &parent,
            &[
                missing_dir.to_str().unwrap(),
                missing_file.to_str().unwrap(),
            ],
            std::slice::from_ref(&present_file),
            &[missing_file.clone(), present_file.clone()],
        );
        let built = fixture
            .0
            .join("namespace-parents")
            .join(parent.strip_prefix("/").unwrap());
        assert!(built.join("pam.d").is_dir());
        assert!(built.join("custom.conf").is_file());
        assert!(built.join("passwd").is_file());
        assert!(!built.join("passwd").is_symlink());
    }

    #[test]
    fn existing_parent_keeps_its_neighbor_entries() {
        let fixture = Fixture::new();
        let parent = fixture.0.join("existing");
        std::fs::create_dir(&parent).unwrap();
        std::fs::write(parent.join("neighbor"), "keep\n").unwrap();
        let built = fixture.build(&parent);
        assert!(built.join("child").is_dir());
        assert!(built.join("neighbor").is_symlink());
        assert_eq!(
            std::fs::read_to_string(parent.join("neighbor")).unwrap(),
            "keep\n"
        );
    }

    #[test]
    fn dangling_parent_is_refused() {
        let fixture = Fixture::new();
        let parent = fixture.0.join("dangling");
        std::os::unix::fs::symlink(fixture.0.join("absent"), &parent).unwrap();
        fixture.refuses(&parent);
    }

    #[test]
    fn dangling_parent_ancestor_is_refused() {
        let fixture = Fixture::new();
        let link = fixture.0.join("dangling");
        std::os::unix::fs::symlink(fixture.0.join("absent"), &link).unwrap();
        fixture.refuses(&link.join("child"));
    }

    #[test]
    fn non_directory_parent_is_refused() {
        let fixture = Fixture::new();
        let parent = fixture.0.join("file");
        std::fs::write(&parent, "not a directory\n").unwrap();
        fixture.refuses(&parent);
    }

    #[test]
    fn hidden_dirs_include_installed_irlume_paths_only_when_present() {
        for expected in [
            "/usr/share/irlume",
            "/usr/local/share/irlume",
            "/usr/lib/irlume",
            "/etc/irlume",
        ] {
            assert!(
                HOST_INSTALL_DIRS.contains(&expected),
                "missing default hidden directory {expected}"
            );
        }
        let fixture = Fixture::new();
        let outer = fixture.0.join("outer");
        let nested = outer.join("nested");
        let link = fixture.0.join("link");
        let file = fixture.0.join("file");
        let absent = fixture.0.join("absent");
        std::fs::create_dir_all(&nested).unwrap();
        std::os::unix::fs::symlink(&outer, &link).unwrap();
        std::fs::write(&file, "not a directory\n").unwrap();
        let resolved = resolve_hidden_dirs(
            &[
                nested.to_str().unwrap(),
                link.to_str().unwrap(),
                outer.to_str().unwrap(),
                file.to_str().unwrap(),
                absent.to_str().unwrap(),
            ],
            Vec::new(),
        );
        assert_eq!(resolved, vec![std::fs::canonicalize(&outer).unwrap()]);

        let command = isolated_root_command(&fixture.0, "/usr/bin/sh", &[], &[], &[], &[]);
        let argv: Vec<&std::ffi::OsStr> = command.get_args().collect();
        for dir in HOST_INSTALL_DIRS {
            let existing = std::fs::canonicalize(dir).ok().filter(|p| p.is_dir());
            let has_tmpfs = |target: &Path| {
                argv.windows(2)
                    .any(|pair| pair[0] == "--tmpfs" && pair[1] == target.as_os_str())
            };
            let covered_by_tmpfs_mount = |target: &Path| {
                argv.windows(2)
                    .any(|pair| pair[0] == "--tmpfs" && target.starts_with(Path::new(pair[1])))
            };
            match existing {
                Some(canonical) => assert!(
                    covered_by_tmpfs_mount(&canonical),
                    "existing host dir {} was not hidden in {argv:?}",
                    canonical.display()
                ),
                None => assert!(
                    !has_tmpfs(Path::new(dir)),
                    "absent host dir {dir} must not be passed to --tmpfs: {argv:?}"
                ),
            }
        }
    }
}
