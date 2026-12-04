// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Admission of the loaded units, pure over what the manager answered.
//!
//! This is the list of ADR-0043 §6: the platform, both units, the manager,
//! the service and socket properties and the display manager, each checked
//! against the stock layout of the host's family and systemd major, as its
//! fixture captured it. A refusal names the property. Nothing here reads
//! anything: the adapter reads, this decides.

use irlume_common::backend::{Backend, PackageLocks};
use irlume_common::backend_activation::PlatformReason;
use irlume_common::backend_env::payload_relevant;
use irlume_common::backend_platform::{PackageManager, PamWiring, PlatformFamily};
use irlume_common::backend_receipt::{DAEMON_PATH, SERVICE_PATH, SOCKET_UNIT_PATH};
use irlume_common::SOCKET_PATH;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// A file's identity on this machine: its device and inode.
pub(crate) type Identity = (u64, u64);

/// The service unit the stock package installs.
pub(crate) const SERVICE_UNIT: &str = "irlumed.service";
/// The socket unit the stock package installs.
pub(crate) const SOCKET_UNIT: &str = "irlumed.socket";
/// The alias systemd resolves to the installed display manager.
pub(crate) const DISPLAY_MANAGER: &str = "display-manager.service";
/// The file `pacman-conf` reads by default (pacman-conf(8), `--config`).
pub(crate) const PACMAN_CONF: &str = "/etc/pacman.conf";
/// How a refusal names pacman's database-directory query.
pub(crate) const PACMAN_DBPATH: &str = "pacman-conf DBPath";
/// The directories a unit's drop-ins may be loaded from.
const UNIT_ROOTS: [&str; 3] = [
    "/etc/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// What the manager says about itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Manager {
    pub version: String,
    pub architecture: String,
    pub n_jobs: u32,
    pub jobs: usize,
}

/// One loaded unit file as the manager reports it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct UnitFile {
    pub id: String,
    pub load_state: String,
    pub unit_file_state: String,
    pub fragment_path: String,
    /// The file `fragment_path` names, once it was opened through trusted
    /// directories. `None` when that could not be done.
    pub fragment: Option<Identity>,
    /// Each drop-in with the file it names, which is `None` when that file
    /// is not a root-owned regular file that group and others cannot write.
    pub drop_ins: Vec<(String, Option<Identity>)>,
    /// `Unit.Conditions` and `Unit.Asserts`: empty in the stock layout.
    pub conditions: Vec<Condition>,
    pub asserts: Vec<Condition>,
    pub transient: bool,
    pub need_daemon_reload: bool,
}

/// One row of `Unit.Conditions` or `Unit.Asserts`: the setting, whether it
/// is a triggering one, whether it is negated, and its parameter. The
/// result of the last evaluation is not kept.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Condition {
    pub kind: String,
    pub trigger: bool,
    pub negate: bool,
    pub parameter: String,
}

impl UnitFile {
    /// Whether the administrator masked the unit.
    pub(crate) fn masked(&self) -> bool {
        self.load_state == "masked" || self.unit_file_state.starts_with("masked")
    }
}

/// What the manager says about one unit right now. None of it is
/// configuration: a stop or a start changes every field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct State {
    pub active: String,
    pub sub: String,
    pub job: Option<(u32, String)>,
    pub main_pid: Option<u32>,
}

impl State {
    /// The unit is running.
    pub(crate) fn active(&self) -> bool {
        self.active == "active"
    }

    /// The unit is stopped, with nothing pending and no process left.
    pub(crate) fn dead(&self) -> bool {
        self.active == "inactive"
            && self.sub == "dead"
            && self.job.is_none()
            && self.main_pid.unwrap_or(0) == 0
    }

    /// The unit stopped and could not be started, as the manager reports it.
    pub(crate) fn failed(&self) -> bool {
        self.active == "failed"
    }
}

/// One command row of a unit's `Exec*` list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ExecRow {
    pub path: String,
    pub argv: Vec<String>,
    pub flags: Vec<String>,
}

/// The service's configuration, as the stock layout fixes it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ServiceConfig {
    pub exec_start: Vec<ExecRow>,
    /// Row counts of every other `Exec*Ex` list, by property name.
    pub other_exec: BTreeMap<&'static str, usize>,
    pub environment: Vec<String>,
    pub environment_files: Vec<(String, bool)>,
    pub pass_environment: Vec<String>,
    pub unset_environment: Vec<String>,
    pub user: String,
    pub group: String,
    pub working_directory: String,
    pub root_directory: String,
    pub root_image: String,
    pub dynamic_user: bool,
    pub configuration_directory: Vec<String>,
    pub configuration_directory_mode: u32,
    pub runtime_directory: Vec<String>,
    pub state_directory: Vec<String>,
    pub cache_directory: Vec<String>,
    pub logs_directory: Vec<String>,
    pub private_tmp: bool,
    pub private_mounts: bool,
    pub bind_paths: Vec<Bind>,
    pub bind_read_only_paths: Vec<Bind>,
    pub read_write_paths: Vec<String>,
    pub read_only_paths: Vec<String>,
    pub inaccessible_paths: Vec<String>,
    pub service_type: String,
    pub restart: String,
    pub notify_access: String,
}

/// One row of a `BindPaths=` or `BindReadOnlyPaths=` list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Bind {
    pub source: String,
    pub destination: String,
    pub ignore: bool,
    pub flags: u64,
}

/// The socket's configuration, as the stock layout fixes it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct SocketConfig {
    pub listen: Vec<(String, String)>,
    pub accept: bool,
    pub remove_on_stop: bool,
    pub socket_mode: u32,
    /// Row counts of each socket `Exec*` list, by property name.
    pub exec: BTreeMap<&'static str, usize>,
    /// The `Service` property, which systemd 252's socket interface does not
    /// have: `None` is "not available", never a guess.
    pub service: Option<String>,
}

/// The service unit: its file, its state and its interface's configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Service {
    pub file: UnitFile,
    pub state: State,
    pub config: ServiceConfig,
}

/// The socket unit: its file, its state and its interface's configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Socket {
    pub file: UnitFile,
    pub state: State,
    pub config: SocketConfig,
}

/// Everything one admission read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Snapshot {
    pub manager: Manager,
    pub requires: [Vec<String>; 2],
    pub service: Service,
    pub socket: Socket,
    /// The unit `display-manager.service` resolves to, when the alias and
    /// that unit are both loaded. Read for LiteRT only.
    pub display_manager: Option<DisplayManagerSeen>,
    /// What the family's architecture query printed, when it answered.
    pub package_architecture: Option<String>,
    /// pacman's database directory, as `pacman-conf DBPath` named it, when
    /// the family has the query and it answered one absolute directory.
    pub package_db_dir: Option<PathBuf>,
    /// The identity of [`PACMAN_CONF`], read just before that query.
    pub pacman_conf: Option<Identity>,
    /// LightDM's loaded unit, read for a LiteRT private-view row only.
    pub lightdm: Option<LightDmUnit>,
}

/// What LightDM's loaded unit carries that irlume's packaged drop-in
/// (`packaging/lightdm/50-irlume-pam.conf`) declares, read with the typed
/// reads the adapter uses for irlumed's units.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct LightDmUnit {
    pub drop_ins: Vec<String>,
    pub exec_start_pre: Vec<ExecRow>,
    pub bind_read_only_paths: Vec<Bind>,
    pub exec_paths: Vec<String>,
    pub requires: Vec<String>,
    pub after: Vec<String>,
}

// The one drop-in LightDM's unit may load is the one irlume's packages
// install. Neither Debian 12's nor Arch's `lightdm` package ships a drop-in
// of its own: their file lists hold `lightdm.service` alone
// (packages.debian.org bookworm `lightdm`, archlinux.org `lightdm`
// 1:1.33.1-1, read 2026-12-02).
use super::pam::LIGHTDM_DROP_IN;

/// The unit LightDM's view is prepared by, which the drop-in requires and
/// orders LightDM after.
pub(crate) const LIGHTDM_PREPARE: &str = "irlume-lightdm-prepare.service";

/// systemd's mount flag for a recursive bind, the default of every
/// `BindReadOnlyPaths=` entry (`property_get_bind_paths` in
/// `src/core/dbus-execute.c` reports `MS_REC` or 0).
const MS_REC: u64 = 16384;

/// The read-only binds the drop-in declares, in its order: source,
/// destination and whether a missing source is ignored (`-`).
pub(super) const LIGHTDM_BINDS: [(&str, &str, bool); 4] = [
    ("/etc/pam.d", "/run/irlume-lightdm-source/etc", false),
    ("/usr/lib/pam.d", "/run/irlume-lightdm-source/vendor", true),
    ("/run/irlume-lightdm/pam.d", "/etc/pam.d", false),
    ("/run/irlume-lightdm", "/run/irlume-lightdm", false),
];

/// The view check LightDM's unit runs before starting.
const VIEW_CHECK: [&str; 3] = ["/usr/bin/irlume", "login", "lightdm-view-check"];

/// The first way `unit` differs from what the packaged drop-in configures,
/// naming the property and what it lacks, never a value an administrator
/// set; `None` when it carries all of it.
pub(crate) fn lightdm_unit_difference(unit: &LightDmUnit) -> Option<String> {
    if unit.drop_ins != [LIGHTDM_DROP_IN] {
        return Some(format!("Unit.DropInPaths is not {LIGHTDM_DROP_IN} alone"));
    }
    for (property, names) in [
        ("Unit.Requires", &unit.requires),
        ("Unit.After", &unit.after),
    ] {
        if !names.iter().any(|name| name == LIGHTDM_PREPARE) {
            return Some(format!("{property} does not name {LIGHTDM_PREPARE}"));
        }
    }
    let binds: Vec<(&str, &str, bool, u64)> = unit
        .bind_read_only_paths
        .iter()
        .map(|bind| {
            (
                bind.source.as_str(),
                bind.destination.as_str(),
                bind.ignore,
                bind.flags,
            )
        })
        .collect();
    let expected: Vec<(&str, &str, bool, u64)> = LIGHTDM_BINDS
        .iter()
        .map(|(source, destination, ignore)| (*source, *destination, *ignore, MS_REC))
        .collect();
    if binds != expected {
        return Some(
            "Service.BindReadOnlyPaths is not the four read-only binds of the view".to_owned(),
        );
    }
    if unit.exec_paths != ["/run/irlume-lightdm"] {
        return Some("Service.ExecPaths is not /run/irlume-lightdm alone".to_owned());
    }
    let checks: Vec<&ExecRow> = unit
        .exec_start_pre
        .iter()
        .filter(|row| row.argv == VIEW_CHECK)
        .collect();
    match checks.as_slice() {
        [row] if row.path == VIEW_CHECK[0] && row.flags.is_empty() => None,
        [] => Some(format!(
            "Service.ExecStartPreEx does not run {}",
            VIEW_CHECK.join(" ")
        )),
        _ => Some(format!(
            "Service.ExecStartPreEx runs {} other than once and failing the start",
            VIEW_CHECK.join(" ")
        )),
    }
}

/// The display manager as the manager resolved it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DisplayManagerSeen {
    /// The `Unit.Id` of the object the alias resolves to.
    pub unit: String,
    /// The object `GetUnit(<unit>)` resolves to.
    pub object: String,
    /// The object `GetUnit("display-manager.service")` resolves to.
    pub alias: String,
}

/// The installed files a valid receipt names, by identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Packaged {
    pub daemon: Identity,
    pub service: Identity,
    pub socket: Identity,
}

/// What admission established, in the terms a recheck compares.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Admitted {
    pub manager_version: String,
    pub daemon: Identity,
    pub requires: [Vec<String>; 2],
    pub service: (UnitFile, ServiceConfig),
    pub socket: (UnitFile, SocketConfig),
    /// The eight stock assignments, each as the typed unit `Environment`
    /// gave it.
    pub stock_environment: Vec<(String, String)>,
    /// The socket's `Service` property: not available on systemd 252.
    pub socket_service: Option<String>,
    /// The id of the admitted display-manager row. Empty for Hybrid, which
    /// reads no display manager.
    pub row: &'static str,
    /// The package-database locks the family takes.
    pub package_locks: PackageLocks,
    /// The identity of [`PACMAN_CONF`] when the lock set is pacman's.
    pub pacman_conf: Option<Identity>,
    /// The digest of the admitted row's shared PAM stack, read with the
    /// admission: `Some` only for a shared-stack row whose stack is the
    /// recipe irlume writes.
    pub pam_stack_sha256: Option<String>,
}

/// A refusal: its typed reason, the property it names and what was seen.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Refusal {
    pub reason: PlatformReason,
    pub property: String,
    pub detail: String,
}

impl Refusal {
    pub(crate) fn new(reason: PlatformReason, property: &str, detail: impl Into<String>) -> Self {
        Self {
            reason,
            property: property.to_owned(),
            detail: detail.into(),
        }
    }
}

/// How a refusal names the family's architecture query: its tool and
/// arguments, as [`PackageManager::architecture_query`] gives them.
pub(crate) fn architecture_property(manager: PackageManager) -> &'static str {
    match manager {
        PackageManager::Dpkg => "dpkg --print-architecture",
        PackageManager::Pacman => "pacman-conf Architecture",
    }
}

/// The package manager whose locks `locks` are.
pub(crate) fn lock_manager(locks: &PackageLocks) -> PackageManager {
    match locks {
        PackageLocks::Dpkg => PackageManager::Dpkg,
        PackageLocks::Pacman { .. } => PackageManager::Pacman,
    }
}

/// Whether pacman's configuration has an `Include` line in `[options]`, as
/// pacman's own parser reads it (`src/common/ini.c`): lines trimmed, `#`
/// first is a comment, `[name]` opens a section and a directive's key is
/// what precedes its first `=`. An included file can set `DBPath`, and the
/// identity binding covers only [`PACMAN_CONF`], so such a line is refused.
pub(crate) fn options_include(text: &str) -> bool {
    let mut options = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            options = name == "options";
            continue;
        }
        let key = line.split_once('=').map_or(line, |(key, _)| key).trim();
        if options && key == "Include" {
            return true;
        }
    }
    false
}

/// Whether an `Environment=` key is one the dynamic loader or the command
/// search reads. Such a key can change what runs, whatever its value.
pub(crate) fn loader_relevant(key: &str) -> bool {
    key.starts_with("LD_") || key == "GLIBC_TUNABLES" || key == "PATH"
}

/// Admit a loaded layout of `family` for `target`. Every property that
/// fails names itself.
pub(crate) fn admit(
    snapshot: &Snapshot,
    packaged: Packaged,
    require_paired: bool,
    target: Backend,
    family: &PlatformFamily,
) -> Result<Admitted, Refusal> {
    use PlatformReason::{Busy, Unsupported, Unverified};
    let refuse =
        |reason, property: &str, detail: String| Err(Refusal::new(reason, property, detail));

    // The platform: a systemd major the family has a fixture for.
    let Some(major) = family.major(&snapshot.manager.version) else {
        return refuse(
            Unsupported,
            "Manager.Version",
            snapshot.manager.version.clone(),
        );
    };
    let stock_values = major.stock;
    if snapshot.manager.architecture != "x86-64" {
        return refuse(
            Unsupported,
            "Manager.Architecture",
            snapshot.manager.architecture.clone(),
        );
    }
    let manager = family.package_manager;
    let (_, _, architecture) = manager.architecture_query();
    if snapshot.package_architecture.as_deref() != Some(architecture) {
        return refuse(
            Unsupported,
            architecture_property(manager),
            snapshot
                .package_architecture
                .clone()
                .unwrap_or_else(|| "no answer".to_owned()),
        );
    }
    // The lock set. pacman's lock lives where `pacman-conf DBPath` says,
    // and never at a compiled-in path.
    let package_locks = match manager {
        PackageManager::Dpkg => PackageLocks::Dpkg,
        PackageManager::Pacman => match (&snapshot.package_db_dir, snapshot.pacman_conf) {
            (Some(db_dir), Some(_)) => PackageLocks::Pacman {
                db_dir: db_dir.clone(),
            },
            _ => {
                return refuse(
                    Unverified,
                    PACMAN_DBPATH,
                    "no answer naming one absolute database directory".to_owned(),
                )
            }
        },
    };
    if snapshot.manager.jobs != 0 {
        return refuse(Busy, "Manager.ListJobs", "a job is queued".to_owned());
    }
    if snapshot.manager.n_jobs != 0 {
        return refuse(Busy, "Manager.NJobs", snapshot.manager.n_jobs.to_string());
    }

    // Both units.
    for (unit, state, name, fragment, packaged_file) in [
        (
            &snapshot.service.file,
            &snapshot.service.state,
            SERVICE_UNIT,
            SERVICE_PATH,
            packaged.service,
        ),
        (
            &snapshot.socket.file,
            &snapshot.socket.state,
            SOCKET_UNIT,
            SOCKET_UNIT_PATH,
            packaged.socket,
        ),
    ] {
        if unit.masked() {
            return refuse(
                Unsupported,
                "Unit.LoadState",
                format!("{name} is masked: unmask irlumed first"),
            );
        }
        if unit.id != name {
            return refuse(
                Unverified,
                "Unit.Id",
                format!("the object names {} where {name} was asked for", unit.id),
            );
        }
        if unit.load_state != "loaded" {
            return refuse(
                Unsupported,
                "Unit.LoadState",
                format!("{name}: {}", unit.load_state),
            );
        }
        if unit.transient {
            return refuse(
                Unsupported,
                "Unit.Transient",
                format!("{name} is transient"),
            );
        }
        if unit.need_daemon_reload {
            return refuse(
                Busy,
                "Unit.NeedDaemonReload",
                format!("{name} needs a daemon reload"),
            );
        }
        if state.job.is_some() {
            return refuse(Busy, "Unit.Job", format!("{name} has a job"));
        }
        // A condition or an assert lets the manager skip or fail the start
        // while the unit still looks admitted.
        for (property, rows) in [
            ("Unit.Conditions", &unit.conditions),
            ("Unit.Asserts", &unit.asserts),
        ] {
            if let Some(first) = rows.first() {
                return refuse(
                    Unsupported,
                    property,
                    format!("{name}: not empty, the first is {}", first.kind),
                );
            }
        }
        // The fragment names the packaged file, by inode and never by its
        // printed path.
        if unit.fragment != Some(packaged_file) {
            return refuse(
                Unverified,
                "Unit.FragmentPath",
                format!(
                    "{name}: {} is not the packaged file {fragment}",
                    unit.fragment_path
                ),
            );
        }
        // Every drop-in is a trusted file under this unit's own `.d`
        // directory, in one of the three unit roots.
        let directory = format!("/{name}.d/");
        for (path, identity) in &unit.drop_ins {
            let in_root = UNIT_ROOTS
                .iter()
                .any(|root| path.starts_with(&format!("{root}/")));
            let located = UNIT_ROOTS
                .iter()
                .any(|root| path.starts_with(&format!("{root}{directory}")));
            let below = path.rsplit_once(&directory).is_some_and(|(_, rest)| {
                !rest.is_empty()
                    && !rest
                        .split('/')
                        .any(|part| part.is_empty() || part == ".." || part == ".")
            });
            if !located || !below {
                return refuse(
                    if in_root { Unverified } else { Unsupported },
                    "Unit.DropInPaths",
                    format!(
                        "{name}: {path} is not under this unit's .d directory in /etc, /usr/lib or /lib"
                    ),
                );
            }
            if identity.is_none() {
                return refuse(
                    Unverified,
                    "Unit.DropInPaths",
                    format!(
                        "{name}: {path} is not a root-owned regular file that group and others cannot write"
                    ),
                );
            }
        }
    }

    // Both units are running, or both are stopped. One running and one not,
    // or a failed or transitioning unit, is an unsupported state.
    if require_paired {
        paired(&snapshot.service.state, &snapshot.socket.state)?;
    }

    // The service.
    let config = &snapshot.service.config;
    let stock = [ExecRow {
        path: DAEMON_PATH.to_owned(),
        argv: vec![DAEMON_PATH.to_owned()],
        flags: Vec::new(),
    }];
    if config.exec_start.as_slice() != stock {
        return refuse(
            Unsupported,
            "Service.ExecStartEx",
            match config.exec_start.first() {
                None => "no command".to_owned(),
                Some(row) => format!(
                    "{} rows, the first for {}",
                    config.exec_start.len(),
                    row.path
                ),
            },
        );
    }
    if let Some((property, rows)) = config.other_exec.iter().find(|(_, rows)| **rows != 0) {
        return refuse(Unsupported, property, format!("{rows} rows"));
    }
    for (property, empty) in stock_empty(config) {
        if !empty {
            return refuse(Unsupported, property, "not empty".to_owned());
        }
    }
    if config.dynamic_user {
        return refuse(Unsupported, "Service.DynamicUser", "true".to_owned());
    }
    if config.configuration_directory != stock_values.configuration_directory {
        return refuse(
            Unsupported,
            "Service.ConfigurationDirectory",
            config.configuration_directory.join(" "),
        );
    }
    if config.configuration_directory_mode != stock_values.configuration_directory_mode {
        return refuse(
            Unsupported,
            "Service.ConfigurationDirectoryMode",
            format!("{:04o}", config.configuration_directory_mode),
        );
    }
    if !config.private_tmp {
        return refuse(Unsupported, "Service.PrivateTmp", "false".to_owned());
    }
    if config.private_mounts {
        return refuse(Unsupported, "Service.PrivateMounts", "true".to_owned());
    }
    for (property, value, stock_value) in [
        (
            "Service.Type",
            &config.service_type,
            stock_values.service_type,
        ),
        ("Service.Restart", &config.restart, stock_values.restart),
        (
            "Service.NotifyAccess",
            &config.notify_access,
            stock_values.notify_access,
        ),
    ] {
        if value != stock_value {
            return refuse(Unsupported, property, value.clone());
        }
    }
    let stock_environment = environment(&config.environment, target, family)?;

    // The socket.
    let config = &snapshot.socket.config;
    if config.listen.as_slice() != [("Stream".to_owned(), SOCKET_PATH.to_owned())] {
        return refuse(
            Unsupported,
            "Socket.Listen",
            config
                .listen
                .iter()
                .map(|(kind, path)| format!("{kind} {path}"))
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    if config.accept {
        return refuse(Unsupported, "Socket.Accept", "true".to_owned());
    }
    if config.remove_on_stop {
        return refuse(Unsupported, "Socket.RemoveOnStop", "true".to_owned());
    }
    if config.socket_mode != 0o666 {
        return refuse(
            Unsupported,
            "Socket.SocketMode",
            format!("{:04o}", config.socket_mode),
        );
    }
    if let Some((property, rows)) = config.exec.iter().find(|(_, rows)| **rows != 0) {
        return refuse(Unsupported, property, format!("{rows} rows"));
    }
    // Not available on systemd 252, so not a refusal; where the manager has
    // it, it names this service.
    if config
        .service
        .as_deref()
        .is_some_and(|service| service != SERVICE_UNIT)
    {
        return refuse(
            Unsupported,
            "Socket.Service",
            config.service.clone().unwrap_or_default(),
        );
    }

    // The display manager: a row of the family, for LiteRT only.
    let row = match target {
        Backend::Hybrid => "",
        Backend::LiteRt => {
            if let Some(refusal) = no_display_manager_row(family) {
                return Err(refusal);
            }
            let seen = match &snapshot.display_manager {
                Some(seen) if seen.object == seen.alias => seen,
                _ => return refuse(Unsupported, DISPLAY_MANAGER, "not loaded".to_owned()),
            };
            match family.row(&seen.unit) {
                Some(row) => {
                    // Check the loaded configuration here; the PAM check
                    // separately verifies a running LightDM's mounts.
                    if row.pam == PamWiring::LightDmPrivateView {
                        let Some(unit) = &snapshot.lightdm else {
                            return refuse(
                                Unverified,
                                &seen.unit,
                                "its unit's configuration was not read".to_owned(),
                            );
                        };
                        if let Some(difference) = lightdm_unit_difference(unit) {
                            return refuse(
                                Unsupported,
                                &seen.unit,
                                format!(
                                    "LightDM's unit is not the one irlume's package configures: {difference}"
                                ),
                            );
                        }
                    }
                    row.id
                }
                None => {
                    let admitted: Vec<&str> =
                        family.display_managers.iter().map(|row| row.unit).collect();
                    return refuse(
                        Unsupported,
                        DISPLAY_MANAGER,
                        format!(
                            "resolves to {}; admitted here: {}",
                            seen.unit,
                            admitted.join(", ")
                        ),
                    );
                }
            }
        }
    };

    Ok(Admitted {
        manager_version: snapshot.manager.version.clone(),
        daemon: packaged.daemon,
        requires: snapshot.requires.clone(),
        service: (
            snapshot.service.file.clone(),
            snapshot.service.config.clone(),
        ),
        socket: (snapshot.socket.file.clone(), snapshot.socket.config.clone()),
        stock_environment,
        socket_service: config.service.clone(),
        row,
        pacman_conf: match package_locks {
            PackageLocks::Dpkg => None,
            PackageLocks::Pacman { .. } => snapshot.pacman_conf,
        },
        package_locks,
        pam_stack_sha256: None,
    })
}

/// The service properties the stock layout leaves empty, each with whether
/// `config` leaves it empty. Admission refuses the first that is not; the
/// fixture capture reads the same table and records none that is not.
pub(crate) fn stock_empty(config: &ServiceConfig) -> [(&'static str, bool); 17] {
    [
        (
            "Service.EnvironmentFiles",
            config.environment_files.is_empty(),
        ),
        (
            "Service.PassEnvironment",
            config.pass_environment.is_empty(),
        ),
        (
            "Service.UnsetEnvironment",
            config.unset_environment.is_empty(),
        ),
        ("Service.User", config.user.is_empty()),
        ("Service.Group", config.group.is_empty()),
        (
            "Service.WorkingDirectory",
            config.working_directory.is_empty(),
        ),
        ("Service.RootDirectory", config.root_directory.is_empty()),
        ("Service.RootImage", config.root_image.is_empty()),
        (
            "Service.RuntimeDirectory",
            config.runtime_directory.is_empty(),
        ),
        ("Service.StateDirectory", config.state_directory.is_empty()),
        ("Service.CacheDirectory", config.cache_directory.is_empty()),
        ("Service.LogsDirectory", config.logs_directory.is_empty()),
        ("Service.BindPaths", config.bind_paths.is_empty()),
        (
            "Service.BindReadOnlyPaths",
            config.bind_read_only_paths.is_empty(),
        ),
        ("Service.ReadWritePaths", config.read_write_paths.is_empty()),
        ("Service.ReadOnlyPaths", config.read_only_paths.is_empty()),
        (
            "Service.InaccessiblePaths",
            config.inaccessible_paths.is_empty(),
        ),
    ]
}

/// The LiteRT refusal of a family that has no display-manager row, which
/// no snapshot can change; `None` when it has one.
pub(crate) fn no_display_manager_row(family: &PlatformFamily) -> Option<Refusal> {
    family.display_managers.is_empty().then(|| {
        Refusal::new(
            PlatformReason::Unsupported,
            DISPLAY_MANAGER,
            format!(
                "no admitted display-manager row for this family: {}",
                family.id
            ),
        )
    })
}

/// Whether the two units are both running or both stopped. One running and
/// one not is an unsupported state. The answer says whether they run.
pub(crate) fn paired(service: &State, socket: &State) -> Result<bool, Refusal> {
    if service.active() != socket.active() {
        return Err(Refusal::new(
            PlatformReason::Unsupported,
            "Unit.ActiveState",
            format!(
                "unpaired units: {SOCKET_UNIT} is {} {}, {SERVICE_UNIT} is {} {}",
                socket.active, socket.sub, service.active, service.sub
            ),
        ));
    }
    if !(service.active() || service.dead() && socket.dead()) {
        return Err(Refusal::new(
            PlatformReason::Unsupported,
            "Unit.ActiveState",
            format!(
                "{SERVICE_UNIT} is {} {}, {SOCKET_UNIT} is {} {}",
                service.active, service.sub, socket.active, socket.sub
            ),
        ));
    }
    Ok(service.active())
}

/// What admission makes of one `Environment=` entry of the service.
pub(crate) enum EnvironmentEntry<'a> {
    /// A stock key, by its index in the family's stock assignments, with the
    /// value the entry gives it, which may not be the stock one.
    Stock { index: usize, value: &'a str },
    /// A key neither the payload nor the loader reads: admission ignores it.
    Ignored,
}

/// How admission takes one `Environment=` entry for `target`. The error is
/// the refusal's detail, which names a key and never a value.
pub(crate) fn environment_entry<'a>(
    entry: &'a str,
    target: Backend,
    family: &PlatformFamily,
) -> Result<EnvironmentEntry<'a>, String> {
    let Some((key, value)) = entry.split_once('=') else {
        return Err("an entry without `=`".to_owned());
    };
    match family
        .stock_exec_env()
        .iter()
        .position(|(name, _)| *name == key)
    {
        Some(index) => Ok(EnvironmentEntry::Stock { index, value }),
        None if matches!(target, Backend::Hybrid)
            && matches!(
                key,
                "IRLUME_IR_ADAPTER" | "IRLUME_PAD_IR" | "IRLUME_PAD_VIT"
            ) =>
        {
            Ok(EnvironmentEntry::Ignored)
        }
        None if payload_relevant(key) => Err(format!(
            "an entry with the payload-relevant key {key}, which the LiteRT contract constrains"
        )),
        None if loader_relevant(key) => Err(format!("an entry with the loader-relevant key {key}")),
        None => Ok(EnvironmentEntry::Ignored),
    }
}

/// The refusal of a stock key whose value is not the stock one.
pub(crate) fn not_stock_value(name: &str) -> String {
    format!("the stock key {name} does not have its stock value")
}

/// The refusal of a stock key assigned more than once.
pub(crate) fn repeated_stock_key(name: &str) -> String {
    format!("the stock key {name} appears more than once")
}

/// The family's eight stock assignments, each once with its stock value,
/// and nothing else that the payload or the loader reads. A refusal names a
/// key and never a value.
fn environment(
    entries: &[String],
    target: Backend,
    family: &PlatformFamily,
) -> Result<Vec<(String, String)>, Refusal> {
    let refuse = |detail: String| {
        Err(Refusal::new(
            PlatformReason::Unsupported,
            "Service.Environment",
            detail,
        ))
    };
    let stock_env = family.stock_exec_env();
    let mut stock: Vec<Option<(String, String)>> = vec![None; stock_env.len()];
    for entry in entries {
        match environment_entry(entry, target, family) {
            Ok(EnvironmentEntry::Stock { index, value }) => {
                let (name, expected) = stock_env[index];
                if stock[index].is_some() {
                    return refuse(repeated_stock_key(name));
                }
                if value != expected {
                    return refuse(not_stock_value(name));
                }
                stock[index] = Some((name.to_owned(), value.to_owned()));
            }
            Ok(EnvironmentEntry::Ignored) => {}
            Err(detail) => return refuse(detail),
        }
    }
    let mut all = Vec::with_capacity(stock.len());
    for (index, found) in stock.into_iter().enumerate() {
        match found {
            Some(entry) => all.push(entry),
            None => return refuse(format!("the stock key {} is missing", stock_env[index].0)),
        }
    }
    Ok(all)
}
