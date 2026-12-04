// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! A system manager that answers from the published capture.
//!
//! Every tool call goes through the same fixed arguments the adapter
//! production code sends, and is answered with the typed reply the capture
//! recorded, as `busctl --json=short` prints it. No real `busctl`,
//! `systemctl`, `dpkg` or `pacman-conf` runs. A test mutates one reply, scripts one refusal, and reads
//! the log of everything the adapter asked for, in order.

use irlume_common::backend::{
    package_lock_count, BackendLeaseKind, PackageLockError, PackageLocks, Selection,
    SelectionError, ENGINE_LOCK_PATH, SELECTION_PATH,
};
use irlume_common::backend_platform::{PlatformFamily, DEBIAN_12};
use irlume_common::backend_receipt::VerifiedInstall;
use irlume_common::backend_status::BackendStatus;
use irlume_common::AtomicWrite;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Output};
use std::time::{Duration, Instant};

use super::backend_systemd::admit::{Identity, DISPLAY_MANAGER, SERVICE_UNIT, SOCKET_UNIT};
use super::backend_systemd::loaded_services::CoveredView;
use super::backend_systemd::pam::{record_error, CheckError, ShippedFile, ShippedRecord, Wiring};
use super::backend_systemd::{LightDmMounts, Tool, BUS, CHECKER_FLAG, MANAGER};

/// The digest a shared stack answers with when a test does not say.
pub(super) const PAM_DIGEST: &str =
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

/// The Debian 12 capture under `tests/fixtures`.
pub(super) const BOOKWORM_252: &str = "backend-bookworm-252.json";

/// The Arch systemd 262 capture under `tests/fixtures`.
pub(super) const ARCH_262: &str = "backend-arch-262.json";

/// The two states the capture holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Phase {
    Running,
    Stopped,
}

/// The two lease lock files in the configuration directory.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Lock {
    Writer,
    Engine,
}

/// What one test decides in advance.
#[derive(Default)]
pub(super) struct Script {
    /// Lock files with another type, owner, link count or mode.
    pub malformed: BTreeSet<Lock>,
    /// Replies a test replaced, by unit, interface and property, in both
    /// states: what a changed unit configuration looks like.
    pub replaced: BTreeMap<(&'static str, &'static str, &'static str), serde_json::Value>,
    /// Replies replaced while the unit is running.
    pub running: BTreeMap<(&'static str, &'static str, &'static str), serde_json::Value>,
    /// Replies replaced while the unit is stopped.
    pub stopped: BTreeMap<(&'static str, &'static str, &'static str), serde_json::Value>,
    /// Properties a test made the manager not answer.
    pub missing: BTreeSet<(&'static str, &'static str, &'static str)>,
    pub socket_service_error: Option<&'static str>,
    pub socket_service_timeout: bool,
    /// Raw standard output a test hands back for a property, typed or not.
    pub raw: BTreeMap<(&'static str, &'static str, &'static str), &'static str>,
    /// What `busctl` also prints on standard error for a property it
    /// answers.
    pub stderr: BTreeMap<(&'static str, &'static str, &'static str), &'static str>,
    /// Manager properties a test replaced.
    pub manager: BTreeMap<&'static str, serde_json::Value>,
    /// What the family's architecture query prints (`dpkg
    /// --print-architecture` or `pacman-conf Architecture`); `None` fails
    /// the call.
    pub architecture: Option<&'static str>,
    /// What each `pacman-conf DBPath` prints, in order; `None` fails that
    /// call. Past the last one it prints `/var/lib/pacman/`.
    pub dbpath: VecDeque<Option<&'static str>>,
    /// `/etc/pacman.conf` is another file from its second read on.
    pub pacman_conf_replaced: bool,
    /// The manager has no unit of this name loaded.
    pub unloaded: BTreeSet<&'static str>,
    /// The mount units the manager holds, by name: their `LoadState` and
    /// `FragmentPath` (empty for none). A name not here is not loaded.
    /// [`Scripted::on`] starts from the two mounts both captures' edges
    /// name, `-.mount` and `tmp.mount`, each loaded from a unit file, as
    /// systemd's derivation of those edges requires.
    pub mounts: BTreeMap<&'static str, (&'static str, &'static str)>,
    /// The mount object of this name answers this `Id` instead.
    pub mount_ids: BTreeMap<&'static str, &'static str>,
    /// Mount properties, by unit and member, the manager does not answer.
    pub mount_missing: BTreeSet<(&'static str, &'static str)>,
    /// What `busctl` prints when `GetUnit` of this unit fails otherwise.
    pub get_unit_errors: BTreeMap<&'static str, &'static str>,
    /// A stop of this unit is refused, as a failed job is.
    pub stop_refused: BTreeSet<&'static str>,
    /// A stop of this unit is accepted and changes nothing.
    pub stop_ignored: BTreeSet<&'static str>,
    /// A start of this unit fails.
    pub start_refused: BTreeSet<&'static str>,
    /// Units in the start-limit state until reset-failed clears it.
    pub failed_units: BTreeSet<&'static str>,
    /// The start job succeeds, but the service then reaches its start limit.
    pub fail_after_start: bool,
    /// Each status query's answer, in order; past the last one the socket
    /// does not exist.
    pub status: VecDeque<Result<(u32, BackendStatus), io::ErrorKind>>,
    /// Which processes run the verified daemon, every other pid running
    /// something else.
    pub daemon_pids: BTreeSet<u32>,
    /// The units a `systemctl` action finds masked.
    pub masked: BTreeSet<&'static str>,
    /// A file the manager names is not the one it is bound to.
    pub foreign_file: BTreeSet<&'static str>,
    /// Paths whose lookup fails with this kind, as an unreadable or absent
    /// file does.
    pub named_errors: BTreeMap<&'static str, io::ErrorKind>,
    /// Trusted local drop-ins that are not in the released package.
    pub local_drop_ins: BTreeSet<&'static str>,
    /// Tools that resolve elsewhere or not at all, by their short name.
    pub tools_missing: BTreeSet<&'static str>,
    pub tool_elsewhere: BTreeSet<&'static str>,
    /// `display-manager.service` resolves to `gdm.service`, which the
    /// manager has loaded.
    pub alias_elsewhere: bool,
    /// `display-manager.service` resolves to this unit, which the manager
    /// has loaded.
    pub alias_unit: Option<&'static str>,
    /// The `LoadState` of the captured display manager's object.
    pub lightdm_load_state: Option<&'static str>,
    /// The receipt is not installed.
    pub no_receipt: bool,
    /// Whether this process is root.
    pub root: bool,
    /// Once its scripted answers are used, the status socket answers ready
    /// with the published selection from this pid.
    pub confirm: Option<u32>,
    /// The manager reports a queued job while the units are stopped.
    pub manager_busy_when_stopped: bool,
    pub manager_settles_after: Option<Duration>,
    pub manager_stays_busy: bool,
    pub manager_busy_after_checker: bool,
    /// What the kernel's socket table says once the socket unit is stopped.
    pub bound_after_stop: Option<bool>,
    /// The socket stops while the verified checker is running.
    pub checker_unpairs_units: bool,
    pub checker_replaces_daemon: bool,
    /// The version definitions a host library answers with, or the error
    /// its read fails with, by path. Past these, each library of the
    /// family answers with [`default_definitions`].
    pub libraries: BTreeMap<&'static str, Result<Vec<&'static str>, io::ErrorKind>>,
    pub library_lost_when_stopped: bool,
    /// What a shared PAM stack is, by service, or the kind and file of the
    /// check that failed. Past these, a stack is the recipe with
    /// [`PAM_DIGEST`].
    pub pam: BTreeMap<&'static str, Result<Wiring, (io::ErrorKind, &'static str)>>,
    /// What a shared PAM stack is once the service is stopped, by service,
    /// in place of [`Script::pam`].
    pub pam_when_stopped: BTreeMap<&'static str, Result<Wiring, (io::ErrorKind, &'static str)>>,
    /// The file of LightDM's private view that fails, and how. `None`: the
    /// view validates.
    pub pam_view: Option<(&'static str, io::ErrorKind)>,
    pub pam_view_lost_when_stopped: bool,
    pub lightdm_mounts: VecDeque<Result<LightDmMounts, io::ErrorKind>>,
    pub lightdm_invocations: VecDeque<u8>,
    pub lightdm_mounts_lost_when_stopped: bool,
    /// The services record LightDM's commit hook published, or how its
    /// read fails. `None`: a record naming the launch
    /// [`Scripted::observe_running_lightdm`] reports and LightDM's three
    /// default services.
    pub loaded_services: Option<Result<String, io::ErrorKind>>,
    /// The record is gone once irlumed is stopped.
    pub loaded_services_lost_when_stopped: bool,
    /// The services the private view's policy lists; `None`: LightDM's
    /// three defaults.
    pub view_services: Option<Vec<&'static str>>,
    /// The view's policy blocks remote seats.
    pub view_blocked: bool,
    /// The view's failure is the package-record lookup's, not the file's.
    pub pam_view_record: bool,
    /// What the drop-in's package record says of its bytes.
    pub drop_in: ShippedFile,
    /// What `dpkg-query` answers, by its arguments joined with spaces.
    /// Past these, `-S <path>` names `irlume` and `--control-show irlume
    /// md5sums` a line for each file the private view checks.
    pub dpkg_query: BTreeMap<String, Output>,
}

pub(super) struct Scripted {
    pub fixture: serde_json::Value,
    /// The family the host identifies as.
    pub family: &'static PlatformFamily,
    /// The identity lookup fails with this kind instead.
    pub family_error: Option<io::ErrorKind>,
    pub phase: BTreeMap<&'static str, Phase>,
    pub script: Script,
    /// Everything the adapter asked for, in order.
    pub log: Vec<String>,
    /// A private directory and its stand-ins for the installed files.
    pub dir: PathBuf,
    files: BTreeMap<&'static str, File>,
    pub record: Result<Selection, SelectionError>,
    pub published: Vec<Option<Selection>>,
    pub write: Result<AtomicWrite, SelectionError>,
    pub removal: Result<AtomicWrite, SelectionError>,
    pub contended: BTreeSet<&'static str>,
    pub directory: bool,
    pub missing_fence: bool,
    /// The package locks a test scripts; `None` takes as many as the lock
    /// set has: both of dpkg's files, as the stock host has, or pacman's one.
    pub package_locks: Option<Result<usize, PackageLockError>>,
    pub packages_released: usize,
    pub checker: Option<Output>,
    pub checker_environment: Vec<(OsString, OsString)>,
    pub installed: Option<(&'static str, io::ErrorKind)>,
    /// The `installed` call, counted from one, that fails as an invalid receipt.
    pub installed_fails_at: Option<usize>,
    pub changed_daemon_at: Option<usize>,
    installed_calls: usize,
    pacman_conf_reads: usize,
    pub bound: bool,
    clock: Instant,
    /// How much time the adapter has waited on this host's clock.
    pub(super) paused: Duration,
}

impl Scripted {
    pub(super) fn observe_running_lightdm(&mut self) {
        use serde_json::json;
        for (interface, property, kind, value) in [
            ("Unit", "ActiveState", "s", json!("active")),
            ("Unit", "SubState", "s", json!("running")),
            ("Service", "MainPID", "u", json!(42)),
            ("Unit", "InvocationID", "ay", json!(vec![1; 16])),
            (
                "Service",
                "ExecMainStartTimestampMonotonic",
                "t",
                json!(123_456),
            ),
        ] {
            self.script.replaced.insert(
                ("lightdm.service", interface, property),
                json!({"type": kind, "data": value}),
            );
        }
    }

    /// The services record of a launch, as the commit hook writes it.
    pub(super) fn loaded_services_record(
        invocation: u8,
        main_pid: u32,
        started: u64,
        services: &[&str],
    ) -> String {
        Self::loaded_services_remote(invocation, main_pid, started, services, false, false)
    }

    /// The same, with the remote servers the launch's configuration turns on.
    pub(super) fn loaded_services_remote(
        invocation: u8,
        main_pid: u32,
        started: u64,
        services: &[&str],
        xdmcp: bool,
        vnc: bool,
    ) -> String {
        serde_json::json!({
            "schema": 2,
            "xdmcp_enabled": xdmcp,
            "vnc_enabled": vnc,
            "unit": "lightdm.service",
            "invocation_id": format!("{invocation:02x}").repeat(16),
            "main_pid": main_pid,
            "exec_start_monotonic_us": started,
            "config_generation": "c".repeat(64),
            "pam_services": services,
        })
        .to_string()
    }

    /// The capture as published, both units running.
    pub(super) fn running() -> Self {
        Self::on(BOOKWORM_252, &DEBIAN_12)
    }

    /// The Debian 12 capture with both units in `phase`.
    pub(super) fn at(phase: Phase) -> Self {
        let mut host = Self::running();
        host.phase = BTreeMap::from([(SERVICE_UNIT, phase), (SOCKET_UNIT, phase)]);
        host
    }

    /// The capture `fixture` names under `tests/fixtures`, replayed on a host
    /// that identifies as `family`, both units running.
    pub(super) fn on(fixture: &'static str, family: &'static PlatformFamily) -> Self {
        let phase = Phase::Running;
        let template = std::env::temp_dir().join("irlume-backend-systemd-XXXXXX");
        let mut template = template.into_os_string().into_vec();
        template.push(0);
        // SAFETY: mkdtemp receives a writable, NUL-terminated template.
        let made = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        assert!(!made.is_null(), "{}", io::Error::last_os_error());
        let dir = PathBuf::from(OsString::from_vec(template[..template.len() - 1].to_vec()));
        let mut files = BTreeMap::new();
        for name in ["daemon", "service", "socket", "drop-in", "pacman.conf"] {
            files.insert(
                name,
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(dir.join(name))
                    .unwrap(),
            );
        }
        let fixture: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures")
                    .join(fixture),
            )
            .unwrap(),
        )
        .unwrap();
        let script = Script {
            root: true,
            architecture: Some(family.package_manager.architecture_query().2),
            mounts: BTreeMap::from([
                ("-.mount", ("loaded", "/run/systemd/generator/-.mount")),
                ("tmp.mount", ("loaded", "/usr/lib/systemd/system/tmp.mount")),
            ]),
            ..Script::default()
        };
        Self {
            fixture,
            family,
            family_error: None,
            phase: BTreeMap::from([(SERVICE_UNIT, phase), (SOCKET_UNIT, phase)]),
            script,
            log: Vec::new(),
            dir,
            files,
            record: Ok(Selection::default()),
            published: Vec::new(),
            write: Ok(AtomicWrite::Durable),
            removal: Ok(AtomicWrite::Durable),
            contended: BTreeSet::new(),
            directory: true,
            missing_fence: false,
            package_locks: None,
            packages_released: 0,
            checker: Some(success(b"")),
            checker_environment: Vec::new(),
            installed: None,
            installed_fails_at: None,
            changed_daemon_at: None,
            installed_calls: 0,
            pacman_conf_reads: 0,
            bound: true,
            clock: Instant::now(),
            paused: Duration::ZERO,
        }
    }

    /// The identity of one stand-in file.
    pub(super) fn identity(&self, name: &str) -> Identity {
        use std::os::unix::fs::MetadataExt as _;
        let meta = self.files[name].metadata().unwrap();
        (meta.dev(), meta.ino())
    }

    /// The stand-in a path the manager prints is bound to, from the capture.
    fn bound_to(&self, path: &str) -> Option<&'static str> {
        match self.fixture["files"][path]["canonical"].as_str()? {
            "/usr/lib/systemd/system/irlumed.service" => Some("service"),
            "/usr/lib/systemd/system/irlumed.socket" => Some("socket"),
            "/usr/lib/systemd/system/irlumed.service.d/10-ort.conf" => Some("drop-in"),
            "/usr/bin/irlumed" => Some("daemon"),
            _ => None,
        }
    }

    /// The stand-in for a manager path, or an error when the path is none of
    /// the capture's files.
    fn stand_in(&self, path: &str) -> io::Result<&'static str> {
        self.bound_to(path)
            .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))
    }

    /// Whether `event` was asked for before `later` was.
    pub(super) fn before(&self, event: &str, later: &str) -> bool {
        let at = |needle: &str| {
            self.log
                .iter()
                .position(|line| line.contains(needle))
                .unwrap_or_else(|| panic!("{needle:?} was never asked for: {:?}", self.log))
        };
        at(event) < at(later)
    }

    /// The units a start was asked for, in order.
    pub(super) fn started_units(&self) -> Vec<&str> {
        self.log
            .iter()
            .filter_map(|line| line.strip_prefix("run:Systemctl --system start "))
            .collect()
    }

    /// The socket listening and the service stopped, as socket activation
    /// leaves them before the first connection.
    pub(super) fn listening() -> Self {
        let mut host = Self::running();
        host.phase.insert(SERVICE_UNIT, Phase::Stopped);
        host.script.running.insert(
            (SOCKET_UNIT, "Unit", "SubState"),
            serde_json::json!({"type": "s", "data": "listening"}),
        );
        host
    }

    /// The service running and the socket stopped.
    pub(super) fn service_only() -> Self {
        let mut host = Self::running();
        host.phase.insert(SOCKET_UNIT, Phase::Stopped);
        host
    }

    pub(super) fn asked(&self, needle: &str) -> bool {
        self.log.iter().any(|line| line.contains(needle))
    }

    fn systemctl(&mut self, args: &[&str]) -> Output {
        assert_eq!(
            args[0], "--system",
            "systemctl is asked for the system manager"
        );
        let (action, unit) = (args[1], args[2]);
        assert_eq!(args.len(), 3, "{args:?}");
        let unit: &'static str = if unit == SERVICE_UNIT {
            SERVICE_UNIT
        } else if unit == SOCKET_UNIT {
            SOCKET_UNIT
        } else {
            panic!("only the two units are acted on: {args:?}")
        };
        assert!(
            ["stop", "start", "reset-failed"].contains(&action),
            "{args:?}"
        );
        if action == "start" && self.script.start_refused.contains(unit) {
            return failure(&format!(
                "Job for {unit} failed because a fatal signal was delivered.\n"
            ));
        }
        if action == "start" && unit == SERVICE_UNIT && self.script.fail_after_start {
            self.script.running.insert(
                (SERVICE_UNIT, "Unit", "ActiveState"),
                serde_json::json!({"type": "s", "data": "failed"}),
            );
        }
        if action == "stop" {
            if self.script.stop_refused.contains(unit) {
                return failure(&format!("Job for {unit} canceled.\n"));
            }
            if self.script.stop_ignored.contains(unit) {
                return success(b"");
            }
        }
        if action == "reset-failed" {
            self.script.failed_units.remove(unit);
            return success(b"");
        }
        self.phase.insert(
            unit,
            match action {
                "stop" => Phase::Stopped,
                _ => Phase::Running,
            },
        );
        // The captured service `Wants=irlumed.socket`: its start pulls the
        // socket in.
        if (action, unit) == ("start", SERVICE_UNIT) {
            self.phase.insert(SOCKET_UNIT, Phase::Running);
            self.bound = true;
        }
        if unit == SOCKET_UNIT {
            self.bound = match (action, self.script.bound_after_stop) {
                ("stop", Some(bound)) => bound,
                _ => action != "stop",
            };
        }
        success(b"")
    }

    fn phase(&self, unit: &str) -> Phase {
        self.phase[unit]
    }

    /// The unit a test points `display-manager.service` at, if any.
    fn alias_target(&self) -> Option<&'static str> {
        self.script
            .alias_unit
            .or(self.script.alias_elsewhere.then_some("gdm.service"))
    }

    /// The display manager whose object `path` is, with its `LoadState`.
    fn display_manager_at(&self, path: &str) -> Option<(String, &'static str)> {
        let captured = &self.fixture["display_manager"];
        if captured["object"] == path {
            let unit = captured["unit"].as_str().expect("the captured unit");
            return Some((
                unit.to_owned(),
                self.script.lightdm_load_state.unwrap_or("loaded"),
            ));
        }
        self.alias_target()
            .filter(|unit| object_of(unit) == path)
            .map(|unit| (unit.to_owned(), "loaded"))
    }

    /// The mount unit whose object `path` is.
    fn mount_at(&self, path: &str) -> Option<&'static str> {
        self.script
            .mounts
            .keys()
            .copied()
            .find(|name| mount_object(name) == path)
    }

    fn unit(&self, path: &str) -> Option<&'static str> {
        [SERVICE_UNIT, SOCKET_UNIT]
            .into_iter()
            .find(|unit| self.fixture["RUNNING"][unit]["object_path"] == path)
    }

    /// One property as `busctl` prints it.
    fn property(&mut self, unit: &'static str, interface: &str, property: &str) -> Output {
        let keyed =
            |key: &(&'static str, &'static str, &'static str)| *key == (unit, interface, property);
        if let Some((_, raw)) = self.script.raw.iter().find(|(key, _)| keyed(key)) {
            return success(raw.as_bytes());
        }
        if self.script.missing.iter().any(keyed) {
            return failure("Unknown property.\n");
        }
        if self.script.failed_units.contains(unit) {
            match (interface, property) {
                ("Unit", "ActiveState") => return success(br#"{"type":"s","data":"failed"}"#),
                ("Unit", "SubState") => return success(br#"{"type":"s","data":"failed"}"#),
                ("Service", "MainPID") => return success(br#"{"type":"u","data":0}"#),
                _ => {}
            }
        }
        let phase = match self.phase(unit) {
            Phase::Running => "RUNNING",
            Phase::Stopped => "STOPPED",
        };
        let while_in = match self.phase(unit) {
            Phase::Running => &self.script.running,
            Phase::Stopped => &self.script.stopped,
        };
        let replacement = self
            .script
            .replaced
            .iter()
            .chain(while_in.iter())
            .find(|(key, _)| keyed(key));
        if let Some((_, replaced)) = replacement {
            return success(replaced.to_string().as_bytes());
        }
        match self.fixture[phase][unit][interface].get(property) {
            Some(value) => success(value.to_string().as_bytes()),
            None if (unit, interface, property) == (SOCKET_UNIT, "Socket", "Service") => {
                failure(self.script.socket_service_error.unwrap_or(
                    "Failed to get property Service on interface org.freedesktop.systemd1.Socket: Unknown interface org.freedesktop.systemd1.Socket or property Service.\n",
                ))
            }
            None => failure("Unknown property.\n"),
        }
    }

    fn busctl(&mut self, args: &[&str]) -> Output {
        assert_eq!(
            &args[..3],
            ["--system", "--auto-start=no", "--json=short"],
            "busctl is asked for the system manager, without starting anything, in JSON: {args:?}"
        );
        // busctl parses options anywhere until `--` (getopt_long): an
        // argument such as `-.mount` must come after one.
        let ended = args[3] == "--";
        assert!(
            ended || args[4..].iter().all(|arg| !arg.starts_with('-')),
            "busctl would read an argument as an option: {args:?}"
        );
        let args: Vec<&str> = if ended {
            args[..3].iter().chain(&args[4..]).copied().collect()
        } else {
            args.to_vec()
        };
        let args = args.as_slice();
        match args[3] {
            "get-property" => {
                assert_eq!(args[4], BUS, "{args:?}");
                let (path, interface, property) = (args[5], args[6], args[7]);
                assert_eq!(args.len(), 8, "{args:?}");
                if path == MANAGER {
                    assert_eq!(interface, format!("{BUS}.Manager"));
                    if property == "Version" || property == "Architecture" || property == "NJobs" {
                        if let Some(replaced) = self.script.manager.get(property) {
                            return success(replaced.to_string().as_bytes());
                        }
                    }
                    if property == "NJobs"
                        && self.script.manager_busy_when_stopped
                        && self.phase(SERVICE_UNIT) == Phase::Stopped
                    {
                        self.script.manager_busy_when_stopped = false;
                        return success(br#"{"type":"u","data":1}"#);
                    }
                    if property == "NJobs"
                        && ((self.phase(SERVICE_UNIT) == Phase::Stopped
                            && (self.script.manager_stays_busy
                                || self
                                    .script
                                    .manager_settles_after
                                    .is_some_and(|end| self.paused < end)))
                            || (self.script.manager_busy_after_checker && self.checker.is_none()))
                    {
                        return success(br#"{"type":"u","data":1}"#);
                    }
                    return match self.fixture["manager"].get(property) {
                        Some(value) => success(value.to_string().as_bytes()),
                        None => failure("Unknown property.\n"),
                    };
                }
                if let Some(mount) = self.mount_at(path) {
                    let member = |name: &str| format!("{BUS}.Unit {name}");
                    let text = |data: &str| {
                        success(
                            serde_json::json!({"type": "s", "data": data})
                                .to_string()
                                .as_bytes(),
                        )
                    };
                    let (load_state, fragment) = self.script.mounts[mount];
                    if self
                        .script
                        .mount_missing
                        .iter()
                        .any(|&(unit, member)| (unit, member) == (mount, property))
                    {
                        return failure("Unknown property.\n");
                    }
                    let id = self.script.mount_ids.get(mount).copied().unwrap_or(mount);
                    return match format!("{interface} {property}") {
                        line if line == member("Id") => text(id),
                        line if line == member("LoadState") => text(load_state),
                        line if line == member("FragmentPath") => text(fragment),
                        other => panic!("a mount property outside the contract: {other}"),
                    };
                }
                if let Some((unit, load_state)) = self.display_manager_at(path) {
                    let text = |data: &str| {
                        success(
                            serde_json::json!({"type": "s", "data": data})
                                .to_string()
                                .as_bytes(),
                        )
                    };
                    let interface = interface
                        .strip_prefix(&format!("{BUS}."))
                        .expect("a systemd interface");
                    return match (interface, property) {
                        ("Unit", "Id") => text(&unit),
                        ("Unit", "LoadState") => text(load_state),
                        _ if unit == "lightdm.service" => {
                            self.lightdm_property(interface, property)
                        }
                        _ => failure("Unknown property.\n"),
                    };
                }
                let Some(unit) = self.unit(path) else {
                    return failure("Unknown object.\n");
                };
                let interface = interface
                    .strip_prefix(&format!("{BUS}."))
                    .expect("a systemd interface");
                if self.script.unloaded.contains(unit) {
                    return failure("Unit is not loaded.\n");
                }
                if property == "UnitFileState" && self.script.masked.contains(unit) {
                    return success(br#"{"type":"s","data":"masked"}"#);
                }
                let mut output = self.property(unit, interface, property);
                if let Some((_, text)) = self
                    .script
                    .stderr
                    .iter()
                    .find(|(key, _)| **key == (unit, interface, property))
                {
                    output.stderr = text.as_bytes().to_vec();
                }
                output
            }
            "call" => {
                assert_eq!(
                    &args[4..7],
                    [BUS, MANAGER, &format!("{BUS}.Manager")],
                    "{args:?}"
                );
                match &args[7..] {
                    ["GetUnit", "s", name] => {
                        if let Some(error) = self.script.get_unit_errors.get(name) {
                            return failure(error);
                        }
                        if self.script.unloaded.contains(name) {
                            return failure(&format!("Call failed: Unit {name} not loaded.\n"));
                        }
                        let captured = &self.fixture["display_manager"];
                        let path = if self.script.mounts.contains_key(name) {
                            Some(mount_object(name))
                        } else if [SERVICE_UNIT, SOCKET_UNIT].contains(name) {
                            self.fixture["RUNNING"][name]["object_path"]
                                .as_str()
                                .map(str::to_owned)
                        } else if *name == DISPLAY_MANAGER && self.alias_target().is_some() {
                            self.alias_target().map(object_of)
                        } else if self.alias_target() == Some(*name) {
                            Some(object_of(name))
                        } else if captured["unit"] == *name {
                            captured["object"].as_str().map(str::to_owned)
                        } else {
                            self.fixture["loaded_aliases"][name]
                                .as_str()
                                .map(str::to_owned)
                        };
                        match path {
                            Some(path) => {
                                success(format!(r#"{{"type":"o","data":["{path}"]}}"#).as_bytes())
                            }
                            None => failure(&format!("Call failed: Unit {name} not loaded.\n")),
                        }
                    }
                    ["ListJobs"] => {
                        let jobs = self
                            .script
                            .manager
                            .get("ListJobs")
                            .unwrap_or(&self.fixture["manager"]["ListJobs"]);
                        success(jobs.to_string().as_bytes())
                    }
                    other => panic!("a method outside the contract: {other:?}"),
                }
            }
            other => panic!("a verb outside the contract: {other}"),
        }
    }

    /// A property of LightDM's unit: a test's replacement, the capture's
    /// `display_manager_unit`, or the configuration the packaged drop-in
    /// gives it, synthesized because no LightDM host was captured.
    fn lightdm_property(&mut self, interface: &str, property: &str) -> Output {
        if (interface, property) == ("Unit", "InvocationID") {
            if let Some(byte) = self.script.lightdm_invocations.pop_front() {
                return success(
                    serde_json::json!({"type": "ay", "data": vec![byte; 16]})
                        .to_string()
                        .as_bytes(),
                );
            }
        }
        let keyed = |key: &(&'static str, &'static str, &'static str)| {
            *key == ("lightdm.service", interface, property)
        };
        if self.script.missing.iter().any(keyed) {
            return failure("Unknown property.\n");
        }
        if let Some((_, value)) = self.script.replaced.iter().find(|(key, _)| keyed(key)) {
            return success(value.to_string().as_bytes());
        }
        if let Some(value) = self.fixture["display_manager_unit"][interface].get(property) {
            return success(value.to_string().as_bytes());
        }
        let value = match (interface, property) {
            ("Unit", "ActiveState") => serde_json::json!({"type": "s", "data": "inactive"}),
            ("Unit", "SubState") => serde_json::json!({"type": "s", "data": "dead"}),
            ("Unit", "Job") => serde_json::json!({"type": "(uo)", "data": [0, "/"]}),
            ("Unit", "InvocationID") => serde_json::json!({"type": "ay", "data": []}),
            ("Service", "MainPID") => serde_json::json!({"type": "u", "data": 0}),
            ("Service", "ExecMainStartTimestampMonotonic") => {
                serde_json::json!({"type": "t", "data": 0})
            }
            ("Unit", "DropInPaths") => serde_json::json!({
                "type": "as",
                "data": ["/usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf"],
            }),
            ("Unit", "Requires") => serde_json::json!({
                "type": "as",
                "data": ["irlume-lightdm-prepare.service", "sysinit.target", "system.slice"],
            }),
            ("Unit", "After") => serde_json::json!({
                "type": "as",
                "data": [
                    "irlume-lightdm-prepare.service",
                    "sysinit.target",
                    "system.slice",
                    "systemd-user-sessions.service"
                ],
            }),
            ("Service", "ExecStartPreEx") => serde_json::json!({
                "type": "a(sasasttttuii)",
                "data": [
                    ["/usr/bin/irlume", ["/usr/bin/irlume", "login", "lightdm-view-check"], [], 0, 0, 0, 0, 0, 0, 0],
                    [
                        "/usr/bin/irlume",
                        ["/usr/bin/irlume", "login", "lightdm-managed-prepare", "lightdm.service"],
                        ["ignore-failure"],
                        0, 0, 0, 0, 0, 0, 0
                    ]
                ],
            }),
            ("Service", "BindReadOnlyPaths") => serde_json::json!({
                "type": "a(ssbt)",
                "data": [
                    ["/etc/pam.d", "/run/irlume-lightdm-source/etc", false, 16384],
                    ["/usr/lib/pam.d", "/run/irlume-lightdm-source/vendor", true, 16384],
                    ["/run/irlume-lightdm/pam.d", "/etc/pam.d", false, 16384],
                    ["/run/irlume-lightdm", "/run/irlume-lightdm", false, 16384]
                ],
            }),
            ("Service", "ExecPaths") => serde_json::json!({
                "type": "as",
                "data": ["/run/irlume-lightdm"],
            }),
            // The stock units (Debian 12 lightdm 1.26.0-8
            // `debian/lightdm.service`, Arch lightdm 1.33.1-1
            // `lightdm.service`): `BusName=` makes them `Type=dbus`.
            ("Service", "Type") => serde_json::json!({"type": "s", "data": "dbus"}),
            ("Service", "BusName") => {
                serde_json::json!({"type": "s", "data": "org.freedesktop.DisplayManager"})
            }
            ("Service", "UnsetEnvironment") => serde_json::json!({"type": "as", "data": []}),
            ("Service", "ExecStartEx") => {
                let lightdm = match self.family.package_manager {
                    irlume_common::backend_platform::PackageManager::Dpkg => "/usr/sbin/lightdm",
                    irlume_common::backend_platform::PackageManager::Pacman => "/usr/bin/lightdm",
                };
                serde_json::json!({
                    "type": "a(sasasttttuii)",
                    "data": [[lightdm, [lightdm], [], 0, 0, 0, 0, 0, 0, 0]],
                })
            }
            ("Service", "ExecStartPostEx") => serde_json::json!({
                "type": "a(sasasttttuii)",
                "data": [[
                    "/usr/bin/irlume",
                    ["/usr/bin/irlume", "login", "lightdm-managed-commit", "lightdm.service"],
                    ["ignore-failure"],
                    0, 0, 0, 0, 0, 0, 0
                ]],
            }),
            _ => return failure("Unknown property.\n"),
        };
        success(value.to_string().as_bytes())
    }

    fn dpkg_query(&self, args: &[&str]) -> Output {
        if let Some(answer) = self.script.dpkg_query.get(&args.join(" ")) {
            return answer.clone();
        }
        match args {
            ["-S", path] => success(format!("irlume: {path}\n").as_bytes()),
            ["--control-show", "irlume", "md5sums"] => success(
                b"0123456789abcdef0123456789abcdef  usr/lib/systemd/system/lightdm.service.d/50-irlume-pam.conf\n\
                  0123456789abcdef0123456789abcdef  usr/lib/x86_64-linux-gnu/security/pam_irlume_view.so\n",
            ),
            other => panic!("a dpkg-query outside the contract: {other:?}"),
        }
    }

    /// A descriptor of its own for each acquisition, as the installed lease
    /// opens one, so that a lock lives exactly as long as its holder.
    fn lease_file(&self, path: &'static str) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.dir.join(path))
            .unwrap()
    }
}

/// The object path systemd gives a unit name of letters and dots.
fn object_of(unit: &str) -> String {
    format!(
        "/org/freedesktop/systemd1/unit/{}",
        unit.replace('.', "_2e")
    )
}

/// The object path systemd gives a mount unit name, which escapes `-` too.
fn mount_object(unit: &str) -> String {
    format!(
        "/org/freedesktop/systemd1/unit/{}",
        unit.replace('-', "_2d").replace('.', "_2e")
    )
}

fn success(stdout: &[u8]) -> Output {
    Output {
        status: ExitStatus::from_raw(0),
        stdout: stdout.to_vec(),
        stderr: Vec::new(),
    }
}

fn failure(stderr: &str) -> Output {
    Output {
        status: ExitStatus::from_raw(1 << 8),
        stdout: Vec::new(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

impl super::backend_systemd::Host for Scripted {
    type Lease = File;

    fn tool(&mut self, tool: Tool) -> Option<PathBuf> {
        let short = tool.packaged().rsplit('/').next().unwrap_or_default();
        if self.script.tools_missing.contains(short) {
            return None;
        }
        if self.script.tool_elsewhere.contains(short) {
            return Some(PathBuf::from(format!("/usr/local/bin/{short}")));
        }
        Some(PathBuf::from(tool.packaged()))
    }

    fn root(&self) -> bool {
        self.script.root
    }

    fn family(&mut self) -> io::Result<&'static PlatformFamily> {
        match self.family_error {
            Some(kind) => Err(io::Error::new(kind, "scripted os-release")),
            None => Ok(self.family),
        }
    }

    fn run(&mut self, tool: Tool, args: &[&str], _deadline: Instant) -> io::Result<Output> {
        self.log.push(format!("run:{tool:?} {}", args.join(" ")));
        if tool == Tool::Busctl
            && self.script.socket_service_timeout
            && args
                .get(6)
                .is_some_and(|interface| *interface == "org.freedesktop.systemd1.Socket")
            && args.get(7) == Some(&"Service")
        {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let output = match tool {
            Tool::Busctl => self.busctl(args),
            Tool::Systemctl => self.systemctl(args),
            Tool::Dpkg => {
                assert_eq!(args, ["--print-architecture"], "{args:?}");
                match self.script.architecture {
                    Some(architecture) => success(format!("{architecture}\n").as_bytes()),
                    None => failure("dpkg: error: cannot open database\n"),
                }
            }
            Tool::DpkgQuery => self.dpkg_query(args),
            Tool::PacmanConf => match args {
                ["Architecture"] => match self.script.architecture {
                    Some(architecture) => success(format!("{architecture}\n").as_bytes()),
                    None => failure("error parsing '/etc/pacman.conf'\n"),
                },
                ["DBPath"] => match self.script.dbpath.pop_front() {
                    None => success(b"/var/lib/pacman/\n"),
                    Some(Some(path)) => success(format!("{path}\n").as_bytes()),
                    Some(None) => failure("error parsing '/etc/pacman.conf'\n"),
                },
                other => panic!("a pacman-conf query outside the contract: {other:?}"),
            },
        };
        Ok(output)
    }

    fn check(
        &mut self,
        daemon: &File,
        arguments: &[&str],
        environment: &[(OsString, OsString)],
    ) -> io::Result<Output> {
        use std::os::unix::fs::MetadataExt as _;
        self.log.push("check".to_owned());
        assert_eq!(arguments, [CHECKER_FLAG], "{arguments:?}");
        // The descriptor is the one the receipt verified.
        let (a, b) = (
            daemon.metadata().unwrap(),
            self.files["daemon"].metadata().unwrap(),
        );
        assert_eq!((a.dev(), a.ino()), (b.dev(), b.ino()));
        self.checker_environment = environment.to_vec();
        if self.script.checker_unpairs_units {
            self.phase.insert(SOCKET_UNIT, Phase::Stopped);
            self.bound = false;
        }
        if self.script.checker_replaces_daemon {
            self.changed_daemon_at = Some(self.installed_calls + 1);
        }
        Ok(self.checker.take().expect("the checker runs once"))
    }

    fn status(&mut self, _deadline: Instant) -> io::Result<(u32, BackendStatus)> {
        self.log.push("status".to_owned());
        match self.script.status.pop_front() {
            Some(answer) => answer.map_err(io::Error::from),
            None => match (self.script.confirm, self.record.as_ref().copied()) {
                (Some(pid), Ok(selection)) => Ok((pid, BackendStatus::ready(selection))),
                _ => Err(io::Error::from(io::ErrorKind::NotFound)),
            },
        }
    }

    fn now(&self) -> Instant {
        self.clock + self.paused
    }

    fn pause(&mut self, time: Duration) {
        self.paused += time;
    }

    fn installed(&mut self) -> io::Result<Option<VerifiedInstall>> {
        self.log.push("installed".to_owned());
        self.installed_calls += 1;
        if let Some(calls) = self.installed_fails_at {
            if self.installed_calls == calls {
                self.log.push("refused:receipt".to_owned());
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
        }
        if let Some((what, kind)) = self.installed {
            self.log.push(format!("refused:{what}"));
            return Err(io::Error::from(kind));
        }
        if self.script.no_receipt {
            return Ok(None);
        }
        let file = |name: &'static str| self.files[name].try_clone().unwrap();
        Ok(Some(VerifiedInstall {
            family: self.family,
            daemon: if self.changed_daemon_at == Some(self.installed_calls) {
                file("service")
            } else {
                file("daemon")
            },
            service: file("service"),
            socket: file("socket"),
            drop_in: file("drop-in"),
        }))
    }

    fn stock_daemon(&mut self) -> io::Result<File> {
        self.log.push("stock-daemon".to_owned());
        Ok(self.files["daemon"].try_clone().unwrap())
    }

    fn named(&mut self, path: &str) -> io::Result<super::backend_systemd::admit::Identity> {
        self.log.push(format!("named:{path}"));
        if let Some(kind) = self.script.named_errors.get(path) {
            return Err(io::Error::from(*kind));
        }
        if self.script.local_drop_ins.contains(path) {
            return Ok(self.identity("drop-in"));
        }
        // A path outside the capture is not a trusted file.
        let name = self.stand_in(path)?;
        // Another file stands where this one should be, or the daemon was
        // replaced as `installed` sees it.
        let replaced = name == "daemon" && self.changed_daemon_at == Some(self.installed_calls);
        if self.script.foreign_file.contains(name) || replaced {
            return Ok(self.identity(if name == "daemon" {
                "service"
            } else {
                "daemon"
            }));
        }
        Ok(self.identity(name))
    }

    fn lease(&mut self, kind: BackendLeaseKind) -> Result<Option<File>, SelectionError> {
        let name = match kind {
            BackendLeaseKind::Writer => "Writer",
            BackendLeaseKind::EngineShared => "EngineShared",
            BackendLeaseKind::EngineExclusive => "EngineExclusive",
        };
        self.log.push(format!("lease:{name}"));
        if !self.directory || (kind == BackendLeaseKind::EngineExclusive && self.missing_fence) {
            return Ok(None);
        }
        if self.contended.contains(name) {
            return Err(io::Error::from(io::ErrorKind::WouldBlock).into());
        }
        // The installed lease names the refused lock file beside the record.
        let lock = match kind {
            BackendLeaseKind::Writer => Lock::Writer,
            BackendLeaseKind::EngineShared | BackendLeaseKind::EngineExclusive => Lock::Engine,
        };
        if self.script.malformed.contains(&lock) {
            return Err(SelectionError::MalformedLockFile {
                path: match lock {
                    Lock::Writer => PathBuf::from(SELECTION_PATH)
                        .with_file_name("inference-backend-writer.lock"),
                    Lock::Engine => PathBuf::from(ENGINE_LOCK_PATH),
                },
            });
        }
        // Both engine modes share one lock file, as the installed fences do.
        let (path, mode) = match kind {
            BackendLeaseKind::Writer => ("Writer", libc::LOCK_EX),
            BackendLeaseKind::EngineExclusive => ("Engine", libc::LOCK_EX),
            BackendLeaseKind::EngineShared => ("Engine", libc::LOCK_SH),
        };
        let file = self.lease_file(path);
        // SAFETY: the live file owns its descriptor; flock takes no pointers.
        if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Some(file))
    }

    fn selection(&mut self) -> Result<Selection, SelectionError> {
        self.log.push("selection".to_owned());
        match self.record.as_ref() {
            Ok(selection) => Ok(*selection),
            Err(SelectionError::Invalid) => Err(SelectionError::Invalid),
            Err(SelectionError::Untrusted) => Err(SelectionError::Untrusted),
            Err(SelectionError::MalformedLockFile { path }) => {
                Err(SelectionError::MalformedLockFile { path: path.clone() })
            }
            Err(SelectionError::Io(error)) => Err(io::Error::from(error.kind()).into()),
        }
    }

    fn publish(&mut self, selection: Selection) -> Result<AtomicWrite, SelectionError> {
        self.log
            .push(format!("publish:{}", label(selection.backend)));
        self.published.push(Some(selection));
        self.record = Ok(selection);
        std::mem::replace(&mut self.write, Ok(AtomicWrite::Durable))
    }

    fn remove(&mut self) -> Result<AtomicWrite, SelectionError> {
        self.log.push("remove".to_owned());
        self.published.push(None);
        self.record = Ok(Selection::default());
        std::mem::replace(&mut self.removal, Ok(AtomicWrite::Durable))
    }

    fn package_locks(&mut self, locks: &PackageLocks) -> Result<usize, PackageLockError> {
        let manager = match locks {
            PackageLocks::Dpkg => {
                self.log.push("package-locks".to_owned());
                irlume_common::backend_platform::PackageManager::Dpkg
            }
            PackageLocks::Pacman { db_dir } => {
                self.log
                    .push(format!("package-locks:pacman:{}", db_dir.display()));
                irlume_common::backend_platform::PackageManager::Pacman
            }
        };
        self.package_locks
            .take()
            .unwrap_or(Ok(package_lock_count(manager)))
    }

    fn release_packages(&mut self) -> Result<(), PackageLockError> {
        self.log.push("package-locks-released".to_owned());
        self.packages_released += 1;
        Ok(())
    }

    fn pacman_conf(&mut self) -> io::Result<super::backend_systemd::admit::Identity> {
        self.log.push("named:/etc/pacman.conf".to_owned());
        self.pacman_conf_reads += 1;
        if self.script.pacman_conf_replaced && self.pacman_conf_reads > 1 {
            return Ok(self.identity("drop-in"));
        }
        Ok(self.identity("pacman.conf"))
    }

    fn executable(&mut self, pid: u32) -> io::Result<super::backend_systemd::admit::Identity> {
        self.log.push(format!("executable:{pid}"));
        Ok(if self.script.daemon_pids.contains(&pid) {
            self.identity("daemon")
        } else {
            self.identity("service")
        })
    }

    fn bound(&mut self, path: &str) -> io::Result<bool> {
        self.log.push(format!("bound:{path}"));
        assert_eq!(path, "/run/irlume.sock");
        Ok(self.bound)
    }

    fn library_versions(&mut self, path: &str) -> io::Result<Vec<String>> {
        self.log.push(format!("library:{path}"));
        if self.script.library_lost_when_stopped && self.phase(SERVICE_UNIT) == Phase::Stopped {
            return Err(io::ErrorKind::NotFound.into());
        }
        let definitions = match self.script.libraries.get(path) {
            Some(Err(kind)) => return Err(io::Error::from(*kind)),
            Some(Ok(definitions)) => definitions.clone(),
            None => default_definitions(self.family, path),
        };
        Ok(definitions.into_iter().map(str::to_owned).collect())
    }

    fn pam_stack(
        &mut self,
        service: &str,
        _record: ShippedRecord<'_>,
    ) -> Result<Wiring, CheckError> {
        self.log.push(format!("pam:{service}"));
        let scripted = if self.phase(SERVICE_UNIT) == Phase::Stopped {
            &self.script.pam_when_stopped
        } else {
            &self.script.pam
        };
        match scripted
            .get(service)
            .or_else(|| self.script.pam.get(service))
        {
            Some(Ok(wiring)) => Ok(wiring.clone()),
            Some(Err((kind, file))) => Err(CheckError {
                kind: *kind,
                file: PathBuf::from(file),
                detail: format!("scripted {kind:?}"),
            }),
            None => Ok(Wiring::Recipe {
                digest: PAM_DIGEST.to_owned(),
            }),
        }
    }

    fn pam_view(
        &mut self,
        _record: ShippedRecord<'_>,
        module: &Path,
    ) -> Result<CoveredView, (PathBuf, io::Error)> {
        self.log.push("pam-view".to_owned());
        assert_eq!(
            module,
            Path::new(super::backend_systemd::pam::view_module(
                self.family.package_manager
            ))
        );
        if self.script.pam_view_lost_when_stopped && self.phase(SERVICE_UNIT) == Phase::Stopped {
            return Err((
                PathBuf::from("/run/irlume-lightdm/pam.d/lightdm"),
                io::ErrorKind::NotFound.into(),
            ));
        }
        match self.script.pam_view {
            Some((file, kind)) if self.script.pam_view_record => Err((
                PathBuf::from(file),
                record_error(&io::Error::new(kind, "scripted")),
            )),
            Some((file, kind)) => Err((PathBuf::from(file), io::Error::from(kind))),
            None => Ok(CoveredView {
                services: self
                    .script
                    .view_services
                    .clone()
                    .unwrap_or_else(|| vec!["lightdm", "lightdm-autologin", "lightdm-greeter"])
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                blocked: self.script.view_blocked,
            }),
        }
    }

    fn lightdm_services(&mut self) -> io::Result<Vec<u8>> {
        self.log.push("lightdm-services".to_owned());
        if self.script.loaded_services_lost_when_stopped
            && self.phase(SERVICE_UNIT) == Phase::Stopped
        {
            return Err(io::ErrorKind::NotFound.into());
        }
        match &self.script.loaded_services {
            Some(Ok(text)) => Ok(text.clone().into_bytes()),
            Some(Err(kind)) => Err((*kind).into()),
            None => Ok(Self::loaded_services_record(
                1,
                42,
                123_456,
                &["lightdm", "lightdm-autologin", "lightdm-greeter"],
            )
            .into_bytes()),
        }
    }

    fn lightdm_mounts(&mut self, pid: u32) -> io::Result<LightDmMounts> {
        self.log.push(format!("lightdm-mounts:{pid}"));
        if self.script.lightdm_mounts_lost_when_stopped {
            return if self.phase(SERVICE_UNIT) == Phase::Stopped {
                Err(io::ErrorKind::NotFound.into())
            } else {
                Ok(vec![((1, 2), 3)])
            };
        }
        self.script
            .lightdm_mounts
            .pop_front()
            .unwrap_or(Err(io::ErrorKind::NotFound))
            .map_err(io::Error::from)
    }

    fn shipped_file(&mut self, path: &str, _record: ShippedRecord<'_>) -> io::Result<ShippedFile> {
        self.log.push(format!("record:{path}"));
        Ok(self.script.drop_in)
    }
}

/// What a host library of `family` defines when a test does not say: the
/// distribution's own, above its floor, so that no replay is refused at the
/// symbol floor. For Debian 12, bookworm's `libc6` 2.36-9+deb12u14 and
/// `libstdc++6` 12.2.0-14+deb12u1, as `backend_platform` names their highest
/// versions; for Arch, archhost's `glibc` 2.44 and `libstdc++` 16.2.1 as
/// `readelf -V` read them on 2026-12-02. A few lower versions and the
/// non-numeric names each library has stand beside the highest.
fn default_definitions(family: &PlatformFamily, path: &str) -> Vec<&'static str> {
    let arch = family.os_id == "arch";
    if path == family.host_libraries[0] {
        if arch {
            vec![
                "GLIBC_2.2.5",
                "GLIBC_2.34",
                "GLIBC_2.43",
                "GLIBC_2.44",
                "GLIBC_PRIVATE",
            ]
        } else {
            vec![
                "GLIBC_2.2.5",
                "GLIBC_2.34",
                "GLIBC_2.35",
                "GLIBC_2.36",
                "GLIBC_PRIVATE",
            ]
        }
    } else if path == family.host_libraries[1] {
        if arch {
            vec![
                "GLIBCXX_3.4",
                "GLIBCXX_3.4.9",
                "GLIBCXX_3.4.36",
                "CXXABI_1.3",
                "CXXABI_1.3.17",
                "CXXABI_TM_1",
            ]
        } else {
            vec![
                "GLIBCXX_3.4",
                "GLIBCXX_3.4.9",
                "GLIBCXX_3.4.30",
                "CXXABI_1.3",
                "CXXABI_1.3.13",
                "CXXABI_TM_1",
            ]
        }
    } else {
        panic!("a library outside the family's two: {path}")
    }
}

/// The captured Arch host, a standard base, turned into the layout the
/// LiteRT base package installs. Synthesized from the standard capture, not
/// captured: `Service.Environment` gains the family's `ORT_DYLIB_PATH`,
/// `Unit.DropInPaths` names the vendor drop-in, and the capture's files bind
/// that path to the drop-in stand-in.
pub(super) fn arch_capable(host: &mut Scripted) {
    use irlume_common::backend_receipt::DROP_IN_PATH;
    let mut environment = host.fixture["RUNNING"][SERVICE_UNIT]["Service"]["Environment"]["data"]
        .as_array()
        .expect("the captured environment")
        .clone();
    environment.push(serde_json::json!(format!(
        "ORT_DYLIB_PATH={}",
        host.family.units.ort_dylib_path
    )));
    host.script.replaced.insert(
        (SERVICE_UNIT, "Service", "Environment"),
        serde_json::json!({"type": "as", "data": environment}),
    );
    host.script.replaced.insert(
        (SERVICE_UNIT, "Unit", "DropInPaths"),
        serde_json::json!({"type": "as", "data": [DROP_IN_PATH]}),
    );
    host.fixture["files"][DROP_IN_PATH] = serde_json::json!({"canonical": DROP_IN_PATH});
}

/// The Arch capture in the capable layout with `display-manager.service`
/// resolved to a loaded `lightdm.service`: not captured, synthesized.
pub(super) fn arch_lightdm() -> Scripted {
    let mut host = Scripted::on(ARCH_262, &irlume_common::backend_platform::ARCH);
    arch_capable(&mut host);
    host.script.alias_unit = Some("lightdm.service");
    host
}

impl Drop for Scripted {
    fn drop(&mut self) {
        self.files.clear();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_shared_engine_holder_blocks_an_exclusive_engine_request() {
    use super::backend_systemd::Host as _;
    let mut host = Scripted::running();
    let shared = host
        .lease(BackendLeaseKind::EngineShared)
        .unwrap()
        .expect("a shared engine lease");
    let refused = host.lease(BackendLeaseKind::EngineExclusive);
    assert!(
        matches!(&refused, Err(SelectionError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock),
        "{refused:?}"
    );
    // The holder's descriptor is the only one: once it drops, the lock is
    // free. The release is not always visible at once: a child process that
    // another test of this target is starting still holds a copy of the
    // descriptor table between fork and exec, so the request is retried,
    // within a bound.
    drop(shared);
    let deadline = Instant::now() + Duration::from_secs(10);
    let exclusive = loop {
        match host.lease(BackendLeaseKind::EngineExclusive) {
            Ok(Some(file)) => break file,
            Ok(None) => panic!("the engine fence vanished"),
            Err(SelectionError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "free once the shared holder lets go"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("{error:?}"),
        }
    };
    let shared = host.lease(BackendLeaseKind::EngineShared);
    assert!(
        matches!(&shared, Err(SelectionError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock),
        "{shared:?}"
    );
    drop(exclusive);
}

fn label(backend: irlume_common::backend::Backend) -> &'static str {
    match backend {
        irlume_common::backend::Backend::Hybrid => "hybrid",
        irlume_common::backend::Backend::LiteRt => "litert",
    }
}
