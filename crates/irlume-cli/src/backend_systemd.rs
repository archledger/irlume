// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The systemd manager adapter of the backend transaction (ADR-0043 §6):
//! the installed system behind [`ActivationOps`], admitted by the family,
//! systemd major and display-manager row of `backend_platform`.
//!
//! The adapter reads the loaded units as typed D-Bus properties through
//! `busctl`, at its fixed path, and decides in [`admit::admit`]; it acts
//! through `systemctl`. No tool's text is parsed as output. Every effect
//! goes through [`Host`], so a test replays the published capture.

// The paths are written out so that the file loads the same way from the
// binary and from the test that includes it by path.
#[path = "backend_systemd/admit.rs"]
pub(crate) mod admit;
#[path = "backend_systemd/capture.rs"]
pub(crate) mod capture;
#[path = "backend_systemd/lightdm.rs"]
mod lightdm;
#[path = "backend_systemd/loaded_services.rs"]
pub(crate) mod loaded_services;
#[path = "backend_systemd/pam.rs"]
pub(crate) mod pam;
#[path = "backend_systemd/typed.rs"]
pub(crate) mod typed;

use admit::{
    admit, architecture_property, lock_manager, options_include, DisplayManagerSeen, ExecRow,
    Identity, LightDmUnit, Manager, Packaged, Refusal, Service, ServiceConfig, Snapshot, Socket,
    SocketConfig, State, UnitFile, DISPLAY_MANAGER, PACMAN_CONF, PACMAN_DBPATH, SERVICE_UNIT,
    SOCKET_UNIT,
};
use irlume_common::backend::Shipped;
use irlume_common::backend::{
    package_lock_count, pacman_db_dir, Backend, BackendLease, BackendLeaseKind, PackageLockError,
    PackageLocks, Selection, SelectionError, SELECTION_PATH,
};
use irlume_common::backend_activation::{
    activate, ActivationError, ActivationOps, PendingReason, PlatformReason, PreflightReason,
    QuiesceReason, RecheckReason, ResumeReason, UnitsAfterFailedResume,
};
use irlume_common::backend_platform::PamWiring;
use irlume_common::backend_platform::{
    installed_family, DisplayManagerRow, PackageManager, PlatformFamily, StockUnitValues,
};
use irlume_common::backend_receipt::{
    trusted_open, Receipt, VerifiedInstall, DAEMON_PATH, OS_RELEASE_PATH, SERVICE_PATH,
    SOCKET_UNIT_PATH,
};
use irlume_common::backend_status::{self, BackendStatus};
use irlume_common::{platform::SystemCommand, AtomicWrite, SOCKET_PATH};
use pam::{
    is_record_error, shipped_bytes, stack_digest, trusted_bytes, trusted_stack_read, view_module,
    CheckError, RecipeCheck, RecipeEvidence, ShippedFile, ShippedRecord, ViewWalk, Wiring,
    LIGHTDM_DROP_IN,
};
use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The system manager's D-Bus name, also the prefix of its interfaces.
pub(crate) const BUS: &str = "org.freedesktop.systemd1";
/// The name stock LightDM takes after loading its configuration.
pub(crate) const LIGHTDM_BUS_NAME: &str = "org.freedesktop.DisplayManager";
/// The manager's object.
pub(crate) const MANAGER: &str = "/org/freedesktop/systemd1";
/// The daemon's camera-free LiteRT check.
pub(crate) const CHECKER_FLAG: &str = "--check-litert-payload";
/// The only variable a tool or the checker gets beside what admission read.
pub(crate) const STOCK_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
/// The status socket's path, for the reply.
pub(crate) const STATUS_PATH: &str = irlume_common::backend_status::STATUS_PATH;
/// What an administrator runs when the adapter cannot stop or prove the
/// stop, the socket first.
pub(crate) const MANUAL_STOP: [&str; 2] = [
    "systemctl stop irlumed.socket",
    "systemctl stop irlumed.service",
];
/// The two units, the socket first: the order they are stopped in and
/// started in.
const UNITS: [&str; 2] = [SOCKET_UNIT, SERVICE_UNIT];

/// How a refusal and an unperformed check name the host's symbol floor.
pub(crate) const SYMBOL_FLOOR: &str = "symbol floor";
/// A shared stack that is not the recipe, or is absent.
const NOT_THE_RECIPE: &str =
    "not the stack irlume writes for this login screen: run sudo irlume login enable --apply";
/// A LightDM private view that is not there.
const VIEW_NOT_PREPARED: &str = "LightDM's private PAM view is not prepared: run sudo irlume login lightdm-prestart lightdm.service, or restart LightDM, which runs it first";
/// The packaged module LightDM's view retains a copy of, not there.
const VIEW_MODULE_MISSING: &str =
    "irlume's packaged pam_irlume_view.so is not installed: reinstall irlume's package";
/// The installed method's file, refused under its own name.
const METHOD_FILE: &str = "/etc/irlume/method";
/// The recorded login recipes, refused under their own name.
const LOGIN_RECIPES_FILE: &str = "/etc/irlume/login-recipes.json";

/// The admitted row's entry in `family`'s table, which the PAM half of
/// admission reads.
///
/// # Errors
/// A row the table does not hold: admission chose it from that table, so
/// this is a broken invariant, refused rather than taken as a row with no
/// PAM check.
pub(crate) fn admitted_pam_row(
    family: &PlatformFamily,
    id: &str,
) -> Result<&'static DisplayManagerRow, Refusal> {
    family
        .display_managers
        .iter()
        .find(|row| row.id == id)
        .ok_or_else(|| {
            Refusal::new(
                PlatformReason::Unverified,
                admit::DISPLAY_MANAGER,
                format!(
                    "the admitted row {id:?} is not in the table for {}",
                    family.id
                ),
            )
        })
}

/// How a recheck names the admitted row's shared PAM stack:
/// `/etc/pam.d/<service>`, or "PAM stack" for a row with none.
fn pam_stack_property(row: &str) -> String {
    irlume_common::backend_platform::FAMILIES
        .iter()
        .flat_map(|family| family.display_managers)
        .find(|entry| entry.id == row)
        .and_then(|entry| match entry.pam {
            PamWiring::SharedStack { service } => Some(format!("/etc/pam.d/{service}")),
            PamWiring::LightDmPrivateView => None,
        })
        .unwrap_or_else(|| "PAM stack".to_owned())
}

/// The package manager's records for one admission.
enum Records {
    /// pacman's database directory, as `pacman-conf DBPath` named it.
    Pacman(Option<PathBuf>),
    /// What `dpkg-query` answered for each file, or how it failed.
    Dpkg(std::collections::BTreeMap<PathBuf, Result<Option<Shipped>, (io::ErrorKind, String)>>),
}

impl Records {
    fn shipped(&self, path: &Path) -> io::Result<Option<Shipped>> {
        match self {
            Records::Pacman(Some(db_dir)) => irlume_common::backend::pacman_shipped(db_dir, path),
            Records::Pacman(None) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "package record: pacman's database directory was not read",
            )),
            Records::Dpkg(found) => match found.get(path) {
                Some(Ok(record)) => Ok(*record),
                Some(Err((kind, detail))) => Err(io::Error::new(*kind, detail.clone())),
                None => Ok(None),
            },
        }
    }
}
/// How long one tool call may take.
const TOOL_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the checker may take to load and smoke the models.
const CHECK_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a stop has to leave both units dead, over the unit's own
/// ten-second stop timeout.
const STOP_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a start has to leave every unit it started active.
const START_TIMEOUT: Duration = Duration::from_secs(30);
const RESUME_SETTLE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the daemon has to confirm the requested selection.
pub(crate) const OBSERVE_TIMEOUT: Duration = Duration::from_secs(90);
/// How often the adapter looks again.
const POLL: Duration = Duration::from_millis(250);
/// Largest `/etc/pacman.conf` read; a longer one is refused.
const MAX_PACMAN_CONF: u64 = 1 << 20;

/// Read one property and narrow it. Any failure names the property.
macro_rules! read {
    ($self:ident, $object:expr, $interface:literal, $property:literal, $signature:literal, $narrow:ident) => {
        match $self.get($object, $interface, $property, $signature) {
            Ok(found) => found
                .$narrow()
                .map_err(|error| (concat!($interface, ".", $property), Unread::Shape(error))),
            Err(error) => Err((concat!($interface, ".", $property), error)),
        }
    };
}

/// A fixed-location tool the adapter runs, where the package installs it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Tool {
    Busctl,
    Systemctl,
    Dpkg,
    PacmanConf,
    DpkgQuery,
}

impl Tool {
    /// Where the supported package installs the tool.
    pub(crate) fn packaged(self) -> &'static str {
        match self {
            Tool::Busctl => "/usr/bin/busctl",
            Tool::Systemctl => "/usr/bin/systemctl",
            Tool::Dpkg => "/usr/bin/dpkg",
            Tool::PacmanConf => "/usr/bin/pacman-conf",
            Tool::DpkgQuery => "/usr/bin/dpkg-query",
        }
    }

    fn command(self) -> SystemCommand {
        match self {
            Tool::Busctl => SystemCommand::Busctl,
            Tool::Systemctl => SystemCommand::Systemctl,
            Tool::Dpkg => SystemCommand::Dpkg,
            Tool::PacmanConf => SystemCommand::PacmanConf,
            Tool::DpkgQuery => SystemCommand::DpkgQuery,
        }
    }

    /// The tool that answers a package manager's queries.
    fn of(manager: PackageManager) -> Tool {
        match manager {
            PackageManager::Dpkg => Tool::Dpkg,
            PackageManager::Pacman => Tool::PacmanConf,
        }
    }
}

/// The source directory identity and destination mount ID for each present bind.
pub(crate) type LightDmMounts = Vec<(Identity, u64)>;

/// Everything the adapter does outside its own decisions. The installed
/// system implements it; a test replays the capture through it.
pub(crate) trait Host {
    /// A lease this host took.
    type Lease;

    /// Whether this process is root.
    fn root(&self) -> bool;
    /// The host's platform family, by identity alone: no admission.
    fn family(&mut self) -> io::Result<&'static PlatformFamily>;
    /// Where a tool resolves to, at a fixed location and never through
    /// `PATH`.
    fn tool(&mut self, tool: Tool) -> Option<PathBuf>;
    /// Run one tool with the stock path and C locale, not caller variables.
    fn run(&mut self, tool: Tool, args: &[&str], deadline: Instant) -> io::Result<Output>;
    /// Execute the verified daemon descriptor with `arguments` and exactly
    /// `environment`, and collect what it prints.
    fn check(
        &mut self,
        daemon: &File,
        arguments: &[&str],
        environment: &[(OsString, OsString)],
    ) -> io::Result<Output>;
    /// One bounded query of the passive status socket.
    fn status(&mut self, deadline: Instant) -> io::Result<(u32, BackendStatus)>;
    /// The adapter's clock, which only [`Host::pause`] moves.
    fn now(&self) -> Instant;
    fn pause(&mut self, time: Duration);
    /// The receipt and the files it verified, or `None` with no receipt.
    fn installed(&mut self) -> io::Result<Option<VerifiedInstall>>;
    /// Pin the installed stock daemon for Hybrid recovery, never for preflight.
    fn stock_daemon(&mut self) -> io::Result<File>;
    /// The file a path the manager printed names, opened through trusted
    /// directories.
    fn named(&mut self, path: &str) -> io::Result<Identity>;
    fn lease(&mut self, kind: BackendLeaseKind) -> Result<Option<Self::Lease>, SelectionError>;
    fn selection(&mut self) -> Result<Selection, SelectionError>;
    fn publish(&mut self, selection: Selection) -> Result<AtomicWrite, SelectionError>;
    fn remove(&mut self) -> Result<AtomicWrite, SelectionError>;
    /// Hold the package database's locks, and say how many were taken.
    fn package_locks(&mut self, locks: &PackageLocks) -> Result<usize, PackageLockError>;
    /// Let the package database go, at readiness, and say what could not
    /// be let go as it was taken.
    fn release_packages(&mut self) -> Result<(), PackageLockError>;
    /// The identity of `/etc/pacman.conf`, opened through trusted
    /// directories. A file with an `Include` line in `[options]` is refused.
    fn pacman_conf(&mut self) -> io::Result<Identity>;
    /// The executable of a process, by identity.
    fn executable(&mut self, pid: u32) -> io::Result<Identity>;
    /// Whether anything is bound to a socket path, read from the kernel's
    /// table and never by connecting.
    fn bound(&mut self, path: &str) -> io::Result<bool>;
    /// The version definitions of a host library, opened through trusted
    /// directories. A symlink is followed once, only to a plain name in its
    /// own directory.
    fn library_versions(&mut self, path: &str) -> io::Result<Vec<String>>;
    /// Whether `/etc/pam.d/<service>` is the stack irlume writes for that
    /// login screen, each file it traverses opened through trusted
    /// directories and compared with `record`. Never asks the daemon or a
    /// camera.
    fn pam_stack(&mut self, service: &str, record: ShippedRecord<'_>)
        -> Result<Wiring, CheckError>;
    /// Walk LightDM's generated private view whole, the retained detach
    /// module and the packaged `module` it was copied from included: the
    /// services whose roots it verified, or the file that failed and why.
    fn pam_view(
        &mut self,
        record: ShippedRecord<'_>,
        module: &Path,
    ) -> Result<loaded_services::CoveredView, (PathBuf, io::Error)>;
    /// The record of the PAM services the running LightDM launch loaded,
    /// opened through trusted directories
    /// ([`loaded_services::LOADED_SERVICES_PATH`]).
    fn lightdm_services(&mut self) -> io::Result<Vec<u8>>;
    /// Check the prepared PAM view and its source binds in LightDM's own
    /// mount namespace without entering it.
    fn lightdm_mounts(&mut self, pid: u32) -> io::Result<LightDmMounts>;
    /// What the file at `path`, opened through trusted directories, is to
    /// its package record.
    fn shipped_file(&mut self, path: &str, record: ShippedRecord<'_>) -> io::Result<ShippedFile>;
}

/// What the last steps did and saw, for the reply.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Report {
    /// How the units were when the switch remembered them: running, or
    /// stopped.
    pub were_active: Option<bool>,
    /// A start was asked for in this transaction.
    pub started: bool,
    /// A unit was left as it was before the switch: both, for units that
    /// were stopped, masked or disabled; the service alone when only the
    /// socket was started.
    pub kept_stopped: bool,
    /// The units an administrator had masked, the socket first. A masked
    /// unit is left masked.
    pub masked: [bool; 2],
    /// At least one unit is disabled. Recovery leaves both stopped.
    pub disabled: bool,
    /// The most recent observation proved both units and the listener stopped.
    pub stopped: bool,
    /// What ended a step: the property and what was seen.
    pub refusal: Option<(String, String)>,
    /// The checker's own message, when it gave one.
    pub checker: Option<String>,
    /// Package database locks taken; absent files are skipped.
    pub package_locks: Option<usize>,
    /// What letting the package database go left to do by hand.
    pub package_release: Option<String>,
    /// The `ActiveState` of the socket and of the service, as last read.
    pub settled: Option<[String; 2]>,
    /// What the last full admission established.
    pub admitted: Option<admit::Admitted>,
}

/// Who an admission is for, which decides what an input the caller cannot
/// read means.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdmissionMode {
    /// Root's preflight and switch: every check is mandatory, and any
    /// error refuses, `PermissionDenied` included.
    Preflight,
    /// Restore the daemon that ran before an uncommitted switch failed.
    /// LightDM's live mounts only gate a new LiteRT selection.
    Resume,
    /// The read-only status any user may ask for: an input that fails with
    /// `PermissionDenied` is a check not performed here, named in
    /// [`StatusAdmission::unperformed`], and every other check still
    /// decides. The daemon executable and the host libraries of the symbol
    /// floor are such inputs; Task 13 adds the LightDM private view.
    Status,
}

/// An admission check status could not perform, because the caller cannot
/// read its file; preflight, which root runs, performs it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Unperformed {
    /// The check, as status names it.
    pub check: &'static str,
    /// The file the caller could not read.
    pub file: PathBuf,
}

/// What the status admission established, and what it could not check.
#[derive(Debug)]
pub(crate) struct StatusAdmission {
    pub admitted: admit::Admitted,
    pub unperformed: Vec<Unperformed>,
}

/// The LiteRT admission preflight runs, read-only and without root: the
/// same tools, snapshot, receipt and [`admit::admit`], with no package
/// lock, no `systemctl` and no write. Every admission condition preflight
/// checks is checked here except the package manager's lock, which only
/// preflight takes; a held lock is not observed. An input the caller cannot
/// read is skipped and named (see [`AdmissionMode::Status`]). Unlike
/// preflight, status does not require both units running: a service that
/// is activating, restarting or failed is a moment, not the platform.
///
/// # Errors
/// The refusal preflight's admission would give, with its reason, property
/// and detail.
pub(crate) fn admission_for_status<H: Host>(host: H) -> Result<StatusAdmission, Refusal> {
    let mut adapter = Systemd::new(host, Backend::LiteRt);
    // A family with no display-manager row is refused whatever the manager
    // says, so status asks it nothing. An os-release that cannot be read is
    // refused below, as preflight refuses it.
    if let Ok(family) = adapter.host.family() {
        if let Some(refusal) = admit::no_display_manager_row(family) {
            return Err(refusal);
        }
    }
    if let Err(reason) = adapter.admission_tools() {
        let (property, detail) = adapter.report.refusal.take().unwrap_or_default();
        return Err(Refusal {
            reason,
            property,
            detail,
        });
    }
    // Both units running is a runtime state, not a property of the
    // platform: a restarting daemon is not a verdict. The status's Active
    // line shows it; preflight, run by root, requires the pair.
    let (admitted, _, unperformed) = adapter.read_admission(false, AdmissionMode::Status)?;
    Ok(StatusAdmission {
        admitted,
        unperformed,
    })
}

/// A read that did not answer what the contract says.
#[derive(Debug)]
enum Unread {
    /// The tool could not be run, or did not finish in time.
    Tool(io::Error),
    /// The tool answered with an error: the first line of what it printed.
    Manager(String),
    /// The manager has outstanding jobs, so no snapshot can be admitted.
    Busy(String),
    /// A required typed property could not be read.
    Property { exit: Option<i32>, stderr: Vec<u8> },
    /// The reply is not of the shape the contract names.
    Shape(typed::Shape),
    /// A manager path did not resolve to a trusted file.
    Identity(io::Error),
}

impl From<io::Error> for Unread {
    fn from(error: io::Error) -> Self {
        Self::Tool(error)
    }
}

impl From<typed::Shape> for Unread {
    fn from(shape: typed::Shape) -> Self {
        Self::Shape(shape)
    }
}

impl Unread {
    fn detail(&self) -> String {
        match self {
            Unread::Tool(error) if error.kind() == io::ErrorKind::TimedOut => {
                "the tool did not answer in time".to_owned()
            }
            Unread::Tool(error) => single_line(&format!("the tool could not run: {error}")),
            Unread::Manager(text) | Unread::Busy(text) => single_line(text),
            Unread::Property { stderr, .. } => first_line(stderr),
            Unread::Shape(shape) => single_line(&shape.to_string()),
            Unread::Identity(error) => single_line(&error.to_string()),
        }
    }
}

/// One bounded line of text from outside this program.
fn single_line(text: &str) -> String {
    irlume_common::single_line(text, 200)
}

/// The first line of what a tool printed.
fn first_line(bytes: &[u8]) -> String {
    single_line(
        String::from_utf8_lossy(bytes)
            .lines()
            .next()
            .unwrap_or_default(),
    )
}

/// The systemd manager adapter.
pub(crate) struct Systemd<H> {
    pub(crate) host: H,
    target: Backend,
    /// The selection read under the writer lease, before any stop.
    previous: Option<Backend>,
    /// The two units' object paths, the service first.
    objects: Option<[String; 2]>,
    /// What the last full admission verified.
    verified: Option<File>,
    admitted: Option<admit::Admitted>,
    packages_held: bool,
    checker_admitted: bool,
    stop_begun: bool,
    /// Which units were up when the switch remembered them, the socket
    /// first: the ones a resume or a start brings back.
    resume: [bool; 2],
    restore_identity: Option<RecheckReason>,
    wait_until: Option<Instant>,
    report: Report,
}

impl<H: Host> Systemd<H> {
    pub(crate) fn new(host: H, target: Backend) -> Self {
        Self {
            host,
            target,
            previous: None,
            objects: None,
            verified: None,
            admitted: None,
            packages_held: false,
            checker_admitted: false,
            stop_begun: false,
            resume: [false; 2],
            restore_identity: None,
            wait_until: None,
            report: Report::default(),
        }
    }

    pub(crate) fn report(&self) -> &Report {
        &self.report
    }

    /// Let the package database go when a command that holds no unit is done.
    pub(crate) fn release(&mut self) {
        self.checker_admitted = false;
        if std::mem::take(&mut self.packages_held) {
            if let Err(error) = self.host.release_packages() {
                self.report.package_release = Some(single_line(&error.to_string()));
            }
        }
    }

    pub(crate) fn change(&mut self, acknowledged: bool) -> Result<Selection, ActivationError> {
        let result = activate(self, self.target, acknowledged);
        if matches!(result, Err(ActivationError::Pending { .. })) {
            self.report.stopped = self.settle_units() == UnitsAfterFailedResume::Stopped;
        }
        self.release();
        result
    }

    fn note(&mut self, property: &str, detail: impl Into<String>) {
        self.report.refusal = Some((property.to_owned(), single_line(&detail.into())));
    }

    fn record(&mut self, refusal: Refusal) {
        let Refusal {
            reason: _,
            property,
            detail,
        } = refusal;
        self.report.refusal = Some((property, single_line(&detail)));
    }

    // ---- reads ----

    fn run(&mut self, tool: Tool, args: &[&str]) -> io::Result<Output> {
        let now = self.host.now();
        let deadline = (now + TOOL_TIMEOUT).min(self.wait_until.unwrap_or(now + TOOL_TIMEOUT));
        if deadline <= now {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.host.run(tool, args, deadline)
    }

    fn busctl(&mut self, args: &[&str]) -> Result<Output, Unread> {
        let mut all = vec!["--system", "--auto-start=no", "--json=short"];
        all.extend_from_slice(args);
        self.run(Tool::Busctl, &all).map_err(Unread::Tool)
    }

    /// Read one property. `property` may name its interface too, which is
    /// how a refusal then names it; the manager is asked for the member.
    fn get(
        &mut self,
        object: &str,
        interface: &str,
        property: &str,
        signature: &str,
    ) -> Result<typed::Typed, Unread> {
        let member = property.rsplit('.').next().unwrap_or(property);
        let interface_name = format!("{BUS}.{interface}");
        let output = self.busctl(&["get-property", BUS, object, &interface_name, member])?;
        if !output.status.success() {
            return Err(Unread::Property {
                exit: output.status.code(),
                stderr: output.stderr,
            });
        }
        typed::reply(&output.stdout)?
            .property(signature)
            .map_err(Unread::Shape)
    }

    /// Call a manager method and take its one output argument. `input` is
    /// the signature of `args`, empty for a method without arguments; the
    /// reply is checked against `output`.
    fn call(
        &mut self,
        method: &str,
        input: &str,
        args: &[&str],
        output: &str,
    ) -> Result<typed::Typed, Unread> {
        let interface = format!("{BUS}.Manager");
        let mut all = vec!["call", BUS, MANAGER, &interface, method];
        if !input.is_empty() {
            all.push(input);
            all.extend_from_slice(args);
        }
        let reply = self.busctl(&all)?;
        if !reply.status.success() {
            return Err(Unread::Manager(first_line(&reply.stderr)));
        }
        typed::reply(&reply.stdout)?
            .output(output)
            .map_err(Unread::Shape)
    }

    /// The object of a unit the manager has loaded; `None` when it has not.
    fn unit_path(&mut self, name: &str) -> Result<Option<String>, Unread> {
        match self.call("GetUnit", "s", &[name], "o") {
            Ok(found) => Ok(Some(found.text()?)),
            Err(Unread::Manager(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The two units' objects. A unit the manager has not loaded is named.
    fn loaded(&mut self) -> Result<[String; 2], Unread> {
        let [service, socket] = [self.unit_path(SERVICE_UNIT)?, self.unit_path(SOCKET_UNIT)?];
        let objects = [
            service.ok_or_else(|| Unread::Manager(format!("{SERVICE_UNIT} is not loaded")))?,
            socket.ok_or_else(|| Unread::Manager(format!("{SOCKET_UNIT} is not loaded")))?,
        ];
        self.objects = Some(objects.clone());
        Ok(objects)
    }

    fn objects(&self) -> Result<[String; 2], Unread> {
        self.objects.clone().ok_or_else(|| {
            Unread::Manager("the units were not resolved before they were read".to_owned())
        })
    }

    /// The file a path the manager printed names, bound by inode.
    fn identity(&mut self, path: &str) -> Result<Identity, Unread> {
        self.host.named(path).map_err(|error| {
            Unread::Identity(io::Error::new(error.kind(), format!("{path}: {error}")))
        })
    }

    /// One unit's file as the manager loaded it.
    fn unit_file(&mut self, object: &str, name: &str) -> Result<UnitFile, (&'static str, Unread)> {
        let id = read!(self, object, "Unit", "Id", "s", text)?;
        if id != name {
            return Err((
                "Unit.Id",
                Unread::Manager(format!("the object names {id} where {name} was asked for")),
            ));
        }
        let load_state = read!(self, object, "Unit", "LoadState", "s", text)?;
        let unit_file_state = read!(self, object, "Unit", "UnitFileState", "s", text)?;
        if load_state == "masked" || unit_file_state.starts_with("masked") {
            return Err((
                "Unit.LoadState",
                Unread::Manager(format!("{name} is masked: unmask irlumed first")),
            ));
        }
        if load_state != "loaded" {
            return Err((
                "Unit.LoadState",
                Unread::Manager(format!("{name}: {load_state}")),
            ));
        }
        let fragment_path = read!(self, object, "Unit", "FragmentPath", "s", text)?;
        let fragment = self
            .identity(&fragment_path)
            .map_err(|error| ("Unit.FragmentPath", error))?;
        let mut drop_ins = Vec::new();
        for path in read!(self, object, "Unit", "DropInPaths", "as", texts)? {
            let identity = self.identity(&path).ok();
            drop_ins.push((path, identity));
        }
        drop_ins.sort();
        let mut checks = |property: &'static str| {
            self.get(object, "Unit", property, "a(sbbsi)")
                .and_then(|rows| rows.conditions().map_err(Unread::from))
                .map(|mut rows| {
                    rows.sort();
                    rows
                })
                .map_err(|error| (property, error))
        };
        let conditions = checks("Unit.Conditions")?;
        let asserts = checks("Unit.Asserts")?;
        Ok(UnitFile {
            id,
            load_state,
            unit_file_state,
            fragment_path,
            fragment: Some(fragment),
            drop_ins,
            conditions,
            asserts,
            transient: read!(self, object, "Unit", "Transient", "b", boolean)?,
            need_daemon_reload: read!(self, object, "Unit", "NeedDaemonReload", "b", boolean)?,
        })
    }

    /// One unit's state. Only the service has a `MainPID`.
    fn state(&mut self, object: &str, service: bool) -> Result<State, (&'static str, Unread)> {
        Ok(State {
            active: read!(self, object, "Unit", "ActiveState", "s", text)?,
            sub: read!(self, object, "Unit", "SubState", "s", text)?,
            job: read!(self, object, "Unit", "Job", "(uo)", job)?,
            main_pid: if service {
                Some(
                    self.number(object, "Service", "MainPID")
                        .map_err(|error| ("Service.MainPID", error))?,
                )
            } else {
                None
            },
        })
    }

    fn text(&mut self, object: &str, property: &str) -> Result<String, Unread> {
        Ok(self.get(object, "Unit", property, "s")?.text()?)
    }

    fn number(&mut self, object: &str, interface: &str, property: &str) -> Result<u32, Unread> {
        let number = self.get(object, interface, property, "u")?.uint()?;
        u32::try_from(number).map_err(|_| typed::Shape("a 32-bit number".to_owned()).into())
    }

    /// Both units as they are right now, the service first.
    fn states(&mut self) -> Result<[State; 2], Unread> {
        let [service, socket] = self.objects()?;
        let detail = |(property, error): (_, Unread)| {
            Unread::Manager(format!("{property}: {}", error.detail()))
        };
        Ok([
            self.state(&service, true).map_err(detail)?,
            self.state(&socket, false).map_err(detail)?,
        ])
    }

    /// Whether the administrator masked each unit, the socket first.
    fn masked(&mut self) -> Result<[bool; 2], Unread> {
        let [service, socket] = self.objects()?;
        let mut masked = [false; 2];
        for (slot, object) in masked.iter_mut().zip([&socket, &service]) {
            let file_state = self.text(object, "UnitFileState")?;
            let load_state = self.text(object, "LoadState")?;
            *slot = file_state.starts_with("masked") || load_state == "masked";
        }
        Ok(masked)
    }

    /// Recovery may stop masked units, but never starts a disabled or masked
    /// pair (starting one can pull the other as a dependency).
    fn restore_units(&mut self) -> Result<[String; 2], Unread> {
        let objects = self.loaded()?;
        for ((object, unit), slot) in objects.iter().rev().zip(UNITS).zip(0..2) {
            let load = self.text(object, "LoadState")?;
            if self.text(object, "Id")? != unit || !matches!(load.as_str(), "loaded" | "masked") {
                return Err(Unread::Manager(format!("{unit} is not loaded ({load})")));
            }
            let file = self.text(object, "UnitFileState")?;
            self.report.masked[slot] |= load == "masked" || file.starts_with("masked");
            self.report.disabled |= file == "disabled";
        }
        Ok(objects)
    }

    fn manager(&mut self) -> Result<Manager, (&'static str, Unread)> {
        let version = read!(self, MANAGER, "Manager", "Version", "s", text)?;
        let architecture = read!(self, MANAGER, "Manager", "Architecture", "s", text)?;
        let (n_jobs, jobs) = self.manager_jobs()?;
        Ok(Manager {
            version,
            architecture,
            n_jobs,
            jobs,
        })
    }

    fn manager_jobs(&mut self) -> Result<(u32, usize), (&'static str, Unread)> {
        let count = read!(self, MANAGER, "Manager", "NJobs", "u", uint)?;
        let n_jobs = u32::try_from(count).map_err(|_| {
            (
                "Manager.NJobs",
                typed::Shape("a 32-bit count".to_owned()).into(),
            )
        })?;
        let jobs = self
            .call("ListJobs", "", &[], "a(usssoo)")
            .and_then(|rows| rows.job_rows().map_err(Unread::from))
            .map_err(|error| ("Manager.ListJobs", error))?;
        Ok((n_jobs, jobs.len()))
    }

    /// A list of names, compared as a set whatever order the manager prints.
    /// `property` names its interface too, for the refusal.
    fn names(
        &mut self,
        object: &str,
        interface: &str,
        property: &'static str,
    ) -> Result<Vec<String>, (&'static str, Unread)> {
        let mut names = self
            .get(object, interface, property, "as")
            .and_then(|names| names.texts().map_err(Unread::from))
            .map_err(|error| (property, error))?;
        names.sort();
        Ok(names)
    }

    /// Pin the direct edges that can pull in, stop or trigger other units.
    /// Do not pin reverse ordering edges from unrelated installed units.
    ///
    /// With `topology`, every path-derived mount edge must also be one the
    /// manager derives ([`Self::derived_mount`]). Systemd 252 rows keep the
    /// comparison by name their capture and guest qualification pinned
    /// (#1472): there a parent mount of `/etc/irlume` or `/var/tmp` in
    /// `Requires` is admitted by name alone, whether or not the host lays the
    /// path out on its own mount.
    fn unit_edges(
        &mut self,
        object: &str,
        service: bool,
        stock: &StockUnitValues,
        topology: bool,
    ) -> Result<Vec<String>, (&'static str, Unread)> {
        let (wants, wants_mounts, mounts, triggers, triggered_by): (&[_], &[_], &[_], &[_], &[_]) =
            if service {
                (
                    stock.service_wants,
                    stock.service_wants_mounts,
                    stock.service_mounts,
                    &[],
                    &[SOCKET_UNIT],
                )
            } else {
                (&[], &[], &[SOCKET_PATH], &[SERVICE_UNIT], &[])
            };
        // The mount of any parent directory of a path systemd wants mounted
        // for this unit, `-.mount` for `/` included, as the host lays the
        // paths out. Every other name is compared exactly, once each.
        let wanted_mounts = mount_units(wants_mounts, true);
        let found = self.names(object, "Unit", "Unit.Wants")?;
        let derived: Vec<String> = found
            .iter()
            .filter(|name| wanted_mounts.contains(name))
            .cloned()
            .collect();
        let fixed = found
            .iter()
            .map(String::as_str)
            .filter(|name| !wanted_mounts.iter().any(|mount| mount == name));
        if found.windows(2).any(|pair| pair[0] == pair[1]) || !fixed.eq(wants.iter().copied()) {
            return Err((
                "Unit.Wants",
                Unread::Manager(
                    "the loaded unit has different dependencies from the stock unit".to_owned(),
                ),
            ));
        }
        for mount in derived.iter().filter(|_| topology) {
            self.derived_mount("Unit.Wants", mount)?;
        }
        for (property, expected) in [
            ("Unit.RequiresMountsFor", mounts),
            ("Unit.Conflicts", stock.conflicts),
            ("Unit.ConflictedBy", &[]),
            ("Unit.Requisite", &[]),
            ("Unit.BindsTo", &[]),
            ("Unit.Upholds", &[]),
            // The reverse edges along which a stop of this unit reaches
            // another one, which the switch would not start again.
            ("Unit.ConsistsOf", &[]),
            ("Unit.RequiredBy", &[]),
            ("Unit.BoundBy", &[]),
            ("Unit.RequisiteOf", &[]),
            ("Unit.PropagatesStopTo", &[]),
            ("Unit.OnFailure", &[]),
            ("Unit.OnSuccess", &[]),
            ("Unit.Triggers", triggers),
            ("Unit.TriggeredBy", triggered_by),
        ] {
            if self.names(object, "Unit", property)? != expected {
                return Err((
                    property,
                    Unread::Manager(
                        "the loaded unit has different dependencies from the stock unit".to_owned(),
                    ),
                ));
            }
        }
        let requires = self.names(object, "Unit", "Unit.Requires")?;
        let allowed_mounts = mount_units(mounts, false);
        let base = stock.base_requires;
        if !base
            .iter()
            .all(|unit| requires.iter().any(|name| name == unit))
            || requires.windows(2).any(|pair| pair[0] == pair[1])
            || requires.iter().any(|unit| {
                !base.contains(&unit.as_str())
                    && !stock.optional_requires.contains(&unit.as_str())
                    && !allowed_mounts.contains(unit)
            })
        {
            return Err((
                "Unit.Requires",
                Unread::Manager(
                    "the loaded unit has different dependencies from the stock unit".to_owned(),
                ),
            ));
        }
        // Every mount the stock table admits only as a path-derived edge, the
        // root's optional one included; a base requirement is fixed.
        for mount in requires.iter().filter(|unit| {
            topology
                && !base.contains(&unit.as_str())
                && unit.ends_with(".mount")
                && (allowed_mounts.contains(unit)
                    || stock.optional_requires.contains(&unit.as_str()))
        }) {
            self.derived_mount("Unit.Requires", mount)?;
        }
        Ok(requires)
    }

    /// Admit a mount edge only where systemd itself derives it from the
    /// unit's paths. `unit_add_mount_dependencies` (`src/core/unit.c`) and
    /// `mount_add_mount_dependencies` (`src/core/mount.c`), the same in
    /// v252 and v262.2, add `After` to every loaded mount of a path prefix
    /// and the pulling `Wants` or `Requires` only when that mount unit is
    /// loaded with a unit file (`fragment_path`); its active state does not
    /// enter. The manager publishes no origin per edge, but an edge to a
    /// mount it holds so is one it adds anyway, so the effective edges are
    /// then the stock unit's whoever also named them. Any other mount edge
    /// came from configuration: a host whose path is not on its own mount
    /// loads no such unit, or loads it without a file. `mount_verify`
    /// refuses to load a mount whose `Where=` does not match its name.
    fn derived_mount(
        &mut self,
        edge: &'static str,
        mount: &str,
    ) -> Result<(), (&'static str, Unread)> {
        let not_derived = |detail: String| {
            (
                edge,
                Unread::Manager(format!(
                    "{mount} is not a mount systemd derives for the stock unit's paths: {detail}"
                )),
            )
        };
        // systemd answers `GetUnit` for a unit it holds no object for with
        // `NoSuchUnit`, "Unit %s not loaded." (`bus_get_unit_by_name`,
        // `src/core/dbus-manager.c`, v252 and v262.2), which busctl prints as
        // "Call failed: <message>". Any other failure leaves the edge
        // unverified rather than not derived.
        //
        // busctl reads options anywhere before `--` (getopt), so the root's
        // `-.mount` is passed after one; busctl 262.2 otherwise refuses it
        // as an unrecognized option. Only this call, which runs from
        // systemd 256 on, takes a name that can begin with `-`.
        let interface = format!("{BUS}.Manager");
        let reply = self
            .busctl(&[
                "--", "call", BUS, MANAGER, &interface, "GetUnit", "s", mount,
            ])
            .map_err(|error| (edge, error))?;
        if !reply.status.success() {
            if first_line(&reply.stderr) == format!("Call failed: Unit {mount} not loaded.") {
                return Err(not_derived("it is not loaded".to_owned()));
            }
            return Err((
                edge,
                Unread::Property {
                    exit: reply.status.code(),
                    stderr: reply.stderr,
                },
            ));
        }
        let object = typed::reply(&reply.stdout)
            .and_then(|reply| reply.output("o"))
            .and_then(typed::Typed::text)
            .map_err(|error| (edge, Unread::Shape(error)))?;
        let read = |this: &mut Self, member: &str| {
            this.text(&object, member).map_err(|error| (edge, error))
        };
        let id = read(self, "Id")?;
        if id != mount {
            return Err(not_derived(format!("its object names {id}")));
        }
        let load_state = read(self, "LoadState")?;
        if load_state != "loaded" {
            return Err(not_derived(format!("it is {load_state}")));
        }
        if read(self, "FragmentPath")?.is_empty() {
            return Err(not_derived("it has no unit file".to_owned()));
        }
        Ok(())
    }

    fn service(&mut self, object: &str) -> Result<Service, (&'static str, Unread)> {
        let file = self.unit_file(object, SERVICE_UNIT)?;
        let state = self.state(object, true)?;
        let rows = |this: &mut Self, property: &'static str| {
            this.get(object, "Service", property, "a(sasasttttuii)")
                .and_then(|rows| rows.exec_rows().map_err(Unread::from))
                .map_err(|error| (property, error))
        };
        let mut other_exec = std::collections::BTreeMap::new();
        for property in [
            "Service.ExecConditionEx",
            "Service.ExecStartPreEx",
            "Service.ExecStartPostEx",
            "Service.ExecReloadEx",
            "Service.ExecStopEx",
            "Service.ExecStopPostEx",
        ] {
            let count = rows(self, property)?.len();
            other_exec.insert(property, count);
        }
        let binds = |this: &mut Self, property: &'static str| {
            this.get(object, "Service", property, "a(ssbt)")
                .and_then(|rows| rows.binds().map_err(Unread::from))
                .map_err(|error| (property, error))
        };
        let flagged = |this: &mut Self| {
            this.get(object, "Service", "EnvironmentFiles", "a(sb)")
                .and_then(|rows| rows.flagged().map_err(Unread::from))
                .map(|mut rows| {
                    rows.sort();
                    rows
                })
                .map_err(|error| ("Service.EnvironmentFiles", error))
        };
        let mode = |this: &mut Self, property: &'static str| {
            this.get(object, "Service", property, "u")
                .and_then(|mode| mode.uint().map_err(Unread::from))
                .and_then(|mode| {
                    u32::try_from(mode)
                        .map_err(|_| Unread::Shape(typed::Shape("a 32-bit mode".to_owned())))
                })
                .map_err(|error| (property, error))
        };
        let config = ServiceConfig {
            exec_start: rows(self, "Service.ExecStartEx")?,
            other_exec,
            environment: self.names(object, "Service", "Service.Environment")?,
            environment_files: flagged(self)?,
            pass_environment: self.names(object, "Service", "Service.PassEnvironment")?,
            unset_environment: self.names(object, "Service", "Service.UnsetEnvironment")?,
            user: read!(self, object, "Service", "User", "s", text)?,
            group: read!(self, object, "Service", "Group", "s", text)?,
            working_directory: read!(self, object, "Service", "WorkingDirectory", "s", text)?,
            root_directory: read!(self, object, "Service", "RootDirectory", "s", text)?,
            root_image: read!(self, object, "Service", "RootImage", "s", text)?,
            dynamic_user: read!(self, object, "Service", "DynamicUser", "b", boolean)?,
            configuration_directory: self.names(
                object,
                "Service",
                "Service.ConfigurationDirectory",
            )?,
            configuration_directory_mode: mode(self, "Service.ConfigurationDirectoryMode")?,
            runtime_directory: self.names(object, "Service", "Service.RuntimeDirectory")?,
            state_directory: self.names(object, "Service", "Service.StateDirectory")?,
            cache_directory: self.names(object, "Service", "Service.CacheDirectory")?,
            logs_directory: self.names(object, "Service", "Service.LogsDirectory")?,
            private_tmp: read!(self, object, "Service", "PrivateTmp", "b", boolean)?,
            private_mounts: read!(self, object, "Service", "PrivateMounts", "b", boolean)?,
            bind_paths: binds(self, "Service.BindPaths")?,
            bind_read_only_paths: binds(self, "Service.BindReadOnlyPaths")?,
            read_write_paths: self.names(object, "Service", "Service.ReadWritePaths")?,
            read_only_paths: self.names(object, "Service", "Service.ReadOnlyPaths")?,
            inaccessible_paths: self.names(object, "Service", "Service.InaccessiblePaths")?,
            service_type: read!(self, object, "Service", "Type", "s", text)?,
            restart: read!(self, object, "Service", "Restart", "s", text)?,
            notify_access: read!(self, object, "Service", "NotifyAccess", "s", text)?,
        };
        Ok(Service {
            file,
            state,
            config,
        })
    }

    /// The socket unit. `service_absent` is what this systemd major prints
    /// for the `Socket.Service` property it does not have.
    fn socket(
        &mut self,
        object: &str,
        service_absent: &[u8],
    ) -> Result<Socket, (&'static str, Unread)> {
        let file = self.unit_file(object, SOCKET_UNIT)?;
        let state = self.state(object, false)?;
        let mut listen = self
            .get(object, "Socket", "Listen", "a(ss)")
            .and_then(|rows| rows.pairs().map_err(Unread::from))
            .map_err(|error| ("Socket.Listen", error))?;
        listen.sort();
        let mut exec = std::collections::BTreeMap::new();
        for property in [
            "Socket.ExecStartPre",
            "Socket.ExecStartPost",
            "Socket.ExecStopPre",
            "Socket.ExecStopPost",
        ] {
            let count = self
                .get(object, "Socket", property, "a(sasbttttuii)")
                .and_then(|rows| rows.socket_exec_rows().map_err(Unread::from))
                .map_err(|error| (property, error))?
                .len();
            exec.insert(property, count);
        }
        let accept = read!(self, object, "Socket", "Accept", "b", boolean)?;
        // A successful typed sibling proves this is the Socket interface.
        // Only the major's exact unknown-property diagnostic means absence.
        let service = match self.get(object, "Socket", "Service", "s") {
            Ok(found) => Some(
                found
                    .text()
                    .map_err(|error| ("Socket.Service", error.into()))?,
            ),
            Err(Unread::Property {
                exit: Some(1),
                stderr,
            }) if stderr == service_absent => None,
            Err(error) => return Err(("Socket.Service", error)),
        };
        let config = SocketConfig {
            listen,
            accept,
            remove_on_stop: read!(self, object, "Socket", "RemoveOnStop", "b", boolean)?,
            socket_mode: self
                .get(object, "Socket", "SocketMode", "u")
                .and_then(|mode| mode.uint().map_err(Unread::from))
                .and_then(|mode| {
                    u32::try_from(mode)
                        .map_err(|_| Unread::Shape(typed::Shape("a 32-bit mode".to_owned())))
                })
                .map_err(|error| ("Socket.SocketMode", error))?,
            exec,
            service,
        };
        Ok(Socket {
            file,
            state,
            config,
        })
    }

    /// The unit `display-manager.service` resolves to: its object's
    /// `Unit.Id`, which must be loaded and resolve back to that object.
    /// `None` when the alias or that unit is not loaded. A resolved object
    /// that is not loaded is refused under the unit name of the family's row
    /// for it, or under the alias when the family has no such row.
    fn display_manager(
        &mut self,
        family: &PlatformFamily,
    ) -> Result<Option<DisplayManagerSeen>, (&'static str, Unread)> {
        let reject = |error| (DISPLAY_MANAGER, error);
        let Some(alias) = self.unit_path(DISPLAY_MANAGER).map_err(reject)? else {
            return Ok(None);
        };
        let unit = self.text(&alias, "Id").map_err(reject)?;
        let load_state = self.text(&alias, "LoadState").map_err(reject)?;
        if load_state != "loaded" {
            let property = family.row(&unit).map_or(DISPLAY_MANAGER, |row| row.unit);
            return Err((
                property,
                Unread::Manager(format!("{unit} is not loaded ({load_state})")),
            ));
        }
        let Some(object) = self.unit_path(&unit).map_err(reject)? else {
            return Ok(None);
        };
        Ok(Some(DisplayManagerSeen {
            unit,
            object,
            alias,
        }))
    }

    /// Everything the admission of `family` reads, through the tools.
    fn snapshot(
        &mut self,
        family: &PlatformFamily,
        backend: Backend,
    ) -> Result<Snapshot, (&'static str, Unread)> {
        let manager = self.manager()?;
        if manager.jobs != 0 {
            return Err((
                "Manager.ListJobs",
                Unread::Busy("a job is queued".to_owned()),
            ));
        }
        if manager.n_jobs != 0 {
            return Err(("Manager.NJobs", Unread::Busy(manager.n_jobs.to_string())));
        }
        // The units are read against the stock values of a major the family
        // has a fixture for, and no other.
        let Some(major) = family.major(&manager.version) else {
            return Err(("Manager.Version", Unread::Manager(manager.version)));
        };
        let [service, socket] = self.loaded().map_err(|error| ("Unit.LoadState", error))?;
        // From systemd 256 the table admits mount edges by the host's layout
        // (`WantsMountsFor=`), so each is checked against the manager's own
        // derivation; see `unit_edges`.
        let topology = major.major >= 256;
        let requires = [
            self.unit_edges(&service, true, major.stock, topology)?,
            self.unit_edges(&socket, false, major.stock, topology)?,
        ];
        let service = self.service(&service)?;
        let socket = self.socket(&socket, major.socket_service_absent)?;
        let display_manager = if backend == Backend::LiteRt {
            self.display_manager(family)?
        } else {
            None
        };
        // LightDM's own unit, for a private-view row: the view under
        // /run/irlume-lightdm is LightDM's only while its unit mounts it.
        let lightdm = match &display_manager {
            Some(seen)
                if family
                    .row(&seen.unit)
                    .is_some_and(|row| row.pam == PamWiring::LightDmPrivateView) =>
            {
                Some(self.lightdm_unit(&seen.object).map_err(|(_, error)| {
                    (
                        family
                            .row(&seen.unit)
                            .map_or(DISPLAY_MANAGER, |row| row.unit),
                        error,
                    )
                })?)
            }
            _ => None,
        };
        let package_manager = family.package_manager;
        let (_, args, _) = package_manager.architecture_query();
        let answer = self
            .run(Tool::of(package_manager), args)
            .map_err(|error| (architecture_property(package_manager), Unread::Tool(error)))?;
        let package_architecture = answer
            .status
            .success()
            .then(|| String::from_utf8_lossy(&answer.stdout).trim().to_owned());
        // pacman's lock lives in the directory its configuration names. The
        // file that configuration is read from is bound by identity, read
        // just before the query.
        let (pacman_conf, package_db_dir) = if package_manager.database_query().is_some() {
            let conf = self.host.pacman_conf().map_err(|error| {
                (
                    PACMAN_CONF,
                    Unread::Identity(io::Error::new(
                        error.kind(),
                        format!("{PACMAN_CONF}: {error}"),
                    )),
                )
            })?;
            (Some(conf), self.database_dir(package_manager).ok())
        } else {
            (None, None)
        };
        Ok(Snapshot {
            manager,
            requires,
            service,
            socket,
            display_manager,
            package_architecture,
            package_db_dir,
            pacman_conf,
            lightdm,
        })
    }

    /// What LightDM's loaded unit carries of the packaged drop-in, by the
    /// typed reads used for irlumed's units.
    fn lightdm_unit(&mut self, object: &str) -> Result<LightDmUnit, (&'static str, Unread)> {
        let mut drop_ins = read!(self, object, "Unit", "DropInPaths", "as", texts)?;
        drop_ins.sort();
        let exec_start_pre = self
            .get(object, "Service", "ExecStartPreEx", "a(sasasttttuii)")
            .and_then(|rows| rows.exec_rows().map_err(Unread::from))
            .map_err(|error| ("Service.ExecStartPreEx", error))?;
        let bind_read_only_paths = self
            .get(object, "Service", "BindReadOnlyPaths", "a(ssbt)")
            .and_then(|rows| rows.binds().map_err(Unread::from))
            .map_err(|error| ("Service.BindReadOnlyPaths", error))?;
        Ok(LightDmUnit {
            drop_ins,
            exec_start_pre,
            bind_read_only_paths,
            exec_paths: self.names(object, "Service", "Service.ExecPaths")?,
            requires: self.names(object, "Unit", "Unit.Requires")?,
            after: self.names(object, "Unit", "Unit.After")?,
        })
    }

    /// The running LightDM launch's own record of the PAM services it
    /// loaded must name this launch, and the view must protect each of
    /// them. The record is the commit hook's, made from the configuration
    /// bytes it proved this launch loaded (`loaded_services`); the view's
    /// policy only says what it protects. A missing, older or other launch's
    /// record, or a service the view does not protect, is cured by a
    /// restart, which this never performs.
    fn loaded_services_covered(
        &mut self,
        mode: AdmissionMode,
        (main_pid, invocation, started): (u32, &[typed::Typed], u64),
        covered: &Result<loaded_services::CoveredView, PathBuf>,
        unperformed: &mut Vec<Unperformed>,
    ) -> Result<(), Refusal> {
        use loaded_services::{LoadedServices, LOADED_SERVICES_PATH as PATH};
        let restart = |detail: String| {
            Refusal::new(
                PlatformReason::Unsupported,
                PATH,
                single_line(&format!(
                    "restart LightDM (ends graphical sessions): {detail}"
                )),
            )
        };
        // Evidence the restart should produce: when it still does not,
        // LightDM's own journal holds the hooks' reasons.
        let unproved = |detail: &str| {
            Refusal::new(
                PlatformReason::Unsupported,
                PATH,
                single_line(&format!(
                    "{detail}: restart LightDM (ends graphical sessions); if this persists, journalctl -u lightdm.service says why"
                )),
            )
        };
        let bytes = match self.host.lightdm_services() {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(unproved(
                    "the running LightDM has no record of what it loaded",
                ));
            }
            // The record is public, so only a reader without root is ever
            // denied it legitimately; for root it is unverified.
            Err(error)
                if mode == AdmissionMode::Status
                    && !self.host.root()
                    && error.kind() == io::ErrorKind::PermissionDenied =>
            {
                unperformed.push(Unperformed {
                    check: "running LightDM loaded PAM services",
                    file: PATH.into(),
                });
                return Ok(());
            }
            Err(error) => {
                return Err(Refusal::new(
                    PlatformReason::Unverified,
                    PATH,
                    single_line(&format!("{PATH}: {error}")),
                ));
            }
        };
        // An older or foreign record's parse error is not worth the line:
        // the remedy and the journal come first within the refusal's length.
        let loaded = LoadedServices::parse(&bytes)
            .map_err(|_| unproved("LightDM's launch record is not one this irlume reads"))?;
        let invocation: Option<Vec<u8>> = invocation
            .iter()
            .map(|byte| match byte {
                typed::Typed::Uint(value) => u8::try_from(*value).ok(),
                _ => None,
            })
            .collect();
        if !invocation.is_some_and(|id| loaded.names(&id, main_pid, started)) {
            return Err(unproved("LightDM's launch record names another launch"));
        }
        match covered {
            Ok(covered) => {
                // A launch that serves remote seats needs the blocked view;
                // the blocked view is also sound with both servers off.
                if (loaded.xdmcp_enabled || loaded.vnc_enabled) && !covered.blocked {
                    return Err(restart(
                        "the running LightDM serves remote seats (XDMCP or VNC) but its PAM view does not block them".to_owned(),
                    ));
                }
                if let Some(missing) = loaded
                    .pam_services
                    .iter()
                    .find(|service| !covered.services.contains(*service))
                {
                    return Err(restart(format!("PAM view omits {missing}")));
                }
            }
            Err(file) => unperformed.push(Unperformed {
                check: "running LightDM PAM service coverage",
                file: file.clone(),
            }),
        }
        Ok(())
    }

    /// Why a launch of LightDM's loaded unit could never record the
    /// services it loaded, from the manager's loaded unit alone, or `None`.
    /// The commit hook runs after LightDM loaded its configuration only for
    /// `Type=dbus` (the stock `BusName=`), and binds only a plain stock
    /// executable (`producer.rs`).
    fn unprovable_launch(&mut self, object: &str) -> Result<Option<String>, Unread> {
        const EXECUTABLES: [&str; 2] = ["/usr/sbin/lightdm", "/usr/bin/lightdm"];
        const IRLUME: &str = "/usr/bin/irlume";
        let unit_type = self.get(object, "Service", "Type", "s")?.text()?;
        if unit_type != "dbus" {
            return Ok(Some(format!("has Type={unit_type}, not dbus")));
        }
        if self.get(object, "Service", "BusName", "s")?.text()? != LIGHTDM_BUS_NAME {
            return Ok(Some(format!("does not use BusName={LIGHTDM_BUS_NAME}")));
        }
        let unset = self
            .get(object, "Service", "UnsetEnvironment", "as")?
            .texts()?;
        for name in ["INVOCATION_ID", "MAINPID"] {
            if unset.iter().any(|entry| entry == name) {
                return Ok(Some(format!("removes {name} from the hooks' environment")));
            }
        }
        let rows = |this: &mut Self, property: &str| -> Result<Vec<ExecRow>, Unread> {
            Ok(this
                .get(object, "Service", property, "a(sasasttttuii)")?
                .exec_rows()?)
        };
        let start = rows(self, "ExecStartEx")?;
        let plain = matches!(start.as_slice(), [row]
            if EXECUTABLES.contains(&row.path.as_str()) && row.argv == [row.path.clone()]);
        if !plain {
            return Ok(Some(
                "does not start a plain /usr/sbin/lightdm or /usr/bin/lightdm".to_owned(),
            ));
        }
        for (property, action) in [
            ("ExecStartPreEx", "lightdm-managed-prepare"),
            ("ExecStartPostEx", "lightdm-managed-commit"),
        ] {
            let hook = [IRLUME, "login", action, "lightdm.service"];
            if !rows(self, property)?.iter().any(|row| {
                row.path == IRLUME && row.argv == hook && row.flags == ["ignore-failure"]
            }) {
                return Ok(Some(format!(
                    "does not run {} with ignore-failure in {property}",
                    hook.join(" ")
                )));
            }
        }
        Ok(None)
    }

    fn lightdm_launch(&mut self, object: &str) -> Result<(State, Vec<typed::Typed>, u64), Unread> {
        let state = self.state(object, true).map_err(|(property, error)| {
            Unread::Manager(format!("{property}: {}", error.detail()))
        })?;
        let invocation = self.get(object, "Unit", "InvocationID", "ay")?.list()?;
        let started = self
            .get(object, "Service", "ExecMainStartTimestampMonotonic", "t")?
            .uint()?;
        Ok((state, invocation, started))
    }

    /// The database directory `manager`'s own query names, or what the
    /// query answered instead.
    fn database_dir(&mut self, manager: PackageManager) -> Result<PathBuf, String> {
        let Some((_, args)) = manager.database_query() else {
            return Err(format!("{} has no database query", manager.lock_label()));
        };
        let answer = self
            .run(Tool::of(manager), args)
            .map_err(|error| Unread::Tool(error).detail())?;
        if !answer.status.success() {
            return Err(format!(
                "it exited with {}: {}",
                answer
                    .status
                    .code()
                    .map_or_else(|| "a signal".to_owned(), |code| code.to_string()),
                first_line(&answer.stderr)
            ));
        }
        std::str::from_utf8(&answer.stdout)
            .ok()
            .and_then(pacman_db_dir)
            .ok_or_else(|| {
                format!(
                    "it did not name one absolute directory: {}",
                    first_line(&answer.stdout)
                )
            })
    }

    /// The package-database locks to take, the manager whose they are, and,
    /// for pacman, the identity of its configuration when `DBPath` was read.
    /// LiteRT takes what admission read. A restore has no admission, so the
    /// identity lookup alone chooses the set: a host that names no known
    /// family keeps dpkg's set, and one that cannot be identified is refused.
    fn package_lock_set(
        &mut self,
    ) -> Result<(PackageLocks, PackageManager, Option<Identity>), PlatformReason> {
        if self.target == Backend::LiteRt {
            let Some(admitted) = self.admitted.as_ref() else {
                self.note("receipt", "no admission chose the package-database locks");
                return Err(PlatformReason::Unverified);
            };
            let locks = admitted.package_locks.clone();
            let manager = lock_manager(&locks);
            return Ok((locks, manager, admitted.pacman_conf));
        }
        let manager = match self.host.family() {
            Ok(family) => family.package_manager,
            Err(error) if error.kind() == io::ErrorKind::Unsupported => PackageManager::Dpkg,
            Err(error) => {
                self.note(
                    "os-release",
                    format!(
                        "cannot identify this distribution from {OS_RELEASE_PATH} ({error}); \
                         the package-manager fence cannot be chosen"
                    ),
                );
                return Err(PlatformReason::Unverified);
            }
        };
        if manager.database_query().is_none() {
            return Ok((PackageLocks::Dpkg, manager, None));
        }
        self.tools(&[Tool::of(manager)])?;
        let conf = match self.host.pacman_conf() {
            Ok(conf) => conf,
            Err(error) => {
                self.note(PACMAN_CONF, error.to_string());
                return Err(PlatformReason::Unverified);
            }
        };
        match self.database_dir(manager) {
            Ok(db_dir) => Ok((PackageLocks::Pacman { db_dir }, manager, Some(conf))),
            Err(detail) => {
                self.note(PACMAN_DBPATH, detail);
                Err(PlatformReason::Unverified)
            }
        }
    }

    /// With pacman's lock held, read its configuration's identity and
    /// `DBPath` again: the lock is pacman's only while both are what they
    /// were when the lock's directory was chosen.
    fn pacman_rebound(&mut self, db_dir: &Path, conf: Option<Identity>) -> Result<(), String> {
        let again = self
            .host
            .pacman_conf()
            .map_err(|error| format!("{PACMAN_CONF}: {error}"))?;
        let now = self.database_dir(PackageManager::Pacman)?;
        if conf != Some(again) {
            return Err(format!(
                "{PACMAN_CONF} was replaced after DBPath was read for the lock"
            ));
        }
        if now != db_dir {
            return Err(format!(
                "DBPath changed from {} to {} after the lock was taken",
                db_dir.display(),
                now.display()
            ));
        }
        Ok(())
    }

    /// Read everything, verify the receipt and admit the layout. In
    /// [`AdmissionMode::Status`] an input the caller cannot read is returned
    /// as an unperformed check instead of a refusal; in
    /// [`AdmissionMode::Preflight`] the list is always empty.
    fn read_admission(
        &mut self,
        require_paired: bool,
        mode: AdmissionMode,
    ) -> Result<(admit::Admitted, File, Vec<Unperformed>), Refusal> {
        use PlatformReason::{Busy, Unsupported, Unverified};
        let require_receipt = self.target == Backend::LiteRt;
        // Resume the previous selection after a failed LiteRT switch, while
        // still verifying the same packaged executable. Selector removal
        // keeps its Hybrid restart checks, including for an invalid selector.
        let backend = if mode == AdmissionMode::Resume && require_receipt {
            self.previous.unwrap_or(self.target)
        } else {
            self.target
        };
        // Only "not one of ours" is unsupported; a host that could not be
        // identified, or a file that could not be verified, is unverified.
        let refuse_identity = |property, error: io::Error| {
            Refusal::new(
                if error.kind() == io::ErrorKind::Unsupported {
                    Unsupported
                } else {
                    Unverified
                },
                property,
                single_line(&error.to_string()),
            )
        };
        let family = self
            .host
            .family()
            .map_err(|error| refuse_identity("os-release", error))?;
        let snapshot = self
            .snapshot(family, backend)
            .map_err(|(property, error)| {
                let reason = match &error {
                    Unread::Tool(error) if error.kind() == io::ErrorKind::TimedOut => Busy,
                    Unread::Busy(_) => Busy,
                    Unread::Shape(_) | Unread::Identity(_) | Unread::Property { .. } => Unverified,
                    _ => Unsupported,
                };
                Refusal::new(reason, property, error.detail())
            })?;
        let installed = self
            .host
            .installed()
            .map_err(|error| refuse_identity("receipt", error))?;
        let fallback = |error| refuse_identity("stock install", error);
        let (daemon, service, socket) = match installed {
            Some(verified) => (
                verified.daemon,
                file_identity(&verified.service)
                    .map_err(|error| refuse_identity("receipt", error))?,
                file_identity(&verified.socket)
                    .map_err(|error| refuse_identity("receipt", error))?,
            ),
            None if !require_receipt => (
                self.host.stock_daemon().map_err(fallback)?,
                self.host.named(SERVICE_PATH).map_err(fallback)?,
                self.host.named(SOCKET_UNIT_PATH).map_err(fallback)?,
            ),
            None => {
                return Err(Refusal::new(
                    Unverified,
                    "receipt",
                    "no receipt is installed, so this is not the supported base package",
                ))
            }
        };
        let packaged = Packaged {
            daemon: file_identity(&daemon).map_err(|error| refuse_identity("daemon", error))?,
            service,
            socket,
        };
        let mut unperformed = Vec::new();
        if require_receipt {
            // The daemon executable as the manager runs it, by its path
            // through trusted directories, as the capture binds it. It is
            // the file the receipt verified, or it was replaced in between.
            match self.host.named(DAEMON_PATH) {
                Ok(found) if found == packaged.daemon => {}
                Ok(_) => {
                    return Err(Refusal::new(
                        Unverified,
                        "daemon",
                        format!("{DAEMON_PATH}: not the file the receipt verified"),
                    ));
                }
                Err(error) => match mode {
                    AdmissionMode::Status if error.kind() == io::ErrorKind::PermissionDenied => {
                        unperformed.push(Unperformed {
                            check: "daemon executable",
                            file: PathBuf::from(DAEMON_PATH),
                        });
                    }
                    AdmissionMode::Status | AdmissionMode::Preflight | AdmissionMode::Resume => {
                        return Err(Refusal::new(
                            Unverified,
                            "daemon",
                            single_line(&format!("{DAEMON_PATH}: {error}")),
                        ));
                    }
                },
            }
        }
        let mut admitted = admit(&snapshot, packaged, require_paired, backend, family)?;
        if backend == Backend::LiteRt {
            // The host's own libraries reach the family's symbol floor, so a
            // payload that meets the floor can load here.
            for library in family.host_libraries {
                match self.host.library_versions(library) {
                    Ok(definitions) => {
                        if let Some(detail) = family.symbol_floor_shortfall(library, &definitions) {
                            return Err(Refusal::new(Unsupported, SYMBOL_FLOOR, detail));
                        }
                    }
                    Err(error)
                        if mode == AdmissionMode::Status
                            && error.kind() == io::ErrorKind::PermissionDenied =>
                    {
                        unperformed.push(Unperformed {
                            check: SYMBOL_FLOOR,
                            file: PathBuf::from(library),
                        });
                    }
                    Err(error) => {
                        return Err(Refusal::new(
                            Unverified,
                            SYMBOL_FLOOR,
                            single_line(&format!("{library}: {error}")),
                        ));
                    }
                }
            }
            self.pam_admission(family, &snapshot, &mut admitted, mode, &mut unperformed)?;
        }
        Ok((admitted, daemon, unperformed))
    }

    /// The package manager's records the PAM checks compare files with:
    /// pacman's local database, read file by file, or, for dpkg, what
    /// `dpkg-query` answers for each file a private-view row checks, asked
    /// here through the fixed tool.
    fn package_records(
        &mut self,
        family: &PlatformFamily,
        snapshot: &Snapshot,
        pam: PamWiring,
    ) -> Records {
        match family.package_manager {
            PackageManager::Pacman => Records::Pacman(snapshot.package_db_dir.clone()),
            PackageManager::Dpkg => {
                let paths: &[&str] = match pam {
                    PamWiring::LightDmPrivateView => {
                        &[LIGHTDM_DROP_IN, view_module(PackageManager::Dpkg)]
                    }
                    PamWiring::SharedStack { .. } => &[],
                };
                let mut found = std::collections::BTreeMap::new();
                for path in paths {
                    let record =
                        irlume_common::backend::dpkg_shipped(Path::new(path), &mut |args| {
                            self.run(Tool::DpkgQuery, args)
                        })
                        .map_err(|error| (error.kind(), error.to_string()));
                    found.insert(PathBuf::from(path), record);
                }
                Records::Dpkg(found)
            }
        }
    }

    /// The PAM half of LiteRT admission for the admitted row. A shared stack
    /// must be the recipe irlume writes, and its digest is kept for the
    /// tier; a LightDM private-view row needs the packaged drop-in and the
    /// complete generated view. Hybrid never comes here.
    fn pam_admission(
        &mut self,
        family: &PlatformFamily,
        snapshot: &Snapshot,
        admitted: &mut admit::Admitted,
        mode: AdmissionMode,
        unperformed: &mut Vec<Unperformed>,
    ) -> Result<(), Refusal> {
        use PlatformReason::{Unsupported, Unverified};
        let row = admitted_pam_row(family, admitted.row)?;
        let records = self.package_records(family, snapshot, row.pam);
        let record = |path: &Path| records.shipped(path);
        match row.pam {
            PamWiring::SharedStack { service } => {
                let property = format!("/etc/pam.d/{service}");
                match self.host.pam_stack(service, &record) {
                    Ok(Wiring::Recipe { digest }) => admitted.pam_stack_sha256 = Some(digest),
                    Ok(Wiring::Other { file, check }) => {
                        let remedy = match check {
                            "package record" | "no package record" => {
                                "inspect this file and resolve the package mismatch before retrying"
                            }
                            _ => NOT_THE_RECIPE,
                        };
                        return Err(Refusal::new(
                            Unsupported,
                            &property,
                            format!("{}: {check}: {remedy}", file.display()),
                        ));
                    }
                    Ok(Wiring::Absent) => {
                        return Err(Refusal::new(Unsupported, &property, NOT_THE_RECIPE));
                    }
                    Err(error) => {
                        // The method and the recorded recipe are refused under
                        // their own names; any stack file under the service's.
                        let (check, named) = if error.file == Path::new(METHOD_FILE) {
                            ("installed method", true)
                        } else if error.file == Path::new(LOGIN_RECIPES_FILE) {
                            ("recorded login recipe", true)
                        } else {
                            ("PAM stack", false)
                        };
                        if mode == AdmissionMode::Status
                            && error.kind == io::ErrorKind::PermissionDenied
                        {
                            unperformed.push(Unperformed {
                                check,
                                file: error.file,
                            });
                        } else {
                            let file = error.file.display().to_string();
                            return Err(Refusal::new(
                                Unverified,
                                if named { &file } else { &property },
                                single_line(&format!("{file}: {}", error.detail)),
                            ));
                        }
                    }
                }
            }
            PamWiring::LightDmPrivateView => {
                let not_shipped = match self.host.shipped_file(LIGHTDM_DROP_IN, &record) {
                    Ok(ShippedFile::Matches) => None,
                    Ok(ShippedFile::Differs) => Some(format!(
                        "{LIGHTDM_DROP_IN} does not match its package record"
                    )),
                    Ok(ShippedFile::Unowned) => Some(format!("no package owns {LIGHTDM_DROP_IN}")),
                    Err(error) => {
                        return Err(Refusal::new(
                            Unverified,
                            row.unit,
                            single_line(&format!("{LIGHTDM_DROP_IN}: {error}")),
                        ));
                    }
                };
                if let Some(detail) = not_shipped {
                    return Err(Refusal::new(
                        Unsupported,
                        row.unit,
                        format!(
                            "LightDM's unit is not the one irlume's package configures: {detail}"
                        ),
                    ));
                }
                let object = &snapshot
                    .display_manager
                    .as_ref()
                    .ok_or_else(|| Refusal::new(Unverified, row.unit, "LightDM was not observed"))?
                    .object;
                let observe_error =
                    |error: Unread| Refusal::new(Unverified, row.unit, error.detail());
                let launch = if mode == AdmissionMode::Resume {
                    None
                } else {
                    Some(self.lightdm_launch(object).map_err(observe_error)?)
                };
                // A positively stopped LightDM is admitted prospectively, on
                // its prepared view; refuse only a loaded unit whose next
                // launch can never record what it loaded.
                if launch.as_ref().is_some_and(|(state, ..)| state.dead()) {
                    if let Some(why) = self.unprovable_launch(object).map_err(observe_error)? {
                        return Err(Refusal::new(
                            Unsupported,
                            row.unit,
                            format!(
                                "LightDM's loaded unit {why}; no launch of it can record what it loaded, which LiteRT needs once LightDM runs"
                            ),
                        ));
                    }
                }
                let mounts = match &launch {
                    Some((state, invocation, started)) if !state.dead() => {
                        let pid = state.main_pid.filter(|pid| *pid > 1);
                        let Some(pid) = pid.filter(|_| {
                            state.active()
                                && state.sub == "running"
                                && state.job.is_none()
                                && invocation.len() == 16
                                && invocation.iter().any(|byte| *byte != typed::Typed::Uint(0))
                                && *started != 0
                        }) else {
                            return Err(Refusal::new(
                                Unverified,
                                row.unit,
                                "LightDM is neither stopped nor confirmed running without a pending job",
                            ));
                        };
                        match self.host.lightdm_mounts(pid) {
                            Ok(identities) => Some((pid, identities)),
                            Err(error)
                                if mode == AdmissionMode::Status
                                    && !self.host.root()
                                    && error.kind() == io::ErrorKind::PermissionDenied =>
                            {
                                unperformed.push(Unperformed {
                                    check: "running LightDM PAM mounts",
                                    file: PathBuf::from(format!("/proc/{pid}/root")),
                                });
                                None
                            }
                            Err(error) => return Err(lightdm_mount_refusal(row.unit, &error)),
                        }
                    }
                    _ => None,
                };
                let module = Path::new(view_module(family.package_manager));
                // The services the view protects, or the file a reader
                // without root could not open.
                let covered = match self.host.pam_view(&record, module) {
                    Ok(services) => Ok(services),
                    Err((file, error)) => {
                        let name = file.display().to_string();
                        // Only a file the prestart writes asks for it: the
                        // packaged module asks for the package, and a record
                        // that cannot be read is unverified below.
                        if error.kind() == io::ErrorKind::NotFound && !is_record_error(&error) {
                            let remedy = if file == module {
                                VIEW_MODULE_MISSING
                            } else if launch.as_ref().is_some_and(|(state, ..)| state.active()) {
                                "LightDM's private PAM view is not prepared: restart LightDM, which prepares and mounts it and ends active graphical sessions"
                            } else {
                                VIEW_NOT_PREPARED
                            };
                            return Err(Refusal::new(Unsupported, &name, remedy));
                        }
                        if mode == AdmissionMode::Status
                            && error.kind() == io::ErrorKind::PermissionDenied
                        {
                            unperformed.push(Unperformed {
                                check: "LightDM private view",
                                file: file.clone(),
                            });
                            Err(file)
                        } else {
                            return Err(Refusal::new(
                                Unverified,
                                &name,
                                single_line(&format!("{name}: {error}")),
                            ));
                        }
                    }
                };
                if let Some((state, invocation, started)) =
                    launch.as_ref().filter(|(state, ..)| !state.dead())
                {
                    self.loaded_services_covered(
                        mode,
                        (state.main_pid.unwrap_or(0), invocation, *started),
                        &covered,
                        unperformed,
                    )?;
                }
                if let Some((pid, before)) = mounts {
                    let after = self
                        .host
                        .lightdm_mounts(pid)
                        .map_err(|error| lightdm_mount_refusal(row.unit, &error))?;
                    if after != before {
                        return Err(Refusal::new(
                            Unverified,
                            row.unit,
                            "LightDM's private PAM mounts changed during admission; retry once they have settled",
                        ));
                    }
                }
                if let Some(before) = launch {
                    if self.lightdm_launch(object).map_err(observe_error)? != before {
                        return Err(Refusal::new(
                            Unverified,
                            row.unit,
                            "LightDM changed state or invocation during admission; retry once it has settled",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    // ---- steps ----

    /// Record the baseline used at later rechecks.
    fn admit(&mut self) -> Result<(), Refusal> {
        let (admitted, daemon, _) =
            self.read_admission(self.target == Backend::LiteRt, AdmissionMode::Preflight)?;
        self.report.admitted = Some(admitted.clone());
        self.admitted = Some(admitted);
        self.verified = Some(daemon);
        Ok(())
    }

    fn systemctl(&mut self, action: &str, unit: &str) -> Result<Output, Unread> {
        self.run(Tool::Systemctl, &["--system", action, unit])
            .map_err(Unread::Tool)
    }

    /// The tools a LiteRT admission runs, at their packaged paths: the
    /// manager's two and the family's own. A host that cannot be identified
    /// is refused by admission, which names why.
    fn admission_tools(&mut self) -> Result<(), PlatformReason> {
        let family_tool = self
            .host
            .family()
            .ok()
            .map(|family| Tool::of(family.package_manager));
        let required: Vec<Tool> = [Tool::Busctl, Tool::Systemctl]
            .into_iter()
            .chain(family_tool)
            .collect();
        self.tools(&required)
    }

    fn tools(&mut self, required: &[Tool]) -> Result<(), PlatformReason> {
        for &tool in required {
            let found = self.host.tool(tool);
            let refused = match &found {
                Some(path) if path == Path::new(tool.packaged()) => None,
                Some(path) => Some(format!(
                    "it resolves to {}, not to its packaged path {}",
                    path.display(),
                    tool.packaged()
                )),
                None => Some(format!(
                    "{} is not installed or could not be verified",
                    tool.packaged()
                )),
            };
            if let Some(detail) = refused {
                self.note(tool.packaged(), detail);
                return Err(PlatformReason::Unsupported);
            }
        }
        Ok(())
    }

    fn settled(&mut self, states: &[State; 2]) {
        self.report.settled = Some([states[1].active.clone(), states[0].active.clone()]);
    }

    /// Stop the socket, then the service, and prove both are gone.
    fn stop(&mut self) -> Result<(), QuiesceReason> {
        for unit in UNITS {
            self.stop_begun = true;
            let failed = match self.systemctl("stop", unit) {
                Ok(output) if output.status.success() => None,
                Ok(output) => Some(first_line(&output.stderr)),
                Err(error) => Some(error.detail()),
            };
            if let Some(why) = failed {
                let detail = format!(
                    "systemctl stop {unit} failed ({why}). If the stop cannot be made and proven, \
                     run both by hand: {}",
                    MANUAL_STOP.join(" and ")
                );
                self.note(&format!("systemctl stop {unit}"), detail);
                return Err(QuiesceReason::StopFailed);
            }
        }
        let deadline = self.host.now() + STOP_TIMEOUT;
        let mut cleared = false;
        loop {
            let states = match self.states() {
                Ok(states) => states,
                Err(error) => {
                    let detail = error.detail();
                    self.note("Unit.ActiveState", detail);
                    return Err(QuiesceReason::Unverifiable);
                }
            };
            let bound = match self.host.bound(SOCKET_PATH) {
                Ok(bound) => bound,
                Err(error) => {
                    self.note(SOCKET_PATH, error.to_string());
                    return Err(QuiesceReason::Unverifiable);
                }
            };
            self.settled(&states);
            if states.iter().all(State::dead) && !bound {
                self.report.stopped = true;
                return Ok(());
            }
            // A unit that only failed has its failed state cleared, on the
            // two units alone, so that the wait can see it dead.
            if !cleared
                && states.iter().any(State::failed)
                && states
                    .iter()
                    .all(|state| state.job.is_none() && state.main_pid.unwrap_or(0) == 0)
            {
                cleared = true;
                for unit in UNITS {
                    let _ = self.systemctl("reset-failed", unit);
                }
                continue;
            }
            if self.host.now() >= deadline {
                let what = states
                    .iter()
                    .zip([SERVICE_UNIT, SOCKET_UNIT])
                    .filter(|(state, _)| !state.dead())
                    .map(|(state, unit)| format!("{unit} is {} {}", state.active, state.sub))
                    .chain(bound.then(|| format!("something is bound to {SOCKET_PATH}")))
                    .collect::<Vec<_>>()
                    .join(", ");
                self.note("Unit.ActiveState", what);
                return Err(QuiesceReason::StillRunning);
            }
            self.host.pause(POLL);
        }
    }

    /// Clear a failed state and start each unit of `start`, the socket
    /// first. Starting the socket alone leaves the service to socket
    /// activation; starting the service pulls the socket in (`Wants=`).
    fn raise(&mut self, start: [bool; 2]) -> Result<(), String> {
        for (unit, start) in UNITS.into_iter().zip(start) {
            if !start {
                continue;
            }
            // Clearing a failed state is the manager's to refuse; a start
            // that then fails is what the administrator is told.
            let _ = self.systemctl("reset-failed", unit);
            self.report.started = true;
            let started = match self.systemctl("start", unit) {
                Ok(output) if output.status.success() => None,
                Ok(output) => Some(first_line(&output.stderr)),
                Err(error) => Some(error.detail()),
            };
            if let Some(why) = started {
                return Err(format!("systemctl start {unit} failed ({why})"));
            }
        }
        let deadline = self.host.now() + START_TIMEOUT;
        loop {
            let states = self.states().map_err(|error| error.detail())?;
            self.settled(&states);
            let running = [
                states[0].active() || !start[1],
                states[1].active() || !start[0],
            ];
            if running.iter().all(|running| *running) {
                return Ok(());
            }
            if states.iter().any(State::failed) {
                return Err("an inference unit entered the failed state".to_owned());
            }
            if self.host.now() >= deadline {
                let idle = [SERVICE_UNIT, SOCKET_UNIT]
                    .into_iter()
                    .zip(running)
                    .filter(|(_, running)| !running)
                    .map(|(unit, _)| unit)
                    .collect::<Vec<_>>()
                    .join(" and ");
                return Err(format!("{idle} did not become active"));
            }
            self.host.pause(POLL);
        }
    }

    /// Wait until the daemon confirms `requested`, and trust only a reply of
    /// the service's own process running the verified image.
    fn observe(&mut self, requested: Selection) -> Result<Option<Selection>, PendingReason> {
        let deadline = self.host.now() + OBSERVE_TIMEOUT;
        self.wait_until = Some(deadline);
        let outcome = self.observe_until(requested, deadline);
        self.wait_until = None;
        outcome
    }

    fn observe_until(
        &mut self,
        requested: Selection,
        deadline: Instant,
    ) -> Result<Option<Selection>, PendingReason> {
        loop {
            let answer = self
                .host
                .status(deadline.min(self.host.now() + Duration::from_millis(500)));
            if let Ok((pid, status)) = &answer {
                if status.confirmed(requested)
                    && self.is_the_daemon(*pid)
                    && self.host.now() < deadline
                {
                    return Ok(Some(requested));
                }
            }
            if self.host.now() >= deadline {
                let last = match answer {
                    Err(error) => format!("; the status socket last answered {error}"),
                    Ok(_) => String::new(),
                };
                self.note(
                    STATUS_PATH,
                    format!(
                        "no ready reply within {} seconds{last}",
                        OBSERVE_TIMEOUT.as_secs()
                    ),
                );
                return Err(PendingReason::NotConfirmed);
            }
            let states = match self.states() {
                Ok(states) => states,
                Err(error) => {
                    let detail = error.detail();
                    self.note("Unit.ActiveState", detail);
                    return Err(PendingReason::NotConfirmed);
                }
            };
            self.settled(&states);
            if states[0].failed() {
                let detail = format!("{SERVICE_UNIT} is failed {}", states[0].sub);
                self.note("Unit.ActiveState", detail);
                return Err(PendingReason::StartupFailed);
            }
            self.host
                .pause(POLL.min(deadline.saturating_duration_since(self.host.now())));
        }
    }

    /// Whether `pid` is the service's main process and runs the image the
    /// receipt verified.
    fn is_the_daemon(&mut self, pid: u32) -> bool {
        let Ok(states) = self.states() else {
            return false;
        };
        let verified = self
            .verified
            .as_ref()
            .and_then(|file| file_identity(file).ok());
        pid > 1
            && states[0].active()
            && states[0].job.is_none()
            && states[0].main_pid == Some(pid)
            && verified.is_some_and(|identity| self.host.executable(pid).ok() == Some(identity))
    }
}

impl<H: Host> ActivationOps for Systemd<H> {
    type Writer = H::Lease;
    type Fence = H::Lease;

    fn authorized(&self) -> bool {
        self.host.root()
    }

    /// Preliminary, read-only admission. Recovery checks the manager only
    /// when a record was actually found under the writer lease.
    fn supported_platform(&mut self) -> Result<(), PlatformReason> {
        if self.target == Backend::Hybrid {
            return Ok(());
        }
        self.admission_tools()?;
        self.admit().map_err(|refusal| {
            let reason = refusal.reason;
            self.record(refusal);
            reason
        })
    }

    fn prepare(&mut self) -> Result<(), PlatformReason> {
        self.checker_admitted = false;
        let (locks, manager, conf) = self.package_lock_set()?;
        let label = manager.lock_label();
        let taken = self.host.package_locks(&locks).map_err(|error| {
            let reason = match &error {
                PackageLockError::Busy { .. } => PlatformReason::Busy,
                PackageLockError::Untrusted { .. }
                | PackageLockError::Replaced { .. }
                | PackageLockError::NotReleased { .. }
                | PackageLockError::Stranded { .. }
                | PackageLockError::ReplacedAgain { .. }
                | PackageLockError::Leftover { .. }
                | PackageLockError::LeftInPlace { .. } => PlatformReason::Unverified,
                PackageLockError::Io { .. } | PackageLockError::ExchangeUnsupported { .. } => {
                    PlatformReason::Unsupported
                }
            };
            self.note(label, error.to_string());
            reason
        })?;
        self.packages_held = true;
        self.report.package_locks = Some(taken);
        if let PackageLocks::Pacman { db_dir } = &locks {
            if let Err(detail) = self.pacman_rebound(db_dir, conf) {
                self.release();
                self.note(PACMAN_DBPATH, detail);
                return Err(PlatformReason::Unverified);
            }
        }
        if self.target == Backend::LiteRt {
            if taken != package_lock_count(manager) {
                self.note(
                    label,
                    match manager {
                        PackageManager::Dpkg => "both package lock files must exist for LiteRT",
                        PackageManager::Pacman => "the pacman lock must be held for LiteRT",
                    },
                );
                return Err(PlatformReason::Unverified);
            }
            self.recheck(true).map_err(|reason| match reason {
                RecheckReason::ManagerBusy => PlatformReason::Busy,
                RecheckReason::UnitsChanged
                | RecheckReason::LayoutUnverified
                | RecheckReason::BinaryChanged
                | RecheckReason::IdentityUnverified => PlatformReason::Unverified,
            })?;
            self.checker_admitted = true;
            return Ok(());
        }
        self.tools(&[Tool::Busctl, Tool::Systemctl])?;
        self.restore_units().map_err(|error| {
            self.note("Unit.LoadState", error.detail());
            PlatformReason::Unsupported
        })?;
        if !self.report.masked.contains(&true) && !self.report.disabled {
            if let Err(refusal) = self.admit() {
                // Optional restart evidence does not gate proven-stop removal.
                self.restore_identity = Some(recheck_reason(&refusal));
                self.record(refusal);
            }
        }
        Ok(())
    }

    fn lock_writer(&mut self) -> Result<Self::Writer, SelectionError> {
        self.host.lease(BackendLeaseKind::Writer)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "the trusted configuration directory does not exist, so there is no writer lock to take",
            )
            .into()
        })
    }

    fn read_selection(&mut self) -> Result<Selection, SelectionError> {
        let selection = self.host.selection();
        self.previous = selection.as_ref().ok().map(|selection| selection.backend);
        selection
    }

    fn new_generation(&mut self) -> io::Result<[u8; 16]> {
        use rand::TryRng as _;
        let mut generation = [0_u8; 16];
        // The operating system's generator, which cannot fail quietly.
        rand::rngs::SysRng
            .try_fill_bytes(&mut generation)
            .map_err(io::Error::other)?;
        Ok(generation)
    }

    fn check_litert_payload(&mut self) -> Result<(), PreflightReason> {
        if !self.checker_admitted {
            self.note("receipt", "the checker requires prepared LiteRT admission");
            return Err(PreflightReason::Unavailable);
        }
        let Some(admitted) = self.admitted.as_ref() else {
            self.note("receipt", "no admission verified the daemon");
            return Err(PreflightReason::Unavailable);
        };
        let Some(verified) = self.verified.as_ref() else {
            self.note("receipt", "no admission verified the daemon");
            return Err(PreflightReason::Unavailable);
        };
        // The stock assignments as the typed unit environment gave them, and
        // a path. Nothing from this process's own environment.
        let mut environment: Vec<(OsString, OsString)> = admitted
            .stock_environment
            .iter()
            .map(|(key, value)| (OsString::from(key), OsString::from(value)))
            .collect();
        environment.push((OsString::from("PATH"), OsString::from(STOCK_PATH)));
        let output = match self.host.check(verified, &[CHECKER_FLAG], &environment) {
            Ok(output) => output,
            Err(error) => {
                let detail = single_line(&format!(
                    "the verified daemon image could not be executed: {error}"
                ));
                self.note(DAEMON_PATH, detail);
                return Err(PreflightReason::InvalidPayload);
            }
        };
        if output.status.success() {
            return Ok(());
        }
        let message = String::from_utf8_lossy(&output.stderr)
            .lines()
            .next_back()
            .unwrap_or_default()
            .to_owned();
        let reason = checker_reason(output.status.code(), &message);
        if !message.trim().is_empty() {
            self.report.checker = Some(single_line(&message));
        }
        Err(reason)
    }

    fn quiesce(&mut self) -> Result<(), QuiesceReason> {
        if self.target == Backend::LiteRt {
            // The checker can take long enough for the manager or installed
            // image to change. No stop uses the earlier admission alone.
            self.recheck(false)
                .map_err(|_| QuiesceReason::StateChanged)?;
        } else {
            self.recheck_restore_units()
                .map_err(|_| QuiesceReason::StateChanged)?;
        }
        let (n_jobs, jobs) = self.manager_jobs().map_err(|(property, error)| {
            self.note(property, error.detail());
            QuiesceReason::Unverifiable
        })?;
        if jobs != 0 || n_jobs != 0 {
            self.note(
                if jobs != 0 {
                    "Manager.ListJobs"
                } else {
                    "Manager.NJobs"
                },
                "the manager has a pending job",
            );
            return Err(QuiesceReason::StateChanged);
        }
        let states = self.states().map_err(|error| {
            self.note("Unit.ActiveState", error.detail());
            QuiesceReason::Unverifiable
        })?;
        // Each unit is remembered on its own, the socket first.
        let resume = if self.target == Backend::LiteRt {
            let paired = admit::paired(&states[0], &states[1]).map_err(|refusal| {
                self.record(refusal);
                QuiesceReason::StateChanged
            })?;
            [paired; 2]
        } else {
            [!states[1].dead(), !states[0].dead()]
        };
        let were_active = resume.contains(&true);
        if states.iter().any(|state| state.job.is_some()) {
            self.note("Unit.Job", "an inference unit has a pending job");
            return Err(QuiesceReason::StateChanged);
        }
        self.report.were_active = Some(were_active);
        self.resume = resume;
        self.stop()
    }

    fn fence_engines(&mut self) -> Result<Self::Fence, SelectionError> {
        self.host
            .lease(BackendLeaseKind::EngineExclusive)?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "the trusted configuration directory does not exist, so there is no engine lock to fence",
                )
                .into()
            })
    }

    fn recheck_before_commit(&mut self) -> Result<(), RecheckReason> {
        if self.target == Backend::Hybrid {
            self.recheck_restore_units()?;
            if self.restart_wanted() && self.restore_identity.is_none() {
                self.restore_identity = self.recheck(false).err();
            }
        } else {
            self.recheck(true)?;
        }
        match (self.states(), self.host.bound(SOCKET_PATH)) {
            (Ok(states), Ok(false)) if states.iter().all(State::dead) => Ok(()),
            _ => {
                self.report.stopped = false;
                self.note(
                    "Unit.ActiveState",
                    "the units were no longer proven stopped at commit",
                );
                Err(RecheckReason::ManagerBusy)
            }
        }
    }

    fn commit(
        &mut self,
        _writer: &Self::Writer,
        _fence: &Self::Fence,
        selection: Option<Selection>,
    ) -> Result<AtomicWrite, SelectionError> {
        match selection {
            Some(selection) => self.host.publish(selection),
            None => self.host.remove(),
        }
    }

    fn recheck_before_start(&mut self) -> Result<(), RecheckReason> {
        if self.target == Backend::Hybrid {
            self.recheck_restore_units()?;
            if !self.restart_wanted() {
                return Ok(());
            }
            if let Some(reason) = self.restore_identity {
                return Err(reason);
            }
        }
        self.recheck(true)
    }

    /// Start the units if they were running, and observe. Units that were
    /// stopped stay stopped.
    fn restart_and_observe(
        &mut self,
        requested: Selection,
    ) -> Result<Option<Selection>, PendingReason> {
        self.bring_up(requested)
    }

    /// Start the units a stop took down. A failed resume says what is true
    /// of each unit, which the reply reads from the report.
    fn resume(&mut self) -> Result<(), ResumeReason> {
        if !self.stop_begun {
            // Nothing was taken down, so nothing is resumed.
            return Ok(());
        }
        self.bring_back()
    }

    fn units_after_failed_resume(&mut self) -> UnitsAfterFailedResume {
        self.settle_units()
    }
}

fn recheck_reason(refusal: &Refusal) -> RecheckReason {
    match (refusal.reason, refusal.property.as_str()) {
        (PlatformReason::Busy, _) => RecheckReason::ManagerBusy,
        (_, "receipt" | "stock install" | "daemon") => RecheckReason::IdentityUnverified,
        _ => RecheckReason::LayoutUnverified,
    }
}

impl<H: Host> Systemd<H> {
    fn settle_units(&mut self) -> UnitsAfterFailedResume {
        self.report.settled = None;
        let observe = |this: &mut Self| {
            let [service, socket] = this.loaded()?;
            if this.text(&service, "Id")? != SERVICE_UNIT
                || this.text(&socket, "Id")? != SOCKET_UNIT
            {
                return Err(Unread::Manager(
                    "the manager resolved a different unit".to_owned(),
                ));
            }
            this.states()
        };
        if let Ok(states) = observe(self) {
            self.settled(&states);
            if states.iter().all(State::dead) && matches!(self.host.bound(SOCKET_PATH), Ok(false)) {
                return UnitsAfterFailedResume::Stopped;
            }
        }
        UnitsAfterFailedResume::Unproven
    }

    /// Read everything again and require the same admission (ADR-0043 §6).
    fn recheck(&mut self, require_paired: bool) -> Result<(), RecheckReason> {
        let refused = match self.read_admission(require_paired, AdmissionMode::Preflight) {
            Ok((admitted, _, _)) if self.admitted.as_ref() == Some(&admitted) => None,
            Ok((admitted, _, _))
                if self
                    .admitted
                    .as_ref()
                    .is_some_and(|old| old.daemon != admitted.daemon) =>
            {
                Some((
                    RecheckReason::BinaryChanged,
                    DAEMON_PATH.to_owned(),
                    "the daemon file identity changed since admission".to_owned(),
                ))
            }
            Ok((admitted, _, _))
                if self
                    .admitted
                    .as_ref()
                    .is_some_and(|old| old.pam_stack_sha256 != admitted.pam_stack_sha256) =>
            {
                // The PAM stack alone has no reason of its own; it is named
                // by the property and the detail.
                Some((
                    RecheckReason::UnitsChanged,
                    pam_stack_property(admitted.row),
                    "the login screen's PAM stack changed since the admission".to_owned(),
                ))
            }
            Ok(_) => Some((
                RecheckReason::UnitsChanged,
                "units".to_owned(),
                "the loaded units or the package changed since the admission".to_owned(),
            )),
            // The admission required both lists empty, so an entry is a change.
            Err(refusal)
                if self.admitted.is_some()
                    && refusal.reason == PlatformReason::Unsupported
                    && matches!(
                        refusal.property.as_str(),
                        "Unit.Conditions" | "Unit.Asserts"
                    ) =>
            {
                Some((
                    RecheckReason::UnitsChanged,
                    refusal.property,
                    refusal.detail,
                ))
            }
            Err(refusal) => Some((recheck_reason(&refusal), refusal.property, refusal.detail)),
        };
        match refused {
            None => Ok(()),
            Some((reason, property, detail)) => {
                self.note(&property, detail);
                Err(reason)
            }
        }
    }

    fn recheck_restore_units(&mut self) -> Result<(), RecheckReason> {
        let before = self.objects.clone();
        match self.restore_units() {
            Ok(objects) if before.as_ref() == Some(&objects) => Ok(()),
            Ok(_) => {
                self.note("Unit.Id", "the manager resolved a different unit object");
                Err(RecheckReason::UnitsChanged)
            }
            Err(error) => {
                self.note("Unit.LoadState", error.detail());
                Err(RecheckReason::LayoutUnverified)
            }
        }
    }

    fn restart_wanted(&self) -> bool {
        self.report.were_active == Some(true)
            && !self.report.masked.contains(&true)
            && !self.report.disabled
    }

    /// The start of a switch: nothing for units that were stopped, and a
    /// masked unit is left masked.
    fn bring_up(&mut self, requested: Selection) -> Result<Option<Selection>, PendingReason> {
        if self.target == Backend::Hybrid {
            self.recheck_restore_units()
                .map_err(PendingReason::InstallChanged)?;
        }
        if !self.restart_wanted() {
            self.report.kept_stopped = true;
            return Ok(None);
        }
        let masked = match self.masked() {
            Ok(masked) => masked,
            Err(error) => {
                let detail = error.detail();
                self.note("Unit.UnitFileState", detail);
                return Err(PendingReason::InstallChanged(
                    RecheckReason::LayoutUnverified,
                ));
            }
        };
        self.report.masked = masked;
        if masked.contains(&true) {
            self.report.kept_stopped = true;
            return Ok(None);
        }
        if let Err(detail) = self.raise(self.resume) {
            self.note("systemctl start", detail);
            return Err(PendingReason::StartupFailed);
        }
        if !self.resume[1] {
            // The service is left to socket activation: nothing confirms the
            // selection, which stays saved and not confirmed active.
            self.report.kept_stopped = true;
            return Ok(None);
        }
        self.observe(requested)
    }

    fn bring_back(&mut self) -> Result<(), ResumeReason> {
        if self.report.were_active != Some(true) {
            // They were stopped already, and a proven stop left them so.
            return Ok(());
        }
        let masked = match self.masked() {
            Ok(masked) => masked,
            Err(error) => {
                let detail = error.detail();
                self.note("Unit.UnitFileState", detail);
                return Err(ResumeReason::StartFailed);
            }
        };
        self.report.masked = masked;
        if masked.contains(&true) || self.report.disabled {
            return Err(ResumeReason::NotRunning);
        }
        // Re-admit the effective configuration before starting anything.
        // A partially completed stop can leave the units unpaired.
        let (found, _) = self.resume_admission()?;
        if self
            .admitted
            .as_ref()
            .is_none_or(|before| before.daemon != found.daemon)
        {
            self.note(
                DAEMON_PATH,
                "cannot verify the previously admitted executable",
            );
            return Err(ResumeReason::Recheck(RecheckReason::IdentityUnverified));
        }
        if self.target == Backend::Hybrid
            && [&found.service.0, &found.socket.0]
                .iter()
                .any(|unit| unit.unit_file_state == "disabled")
        {
            self.report.disabled = true;
            return Err(ResumeReason::NotRunning);
        }
        if let Err(detail) = self.raise(self.resume) {
            self.note("systemctl start", detail);
            return Err(ResumeReason::StartFailed);
        }
        Ok(())
    }

    fn resume_admission(&mut self) -> Result<(admit::Admitted, File), ResumeReason> {
        let deadline = self.host.now() + RESUME_SETTLE_TIMEOUT;
        self.wait_until = Some(deadline);
        let result = loop {
            match self.read_admission(false, AdmissionMode::Resume) {
                Ok((admitted, daemon, _)) if self.host.now() < deadline => {
                    break Ok((admitted, daemon))
                }
                Ok(_) => {
                    self.note(
                        "restart",
                        "the restart prerequisites were not verified within the settle window",
                    );
                    break Err(ResumeReason::Recheck(RecheckReason::LayoutUnverified));
                }
                Err(refusal)
                    if refusal.reason == PlatformReason::Busy
                        && matches!(
                            refusal.property.as_str(),
                            "Manager.ListJobs" | "Manager.NJobs"
                        )
                        && self.host.now() < deadline =>
                {
                    let remaining = deadline.saturating_duration_since(self.host.now());
                    self.host.pause(POLL.min(remaining));
                    if self.host.now() >= deadline {
                        self.record(refusal);
                        break Err(ResumeReason::Recheck(RecheckReason::ManagerBusy));
                    }
                }
                Err(refusal) => {
                    let reason = recheck_reason(&refusal);
                    self.record(refusal);
                    break Err(ResumeReason::Recheck(reason));
                }
            }
        };
        self.wait_until = None;
        result
    }
}

fn file_identity(file: &File) -> io::Result<Identity> {
    file.metadata().map(|meta| (meta.dev(), meta.ino()))
}

fn lightdm_mount_refusal(unit: &str, error: &io::Error) -> Refusal {
    Refusal::new(
        PlatformReason::Unverified,
        unit,
        single_line(&format!(
            "cannot confirm the running LightDM's private PAM mounts: {error}; restart LightDM before retrying (this ends active graphical sessions)"
        )),
    )
}

/// Why the checker refused, from its exit and its own last line.
pub(crate) fn checker_reason(code: Option<i32>, message: &str) -> PreflightReason {
    let message = message.trim_start_matches("irlumed:").trim();
    if message.contains("has no LiteRT backend") {
        PreflightReason::Unavailable
    } else if message.contains("is incompatible with") {
        PreflightReason::Incompatible
    } else if message.contains("LiteRT payload")
        || message.contains("LiteRT runtime")
        || message.contains("digest mismatch")
        || code.is_none()
    {
        PreflightReason::InvalidPayload
    } else {
        PreflightReason::Failed
    }
}

/// Whether anything is bound to `path`, from the kernel's table of Unix
/// sockets. A row's last field is the socket's path.
pub(crate) fn socket_bound(table: &str, path: &str) -> bool {
    table
        .lines()
        .skip(1)
        .filter_map(|row| row.split_whitespace().next_back())
        .any(|printed| printed == path)
}

/// A path the manager printed, through the merged-`/usr` alias. `/lib` is
/// followed to `/usr/lib` only when it is that alias; every other path is
/// taken as printed, and the trusted walk decides whether it may be opened.
pub(crate) fn through_alias(path: &str, merged: bool) -> io::Result<PathBuf> {
    let printed = Path::new(path);
    if !printed.is_absolute()
        || printed
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the manager printed no absolute, plain path",
        ));
    }
    Ok(match (merged, path.strip_prefix("/lib/")) {
        (true, Some(below)) => PathBuf::from("/usr/lib").join(below),
        _ => printed.to_path_buf(),
    })
}

/// Whether `/lib` is the merged-`/usr` alias: root's own symlink to
/// `usr/lib`.
fn merged_usr() -> io::Result<bool> {
    match std::fs::symlink_metadata("/lib") {
        Ok(meta) => Ok(meta.file_type().is_symlink()
            && meta.uid() == 0
            && std::fs::read_link("/lib")? == Path::new("usr/lib")),
        Err(_) => Ok(false),
    }
}

/// The installed system.
pub(crate) struct Installed {
    /// The package database's locks, from admission to readiness.
    packages: Vec<irlume_common::backend::PackageLock>,
    /// The login wiring's recipe check (`pamwire::greeter_stack_evidence`),
    /// which this file cannot name: the test crate includes it by path.
    recipe: RecipeEvidence,
    /// The login wiring's walk of LightDM's private view
    /// (`pamwire`'s `host_view_walk`).
    view: ViewWalk,
}

impl Installed {
    pub(crate) fn new(recipe: RecipeEvidence, view: ViewWalk) -> Self {
        Self {
            packages: Vec::new(),
            recipe,
            view,
        }
    }
}

impl Host for Installed {
    type Lease = BackendLease;

    fn root(&self) -> bool {
        // SAFETY: geteuid takes no arguments and does not change credentials.
        let uid = unsafe { libc::geteuid() };
        uid == 0
    }

    fn family(&mut self) -> io::Result<&'static PlatformFamily> {
        installed_family()
    }

    fn tool(&mut self, tool: Tool) -> Option<PathBuf> {
        let path = tool.command().path()?;
        trusted_open(&path).ok()?;
        Some(path)
    }

    fn run(&mut self, tool: Tool, args: &[&str], deadline: Instant) -> io::Result<Output> {
        let path = self
            .tool(tool)
            .filter(|path| path == Path::new(tool.packaged()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{} is not at {}", tool.packaged(), tool.packaged()),
                )
            })?;
        let mut command = Command::new(path);
        command
            .args(args)
            .env_clear()
            .env("PATH", STOCK_PATH)
            .env("LC_ALL", "C")
            .stdin(Stdio::null());
        irlume_common::process::output_until(&mut command, deadline)
    }

    fn check(
        &mut self,
        daemon: &File,
        arguments: &[&str],
        environment: &[(OsString, OsString)],
    ) -> io::Result<Output> {
        exec_descriptor(
            daemon,
            arguments,
            environment,
            Instant::now() + CHECK_TIMEOUT,
        )
    }

    fn status(&mut self, deadline: Instant) -> io::Result<(u32, BackendStatus)> {
        backend_status::query(deadline)
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn pause(&mut self, time: Duration) {
        std::thread::sleep(time);
    }

    fn installed(&mut self) -> io::Result<Option<VerifiedInstall>> {
        match Receipt::installed()? {
            Some(receipt) => receipt.verify_installed().map(Some),
            None => Ok(None),
        }
    }

    fn stock_daemon(&mut self) -> io::Result<File> {
        installed_family()?;
        let file = trusted_open(Path::new(DAEMON_PATH))?;
        let meta = file.metadata()?;
        if meta.nlink() != 1 || meta.len() == 0 || meta.mode() & 0o6111 != 0o111 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a stock daemon executable",
            ));
        }
        Ok(file)
    }

    fn named(&mut self, path: &str) -> io::Result<Identity> {
        let file = trusted_open(&through_alias(path, merged_usr()?)?)?;
        let meta = file.metadata()?;
        Ok((meta.dev(), meta.ino()))
    }

    fn lease(&mut self, kind: BackendLeaseKind) -> Result<Option<BackendLease>, SelectionError> {
        irlume_common::backend::try_backend_lease(kind)
    }

    fn selection(&mut self) -> Result<Selection, SelectionError> {
        irlume_common::backend::read_selection(Path::new(SELECTION_PATH))
    }

    fn publish(&mut self, selection: Selection) -> Result<AtomicWrite, SelectionError> {
        irlume_common::backend::write_selection(Path::new(SELECTION_PATH), selection)
    }

    fn remove(&mut self) -> Result<AtomicWrite, SelectionError> {
        irlume_common::backend::remove_selection(Path::new(SELECTION_PATH))
    }

    fn package_locks(&mut self, locks: &PackageLocks) -> Result<usize, PackageLockError> {
        let locks = irlume_common::backend::try_package_locks(locks)?;
        let taken = locks.len();
        self.packages = locks;
        Ok(taken)
    }

    fn release_packages(&mut self) -> Result<(), PackageLockError> {
        let mut first = Ok(());
        // In the order they were taken, as dropping the list would.
        for lock in self.packages.drain(..) {
            let released = lock.release();
            if first.is_ok() {
                first = released;
            }
        }
        first
    }

    fn pacman_conf(&mut self) -> io::Result<Identity> {
        let file = trusted_open(Path::new(PACMAN_CONF))?;
        let meta = file.metadata()?;
        let mut text = String::new();
        (&file)
            .take(MAX_PACMAN_CONF + 1)
            .read_to_string(&mut text)?;
        if text.len() as u64 > MAX_PACMAN_CONF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{PACMAN_CONF} is larger than irlume reads"),
            ));
        }
        if options_include(&text) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{PACMAN_CONF} has an Include line in [options], which can set DBPath where irlume does not bind it"
                ),
            ));
        }
        Ok((meta.dev(), meta.ino()))
    }

    fn executable(&mut self, pid: u32) -> io::Result<Identity> {
        let meta = std::fs::metadata(format!("/proc/{pid}/exe"))?;
        Ok((meta.dev(), meta.ino()))
    }

    fn bound(&mut self, path: &str) -> io::Result<bool> {
        Ok(socket_bound(
            &std::fs::read_to_string("/proc/net/unix")?,
            path,
        ))
    }

    fn library_versions(&mut self, path: &str) -> io::Result<Vec<String>> {
        let mut file = trusted_open(&library_target(Path::new(path))?)?;
        irlume_common::backend_platform::version_definitions(&mut file)
    }

    fn pam_stack(
        &mut self,
        service: &str,
        record: ShippedRecord<'_>,
    ) -> Result<Wiring, CheckError> {
        let path = PathBuf::from(format!("/etc/pam.d/{service}"));
        match trusted_open(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Wiring::Absent),
            Err(error) => return Err(CheckError::read(&path, &error)),
        }
        let evidence = (self.recipe)(service, &trusted_stack_read, record)?;
        Ok(match (&evidence.check, stack_digest(&evidence)) {
            (RecipeCheck::Recipe, Some(digest)) => Wiring::Recipe { digest },
            (RecipeCheck::NotRecipe { file, check }, None) => Wiring::Other {
                file: file.clone(),
                check,
            },
            // `stack_digest` is `Some` exactly for a recipe; anything else
            // is a broken invariant, never an empty identity.
            _ => {
                return Err(CheckError::invalid(
                    &path,
                    "the recipe check and its digest disagree",
                ))
            }
        })
    }

    fn pam_view(
        &mut self,
        record: ShippedRecord<'_>,
        module: &Path,
    ) -> Result<loaded_services::CoveredView, (PathBuf, io::Error)> {
        (self.view)(Path::new("/"), &trusted_bytes, record, module)
    }

    fn lightdm_services(&mut self) -> io::Result<Vec<u8>> {
        trusted_bytes(Path::new(loaded_services::LOADED_SERVICES_PATH))
    }

    fn lightdm_mounts(&mut self, pid: u32) -> io::Result<LightDmMounts> {
        lightdm::check_mounts(pid)
    }

    fn shipped_file(&mut self, path: &str, record: ShippedRecord<'_>) -> io::Result<ShippedFile> {
        shipped_bytes(Path::new(path), &trusted_bytes, record)
    }
}

/// The file a host library's path names: the path itself, or, when it is a
/// symlink, the plain name in the same directory it points to. Anything
/// else is refused. The target is then opened through [`trusted_open`],
/// which refuses a second symlink and an untrusted directory.
pub(crate) fn library_target(path: &Path) -> io::Result<PathBuf> {
    let refused = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{}: a symlink to anything but a file in its own directory",
                path.display()
            ),
        )
    };
    match std::fs::read_link(path) {
        Ok(target) => {
            let mut parts = target.components();
            let (Some(std::path::Component::Normal(name)), None) = (parts.next(), parts.next())
            else {
                return Err(refused());
            };
            if target.as_os_str() != name {
                return Err(refused());
            }
            Ok(path.parent().ok_or_else(refused)?.join(name))
        }
        // Not a symlink: the path is the file.
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => Ok(path.to_owned()),
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!("{}: {error}", path.display()),
        )),
    }
}

/// A borrowed text as a C string. A NUL inside one is refused: no argument
/// or variable of the checker's environment may carry one.
fn c(text: impl Into<Vec<u8>>) -> io::Result<CString> {
    CString::new(text).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "a NUL byte in an argument or a variable",
        )
    })
}

/// Execute the open descriptor `image`, not a path: the file whose bytes
/// were checked is the file that runs, whatever was renamed over its name.
/// The child gets exactly `arguments` and exactly `environment`.
pub(crate) fn exec_descriptor(
    image: &File,
    arguments: &[&str],
    environment: &[(OsString, OsString)],
    deadline: Instant,
) -> io::Result<Output> {
    // The NUL-terminated strings, then the arrays of their addresses. Each
    // array ends with a null address, as execve reads it, and the strings
    // stay alive beside the addresses. The addresses are integers, because a
    // pointer is not sent between threads.
    let mut argv = vec![c(DAEMON_PATH)?];
    for argument in arguments {
        argv.push(c(*argument)?);
    }
    let mut envp = Vec::with_capacity(environment.len());
    for (key, value) in environment {
        let mut entry = key.as_encoded_bytes().to_vec();
        entry.push(b'=');
        entry.extend_from_slice(value.as_encoded_bytes());
        envp.push(c(entry)?);
    }
    let addresses = |texts: &[CString]| {
        texts
            .iter()
            .map(|text| text.as_ptr() as usize)
            .chain([0])
            .collect::<Vec<_>>()
    };
    let arrays = Arc::new((addresses(&argv), addresses(&envp), argv, envp));
    let descriptor = image.as_raw_fd();
    let empty = c("")?;
    // The command's own program is never run: the closure below execs first.
    let mut command = Command::new(DAEMON_PATH);
    command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the closure runs in the child between `fork` and `exec`, where
    // only async-signal-safe calls may be made. It makes one, `execveat`,
    // with arrays prepared before the fork and the live descriptor.
    unsafe {
        command.pre_exec(move || {
            let (argv, envp, _, _) = &*arrays;
            // SAFETY: `descriptor` is a live open descriptor in this process
            // (inherited), the path is an empty NUL-terminated string, each
            // array ends with a null address and the preceding addresses
            // point to NUL-terminated strings that live beside it. The call does
            // not return on success.
            if libc::execveat(
                descriptor,
                empty.as_ptr(),
                argv.as_ptr().cast(),
                envp.as_ptr().cast(),
                libc::AT_EMPTY_PATH,
            ) == -1
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    irlume_common::process::output_until(&mut command, deadline)
}

/// The mount unit names of `paths` and of each of their parent directories,
/// with `-.mount` for `/` when `root` is set. The paths are the stock
/// table's fixed, validated absolute paths, whose components need no systemd
/// path escaping other than `/` to `-`.
fn mount_units(paths: &[&str], root: bool) -> Vec<String> {
    paths
        .iter()
        .flat_map(|path| Path::new(path).ancestors())
        .filter_map(|path| path.to_str()?.strip_prefix('/'))
        .filter_map(|path| match path {
            "" => root.then(|| "-.mount".to_owned()),
            path => Some(format!("{}.mount", path.replace('/', "-"))),
        })
        .collect()
}
