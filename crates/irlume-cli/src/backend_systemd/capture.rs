// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The fixture capture behind `irlume backendcapture`: the adapter's own
//! read-only snapshot, recorded and written in the schema of
//! `tests/fixtures/backend-bookworm-252.json`, which the tests replay.
//!
//! The schema is an allowlist. The capture writes the unit and manager
//! properties the snapshot asked for and nothing else the manager said;
//! `Unit.SourcePath`, which the snapshot does not ask for, is never written.
//! The service's `Environment` is taken as admission takes it: an entry
//! admission ignores is left out, and an entry admission refuses fails the
//! capture, which names its key and never its value. A stock key assigned
//! twice fails the capture as admission refuses it; an absent stock key is
//! recorded as absent and left to admission, so a standard base can be
//! captured for its refusal. The properties through
//! which an administrator adds a path, a command, an account or a directory
//! are written only as the family's stock unit has them:
//!
//! - every service property admission requires empty (environment files,
//!   passed and unset variables, `User`, `Group`, `WorkingDirectory`,
//!   `RootDirectory`, `RootImage`, the bind, read-write, read-only and
//!   inaccessible path lists, and the runtime, state, cache and logs
//!   directories), checked by admission's own table;
//! - each unit's `FragmentPath`, which must be the packaged unit file or its
//!   `/lib` alias, so the files the capture records are the packaged ones;
//! - the drop-ins, which must be the packaged one alone, or none;
//! - every command list, which must hold the stock unit's commands;
//! - the conditions and asserts, which must be empty.
//!
//! Anything else fails the capture, which names the property and never its
//! value. A tool's standard error is kept only when it is, byte for byte, a
//! diagnostic the adapter matches.

use super::admit::lightdm_unit_difference;
use super::admit::{
    environment_entry, not_stock_value, repeated_stock_key, stock_empty, EnvironmentEntry,
    Identity, DISPLAY_MANAGER, PACMAN_DBPATH, SERVICE_UNIT, SOCKET_UNIT,
};
use super::pam::{CheckError, ShippedFile, ShippedRecord, Wiring};
use super::{through_alias, Host, Installed, Systemd, Tool, BUS, MANAGER};
use irlume_common::backend::{
    Backend, BackendLeaseKind, PackageLockError, PackageLocks, Selection, SelectionError,
};
use irlume_common::backend_platform::{PlatformFamily, FAMILIES};
use irlume_common::backend_receipt::{
    VerifiedInstall, DAEMON_PATH, DROP_IN_PATH, SERVICE_PATH, SOCKET_UNIT_PATH,
};
use irlume_common::backend_status::BackendStatus;
use irlume_common::{AtomicWrite, SOCKET_PATH};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

/// What a property's standard error reads as in the fixture when it is not
/// a diagnostic the adapter matches.
pub(crate) const STDERR_NOT_RECORDED: &str = "<stderr not recorded>";

/// The two exec-row signatures, service and socket. Fields 3 to 7 of a row
/// are its start and exit times and its pid.
const EXEC_ROWS: [&str; 2] = ["a(sasasttttuii)", "a(sasbttttuii)"];

/// A host that records every tool call and every file lookup it passes on.
pub(crate) struct Recording<H> {
    pub inner: H,
    pub calls: Vec<(Tool, Vec<String>, Output)>,
    pub named: BTreeMap<String, io::Result<Identity>>,
}

impl<H: Host> Host for Recording<H> {
    type Lease = H::Lease;

    fn root(&self) -> bool {
        self.inner.root()
    }

    fn family(&mut self) -> io::Result<&'static PlatformFamily> {
        self.inner.family()
    }

    fn tool(&mut self, tool: Tool) -> Option<PathBuf> {
        self.inner.tool(tool)
    }

    fn run(&mut self, tool: Tool, args: &[&str], deadline: Instant) -> io::Result<Output> {
        let output = self.inner.run(tool, args, deadline)?;
        self.calls.push((
            tool,
            args.iter().map(|arg| (*arg).to_owned()).collect(),
            output.clone(),
        ));
        Ok(output)
    }

    fn check(
        &mut self,
        daemon: &File,
        arguments: &[&str],
        environment: &[(OsString, OsString)],
    ) -> io::Result<Output> {
        self.inner.check(daemon, arguments, environment)
    }

    fn status(&mut self, deadline: Instant) -> io::Result<(u32, BackendStatus)> {
        self.inner.status(deadline)
    }

    fn now(&self) -> Instant {
        self.inner.now()
    }

    fn pause(&mut self, time: Duration) {
        self.inner.pause(time);
    }

    fn installed(&mut self) -> io::Result<Option<VerifiedInstall>> {
        self.inner.installed()
    }

    fn stock_daemon(&mut self) -> io::Result<File> {
        self.inner.stock_daemon()
    }

    fn named(&mut self, path: &str) -> io::Result<Identity> {
        let found = self.inner.named(path);
        let kept = match &found {
            Ok(identity) => Ok(*identity),
            Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
        };
        self.named.insert(path.to_owned(), kept);
        found
    }

    fn lease(&mut self, kind: BackendLeaseKind) -> Result<Option<Self::Lease>, SelectionError> {
        self.inner.lease(kind)
    }

    fn selection(&mut self) -> Result<Selection, SelectionError> {
        self.inner.selection()
    }

    fn publish(&mut self, selection: Selection) -> Result<AtomicWrite, SelectionError> {
        self.inner.publish(selection)
    }

    fn remove(&mut self) -> Result<AtomicWrite, SelectionError> {
        self.inner.remove()
    }

    fn package_locks(&mut self, locks: &PackageLocks) -> Result<usize, PackageLockError> {
        self.inner.package_locks(locks)
    }

    fn release_packages(&mut self) -> Result<(), PackageLockError> {
        self.inner.release_packages()
    }

    fn pacman_conf(&mut self) -> io::Result<Identity> {
        self.inner.pacman_conf()
    }

    fn executable(&mut self, pid: u32) -> io::Result<Identity> {
        self.inner.executable(pid)
    }

    fn bound(&mut self, path: &str) -> io::Result<bool> {
        self.inner.bound(path)
    }

    fn library_versions(&mut self, path: &str) -> io::Result<Vec<String>> {
        self.inner.library_versions(path)
    }

    fn pam_stack(
        &mut self,
        service: &str,
        record: ShippedRecord<'_>,
    ) -> Result<Wiring, CheckError> {
        self.inner.pam_stack(service, record)
    }

    fn pam_view(
        &mut self,
        record: ShippedRecord<'_>,
        module: &Path,
    ) -> Result<super::loaded_services::CoveredView, (PathBuf, io::Error)> {
        self.inner.pam_view(record, module)
    }

    fn lightdm_services(&mut self) -> io::Result<Vec<u8>> {
        self.inner.lightdm_services()
    }

    fn lightdm_mounts(&mut self, pid: u32) -> io::Result<super::LightDmMounts> {
        self.inner.lightdm_mounts(pid)
    }

    fn shipped_file(&mut self, path: &str, record: ShippedRecord<'_>) -> io::Result<ShippedFile> {
        self.inner.shipped_file(path, record)
    }
}

/// A borrowed host, so that a caller of [`capture`] keeps its host and can
/// read it afterwards.
impl<H: Host> Host for &mut H {
    type Lease = H::Lease;

    fn root(&self) -> bool {
        (**self).root()
    }

    fn family(&mut self) -> io::Result<&'static PlatformFamily> {
        (**self).family()
    }

    fn tool(&mut self, tool: Tool) -> Option<PathBuf> {
        (**self).tool(tool)
    }

    fn run(&mut self, tool: Tool, args: &[&str], deadline: Instant) -> io::Result<Output> {
        (**self).run(tool, args, deadline)
    }

    fn check(
        &mut self,
        daemon: &File,
        arguments: &[&str],
        environment: &[(OsString, OsString)],
    ) -> io::Result<Output> {
        (**self).check(daemon, arguments, environment)
    }

    fn status(&mut self, deadline: Instant) -> io::Result<(u32, BackendStatus)> {
        (**self).status(deadline)
    }

    fn now(&self) -> Instant {
        (**self).now()
    }

    fn pause(&mut self, time: Duration) {
        (**self).pause(time);
    }

    fn installed(&mut self) -> io::Result<Option<VerifiedInstall>> {
        (**self).installed()
    }

    fn stock_daemon(&mut self) -> io::Result<File> {
        (**self).stock_daemon()
    }

    fn named(&mut self, path: &str) -> io::Result<Identity> {
        (**self).named(path)
    }

    fn lease(&mut self, kind: BackendLeaseKind) -> Result<Option<Self::Lease>, SelectionError> {
        (**self).lease(kind)
    }

    fn selection(&mut self) -> Result<Selection, SelectionError> {
        (**self).selection()
    }

    fn publish(&mut self, selection: Selection) -> Result<AtomicWrite, SelectionError> {
        (**self).publish(selection)
    }

    fn remove(&mut self) -> Result<AtomicWrite, SelectionError> {
        (**self).remove()
    }

    fn package_locks(&mut self, locks: &PackageLocks) -> Result<usize, PackageLockError> {
        (**self).package_locks(locks)
    }

    fn release_packages(&mut self) -> Result<(), PackageLockError> {
        (**self).release_packages()
    }

    fn pacman_conf(&mut self) -> io::Result<Identity> {
        (**self).pacman_conf()
    }

    fn executable(&mut self, pid: u32) -> io::Result<Identity> {
        (**self).executable(pid)
    }

    fn bound(&mut self, path: &str) -> io::Result<bool> {
        (**self).bound(path)
    }

    fn library_versions(&mut self, path: &str) -> io::Result<Vec<String>> {
        (**self).library_versions(path)
    }

    fn pam_stack(
        &mut self,
        service: &str,
        record: ShippedRecord<'_>,
    ) -> Result<Wiring, CheckError> {
        (**self).pam_stack(service, record)
    }

    fn pam_view(
        &mut self,
        record: ShippedRecord<'_>,
        module: &Path,
    ) -> Result<super::loaded_services::CoveredView, (PathBuf, io::Error)> {
        (**self).pam_view(record, module)
    }

    fn lightdm_services(&mut self) -> io::Result<Vec<u8>> {
        (**self).lightdm_services()
    }

    fn lightdm_mounts(&mut self, pid: u32) -> io::Result<super::LightDmMounts> {
        (**self).lightdm_mounts(pid)
    }

    fn shipped_file(&mut self, path: &str, record: ShippedRecord<'_>) -> io::Result<ShippedFile> {
        (**self).shipped_file(path, record)
    }
}

/// Capture what the adapter reads of `host` as a replay fixture, with both
/// units running. Nothing is started, stopped, locked or written: the
/// adapter's read-only snapshot runs on the family the host identifies as,
/// and admission is never asked.
///
/// # Errors
/// A unit that is not running, the host's family that could not be
/// identified, a read the snapshot could not make, a service `Environment`
/// entry admission refuses, named by its key alone, a unit file, drop-in,
/// command, condition, assert, configuration directory or service property
/// admission requires empty that is not the family's stock one, named by its
/// property alone, or, on
/// a family with pacman's queries, a
/// `pacman-conf DBPath` query that named no absolute directory.
pub(crate) fn capture<H: Host>(host: H, label: &str) -> Result<Value, String> {
    let recording = Recording {
        inner: host,
        calls: Vec::new(),
        named: BTreeMap::new(),
    };
    let mut adapter = Systemd::new(recording, Backend::LiteRt);
    let family = adapter
        .host
        .family()
        .map_err(|error| format!("os-release: {error}"))?;
    let snapshot = adapter
        .snapshot(family, Backend::LiteRt)
        .map_err(|(property, error)| format!("{property}: {}", error.detail()))?;
    for (unit, state) in [
        (SERVICE_UNIT, &snapshot.service.state),
        (SOCKET_UNIT, &snapshot.socket.state),
    ] {
        if !state.active() {
            return Err(format!(
                "{unit} is {} {}: a capture needs both units running",
                state.active, state.sub
            ));
        }
    }
    // What admission requires empty, by admission's own table, so the
    // capture and admission cannot disagree on it.
    for (property, empty) in stock_empty(&snapshot.service.config) {
        if !empty {
            return Err(format!(
                "{SERVICE_UNIT} {property}: not empty, as no stock unit has it; not captured"
            ));
        }
    }
    // The configuration directory, as admission compares it: by the
    // stock value of the major the snapshot read against, never printed.
    let stock = family
        .major(&snapshot.manager.version)
        .map(|major| major.stock)
        .ok_or_else(|| format!("Manager.Version: {}", snapshot.manager.version))?;
    if snapshot.service.config.configuration_directory != stock.configuration_directory {
        return Err(format!(
            "{SERVICE_UNIT} Service.ConfigurationDirectory: not the stock directory; not captured"
        ));
    }
    // The directory alone is not what the query printed: a failed query is
    // refused, never written as a null directory, and the reply is kept.
    let db_dir_reply = match family.package_manager.database_query() {
        Some((_, query)) => {
            if snapshot.package_db_dir.is_none() {
                return Err(format!(
                    "{PACMAN_DBPATH}: no answer naming one absolute database directory"
                ));
            }
            let tool = Tool::of(family.package_manager);
            let reply = adapter
                .host
                .calls
                .iter()
                .rev()
                .find(|(called, args, _)| *called == tool && args.as_slice() == query)
                .and_then(|(_, _, output)| String::from_utf8(output.stdout.clone()).ok())
                .ok_or_else(|| format!("{PACMAN_DBPATH}: the reply was not recorded"))?;
            Some(reply)
        }
        None => None,
    };
    let [service_object, socket_object] = adapter.objects().map_err(|error| error.detail())?;
    let bound = adapter
        .host
        .bound(SOCKET_PATH)
        .map_err(|error| format!("{SOCKET_PATH}: {error}"))?;
    // The daemon, which the replay binds too: a fixture without its
    // identity would be incomplete, so a failed lookup fails the capture.
    adapter
        .host
        .named(DAEMON_PATH)
        .map_err(|error| format!("{DAEMON_PATH}: {error}"))?;
    // The merged-`/usr` form of each `/lib` path the manager printed, which
    // tells the canonical path. It is formed whatever the host's layout, and
    // where `/lib` is not the merged alias that form need not exist: an
    // absent alias is skipped and the printed path stays canonical. Any
    // other failure fails the capture.
    let printed: Vec<String> = adapter.host.named.keys().cloned().collect();
    for path in printed {
        if let Some(alias) = merged_form(&path) {
            match adapter.host.named(&alias) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    return Err(format!("{alias}: {error}"));
                }
                _ => {}
            }
        }
    }
    // Replay models a stopped LightDM, so verify the loaded settings for
    // its next launch before keeping only stock launch and drop-in values.
    let lightdm_object = if let Some((unit, seen)) = snapshot
        .lightdm
        .as_ref()
        .zip(snapshot.display_manager.as_ref())
    {
        if let Some(difference) = lightdm_unit_difference(unit) {
            return Err(format!("lightdm.service: {difference}; not captured"));
        }
        if let Some(reason) = adapter
            .unprovable_launch(&seen.object)
            .map_err(|_| "lightdm.service: could not verify stock launch settings; not captured")?
        {
            return Err(format!("lightdm.service: {reason}; not captured"));
        }
        Some(seen.object.clone())
    } else {
        None
    };
    let recording = adapter.host;

    let mut running = Map::new();
    let mut lightdm_unit = Map::new();
    for (unit, object) in [
        (SERVICE_UNIT, &service_object),
        (SOCKET_UNIT, &socket_object),
    ] {
        running.insert(
            unit.to_owned(),
            json!({"object_path": object, "not_available": {}}),
        );
    }
    let mut manager = Map::new();
    let mut stderr = Map::new();
    for (tool, args, output) in &recording.calls {
        if *tool != Tool::Busctl {
            continue;
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match args.get(3..) {
            Some(["call", _, _, _, "ListJobs"]) => {
                manager.insert("ListJobs".to_owned(), parsed(output, "Manager.ListJobs")?);
            }
            Some(["get-property", _, object, interface, member]) => {
                let owner = if *object == MANAGER {
                    "manager"
                } else if *object == service_object {
                    SERVICE_UNIT
                } else if *object == socket_object {
                    SOCKET_UNIT
                } else {
                    // The display manager's object, kept as
                    // `display_manager`, and LightDM's unit as
                    // `display_manager_unit`.
                    if lightdm_object.as_deref() == Some(*object) && output.status.success() {
                        let interface = interface
                            .strip_prefix(BUS)
                            .and_then(|rest| rest.strip_prefix('.'))
                            .ok_or_else(|| format!("{interface}: not a systemd interface"))?;
                        let property = format!("{interface}.{member}");
                        if let Some(value) = lightdm_allowed(&property, parsed(output, &property)?)
                        {
                            lightdm_unit
                                .entry(interface)
                                .or_insert_with(|| json!({}))
                                .as_object_mut()
                                .expect("an object")
                                .insert((*member).to_owned(), value);
                        }
                    }
                    continue;
                };
                let interface = interface
                    .strip_prefix(BUS)
                    .and_then(|rest| rest.strip_prefix('.'))
                    .ok_or_else(|| format!("{interface}: not a systemd interface"))?;
                let property = format!("{interface}.{member}");
                if !output.stderr.is_empty() {
                    let kept = kept_stderr(&property, &output.stderr);
                    stderr
                        .entry(owner)
                        .or_insert_with(|| json!({}))
                        .as_object_mut()
                        .expect("an object")
                        .insert(property.clone(), Value::String(kept));
                }
                if owner == "manager" {
                    if output.status.success() {
                        manager.insert((*member).to_owned(), parsed(output, &property)?);
                    }
                    continue;
                }
                let unit = running.get_mut(owner).expect("both units");
                let not_available = unit["not_available"]
                    .as_object_mut()
                    .expect("an object")
                    .entry(interface)
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .expect("a list");
                if !output.status.success() {
                    if !not_available.iter().any(|name| name == member) {
                        not_available.push(json!(member));
                    }
                    continue;
                }
                let value = allowed(owner, &property, parsed(output, &property)?, family)?;
                unit[interface][*member] = value;
            }
            _ => {}
        }
    }

    let mut stopped = running.clone();
    for (unit, fields) in &mut stopped {
        fields["Unit"]["ActiveState"] = json!({"type": "s", "data": "inactive"});
        fields["Unit"]["SubState"] = json!({"type": "s", "data": "dead"});
        fields["Unit"]["Job"] = json!({"type": "(uo)", "data": [0, "/"]});
        if unit == SERVICE_UNIT {
            fields["Service"]["MainPID"] = json!({"type": "u", "data": 0});
        }
    }

    let mut files = Map::new();
    for (path, found) in &recording.named {
        let Ok(identity) = found else {
            continue;
        };
        let canonical = match merged_form(path) {
            Some(alias) if matches!(recording.named.get(&alias), Some(Ok(same)) if same == identity) => {
                alias
            }
            _ => path.clone(),
        };
        files.insert(
            path.clone(),
            json!({"canonical": canonical, "target_device_inode": [identity.0, identity.1]}),
        );
    }

    let (display_manager, loaded_aliases) = match &snapshot.display_manager {
        Some(seen) => (
            json!({"unit": seen.unit, "object": seen.object}),
            json!({ (DISPLAY_MANAGER): seen.alias }),
        ),
        None => (Value::Null, json!({})),
    };
    let mut fixture = json!({
        "_provenance": {
            "capture": {"label": label, "manager_version": snapshot.manager.version},
            "stopped": "STOPPED was not read: it is RUNNING with Unit.ActiveState inactive, Unit.SubState dead, Unit.Job [0, \"/\"] and Service.MainPID 0, and nothing else changed; bound_STOPPED is false",
            "removed": "the daemon pid, every exec row's start and exit times and pid, every property the adapter does not read, the Service.Environment entries admission ignores, and every standard error that is not a diagnostic the adapter matches (written as <stderr not recorded>)",
        },
        "RUNNING": running,
        "STOPPED": stopped,
        "manager": manager,
        "loaded_aliases": loaded_aliases,
        "display_manager": display_manager,
        "daemon_executable": DAEMON_PATH,
        "authentication_socket": {
            "path": SOCKET_PATH,
            "bound_RUNNING": bound,
            "bound_STOPPED": false,
        },
        "files": files,
        "package_architecture": snapshot.package_architecture,
        "stderr": stderr,
    });
    if !lightdm_unit.is_empty() {
        fixture["display_manager_unit"] = Value::Object(lightdm_unit);
    }
    if let Some(reply) = db_dir_reply {
        fixture["package_db_dir"] = json!(snapshot
            .package_db_dir
            .as_ref()
            .map(|dir| dir.to_string_lossy().into_owned()));
        fixture["package_db_dir_reply"] = json!(reply);
    }
    Ok(fixture)
}

/// The path through the merged-`/usr` alias, when it differs.
fn merged_form(path: &str) -> Option<String> {
    let alias = through_alias(path, true).ok()?;
    let alias = alias.to_str()?;
    (alias != path).then(|| alias.to_owned())
}

/// A reply as `busctl --json=short` printed it.
fn parsed(output: &Output, property: &str) -> Result<Value, String> {
    serde_json::from_slice(&output.stdout)
        .map_err(|_| format!("{property}: the reply is not one JSON document"))
}

/// A property of LightDM's unit as the fixture keeps it, once admission's
/// own comparison found the packaged drop-in's configuration: the drop-in
/// list, binds and exec paths as they are, the requirement and ordering on
/// the preparing unit alone, and the verified stock launch properties.
/// Keep only packaged hook rows, with command times and pids cleared.
fn lightdm_allowed(property: &str, mut value: Value) -> Option<Value> {
    use super::admit::LIGHTDM_PREPARE;
    match property {
        "Unit.DropInPaths"
        | "Service.BindReadOnlyPaths"
        | "Service.ExecPaths"
        | "Service.Type"
        | "Service.BusName" => Some(value),
        "Unit.Requires" | "Unit.After" => {
            value["data"] = json!([LIGHTDM_PREPARE]);
            Some(value)
        }
        // Only the rows the packaged drop-in adds: anything an
        // administrator set is left out.
        "Service.ExecStartPreEx" => packaged_rows(
            value,
            &[
                json!(["/usr/bin/irlume", "login", "lightdm-view-check"]),
                json!([
                    "/usr/bin/irlume",
                    "login",
                    "lightdm-managed-prepare",
                    "lightdm.service"
                ]),
            ],
        ),
        "Service.ExecStartEx" => packaged_rows(
            value,
            &[json!(["/usr/sbin/lightdm"]), json!(["/usr/bin/lightdm"])],
        ),
        "Service.ExecStartPostEx" => packaged_rows(
            value,
            &[json!([
                "/usr/bin/irlume",
                "login",
                "lightdm-managed-commit",
                "lightdm.service"
            ])],
        ),
        _ => None,
    }
}

/// The rows of an `Exec*Ex` list whose program and argument vector are one
/// of `argv`, each run from its first argument, with their times and pid
/// zeroed.
fn packaged_rows(mut value: Value, argv: &[Value]) -> Option<Value> {
    let rows: Vec<Value> = value["data"]
        .as_array()?
        .iter()
        .filter(|row| argv.contains(&row[1]) && row[1][0] == row[0])
        .map(|row| {
            let mut row = row.clone();
            if let Some(fields) = row.as_array_mut() {
                for field in fields.iter_mut().take(8).skip(3) {
                    *field = json!(0);
                }
            }
            row
        })
        .collect();
    value["data"] = json!(rows);
    Some(value)
}

/// What the fixture keeps of a property's standard error: a diagnostic the
/// adapter matches as it is, anything else not at all.
fn kept_stderr(property: &str, stderr: &[u8]) -> String {
    let matched = property == "Socket.Service"
        && FAMILIES
            .iter()
            .flat_map(|family| family.systemd)
            .any(|major| major.socket_service_absent == stderr);
    match std::str::from_utf8(stderr) {
        Ok(text) if matched => text.to_owned(),
        _ => STDERR_NOT_RECORDED.to_owned(),
    }
}

/// A property of `owner`, one of the two units, as the fixture keeps it.
/// What an administrator can point at a path or a command is kept only as
/// the stock unit has it, and otherwise fails the capture by property. The
/// service properties in admission's [`stock_empty`] table are checked
/// before this, on the snapshot.
fn allowed(
    owner: &str,
    property: &str,
    mut value: Value,
    family: &PlatformFamily,
) -> Result<Value, String> {
    let refuse = |what: &str| Err(format!("{owner} {property}: {what}; not captured"));
    let empty = value["data"].as_array().is_some_and(Vec::is_empty);
    match property {
        "Service.Environment" => return stock_environment(&value, family),
        "Service.MainPID" => value["data"] = json!(0),
        // systemd reports canonical paths, so only the packaged path is the
        // stock drop-in; the service may also have none.
        "Unit.DropInPaths" => {
            let stock = owner == SERVICE_UNIT && value["data"] == json!([DROP_IN_PATH]);
            if !empty && !stock {
                return refuse("neither empty nor the stock drop-in alone");
            }
        }
        // Admission compares the unit file by inode with the packaged one;
        // the capture has no receipt, so it compares the printed path.
        "Unit.FragmentPath" => {
            let packaged = if owner == SERVICE_UNIT {
                SERVICE_PATH
            } else {
                SOCKET_UNIT_PATH
            };
            let stock = value["data"]
                .as_str()
                .and_then(|path| through_alias(path, true).ok())
                .is_some_and(|path| path == Path::new(packaged));
            if !stock {
                return refuse("neither the packaged unit file nor its /lib alias");
            }
        }
        // The service properties admission requires empty are checked
        // against its own table before any property is written.
        "Unit.Conditions" | "Unit.Asserts" if !empty => {
            return refuse("not empty, as no stock unit has it");
        }
        _ => {}
    }
    if EXEC_ROWS
        .iter()
        .any(|signature| value["type"] == *signature)
    {
        let unit = if owner == SERVICE_UNIT {
            family.units.service
        } else {
            family.units.socket
        };
        if !stock_commands(&value, unit, property) {
            return refuse("not the stock unit's commands");
        }
        if let Some(rows) = value["data"].as_array_mut() {
            for row in rows {
                if let Some(fields) = row.as_array_mut() {
                    for field in fields.iter_mut().take(8).skip(3) {
                        *field = json!(0);
                    }
                }
            }
        }
    }
    Ok(value)
}

/// Whether the exec rows in `value` are the commands the stock `unit` bytes
/// set for `property`, by path, argv and flags. A stock line with a command
/// prefix or quoting is not parsed and matches no loaded row, so the capture
/// fails rather than guessing.
fn stock_commands(value: &Value, unit: &[u8], property: &str) -> bool {
    let (interface, member) = property.split_once('.').unwrap_or(("", property));
    // The service's `Exec*Ex` properties are the `Exec*=` settings.
    let setting = match interface {
        "Service" => member.strip_suffix("Ex").unwrap_or(member),
        _ => member,
    };
    // A socket row has an ignore flag where a service row has a flag list.
    let no_flags = if interface == "Service" {
        json!([])
    } else {
        json!(false)
    };
    let expected: Vec<[Value; 3]> = String::from_utf8_lossy(unit)
        .lines()
        .filter_map(|line| line.trim().strip_prefix(setting)?.strip_prefix('='))
        .map(|command| {
            let argv: Vec<&str> = command.split_whitespace().collect();
            [
                json!(argv.first().copied().unwrap_or("")),
                json!(argv),
                no_flags.clone(),
            ]
        })
        .collect();
    let Some(rows) = value["data"].as_array() else {
        return false;
    };
    rows.len() == expected.len()
        && rows.iter().zip(&expected).all(|(row, stock)| {
            row.as_array()
                .is_some_and(|fields| fields.len() > 3 && fields[..3] == stock[..])
        })
}

/// The service's environment, by admission's own rule for each entry: a
/// stock key with its stock value is kept, an entry admission ignores is
/// left out, and an entry admission refuses fails the capture.
fn stock_environment(value: &Value, family: &PlatformFamily) -> Result<Value, String> {
    let refuse = |detail: String| format!("Service.Environment: {detail}");
    let entries = value["data"]
        .as_array()
        .ok_or_else(|| refuse("not a list".to_owned()))?;
    let stock = family.stock_exec_env();
    let mut seen = vec![false; stock.len()];
    let mut kept = Vec::new();
    for entry in entries {
        let text = entry
            .as_str()
            .ok_or_else(|| refuse("an entry that is not a string".to_owned()))?;
        match environment_entry(text, Backend::LiteRt, family).map_err(refuse)? {
            EnvironmentEntry::Stock { index, value } => {
                let (name, expected) = stock[index];
                // Admission refuses a repeated stock key, so a fixture
                // never holds one.
                if std::mem::replace(&mut seen[index], true) {
                    return Err(refuse(repeated_stock_key(name)));
                }
                if value != expected {
                    return Err(refuse(not_stock_value(name)));
                }
                kept.push(entry.clone());
            }
            EnvironmentEntry::Ignored => {}
        }
    }
    Ok(json!({"type": value["type"], "data": kept}))
}

/// Write `fixture` to `output`, a new file of mode 0644.
///
/// # Errors
/// `output` exists, or the file could not be created or written.
pub(crate) fn create(output: &Path, fixture: &Value) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let failed = |error: io::Error| format!("{}: {error}", output.display());
    let mut text = serde_json::to_string_pretty(fixture).map_err(|error| error.to_string())?;
    text.push('\n');
    // A new file only, never through a link: an existing path is refused.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(output)
        .map_err(failed)?;
    // The mode is the fixture's whatever the umask.
    file.set_permissions(std::fs::Permissions::from_mode(0o644))
        .map_err(failed)?;
    file.write_all(text.as_bytes()).map_err(failed)?;
    file.sync_all().map_err(failed)
}

/// `irlume backendcapture`: capture the installed host and write it to
/// `output`, which must not exist. A private-view row's LightDM unit is
/// recorded under `display_manager_unit`; nothing PAM is read.
///
/// # Errors
/// `output` exists, or [`capture`] or [`create`] failed.
pub(crate) fn write(label: &str, output: &Path, installed: Installed) -> Result<(), String> {
    if output.symlink_metadata().is_ok() {
        return Err(format!("{} exists; name a new file", output.display()));
    }
    let fixture = capture(installed, label)?;
    create(output, &fixture)
}
