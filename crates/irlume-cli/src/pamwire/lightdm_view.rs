// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! A private PAM view for LightDM. Shared host stacks are never rewritten.
//! Each protected root names immutable, generation-specific include copies;
//! unrelated services resolve through the unit's read-only host-directory bind.

use super::{files, grammar::*};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

const RUN: &str = "/run/irlume-lightdm";
/// The LightDM unit backend admission admits and the packaged preparation
/// unit prepares the view for.
const LIGHTDM_UNIT: &str = "lightdm.service";
pub(super) const VIEW: &str = "/run/irlume-lightdm/pam.d";
const SOURCE: &str = "/run/irlume-lightdm-source/etc";
const PREFIX: &str = "irlume-lightdm-copy-";
const MAX_FILE: u64 = 64 * 1024;
const MAX_FILES: usize = 128;
const MAX_VIEW: u64 = 32 * 1024 * 1024;
// Cold executable and configuration reads can take tens of seconds on slow
// storage. Each observation remains bounded inside the unit's 90 s budget.
const OBSERVATION_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u32,
    blocked: bool,
    services: BTreeSet<String>,
    permit: String,
    unit: String,
    session_module: String,
}

pub(super) fn run(action: &str, args: &[String]) -> ExitCode {
    let result = (|| {
        if super::effective_uid() != 0 {
            return Err("LightDM PAM view requires root".to_string());
        }
        if action == "lightdm-view-check" {
            let actual = fs::metadata("/etc/pam.d").map_err(|e| e.to_string())?;
            let prepared = fs::metadata(VIEW).map_err(|e| e.to_string())?;
            if (actual.dev(), actual.ino()) != (prepared.dev(), prepared.ino()) {
                return Err("LightDM PAM view is not mounted; refusing unprotected startup".into());
            }
            if !pam_irlume_view::detach_private_pam_view()
                .map_err(|e| format!("session namespace cleanup unavailable: {e}"))?
            {
                return Err("LightDM PAM view disappeared during startup check".into());
            }
            return Ok(());
        }
        if action == "lightdm-refresh" && !Path::new(RUN).exists() {
            return Ok(());
        }
        directory(Path::new(RUN))?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(Path::new(RUN).join("view.lock"))
            .map_err(|e| e.to_string())?;
        trusted(&lock.metadata().map_err(|e| e.to_string())?, false)?;
        // SAFETY: the live File owns this descriptor until this function returns.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("another LightDM view preparation is active; refusing to wait".into());
        }
        let (previous_policy, policy, allow_retire) = if action == "lightdm-prestart" {
            let unit = args
                .iter()
                .position(|arg| arg == action)
                .and_then(|at| args.get(at + 1))
                .map(String::as_str)
                .unwrap_or("");
            let mut policy = prospective(unit)?;
            policy.session_module = retain_session_module(crate::flag(args, "--session-module"))?;
            if let Some(permit) = crate::flag(args, "--permit-module") {
                if !permit.starts_with("/nix/store/")
                    || !permit.ends_with("/lib/security/pam_permit.so")
                    || permit.bytes().any(|b| b.is_ascii_whitespace())
                    || permit.contains("/../")
                {
                    return Err("unsupported permit module".into());
                }
                policy.permit = permit.into();
            }
            let prev = read_regular(&Path::new(RUN).join("policy.json"))?
                .map(|previous| {
                    serde_json::from_str::<Policy>(&previous).map_err(|e| e.to_string())
                })
                .transpose()?;
            prepare_policy(prev, policy, unit_stopped)?
        } else {
            let Some(text) = read_regular(&Path::new(RUN).join("policy.json"))? else {
                return Ok(());
            };
            let current = serde_json::from_str::<Policy>(&text).map_err(|e| e.to_string())?;
            (Some(current.clone()), current, false)
        };
        if policy.version != 1
            || policy.services.is_empty()
            || policy.services.len() > 16
            || policy.services.iter().any(|name| !service_name(name))
            || !matches!(
                policy.unit.as_str(),
                "lightdm.service" | "display-manager.service"
            )
        {
            return Err("invalid LightDM view policy".into());
        }
        publish(&policy, previous_policy.as_ref(), allow_retire)?;
        let text = serde_json::to_string(&policy).map_err(|e| e.to_string())?;
        write(&Path::new(RUN).join("policy.json"), &text, None)?;
        Ok(())
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("[login] LightDM PAM view: {e}");
            ExitCode::FAILURE
        }
    }
}

fn directory(path: &Path) -> Result<(), String> {
    directory_as(path, 0)
}

fn directory_as(path: &Path, trusted_uid: u32) -> Result<(), String> {
    match fs::create_dir(path) {
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.to_string()),
    }
    trusted_as(
        &fs::symlink_metadata(path).map_err(|e| e.to_string())?,
        true,
        trusted_uid,
    )
}

fn trusted(meta: &fs::Metadata, directory: bool) -> Result<(), String> {
    trusted_as(meta, directory, 0)
}

fn trusted_as(meta: &fs::Metadata, directory: bool, trusted_uid: u32) -> Result<(), String> {
    if meta.uid() != trusted_uid
        || meta.mode() & 0o022 != 0
        || if directory {
            !meta.is_dir()
        } else {
            !meta.is_file()
        }
    {
        return Err("expected a root-owned, non-writable regular file or directory".into());
    }
    Ok(())
}

/// Pin the resolved inode before opening it for data: never open a FIFO/device.
fn read_regular(path: &Path) -> Result<Option<String>, String> {
    read_regular_as(path, 0)
}

fn read_regular_as(path: &Path, trusted_uid: u32) -> Result<Option<String>, String> {
    let Some(file) = open_regular_as(path, trusted_uid)? else {
        return Ok(None);
    };
    let mut text = String::new();
    file.take(MAX_FILE + 1)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if text.len() as u64 > MAX_FILE {
        return Err("PAM source exceeds size limit".into());
    }
    Ok(Some(text))
}

fn open_regular(path: &Path) -> Result<Option<File>, String> {
    open_regular_as(path, 0)
}

fn open_regular_as(path: &Path, trusted_uid: u32) -> Result<Option<File>, String> {
    let pin = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(pin) => pin,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let meta = pin.metadata().map_err(|e| e.to_string())?;
    trusted_as(&meta, false, trusted_uid)?;
    let fd_path = format!("/proc/self/fd/{}", pin.as_raw_fd());
    let file = File::open(fd_path).map_err(|e| e.to_string())?;
    Ok(Some(file))
}

fn security_label(path: &Path) -> Result<Option<Vec<u8>>, String> {
    security_label_as(path, 0)
}

fn security_label_as(path: &Path, trusted_uid: u32) -> Result<Option<Vec<u8>>, String> {
    let file = open_regular_as(path, trusted_uid)?.ok_or("PAM label source disappeared")?;
    let mut bytes = vec![0u8; 4096];
    // SAFETY: the descriptor is live; both the NUL-terminated name and writable
    // buffer are valid for the passed lengths until this call returns.
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"security.selinux".as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if size < 0 {
        let error = std::io::Error::last_os_error();
        if matches!(error.raw_os_error(), Some(libc::ENODATA | libc::ENOTSUP)) {
            return Ok(None);
        }
        return Err(format!("read PAM SELinux label: {error}"));
    }
    bytes.truncate(size as usize);
    Ok(Some(bytes))
}

fn service_name(name: &str) -> bool {
    debug_assert_eq!(PREFIX, "irlume-lightdm-copy-");
    crate::backend_systemd::loaded_services::pam_service_name(name)
}

fn is_valid_lightdm_executable(executable: &str) -> bool {
    if matches!(executable, "/usr/bin/lightdm" | "/usr/sbin/lightdm") {
        return true;
    }
    let Some(rest) = executable.strip_prefix("/nix/store/") else {
        return false;
    };
    let Some(entry) = rest
        .strip_suffix("/bin/lightdm")
        .or_else(|| rest.strip_suffix("/sbin/lightdm"))
    else {
        return false;
    };
    !entry.is_empty() && entry != "." && entry != ".." && !entry.contains('/')
}

/// ExecStart's typed D-Bus value avoids parsing systemctl's human escaping.
fn prospective(unit: &str) -> Result<Policy, String> {
    // Nix's module asserts the exact generic.execCmd it supplies, since the
    // manager's ExecStart there is a generated shell wrapper rather than LightDM.
    if unit.starts_with("/nix/store/") && unit.ends_with("/sbin/lightdm") && !unit.contains("/../")
    {
        let mut policy = observe_configuration(unit, &[])?;
        policy.unit = "display-manager.service".into();
        return Ok(policy);
    }
    if !matches!(unit, "lightdm.service" | "display-manager.service") {
        return Err("unsupported LightDM unit name".into());
    }
    let object = format!(
        "/org/freedesktop/systemd1/unit/{}",
        unit.replace('-', "_2d").replace('.', "_2e")
    );
    let bus = if Path::new("/usr/bin/busctl").exists() {
        "/usr/bin/busctl"
    } else {
        "/run/current-system/sw/bin/busctl"
    };
    let output = irlume_common::process::output_until(
        Command::new(bus).args([
            "--system",
            "--json=short",
            "get-property",
            "org.freedesktop.systemd1",
            &object,
            "org.freedesktop.systemd1.Service",
            "ExecStart",
        ]),
        Instant::now() + OBSERVATION_TIMEOUT,
    )
    .map_err(|_| "could not read prospective LightDM command within deadline")?;
    if !output.status.success() {
        return Err("could not read prospective LightDM command".into());
    }
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|_| "invalid ExecStart response")?;
    if value["type"] != "a(sasbttttuii)" {
        return Err("unsupported ExecStart response type".into());
    }
    let commands = value["data"]
        .as_array()
        .filter(|a| a.len() == 1)
        .ok_or("expected one LightDM command")?;
    let row = commands[0]
        .as_array()
        .filter(|a| a.len() == 10)
        .ok_or("invalid LightDM command")?;
    let executable = row[0].as_str().ok_or("invalid LightDM executable")?;
    if !is_valid_lightdm_executable(executable) {
        return Err("unsupported LightDM executable; cannot prove its configuration".into());
    }
    let argv: Vec<&str> = row[1]
        .as_array()
        .ok_or("invalid LightDM argv")?
        .iter()
        .map(|v| v.as_str().ok_or("invalid LightDM argument"))
        .collect::<Result<_, _>>()?;
    if argv.first().copied() != Some(executable)
        || argv.len() > 64
        || argv.contains(&"--session-child")
    {
        return Err("unsupported LightDM argv".into());
    }
    // LightDM 1.32 handles --show-config before starting logging, servers,
    // sessions or devices. Preserve its actual config arguments, including -c.
    let mut policy = observe_configuration(executable, &argv[1..])?;
    policy.unit = unit.into();
    Ok(policy)
}

/// Combine a newly observed LightDM policy with the previously persisted one,
/// running at most one stopped-unit check when relaxing `blocked` or retiring
/// previously managed PAM services.
fn prepare_policy(
    previous: Option<Policy>,
    policy: Policy,
    stopped: impl FnOnce(&str) -> bool,
) -> Result<(Option<Policy>, Policy, bool), String> {
    match previous {
        Some(prev) => {
            let needs_stopped = (prev.blocked && !policy.blocked)
                || prev
                    .services
                    .iter()
                    .any(|name| !policy.services.contains(name));
            let is_stopped = needs_stopped && stopped(&prev.unit);
            let next = carry_forward(prev.clone(), policy, |_| is_stopped)?;
            Ok((Some(prev), next, is_stopped))
        }
        None => Ok((None, policy, false)),
    }
}

/// The policy to publish from a new observation and the one already there.
/// An administrator can invoke this command while LightDM is still serving
/// its old configuration. Only a positive stopped unit observation permits
/// relaxing a previous remote view. Which services a running launch loaded
/// is not decided here: its commit hook records them, bound to that launch,
/// and LiteRT admission compares them with the view.
fn carry_forward(
    previous: Policy,
    mut policy: Policy,
    stopped: impl FnOnce(&str) -> bool,
) -> Result<Policy, String> {
    if previous.blocked && !policy.blocked && !stopped(&previous.unit) {
        policy.blocked = true;
    }
    Ok(policy)
}

fn unit_stopped(unit: &str) -> bool {
    if !matches!(unit, "lightdm.service" | "display-manager.service") {
        return false;
    }
    let object = format!(
        "/org/freedesktop/systemd1/unit/{}",
        unit.replace('-', "_2d").replace('.', "_2e")
    );
    let bus = if Path::new("/usr/bin/busctl").exists() {
        "/usr/bin/busctl"
    } else {
        "/run/current-system/sw/bin/busctl"
    };
    let Ok(output) = irlume_common::process::output_until(
        Command::new(bus).args([
            "--system",
            "--json=short",
            "get-property",
            "org.freedesktop.systemd1",
            &object,
            "org.freedesktop.systemd1.Unit",
            "ActiveState",
        ]),
        Instant::now() + OBSERVATION_TIMEOUT,
    ) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&output.stdout) else {
        return false;
    };
    output.status.success()
        && value["type"] == "s"
        && matches!(value["data"].as_str(), Some("inactive" | "failed"))
}

fn observe_configuration(executable: &str, arguments: &[&str]) -> Result<Policy, String> {
    let pin = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(executable)
        .map_err(|e| e.to_string())?;
    trusted(&pin.metadata().map_err(|e| e.to_string())?, false)?;
    let output = irlume_common::process::output_until(
        Command::new(executable)
            .args(arguments)
            .arg("--show-config"),
        Instant::now() + OBSERVATION_TIMEOUT,
    )
    .map_err(|_| "LightDM configuration observation exceeded deadline")?;
    if !output.status.success() {
        return Err("LightDM refused configuration observation".into());
    }
    parse_configuration(
        std::str::from_utf8(&output.stderr).map_err(|_| "non-UTF8 LightDM configuration")?,
    )
}

fn parse_configuration(text: &str) -> Result<Policy, String> {
    // --show-config is a human format. GLib unescapes newlines in values;
    // they must not impersonate sections/keys (or an early Sources header).
    // Verify all reported inputs and refuse that ambiguous output domain.
    let (settings, sources) = text
        .rsplit_once("\nSources:\n")
        .ok_or("incomplete LightDM configuration observation")?;
    for (count, line) in sources.lines().filter(|line| !line.is_empty()).enumerate() {
        if count >= MAX_FILES {
            return Err("too many LightDM configuration sources".into());
        }
        let (id, path) = line
            .split_once(char::is_whitespace)
            .ok_or("invalid LightDM source record")?;
        let path = path.trim_start();
        if !id.bytes().all(|b| b.is_ascii_alphanumeric())
            || !path.starts_with('/')
            || path.contains('\r')
        {
            return Err("invalid LightDM source record".into());
        }
        let raw =
            read_regular(Path::new(path))?.ok_or("LightDM configuration source disappeared")?;
        if raw.contains("\\n") || raw.contains("\\r") || raw.contains(['\0', '\r']) {
            return Err("LightDM configuration has ambiguous escaped line breaks".into());
        }
    }
    let mut policy = Policy {
        version: 1,
        blocked: false,
        services: BTreeSet::new(),
        permit: "pam_permit.so".into(),
        unit: "lightdm.service".into(),
        session_module: String::new(),
    };
    let mut defaults = BTreeMap::from([
        ("pam-service", "lightdm"),
        ("pam-autologin-service", "lightdm-autologin"),
        ("pam-greeter-service", "lightdm-greeter"),
    ]);
    let mut section = "";
    for line in settings.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = &line[1..line.len() - 1];
            continue;
        }
        let (_, assignment) = line
            .split_once(char::is_whitespace)
            .ok_or("invalid LightDM configuration output")?;
        let (key, value) = assignment
            .trim_start()
            .split_once('=')
            .ok_or("invalid LightDM assignment")?;
        if matches!(section, "XDMCPServer" | "VNCServer") && key == "enabled" {
            // Invalid values cannot license a local-only view.
            policy.blocked |= !matches!(value, "false" | "0");
        }
        if section.starts_with("Seat:") && defaults.contains_key(key) {
            if !service_name(value) {
                return Err("unsupported LightDM PAM service name".into());
            }
            policy.services.insert(value.into());
            if section == "Seat:*" {
                defaults.insert(key, value);
            }
        }
    }
    policy
        .services
        .extend(defaults.values().map(|value| (*value).to_string()));
    Ok(policy)
}

struct Graph {
    /// PAM directories in priority order: `/etc/pam.d`, `/usr/lib/pam.d`,
    /// `/usr/etc/pam.d`.
    dirs: Vec<PathBuf>,
    trusted_uid: u32,
    text: BTreeMap<String, String>,
    source: BTreeMap<PathBuf, String>,
    active: BTreeSet<String>,
    paths: BTreeMap<String, PathBuf>,
}

impl Graph {
    fn new(etc_pam: &Path, vendor_pams: &[&Path], trusted_uid: u32) -> Self {
        let mut dirs = Vec::with_capacity(1 + vendor_pams.len());
        dirs.push(etc_pam.to_path_buf());
        dirs.extend(vendor_pams.iter().map(|dir| (*dir).to_path_buf()));
        Self {
            dirs,
            trusted_uid,
            text: BTreeMap::new(),
            source: BTreeMap::new(),
            active: BTreeSet::new(),
            paths: BTreeMap::new(),
        }
    }

    fn load(&mut self, name: &str) -> Result<(), String> {
        if !service_name(name) {
            return Err("unsupported PAM include target".into());
        }
        if self.active.contains(name) {
            return Err("cyclic PAM include graph".into());
        }
        if self.text.contains_key(name) {
            return Ok(());
        }
        if self.text.len() + self.active.len() >= MAX_FILES || self.active.len() >= 32 {
            return Err("PAM include graph exceeds limit".into());
        }
        let mut found = None;
        for dir in &self.dirs {
            let candidate = dir.join(name);
            if let Some(text) = read_regular_as(&candidate, self.trusted_uid)? {
                found = Some((candidate, text));
                break;
            }
        }
        let (path, text) = found.ok_or_else(|| format!("missing PAM service {name}"))?;
        if has_line_continuation(&text) || unreadable_line(&text).is_some() {
            return Err(format!("unsupported PAM grammar in {name}"));
        }
        self.active.insert(name.into());
        for line in text.lines() {
            if let Some(target) = include_target(line) {
                self.load(target)?;
            }
        }
        self.active.remove(name);
        self.paths.insert(name.into(), path.clone());
        self.source.insert(path, text.clone());
        self.text.insert(name.into(), text);
        Ok(())
    }

    fn verify(&self) -> Result<(), String> {
        for (path, text) in &self.source {
            if read_regular_as(path, self.trusted_uid)?.as_ref() != Some(text) {
                return Err("PAM source changed during preparation".into());
            }
            let Some(file_name) = path.file_name() else {
                continue;
            };
            for higher in &self.dirs {
                if path.parent() == Some(higher.as_path()) {
                    break;
                }
                match fs::symlink_metadata(higher.join(file_name)) {
                    Ok(_) => return Err("PAM precedence changed during preparation".into()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("verify PAM precedence: {e}")),
                }
            }
        }
        Ok(())
    }
}

pub(super) fn include_target(line: &str) -> Option<&str> {
    at_include_target(line).or_else(|| head(line).as_ref().and_then(stack_name))
}

fn render(text: &str, names: &BTreeMap<String, String>, permit: &str) -> Result<String, String> {
    let mut out = String::new();
    for line in text.split_inclusive('\n') {
        if let Some(target) = include_target(line) {
            let replacement = names.get(target).ok_or("unresolved PAM include")?;
            let at = target.as_ptr() as usize - line.as_ptr() as usize;
            out.push_str(&line[..at]);
            out.push_str(replacement);
            out.push_str(&line[at + target.len()..]);
        } else if directive_has_auth_module(line, "pam_fprintd.so")
            || irlume_auth_rule_beyond_reseal(line)
        {
            let rule = rule(line).ok_or("unreadable biometric PAM rule")?;
            if !control_ignores_module_ignore(rule.control) {
                return Err("biometric rule has a non-inert PAM_IGNORE action".into());
            }
            out.push_str(&format!(
                "auth [default=ignore] {permit} # irlume remote-seat inactive slot"
            ));
            if line.ends_with('\n') {
                out.push('\n');
            }
        } else {
            out.push_str(line);
        }
    }
    Ok(out)
}

fn write(path: &Path, text: &str, label: Option<&[u8]>) -> Result<(), String> {
    write_as(path, text, label, 0, 0)
}

fn write_as(
    path: &Path,
    text: &str,
    label: Option<&[u8]>,
    uid: u32,
    gid: u32,
) -> Result<(), String> {
    let old = read_regular_as(path, uid)?;
    if old.as_deref() == Some(text) {
        return Ok(());
    }
    files::write_private_checked_as(path, text, old.as_deref(), label, uid, gid)
        .map_err(String::from)
}

/// Whether `destination` is a managed root file published by `previous` for
/// service `name` that is now retired (not in the new policy's service set).
/// Unexpected files, symlinks, multiply-linked files, and tampered files whose
/// first line does not match `previous.session_module` return `Ok(false)`.
fn is_retired_managed_root(
    destination: &Path,
    name: &str,
    previous: Option<&Policy>,
    trusted_uid: u32,
) -> Result<bool, String> {
    let Some(prev) = previous else {
        return Ok(false);
    };
    if !prev.services.contains(name) {
        return Ok(false);
    }
    let meta = match fs::symlink_metadata(destination) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.to_string()),
    };
    if !meta.file_type().is_file()
        || meta.nlink() != 1
        || trusted_as(&meta, false, trusted_uid).is_err()
    {
        return Ok(false);
    }
    let Some(text) = read_regular_as(destination, trusted_uid)? else {
        return Ok(false);
    };
    let expected_first = format!(
        "session [success=ignore default=die] {}",
        prev.session_module
    );
    Ok(text.lines().next() == Some(expected_first.as_str()))
}

/// Atomically replace a retired managed root file with the host mirror symlink
/// so there is no window in which the service name is absent from the view.
fn replace_with_mirror_symlink(destination: &Path, target: &Path) -> Result<(), String> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let parent = destination.parent().unwrap_or_else(|| Path::new("."));
    let fname = destination
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("pam");
    let tmp = parent.join(format!(
        ".{fname}.irlume-mirror.{}.{seq}.tmp",
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);
    std::os::unix::fs::symlink(target, &tmp).map_err(|e| e.to_string())?;
    if let Err(e) = fs::rename(&tmp, destination) {
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(())
}

/// Atomically promote a live host-mirror symlink at `destination` (pointing to
/// `expected_target`) to a private regular root file holding `text`, without
/// ever unlinking `destination` beforehand.
fn promote_mirror_symlink(
    destination: &Path,
    expected_target: &Path,
    text: &str,
    label: Option<&[u8]>,
    uid: u32,
    gid: u32,
) -> Result<(), String> {
    use std::io::Write as _;
    let tmp = files::scratch_path(destination, "new");
    let mut ours: Option<(u64, u64)> = None;
    let result = (|| -> Result<(), String> {
        let mut file = files::create_scratch_mode(&tmp, 0o600)?;
        let meta = file
            .metadata()
            .map_err(|e| format!("stat {}: {e}", tmp.display()))?;
        ours = Some((meta.dev(), meta.ino()));
        file.write_all(text.as_bytes())
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        std::os::unix::fs::fchown(&file, Some(uid), Some(gid))
            .map_err(|e| format!("chown {}: {e}", tmp.display()))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
        if let Some(label) = label {
            // SAFETY: `file` is live, the xattr name is NUL-terminated, and
            // `label` has the exact length passed. Set before publication.
            if unsafe {
                libc::fsetxattr(
                    file.as_raw_fd(),
                    c"security.selinux".as_ptr(),
                    label.as_ptr().cast(),
                    label.len(),
                    0,
                )
            } != 0
            {
                return Err(format!(
                    "preserve PAM SELinux label: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        file.sync_all()
            .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
        drop(file);
        if fs::read_link(destination).ok().as_deref() != Some(expected_target) {
            return Err("unexpected entry in LightDM PAM view".into());
        }
        match files::renameat2_exchange(&tmp, destination) {
            Ok(()) => {
                if fs::read_link(&tmp).ok().as_deref() != Some(expected_target) {
                    let _ = files::renameat2_exchange(&tmp, destination);
                    return Err("unexpected entry in LightDM PAM view".into());
                }
                fs::remove_file(&tmp).map_err(|e| format!("rm {}: {e}", tmp.display()))?;
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {
                if fs::read_link(destination).ok().as_deref() != Some(expected_target) {
                    return Err("unexpected entry in LightDM PAM view".into());
                }
                fs::rename(&tmp, destination)
                    .map_err(|e| format!("rename into {}: {e}", destination.display()))?;
            }
            Err(e) => return Err(format!("rename into {}: {e}", destination.display())),
        }
        files::fsync_dir(destination.parent().unwrap_or_else(|| Path::new(".")))
    })();
    if result.is_err() {
        let still_ours = fs::symlink_metadata(&tmp).is_ok_and(|m| Some((m.dev(), m.ino())) == ours);
        if still_ours {
            let _ = fs::remove_file(&tmp);
        }
    }
    result
}

fn publish(policy: &Policy, previous: Option<&Policy>, allow_retire: bool) -> Result<(), String> {
    publish_in(
        Path::new(VIEW),
        Path::new("/etc/pam.d"),
        &[Path::new("/usr/lib/pam.d"), Path::new("/usr/etc/pam.d")],
        policy,
        previous,
        allow_retire,
        Path::new("/sys/fs/selinux/enforce").exists(),
        0,
        0,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "parameterized view root and owner for unprivileged unit testing"
)]
fn publish_in(
    view: &Path,
    etc_pam: &Path,
    vendor_pams: &[&Path],
    policy: &Policy,
    previous: Option<&Policy>,
    allow_retire: bool,
    selinux_enforcing: bool,
    trusted_uid: u32,
    trusted_gid: u32,
) -> Result<(), String> {
    // Fail closed before touching the view if the service set retired a
    // previously managed root while LightDM is not positively confirmed
    // stopped: converting a live managed root back into a host mirror symlink
    // would expose host PAM (including biometrics) to active remote seats.
    let has_retired = previous.is_some_and(|prev| {
        prev.services
            .iter()
            .any(|name| !policy.services.contains(name))
    });
    if has_retired && !allow_retire {
        return Err(
            "refusing to retire previously managed LightDM PAM service while LightDM is not stopped"
                .into(),
        );
    }
    directory_as(view, trusted_uid)?;
    let mut graph = Graph::new(etc_pam, vendor_pams, trusted_uid);
    for name in &policy.services {
        graph.load(name)?;
    }
    let first = policy.services.first().ok_or("no LightDM PAM service")?;
    let label = security_label_as(&graph.paths[first], trusted_uid)?;
    if label.is_none() && selinux_enforcing {
        return Err("cannot preserve PAM SELinux labeling".into());
    }
    let encoded = serde_json::to_vec(&(policy, &graph.text, &label)).map_err(|e| e.to_string())?;
    let generation = crate::logintx::sha256_hex(&encoded);
    let names: BTreeMap<_, _> = graph
        .text
        .keys()
        .enumerate()
        .map(|(index, name)| (name.clone(), format!("{PREFIX}{generation}-{index}")))
        .collect();
    let prepared: BTreeMap<_, _> = if policy.blocked {
        graph
            .text
            .iter()
            .map(|(name, text)| Ok((name.clone(), render(text, &names, &policy.permit)?)))
            .collect::<Result<_, String>>()?
    } else {
        graph.text.clone()
    };
    // Old generation files remain until reboot: libpam may still be loading
    // one. Bound the retained cache rather than deleting a live include target.
    let used = fs::read_dir(view)
        .map_err(|e| e.to_string())?
        .take(8193)
        .try_fold((0usize, 0u64), |(count, bytes), entry| {
            let meta = fs::symlink_metadata(entry.map_err(|e| e.to_string())?.path())
                .map_err(|e| e.to_string())?;
            Ok::<_, String>((count + 1, bytes.saturating_add(meta.len())))
        })?;
    if used.0 > 8192 || used.1 + encoded.len() as u64 > MAX_VIEW {
        return Err("LightDM PAM view cache is full; reboot required".into());
    }
    graph.verify()?;
    if policy.blocked {
        for (name, text) in &prepared {
            write_as(
                &view.join(&names[name]),
                text,
                label.as_deref(),
                trusted_uid,
                trusted_gid,
            )?;
        }
    }
    // Mirror ordinary names through a host-directory bind, not frozen copies.
    // This also preserves local fingerprint use in desktop descendants that
    // inherit LightDM's mount namespace.
    let mut count = 0;
    for entry in fs::read_dir(etc_pam).map_err(|e| e.to_string())? {
        count += 1;
        if count > 1024 {
            return Err("too many PAM service entries".into());
        }
        let name = entry.map_err(|e| e.to_string())?.file_name();
        let Some(name) = name.to_str() else {
            return Err("non-UTF8 PAM service name".into());
        };
        if !service_name(name) || policy.services.contains(name) {
            continue;
        }
        let destination = view.join(name);
        let target = Path::new(SOURCE).join(name);
        match fs::read_link(&destination) {
            Ok(existing) if existing == target => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::os::unix::fs::symlink(target, destination).map_err(|e| e.to_string())?;
            }
            _ if allow_retire
                && is_retired_managed_root(&destination, name, previous, trusted_uid)? =>
            {
                // Reconcile a service root owned by the previous policy now
                // that LightDM is confirmed stopped and switched PAM services.
                replace_with_mirror_symlink(&destination, &target)?;
            }
            _ => return Err("unexpected entry in LightDM PAM view".into()),
        }
    }
    // If a retired managed service was also removed from the host `/etc/pam.d`,
    // remove its stale root file so it cannot shadow a vendor file or linger.
    if allow_retire {
        if let Some(prev) = previous {
            for retired in prev
                .services
                .iter()
                .filter(|name| !policy.services.contains(*name))
            {
                let destination = view.join(retired);
                if is_retired_managed_root(&destination, retired, Some(prev), trusted_uid)? {
                    fs::remove_file(&destination).map_err(|e| e.to_string())?;
                }
            }
        }
    }
    graph.verify()?;
    for name in &policy.services {
        // First in the session phase, so no original jump changes its landing
        // and no earlier session success can skip restoration of the host view.
        let root = format!(
            "session [success=ignore default=die] {}\n{}",
            policy.session_module, prepared[name]
        );
        let destination = view.join(name);
        // When a newly selected LightDM PAM service was previously mirrored as
        // an ordinary host symlink, atomically replace ONLY that exact mirror
        // symlink with a staged sibling file so the name is never absent from
        // the view. Any unexpected symlink is left for `write_as` to refuse.
        let expected_mirror = Path::new(SOURCE).join(name);
        if fs::read_link(&destination).ok().as_deref() == Some(expected_mirror.as_path()) {
            promote_mirror_symlink(
                &destination,
                &expected_mirror,
                &root,
                label.as_deref(),
                trusted_uid,
                trusted_gid,
            )?;
        } else {
            write_as(
                &destination,
                &root,
                label.as_deref(),
                trusted_uid,
                trusted_gid,
            )?;
        }
    }
    Ok(())
}

fn find_session_module_in(root: &Path, dirs: &[&str]) -> Option<PathBuf> {
    dirs.iter()
        .map(|dir| root.join(dir).join("pam_irlume_view.so"))
        .find(|path| path.is_file())
}

fn retain_session_module(requested: Option<&str>) -> Result<String, String> {
    const MAX_MODULE: u64 = 16 * 1024 * 1024;
    let discovered;
    let path = match requested {
        Some(path) => path,
        None => {
            discovered = find_session_module_in(Path::new("/"), super::arch_pam_security_dirs())
                .ok_or("the matching pam_irlume_view.so session module is not installed")?;
            discovered.to_str().ok_or("invalid session module path")?
        }
    };
    if !path.starts_with('/')
        || path.bytes().any(|b| b.is_ascii_whitespace())
        || !path.ends_with("/pam_irlume_view.so")
    {
        return Err("invalid session module path".into());
    }
    let file = open_regular(Path::new(path))?.ok_or("missing session module")?;
    if file.metadata().map_err(|e| e.to_string())?.len() > MAX_MODULE {
        return Err("session module exceeds size limit".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_MODULE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_MODULE {
        return Err("session module exceeds size limit".into());
    }
    let hash = crate::logintx::sha256_hex(&bytes);
    let target = Path::new(RUN).join(format!("session-{hash}.so"));
    if let Some(existing) = open_regular(&target)? {
        let mut old = Vec::new();
        existing
            .take(MAX_MODULE + 1)
            .read_to_end(&mut old)
            .map_err(|e| e.to_string())?;
        if old != bytes {
            return Err("retained session module was modified".into());
        }
    } else {
        let used = fs::read_dir(RUN)
            .map_err(|e| e.to_string())?
            .take(257)
            .try_fold((0usize, 0u64), |(count, size), entry| {
                let entry = entry.map_err(|e| e.to_string())?;
                let meta = fs::symlink_metadata(entry.path()).map_err(|e| e.to_string())?;
                Ok::<_, String>((count + 1, size.saturating_add(meta.len())))
            })?;
        if used.0 > 256 || used.1 + bytes.len() as u64 > 64 * 1024 * 1024 {
            return Err("retained session module cache is full; reboot required".into());
        }
        let label = security_label(Path::new(path))?;
        files::write_private_bytes_checked(&target, &bytes, None, label.as_deref())
            .map_err(String::from)?;
    }
    Ok(target.to_string_lossy().into_owned())
}

/// Where the generator mirrors a host service in the view: a symlink to
/// this directory, which LightDM's namespace binds to the host's
/// `/etc/pam.d` (`50-irlume-pam.conf`).
const SOURCE_LINK_DIR: &str = "/run/irlume-lightdm-source/etc";

/// Walk the private PAM view LightDM runs, from the host side, under
/// `root` (`/` in production), as admission requires it whole.
///
/// Every service the generator's `policy.json` lists has a root file in the
/// view whose first line is the detach module's session line; every stack
/// it names through `include`, `@include` or `substack`, at any depth, is
/// followed as libpam follows it inside LightDM's namespace: a regular file
/// in the view (a generation copy, or another root file), a view symlink
/// exactly to `/run/irlume-lightdm-source/etc/<same name>` (the host's
/// `/etc/pam.d/<name>`, or, when that file is not there, the host's
/// `/usr/lib/pam.d/<name>` and then `/usr/etc/pam.d/<name>`), or, for a name
/// not in the view, the host's `/usr/lib/pam.d/<name>` and then
/// `/usr/etc/pam.d/<name>`. Every file is read through `read`, which
/// production makes `trusted_open`. The retained session module must be
/// the policy's, lie directly in `/run/irlume-lightdm`, be named for the
/// SHA-256 of its bytes, and hold the bytes of the packaged module at
/// `packaged`, which must match its package record.
///
/// Returns the services whose roots it verified and whether the policy
/// blocks remote seats, which LiteRT admission compares with what the
/// running launch recorded it loaded.
///
/// # Errors
/// The file that failed and why: `NotFound` for a file that is not there,
/// the reader's error for one that cannot be read or trusted, and
/// `InvalidData` for one of another shape, a symlink to another target, or
/// a record that does not match. A record lookup that failed is reported
/// on the packaged module, with the lookup's kind, marked by
/// [`record_error`](crate::backend_systemd::pam::record_error).
pub(crate) fn host_view_walk(
    root: &Path,
    read: crate::backend_systemd::pam::FileRead<'_>,
    record: crate::backend_systemd::pam::ShippedRecord<'_>,
    packaged: &Path,
) -> Result<crate::backend_systemd::loaded_services::CoveredView, (PathBuf, std::io::Error)> {
    let at = |absolute: &str| root.join(absolute.trim_start_matches('/'));
    let invalid = |path: &Path, detail: String| {
        (
            path.to_owned(),
            std::io::Error::new(std::io::ErrorKind::InvalidData, detail),
        )
    };
    let read_at = |path: &Path| read(path).map_err(|error| (path.to_owned(), error));
    let policy_path = at(&format!("{RUN}/policy.json"));
    let policy: Policy = serde_json::from_slice(&read_at(&policy_path)?)
        .map_err(|_| invalid(&policy_path, "not the generator's policy".to_owned()))?;
    if policy.version != 1
        || policy.services.is_empty()
        || policy.services.len() > 16
        || policy.services.iter().any(|name| !service_name(name))
    {
        return Err(invalid(
            &policy_path,
            "not the generator's policy".to_owned(),
        ));
    }
    // Every LightDM row admits `lightdm.service`, the unit the packaged
    // preparation names; a policy for another unit describes another launch.
    if policy.unit != LIGHTDM_UNIT {
        return Err(invalid(
            &policy_path,
            format!(
                "the policy was prepared for {:?}, not {LIGHTDM_UNIT}",
                policy.unit
            ),
        ));
    }
    let module_ok = policy
        .session_module
        .strip_prefix(&format!("{RUN}/session-"))
        .and_then(|rest| rest.strip_suffix(".so"))
        .is_some_and(|hash| {
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    if !module_ok {
        return Err(invalid(
            &policy_path,
            "the session module is not a retained copy in /run/irlume-lightdm".to_owned(),
        ));
    }
    let view = at(VIEW);
    let session_line = format!(
        "session [success=ignore default=die] {}",
        policy.session_module
    );
    let mut walk = ViewWalk {
        root,
        view: &view,
        read,
        visited: BTreeSet::new(),
        heights: BTreeMap::new(),
        active: Vec::new(),
    };
    for name in &policy.services {
        let path = view.join(name);
        let text = walk.text(&path)?;
        let first = text.lines().next().unwrap_or("");
        if first != session_line {
            return Err(invalid(
                &path,
                "its first line is not the retained session module's".to_owned(),
            ));
        }
        walk.visited.insert(name.clone());
        walk.active.push(name.clone());
        let height = 1 + walk.follow(&path, &text)?;
        walk.active.pop();
        walk.heights.insert(name.clone(), height);
    }
    // The retained detach module and the packaged module it was copied from.
    let module_path = at(&policy.session_module);
    let module = read_at(&module_path)?;
    let named = policy
        .session_module
        .trim_start_matches(&format!("{RUN}/session-"))
        .trim_end_matches(".so");
    if crate::logintx::sha256_hex(&module) != named {
        return Err(invalid(
            &module_path,
            "the retained module's bytes are not the ones its name records".to_owned(),
        ));
    }
    let packaged_path = root.join(packaged.strip_prefix("/").unwrap_or(packaged));
    let shipped = read_at(&packaged_path)?;
    if shipped != module {
        return Err(invalid(
            &module_path,
            format!(
                "the retained module is not the packaged {}",
                packaged.display()
            ),
        ));
    }
    match record(packaged) {
        Ok(Some(record)) if record.matches(&shipped) => {
            Ok(crate::backend_systemd::loaded_services::CoveredView {
                services: policy.services,
                blocked: policy.blocked,
            })
        }
        Ok(Some(_)) => Err(invalid(
            &packaged_path,
            "package record: the packaged module's bytes are not the ones its package shipped"
                .to_owned(),
        )),
        Ok(None) => Err(invalid(
            &packaged_path,
            "package record: no package owns the packaged module".to_owned(),
        )),
        Err(error) => Err((
            packaged_path,
            crate::backend_systemd::pam::record_error(&error),
        )),
    }
}

/// The state of one [`host_view_walk`].
struct ViewWalk<'a> {
    root: &'a Path,
    view: &'a Path,
    read: crate::backend_systemd::pam::FileRead<'a>,
    visited: BTreeSet<String>,
    /// The height of each stack followed to the end: 1 for one that
    /// includes nothing. A stack reached again is held to [`MAX_DEPTH`]
    /// through it.
    heights: BTreeMap<String, usize>,
    active: Vec<String>,
}

/// Deepest include chain the view walk follows, the root service counted.
const MAX_DEPTH: usize = 32;

/// Where [`ViewWalk::resolve`] finds a stack.
enum Found {
    /// A regular file inside the view itself.
    File(PathBuf),
    /// Host lookup in libpam precedence order: optional `/etc/pam.d` (for a
    /// mirror symlink), then `/usr/lib/pam.d`, then openSUSE hermetic
    /// `/usr/etc/pam.d`. When every candidate is `NotFound`, the primary
    /// `vendor` absence is reported.
    Search {
        host: Option<PathBuf>,
        vendor: PathBuf,
        hermetic_vendor: PathBuf,
    },
}

impl ViewWalk<'_> {
    fn text(&self, path: &Path) -> Result<String, (PathBuf, std::io::Error)> {
        let bytes = (self.read)(path).map_err(|error| (path.to_owned(), error))?;
        String::from_utf8(bytes).map_err(|_| {
            (
                path.to_owned(),
                std::io::Error::new(std::io::ErrorKind::InvalidData, "not text"),
            )
        })
    }

    /// Follow each stack the file at `from`, holding `text`, names. Returns
    /// the greatest height of a stack it names, 0 when it names none.
    fn follow(&mut self, from: &Path, text: &str) -> Result<usize, (PathBuf, std::io::Error)> {
        let invalid = |path: &Path, detail: &str| {
            (
                path.to_owned(),
                std::io::Error::new(std::io::ErrorKind::InvalidData, detail.to_owned()),
            )
        };
        if has_line_continuation(text) || unreadable_line(text).is_some() {
            return Err(invalid(from, "a line irlume does not read as libpam does"));
        }
        let mut tallest = 0;
        for line in text.lines() {
            let Some(name) = include_target(line) else {
                continue;
            };
            if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                return Err(invalid(
                    from,
                    "an include names no stack in the PAM directories",
                ));
            }
            if self.active.iter().any(|open| open == name) {
                return Err(invalid(from, "a stack includes itself"));
            }
            if !self.visited.insert(name.to_owned()) {
                // Followed already: every stack below it must still fit
                // under this deeper path. One with no height is refused.
                let height = self.heights.get(name).copied();
                if height.is_none_or(|height| self.active.len() + height > MAX_DEPTH) {
                    return Err(invalid(from, "more stacks than irlume follows"));
                }
                tallest = tallest.max(height.unwrap_or(0));
                continue;
            }
            if self.active.len() >= MAX_DEPTH || self.visited.len() > MAX_FILES {
                return Err(invalid(from, "more stacks than irlume follows"));
            }
            let (path, nested) = match self.resolve(name)? {
                Found::File(path) => {
                    let nested = self.text(&path)?;
                    (path, nested)
                }
                Found::Search {
                    host,
                    vendor,
                    hermetic_vendor,
                } => {
                    let mut found = None;
                    if let Some(host) = host {
                        match self.text(&host) {
                            Ok(nested) => found = Some((host, nested)),
                            Err((_, error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                            Err(error) => return Err(error),
                        }
                    }
                    if let Some(pair) = found {
                        pair
                    } else {
                        match self.text(&vendor) {
                            Ok(nested) => (vendor, nested),
                            Err(vendor_err)
                                if vendor_err.1.kind() == std::io::ErrorKind::NotFound =>
                            {
                                match self.text(&hermetic_vendor) {
                                    Ok(nested) => (hermetic_vendor, nested),
                                    Err((_, error))
                                        if error.kind() == std::io::ErrorKind::NotFound =>
                                    {
                                        return Err(vendor_err);
                                    }
                                    Err(error) => return Err(error),
                                }
                            }
                            Err(error) => return Err(error),
                        }
                    }
                }
            };
            self.active.push(name.to_owned());
            let height = 1 + self.follow(&path, &nested)?;
            self.active.pop();
            self.heights.insert(name.to_owned(), height);
            tallest = tallest.max(height);
        }
        Ok(tallest)
    }

    /// The file libpam inside LightDM's namespace reads for `name`, as the
    /// host sees it.
    ///
    /// The entry's own metadata, read here without the walk's reader, only
    /// chooses which path is read; it grants no trust. Every byte the walk
    /// checks is read through `read` (`trusted_open` in production), which
    /// refuses a symlink, an untrusted directory and a file others can
    /// write: a regular view file is read at its own path, a view symlink
    /// whose target is exactly the host's mirrored service has the host's
    /// file read instead, and an absent name the vendor file. The view's
    /// root files were already read through `read` from this directory, so
    /// it is one only root can change between the two reads. The reader
    /// returns bytes, not metadata, so it cannot answer this question
    /// itself.
    ///
    /// LightDM's unit binds the view over `/etc/pam.d` and the host's
    /// `/etc/pam.d` at `/run/irlume-lightdm-source/etc`; it leaves
    /// `/usr/lib/pam.d` and `/usr/etc/pam.d` the host's (`50-irlume-pam.conf`).
    /// A mirror whose host file is gone (its service moved to a vendor
    /// directory since the view was published) therefore leads libpam to the
    /// host's vendor file in `/usr/lib/pam.d` or `/usr/etc/pam.d`, and only
    /// that exact mirror is read so ([`Found::Search`]).
    fn resolve(&self, name: &str) -> Result<Found, (PathBuf, std::io::Error)> {
        let entry = self.view.join(name);
        match fs::symlink_metadata(&entry) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = fs::read_link(&entry).map_err(|error| (entry.clone(), error))?;
                if target != Path::new(SOURCE_LINK_DIR).join(name) {
                    return Err((
                        entry,
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "a view symlink to another target than the host's own service",
                        ),
                    ));
                }
                Ok(Found::Search {
                    host: Some(self.root.join("etc/pam.d").join(name)),
                    vendor: self.root.join("usr/lib/pam.d").join(name),
                    hermetic_vendor: self.root.join("usr/etc/pam.d").join(name),
                })
            }
            Ok(_) => Ok(Found::File(entry)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Found::Search {
                host: None,
                vendor: self.root.join("usr/lib/pam.d").join(name),
                hermetic_vendor: self.root.join("usr/etc/pam.d").join(name),
            }),
            Err(error) => Err((entry, error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use irlume_common::backend::Shipped;
    use std::io;

    const MODULE: &str = "/usr/lib/security/pam_irlume_view.so";

    fn policy(unit: &str, services: &[&str], blocked: bool) -> Policy {
        Policy {
            version: 1,
            blocked,
            services: services.iter().map(|name| (*name).to_owned()).collect(),
            permit: "pam_permit.so".into(),
            unit: unit.into(),
            session_module: format!("{RUN}/session-{}.so", "a".repeat(64)),
        }
    }

    /// Walk a view under a scratch root that holds only `policy.json`.
    fn walk(written: &Policy) -> (PathBuf, PathBuf, io::Error) {
        let (root, guard) = crate::testenv::scratch("lightdm-view-unit");
        let run = root.join(RUN.trim_start_matches('/'));
        std::fs::create_dir_all(run.join("pam.d")).unwrap();
        std::fs::write(
            run.join("policy.json"),
            serde_json::to_string(written).unwrap(),
        )
        .unwrap();
        let read = |path: &Path| std::fs::read(path);
        let record = |_: &Path| -> io::Result<Option<Shipped>> {
            panic!("the walk never reaches the package record here")
        };
        let (file, error) = host_view_walk(&root, &read, &record, Path::new(MODULE)).unwrap_err();
        drop(guard);
        (run, file, error)
    }

    /// The policy is LightDM's only for the unit admission admits: every
    /// LightDM row is `lightdm.service`, which the packaged preparation
    /// unit names. A policy prepared for another unit, or for none,
    /// describes some other launch.
    #[test]
    fn the_view_walk_binds_the_policy_to_the_admitted_lightdm_unit() {
        for unit in ["display-manager.service", "sddm.service", ""] {
            let (run, file, error) = walk(&policy(unit, &["lightdm"], false));
            assert_eq!(
                (file, error.kind()),
                (run.join("policy.json"), io::ErrorKind::InvalidData),
                "{unit:?}"
            );
        }
        // The admitted unit passes the policy and the walk reads its first
        // root file, absent here.
        let (run, file, error) = walk(&policy("lightdm.service", &["lightdm"], false));
        assert_eq!(
            (file, error.kind()),
            (run.join("pam.d/lightdm"), io::ErrorKind::NotFound)
        );
    }

    /// While the unit a view was prepared for is not positively stopped, a
    /// blocked view stays blocked; everything else is the new observation's.
    /// Which services the running launch loaded is proved by its own record,
    /// not carried forward here, so a restart that changed them is not held
    /// to a stale list.
    #[test]
    fn a_running_lightdm_keeps_only_a_blocked_view_blocked() {
        let observed = policy("lightdm.service", &["custom-login"], false);
        let mut asked = Vec::new();
        let kept = carry_forward(
            policy("lightdm.service", &["lightdm", "lightdm-greeter"], true),
            policy("lightdm.service", &["custom-login"], false),
            |unit| {
                asked.push(unit.to_owned());
                false
            },
        )
        .unwrap();
        assert_eq!(asked, ["lightdm.service"]);
        assert!(kept.blocked);
        assert_eq!(kept.services, observed.services);
    }

    /// Only a positively stopped unit lets a new observation replace the
    /// previous one outright, which is how the preparation that runs before
    /// every LightDM start records exactly the configuration it starts with.
    #[test]
    fn a_stopped_lightdm_takes_the_new_observation_whole() {
        let observed = policy("display-manager.service", &["custom-login"], false);
        let taken = carry_forward(
            policy("lightdm.service", &["lightdm", "lightdm-greeter"], true),
            policy("display-manager.service", &["custom-login"], false),
            |_| true,
        )
        .unwrap();
        assert_eq!(taken.services, observed.services);
        assert_eq!(taken.unit, observed.unit);
        assert!(!taken.blocked);
    }

    #[test]
    fn successive_publications_reconcile_changed_service_names_and_keep_guards() {
        let (root, _guard) = crate::testenv::scratch("lightdm-service-change");
        let view = root.join("view");
        let etc_pam = root.join("etc-pam");
        let vendor_pam = root.join("vendor-pam");
        fs::create_dir_all(&etc_pam).unwrap();
        fs::create_dir_all(&vendor_pam).unwrap();

        // SAFETY: geteuid/getegid have no preconditions.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };

        for (name, body) in [
            ("common-auth", "auth required pam_unix.so\n"),
            (
                "lightdm",
                "auth sufficient pam_fprintd.so\n@include common-auth\n",
            ),
            ("lightdm-greeter", "auth required pam_permit.so\n"),
            ("custom-login", "@include common-auth\n"),
            ("sudo", "auth required pam_unix.so\n"),
        ] {
            let p = etc_pam.join(name);
            fs::write(&p, body).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        }
        // Retired service that will later disappear from /etc/pam.d.
        let old_absent = etc_pam.join("legacy-lightdm");
        fs::write(&old_absent, "auth required pam_unix.so\n").unwrap();
        fs::set_permissions(&old_absent, fs::Permissions::from_mode(0o644)).unwrap();

        let first = policy(
            "lightdm.service",
            &["lightdm", "lightdm-greeter", "legacy-lightdm"],
            true,
        );
        publish_in(
            &view,
            &etc_pam,
            &[vendor_pam.as_path()],
            &first,
            None,
            false,
            false,
            uid,
            gid,
        )
        .expect("first publish");

        assert!(fs::symlink_metadata(view.join("lightdm"))
            .unwrap()
            .file_type()
            .is_file());
        let first_lightdm_body = fs::read_to_string(view.join("lightdm")).unwrap();
        assert_eq!(
            fs::read_link(view.join("custom-login")).unwrap(),
            Path::new(SOURCE).join("custom-login")
        );
        let gen_files_before: Vec<_> = fs::read_dir(&view)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(PREFIX))
            .map(|e| e.file_name())
            .collect();
        assert!(
            !gen_files_before.is_empty(),
            "blocked first publish writes generation copies"
        );

        // Remove legacy-lightdm from host /etc/pam.d and switch service set to custom-login.
        fs::remove_file(&old_absent).unwrap();
        let second = policy(
            "lightdm.service",
            &["custom-login", "lightdm-greeter"],
            true,
        );

        // When LightDM is NOT confirmed stopped (`allow_retire = false`),
        // retiring `lightdm` / `legacy-lightdm` must fail closed without
        // touching the live managed roots or promoting `custom-login`.
        let live_err = publish_in(
            &view,
            &etc_pam,
            &[vendor_pam.as_path()],
            &second,
            Some(&first),
            false,
            false,
            uid,
            gid,
        )
        .expect_err("retiring managed roots while LightDM is not stopped must fail closed");
        assert!(live_err.contains("not stopped"), "{live_err}");
        assert!(
            fs::symlink_metadata(view.join("lightdm"))
                .unwrap()
                .file_type()
                .is_file(),
            "live managed root must stay a protected file"
        );
        assert_eq!(
            fs::read_to_string(view.join("lightdm")).unwrap(),
            first_lightdm_body
        );
        assert!(
            fs::symlink_metadata(view.join("legacy-lightdm"))
                .unwrap()
                .file_type()
                .is_file(),
            "retired root must stay untouched while running"
        );
        assert_eq!(
            fs::read_link(view.join("custom-login")).unwrap(),
            Path::new(SOURCE).join("custom-login"),
            "view must not partially update on refused retirement"
        );

        // Once LightDM IS confirmed stopped (`allow_retire = true`), retirement succeeds.
        publish_in(
            &view,
            &etc_pam,
            &[vendor_pam.as_path()],
            &second,
            Some(&first),
            true,
            false,
            uid,
            gid,
        )
        .expect("second publish with changed service names must succeed once stopped");

        // Former managed root `lightdm` is now mirrored to the host source bind.
        assert_eq!(
            fs::read_link(view.join("lightdm")).unwrap(),
            Path::new(SOURCE).join("lightdm")
        );
        // Former managed root `legacy-lightdm` absent from /etc/pam.d was cleaned up.
        assert!(!view.join("legacy-lightdm").exists());
        // Newly selected service `custom-login` is now a regular managed root file.
        let custom_meta = fs::symlink_metadata(view.join("custom-login")).unwrap();
        assert!(custom_meta.file_type().is_file());
        let custom_text = fs::read_to_string(view.join("custom-login")).unwrap();
        assert!(
            custom_text.starts_with(&format!(
                "session [success=ignore default=die] {}\n",
                second.session_module
            )),
            "{custom_text}"
        );
        // Prior generation copies remain intact for any live libpam load.
        for gen_name in &gen_files_before {
            assert!(
                view.join(gen_name).is_file(),
                "retained generation copy {gen_name:?} must stay",
            );
        }

        // Guard 1: an unexpected regular file at an ordinary service name is still refused.
        fs::remove_file(view.join("sudo")).unwrap();
        fs::write(view.join("sudo"), "rogue file\n").unwrap();
        fs::set_permissions(view.join("sudo"), fs::Permissions::from_mode(0o600)).unwrap();
        let err = publish_in(
            &view,
            &etc_pam,
            &[vendor_pam.as_path()],
            &second,
            Some(&second),
            false,
            false,
            uid,
            gid,
        )
        .expect_err("unexpected regular file must still be refused");
        assert!(err.contains("unexpected entry"), "{err}");

        // Restore sudo mirror and test Guard 2: unexpected symlink at a newly promoted root.
        fs::remove_file(view.join("sudo")).unwrap();
        std::os::unix::fs::symlink(root.join("outside"), view.join("lightdm-other")).unwrap();
        fs::write(etc_pam.join("lightdm-other"), "auth required pam_unix.so\n").unwrap();
        fs::set_permissions(
            etc_pam.join("lightdm-other"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let third = policy("lightdm.service", &["lightdm-other"], false);
        assert!(
            publish_in(
                &view,
                &etc_pam,
                &[vendor_pam.as_path()],
                &third,
                Some(&second),
                true,
                false,
                uid,
                gid,
            )
            .is_err(),
            "symlink pointing outside host mirror source must be refused"
        );
    }

    #[test]
    fn prepare_policy_queries_stopped_once_for_retirement_or_relaxation() {
        let prev = policy("lightdm.service", &["lightdm", "lightdm-greeter"], true);

        // Same services and still blocked: no stopped query needed, allow_retire false.
        let mut calls = 0usize;
        let (_, next, allow_retire) = prepare_policy(
            Some(prev.clone()),
            policy("lightdm.service", &["lightdm", "lightdm-greeter"], true),
            |_| {
                calls += 1;
                true
            },
        )
        .unwrap();
        assert_eq!(calls, 0);
        assert!(next.blocked);
        assert!(!allow_retire);

        // Service retired while unit is NOT stopped: queried once, allow_retire false, blocked kept.
        let mut calls = 0usize;
        let (_, next, allow_retire) = prepare_policy(
            Some(prev.clone()),
            policy("lightdm.service", &["custom-login"], false),
            |unit| {
                assert_eq!(unit, "lightdm.service");
                calls += 1;
                false
            },
        )
        .unwrap();
        assert_eq!(calls, 1);
        assert!(next.blocked, "blocked must be carried forward when running");
        assert!(!allow_retire, "retirement must be denied when running");

        // Service retired while unit IS stopped: queried once, allow_retire true, blocked relaxed.
        let mut calls = 0usize;
        let (_, next, allow_retire) = prepare_policy(
            Some(prev),
            policy("lightdm.service", &["custom-login"], false),
            |unit| {
                assert_eq!(unit, "lightdm.service");
                calls += 1;
                true
            },
        )
        .unwrap();
        assert_eq!(calls, 1);
        assert!(!next.blocked);
        assert!(allow_retire);
    }

    #[test]
    fn valid_lightdm_executables_accept_nix_sbin_and_reject_traversal() {
        for accepted in [
            "/usr/bin/lightdm",
            "/usr/sbin/lightdm",
            "/nix/store/0123456789abcdef-lightdm-1.32.0/bin/lightdm",
            "/nix/store/0123456789abcdef-lightdm-1.32.0/sbin/lightdm",
        ] {
            assert!(is_valid_lightdm_executable(accepted), "{accepted}");
        }
        for rejected in [
            "/usr/local/sbin/lightdm",
            "/tmp/lightdm",
            "/nix/store/bin/lightdm",
            "/nix/store/sbin/lightdm",
            "/nix/store//bin/lightdm",
            "/nix/store/../bin/lightdm",
            "/nix/store/a/b/sbin/lightdm",
            "/nix/store/abc/../tmp/sbin/lightdm",
            "/nix/store/abc/libexec/lightdm",
        ] {
            assert!(!is_valid_lightdm_executable(rejected), "{rejected}");
        }
    }

    #[test]
    fn session_module_discovery_supports_native_and_multiarch_security_dirs() {
        let (root, _guard) = crate::testenv::scratch("lightdm-session-multiarch");
        assert_eq!(
            find_session_module_in(&root, super::super::arch_pam_security_dirs()),
            None
        );

        // ARM64 Debian/Ubuntu layout resolves without any x86_64 path present.
        let arm64_dirs = [
            "usr/lib/aarch64-linux-gnu/security",
            "lib/aarch64-linux-gnu/security",
            "usr/lib64/security",
            "usr/lib/security",
        ];
        let arm64_mod = root.join("usr/lib/aarch64-linux-gnu/security/pam_irlume_view.so");
        fs::create_dir_all(arm64_mod.parent().unwrap()).unwrap();
        fs::write(&arm64_mod, b"arm64 module").unwrap();
        assert_eq!(
            find_session_module_in(&root, &arm64_dirs),
            Some(arm64_mod.clone())
        );

        // Native architecture directory list finds the first matching directory.
        let native_dir = super::super::arch_pam_security_dirs()[0];
        let native_mod = root.join(native_dir).join("pam_irlume_view.so");
        fs::create_dir_all(native_mod.parent().unwrap()).unwrap();
        fs::write(&native_mod, b"native module").unwrap();
        assert_eq!(
            find_session_module_in(&root, super::super::arch_pam_security_dirs()),
            Some(native_mod)
        );
    }

    #[test]
    fn hermetic_usr_etc_pam_vendor_stacks_publish_and_walk_in_priority_order() {
        let (root, _guard) = crate::testenv::scratch("lightdm-usr-etc");
        let view = root.join("view");
        let etc_pam = root.join("etc/pam.d");
        let usr_lib_pam = root.join("usr/lib/pam.d");
        let usr_etc_pam = root.join("usr/etc/pam.d");
        for dir in [&etc_pam, &usr_lib_pam, &usr_etc_pam] {
            fs::create_dir_all(dir).unwrap();
        }
        // SAFETY: geteuid/getegid have no preconditions.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };

        let write_0644 = |path: PathBuf, body: &[u8]| {
            fs::write(&path, body).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        };
        // Vendor-only stack living solely in openSUSE hermetic `/usr/etc/pam.d`.
        write_0644(
            usr_etc_pam.join("lightdm"),
            b"auth sufficient pam_fprintd.so\nauth include common-auth\n",
        );
        write_0644(
            usr_etc_pam.join("common-auth"),
            b"auth required pam_unix.so\n",
        );
        let pol = policy("lightdm.service", &["lightdm"], true);
        publish_in(
            &view,
            &etc_pam,
            &[usr_lib_pam.as_path(), usr_etc_pam.as_path()],
            &pol,
            None,
            false,
            false,
            uid,
            gid,
        )
        .expect("hermetic /usr/etc/pam.d vendor stack must publish");
        let published_root = fs::read_to_string(view.join("lightdm")).unwrap();
        assert!(
            !published_root.contains("pam_fprintd.so"),
            "blocked view strips biometric rules from /usr/etc/pam.d: {published_root}"
        );

        // Precedence: `/usr/lib/pam.d` outranks `/usr/etc/pam.d`, and
        // `Graph::verify()` detects when a higher-priority file appears.
        let mut graph = Graph::new(
            &etc_pam,
            &[usr_lib_pam.as_path(), usr_etc_pam.as_path()],
            uid,
        );
        graph.load("lightdm").unwrap();
        assert_eq!(graph.paths["lightdm"], usr_etc_pam.join("lightdm"));
        assert_eq!(graph.paths["common-auth"], usr_etc_pam.join("common-auth"));
        write_0644(
            usr_lib_pam.join("common-auth"),
            b"auth required pam_unix.so\n",
        );
        assert!(
            graph.verify().is_err(),
            "appearance of /usr/lib/pam.d/<name> must trip precedence verification"
        );

        // `host_view_walk` resolves `/usr/etc/pam.d` both when absent from the
        // view and when a mirror symlink's `/etc/pam.d` target is gone.
        let walk_root = root.join("walk-root");
        let run = walk_root.join(RUN.trim_start_matches('/'));
        let walk_view = run.join("pam.d");
        fs::create_dir_all(&walk_view).unwrap();
        fs::create_dir_all(walk_root.join("usr/etc/pam.d")).unwrap();
        fs::create_dir_all(walk_root.join("usr/lib/security")).unwrap();

        let module_bytes = b"\x7fELF test view module";
        let hash = crate::logintx::sha256_hex(module_bytes);
        let retained_rel = format!("{RUN}/session-{hash}.so");
        write_0644(
            walk_root.join(retained_rel.trim_start_matches('/')),
            module_bytes,
        );
        write_0644(walk_root.join(MODULE.trim_start_matches('/')), module_bytes);
        let walk_pol = Policy {
            version: 1,
            blocked: false,
            services: BTreeSet::from(["lightdm".to_owned()]),
            permit: "pam_permit.so".into(),
            unit: "lightdm.service".into(),
            session_module: retained_rel.clone(),
        };
        write_0644(
            run.join("policy.json"),
            serde_json::to_string(&walk_pol).unwrap().as_bytes(),
        );
        write_0644(
            walk_view.join("lightdm"),
            format!(
                "session [success=ignore default=die] {retained_rel}\n\
                 auth include common-auth\n\
                 auth include mirrored-auth\n"
            )
            .as_bytes(),
        );
        // `common-auth` is absent from view -> resolves from `/usr/etc/pam.d`.
        write_0644(
            walk_root.join("usr/etc/pam.d/common-auth"),
            b"auth required pam_unix.so\n",
        );
        // `mirrored-auth` is a mirror symlink whose `/etc/pam.d` and
        // `/usr/lib/pam.d` targets are absent -> falls through to `/usr/etc/pam.d`.
        std::os::unix::fs::symlink(
            Path::new(SOURCE_LINK_DIR).join("mirrored-auth"),
            walk_view.join("mirrored-auth"),
        )
        .unwrap();
        write_0644(
            walk_root.join("usr/etc/pam.d/mirrored-auth"),
            b"auth required pam_unix.so\n",
        );

        let opened = std::cell::RefCell::new(Vec::new());
        let read = |path: &Path| {
            opened.borrow_mut().push(path.to_owned());
            fs::read(path)
        };
        let shipped = Shipped::md5_of(module_bytes);
        let record = |_: &Path| -> io::Result<Option<Shipped>> { Ok(Some(shipped)) };
        let covered = host_view_walk(&walk_root, &read, &record, Path::new(MODULE))
            .expect("host_view_walk must resolve /usr/etc/pam.d stacks");
        assert!(covered.services.contains("lightdm"));
        let opened = opened.into_inner();
        assert!(opened.contains(&walk_root.join("usr/etc/pam.d/common-auth")));
        assert!(opened.contains(&walk_root.join("usr/etc/pam.d/mirrored-auth")));
    }

    #[test]
    fn promoting_a_mirror_symlink_replaces_atomically_and_preserves_on_stage_failure() {
        let (root, _guard) = crate::testenv::scratch("lightdm-atomic-promote");
        let view = root.join("view");
        fs::create_dir_all(&view).unwrap();
        // SAFETY: geteuid/getegid have no preconditions.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };

        let destination = view.join("custom-login");
        let expected_target = Path::new(SOURCE).join("custom-login");
        std::os::unix::fs::symlink(&expected_target, &destination).unwrap();

        // Wrong expected target refuses without touching the live symlink or leaving scratch files.
        let wrong = promote_mirror_symlink(
            &destination,
            Path::new("/run/irlume-lightdm-source/etc/other"),
            "session [success=ignore default=die] /run/irlume-lightdm/session.so\n",
            None,
            uid,
            gid,
        );
        assert!(wrong.is_err());
        assert_eq!(fs::read_link(&destination).unwrap(), expected_target);

        // Staging failure (invalid SELinux xattr on unprivileged tmpfs/ext4)
        // must fail BEFORE touching `destination`, leaving the live mirror
        // symlink intact with no leftover scratch files.
        if uid != 0 {
            let stage_fail = promote_mirror_symlink(
                &destination,
                &expected_target,
                "session [success=ignore default=die] /run/irlume-lightdm/session.so\n",
                Some(b"unconfined_u:object_r:etc_t:s0\0"),
                uid,
                gid,
            );
            assert!(stage_fail.is_err());
            assert_eq!(
                fs::read_link(&destination).unwrap(),
                expected_target,
                "failed staging must leave live mirror symlink untouched"
            );
        }

        // Successful promotion atomically swaps in the 0o600 regular root file
        // with no leftover scratch entries.
        let body = "session [success=ignore default=die] /run/irlume-lightdm/session.so\nauth required pam_unix.so\n";
        promote_mirror_symlink(&destination, &expected_target, body, None, uid, gid)
            .expect("atomic mirror promotion");
        let meta = fs::symlink_metadata(&destination).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_eq!(fs::read_to_string(&destination).unwrap(), body);
        let entries: Vec<_> = fs::read_dir(&view)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("custom-login")]);

        // Filesystems lacking RENAME_EXCHANGE (EINVAL) still atomically
        // promote via plain rename without unlinking the destination first.
        let fallback_dest = view.join("custom-login-fallback");
        let fallback_target = Path::new(SOURCE).join("custom-login-fallback");
        std::os::unix::fs::symlink(&fallback_target, &fallback_dest).unwrap();
        files::arm(&files::NO_RENAME_FLAGS, &fallback_dest);
        let fallback_res =
            promote_mirror_symlink(&fallback_dest, &fallback_target, body, None, uid, gid);
        files::disarm(&files::NO_RENAME_FLAGS, &fallback_dest);
        fallback_res.expect("rename fallback promotion");
        let fallback_meta = fs::symlink_metadata(&fallback_dest).unwrap();
        assert!(fallback_meta.file_type().is_file());
        assert_eq!(fallback_meta.mode() & 0o7777, 0o600);
        assert_eq!(fs::read_to_string(&fallback_dest).unwrap(), body);
    }
}
