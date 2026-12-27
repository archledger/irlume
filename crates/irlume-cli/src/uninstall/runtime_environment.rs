// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Disk settings describe a future exec. Verify a running system service's
//! initial environment before treating those settings as its selected store.

use std::io::Read;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use dbus::channel::Channel;
use dbus::Message;

const SYSTEM_BUS_SOCKET_PATH: &str = "/run/dbus/system_bus_socket";
const SYSTEM_BUS_ADDRESS: &str = "unix:path=/run/dbus/system_bus_socket";
const DBUS_SERVICE: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const DBUS_INTERFACE: &str = "org.freedesktop.DBus";
const SYSTEMD_SERVICE: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER_INTERFACE: &str = "org.freedesktop.systemd1.Manager";
const SERVICE_UNIT: &str = "irlumed.service";
const UNIT_PIN_TIMEOUT: Duration = Duration::from_secs(2);
const UNIT_UNPIN_TIMEOUT: Duration = Duration::from_millis(500);
const UNIT_PIN_POLL_STEP: Duration = Duration::from_millis(50);

fn show(args: &[&str]) -> Result<String, String> {
    let systemctl = irlume_common::platform::SystemCommand::Systemctl
        .path()
        .ok_or_else(|| "cannot establish irlumed environment: systemctl not found".to_string())?;
    let out = irlume_common::process::output_until(
        Command::new(systemctl).args(args),
        Instant::now() + Duration::from_secs(2),
    )
    .map_err(|e| format!("cannot establish irlumed environment: {e}"))?;
    if !out.status.success() {
        return Err("cannot establish irlumed environment from systemd".into());
    }
    String::from_utf8(out.stdout).map_err(|_| "invalid systemd response".into())
}

const PROPERTIES: &[&str] = &[
    "show",
    "irlumed.service",
    "--no-pager",
    "--all",
    "-p",
    "MainPID",
    "-p",
    "LoadState",
    "-p",
    "ActiveState",
    "-p",
    "NeedDaemonReload",
    "-p",
    "RootDirectory",
    "-p",
    "RootImage",
    "-p",
    "InvocationID",
    "-p",
    "ExecMainPID",
    "-p",
    "ExecMainStartTimestampMonotonic",
];

pub(super) const ACTIVATORS: &[&str] = &[
    "irlume-reconcile.path",
    "irlume-reconcile.timer",
    "irlume-reconcile.service",
    "irlume-runner-prune.timer",
    "irlume-runner-prune.service",
    "irlumed.socket",
];

fn property<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|s| s.strip_prefix(name)?.strip_prefix('='))
}

fn main_pid(text: &str) -> Result<Option<u32>, String> {
    if property(text, "LoadState") == Some("not-found")
        && property(text, "MainPID") == Some("0")
        && matches!(property(text, "ActiveState"), Some("inactive" | "failed"))
    {
        return Ok(None);
    }
    if property(text, "LoadState") != Some("loaded")
        || property(text, "NeedDaemonReload") != Some("no")
        || property(text, "RootDirectory") != Some("")
        || property(text, "RootImage") != Some("")
    {
        return Err(
            "irlumed unit is unresolved, changed on disk, or uses a different filesystem root"
                .into(),
        );
    }
    let pid: u32 = property(text, "MainPID")
        .ok_or("missing MainPID")?
        .parse()
        .map_err(|_| "invalid MainPID")?;
    match (property(text, "ActiveState"), pid) {
        (Some("active"), 1..) => Ok(Some(pid)),
        (Some("inactive" | "failed"), 0) => Ok(None),
        _ => Err("irlumed is in a transitional or uninspectable state".into()),
    }
}

fn process_value(bytes: &[u8], var: &str) -> Result<Option<PathBuf>, String> {
    let prefix = format!("{var}=");
    let mut found = None;
    for entry in bytes.split(|b| *b == 0) {
        if let Some(value) = entry.strip_prefix(prefix.as_bytes()) {
            if found.is_some() {
                return Err("duplicate daemon directory variable".into());
            }
            let value = std::str::from_utf8(value).map_err(|_| "non-UTF8 daemon directory")?;
            found = Some(super::unit_environment::absolute(value, var)?);
        }
    }
    Ok(found)
}

/// A `TPM_VARS` value in a process environment, as [`process_value`] reads a
/// directory.
fn process_setting(bytes: &[u8], var: &str) -> Result<Option<String>, String> {
    let prefix = format!("{var}=");
    let mut found = None;
    for entry in bytes.split(|b| *b == 0) {
        if let Some(value) = entry.strip_prefix(prefix.as_bytes()) {
            if found.is_some() {
                return Err("duplicate daemon TPM variable".into());
            }
            let value = std::str::from_utf8(value).map_err(|_| "non-UTF8 daemon TPM variable")?;
            found = Some(super::unit_environment::setting(value, var)?);
        }
    }
    Ok(found)
}

fn agree(disk: &Option<PathBuf>, running: Option<PathBuf>) -> Result<(), String> {
    if *disk != running {
        return Err(
            "irlumed's running environment differs from disk; reconcile it before removing stores"
                .into(),
        );
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Snapshot {
    pub disk: super::unit_environment::Disk,
    status: Option<String>,
}

/// The TPM irlume's storage keys are evicted through (#1088): irlumed's
/// transport, and the handle of its original storage key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmTarget {
    /// `IRLUME_TCTI`, or `None` for the default transports.
    pub tcti: Option<String>,
    /// `IRLUME_SRK_HANDLE` as set, or `None` for none.
    pub srk_handle: Option<String>,
    /// Whether these come from irlumed's unit, not from this process.
    pub from_unit: bool,
}

impl Snapshot {
    /// What irlumed uses, when its unit is installed: the unit's settings,
    /// which [`capture`] checked against the running daemon. Without a unit
    /// (a source install whose daemon is run by hand) this process's own.
    pub fn tpm_target(&self) -> TpmTarget {
        if self.disk.installed {
            let [tcti, srk_handle] = self.disk.tpm.clone();
            return TpmTarget {
                tcti,
                srk_handle,
                from_unit: true,
            };
        }
        TpmTarget {
            tcti: std::env::var("IRLUME_TCTI").ok(),
            srk_handle: std::env::var("IRLUME_SRK_HANDLE").ok(),
            from_unit: false,
        }
    }
}

pub(super) fn capture() -> Result<Snapshot, String> {
    capture_with(Path::new("/"), Path::new("/proc"), 0, show)
}

impl Snapshot {
    /// Pin `irlumed.service` in systemd via `Manager.RefUnit` across teardown so
    /// stopping a disabled or otherwise unreferenced service does not trigger
    /// `CollectMode=inactive` unit garbage collection and erase its
    /// `InvocationID`/`ExecMain*` evidence before quiescence is verified.
    ///
    /// Best-effort: if no unit is installed, capture was offline, or the system
    /// bus is unavailable, returns `None` and the subsequent quiescence checks
    /// stay fail-closed.
    pub(super) fn pin_for_teardown(&self) -> Option<UnitPin> {
        self.pin_for_teardown_with(|| {
            pin_unit_on_address(SYSTEM_BUS_ADDRESS, SERVICE_UNIT, UNIT_PIN_TIMEOUT)
        })
    }

    fn pin_for_teardown_with<T>(&self, pin: impl FnOnce() -> Result<T, String>) -> Option<T> {
        if !self.disk.installed || self.status.is_none() {
            return None;
        }
        match pin() {
            Ok(pin) => Some(pin),
            Err(e) => {
                if Path::new(SYSTEM_BUS_SOCKET_PATH).exists() {
                    eprintln!(
                        "[uninstall] warning: could not pin {SERVICE_UNIT} via systemd RefUnit ({e}); teardown will still refuse if systemd garbage-collects unit state"
                    );
                }
                None
            }
        }
    }

    /// Re-read the complete identified snapshot before stopping anything.
    pub fn revalidate(&self) -> Result<(), String> {
        if *self != capture()? {
            return Err("irlumed selection changed before quiescence".into());
        }
        Ok(())
    }

    /// Disk input must survive the stop unchanged. ExecMain and InvocationID
    /// identify the last execution even after MainPID becomes zero. Hold
    /// [`Self::pin_for_teardown`] across stop so systemd does not garbage-collect
    /// an unreferenced unit; if that evidence is missing anyway, refuse rather
    /// than infer continuity.
    pub fn quiescent(&self) -> Result<(), String> {
        self.still_quiescent()?;
        if self.disk != super::unit_environment::snapshot(Path::new("/"))? {
            return Err("unit environment changed while stopping irlumed".into());
        }
        Ok(())
    }

    pub fn still_quiescent(&self) -> Result<(), String> {
        self.still_quiescent_with(show)
    }

    fn still_quiescent_with(
        &self,
        mut show: impl FnMut(&[&str]) -> Result<String, String>,
    ) -> Result<(), String> {
        self.check_stopped(&show(PROPERTIES)?)?;
        for unit in ACTIVATORS {
            let state = show(&[
                "show",
                unit,
                "--all",
                "-p",
                "LoadState",
                "-p",
                "ActiveState",
            ])?;
            if !matches!(property(&state, "ActiveState"), Some("inactive" | "failed")) {
                return Err(format!("{unit} is not quiescent"));
            }
        }
        Ok(())
    }

    fn check_stopped(&self, text: &str) -> Result<(), String> {
        let prior = self
            .status
            .as_deref()
            .ok_or("cannot prove daemon quiescence offline")?;
        if self.disk.installed && property(text, "LoadState") != Some("loaded") {
            return Err("irlumed disk unit is not loaded by the service manager".into());
        }
        if main_pid(text)?.is_some() || generation(prior)? != generation(text)? {
            return Err(
                "irlumed execution changed during teardown; data and SRK are retained".into(),
            );
        }
        Ok(())
    }
}

fn generation(text: &str) -> Result<(&str, &str, &str), String> {
    let id = property(text, "InvocationID").ok_or("missing invocation identity")?;
    let pid = property(text, "ExecMainPID").ok_or("missing last execution PID")?;
    let start =
        property(text, "ExecMainStartTimestampMonotonic").ok_or("missing execution timestamp")?;
    if (!id.is_empty() && (id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit())))
        || pid.parse::<u32>().is_err()
        || start.parse::<u64>().is_err()
    {
        return Err("invalid execution identity".into());
    }
    if main_pid(text)?.is_some() && (id.is_empty() || pid == "0" || start == "0") {
        return Err("incomplete running execution identity".into());
    }
    Ok((id, pid, start))
}

fn capture_with(
    root: &Path,
    proc_root: &Path,
    owner: u32,
    mut show: impl FnMut(&[&str]) -> Result<String, String>,
) -> Result<Snapshot, String> {
    // Observe the generation before reading any directory variable. All four
    // values share one envfile cache and one process-environment read.
    let before = show(PROPERTIES);
    let disk = super::unit_environment::snapshot(root)?;
    let text = match before {
        Ok(text) if !text.trim().is_empty() => text,
        _ if !disk.installed => return Ok(Snapshot { disk, status: None }),
        _ => {
            return Err(
                "installed irlumed unit cannot be observed; store selection is unknown".into(),
            )
        }
    };
    generation(&text)?;
    let Some(pid) = main_pid(&text)? else {
        if disk.installed && property(&text, "LoadState") == Some("not-found") {
            return Err("irlumed disk unit is not loaded by the service manager".into());
        }
        // A manager-wide assignment is another source even without
        // PassEnvironment=. Do not silently turn it into a default store.
        let global = show(&["show-environment"])?;
        for var in super::unit_environment::STORE_VARS {
            if super::global_env_in(&global, var)
                .map_err(|_| "unresolved global environment")?
                .is_some()
            {
                return Err(format!(
                    "{var} is set in the manager environment; store selection is unresolved"
                ));
            }
        }
        for var in super::unit_environment::TPM_VARS {
            if super::global_env_in(&global, var)
                .map_err(|_| "unresolved global environment")?
                .is_some()
            {
                return Err(format!(
                    "{var} is set in the manager environment; irlumed's TPM is unresolved"
                ));
            }
        }
        return finish_capture(root, disk, text, &mut show);
    };
    let dir = super::open_dir(&proc_root.join(pid.to_string()))
        .map_err(|_| "cannot read the running irlumed process")?;
    if dir
        .metadata()
        .map_err(|_| "cannot inspect daemon owner")?
        .uid()
        != owner
    {
        return Err("irlumed process is not root-owned".into());
    }
    let pinned = super::fd_path(&dir).map_err(|_| "cannot pin daemon process")?;
    if std::fs::read_to_string(pinned.join("comm"))
        .map_err(|_| "cannot identify irlumed")?
        .trim()
        != "irlumed"
    {
        return Err("unit MainPID does not identify irlumed".into());
    }
    // Do not retain or print other environment variables: they can be secrets.
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    std::fs::File::open(pinned.join("environ"))
        .map_err(|_| "cannot read daemon environment")?
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read daemon environment")?;
    if bytes.len() > 1024 * 1024 {
        return Err("daemon environment exceeds observation limit".into());
    }
    // The storage keys are evicted through the TPM these select (#1088).
    for (index, var) in super::unit_environment::TPM_VARS.iter().enumerate() {
        if disk.tpm[index] != process_setting(&bytes, var)? {
            return Err(format!(
                "irlumed's running {var} differs from disk; reconcile it before removing stores"
            ));
        }
    }
    for (index, var) in super::unit_environment::STORE_VARS.iter().enumerate() {
        let value = &disk.values[index];
        agree(value, process_value(&bytes, var)?)?;
        let selected = match value {
            Some(path) => path.clone(),
            None => {
                let observed = process_value(&bytes, "IRLUME_STATE_DIR")?;
                let state = irlume_common::state_dir_from_override(
                    observed.as_deref().map(Path::as_os_str),
                );
                match *var {
                    "IRLUME_STATE_DIR" => state,
                    "IRLUME_KEYRING_DIR" => state.join("keyring"),
                    "IRLUME_RECOVERY_DIR" => state.join("recovery"),
                    "IRLUME_TEMPLATE_KEY_DIR" => state.join("template-keys"),
                    _ => return Err("unknown daemon directory variable".into()),
                }
            }
        };
        {
            // A bind mount/PrivateTmp can make an identical absolute name designate
            // another store. Compare the closest existing ancestor in both views.
            let mut path = selected.as_path();
            loop {
                match (
                    std::fs::metadata(path),
                    std::fs::metadata(
                        pinned
                            .join("root")
                            .join(path.strip_prefix("/").map_err(|_| "relative store")?),
                    ),
                ) {
                    (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino()) => break,
                    (Err(a), Err(b))
                        if a.kind() == std::io::ErrorKind::NotFound
                            && b.kind() == std::io::ErrorKind::NotFound =>
                    {
                        path = path.parent().ok_or("store filesystem cannot be resolved")?;
                    }
                    _ => {
                        return Err(
                            "daemon store is not the same path in the uninstall filesystem".into(),
                        )
                    }
                }
            }
        }
    }
    finish_capture(root, disk, text, &mut show)
}

fn finish_capture(
    root: &Path,
    disk: super::unit_environment::Disk,
    text: String,
    show: &mut impl FnMut(&[&str]) -> Result<String, String>,
) -> Result<Snapshot, String> {
    if disk != super::unit_environment::snapshot(root)? || show(PROPERTIES)? != text {
        return Err("irlumed changed during environment observation".into());
    }
    Ok(Snapshot {
        disk,
        status: Some(text),
    })
}

/// Private D-Bus handle holding `org.freedesktop.systemd1.Manager.RefUnit` for
/// `irlumed.service`. While alive, systemd's `unit_may_gc()` keeps the stopped
/// unit in memory so `InvocationID`, `ExecMainPID`, and
/// `ExecMainStartTimestampMonotonic` remain observable across teardown even for
/// a disabled or otherwise unreferenced unit. Dropping the pin sends
/// `UnrefUnit` and closes the private connection so systemd releases the
/// reference immediately (and also on crash or `SIGKILL`).
pub(super) struct UnitPin {
    channel: Channel,
    unit: &'static str,
    owner: String,
}

impl Drop for UnitPin {
    fn drop(&mut self) {
        let _ = systemd_unit_call(
            &self.channel,
            &self.owner,
            "UnrefUnit",
            self.unit,
            Instant::now() + UNIT_UNPIN_TIMEOUT,
        );
    }
}

fn bounded_unique_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name.starts_with(':')
        && name.bytes().all(|b| b.is_ascii_graphic())
}

fn dbus_driver_call(
    channel: &Channel,
    mut message: Message,
    deadline: Instant,
) -> Result<Message, String> {
    message.set_auto_start(false);
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| "system bus call timed out".to_owned())?;
    if remaining.is_zero() {
        return Err("system bus call timed out".into());
    }
    let mut reply = channel
        .send_with_reply_and_block(message, remaining)
        .map_err(|_| "system bus call failed".to_owned())?;
    if reply.sender().as_deref() != Some(DBUS_SERVICE) {
        return Err("unexpected system bus reply sender".into());
    }
    reply
        .as_result()
        .map_err(|_| "system bus returned error".to_owned())?;
    Ok(reply)
}

fn systemd_unit_call(
    channel: &Channel,
    owner: &str,
    member: &str,
    unit: &str,
    deadline: Instant,
) -> Result<(), String> {
    let mut message = Message::new_method_call(
        SYSTEMD_SERVICE,
        SYSTEMD_PATH,
        SYSTEMD_MANAGER_INTERFACE,
        member,
    )
    .map_err(|_| format!("build systemd {member} message failed"))?
    .append1(unit);
    message.set_auto_start(false);
    let serial = channel
        .send(message)
        .map_err(|()| format!("send systemd {member} failed"))?;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| format!("systemd {member} timed out"))?;
        if remaining.is_zero() {
            return Err(format!("systemd {member} timed out"));
        }
        let step = remaining
            .min(UNIT_PIN_POLL_STEP)
            .max(Duration::from_millis(1));
        if channel.read_write(Some(step)).is_err() {
            return Err(format!("system bus read_write failed during {member}"));
        }
        while let Some(mut reply) = channel.pop_message() {
            if reply.get_reply_serial() != Some(serial) {
                continue;
            }
            let msg_type = reply.msg_type();
            let sender = reply.sender();
            if sender.as_deref() == Some(owner)
                && matches!(
                    msg_type,
                    dbus::message::MessageType::MethodReturn | dbus::message::MessageType::Error
                )
            {
                reply
                    .as_result()
                    .map_err(|_| format!("systemd {member} returned error"))?;
                return Ok(());
            }
            if msg_type == dbus::message::MessageType::Error
                && sender.as_deref() == Some(DBUS_SERVICE)
            {
                return Err(format!("system bus rejected systemd {member}"));
            }
        }
    }
}

struct ConnectJob {
    address: String,
    deadline: Instant,
    reply: std::sync::mpsc::SyncSender<Result<Channel, String>>,
}

struct ConnectState {
    busy: bool,
    pending: Option<ConnectJob>,
    shutdown: bool,
}

struct ConnectBusyReset<'a>(&'a (std::sync::Mutex<ConnectState>, std::sync::Condvar));

impl Drop for ConnectBusyReset<'_> {
    fn drop(&mut self) {
        let (lock, cvar) = self.0;
        if let Ok(mut state) = lock.lock() {
            state.busy = false;
            cvar.notify_all();
        }
    }
}

/// Single fixed worker thread isolating libdbus's blocking `connect(2)` inside
/// `Channel::open_private` so a stalled system bus cannot hang `uninstall` past
/// `UNIT_PIN_TIMEOUT`.
///
/// At most one connect worker runs per process: if `connect(2)` blocks past the
/// caller's deadline, callers return `Err` at `deadline` without spawning extra
/// threads, any late-opened `Channel` is dropped immediately on the worker (no
/// `RefUnit` was ever acquired), and subsequent calls recover once unblocked.
struct BusConnectWorker {
    shared: std::sync::Arc<(std::sync::Mutex<ConnectState>, std::sync::Condvar)>,
    #[cfg(test)]
    handle: Option<std::thread::JoinHandle<()>>,
}

impl BusConnectWorker {
    fn spawn() -> Result<Self, String> {
        let shared = std::sync::Arc::new((
            std::sync::Mutex::new(ConnectState {
                busy: false,
                pending: None,
                shutdown: false,
            }),
            std::sync::Condvar::new(),
        ));
        let worker_shared = std::sync::Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("irlume-bus-connect".into())
            .spawn(move || loop {
                let job = {
                    let (lock, cvar) = &*worker_shared;
                    let Ok(mut state) = lock.lock() else {
                        return;
                    };
                    while state.pending.is_none() && !state.shutdown {
                        let Ok(guard) = cvar.wait(state) else {
                            return;
                        };
                        state = guard;
                    }
                    if state.shutdown {
                        return;
                    }
                    state.pending.take()
                };
                if let Some(job) = job {
                    let _reset = ConnectBusyReset(&worker_shared);
                    let result = if Instant::now() >= job.deadline {
                        Err("system bus connect timed out".to_owned())
                    } else {
                        // Never honor DBUS_SYSTEM_BUS_ADDRESS or a caller-selected bus.
                        match Channel::open_private(&job.address) {
                            Ok(channel) => {
                                if Instant::now() >= job.deadline {
                                    drop(channel);
                                    Err("system bus connect timed out".to_owned())
                                } else {
                                    Ok(channel)
                                }
                            }
                            Err(_) => Err("cannot open system bus".to_owned()),
                        }
                    };
                    let _ = job.reply.try_send(result);
                }
            })
            .map_err(|_| "spawn system bus connect worker failed".to_owned())?;
        #[cfg(not(test))]
        let _ = handle;
        Ok(Self {
            shared,
            #[cfg(test)]
            handle: Some(handle),
        })
    }

    fn open_shared(
        shared: &(std::sync::Mutex<ConnectState>, std::sync::Condvar),
        address: &str,
        deadline: Instant,
    ) -> Result<Channel, String> {
        let (lock, cvar) = shared;
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        {
            let mut state = lock
                .lock()
                .map_err(|_| "system bus connect worker poisoned".to_owned())?;
            while state.busy {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .ok_or_else(|| "system bus connect timed out".to_owned())?;
                if remaining.is_zero() {
                    return Err("system bus connect timed out".to_owned());
                }
                let (guard, timeout) = cvar
                    .wait_timeout(state, remaining)
                    .map_err(|_| "system bus connect worker poisoned".to_owned())?;
                state = guard;
                if timeout.timed_out() && state.busy {
                    return Err("system bus connect timed out".to_owned());
                }
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| "system bus connect timed out".to_owned())?;
            if remaining.is_zero() {
                return Err("system bus connect timed out".to_owned());
            }
            state.busy = true;
            state.pending = Some(ConnectJob {
                address: address.to_owned(),
                deadline,
                reply: reply_tx,
            });
            cvar.notify_one();
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        match reply_rx.recv_timeout(remaining) {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                Err("system bus connect timed out".to_owned())
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err("system bus connect worker stopped".to_owned())
            }
        }
    }

    #[cfg(test)]
    fn open(&self, address: &str, deadline: Instant) -> Result<Channel, String> {
        Self::open_shared(&self.shared, address, deadline)
    }
}

#[cfg(test)]
impl Drop for BusConnectWorker {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut state) = lock.lock() {
            state.shutdown = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn shared_connect_worker(
) -> Result<std::sync::Arc<(std::sync::Mutex<ConnectState>, std::sync::Condvar)>, String> {
    static WORKER: std::sync::Mutex<Option<BusConnectWorker>> = std::sync::Mutex::new(None);
    let mut guard = WORKER
        .lock()
        .map_err(|_| "system bus connect worker poisoned".to_owned())?;
    if let Some(worker) = guard.as_ref() {
        return Ok(std::sync::Arc::clone(&worker.shared));
    }
    let worker = BusConnectWorker::spawn()?;
    let shared = std::sync::Arc::clone(&worker.shared);
    *guard = Some(worker);
    Ok(shared)
}

fn open_private_bounded(address: &str, deadline: Instant) -> Result<Channel, String> {
    let shared = shared_connect_worker()?;
    BusConnectWorker::open_shared(&shared, address, deadline)
}

fn pin_unit_on_channel(
    channel: Channel,
    unit: &'static str,
    deadline: Instant,
) -> Result<UnitPin, String> {
    let hello = Message::new_method_call(DBUS_SERVICE, DBUS_PATH, DBUS_INTERFACE, "Hello")
        .map_err(|_| "build Hello message failed".to_owned())?;
    let _ = dbus_driver_call(&channel, hello, deadline)?;

    let owner_msg =
        Message::new_method_call(DBUS_SERVICE, DBUS_PATH, DBUS_INTERFACE, "GetNameOwner")
            .map_err(|_| "build GetNameOwner message failed".to_owned())?
            .append1(SYSTEMD_SERVICE);
    let owner_reply = dbus_driver_call(&channel, owner_msg, deadline)?;
    let owner: String = owner_reply
        .read1()
        .map_err(|_| "invalid GetNameOwner reply".to_owned())?;
    if !bounded_unique_name(&owner) {
        return Err("invalid systemd unique bus owner".into());
    }

    systemd_unit_call(&channel, &owner, "RefUnit", unit, deadline)?;
    Ok(UnitPin {
        channel,
        unit,
        owner,
    })
}

fn pin_unit_on_address(
    address: &str,
    unit: &'static str,
    timeout: Duration,
) -> Result<UnitPin, String> {
    let deadline = Instant::now() + timeout;
    let channel = open_private_bounded(address, deadline)?;
    pin_unit_on_channel(channel, unit, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_review_generation_switch_between_directory_reads_refuses() {
        use std::os::unix::fs::PermissionsExt as _;
        let root =
            std::env::temp_dir().join(format!("irlume-review-generation-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let pid = root.join("42");
        std::fs::create_dir_all(&pid).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let uid = std::fs::metadata(&pid).unwrap().uid();
        std::fs::write(pid.join("comm"), "irlumed\n").unwrap();
        std::os::unix::fs::symlink("/", pid.join("root")).unwrap();
        let a = root.join("a");
        let b = root.join("b");
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        let status = "LoadState=loaded\nActiveState=active\nMainPID=42\nNeedDaemonReload=no\nRootDirectory=\nRootImage=\nExecMainPID=42\nExecMainStartTimestampMonotonic=100\nInvocationID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        std::fs::write(
            pid.join("environ"),
            format!("IRLUME_STATE_DIR={}\0", a.display()),
        )
        .unwrap();
        let unit = root.join("etc/systemd/system/irlumed.service");
        std::fs::create_dir_all(unit.parent().unwrap()).unwrap();
        std::fs::write(&unit, "[Service]\nEnvironmentFile=/daemon.env\n").unwrap();
        let envfile = root.join("daemon.env");
        std::fs::write(&envfile, format!("IRLUME_STATE_DIR={}\n", a.display())).unwrap();
        let retained =
            super::super::retention::Retention::begin(&root.join("retain"), uid).unwrap();
        let mut observations = 0;
        let result = capture_with(&root, &root, uid, |_| {
            observations += 1;
            if observations == 1 {
                Ok(status.into())
            } else {
                std::fs::write(
                    pid.join("environ"),
                    format!("IRLUME_STATE_DIR={}\0", b.display()),
                )
                .unwrap();
                std::fs::write(&envfile, format!("IRLUME_STATE_DIR={}\n", b.display())).unwrap();
                Ok(status.replace(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ))
            }
        });
        assert!(
            result.is_err(),
            "one snapshot must refuse a generation switch"
        );
        drop(retained);
        let retry = super::super::retention::Retention::begin(&root.join("retain"), uid).unwrap();
        assert!(
            retry.require_fresh().is_err(),
            "a retry must not forget generation A"
        );
        let now_b = capture_with(&root, &root, uid, |_| {
            Ok(status.replace(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ))
        })
        .unwrap();
        assert_eq!(now_b.disk.values[0], Some(b));
        assert!(now_b.disk.values[1..].iter().all(Option::is_none));
        std::fs::remove_dir_all(root).unwrap();
    }

    /// #1088: the TPM irlume's storage keys are evicted through is the one
    /// irlumed's unit selects, checked against the running daemon: a daemon
    /// that runs with another transport, or none, refuses the teardown, and
    /// so does a stopped daemon whose manager environment sets one.
    #[test]
    fn the_tpm_target_is_the_units_and_the_running_daemon_must_agree() {
        let root = std::env::temp_dir().join(format!("irlume-env-tpm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let pid = root.join("42");
        std::fs::create_dir_all(&pid).unwrap();
        let uid = std::fs::metadata(&pid).unwrap().uid();
        std::fs::write(pid.join("comm"), "irlumed\n").unwrap();
        std::os::unix::fs::symlink("/", pid.join("root")).unwrap();
        let state = root.join("state");
        std::fs::create_dir(&state).unwrap();
        let tcti = "swtpm:host=127.0.0.1,port=2331";
        let unit = root.join("etc/systemd/system/irlumed.service");
        std::fs::create_dir_all(unit.parent().unwrap()).unwrap();
        std::fs::write(
            &unit,
            format!(
                "[Service]\nEnvironment=IRLUME_STATE_DIR={} IRLUME_TCTI={tcti}\n\
                 EnvironmentFile=/daemon.env\n",
                state.display()
            ),
        )
        .unwrap();
        std::fs::write(root.join("daemon.env"), "IRLUME_SRK_HANDLE=0x81010010\n").unwrap();
        let running = "LoadState=loaded\nActiveState=active\nMainPID=42\nNeedDaemonReload=no\nRootDirectory=\nRootImage=\nExecMainPID=42\nExecMainStartTimestampMonotonic=100\nInvocationID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        let environ = |tpm: &str| {
            std::fs::write(
                pid.join("environ"),
                format!("IRLUME_STATE_DIR={}\0{tpm}", state.display()),
            )
            .unwrap();
        };
        let capture = || capture_with(&root, &root, uid, |_| Ok(running.into()));

        environ(&format!(
            "IRLUME_TCTI={tcti}\0IRLUME_SRK_HANDLE=0x81010010\0"
        ));
        let agreed = capture();
        environ("IRLUME_TCTI=device:/dev/tpmrm0\0IRLUME_SRK_HANDLE=0x81010010\0");
        let other = capture();
        environ("IRLUME_SRK_HANDLE=0x81010010\0");
        let none = capture();
        let stopped = "LoadState=loaded\nActiveState=inactive\nMainPID=0\nNeedDaemonReload=no\nRootDirectory=\nRootImage=\nExecMainPID=42\nExecMainStartTimestampMonotonic=100\nInvocationID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        let global = capture_with(&root, &root, uid, |args| {
            Ok(if args.first() == Some(&"show-environment") {
                format!("PATH=/usr/bin\nIRLUME_TCTI={tcti}\n")
            } else {
                stopped.to_owned()
            })
        });
        std::fs::remove_dir_all(&root).unwrap();

        assert_eq!(
            agreed.expect("the unit and the daemon agree").tpm_target(),
            TpmTarget {
                tcti: Some(tcti.to_owned()),
                srk_handle: Some("0x81010010".to_owned()),
                from_unit: true,
            }
        );
        for (what, result) in [("another transport", other), ("none", none)] {
            let error = result.expect_err(what);
            assert!(error.contains("IRLUME_TCTI differs"), "{what}: {error}");
        }
        let error = global.expect_err("a manager-wide transport");
        assert!(
            error.contains("IRLUME_TCTI is set in the manager"),
            "{error}"
        );
        assert!(super::super::unit_environment::setting("a\tb", "IRLUME_TCTI").is_err());
        assert!(super::super::unit_environment::setting(&"x".repeat(257), "IRLUME_TCTI").is_err());
    }

    #[test]
    fn environment_running_snapshot_cannot_be_replaced_by_current_disk() {
        let old =
            process_value(b"LANG=C\0IRLUME_KEYRING_DIR=/old\0", "IRLUME_KEYRING_DIR").unwrap();
        assert!(agree(&Some("/new".into()), old.clone()).is_err());
        assert!(agree(&Some("/old".into()), old).is_ok());
        assert!(process_value(b"IRLUME_KEYRING_DIR=relative\0", "IRLUME_KEYRING_DIR").is_err());
        assert!(process_value(
            b"IRLUME_KEYRING_DIR=/a\0IRLUME_KEYRING_DIR=/b\0",
            "IRLUME_KEYRING_DIR"
        )
        .is_err());
    }

    #[test]
    fn environment_manager_requires_stable_loaded_service() {
        let active = "LoadState=loaded\nActiveState=active\nMainPID=42\nNeedDaemonReload=no\nRootDirectory=\nRootImage=\nExecMainPID=42\nExecMainStartTimestampMonotonic=100\nInvocationID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        assert_eq!(main_pid(active).unwrap(), Some(42));
        assert!(main_pid(&active.replace("NeedDaemonReload=no", "NeedDaemonReload=yes")).is_err());
        assert!(main_pid(&active.replace("MainPID=42", "MainPID=0")).is_err());
        assert!(main_pid(&active.replace("RootDirectory=\n", "RootDirectory=/other\n")).is_err());
        assert!(main_pid("").is_err());
        assert!(main_pid(&active.replace("LoadState=loaded", "LoadState=not-found")).is_err());
    }

    #[test]
    fn environment_process_observation_is_pinned_and_fails_closed() {
        let root = std::env::temp_dir().join(format!("irlume-env-process-{}", std::process::id()));
        let proc = root.join("proc");
        let pid = proc.join("42");
        std::fs::create_dir_all(&pid).unwrap();
        let owner = std::fs::metadata(&pid).unwrap().uid();
        std::fs::write(pid.join("comm"), "irlumed\n").unwrap();
        std::os::unix::fs::symlink("/", pid.join("root")).unwrap();
        let store = root.join("keys");
        std::fs::create_dir(&store).unwrap();
        let active = "LoadState=loaded\nActiveState=active\nMainPID=42\nNeedDaemonReload=no\nRootDirectory=\nRootImage=\nExecMainPID=42\nExecMainStartTimestampMonotonic=100\nInvocationID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        // Every store variable is pinned inside the fixture: a machine with
        // real daemon state must not decide this test (the walk resolves the
        // unset variables to the live defaults).
        let state = root.join("state");
        std::fs::write(
            pid.join("environ"),
            format!(
                "IRLUME_STATE_DIR={}\0IRLUME_KEYRING_DIR={}\0",
                state.display(),
                store.display()
            ),
        )
        .unwrap();
        let unit = root.join("etc/systemd/system/irlumed.service");
        std::fs::create_dir_all(unit.parent().unwrap()).unwrap();
        std::fs::write(
            &unit,
            format!(
                "[Service]\nEnvironment=IRLUME_STATE_DIR={}\nEnvironment=IRLUME_KEYRING_DIR={}\n",
                state.display(),
                store.display()
            ),
        )
        .unwrap();
        let run = || capture_with(&root, &proc, owner, |_| Ok(active.into()));
        let snapshot = run().unwrap();
        assert_eq!(snapshot.disk.values[1], Some(store));
        let stopped = active
            .replace("ActiveState=active", "ActiveState=inactive")
            .replace("MainPID=42\n", "MainPID=0\n");
        // Preserve ExecMainPID: the broad replacement above also matches its suffix.
        let stopped = stopped.replace("ExecMainPID=0", "ExecMainPID=42");
        assert!(snapshot.check_stopped(&stopped).is_ok());
        assert!(snapshot
            .still_quiescent_with(|args| {
                Ok(if args == PROPERTIES {
                    stopped.clone()
                } else {
                    "LoadState=loaded\nActiveState=inactive\n".into()
                })
            })
            .is_ok());
        assert!(
            snapshot
                .still_quiescent_with(|args| {
                    Ok(if args == PROPERTIES {
                        stopped.clone()
                    } else if args.contains(&"irlume-reconcile.path") {
                        "LoadState=loaded\nActiveState=active\n".into()
                    } else {
                        "LoadState=loaded\nActiveState=inactive\n".into()
                    })
                })
                .is_err(),
            "automatic reconciliation must not reactivate the daemon during cleanup"
        );
        assert!(snapshot
            .check_stopped(&stopped.replace(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ))
            .is_err());
        assert!(snapshot.check_stopped(active).is_err());
        assert!(capture_with(&root, &proc, owner.wrapping_add(1), |_| Ok(active.into())).is_err());
        std::fs::write(pid.join("environ"), "IRLUME_KEYRING_DIR=/old\0").unwrap();
        assert!(run().is_err());
        std::fs::remove_file(pid.join("environ")).unwrap();
        std::fs::create_dir(pid.join("environ")).unwrap();
        assert!(
            run().is_err(),
            "unreadable process environment is not a default"
        );
        assert!(capture_with(&root, &proc, owner, |_| Err("unavailable".into())).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn check_stopped_rejects_not_found_for_installed_unit_and_preserves_gc_refusal() {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let root = std::env::temp_dir().join(format!(
            "irlume-check-stopped-installed-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let _cleanup = Cleanup(root.clone());
        let empty_root = root.join("empty");
        let installed_root = root.join("installed");
        std::fs::create_dir_all(&empty_root).unwrap();
        let unit = installed_root.join("etc/systemd/system/irlumed.service");
        std::fs::create_dir_all(unit.parent().unwrap()).unwrap();
        std::fs::write(&unit, "[Service]\nExecStart=/usr/bin/irlumed\n").unwrap();

        let installed_disk = super::super::unit_environment::snapshot(&installed_root).unwrap();
        assert!(installed_disk.installed);
        let uninstalled_disk = super::super::unit_environment::snapshot(&empty_root).unwrap();
        assert!(!uninstalled_disk.installed);

        let stopped_empty = "LoadState=loaded\nActiveState=inactive\nMainPID=0\nNeedDaemonReload=no\nRootDirectory=\nRootImage=\nExecMainPID=0\nExecMainStartTimestampMonotonic=0\nInvocationID=\n";
        let not_found_empty = stopped_empty.replace("LoadState=loaded", "LoadState=not-found");
        let masked_empty = stopped_empty.replace("LoadState=loaded", "LoadState=masked");
        let installed_stopped = Snapshot {
            disk: super::super::unit_environment::snapshot(&installed_root).unwrap(),
            status: Some(stopped_empty.to_owned()),
        };
        assert!(
            installed_stopped.check_stopped(&not_found_empty).is_err(),
            "installed disk unit must not pass check_stopped as LoadState=not-found"
        );
        assert!(
            installed_stopped.check_stopped(&masked_empty).is_err(),
            "installed disk unit must not pass check_stopped as LoadState=masked"
        );

        let offline = Snapshot {
            disk: super::super::unit_environment::snapshot(&installed_root).unwrap(),
            status: None,
        };
        assert!(
            offline.check_stopped(stopped_empty).is_err(),
            "offline snapshot must fail closed in check_stopped"
        );

        let uninstalled = Snapshot {
            disk: uninstalled_disk,
            status: Some(not_found_empty.clone()),
        };
        assert!(
            uninstalled.check_stopped(&not_found_empty).is_ok(),
            "uninstalled source build may remain LoadState=not-found"
        );

        let running = "LoadState=loaded\nActiveState=active\nMainPID=42\nNeedDaemonReload=no\nRootDirectory=\nRootImage=\nExecMainPID=42\nExecMainStartTimestampMonotonic=100\nInvocationID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        let installed_running = Snapshot {
            disk: installed_disk,
            status: Some(running.to_owned()),
        };
        assert!(
            installed_running.check_stopped(stopped_empty).is_err(),
            "GC-cleared empty generation after a live daemon must remain fail-closed"
        );
    }

    #[test]
    fn pin_for_teardown_skips_uninstalled_and_offline_snapshots() {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let root = std::env::temp_dir().join(format!("irlume-pin-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _cleanup = Cleanup(root.clone());
        let empty_root = root.join("empty");
        let installed_root = root.join("installed");
        std::fs::create_dir_all(&empty_root).unwrap();
        let unit = installed_root.join("etc/systemd/system/irlumed.service");
        std::fs::create_dir_all(unit.parent().unwrap()).unwrap();
        std::fs::write(&unit, "[Service]\nExecStart=/usr/bin/irlumed\n").unwrap();

        let uninstalled = Snapshot {
            disk: super::super::unit_environment::snapshot(&empty_root).unwrap(),
            status: Some("LoadState=not-found\nActiveState=inactive\nMainPID=0\n".into()),
        };
        let offline = Snapshot {
            disk: super::super::unit_environment::snapshot(&installed_root).unwrap(),
            status: None,
        };
        let installed_online = Snapshot {
            disk: super::super::unit_environment::snapshot(&installed_root).unwrap(),
            status: Some("LoadState=loaded\nActiveState=active\nMainPID=42\n".into()),
        };

        let mut called = 0usize;
        assert!(uninstalled
            .pin_for_teardown_with(|| {
                called += 1;
                Ok::<_, String>(())
            })
            .is_none());
        assert!(offline
            .pin_for_teardown_with(|| {
                called += 1;
                Ok::<_, String>(())
            })
            .is_none());
        assert_eq!(
            called, 0,
            "uninstalled and offline snapshots must short-circuit without calling D-Bus"
        );

        assert_eq!(
            installed_online.pin_for_teardown_with(|| {
                called += 1;
                Ok::<_, String>(7usize)
            }),
            Some(7)
        );
        assert!(installed_online
            .pin_for_teardown_with(|| {
                called += 1;
                Err::<usize, String>("simulated bus refusal".into())
            })
            .is_none());
        assert_eq!(called, 2);
    }

    struct TestBus(std::process::Child);
    impl Drop for TestBus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn spawn_bus() -> (TestBus, String) {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;
        let mut child = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn private dbus-daemon");
        let mut address = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut address)
            .expect("read dbus-daemon address");
        let address = address.trim().to_owned();
        assert!(!address.is_empty(), "dbus-daemon printed an empty address");
        (TestBus(child), address)
    }

    #[test]
    fn pin_unit_roundtrip_unref_on_drop_and_fail_closed_dbus_cases() {
        // 1. Unreachable socket fails cleanly.
        assert!(pin_unit_on_address(
            "unix:path=/nonexistent/irlume-unit-pin-test.sock",
            SERVICE_UNIT,
            Duration::from_millis(200),
        )
        .is_err());

        // 2. Unowned org.freedesktop.systemd1 fails cleanly.
        {
            let (_bus, address) = spawn_bus();
            assert!(
                pin_unit_on_address(&address, SERVICE_UNIT, Duration::from_secs(2)).is_err(),
                "unowned systemd bus name must fail"
            );
        }

        // 3. RefUnit succeeds and Drop sends UnrefUnit on the same connection.
        {
            let (_bus, address) = spawn_bus();
            let server = dbus::blocking::Connection::new_address(&address).unwrap();
            server
                .request_name(SYSTEMD_SERVICE, false, true, false)
                .unwrap();

            let worker = std::thread::spawn(move || {
                let mut seen: Vec<(String, String, String)> = Vec::new();
                let deadline = Instant::now() + Duration::from_secs(4);
                while seen.len() < 2 && Instant::now() < deadline {
                    if server
                        .channel()
                        .read_write(Some(Duration::from_millis(10)))
                        .is_err()
                    {
                        break;
                    }
                    while let Some(msg) = server.channel().pop_message() {
                        let Some(member) = msg.member().map(|m| m.to_string()) else {
                            continue;
                        };
                        if member != "RefUnit" && member != "UnrefUnit" {
                            continue;
                        }
                        assert_eq!(msg.destination().as_deref(), Some(SYSTEMD_SERVICE));
                        assert_eq!(msg.path().as_deref(), Some(SYSTEMD_PATH));
                        assert_eq!(msg.interface().as_deref(), Some(SYSTEMD_MANAGER_INTERFACE));
                        let unit: String = msg.read1().unwrap();
                        let sender = msg.sender().unwrap().to_string();
                        seen.push((member, unit, sender));
                        let reply = msg.method_return();
                        let _ = server.channel().send(reply);
                        let _ = server.channel().read_write(Some(Duration::from_millis(10)));
                    }
                }
                seen
            });

            let pin = pin_unit_on_address(&address, SERVICE_UNIT, Duration::from_secs(2))
                .expect("RefUnit must succeed against mock manager");
            drop(pin);

            let seen = worker.join().unwrap();
            assert_eq!(seen.len(), 2, "expected RefUnit then UnrefUnit: {seen:?}");
            assert_eq!(seen[0].0, "RefUnit");
            assert_eq!(seen[0].1, SERVICE_UNIT);
            assert_eq!(seen[1].0, "UnrefUnit");
            assert_eq!(seen[1].1, SERVICE_UNIT);
            assert_eq!(
                seen[0].2, seen[1].2,
                "RefUnit and UnrefUnit must originate from the same private connection"
            );
        }

        // 4. D-Bus Error reply from systemd manager fails closed.
        {
            let (_bus, address) = spawn_bus();
            let server = dbus::blocking::Connection::new_address(&address).unwrap();
            server
                .request_name(SYSTEMD_SERVICE, false, true, false)
                .unwrap();

            let worker = std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    if server
                        .channel()
                        .read_write(Some(Duration::from_millis(10)))
                        .is_err()
                    {
                        break;
                    }
                    while let Some(msg) = server.channel().pop_message() {
                        if msg.member().as_deref() == Some("RefUnit") {
                            let reply = msg.error(
                                &"org.freedesktop.systemd1.NoSuchUnit".into(),
                                &std::ffi::CString::new("unit not found").unwrap(),
                            );
                            let _ = server.channel().send(reply);
                            let _ = server.channel().read_write(Some(Duration::from_millis(10)));
                            return;
                        }
                    }
                }
            });

            assert!(
                pin_unit_on_address(&address, SERVICE_UNIT, Duration::from_secs(2)).is_err(),
                "RefUnit error reply must fail"
            );
            worker.join().unwrap();
        }

        // 5. Forged replies from an unrelated bus peer are ignored in both directions
        //    (sender pinned strictly to GetNameOwner).
        for forged_returns_ok in [true, false] {
            let (_bus, address) = spawn_bus();
            let server = dbus::blocking::Connection::new_address(&address).unwrap();
            server
                .request_name(SYSTEMD_SERVICE, false, true, false)
                .unwrap();
            let intruder = dbus::blocking::Connection::new_address(&address).unwrap();

            let worker = std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(4);
                while Instant::now() < deadline {
                    if server
                        .channel()
                        .read_write(Some(Duration::from_millis(10)))
                        .is_err()
                    {
                        break;
                    }
                    while let Some(msg) = server.channel().pop_message() {
                        let member = msg.member().map(|m| m.to_string());
                        if member.as_deref() == Some("RefUnit") {
                            let forged = if forged_returns_ok {
                                msg.method_return()
                            } else {
                                msg.error(
                                    &"org.freedesktop.systemd1.NoSuchUnit".into(),
                                    &std::ffi::CString::new("forged error").unwrap(),
                                )
                            };
                            let _ = intruder.channel().send(forged);
                            // Barrier ensures the forged reply is flushed through dbus-daemon
                            // ahead of the real owner's reply.
                            let barrier = Message::new_method_call(
                                DBUS_SERVICE,
                                DBUS_PATH,
                                DBUS_INTERFACE,
                                "GetId",
                            )
                            .unwrap();
                            let _ = intruder
                                .channel()
                                .send_with_reply_and_block(barrier, Duration::from_secs(2));

                            let real = if forged_returns_ok {
                                msg.error(
                                    &"org.freedesktop.systemd1.NoSuchUnit".into(),
                                    &std::ffi::CString::new("real error").unwrap(),
                                )
                            } else {
                                msg.method_return()
                            };
                            let _ = server.channel().send(real);
                            let _ = server.channel().read_write(Some(Duration::from_millis(10)));
                            if forged_returns_ok {
                                return;
                            }
                        } else if member.as_deref() == Some("UnrefUnit") {
                            let reply = msg.method_return();
                            let _ = server.channel().send(reply);
                            let _ = server.channel().read_write(Some(Duration::from_millis(10)));
                            return;
                        }
                    }
                }
            });

            let result = pin_unit_on_address(&address, SERVICE_UNIT, Duration::from_secs(2));
            if forged_returns_ok {
                assert!(
                    result.is_err(),
                    "forged MethodReturn from intruder must not override real owner Error"
                );
            } else {
                let pin = result
                    .expect("forged Error from intruder must not override real owner MethodReturn");
                drop(pin);
            }
            worker.join().unwrap();
        }
    }

    /// Create an `AF_UNIX` listening socket whose listen backlog is saturated
    /// and never `accept()`ed, so any subsequent blocking `connect(2)` (such as
    /// `libdbus`'s `Channel::open_private`) stalls until this guard drops.
    struct StalledUnixSocket {
        path: std::path::PathBuf,
        _listener: std::os::unix::net::UnixListener,
        _backlog_fillers: Vec<std::os::fd::OwnedFd>,
    }

    impl StalledUnixSocket {
        fn new() -> Self {
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::net::UnixListener;

            let path = std::env::temp_dir().join(format!(
                "irlume-uninstall-bus-stall-{}-{}.sock",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path).expect("bind stalled unix socket");
            // SAFETY: `listener` owns a valid bound AF_UNIX stream socket fd.
            let rc = unsafe { libc::listen(listener.as_raw_fd(), 1) };
            assert_eq!(rc, 0, "listen(fd, 1) failed");

            let path_bytes = path.as_os_str().as_bytes();
            let mut sun: libc::sockaddr_un =
                // SAFETY: `sockaddr_un` is a C POD struct where all-zero is valid.
                unsafe { std::mem::zeroed() };
            sun.sun_family = libc::AF_UNIX as libc::sa_family_t;
            assert!(
                path_bytes.len() < sun.sun_path.len(),
                "socket path too long for sockaddr_un"
            );
            for (dst, &byte) in sun.sun_path.iter_mut().zip(path_bytes.iter()) {
                *dst = byte as libc::c_char;
            }
            let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path)
                + path_bytes.len()
                + 1) as libc::socklen_t;

            let mut fillers = Vec::new();
            let mut saturated = false;
            for _ in 0..64 {
                // SAFETY: creates a fresh non-blocking AF_UNIX client socket.
                let fd = unsafe {
                    libc::socket(
                        libc::AF_UNIX,
                        libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                        0,
                    )
                };
                assert!(fd >= 0, "socket() failed");
                // SAFETY: `fd` is a newly created valid fd owned exclusively here.
                let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                // SAFETY: `owned` is a valid socket fd and `sun` is initialized
                // for `addr_len` bytes.
                let rc = unsafe {
                    libc::connect(
                        owned.as_raw_fd(),
                        (&raw const sun).cast::<libc::sockaddr>(),
                        addr_len,
                    )
                };
                if rc == 0 {
                    fillers.push(owned);
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EAGAIN)
                        || err.raw_os_error() == Some(libc::EINPROGRESS)
                    {
                        saturated = true;
                        break;
                    }
                    panic!("unexpected connect() error while saturating backlog: {err}");
                }
            }
            assert!(saturated, "failed to saturate AF_UNIX listen backlog");
            Self {
                path,
                _listener: listener,
                _backlog_fillers: fillers,
            }
        }

        fn dbus_address(&self) -> String {
            format!("unix:path={}", self.path.display())
        }
    }

    impl Drop for StalledUnixSocket {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[test]
    fn stalled_system_bus_connect_is_bounded_by_deadline_and_recovers() {
        let worker = BusConnectWorker::spawn().expect("spawn isolated bus connect worker");
        let stalled = StalledUnixSocket::new();
        let stalled_addr = stalled.dbus_address();

        // First call stalls in libdbus connect(2) on the saturated backlog and
        // must fail cleanly at its deadline.
        let started = Instant::now();
        let first = worker.open(&stalled_addr, started + Duration::from_millis(80));
        let first_elapsed = started.elapsed();
        assert!(first.is_err(), "stalled connect must fail at deadline");
        assert!(
            first_elapsed < Duration::from_millis(300),
            "stalled connect must stay bounded by deadline (elapsed {first_elapsed:?})"
        );

        // Second call while worker is still wedged must also return at its
        // deadline without spawning extra threads.
        let started_second = Instant::now();
        let second = worker.open(&stalled_addr, started_second + Duration::from_millis(50));
        let second_elapsed = started_second.elapsed();
        assert!(second.is_err(), "busy stalled worker must fail at deadline");
        assert!(
            second_elapsed < Duration::from_millis(250),
            "busy stalled worker must stay bounded by deadline (elapsed {second_elapsed:?})"
        );

        // Releasing the saturated socket unblocks connect(2), and the same
        // worker recovers automatically for a live RefUnit/UnrefUnit roundtrip.
        drop(stalled);

        let (_bus, live_addr) = spawn_bus();
        let server = dbus::blocking::Connection::new_address(&live_addr).unwrap();
        server
            .request_name(SYSTEMD_SERVICE, false, true, false)
            .unwrap();
        let server_thread = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut saw_ref = false;
            while Instant::now() < deadline {
                server
                    .channel()
                    .read_write(Some(Duration::from_millis(10)))
                    .unwrap();
                while let Some(msg) = server.channel().pop_message() {
                    let member = msg.member();
                    if member.as_deref() == Some("RefUnit") {
                        saw_ref = true;
                        let reply = msg.method_return();
                        let _ = server.channel().send(reply);
                        let _ = server.channel().read_write(Some(Duration::from_millis(10)));
                    } else if member.as_deref() == Some("UnrefUnit") {
                        assert!(saw_ref, "UnrefUnit arrived before RefUnit");
                        let reply = msg.method_return();
                        let _ = server.channel().send(reply);
                        let _ = server.channel().read_write(Some(Duration::from_millis(10)));
                        return;
                    }
                }
            }
            panic!("recovery server never completed RefUnit + UnrefUnit");
        });

        let deadline = Instant::now() + Duration::from_secs(2);
        let channel = worker
            .open(&live_addr, deadline)
            .expect("worker must recover once stalled socket clears");
        let pin = pin_unit_on_channel(channel, SERVICE_UNIT, deadline)
            .expect("live RefUnit must succeed after recovery");
        drop(pin);
        server_thread.join().unwrap();
    }
}
