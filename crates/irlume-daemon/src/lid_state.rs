// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Read-only systemd-logind `LidClosed` and `PrepareForSleep` monitoring for
//! docked closed-lid camera selection and host-resume hooks.
//!
//! Connects strictly to the fixed system bus socket
//! (`unix:path=/run/dbus/system_bus_socket`), resolves the unique bus owner of
//! `org.freedesktop.login1`, pins that unique owner across `Properties.Get`,
//! `PropertiesChanged`, `PrepareForSleep`, and `NameOwnerChanged` re-syncs,
//! sends `org.freedesktop.DBus.Properties.Get` to the well-known destination
//! `"org.freedesktop.login1"` (matching the AppArmor
//! `peer=(name=org.freedesktop.login1)` rule, #1207), and verifies
//! `reply.sender() == Some(owner.as_str())` before trusting any value or
//! signal. Any transport failure, timeout, permission refusal, desktop host,
//! or sender mismatch fails open safely to [`LidState::OpenOrUnknown`].

use std::collections::VecDeque;
use std::os::fd::AsRawFd as _;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use dbus::arg::{PropMap, Variant};
use dbus::channel::Channel;
use dbus::Message;
use irlume_core::multi_camera::selection::LidState;

const SYSTEM_BUS_ADDRESS: &str = "unix:path=/run/dbus/system_bus_socket";
const DBUS_SERVICE: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const DBUS_INTERFACE: &str = "org.freedesktop.DBus";
const LOGIND_SERVICE: &str = "org.freedesktop.login1";
const LOGIND_PATH: &str = "/org/freedesktop/login1";
const LOGIND_MANAGER_INTERFACE: &str = "org.freedesktop.login1.Manager";
const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";
const PROPERTIES_GET_MEMBER: &str = "Get";
const LID_CLOSED_PROPERTY: &str = "LidClosed";
const QUERY_BUDGET: Duration = Duration::from_millis(200);
const POLL_STEP: Duration = Duration::from_millis(10);
const LID_CLOSE_DEBOUNCE: Duration = Duration::from_millis(500);
const MONITOR_RECONNECT_BACKOFF_SECS: [u64; 4] = [1, 2, 5, 10];
const LID_SYNC_RETRY_BACKOFF_MS: [u64; 5] = [250, 500, 1_000, 2_000, 5_000];
const MONITOR_STABLE_RESET: Duration = Duration::from_secs(30);
const MAX_BUFFERED_SIGNALS: usize = 64;
const MAX_MESSAGES_PER_TICK: usize = 64;
const MAX_OWNER_HANDOFF_SYNC_LOOPS: usize = 8;

const MATCH_PROPERTIES_CHANGED: &str = "type='signal',sender='org.freedesktop.login1',\
    path='/org/freedesktop/login1',interface='org.freedesktop.DBus.Properties',\
    member='PropertiesChanged',arg0='org.freedesktop.login1.Manager'";
const MATCH_PREPARE_FOR_SLEEP: &str = "type='signal',sender='org.freedesktop.login1',\
    path='/org/freedesktop/login1',interface='org.freedesktop.login1.Manager',\
    member='PrepareForSleep'";
const MATCH_NAME_OWNER_CHANGED: &str = "type='signal',sender='org.freedesktop.DBus',\
    path='/org/freedesktop/DBus',interface='org.freedesktop.DBus',\
    member='NameOwnerChanged',arg0='org.freedesktop.login1'";

/// Pure mapping from a logind `LidClosed` boolean and operator opt-out flag to
/// [`LidState`]. Fails open to [`LidState::OpenOrUnknown`] on any absence or
/// opt-out.
pub(crate) fn lid_state_from_dbus_value(val: Option<bool>, ignored: bool) -> LidState {
    if ignored {
        return LidState::OpenOrUnknown;
    }
    match val {
        Some(true) => LidState::Closed,
        Some(false) | None => LidState::OpenOrUnknown,
    }
}

fn ignore_lid_state() -> bool {
    irlume_common::settings::ignore_lid_state_enabled()
}

pub(crate) fn logind_monitor_enabled() -> bool {
    !matches!(std::env::var("IRLUME_LOGIND_MONITOR"), Ok(v) if v.trim() == "0")
}

/// Pure asymmetric debounce state machine for `systemd-logind` `LidClosed`.
///
/// - Initial sync and `NameOwnerChanged` re-sync commit immediately.
/// - `Closed -> Open` commits immediately (`0 ms`, zero wake latency).
/// - `Open -> Closed` arms a debounce window (`500 ms` in production) so
///   transient Hall-effect magnet glitches cancel cleanly without switching
///   camera selection to a closed-lid posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LidDebounceState {
    committed: LidState,
    pending_close_at: Option<Instant>,
    close_debounce: Duration,
}

impl LidDebounceState {
    pub(crate) const fn new() -> Self {
        Self::with_debounce(LID_CLOSE_DEBOUNCE)
    }

    pub(crate) const fn with_debounce(close_debounce: Duration) -> Self {
        Self {
            committed: LidState::OpenOrUnknown,
            pending_close_at: None,
            close_debounce,
        }
    }

    pub(crate) fn sync_immediate(&mut self, lid_closed: bool) {
        self.committed = lid_state_from_dbus_value(Some(lid_closed), false);
        self.pending_close_at = None;
    }

    pub(crate) fn reset_fail_open(&mut self) {
        self.committed = LidState::OpenOrUnknown;
        self.pending_close_at = None;
    }

    pub(crate) fn on_property_change(&mut self, lid_closed: bool, now: Instant) {
        if !lid_closed {
            self.committed = LidState::OpenOrUnknown;
            self.pending_close_at = None;
            return;
        }
        if self.effective_state(now) == LidState::Closed {
            self.committed = LidState::Closed;
            self.pending_close_at = None;
            return;
        }
        if self.pending_close_at.is_none() {
            self.pending_close_at = Some(now + self.close_debounce);
        }
    }

    pub(crate) fn effective_state(&self, now: Instant) -> LidState {
        if self.committed == LidState::Closed {
            return LidState::Closed;
        }
        if self
            .pending_close_at
            .is_some_and(|deadline| now >= deadline)
        {
            return LidState::Closed;
        }
        LidState::OpenOrUnknown
    }

    pub(crate) fn advance(&mut self, now: Instant) -> LidState {
        if self
            .pending_close_at
            .is_some_and(|deadline| now >= deadline)
        {
            self.committed = LidState::Closed;
            self.pending_close_at = None;
        }
        self.committed
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.pending_close_at
    }
}

fn bounded_bus_name(value: &str) -> bool {
    value.starts_with(':') && value.len() <= 128 && !value.chars().any(char::is_control)
}

fn bus_call(
    channel: &Channel,
    message: Message,
    deadline: Instant,
) -> Result<Message, &'static str> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or("lid query deadline expired")?;
    if remaining.is_zero() {
        return Err("lid query deadline expired");
    }
    let mut reply = channel
        .send_with_reply_and_block(message, remaining)
        .map_err(|_| "system bus call failed")?;
    if reply.sender().as_deref() != Some(DBUS_SERVICE) {
        return Err("unexpected bus reply sender");
    }
    reply.as_result().map_err(|_| "system bus returned error")?;
    Ok(reply)
}

fn lid_closed_message() -> Result<Message, &'static str> {
    // AppArmor checks the message destination, not every name the peer owns (#1207).
    // Address the allowed well-known name; query_on_channel() pins reply.sender()
    // to the unique owner resolved before this request.
    let msg = Message::new_method_call(
        LOGIND_SERVICE,
        LOGIND_PATH,
        PROPERTIES_INTERFACE,
        PROPERTIES_GET_MEMBER,
    )
    .map_err(|_| "build Properties.Get message failed")?;
    Ok(msg.append2(LOGIND_MANAGER_INTERFACE, LID_CLOSED_PROPERTY))
}

fn decode_lid_closed(mut reply: Message) -> Result<bool, &'static str> {
    reply
        .as_result()
        .map_err(|_| "logind LidClosed returned D-Bus error")?;
    let variant: Variant<bool> = reply
        .read1()
        .map_err(|_| "logind LidClosed reply was not a boolean variant")?;
    Ok(variant.0)
}

fn query_on_channel(channel: &Channel, deadline: Instant) -> Result<bool, &'static str> {
    let owner_msg =
        Message::new_method_call(DBUS_SERVICE, DBUS_PATH, DBUS_INTERFACE, "GetNameOwner")
            .map_err(|_| "build GetNameOwner message failed")?
            .append1(LOGIND_SERVICE);
    let owner_reply = bus_call(channel, owner_msg, deadline)?;
    let owner: String = owner_reply
        .read1()
        .map_err(|_| "invalid GetNameOwner reply")?;
    if !bounded_bus_name(&owner) {
        return Err("invalid login1 unique owner");
    }

    let serial = channel
        .send(lid_closed_message()?)
        .map_err(|()| "send Properties.Get failed")?;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or("lid query timed out")?;
        if remaining.is_zero() {
            return Err("lid query timed out");
        }
        if channel.read_write(Some(remaining.min(POLL_STEP))).is_err() {
            return Err("system bus read_write failed");
        }
        while let Some(reply) = channel.pop_message() {
            if reply.get_reply_serial() != Some(serial) {
                continue;
            }
            let sender = reply.sender();
            if sender.as_deref() == Some(owner.as_str()) {
                return decode_lid_closed(reply);
            }
            if reply.msg_type() == dbus::message::MessageType::Error
                && sender.as_deref() == Some(DBUS_SERVICE)
            {
                return Err("system bus rejected Properties.Get");
            }
        }
    }
}

fn query_system_bus_blocking(address: &str, deadline: Instant) -> Result<bool, &'static str> {
    if Instant::now() >= deadline {
        return Err("lid query timed out");
    }
    // Never honor DBUS_SYSTEM_BUS_ADDRESS or a client-selected bus.
    let channel = Channel::open_private(address).map_err(|_| "open system bus failed")?;
    if Instant::now() >= deadline {
        return Err("lid query timed out");
    }
    let hello = Message::new_method_call(DBUS_SERVICE, DBUS_PATH, DBUS_INTERFACE, "Hello")
        .map_err(|_| "build Hello message failed")?;
    let _ = bus_call(&channel, hello, deadline)?;
    query_on_channel(&channel, deadline)
}

struct ProbeJob {
    address: String,
    deadline: Instant,
    reply: std::sync::mpsc::SyncSender<Result<bool, &'static str>>,
}

struct ProbeState {
    busy: bool,
    pending: Option<ProbeJob>,
    shutdown: bool,
}

struct BusyReset<'a>(&'a (std::sync::Mutex<ProbeState>, std::sync::Condvar));

impl Drop for BusyReset<'_> {
    fn drop(&mut self) {
        let (lock, cvar) = self.0;
        if let Ok(mut state) = lock.lock() {
            state.busy = false;
            cvar.notify_all();
        }
    }
}

/// Single fixed worker thread isolating libdbus's blocking `connect(2)` inside
/// `Channel::open_private` from the daemon's serialized engine worker.
///
/// At most one probe thread runs for the process: if the system bus stalls past
/// the caller's deadline, callers return `Err` at `deadline` without spawning
/// extra threads, and subsequent queries recover automatically once the bus
/// unblocks.
struct ProbeWorker {
    shared: std::sync::Arc<(std::sync::Mutex<ProbeState>, std::sync::Condvar)>,
    #[cfg(test)]
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ProbeWorker {
    fn spawn() -> Result<Self, &'static str> {
        let shared = std::sync::Arc::new((
            std::sync::Mutex::new(ProbeState {
                busy: false,
                pending: None,
                shutdown: false,
            }),
            std::sync::Condvar::new(),
        ));
        let worker_shared = std::sync::Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("irlume-lid-probe".into())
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
                    let _reset = BusyReset(&worker_shared);
                    let result = query_system_bus_blocking(&job.address, job.deadline);
                    let _ = job.reply.try_send(result);
                }
            })
            .map_err(|_| "spawn lid probe worker failed")?;
        #[cfg(not(test))]
        let _ = handle;
        Ok(Self {
            shared,
            #[cfg(test)]
            handle: Some(handle),
        })
    }

    fn query_shared(
        shared: &(std::sync::Mutex<ProbeState>, std::sync::Condvar),
        address: &str,
        deadline: Instant,
    ) -> Result<bool, &'static str> {
        let (lock, cvar) = shared;
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        {
            let mut state = lock.lock().map_err(|_| "lid probe worker poisoned")?;
            while state.busy {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .ok_or("lid query timed out")?;
                if remaining.is_zero() {
                    return Err("lid query timed out");
                }
                let (guard, timeout) = cvar
                    .wait_timeout(state, remaining)
                    .map_err(|_| "lid probe worker poisoned")?;
                state = guard;
                if timeout.timed_out() && state.busy {
                    return Err("lid query timed out");
                }
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or("lid query timed out")?;
            if remaining.is_zero() {
                return Err("lid query timed out");
            }
            state.busy = true;
            state.pending = Some(ProbeJob {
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
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err("lid query timed out"),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err("lid probe worker stopped"),
        }
    }

    #[cfg(test)]
    fn query(&self, address: &str, deadline: Instant) -> Result<bool, &'static str> {
        Self::query_shared(&self.shared, address, deadline)
    }
}

#[cfg(test)]
impl Drop for ProbeWorker {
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

fn shared_probe_worker(
) -> Result<std::sync::Arc<(std::sync::Mutex<ProbeState>, std::sync::Condvar)>, &'static str> {
    static WORKER: std::sync::Mutex<Option<ProbeWorker>> = std::sync::Mutex::new(None);
    let mut guard = WORKER.lock().map_err(|_| "lid probe worker poisoned")?;
    if let Some(worker) = guard.as_ref() {
        return Ok(std::sync::Arc::clone(&worker.shared));
    }
    let worker = ProbeWorker::spawn()?;
    let shared = std::sync::Arc::clone(&worker.shared);
    *guard = Some(worker);
    Ok(shared)
}

fn query_system_bus_at(address: &str, deadline: Instant) -> Result<bool, &'static str> {
    let shared = shared_probe_worker()?;
    ProbeWorker::query_shared(&shared, address, deadline)
}

enum OwnerLookup {
    Owner(String),
    NoOwner,
}

fn get_name_owner(channel: &Channel, deadline: Instant) -> Result<OwnerLookup, &'static str> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or("GetNameOwner deadline expired")?;
    if remaining.is_zero() {
        return Err("GetNameOwner deadline expired");
    }
    let owner_msg =
        Message::new_method_call(DBUS_SERVICE, DBUS_PATH, DBUS_INTERFACE, "GetNameOwner")
            .map_err(|_| "build GetNameOwner message failed")?
            .append1(LOGIND_SERVICE);
    let mut reply = match channel.send_with_reply_and_block(owner_msg, remaining) {
        Ok(reply) => reply,
        Err(err) => {
            if err.name() == Some("org.freedesktop.DBus.Error.NameHasNoOwner") {
                return Ok(OwnerLookup::NoOwner);
            }
            return Err("GetNameOwner bus call failed");
        }
    };
    if reply.sender().as_deref() != Some(DBUS_SERVICE) {
        return Err("unexpected GetNameOwner reply sender");
    }
    if let Err(err) = reply.as_result() {
        if err.name() == Some("org.freedesktop.DBus.Error.NameHasNoOwner") {
            return Ok(OwnerLookup::NoOwner);
        }
        return Err("system bus returned error for GetNameOwner");
    }
    let owner: String = reply.read1().map_err(|_| "invalid GetNameOwner reply")?;
    if !bounded_bus_name(&owner) {
        return Err("invalid login1 unique owner");
    }
    Ok(OwnerLookup::Owner(owner))
}

enum FetchOutcome {
    Value(bool),
    OwnerChanged(Option<String>),
    Unavailable(&'static str),
    TransientFailure(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncStatus {
    Synced,
    RetryNeeded,
}

#[derive(Debug, Clone, Copy)]
struct PendingLidSync {
    next_attempt: Instant,
    attempt: usize,
    debounce_change: bool,
}

fn is_transient_dbus_error(name: Option<&str>) -> bool {
    matches!(
        name,
        Some(
            "org.freedesktop.DBus.Error.NoReply"
                | "org.freedesktop.DBus.Error.Timeout"
                | "org.freedesktop.DBus.Error.LimitsExceeded"
        )
    )
}

fn fetch_lid_closed_from_owner(
    channel: &Channel,
    owner: &str,
    deadline: Instant,
    buffered_signals: &mut VecDeque<Message>,
) -> Result<FetchOutcome, &'static str> {
    if !channel.is_connected() {
        return Err("system bus disconnected");
    }
    let serial = channel
        .send(lid_closed_message()?)
        .map_err(|()| "send Properties.Get failed")?;
    loop {
        if !channel.is_connected() {
            return Err("system bus disconnected");
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Ok(FetchOutcome::TransientFailure("lid query timed out"));
        };
        if remaining.is_zero() {
            return Ok(FetchOutcome::TransientFailure("lid query timed out"));
        }
        let step = remaining.min(POLL_STEP).max(Duration::from_millis(1));
        if channel.read_write(Some(step)).is_err() {
            return Err("system bus read_write failed");
        }
        let mut drained = 0usize;
        while drained < MAX_MESSAGES_PER_TICK {
            let Some(mut reply) = channel.pop_message() else {
                break;
            };
            drained += 1;
            if reply.get_reply_serial() != Some(serial) {
                if reply.msg_type() != dbus::message::MessageType::Signal {
                    continue;
                }
                let sender = reply.sender();
                let path = reply.path();
                let iface = reply.interface();
                let member = reply.member();
                // Handle verified login1 NameOwnerChanged immediately so a
                // rapid restart or release aborts this stale fetch without
                // tearing down the bus or losing the owner update.
                if sender.as_deref() == Some(DBUS_SERVICE)
                    && path.as_deref() == Some(DBUS_PATH)
                    && iface.as_deref() == Some(DBUS_INTERFACE)
                    && member.as_deref() == Some("NameOwnerChanged")
                {
                    if let Ok((name, old_owner, new_owner)) =
                        reply.read3::<String, String, String>()
                    {
                        if name == LOGIND_SERVICE {
                            if new_owner.is_empty() || !bounded_bus_name(&new_owner) {
                                if old_owner.is_empty() || old_owner == owner {
                                    return Ok(FetchOutcome::OwnerChanged(None));
                                }
                            } else if new_owner != owner {
                                return Ok(FetchOutcome::OwnerChanged(Some(new_owner)));
                            }
                        }
                    }
                    continue;
                }
                // Only preserve verified PrepareForSleep from the current owner
                // across the Properties.Get wait. Unauthenticated unicast peer
                // signals are dropped, and pre-Get PropertiesChanged cannot
                // overwrite the newer Properties.Get answer out of order.
                if sender.as_deref() == Some(owner)
                    && path.as_deref() == Some(LOGIND_PATH)
                    && iface.as_deref() == Some(LOGIND_MANAGER_INTERFACE)
                    && member.as_deref() == Some("PrepareForSleep")
                    && buffered_signals.len() < MAX_BUFFERED_SIGNALS
                {
                    buffered_signals.push_back(reply);
                }
                continue;
            }
            let sender = reply.sender();
            if sender.as_deref() == Some(owner) {
                if let Err(err) = reply.as_result() {
                    if is_transient_dbus_error(err.name()) {
                        return Ok(FetchOutcome::TransientFailure(
                            "logind LidClosed query transiently failed",
                        ));
                    }
                    return Ok(FetchOutcome::Unavailable(
                        "logind LidClosed returned D-Bus error",
                    ));
                }
                return match decode_lid_closed(reply) {
                    Ok(value) => Ok(FetchOutcome::Value(value)),
                    Err(reason) => Ok(FetchOutcome::Unavailable(reason)),
                };
            }
            if reply.msg_type() == dbus::message::MessageType::Error
                && sender.as_deref() == Some(DBUS_SERVICE)
            {
                if let Err(err) = reply.as_result() {
                    if is_transient_dbus_error(err.name()) {
                        return Ok(FetchOutcome::TransientFailure(
                            "system bus timed out Properties.Get",
                        ));
                    }
                }
                return Ok(FetchOutcome::Unavailable(
                    "system bus rejected Properties.Get",
                ));
            }
        }
    }
}

fn sync_owner_lid_state(
    channel: &Channel,
    pinned_owner: &mut Option<String>,
    shared: &(Mutex<MonitorSnapshot>, Condvar),
    buffered_signals: &mut VecDeque<Message>,
    debounce_change: bool,
    query_budget: Duration,
) -> Result<SyncStatus, &'static str> {
    let mut use_debounce = debounce_change;
    for _ in 0..MAX_OWNER_HANDOFF_SYNC_LOOPS {
        let Some(owner) = pinned_owner.clone() else {
            if let Ok(mut state) = shared.0.lock() {
                state.bus_connected = true;
                state.lid_synced = true;
                state.debounce.reset_fail_open();
            }
            return Ok(SyncStatus::Synced);
        };
        let deadline = Instant::now() + query_budget;
        match fetch_lid_closed_from_owner(channel, &owner, deadline, buffered_signals)? {
            FetchOutcome::Value(closed) => {
                if let Ok(mut state) = shared.0.lock() {
                    state.bus_connected = true;
                    state.lid_synced = true;
                    if use_debounce {
                        state.debounce.on_property_change(closed, Instant::now());
                    } else {
                        state.debounce.sync_immediate(closed);
                    }
                }
                return Ok(SyncStatus::Synced);
            }
            FetchOutcome::Unavailable(reason) => {
                irlume_common::dlog!(
                    "lid_state: monitor staying connected with OpenOrUnknown ({reason})"
                );
                if let Ok(mut state) = shared.0.lock() {
                    state.bus_connected = true;
                    state.lid_synced = true;
                    state.debounce.reset_fail_open();
                }
                return Ok(SyncStatus::Synced);
            }
            FetchOutcome::TransientFailure(reason) => {
                irlume_common::dlog!(
                    "lid_state: transient Properties.Get failure ({reason}); retaining signal connection and scheduling sync retry"
                );
                if let Ok(mut state) = shared.0.lock() {
                    state.bus_connected = true;
                    state.lid_synced = false;
                    state.debounce.reset_fail_open();
                }
                return Ok(SyncStatus::RetryNeeded);
            }
            FetchOutcome::OwnerChanged(next_owner) => {
                if let Ok(mut state) = shared.0.lock() {
                    state.bus_connected = true;
                    state.lid_synced = false;
                    state.debounce.reset_fail_open();
                }
                *pinned_owner = next_owner;
                use_debounce = false;
            }
        }
    }
    if let Ok(mut state) = shared.0.lock() {
        state.bus_connected = true;
        state.lid_synced = false;
        state.debounce.reset_fail_open();
    }
    Ok(SyncStatus::RetryNeeded)
}

fn add_match_rule(channel: &Channel, rule: &str, deadline: Instant) -> Result<(), &'static str> {
    let msg = Message::new_method_call(DBUS_SERVICE, DBUS_PATH, DBUS_INTERFACE, "AddMatch")
        .map_err(|_| "build AddMatch message failed")?
        .append1(rule);
    let _ = bus_call(channel, msg, deadline)?;
    Ok(())
}

struct MonitorSnapshot {
    bus_connected: bool,
    lid_synced: bool,
    debounce: LidDebounceState,
    shutdown: bool,
    #[cfg(test)]
    poll_wakeups: usize,
}

#[derive(Clone, Copy)]
struct MonitorOptions {
    close_debounce: Duration,
    query_budget: Duration,
    retry_backoff_ms: &'static [u64],
}

/// Wait on the D-Bus channel file descriptor and the shutdown wake socket via
/// `poll(2)`. Blocks indefinitely (`timeout = None` -> `-1`) when no debounce
/// or sync retry deadline is pending so an idle monitor produces zero timer
/// wakeups. Returns `Ok(true)` when woken by shutdown, `Ok(false)` otherwise.
fn poll_channel_or_wake(
    channel: &Channel,
    wake_read: &UnixStream,
    timeout: Option<Duration>,
) -> Result<bool, &'static str> {
    let watch = channel.watch();
    let mut dbus_events: libc::c_short = 0;
    if watch.read {
        dbus_events |= libc::POLLIN;
    }
    if watch.write {
        dbus_events |= libc::POLLOUT;
    }
    let timeout_ms = match timeout {
        None => -1,
        Some(d) if d.is_zero() => 0,
        Some(d) => i32::try_from(d.as_nanos().div_ceil(1_000_000))
            .unwrap_or(i32::MAX)
            .max(1),
    };
    let mut fds = [
        libc::pollfd {
            fd: watch.fd,
            events: dbus_events,
            revents: 0,
        },
        libc::pollfd {
            fd: wake_read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    // SAFETY: `fds` is a valid 2-element `pollfd` array live for the call;
    // `watch.fd` belongs to `channel` and `wake_read` is the monitor's open
    // wake socket.
    let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };
    if ready < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err("system bus poll failed");
    }
    if ready == 0 {
        return Ok(false);
    }
    if fds[1].revents != 0 {
        use std::io::Read as _;
        let mut drain = [0u8; 64];
        let mut reader = wake_read;
        loop {
            match reader.read(&mut drain) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        return Ok(true);
    }
    if fds[0].revents != 0 && channel.read_write(Some(Duration::ZERO)).is_err() {
        return Err("system bus read_write failed");
    }
    Ok(false)
}

/// Persistent `systemd-logind` D-Bus monitor tracking `LidClosed` (with
/// asymmetric debounce) and `PrepareForSleep(false)` on a single background
/// thread pinned to the fixed system bus socket.
struct LogindMonitor {
    shared: Arc<(Mutex<MonitorSnapshot>, Condvar)>,
    wake_write: Option<UnixStream>,
    #[cfg(test)]
    handle: Option<std::thread::JoinHandle<()>>,
}

impl LogindMonitor {
    fn spawn_at(
        address: String,
        on_resume: Arc<dyn Fn() + Send + Sync>,
        close_debounce: Duration,
    ) -> Result<Self, &'static str> {
        Self::spawn_with_options(
            address,
            on_resume,
            MonitorOptions {
                close_debounce,
                query_budget: QUERY_BUDGET.max(Duration::from_secs(1)),
                retry_backoff_ms: &LID_SYNC_RETRY_BACKOFF_MS,
            },
        )
    }

    fn spawn_with_options(
        address: String,
        on_resume: Arc<dyn Fn() + Send + Sync>,
        options: MonitorOptions,
    ) -> Result<Self, &'static str> {
        let (wake_read, wake_write) =
            UnixStream::pair().map_err(|_| "create logind monitor wake socket failed")?;
        let _ = wake_read.set_nonblocking(true);
        let _ = wake_write.set_nonblocking(true);
        let shared = Arc::new((
            Mutex::new(MonitorSnapshot {
                bus_connected: false,
                lid_synced: false,
                debounce: LidDebounceState::with_debounce(options.close_debounce),
                shutdown: false,
                #[cfg(test)]
                poll_wakeups: 0,
            }),
            Condvar::new(),
        ));
        let worker_shared = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("irlume-logind-mon".into())
            .spawn(move || {
                Self::run_loop(&address, &worker_shared, &on_resume, options, &wake_read);
            })
            .map_err(|_| "spawn logind monitor thread failed")?;
        #[cfg(not(test))]
        let _ = handle;
        Ok(Self {
            shared,
            wake_write: Some(wake_write),
            #[cfg(test)]
            handle: Some(handle),
        })
    }

    fn is_shutdown(shared: &(Mutex<MonitorSnapshot>, Condvar)) -> bool {
        shared.0.lock().map(|guard| guard.shutdown).unwrap_or(true)
    }

    fn wait_reconnect(shared: &(Mutex<MonitorSnapshot>, Condvar), delay: Duration) -> bool {
        let (lock, cvar) = shared;
        let Ok(mut state) = lock.lock() else {
            return true;
        };
        let deadline = Instant::now() + delay;
        while !state.shutdown {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            let Ok((guard, _)) = cvar.wait_timeout(state, remaining) else {
                return true;
            };
            state = guard;
        }
        state.shutdown
    }

    fn mark_disconnected(shared: &(Mutex<MonitorSnapshot>, Condvar)) {
        if let Ok(mut state) = shared.0.lock() {
            state.bus_connected = false;
            state.lid_synced = false;
            state.debounce.reset_fail_open();
        }
    }

    fn schedule_lid_sync_retry(
        pending_sync: &mut Option<PendingLidSync>,
        backoff_ms: &[u64],
        debounce_change: bool,
    ) {
        let attempt = pending_sync.map_or(0, |p| p.attempt.saturating_add(1));
        let delay_ms = backoff_ms
            .get(attempt.min(backoff_ms.len().saturating_sub(1)))
            .copied()
            .unwrap_or(250);
        *pending_sync = Some(PendingLidSync {
            next_attempt: Instant::now() + Duration::from_millis(delay_ms),
            attempt,
            debounce_change,
        });
    }

    fn run_loop(
        address: &str,
        shared: &(Mutex<MonitorSnapshot>, Condvar),
        on_resume: &Arc<dyn Fn() + Send + Sync>,
        options: MonitorOptions,
        wake_read: &UnixStream,
    ) {
        let mut backoff_idx = 0usize;
        while !Self::is_shutdown(shared) {
            match Self::run_session(
                address,
                shared,
                on_resume,
                options,
                &mut backoff_idx,
                wake_read,
            ) {
                Ok(()) => return,
                Err(reason) => {
                    Self::mark_disconnected(shared);
                    if Self::is_shutdown(shared) {
                        return;
                    }
                    let secs = MONITOR_RECONNECT_BACKOFF_SECS
                        [backoff_idx.min(MONITOR_RECONNECT_BACKOFF_SECS.len() - 1)];
                    backoff_idx = backoff_idx.saturating_add(1);
                    irlume_common::dlog!(
                        "lid_state: persistent logind monitor disconnected ({reason}); retrying in {secs}s"
                    );
                    if Self::wait_reconnect(shared, Duration::from_secs(secs)) {
                        return;
                    }
                }
            }
        }
    }

    fn run_session(
        address: &str,
        shared: &(Mutex<MonitorSnapshot>, Condvar),
        on_resume: &Arc<dyn Fn() + Send + Sync>,
        options: MonitorOptions,
        backoff_idx: &mut usize,
        wake_read: &UnixStream,
    ) -> Result<(), &'static str> {
        let connect_budget = Duration::from_secs(2);
        let setup_deadline = Instant::now() + connect_budget;
        let mut channel = Channel::open_private(address).map_err(|_| "open system bus failed")?;
        let hello = Message::new_method_call(DBUS_SERVICE, DBUS_PATH, DBUS_INTERFACE, "Hello")
            .map_err(|_| "build Hello message failed")?;
        let _ = bus_call(&channel, hello, setup_deadline)?;

        // Install all narrow signal match rules BEFORE initial GetNameOwner +
        // Properties.Get so no transition can be missed across startup sync.
        for rule in [
            MATCH_PROPERTIES_CHANGED,
            MATCH_PREPARE_FOR_SLEEP,
            MATCH_NAME_OWNER_CHANGED,
        ] {
            add_match_rule(&channel, rule, setup_deadline)?;
        }

        let mut buffered_signals: VecDeque<Message> = VecDeque::new();
        let mut pinned_owner: Option<String> = match get_name_owner(&channel, setup_deadline)? {
            OwnerLookup::Owner(owner) => Some(owner),
            OwnerLookup::NoOwner => None,
        };
        let mut pending_sync: Option<PendingLidSync> = None;
        if sync_owner_lid_state(
            &channel,
            &mut pinned_owner,
            shared,
            &mut buffered_signals,
            false,
            options.query_budget,
        )? == SyncStatus::RetryNeeded
        {
            Self::schedule_lid_sync_retry(&mut pending_sync, options.retry_backoff_ms, false);
        }
        if !channel.is_connected() {
            return Err("system bus disconnected");
        }
        channel.set_watch_enabled(true);
        let connected_since = Instant::now();

        loop {
            if Self::is_shutdown(shared) {
                return Ok(());
            }
            if *backoff_idx != 0 && connected_since.elapsed() >= MONITOR_STABLE_RESET {
                *backoff_idx = 0;
            }
            if !channel.is_connected() {
                return Err("system bus disconnected");
            }

            if let Some(pending) = pending_sync {
                if Instant::now() >= pending.next_attempt {
                    match sync_owner_lid_state(
                        &channel,
                        &mut pinned_owner,
                        shared,
                        &mut buffered_signals,
                        pending.debounce_change,
                        options.query_budget,
                    )? {
                        SyncStatus::Synced => pending_sync = None,
                        SyncStatus::RetryNeeded => {
                            Self::schedule_lid_sync_retry(
                                &mut pending_sync,
                                options.retry_backoff_ms,
                                pending.debounce_change,
                            );
                        }
                    }
                }
            }

            let next_wait = {
                let Ok(mut state) = shared.0.lock() else {
                    return Ok(());
                };
                let now = Instant::now();
                state.debounce.advance(now);
                let debounce_wait = state
                    .debounce
                    .next_deadline()
                    .and_then(|d| d.checked_duration_since(now));
                let retry_wait =
                    pending_sync.map(|p| p.next_attempt.saturating_duration_since(now));
                match (debounce_wait, retry_wait) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) | (None, Some(a)) => Some(a),
                    (None, None) => None,
                }
            };

            if buffered_signals.is_empty() {
                if let Some(msg) = channel.pop_message() {
                    buffered_signals.push_back(msg);
                }
            }
            if buffered_signals.is_empty() {
                let shutdown_woken = match poll_channel_or_wake(&channel, wake_read, next_wait) {
                    Ok(woken) => woken,
                    Err(err) => {
                        if *backoff_idx != 0 && connected_since.elapsed() >= MONITOR_STABLE_RESET {
                            *backoff_idx = 0;
                        }
                        return Err(err);
                    }
                };
                #[cfg(test)]
                if let Ok(mut state) = shared.0.lock() {
                    state.poll_wakeups += 1;
                }
                if shutdown_woken && Self::is_shutdown(shared) {
                    return Ok(());
                }
            }

            let mut processed = 0usize;
            while processed < MAX_MESSAGES_PER_TICK {
                let next_msg = buffered_signals
                    .pop_front()
                    .or_else(|| channel.pop_message());
                let Some(msg) = next_msg else {
                    break;
                };
                processed += 1;
                if msg.msg_type() != dbus::message::MessageType::Signal {
                    continue;
                }
                let sender = msg.sender();
                let path = msg.path();
                let iface = msg.interface();
                let member = msg.member();

                if sender.as_deref() == Some(DBUS_SERVICE)
                    && path.as_deref() == Some(DBUS_PATH)
                    && iface.as_deref() == Some(DBUS_INTERFACE)
                    && member.as_deref() == Some("NameOwnerChanged")
                {
                    if let Ok((name, old_owner, new_owner)) = msg.read3::<String, String, String>()
                    {
                        if name == LOGIND_SERVICE {
                            if new_owner.is_empty() || !bounded_bus_name(&new_owner) {
                                if old_owner.is_empty()
                                    || pinned_owner.as_deref() == Some(old_owner.as_str())
                                {
                                    pinned_owner = None;
                                    pending_sync = None;
                                    if let Ok(mut state) = shared.0.lock() {
                                        state.lid_synced = true;
                                        state.debounce.reset_fail_open();
                                    }
                                }
                            } else if pinned_owner.as_deref() != Some(new_owner.as_str()) {
                                pending_sync = None;
                                if let Ok(mut state) = shared.0.lock() {
                                    state.lid_synced = false;
                                    state.debounce.reset_fail_open();
                                }
                                pinned_owner = Some(new_owner);
                                if sync_owner_lid_state(
                                    &channel,
                                    &mut pinned_owner,
                                    shared,
                                    &mut buffered_signals,
                                    false,
                                    options.query_budget,
                                )? == SyncStatus::RetryNeeded
                                {
                                    Self::schedule_lid_sync_retry(
                                        &mut pending_sync,
                                        options.retry_backoff_ms,
                                        false,
                                    );
                                }
                            }
                        }
                    }
                    continue;
                }

                // Every logind signal MUST match the currently pinned unique owner.
                let Some(expected_owner) = pinned_owner.as_deref() else {
                    continue;
                };
                if sender.as_deref() != Some(expected_owner) {
                    continue;
                }
                if path.as_deref() != Some(LOGIND_PATH) {
                    continue;
                }

                if iface.as_deref() == Some(PROPERTIES_INTERFACE)
                    && member.as_deref() == Some("PropertiesChanged")
                {
                    if let Ok((changed_iface, changed, invalidated)) =
                        msg.read3::<String, PropMap, Vec<String>>()
                    {
                        if changed_iface == LOGIND_MANAGER_INTERFACE {
                            if changed.contains_key(LID_CLOSED_PROPERTY) {
                                pending_sync = None;
                                if let Some(&closed) =
                                    dbus::arg::prop_cast::<bool>(&changed, LID_CLOSED_PROPERTY)
                                {
                                    if let Ok(mut state) = shared.0.lock() {
                                        state.lid_synced = true;
                                        state.debounce.on_property_change(closed, Instant::now());
                                    }
                                } else {
                                    irlume_common::dlog!(
                                        "lid_state: malformed non-boolean LidClosed signal; failing open"
                                    );
                                    if let Ok(mut state) = shared.0.lock() {
                                        state.lid_synced = true;
                                        state.debounce.reset_fail_open();
                                    }
                                }
                            } else if invalidated.iter().any(|k| k == LID_CLOSED_PROPERTY) {
                                pending_sync = None;
                                if sync_owner_lid_state(
                                    &channel,
                                    &mut pinned_owner,
                                    shared,
                                    &mut buffered_signals,
                                    true,
                                    options.query_budget,
                                )? == SyncStatus::RetryNeeded
                                {
                                    Self::schedule_lid_sync_retry(
                                        &mut pending_sync,
                                        options.retry_backoff_ms,
                                        true,
                                    );
                                }
                            }
                        }
                    }
                    continue;
                }

                if iface.as_deref() == Some(LOGIND_MANAGER_INTERFACE)
                    && member.as_deref() == Some("PrepareForSleep")
                {
                    if let Ok(going_to_sleep) = msg.read1::<bool>() {
                        if !going_to_sleep {
                            irlume_common::dlog!(
                                "lid_state: PrepareForSleep(false) received from pinned login1 owner"
                            );
                            (on_resume)();
                        }
                    }
                }
            }
        }
    }

    #[cfg(test)]
    fn is_connected(&self) -> bool {
        self.shared
            .0
            .lock()
            .map(|state| state.bus_connected)
            .unwrap_or(false)
    }

    fn observed_state(&self) -> Option<LidState> {
        let state = self.shared.0.lock().ok()?;
        if !state.bus_connected || !state.lid_synced {
            return None;
        }
        Some(state.debounce.effective_state(Instant::now()))
    }
}

impl Drop for LogindMonitor {
    fn drop(&mut self) {
        use std::io::Write as _;
        let (lock, cvar) = &*self.shared;
        if let Ok(mut state) = lock.lock() {
            state.shutdown = true;
            cvar.notify_all();
        }
        if let Some(mut wake) = self.wake_write.take() {
            let _ = wake.write_all(&[1]);
        }
        #[cfg(test)]
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

static MONITOR: OnceLock<LogindMonitor> = OnceLock::new();

/// Start the process-wide persistent `systemd-logind` monitor once at daemon
/// startup. Skips connecting to D-Bus only when `IRLUME_LOGIND_MONITOR=0`;
/// `ignore_lid_state` is applied inside [`observe`] so `PrepareForSleep(false)`
/// resume hooks and live toggling of `ignore_lid_state` keep working without a
/// daemon restart.
pub(crate) fn start_monitor(on_resume: Arc<dyn Fn() + Send + Sync>) {
    if !logind_monitor_enabled() {
        return;
    }
    let _ = MONITOR.get_or_init(|| {
        match LogindMonitor::spawn_at(SYSTEM_BUS_ADDRESS.to_owned(), on_resume, LID_CLOSE_DEBOUNCE)
        {
            Ok(monitor) => monitor,
            Err(reason) => {
                irlume_common::dlog!("lid_state: persistent monitor disabled ({reason})");
                LogindMonitor {
                    shared: Arc::new((
                        Mutex::new(MonitorSnapshot {
                            bus_connected: false,
                            lid_synced: false,
                            debounce: LidDebounceState::new(),
                            shutdown: true,
                            #[cfg(test)]
                            poll_wakeups: 0,
                        }),
                        Condvar::new(),
                    )),
                    wake_write: None,
                    #[cfg(test)]
                    handle: None,
                }
            }
        }
    });
}

/// Observe the current laptop lid posture from systemd-logind over the fixed
/// system D-Bus socket.
///
/// Uses the persistent monitor snapshot in sub-microsecond time when connected,
/// falling back to a bounded one-shot query while disconnected or when
/// `IRLUME_LOGIND_MONITOR=0`. Fails open safely to [`LidState::OpenOrUnknown`]
/// on any missing socket, timeout, permission error, sender mismatch, or
/// desktop host without a closed lid, and skips D-Bus entirely when
/// `IRLUME_IGNORE_LID_STATE=1`.
pub(crate) fn observe() -> LidState {
    if ignore_lid_state() {
        return LidState::OpenOrUnknown;
    }
    #[cfg(test)]
    {
        if let Some(forced) = test_override() {
            return forced;
        }
        // Unit tests stay hermetic and never depend on the host's live
        // physical lid state; D-Bus tests exercise `query_system_bus_at`
        // and `LogindMonitor::spawn_at` directly against a private dbus-daemon.
        LidState::OpenOrUnknown
    }
    #[cfg(not(test))]
    {
        if !matches!(std::env::var("IRLUME_LOGIND_MONITOR"), Ok(v) if v.trim() == "0") {
            if let Some(state) = MONITOR.get().and_then(LogindMonitor::observed_state) {
                return state;
            }
        }
        let val = match query_system_bus_at(SYSTEM_BUS_ADDRESS, Instant::now() + QUERY_BUDGET) {
            Ok(closed) => Some(closed),
            Err(reason) => {
                irlume_common::dlog!("lid_state: defaulting to OpenOrUnknown ({reason})");
                None
            }
        };
        lid_state_from_dbus_value(val, false)
    }
}

#[cfg(test)]
thread_local! {
    static TEST_OVERRIDE: std::cell::Cell<Option<LidState>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn test_override() -> Option<LidState> {
    TEST_OVERRIDE.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) struct LidOverrideGuard {
    previous: Option<LidState>,
}

#[cfg(test)]
impl LidOverrideGuard {
    pub(crate) fn set(state: LidState) -> Self {
        let previous = TEST_OVERRIDE.with(|cell| cell.replace(Some(state)));
        Self { previous }
    }
}

#[cfg(test)]
impl Drop for LidOverrideGuard {
    fn drop(&mut self) {
        TEST_OVERRIDE.with(|cell| cell.set(self.previous));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dbus::arg::Variant;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};

    struct Bus(Child);
    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn bus() -> (Bus, String) {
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
        (Bus(child), address.trim().to_owned())
    }

    struct EnvVarGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let prev = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, prev }
        }

        fn unset(key: &'static str) -> Self {
            let prev = std::env::var_os(key);
            std::env::remove_var(key);
            Self { key, prev }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn lid_state_from_dbus_value_truth_table_and_env_opt_out() {
        let _env = crate::tests::env_lock();
        assert_eq!(
            lid_state_from_dbus_value(Some(true), false),
            LidState::Closed
        );
        assert_eq!(
            lid_state_from_dbus_value(Some(false), false),
            LidState::OpenOrUnknown
        );
        assert_eq!(
            lid_state_from_dbus_value(None, false),
            LidState::OpenOrUnknown
        );
        assert_eq!(
            lid_state_from_dbus_value(Some(true), true),
            LidState::OpenOrUnknown
        );
        assert_eq!(
            lid_state_from_dbus_value(Some(false), true),
            LidState::OpenOrUnknown
        );
        assert_eq!(
            lid_state_from_dbus_value(None, true),
            LidState::OpenOrUnknown
        );

        let _forced = LidOverrideGuard::set(LidState::Closed);
        let cfg_dir = std::env::temp_dir().join(format!(
            "irlume-daemon-lid-truth-cfg-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&cfg_dir);
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let _cfg = EnvVarGuard::set("IRLUME_CONFIG_DIR", cfg_dir.to_str().unwrap());
        {
            let _unset = EnvVarGuard::unset("IRLUME_IGNORE_LID_STATE");
            assert_eq!(observe(), LidState::Closed);
        }
        {
            let _off = EnvVarGuard::set("IRLUME_IGNORE_LID_STATE", "0");
            assert_eq!(observe(), LidState::Closed);
        }
        {
            let _ignored = EnvVarGuard::set("IRLUME_IGNORE_LID_STATE", "1");
            assert_eq!(observe(), LidState::OpenOrUnknown);
        }
        let _ = std::fs::remove_dir_all(&cfg_dir);
    }

    #[test]
    fn lid_closed_message_matches_shipped_apparmor_destinations() {
        assert_eq!(SYSTEM_BUS_ADDRESS, "unix:path=/run/dbus/system_bus_socket");
        let message = lid_closed_message().expect("build Properties.Get");
        assert_eq!(message.destination().as_deref(), Some(LOGIND_SERVICE));
        assert_eq!(message.path().as_deref(), Some(LOGIND_PATH));
        assert_eq!(message.interface().as_deref(), Some(PROPERTIES_INTERFACE));
        assert_eq!(message.member().as_deref(), Some(PROPERTIES_GET_MEMBER));
        let (iface, prop): (String, String) = message.read2().expect("read Get args");
        assert_eq!(iface, LOGIND_MANAGER_INTERFACE);
        assert_eq!(prop, LID_CLOSED_PROPERTY);

        let expected = format!(
            "dbus(send)bus=systempath={LOGIND_PATH}interface={PROPERTIES_INTERFACE}\
             member={PROPERTIES_GET_MEMBER}peer=(name={LOGIND_SERVICE}),"
        );
        let expected_match = format!(
            "dbus(send)bus=systempath={DBUS_PATH}interface={DBUS_INTERFACE}\
             member={{Hello,StartServiceByName,GetNameOwner,AddMatch,RemoveMatch}}\
             peer=(name={DBUS_SERVICE}),"
        );
        let expected_owner_changed = format!(
            "dbus(receive)bus=systempath={DBUS_PATH}interface={DBUS_INTERFACE}\
             member=NameOwnerChangedpeer=(name={DBUS_SERVICE}),"
        );
        let expected_props_changed = format!(
            "dbus(receive)bus=systempath={LOGIND_PATH}interface={PROPERTIES_INTERFACE}\
             member=PropertiesChanged,"
        );
        let expected_prepare_sleep = format!(
            "dbus(receive)bus=systempath={LOGIND_PATH}interface={LOGIND_MANAGER_INTERFACE}\
             member=PrepareForSleep,"
        );
        for (name, profile) in [
            (
                "usr.bin.irlumed",
                include_str!("../../../packaging/apparmor/usr.bin.irlumed"),
            ),
            (
                "usr.local.bin.irlumed",
                include_str!("../../../packaging/apparmor/usr.local.bin.irlumed"),
            ),
        ] {
            let compact: String = profile.split_whitespace().collect();
            for (rule_name, rule) in [
                ("Properties.Get", &expected),
                ("DBus AddMatch/RemoveMatch", &expected_match),
                ("NameOwnerChanged receive", &expected_owner_changed),
                ("PropertiesChanged receive", &expected_props_changed),
                ("PrepareForSleep receive", &expected_prepare_sleep),
            ] {
                assert!(
                    compact.contains(rule.as_str()),
                    "AppArmor profile {name} missing {rule_name} rule"
                );
            }
        }
    }

    #[test]
    fn real_dbus_exchange_verifies_destination_owner_pinning_values_and_fail_open() {
        // Missing socket fails open cleanly without hanging.
        assert!(query_system_bus_at(
            "unix:path=/nonexistent/irlume-lid-state-test.sock",
            Instant::now() + QUERY_BUDGET,
        )
        .is_err());

        for mode in [
            "closed",
            "open",
            "malformed",
            "dbus_error",
            "wrong_serial",
            "forged_sender",
            "handoff_sender_mismatch",
            "timeout",
        ] {
            let (_bus, address) = bus();
            let server = dbus::blocking::Connection::new_address(&address).unwrap();
            server
                .request_name(LOGIND_SERVICE, false, true, false)
                .unwrap();
            let intruder = dbus::blocking::Connection::new_address(&address).unwrap();
            let server_addr = address.clone();

            let worker = std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    server
                        .channel()
                        .read_write(Some(Duration::from_millis(10)))
                        .unwrap();
                    let Some(msg) = server.channel().pop_message() else {
                        continue;
                    };
                    if msg.member().as_deref() != Some(PROPERTIES_GET_MEMBER) {
                        continue;
                    }
                    // Critical #1207 check: destination MUST be the well-known name.
                    assert_eq!(msg.destination().as_deref(), Some(LOGIND_SERVICE));
                    assert_eq!(msg.path().as_deref(), Some(LOGIND_PATH));
                    assert_eq!(msg.interface().as_deref(), Some(PROPERTIES_INTERFACE));
                    let (iface, prop): (String, String) = msg.read2().unwrap();
                    assert_eq!(iface, LOGIND_MANAGER_INTERFACE);
                    assert_eq!(prop, LID_CLOSED_PROPERTY);

                    match mode {
                        "closed" => {
                            let reply = msg.method_return().append1(Variant(true));
                            server.channel().send(reply).unwrap();
                            server
                                .channel()
                                .read_write(Some(Duration::from_millis(10)))
                                .unwrap();
                            return;
                        }
                        "open" => {
                            let reply = msg.method_return().append1(Variant(false));
                            server.channel().send(reply).unwrap();
                            server
                                .channel()
                                .read_write(Some(Duration::from_millis(10)))
                                .unwrap();
                            return;
                        }
                        "malformed" => {
                            let reply = msg.method_return().append1(Variant(42u32));
                            server.channel().send(reply).unwrap();
                            server
                                .channel()
                                .read_write(Some(Duration::from_millis(10)))
                                .unwrap();
                            return;
                        }
                        "dbus_error" => {
                            let reply = msg.error(
                                &"org.freedesktop.DBus.Error.UnknownProperty".into(),
                                &std::ffi::CString::new("no LidClosed property").unwrap(),
                            );
                            server.channel().send(reply).unwrap();
                            server
                                .channel()
                                .read_write(Some(Duration::from_millis(10)))
                                .unwrap();
                            return;
                        }
                        "wrong_serial" => {
                            // Real owner sends a reply with a mismatched serial first, then `false`.
                            let mut wrong_call = msg.duplicate().unwrap();
                            wrong_call
                                .set_serial(msg.get_serial().unwrap().checked_add(1).unwrap());
                            let bad = wrong_call.method_return().append1(Variant(true));
                            server.channel().send(bad).unwrap();
                            let real = msg.method_return().append1(Variant(false));
                            server.channel().send(real).unwrap();
                            server
                                .channel()
                                .read_write(Some(Duration::from_millis(10)))
                                .unwrap();
                            return;
                        }
                        "forged_sender" => {
                            // Intruder replies first with matching serial and `true`.
                            let mut forged_call = msg.duplicate().unwrap();
                            forged_call.set_serial(msg.get_serial().unwrap());
                            let forged = forged_call.method_return().append1(Variant(true));
                            intruder.channel().send(forged).unwrap();
                            let barrier = Message::new_method_call(
                                DBUS_SERVICE,
                                DBUS_PATH,
                                DBUS_INTERFACE,
                                "GetId",
                            )
                            .unwrap();
                            intruder
                                .channel()
                                .send_with_reply_and_block(barrier, Duration::from_secs(1))
                                .unwrap();
                            // Real owner then replies `false`; client must ignore the forged `true`.
                            let real = msg.method_return().append1(Variant(false));
                            server.channel().send(real).unwrap();
                            server
                                .channel()
                                .read_write(Some(Duration::from_millis(10)))
                                .unwrap();
                            return;
                        }
                        "handoff_sender_mismatch" => {
                            // Server hands off the name; intruder sends `true`, real owner stays silent.
                            server.release_name(LOGIND_SERVICE).unwrap();
                            intruder
                                .request_name(LOGIND_SERVICE, false, true, false)
                                .unwrap();
                            let mut forged_call = msg.duplicate().unwrap();
                            forged_call.set_serial(msg.get_serial().unwrap());
                            let forged = forged_call.method_return().append1(Variant(true));
                            intruder.channel().send(forged).unwrap();
                            intruder
                                .channel()
                                .read_write(Some(Duration::from_millis(10)))
                                .unwrap();
                            return;
                        }
                        "timeout" => {
                            let _ = &server_addr;
                            return;
                        }
                        _ => unreachable!(),
                    }
                }
                panic!("private dbus-daemon worker never received Properties.Get ({mode})");
            });

            let budget = if matches!(mode, "timeout" | "handoff_sender_mismatch") {
                Duration::from_millis(120)
            } else {
                Duration::from_secs(1)
            };
            let result = query_system_bus_at(&address, Instant::now() + budget);
            worker.join().unwrap();

            let lid = lid_state_from_dbus_value(result.ok(), false);
            match mode {
                "closed" => {
                    assert_eq!(result, Ok(true));
                    assert_eq!(lid, LidState::Closed);
                }
                "open" | "wrong_serial" | "forged_sender" => {
                    assert_eq!(result, Ok(false), "{mode}");
                    assert_eq!(lid, LidState::OpenOrUnknown, "{mode}");
                }
                "malformed" | "dbus_error" | "handoff_sender_mismatch" | "timeout" => {
                    assert!(result.is_err(), "{mode} should error and fail open");
                    assert_eq!(lid, LidState::OpenOrUnknown, "{mode}");
                }
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn bus_generated_access_denied_fails_open_immediately_without_waiting_budget() {
        let conf_path = std::env::temp_dir().join(format!(
            "irlume-lid-dbus-deny-{}-{}.conf",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let conf = r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:tmpdir=/tmp</listen>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
    <deny send_destination="org.freedesktop.login1"
          send_interface="org.freedesktop.DBus.Properties"
          send_member="Get"/>
  </policy>
</busconfig>
"#;
        std::fs::write(&conf_path, conf).expect("write private dbus deny config");
        struct RemoveOnDrop(std::path::PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _cleanup = RemoveOnDrop(conf_path.clone());

        let mut child = Command::new("dbus-daemon")
            .arg(format!("--config-file={}", conf_path.display()))
            .args(["--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn policy-restricted private dbus-daemon");
        let mut address = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut address)
            .expect("read dbus-daemon address");
        let _bus = Bus(child);
        let address = address.trim().to_owned();

        // Claim org.freedesktop.login1 so GetNameOwner succeeds, then
        // Properties.Get is rejected directly by org.freedesktop.DBus with
        // AccessDenied.
        let server = dbus::blocking::Connection::new_address(&address).unwrap();
        server
            .request_name(LOGIND_SERVICE, false, true, false)
            .unwrap();

        let started = Instant::now();
        let result = query_system_bus_at(&address, started + Duration::from_secs(2));
        let elapsed = started.elapsed();

        assert!(result.is_err(), "bus-generated AccessDenied must fail open");
        assert_eq!(
            lid_state_from_dbus_value(result.ok(), false),
            LidState::OpenOrUnknown
        );
        assert!(
            elapsed < Duration::from_millis(200),
            "bus-generated AccessDenied must fail fast without waiting out the budget (elapsed {elapsed:?})"
        );
    }

    #[test]
    fn forged_non_bus_error_does_not_short_circuit_real_owner_reply() {
        let (_bus, address) = bus();
        let server = dbus::blocking::Connection::new_address(&address).unwrap();
        server
            .request_name(LOGIND_SERVICE, false, true, false)
            .unwrap();
        let intruder = dbus::blocking::Connection::new_address(&address).unwrap();

        let worker = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                server
                    .channel()
                    .read_write(Some(Duration::from_millis(10)))
                    .unwrap();
                let Some(msg) = server.channel().pop_message() else {
                    continue;
                };
                if msg.member().as_deref() != Some(PROPERTIES_GET_MEMBER) {
                    continue;
                }
                // Intruder injects a forged Error with matching serial first.
                let mut forged_call = msg.duplicate().unwrap();
                forged_call.set_serial(msg.get_serial().unwrap());
                let forged_err = forged_call.error(
                    &"org.freedesktop.DBus.Error.AccessDenied".into(),
                    &std::ffi::CString::new("forged denial").unwrap(),
                );
                intruder.channel().send(forged_err).unwrap();
                let barrier =
                    Message::new_method_call(DBUS_SERVICE, DBUS_PATH, DBUS_INTERFACE, "GetId")
                        .unwrap();
                intruder
                    .channel()
                    .send_with_reply_and_block(barrier, Duration::from_secs(1))
                    .unwrap();
                // Real owner replies true; client must ignore the forged non-bus error.
                let real = msg.method_return().append1(Variant(true));
                server.channel().send(real).unwrap();
                server
                    .channel()
                    .read_write(Some(Duration::from_millis(10)))
                    .unwrap();
                return;
            }
            panic!("worker never received Properties.Get");
        });

        let result = query_system_bus_at(&address, Instant::now() + Duration::from_secs(1));
        worker.join().unwrap();
        assert_eq!(result, Ok(true));
    }

    /// Create an `AF_UNIX` listening socket whose listen backlog is saturated
    /// and never `accept()`ed, so any subsequent blocking `connect()` (such as
    /// `libdbus`'s `Channel::open_private`) stalls in kernel `connect(2)` until
    /// this guard is dropped.
    struct StalledUnixSocket {
        _dir: crate::test_support::ShortSocketDir,
        path: std::path::PathBuf,
        _listener: std::os::unix::net::UnixListener,
        _backlog_fillers: Vec<std::os::fd::OwnedFd>,
    }

    impl StalledUnixSocket {
        fn new() -> Self {
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::net::UnixListener;

            let dir = crate::test_support::short_socket_dir("lid");
            let path = dir.path().join("stall.sock");
            let listener = UnixListener::bind(&path).expect("bind stalled unix socket");
            // SAFETY: `listener` owns a valid bound AF_UNIX stream socket fd;
            // lowering its listen backlog to 1 is a standard POSIX listen(2).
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
                _dir: dir,
                path,
                _listener: listener,
                _backlog_fillers: fillers,
            }
        }

        fn dbus_address(&self) -> String {
            format!("unix:path={}", self.path.display())
        }
    }

    #[test]
    fn stalled_system_bus_connect_is_bounded_by_deadline_and_recovers() {
        let worker = ProbeWorker::spawn().expect("spawn isolated lid probe worker");
        let stalled = StalledUnixSocket::new();
        let stalled_addr = stalled.dbus_address();

        // First query stalls in libdbus connect(2) on the saturated backlog and
        // must fail open at its deadline.
        let started = Instant::now();
        let first = worker.query(&stalled_addr, started + Duration::from_millis(80));
        let first_elapsed = started.elapsed();
        assert!(first.is_err(), "stalled connect must fail open");
        assert!(
            first_elapsed < Duration::from_millis(300),
            "stalled connect must stay bounded by the deadline (elapsed {first_elapsed:?})"
        );

        // Second query while the worker is still wedged must also fail open
        // within its own deadline without spawning another thread.
        let started_second = Instant::now();
        let second = worker.query(&stalled_addr, started_second + Duration::from_millis(50));
        let second_elapsed = started_second.elapsed();
        assert!(second.is_err(), "busy stalled worker must fail open");
        assert!(
            second_elapsed < Duration::from_millis(250),
            "busy stalled worker must stay bounded by deadline (elapsed {second_elapsed:?})"
        );

        // Releasing the saturated socket unblocks the stalled connect(2), and
        // the same worker recovers automatically for subsequent live queries.
        drop(stalled);

        let (_bus, live_addr) = bus();
        let server = dbus::blocking::Connection::new_address(&live_addr).unwrap();
        server
            .request_name(LOGIND_SERVICE, false, true, false)
            .unwrap();
        let server_thread = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                server
                    .channel()
                    .read_write(Some(Duration::from_millis(10)))
                    .unwrap();
                let Some(msg) = server.channel().pop_message() else {
                    continue;
                };
                if msg.member().as_deref() != Some(PROPERTIES_GET_MEMBER) {
                    continue;
                }
                let reply = msg.method_return().append1(Variant(true));
                server.channel().send(reply).unwrap();
                server
                    .channel()
                    .read_write(Some(Duration::from_millis(10)))
                    .unwrap();
                return;
            }
            panic!("recovery server never received Properties.Get");
        });

        let recovered = worker.query(&live_addr, Instant::now() + Duration::from_secs(2));
        server_thread.join().unwrap();
        assert_eq!(
            recovered,
            Ok(true),
            "probe worker must recover after stalled connect clears"
        );
    }

    #[test]
    fn lid_debounce_asymmetric_500ms_open_to_closed_and_immediate_closed_to_open() {
        let t0 = Instant::now();
        let mut state = LidDebounceState::new();
        assert_eq!(state.effective_state(t0), LidState::OpenOrUnknown);
        assert_eq!(state.next_deadline(), None);

        // Initial sync commits immediately in either direction.
        state.sync_immediate(true);
        assert_eq!(state.effective_state(t0), LidState::Closed);
        assert_eq!(state.next_deadline(), None);
        state.sync_immediate(false);
        assert_eq!(state.effective_state(t0), LidState::OpenOrUnknown);

        // Open -> Closed arms a 500 ms debounce; duplicate true does not push it out.
        state.on_property_change(true, t0);
        assert_eq!(state.next_deadline(), Some(t0 + LID_CLOSE_DEBOUNCE));
        assert_eq!(
            state.effective_state(t0 + Duration::from_millis(499)),
            LidState::OpenOrUnknown
        );
        state.on_property_change(true, t0 + Duration::from_millis(200));
        assert_eq!(state.next_deadline(), Some(t0 + LID_CLOSE_DEBOUNCE));

        // Bounce back to Open at 250 ms cancels pending close cleanly.
        state.on_property_change(false, t0 + Duration::from_millis(250));
        assert_eq!(state.next_deadline(), None);
        assert_eq!(
            state.effective_state(t0 + Duration::from_millis(600)),
            LidState::OpenOrUnknown
        );

        // Sustained Open -> Closed commits lazily at t + 500 ms even without another event.
        let t1 = t0 + Duration::from_secs(1);
        state.on_property_change(true, t1);
        assert_eq!(
            state.effective_state(t1 + Duration::from_millis(499)),
            LidState::OpenOrUnknown
        );
        assert_eq!(
            state.effective_state(t1 + Duration::from_millis(500)),
            LidState::Closed
        );
        assert_eq!(
            state.advance(t1 + Duration::from_millis(500)),
            LidState::Closed
        );
        assert_eq!(state.next_deadline(), None);

        // Closed -> Open commits immediately at 0 ms.
        let t2 = t1 + Duration::from_secs(1);
        state.on_property_change(false, t2);
        assert_eq!(state.effective_state(t2), LidState::OpenOrUnknown);
        assert_eq!(state.next_deadline(), None);

        // Fail-open reset clears committed Closed or pending close immediately.
        state.sync_immediate(true);
        state.reset_fail_open();
        assert_eq!(state.effective_state(t2), LidState::OpenOrUnknown);
        assert_eq!(state.next_deadline(), None);
    }

    #[test]
    fn logind_monitor_env_switches_respect_ignore_lid_state_and_rollback() {
        let _env = crate::tests::env_lock();
        let cfg_dir =
            std::env::temp_dir().join(format!("irlume-daemon-lid-mon-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cfg_dir);
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let _cfg = EnvVarGuard::set("IRLUME_CONFIG_DIR", cfg_dir.to_str().unwrap());
        {
            let _a = EnvVarGuard::unset("IRLUME_LOGIND_MONITOR");
            let _b = EnvVarGuard::unset("IRLUME_IGNORE_LID_STATE");
            assert!(logind_monitor_enabled());
        }
        {
            let _a = EnvVarGuard::set("IRLUME_LOGIND_MONITOR", "0");
            let _b = EnvVarGuard::unset("IRLUME_IGNORE_LID_STATE");
            assert!(!logind_monitor_enabled());
        }
        {
            let _a = EnvVarGuard::set("IRLUME_LOGIND_MONITOR", " 0 ");
            let _b = EnvVarGuard::unset("IRLUME_IGNORE_LID_STATE");
            assert!(!logind_monitor_enabled());
        }
        {
            let _a = EnvVarGuard::set("IRLUME_LOGIND_MONITOR", "1");
            let _b = EnvVarGuard::set("IRLUME_IGNORE_LID_STATE", "1");
            let _forced = LidOverrideGuard::set(LidState::Closed);
            assert!(
                logind_monitor_enabled(),
                "IRLUME_IGNORE_LID_STATE=1 must keep the persistent logind monitor enabled for PrepareForSleep resume hooks"
            );
            assert_eq!(
                observe(),
                LidState::OpenOrUnknown,
                "IRLUME_IGNORE_LID_STATE=1 must still force observe() to OpenOrUnknown"
            );
        }
        let _ = std::fs::remove_dir_all(&cfg_dir);
    }

    #[test]
    fn ignore_lid_state_reads_settings_conf_live_with_env_precedence() {
        let _env = crate::tests::env_lock();
        let dir =
            std::env::temp_dir().join(format!("irlume-daemon-lid-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _cfg = EnvVarGuard::set("IRLUME_CONFIG_DIR", dir.to_str().unwrap());
        let _mon = EnvVarGuard::unset("IRLUME_LOGIND_MONITOR");
        let _unset = EnvVarGuard::unset("IRLUME_IGNORE_LID_STATE");
        let _forced = LidOverrideGuard::set(LidState::Closed);

        assert_eq!(observe(), LidState::Closed);
        assert!(logind_monitor_enabled());

        std::fs::write(dir.join("settings.conf"), "ignore_lid_state=1\n").unwrap();
        assert_eq!(observe(), LidState::OpenOrUnknown);
        assert!(
            logind_monitor_enabled(),
            "ignore_lid_state=1 in settings.conf must keep LogindMonitor enabled for PrepareForSleep and live toggle-back"
        );

        let _env_off = EnvVarGuard::set("IRLUME_IGNORE_LID_STATE", "0");
        assert_eq!(observe(), LidState::Closed);
        assert!(logind_monitor_enabled());

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn emit_lid_properties_changed(conn: &dbus::blocking::Connection, lid_closed: bool) {
        let mut props: dbus::arg::PropMap = std::collections::HashMap::new();
        props.insert(
            LID_CLOSED_PROPERTY.to_owned(),
            Variant(Box::new(lid_closed) as Box<dyn dbus::arg::RefArg>),
        );
        let invalidated: Vec<String> = Vec::new();
        let sig = Message::new_signal(LOGIND_PATH, PROPERTIES_INTERFACE, "PropertiesChanged")
            .expect("build PropertiesChanged signal")
            .append3(LOGIND_MANAGER_INTERFACE, props, invalidated);
        conn.channel().send(sig).expect("send PropertiesChanged");
        let _ = conn.channel().read_write(Some(Duration::from_millis(10)));
    }

    fn emit_prepare_for_sleep(conn: &dbus::blocking::Connection, start: bool) {
        let sig = Message::new_signal(LOGIND_PATH, LOGIND_MANAGER_INTERFACE, "PrepareForSleep")
            .expect("build PrepareForSleep signal")
            .append1(start);
        conn.channel().send(sig).expect("send PrepareForSleep");
        let _ = conn.channel().read_write(Some(Duration::from_millis(10)));
    }

    fn answer_one_lid_get(conn: &dbus::blocking::Connection, value: bool) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            conn.channel()
                .read_write(Some(Duration::from_millis(10)))
                .unwrap();
            while let Some(msg) = conn.channel().pop_message() {
                if msg.member().as_deref() == Some(PROPERTIES_GET_MEMBER) {
                    let reply = msg.method_return().append1(Variant(value));
                    conn.channel().send(reply).unwrap();
                    let _ = conn.channel().read_write(Some(Duration::from_millis(10)));
                    return;
                }
            }
        }
        panic!("mock logind never received Properties.Get");
    }

    #[test]
    fn logind_monitor_receives_properties_changed_prepare_for_sleep_re_pins_owner_and_drops_forged_signals(
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let (_bus, address) = bus();
        let owner1 = dbus::blocking::Connection::new_address(&address).unwrap();
        owner1
            .request_name(LOGIND_SERVICE, false, true, false)
            .unwrap();
        let intruder = dbus::blocking::Connection::new_address(&address).unwrap();

        let resumes = Arc::new(AtomicUsize::new(0));
        let resumes_cb = Arc::clone(&resumes);
        let monitor = LogindMonitor::spawn_at(
            address.clone(),
            Arc::new(move || {
                resumes_cb.fetch_add(1, Ordering::SeqCst);
            }),
            Duration::from_millis(60),
        )
        .expect("spawn test logind monitor");

        // 1. Initial sync commits immediately (Open -> OpenOrUnknown).
        answer_one_lid_get(&owner1, false);
        fn wait_until<F: Fn() -> bool>(pred: F, msg: &str) {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if pred() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            panic!("timed out waiting for: {msg}");
        }
        wait_until(|| monitor.is_connected(), "initial monitor sync");
        assert_eq!(monitor.observed_state(), Some(LidState::OpenOrUnknown));

        // 2. Forged PropertiesChanged(true) and PrepareForSleep(false) from intruder MUST be ignored.
        emit_lid_properties_changed(&intruder, true);
        emit_prepare_for_sleep(&intruder, false);
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(
            monitor.observed_state(),
            Some(LidState::OpenOrUnknown),
            "forged LidClosed signal from rogue peer must be dropped"
        );
        assert_eq!(
            resumes.load(Ordering::SeqCst),
            0,
            "forged PrepareForSleep(false) from rogue peer must be dropped"
        );

        // 3. Real owner PrepareForSleep(true) does NOT fire resume; PrepareForSleep(false) fires once.
        emit_prepare_for_sleep(&owner1, true);
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(resumes.load(Ordering::SeqCst), 0);
        emit_prepare_for_sleep(&owner1, false);
        wait_until(
            || resumes.load(Ordering::SeqCst) == 1,
            "PrepareForSleep(false) wake callback",
        );

        // 4. Real owner LidClosed=true debounces (60 ms in this test) then commits Closed;
        //    LidClosed=false commits immediately.
        emit_lid_properties_changed(&owner1, true);
        wait_until(
            || monitor.observed_state() == Some(LidState::Closed),
            "debounced LidClosed=true",
        );
        emit_lid_properties_changed(&owner1, false);
        wait_until(
            || monitor.observed_state() == Some(LidState::OpenOrUnknown),
            "immediate LidClosed=false",
        );

        // 5. Owner release fails open immediately; new owner triggers NameOwnerChanged re-pinning
        //    and fresh Properties.Get(true) -> Closed.
        emit_lid_properties_changed(&owner1, true);
        wait_until(
            || monitor.observed_state() == Some(LidState::Closed),
            "LidClosed=true before owner handoff",
        );
        owner1.release_name(LOGIND_SERVICE).unwrap();
        wait_until(
            || monitor.observed_state() == Some(LidState::OpenOrUnknown),
            "fail open when login1 owner leaves bus",
        );

        let owner2 = dbus::blocking::Connection::new_address(&address).unwrap();
        let owner2_thread = std::thread::spawn(move || {
            owner2
                .request_name(LOGIND_SERVICE, false, true, false)
                .unwrap();
            answer_one_lid_get(&owner2, true);
            owner2
        });
        let owner2 = owner2_thread.join().unwrap();
        wait_until(
            || monitor.observed_state() == Some(LidState::Closed),
            "re-pinned new login1 owner syncs LidClosed=true",
        );
        // Old owner's signals are now rejected after re-pinning!
        emit_lid_properties_changed(&owner1, false);
        emit_prepare_for_sleep(&owner1, false);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(
            monitor.observed_state(),
            Some(LidState::Closed),
            "signals from previous login1 owner must be rejected after re-pinning"
        );
        assert_eq!(resumes.load(Ordering::SeqCst), 1);
        // New pinned owner can fire PrepareForSleep(false) cleanly.
        emit_prepare_for_sleep(&owner2, false);
        wait_until(
            || resumes.load(Ordering::SeqCst) == 2,
            "new pinned login1 owner PrepareForSleep(false)",
        );

        // 6. Forged NameOwnerChanged from intruder must be ignored (state stays Closed).
        let forged_noc = Message::new_signal(DBUS_PATH, DBUS_INTERFACE, "NameOwnerChanged")
            .unwrap()
            .append3(LOGIND_SERVICE, owner2.unique_name().to_string(), "");
        intruder.channel().send(forged_noc).unwrap();
        let _ = intruder
            .channel()
            .read_write(Some(Duration::from_millis(10)));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            monitor.observed_state(),
            Some(LidState::Closed),
            "forged NameOwnerChanged from intruder must be rejected"
        );

        // 7. Malformed non-boolean LidClosed from real owner fails open immediately.
        {
            let mut bad_props: PropMap = std::collections::HashMap::new();
            bad_props.insert(
                LID_CLOSED_PROPERTY.to_owned(),
                Variant(Box::new(42u32) as Box<dyn dbus::arg::RefArg>),
            );
            let bad_sig =
                Message::new_signal(LOGIND_PATH, PROPERTIES_INTERFACE, "PropertiesChanged")
                    .unwrap()
                    .append3(LOGIND_MANAGER_INTERFACE, bad_props, Vec::<String>::new());
            owner2.channel().send(bad_sig).unwrap();
            let _ = owner2.channel().read_write(Some(Duration::from_millis(10)));
        }
        wait_until(
            || monitor.observed_state() == Some(LidState::OpenOrUnknown),
            "non-boolean LidClosed fails open",
        );

        // 8. Invalidated LidClosed triggers fresh Properties.Get and debounces Open -> Closed.
        let owner2_resync = std::thread::spawn(move || {
            let empty_props: PropMap = std::collections::HashMap::new();
            let inv_sig =
                Message::new_signal(LOGIND_PATH, PROPERTIES_INTERFACE, "PropertiesChanged")
                    .unwrap()
                    .append3(
                        LOGIND_MANAGER_INTERFACE,
                        empty_props,
                        vec![LID_CLOSED_PROPERTY.to_owned()],
                    );
            owner2.channel().send(inv_sig).unwrap();
            let _ = owner2.channel().read_write(Some(Duration::from_millis(10)));
            answer_one_lid_get(&owner2, true);
            owner2
        });
        let _owner2 = owner2_resync.join().unwrap();
        wait_until(
            || monitor.observed_state() == Some(LidState::Closed),
            "invalidated LidClosed re-sync commits Closed after debounce",
        );

        // 9. Dropping the bus daemon causes EOF fail-open (`is_connected == false`, `observed_state == None`).
        drop(_bus);
        wait_until(
            || !monitor.is_connected() && monitor.observed_state().is_none(),
            "bus EOF marks monitor disconnected and fails open",
        );
    }

    #[test]
    fn logind_monitor_stays_connected_on_properties_get_access_denied_and_still_delivers_resume() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let conf_path = std::env::temp_dir().join(format!(
            "irlume-mon-dbus-deny-{}-{}.conf",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let conf = r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:tmpdir=/tmp</listen>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
    <deny send_destination="org.freedesktop.login1"
          send_interface="org.freedesktop.DBus.Properties"
          send_member="Get"/>
  </policy>
</busconfig>
"#;
        std::fs::write(&conf_path, conf).expect("write private dbus deny config");
        struct RemoveOnDrop(std::path::PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _cleanup = RemoveOnDrop(conf_path.clone());

        let mut child = Command::new("dbus-daemon")
            .arg(format!("--config-file={}", conf_path.display()))
            .args(["--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn policy-restricted private dbus-daemon");
        let mut address = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut address)
            .expect("read dbus-daemon address");
        let _bus = Bus(child);
        let address = address.trim().to_owned();

        let owner = dbus::blocking::Connection::new_address(&address).unwrap();
        owner
            .request_name(LOGIND_SERVICE, false, true, false)
            .unwrap();

        let resumes = Arc::new(AtomicUsize::new(0));
        let resumes_cb = Arc::clone(&resumes);
        let monitor = LogindMonitor::spawn_at(
            address,
            Arc::new(move || {
                resumes_cb.fetch_add(1, Ordering::SeqCst);
            }),
            Duration::from_millis(60),
        )
        .expect("spawn policy-restricted monitor");

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !monitor.is_connected() {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            monitor.is_connected(),
            "AccessDenied on Properties.Get must keep monitor connected without reconnect thrash"
        );
        assert_eq!(monitor.observed_state(), Some(LidState::OpenOrUnknown));

        emit_prepare_for_sleep(&owner, false);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && resumes.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            resumes.load(Ordering::SeqCst),
            1,
            "PrepareForSleep(false) must still fire while LidClosed Properties.Get is AccessDenied"
        );
    }

    #[test]
    fn logind_monitor_retries_transient_properties_get_timeout_and_recovers_closed_state() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (_bus, address) = bus();
        let owner = dbus::blocking::Connection::new_address(&address).unwrap();
        owner
            .request_name(LOGIND_SERVICE, false, true, false)
            .unwrap();

        let resumes = Arc::new(AtomicUsize::new(0));
        let resumes_cb = Arc::clone(&resumes);
        let monitor = LogindMonitor::spawn_with_options(
            address,
            Arc::new(move || {
                resumes_cb.fetch_add(1, Ordering::SeqCst);
            }),
            MonitorOptions {
                close_debounce: Duration::from_millis(40),
                query_budget: Duration::from_millis(120),
                retry_backoff_ms: &[40, 80],
            },
        )
        .expect("spawn test monitor for transient timeout retry");

        // 1. Drain the first Properties.Get WITHOUT answering it so the initial
        //    query hits a transient timeout.
        let drop_deadline = Instant::now() + Duration::from_secs(2);
        let mut dropped_first = false;
        while Instant::now() < drop_deadline && !dropped_first {
            owner
                .channel()
                .read_write(Some(Duration::from_millis(10)))
                .unwrap();
            while let Some(msg) = owner.channel().pop_message() {
                if msg.msg_type() == dbus::message::MessageType::MethodCall
                    && msg.interface().as_deref() == Some(PROPERTIES_INTERFACE)
                    && msg.member().as_deref() == Some(PROPERTIES_GET_MEMBER)
                {
                    dropped_first = true;
                    break;
                }
            }
        }
        assert!(dropped_first, "expected initial Properties.Get request");

        // Monitor stays connected for signals while returning observed_state() == None
        // (allowing one-shot fallback instead of caching stale OpenOrUnknown).
        let wait_conn = Instant::now() + Duration::from_secs(2);
        while Instant::now() < wait_conn && !monitor.is_connected() {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            monitor.is_connected(),
            "transient Properties.Get timeout must retain signal connection"
        );
        assert_eq!(
            monitor.observed_state(),
            None,
            "unsynced monitor after transient timeout must yield None for one-shot fallback"
        );

        // PrepareForSleep(false) still delivers immediately while sync retry is pending.
        emit_prepare_for_sleep(&owner, false);
        let wait_resume = Instant::now() + Duration::from_secs(2);
        while Instant::now() < wait_resume && resumes.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(resumes.load(Ordering::SeqCst), 1);

        // 2. Answer the automatic bounded retry with LidClosed=true and verify recovery.
        answer_one_lid_get(&owner, true);
        let wait_closed = Instant::now() + Duration::from_secs(2);
        while Instant::now() < wait_closed && monitor.observed_state() != Some(LidState::Closed) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            monitor.observed_state(),
            Some(LidState::Closed),
            "bounded retry after transient timeout must recover Closed state"
        );
    }

    #[test]
    fn logind_monitor_handles_initially_ownerless_name_and_tracks_later_owner() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (_bus, address) = bus();

        // Direct unit check: under dbus 0.9.12, GetNameOwner for an unowned
        // well-known name returns Err(dbus::Error) directly from
        // send_with_reply_and_block, which must map to OwnerLookup::NoOwner.
        let probe = dbus::blocking::Connection::new_address(&address).unwrap();
        let lookup = get_name_owner(probe.channel(), Instant::now() + Duration::from_secs(2))
            .expect("NameHasNoOwner must not fail GetNameOwner");
        assert!(matches!(lookup, OwnerLookup::NoOwner));

        // Spawn monitor BEFORE anyone claims org.freedesktop.login1.
        let resumes = Arc::new(AtomicUsize::new(0));
        let resumes_cb = Arc::clone(&resumes);
        let monitor = LogindMonitor::spawn_at(
            address.clone(),
            Arc::new(move || {
                resumes_cb.fetch_add(1, Ordering::SeqCst);
            }),
            Duration::from_millis(40),
        )
        .expect("spawn monitor against initially ownerless bus");

        let wait_conn = Instant::now() + Duration::from_secs(2);
        while Instant::now() < wait_conn && !monitor.is_connected() {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            monitor.is_connected(),
            "initially ownerless org.freedesktop.login1 must stay connected without reconnect backoff"
        );
        assert_eq!(monitor.observed_state(), Some(LidState::OpenOrUnknown));

        // Now claim org.freedesktop.login1 and answer the monitor's follow-up
        // Properties.Get with LidClosed=true.
        let owner = dbus::blocking::Connection::new_address(&address).unwrap();
        let owner_thread = std::thread::spawn(move || {
            owner
                .request_name(LOGIND_SERVICE, false, true, false)
                .unwrap();
            answer_one_lid_get(&owner, true);
            emit_prepare_for_sleep(&owner, false);
            owner
        });
        let _owner = owner_thread.join().unwrap();

        let wait_closed = Instant::now() + Duration::from_secs(2);
        while Instant::now() < wait_closed
            && (monitor.observed_state() != Some(LidState::Closed)
                || resumes.load(Ordering::SeqCst) == 0)
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            monitor.observed_state(),
            Some(LidState::Closed),
            "monitor must sync LidClosed once org.freedesktop.login1 later acquires an owner"
        );
        assert_eq!(
            resumes.load(Ordering::SeqCst),
            1,
            "PrepareForSleep(false) must fire once the later owner is pinned"
        );
    }

    #[test]
    fn persistent_monitor_parks_when_idle_fires_resume_under_ignore_lid_state_and_shuts_down_cleanly(
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let _env = crate::tests::env_lock();
        let _mon_env = EnvVarGuard::unset("IRLUME_LOGIND_MONITOR");
        let _ign_env = EnvVarGuard::set("IRLUME_IGNORE_LID_STATE", "1");
        assert!(
            logind_monitor_enabled(),
            "ignore_lid_state=1 must keep LogindMonitor enabled"
        );

        let (_bus, address) = bus();
        let owner = dbus::blocking::Connection::new_address(&address).unwrap();
        owner
            .request_name(LOGIND_SERVICE, false, true, false)
            .unwrap();
        let owner_addr = address.clone();
        let server = std::thread::spawn(move || {
            answer_one_lid_get(&owner, true);
            owner
        });

        let resumes = Arc::new(AtomicUsize::new(0));
        let resumes_cb = Arc::clone(&resumes);
        let monitor = LogindMonitor::spawn_at(
            owner_addr,
            Arc::new(move || {
                resumes_cb.fetch_add(1, Ordering::SeqCst);
            }),
            Duration::from_millis(40),
        )
        .expect("spawn persistent monitor");
        let owner = server.join().unwrap();

        let sync_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < sync_deadline && monitor.observed_state() != Some(LidState::Closed) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(monitor.observed_state(), Some(LidState::Closed));
        assert_eq!(
            observe(),
            LidState::OpenOrUnknown,
            "observe() must still honor ignore_lid_state=1"
        );

        // Once synced with no pending debounce or retry, poll(2) blocks indefinitely
        // with zero idle wakeups across a 300 ms quiet window.
        std::thread::sleep(Duration::from_millis(20));
        let idle_wakeups_before = monitor.shared.0.lock().unwrap().poll_wakeups;
        std::thread::sleep(Duration::from_millis(300));
        let idle_wakeups_after = monitor.shared.0.lock().unwrap().poll_wakeups;
        assert_eq!(
            idle_wakeups_after, idle_wakeups_before,
            "idle LogindMonitor must stay blocked in poll(-1) without 200 ms timer wakeups"
        );

        // PrepareForSleep(false) wakes the parked monitor immediately and runs on_resume.
        let resume_sent = Instant::now();
        emit_prepare_for_sleep(&owner, false);
        let resume_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < resume_deadline && resumes.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(resumes.load(Ordering::SeqCst), 1);
        assert!(
            resume_sent.elapsed() < Duration::from_secs(1),
            "PrepareForSleep(false) must wake parked monitor immediately"
        );

        // Dropping while parked must signal wake_write and join cleanly without hanging.
        let drop_start = Instant::now();
        drop(monitor);
        assert!(
            drop_start.elapsed() < Duration::from_secs(1),
            "LogindMonitor::drop must wake poll(-1) and join promptly"
        );
    }
}
