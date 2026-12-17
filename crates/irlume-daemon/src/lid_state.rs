// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Read-only systemd-logind `LidClosed` query for docked closed-lid camera
//! selection.
//!
//! Connects strictly to the fixed system bus socket
//! (`unix:path=/run/dbus/system_bus_socket`), resolves the unique bus owner of
//! `org.freedesktop.login1`, sends `org.freedesktop.DBus.Properties.Get` to
//! the well-known destination `"org.freedesktop.login1"` (matching the
//! AppArmor `peer=(name=org.freedesktop.login1)` rule, #1207), and verifies
//! `reply.sender() == Some(owner.as_str())` before trusting the returned
//! boolean. Any transport failure, timeout, permission refusal, desktop host,
//! or sender mismatch fails open safely to [`LidState::OpenOrUnknown`].

use std::time::{Duration, Instant};

use dbus::arg::Variant;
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
    matches!(std::env::var("IRLUME_IGNORE_LID_STATE"), Ok(v) if v.trim() == "1")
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

fn query_system_bus_at(address: &str, deadline: Instant) -> Result<bool, &'static str> {
    // Never honor DBUS_SYSTEM_BUS_ADDRESS or a client-selected bus.
    let channel = Channel::open_private(address).map_err(|_| "open system bus failed")?;
    let hello = Message::new_method_call(DBUS_SERVICE, DBUS_PATH, DBUS_INTERFACE, "Hello")
        .map_err(|_| "build Hello message failed")?;
    let _ = bus_call(&channel, hello, deadline)?;
    query_on_channel(&channel, deadline)
}

/// Observe the current laptop lid posture from systemd-logind over the fixed
/// system D-Bus socket.
///
/// Fails open safely to [`LidState::OpenOrUnknown`] on any missing socket,
/// timeout, permission error, sender mismatch, or desktop host without a
/// closed lid, and skips D-Bus entirely when `IRLUME_IGNORE_LID_STATE=1`.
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
        // directly against a private dbus-daemon.
        LidState::OpenOrUnknown
    }
    #[cfg(not(test))]
    {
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
            assert!(
                compact.contains(&expected),
                "AppArmor profile {name} missing read-only login1 LidClosed rule"
            );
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
}
