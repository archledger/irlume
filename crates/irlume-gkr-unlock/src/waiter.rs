// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Wait until gnome-keyring is initialized, then hand it the token.
//!
//! A `--login` gnome-keyring-daemon, the one `pam_gnome_keyring auto_start`
//! starts where no socket unit exists (Fedora 43 and 44), answers every
//! `UNLOCK` and `CHANGE` with DENIED until something sends it INITIALIZE
//! (`daemon/gkd-main.c`, `daemon/control/gkd-control-server.c`). On GNOME 49
//! and later only the first Secret Service client does that, through D-Bus
//! activation, seconds after the PAM session phase has returned. So a token
//! sent once from the session phase always arrives too early.
//!
//! gnome-keyring claims `org.gnome.keyring` on the user bus inside
//! INITIALIZE, after it has tried the typed password and before it claims
//! `org.freedesktop.secrets` (`gkd-main.c`, `daemon/dbus/gkd-dbus.c`). The
//! waiter watches for that name, checks that its owner is this user's own
//! daemon, and then sends `CHANGE(token, token)`: it unlocks the login keyring
//! and proves it is keyed to the token, and a refusal records nothing. Only
//! after that succeeds does it send `UNLOCK(token)`, which clears the failed
//! typed password gnome-keyring recorded. A client's `Prompt()` handled after
//! that finds the collection unlocked and shows nothing
//! (`daemon/dbus/gkd-secret-unlock.c`).
//!
//! The check asks gnome-keyring nothing when it can avoid it. INITIALIZE runs
//! to its end before gnome-keyring's main loop answers anything, and by then
//! a session's first client may have its `Unlock` and `Prompt` queued behind
//! the name it claims next. So when the control socket's listener is the
//! owner itself (by the pid the bus reports and the socket's peer
//! credentials), as for the `--login` daemon, that match is the check, and
//! `CHANGE` is queued before INITIALIZE returns. The owner is asked for its
//! control directory only when another process listens: this user's systemd
//! manager for a socket-activated socket, which names no daemon.
//!
//! The bus is only a trigger. The token goes to the control socket and
//! nowhere else. Every call on the bus goes to the bus itself or to the name's
//! current owner and carries `NO_AUTO_START`, so the waiter never starts
//! gnome-keyring, which matters in a Plasma session where ksecretd serves
//! `org.freedesktop.secrets`.
//!
//! Everything that touches the outside world goes through [`World`], so the
//! decisions here are tested step by step against a scripted one.

use std::time::{Duration, Instant};

use irlume_common::gkr_wire::{ControlResult, Op};

/// The longest the waiter waits for gnome-keyring to initialize: gnome-keyring's
/// own `LOGIN_TIMEOUT` (`daemon/gkd-main.c`), after which an uninitialized
/// `--login` daemon exits.
pub(crate) const WAITER_BOUND: Duration = Duration::from_secs(120);

/// How long the user bus may take to accept a connection before the waiter
/// falls back to polling the control socket.
pub(crate) const BUS_GRACE: Duration = Duration::from_secs(5);

/// Pause between two attempts to connect to the user bus.
pub(crate) const BUS_RETRY: Duration = Duration::from_millis(100);

/// With no `org.gnome.keyring` owner and no control socket after this long,
/// the session has no gnome-keyring at all (a Plasma session, or Fedora 45's
/// oo7).
pub(crate) const CONTROL_GRACE: Duration = Duration::from_secs(15);

/// Pause between two `CHANGE(token, token)` attempts when there is no bus.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Longest single wait for a bus message, so a stop request is seen promptly.
pub(crate) const WAIT_SLICE: Duration = Duration::from_millis(250);

/// Pause before the owner of `org.gnome.keyring` is asked for again after an
/// attempt that failed in a way the same daemon can recover from (a timeout,
/// a `FAILED` answer, an owner that could not be identified). Such a daemon
/// keeps its name, so no owner change would ever bring it back.
pub(crate) const RETRY_AFTER: Duration = Duration::from_millis(500);

/// Outcome of asking the user bus for the current owner of `org.gnome.keyring`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnerLookup {
    /// The name is currently owned by this unique connection name.
    Owned(String),
    /// The bus confirmed the name has no owner.
    Unowned,
    /// A transient D-Bus call error (such as a reply timeout) left the owner
    /// unknown while the bus connection stayed up; retry after [`RETRY_AFTER`].
    Retry,
}

/// What the waiter observed about the owner of `org.gnome.keyring`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Identity {
    /// The owner reports this user's control directory, and its pid is known.
    Serves { owner_pid: u32 },
    /// The owner reports another control directory, or none.
    Mismatch { owner_pid: u32 },
    /// The owner left the bus, or its pid could not be read.
    Gone,
    /// The identity lookup failed transiently (for example, a D-Bus reply
    /// timeout while gnome-keyring is still initializing); retry after
    /// [`RETRY_AFTER`].
    Retry,
}

/// Which control-socket listener may receive the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expect {
    /// The process that owns `org.gnome.keyring` itself: a daemon that
    /// listens on its own control socket, as `--login` does.
    Owner { owner_pid: u32 },
    /// The process that owns `org.gnome.keyring`, or this user's systemd
    /// manager when the socket is socket-activated (the manager listens on
    /// the daemon's behalf). Only for an owner that reported this user's
    /// control directory.
    OwnerOrManager { owner_pid: u32 },
    /// Exactly the listener an earlier request on this path reached.
    Peer(u32),
    /// Any listener running as this user: the fallback without a bus, where
    /// no owner can be named. It is the check the helper made before the
    /// waiter existed.
    AnyPeer,
}

impl Expect {
    /// Whether a listener with this pid and uid may receive the token.
    /// `is_manager` says whether a pid is the user's systemd manager.
    pub(crate) fn accepts(
        self,
        peer_pid: u32,
        peer_uid: u32,
        uid: u32,
        is_manager: impl Fn(u32) -> bool,
    ) -> bool {
        if peer_uid != uid || peer_pid == 0 {
            return false;
        }
        match self {
            Expect::Owner { owner_pid } => peer_pid == owner_pid,
            Expect::OwnerOrManager { owner_pid } => peer_pid == owner_pid || is_manager(peer_pid),
            Expect::Peer(pid) => peer_pid == pid,
            Expect::AnyPeer => true,
        }
    }
}

/// The result of one control-socket request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sent {
    /// The listener was the expected one and answered.
    Answered {
        result: ControlResult,
        peer_pid: u32,
    },
    /// The listener was not the expected one; nothing was written.
    PeerMismatch { peer_pid: u32 },
    /// No listener or peer check failed before any request was written.
    Unreachable,
    /// Connected to a verified listener and started the control-socket call,
    /// but the reply was lost, malformed, or timed out (delivery uncertain).
    TransportUncertain,
}

/// The user bus went away while the waiter was using it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BusLost;

/// A progress report to the helper's parent, which leaves as soon as it
/// has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Waiting,
    Delivered,
    Failed,
}

/// Everything the waiter needs from outside itself.
pub(crate) trait World {
    fn now(&self) -> Instant;
    /// SIGTERM, SIGHUP or SIGALRM arrived.
    fn stop_requested(&self) -> bool;
    /// `login.keyring` is still there: `UNLOCK` would create it otherwise.
    fn keyring_exists(&self) -> bool;
    /// Something is at `<runtime>/keyring/control`.
    fn control_socket_exists(&self) -> bool;
    fn sleep(&mut self, pause: Duration);
    fn log(&mut self, event: Event);
    fn report(&mut self, status: Status);
    /// One attempt to connect to the user bus and subscribe to owner
    /// changes of `org.gnome.keyring`.
    fn connect_bus(&mut self) -> Result<(), BusLost>;
    /// The current owner of `org.gnome.keyring`, as a unique name.
    fn owner(&mut self) -> Result<OwnerLookup, BusLost>;
    /// Wait up to `timeout` for the owner to change: `Some(Some(owner))` for
    /// a new owner, `Some(None)` when the name was released, `None` when
    /// nothing changed.
    fn next_owner_change(&mut self, timeout: Duration) -> Result<Option<Option<String>>, BusLost>;
    /// The pid of `owner`, a unique name, as the bus itself reports it;
    /// `None` when it left the bus or its pid could not be read.
    fn owner_pid(&mut self, owner: &str) -> Option<u32>;
    /// The owner's pid, and whether it reports this user's control
    /// directory: a call gnome-keyring answers from its main loop.
    fn identify(&mut self, owner: &str) -> Identity;
    /// Connect to the control socket, check its listener against `expect`,
    /// and only then send `op` with `args`.
    fn send(&mut self, op: Op, args: &[&[u8]], expect: Expect) -> Sent;
}

/// Fixed inputs of one wait.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Plan {
    /// When the helper started: the session line's moment.
    pub(crate) started: Instant,
    /// When to give up, counted from `started`.
    pub(crate) bound: Duration,
    /// The target user.
    pub(crate) uid: u32,
}

impl Plan {
    fn deadline(&self) -> Instant {
        self.started + self.bound
    }

    fn control_deadline(&self) -> Instant {
        self.started + CONTROL_GRACE.min(self.bound)
    }

    fn bus_deadline(&self) -> Instant {
        self.started + BUS_GRACE.min(self.bound)
    }

    fn bound_secs(&self) -> u64 {
        self.bound.as_secs()
    }
}

/// How one wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// `CHANGE(token, token)` succeeded; best-effort `UNLOCK(token)` followed
    /// when time remained before the bound and no stop was requested.
    Delivered { after_ms: u64, daemon_pid: u32 },
    /// This user's gnome-keyring, identity checked, refused
    /// `CHANGE(token, token)`: the login keyring is keyed to something else.
    Stale { daemon_pid: u32 },
    /// gnome-keyring had no verified owner or reachable listener within the bound.
    GaveUp { bound_secs: u64 },
    /// At least one control-socket attempt was answered without unlocking before timeout.
    GaveUpRefused { bound_secs: u64, replies: u64 },
    /// At least one control-socket call had an unconfirmed transport error before timeout.
    GaveUpUncertain { bound_secs: u64, attempts: u64 },
    /// No gnome-keyring in this session.
    NoGnomeKeyring,
    /// `login.keyring` disappeared while waiting.
    KeyringMissing,
    /// SIGTERM, SIGHUP or SIGALRM stopped the wait.
    Stopped,
}

impl Outcome {
    /// The exit status in `--foreground` mode.
    pub(crate) fn exit_code(self) -> u8 {
        match self {
            Outcome::Delivered { .. } => 0,
            Outcome::KeyringMissing => 1,
            Outcome::GaveUp { .. }
            | Outcome::GaveUpRefused { .. }
            | Outcome::GaveUpUncertain { .. }
            | Outcome::Stopped => 3,
            Outcome::Stale { .. } => 4,
            Outcome::NoGnomeKeyring => 5,
        }
    }

    fn status(self) -> Status {
        match self {
            Outcome::Delivered { .. } => Status::Delivered,
            _ => Status::Failed,
        }
    }

    fn event(self) -> Event {
        match self {
            Outcome::Delivered {
                after_ms,
                daemon_pid,
            } => Event::Delivered {
                after_ms,
                daemon_pid,
            },
            Outcome::Stale { daemon_pid } => Event::Stale { daemon_pid },
            Outcome::GaveUp { bound_secs } => Event::GaveUp { bound_secs },
            Outcome::GaveUpRefused {
                bound_secs,
                replies,
            } => Event::GaveUpRefused {
                bound_secs,
                replies,
            },
            Outcome::GaveUpUncertain {
                bound_secs,
                attempts,
            } => Event::GaveUpUncertain {
                bound_secs,
                attempts,
            },
            Outcome::NoGnomeKeyring => Event::NoGnomeKeyring,
            Outcome::KeyringMissing => Event::KeyringMissing,
            Outcome::Stopped => Event::Stopped,
        }
    }
}

/// Syslog priority of an [`Event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    Info,
    Notice,
    Warning,
}

/// The journal catalog. Every field is a number; the text around them is
/// fixed. Neither the token, nor its length, nor any password ever appears
/// here (a test reads this enum's source to keep it that way).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event {
    Waiting {
        bound_secs: u64,
        uid: u32,
    },
    Delivered {
        after_ms: u64,
        daemon_pid: u32,
    },
    Stale {
        daemon_pid: u32,
    },
    GaveUp {
        bound_secs: u64,
    },
    GaveUpRefused {
        bound_secs: u64,
        replies: u64,
    },
    GaveUpUncertain {
        bound_secs: u64,
        attempts: u64,
    },
    NoGnomeKeyring,
    IdentityMismatch {
        owner_pid: u32,
        peer_pid: Option<u32>,
    },
    NoBus,
    KeyringMissing,
    Stopped,
}

impl Event {
    pub(crate) fn level(self) -> Level {
        match self {
            Event::Waiting { .. } | Event::Delivered { .. } => Level::Info,
            Event::GaveUp { .. }
            | Event::GaveUpRefused { .. }
            | Event::GaveUpUncertain { .. }
            | Event::NoGnomeKeyring
            | Event::NoBus
            | Event::Stopped => Level::Notice,
            Event::Stale { .. } | Event::IdentityMismatch { .. } | Event::KeyringMissing => {
                Level::Warning
            }
        }
    }

    pub(crate) fn text(self) -> String {
        match self {
            Event::Waiting { bound_secs, uid } => format!(
                "waiting up to {bound_secs} s for gnome-keyring to initialize (uid {uid})"
            ),
            Event::Delivered {
                after_ms,
                daemon_pid,
            } => format!(
                "credential delivered {after_ms} ms after the session line (gnome-keyring pid {daemon_pid})"
            ),
            Event::Stale { daemon_pid } => format!(
                "the login keyring is not keyed to the supplied credential (gnome-keyring pid {daemon_pid}); \
                 nothing was sent that gnome-keyring would remember. Check the keyring setup"
            ),
            Event::GaveUp { bound_secs } => format!(
                "gnome-keyring had no reachable owner within {bound_secs} s (not a GNOME session?); \
                 delivery not confirmed before timeout"
            ),
            Event::GaveUpRefused {
                bound_secs,
                replies,
            } => format!(
                "gnome-keyring answered {replies} delivery attempt(s) without unlocking within {bound_secs} s; \
                 delivery not confirmed before timeout"
            ),
            Event::GaveUpUncertain {
                bound_secs,
                attempts,
            } => format!(
                "control-socket reply was not received on {attempts} attempt(s) within {bound_secs} s; \
                 delivery not confirmed before timeout"
            ),
            Event::NoGnomeKeyring => "no gnome-keyring in this session; nothing was sent. On \
                 Fedora 45 (oo7) a token arm does not carry over; keep the sealed token, \
                 since token disarm is unavailable"
                .to_string(),
            Event::IdentityMismatch {
                owner_pid,
                peer_pid: Some(peer_pid),
            } => format!(
                "the org.gnome.keyring owner (pid {owner_pid}) does not match this user's control \
                 socket (listener pid {peer_pid}); not sent"
            ),
            Event::IdentityMismatch {
                owner_pid,
                peer_pid: None,
            } => format!(
                "the org.gnome.keyring owner (pid {owner_pid}) does not serve this user's control \
                 directory; not sent"
            ),
            Event::NoBus => "no user bus; polling the control socket instead".to_string(),
            Event::KeyringMissing => {
                "the login keyring was removed while waiting; nothing was sent".to_string()
            }
            Event::Stopped => "stopped by a signal before delivery; nothing was sent".to_string(),
        }
    }
}

/// What to do after a `CHANGE(token, token)` sent to an owner that is the
/// control socket's listener, or whose control directory matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AfterChange {
    /// The keyring is unlocked and keyed to the token: follow with `UNLOCK`
    /// to the same listener.
    Unlock { peer_pid: u32 },
    /// A verified gnome-keyring refused the token. Send nothing more:
    /// an `UNLOCK` now would be recorded, and gnome-keyring would re-key the
    /// keyring to that stale token at the next prompted unlock.
    Stale { peer_pid: u32 },
    /// The listener is not the owner's: treat the name as unowned.
    Mismatch { peer_pid: u32 },
    /// No verdict (no listener, FAILED, a timeout): ask for the current
    /// owner again after [`RETRY_AFTER`] and try it.
    Retry,
}

/// The decision after one `CHANGE(token, token)`.
pub(crate) fn after_change(sent: Sent) -> AfterChange {
    match sent {
        Sent::Answered {
            result: ControlResult::Ok,
            peer_pid,
        } => AfterChange::Unlock { peer_pid },
        Sent::Answered {
            result: ControlResult::Denied,
            peer_pid,
        } => AfterChange::Stale { peer_pid },
        Sent::Answered {
            result: ControlResult::Failed | ControlResult::NoDaemon | ControlResult::Unknown(_),
            ..
        } => AfterChange::Retry,
        Sent::PeerMismatch { peer_pid } => AfterChange::Mismatch { peer_pid },
        Sent::Unreachable | Sent::TransportUncertain => AfterChange::Retry,
    }
}

/// Tracks what actually happened over the control socket before the wait
/// deadline expired so the timeout log distinguishes missing owners from
/// answered refusals and unconfirmed transport failures.
#[derive(Default, Clone, Copy)]
struct TimeoutTracker {
    refused_replies: u64,
    uncertain_attempts: u64,
}

impl TimeoutTracker {
    fn record(&mut self, sent: Sent) {
        match sent {
            Sent::Answered {
                result: ControlResult::Ok,
                ..
            }
            | Sent::PeerMismatch { .. }
            | Sent::Unreachable => {}
            Sent::Answered { .. } => {
                self.refused_replies = self.refused_replies.saturating_add(1);
            }
            Sent::TransportUncertain => {
                self.uncertain_attempts = self.uncertain_attempts.saturating_add(1);
            }
        }
    }

    fn gave_up(&self, bound_secs: u64) -> Outcome {
        if self.uncertain_attempts > 0 {
            Outcome::GaveUpUncertain {
                bound_secs,
                attempts: self.uncertain_attempts,
            }
        } else if self.refused_replies > 0 {
            Outcome::GaveUpRefused {
                bound_secs,
                replies: self.refused_replies,
            }
        } else {
            Outcome::GaveUp { bound_secs }
        }
    }
}

/// One attempt at an owner.
enum Attempt {
    Done(Outcome),
    Mismatch {
        owner_pid: u32,
        peer_pid: Option<u32>,
    },
    Retry,
}

/// Wait, deliver, log the outcome and report it to the parent.
pub(crate) fn run(world: &mut impl World, token: &[u8], plan: &Plan) -> Outcome {
    let outcome = wait_and_deliver(world, token, plan);
    world.log(outcome.event());
    world.report(outcome.status());
    outcome
}

fn deadline_outcome(
    world: &impl World,
    plan: &Plan,
    tracker: &TimeoutTracker,
) -> Result<Instant, Outcome> {
    let now = world.now();
    if now >= plan.control_deadline() && !world.control_socket_exists() {
        return Err(Outcome::NoGnomeKeyring);
    }
    if now >= plan.deadline() {
        return Err(tracker.gave_up(plan.bound_secs()));
    }
    Ok(now)
}

fn wait_and_deliver(world: &mut impl World, token: &[u8], plan: &Plan) -> Outcome {
    let mut tracker = TimeoutTracker::default();
    loop {
        if world.stop_requested() {
            return Outcome::Stopped;
        }
        if world.connect_bus().is_ok() {
            return on_bus(world, token, plan, &mut tracker);
        }
        let now = world.now();
        let Some(remaining) = plan
            .bus_deadline()
            .checked_duration_since(now)
            .filter(|d| !d.is_zero())
        else {
            return poll_control(world, token, plan, &mut tracker);
        };
        world.sleep(BUS_RETRY.min(remaining));
        if world.now() >= plan.bus_deadline() {
            return poll_control(world, token, plan, &mut tracker);
        }
    }
}

/// Wait for `org.gnome.keyring` to gain an owner that is this user's
/// gnome-keyring, then deliver.
fn on_bus(
    world: &mut impl World,
    token: &[u8],
    plan: &Plan,
    tracker: &mut TimeoutTracker,
) -> Outcome {
    if let Err(outcome) = deadline_outcome(world, plan, tracker) {
        return outcome;
    }
    // When to ask for the current owner again after a retryable failure. An
    // identity mismatch is not retried: only an owner change can end it.
    let mut retry_at: Option<Instant> = None;
    // Subscribed in `connect_bus` first, then look: an owner that appears in
    // between is seen either here or as a queued signal. A transient lookup
    // error (such as a reply timeout) schedules a retry instead of assuming
    // unowned, because an already-present owner will emit no signal.
    let mut owner = match world.owner() {
        Ok(OwnerLookup::Owned(owner)) => Some(owner),
        Ok(OwnerLookup::Unowned) => None,
        Ok(OwnerLookup::Retry) => {
            retry_at = Some(world.now() + RETRY_AFTER);
            None
        }
        Err(BusLost) => return poll_control(world, token, plan, tracker),
    };
    let mut mismatch_logged = false;
    let mut waiting = false;
    loop {
        if world.stop_requested() {
            return Outcome::Stopped;
        }
        if let Err(outcome) = deadline_outcome(world, plan, tracker) {
            return outcome;
        }
        if let Some(name) = owner.take() {
            match try_owner(world, token, &name, plan, tracker) {
                Attempt::Done(outcome) => return outcome,
                Attempt::Mismatch {
                    owner_pid,
                    peer_pid,
                } => {
                    if !mismatch_logged {
                        world.log(Event::IdentityMismatch {
                            owner_pid,
                            peer_pid,
                        });
                        mismatch_logged = true;
                    }
                }
                Attempt::Retry => retry_at = Some(world.now() + RETRY_AFTER),
            }
        }
        if !waiting {
            world.log(Event::Waiting {
                bound_secs: plan.bound_secs(),
                uid: plan.uid,
            });
            world.report(Status::Waiting);
            waiting = true;
        }
        let now = match deadline_outcome(world, plan, tracker) {
            Ok(now) => now,
            Err(outcome) => return outcome,
        };
        if retry_at.is_some_and(|at| now >= at) {
            retry_at = None;
            owner = match world.owner() {
                Ok(OwnerLookup::Owned(current)) => Some(current),
                Ok(OwnerLookup::Unowned) => None,
                Ok(OwnerLookup::Retry) => {
                    retry_at = Some(world.now() + RETRY_AFTER);
                    None
                }
                Err(BusLost) => return poll_control(world, token, plan, tracker),
            };
            continue;
        }
        let Some(remaining) = plan
            .deadline()
            .checked_duration_since(now)
            .filter(|d| !d.is_zero())
        else {
            return tracker.gave_up(plan.bound_secs());
        };
        let mut slice = WAIT_SLICE.min(remaining);
        if let Some(at) = retry_at {
            let Some(until_retry) = at.checked_duration_since(now).filter(|d| !d.is_zero()) else {
                continue;
            };
            slice = slice.min(until_retry);
        }
        match world.next_owner_change(slice) {
            Ok(Some(change)) => {
                owner = change;
                retry_at = None;
            }
            Ok(None) => {}
            Err(BusLost) => return poll_control(world, token, plan, tracker),
        }
    }
}

fn try_owner(
    world: &mut impl World,
    token: &[u8],
    owner: &str,
    plan: &Plan,
    tracker: &mut TimeoutTracker,
) -> Attempt {
    // The bus answers at once; gnome-keyring answers nothing before
    // INITIALIZE has returned to its main loop.
    let Some(owner_pid) = world.owner_pid(owner) else {
        return Attempt::Retry;
    };
    if let Err(outcome) = deadline_outcome(world, plan, tracker) {
        return Attempt::Done(outcome);
    }
    if !world.keyring_exists() {
        return Attempt::Done(Outcome::KeyringMissing);
    }
    // A listener that is the owner itself serves this user's control socket
    // by definition, so nothing more is asked of it (the module comment).
    let sent = match world.send(Op::Change, &[token, token], Expect::Owner { owner_pid }) {
        // Another process listens, and nothing was written: the user's
        // systemd manager for a socket-activated socket, which names no
        // daemon, so the owner must first report this user's control
        // directory.
        Sent::PeerMismatch { .. } => {
            if let Err(outcome) = deadline_outcome(world, plan, tracker) {
                return Attempt::Done(outcome);
            }
            match world.identify(owner) {
                Identity::Serves { owner_pid: checked } if checked == owner_pid => {
                    if let Err(outcome) = deadline_outcome(world, plan, tracker) {
                        return Attempt::Done(outcome);
                    }
                    world.send(
                        Op::Change,
                        &[token, token],
                        Expect::OwnerOrManager { owner_pid },
                    )
                }
                Identity::Mismatch { owner_pid } => {
                    return Attempt::Mismatch {
                        owner_pid,
                        peer_pid: None,
                    }
                }
                // Gone, transiently unreachable (timeout), or the name changed hands meanwhile.
                Identity::Serves { .. } | Identity::Gone | Identity::Retry => {
                    return Attempt::Retry
                }
            }
        }
        sent => sent,
    };
    tracker.record(sent);
    match after_change(sent) {
        AfterChange::Unlock { peer_pid } => {
            // The CHANGE already unlocked the keyring; this UNLOCK only clears
            // the typed password gnome-keyring recorded as a failed login
            // secret, so its answer changes nothing here and it is skipped once
            // stopped or past the wait deadline.
            maybe_cleanup_unlock(world, token, plan, peer_pid);
            Attempt::Done(delivered(world, plan, owner_pid))
        }
        AfterChange::Stale { .. } => Attempt::Done(Outcome::Stale {
            daemon_pid: owner_pid,
        }),
        AfterChange::Mismatch { peer_pid } => Attempt::Mismatch {
            owner_pid,
            peer_pid: Some(peer_pid),
        },
        AfterChange::Retry => Attempt::Retry,
    }
}

/// Without a bus nothing names the daemon or says when it is initialized, so
/// ask it directly: `CHANGE(token, token)` records nothing when it is refused,
/// so repeating it is harmless, and one best-effort `UNLOCK` follows its
/// success when time remains and no stop was requested. This unlocks
/// eventually, but a prompt a client already put on screen stays up.
fn poll_control(
    world: &mut impl World,
    token: &[u8],
    plan: &Plan,
    tracker: &mut TimeoutTracker,
) -> Outcome {
    world.log(Event::NoBus);
    let mut waiting = false;
    loop {
        if world.stop_requested() {
            return Outcome::Stopped;
        }
        if let Err(outcome) = deadline_outcome(world, plan, tracker) {
            return outcome;
        }
        if !world.keyring_exists() {
            return Outcome::KeyringMissing;
        }
        let sent = world.send(Op::Change, &[token, token], Expect::AnyPeer);
        if let Sent::Answered {
            result: ControlResult::Ok,
            peer_pid,
        } = sent
        {
            maybe_cleanup_unlock(world, token, plan, peer_pid);
            return delivered(world, plan, peer_pid);
        }
        tracker.record(sent);
        if !waiting {
            world.report(Status::Waiting);
            waiting = true;
        }
        let now = match deadline_outcome(world, plan, tracker) {
            Ok(now) => now,
            Err(outcome) => return outcome,
        };
        let Some(remaining) = plan
            .deadline()
            .checked_duration_since(now)
            .filter(|d| !d.is_zero())
        else {
            return tracker.gave_up(plan.bound_secs());
        };
        world.sleep(POLL_INTERVAL.min(remaining));
    }
}

fn maybe_cleanup_unlock(world: &mut impl World, token: &[u8], plan: &Plan, peer_pid: u32) {
    if world.stop_requested() || world.now() >= plan.deadline() {
        return;
    }
    let _ = world.send(Op::Unlock, &[token], Expect::Peer(peer_pid));
}

fn delivered(world: &impl World, plan: &Plan, daemon_pid: u32) -> Outcome {
    let after = world.now().saturating_duration_since(plan.started);
    Outcome::Delivered {
        after_ms: u64::try_from(after.as_millis()).unwrap_or(u64::MAX),
        daemon_pid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const TOKEN: &[u8] = b"fake-waiter-token-0000";
    const UID: u32 = 1234;
    const DAEMON: u32 = 4242;
    const OWNER: &str = ":1.7";

    /// A scripted world on a virtual clock that only moves when the waiter
    /// sleeps or waits.
    struct Script {
        start: Instant,
        now: Instant,
        /// Offset at which `connect_bus` starts to succeed; `None` for never.
        bus_from: Option<Duration>,
        /// Offset at which the bus breaks.
        bus_lost_at: Option<Duration>,
        owner_at_start: Option<String>,
        /// Scripted `owner()` responses before falling back to `owner_at_start`.
        owner_lookups: VecDeque<Result<OwnerLookup, BusLost>>,
        /// Owner changes, each at an offset.
        changes: VecDeque<(Duration, Option<String>)>,
        identities: Vec<(String, Identity)>,
        /// Scripted `identify()` outcomes before falling back to `identities`.
        identify_replies: VecDeque<Identity>,
        /// Replies to `send`, in order; `Unreachable` once they run out.
        replies: VecDeque<Sent>,
        /// Extra clock advance applied to each `send` (default 5 ms).
        send_duration: Duration,
        /// Extra clock advance applied to each `sleep` to simulate oversleep.
        sleep_overshoot: Duration,
        control_socket: bool,
        keyring: bool,
        stop_at: Option<Duration>,
        sent: Vec<(Op, usize, Expect)>,
        /// Offset at which each `send` started.
        send_started_at: Vec<Duration>,
        /// How many times an owner was asked for its control directory.
        identified: usize,
        logs: Vec<Event>,
        reports: Vec<Status>,
    }

    impl Script {
        fn new() -> Self {
            let start = Instant::now();
            Script {
                start,
                now: start,
                bus_from: Some(Duration::ZERO),
                bus_lost_at: None,
                owner_at_start: None,
                owner_lookups: VecDeque::new(),
                changes: VecDeque::new(),
                identities: Vec::new(),
                identify_replies: VecDeque::new(),
                replies: VecDeque::new(),
                send_duration: Duration::from_millis(5),
                sleep_overshoot: Duration::ZERO,
                control_socket: true,
                keyring: true,
                stop_at: None,
                sent: Vec::new(),
                send_started_at: Vec::new(),
                identified: 0,
                logs: Vec::new(),
                reports: Vec::new(),
            }
        }

        fn plan(&self) -> Plan {
            Plan {
                started: self.start,
                bound: WAITER_BOUND,
                uid: UID,
            }
        }

        fn elapsed(&self) -> Duration {
            self.now - self.start
        }

        fn serves(mut self, owner: &str, pid: u32) -> Self {
            self.identities
                .push((owner.into(), Identity::Serves { owner_pid: pid }));
            self
        }

        fn reply(mut self, sent: Sent) -> Self {
            self.replies.push_back(sent);
            self
        }

        fn change_at(mut self, secs: f64, owner: Option<&str>) -> Self {
            self.changes
                .push_back((Duration::from_secs_f64(secs), owner.map(str::to_string)));
            self
        }

        fn run(&mut self) -> Outcome {
            let plan = self.plan();
            run(self, TOKEN, &plan)
        }

        fn ops(&self) -> Vec<(Op, Expect)> {
            self.sent.iter().map(|(op, _, e)| (*op, *e)).collect()
        }
    }

    fn answered(result: ControlResult) -> Sent {
        Sent::Answered {
            result,
            peer_pid: DAEMON,
        }
    }

    impl World for Script {
        fn now(&self) -> Instant {
            self.now
        }
        fn stop_requested(&self) -> bool {
            self.stop_at.is_some_and(|at| self.elapsed() >= at)
        }
        fn keyring_exists(&self) -> bool {
            self.keyring
        }
        fn control_socket_exists(&self) -> bool {
            self.control_socket
        }
        fn sleep(&mut self, pause: Duration) {
            assert!(!pause.is_zero(), "a zero sleep would spin");
            self.now += pause + self.sleep_overshoot;
        }
        fn log(&mut self, event: Event) {
            self.logs.push(event);
        }
        fn report(&mut self, status: Status) {
            self.reports.push(status);
        }
        fn connect_bus(&mut self) -> Result<(), BusLost> {
            match self.bus_from {
                Some(at) if self.elapsed() >= at => Ok(()),
                _ => Err(BusLost),
            }
        }
        fn owner(&mut self) -> Result<OwnerLookup, BusLost> {
            if let Some(next) = self.owner_lookups.pop_front() {
                return next;
            }
            Ok(match self.owner_at_start.clone() {
                Some(owner) => OwnerLookup::Owned(owner),
                None => OwnerLookup::Unowned,
            })
        }
        fn next_owner_change(
            &mut self,
            timeout: Duration,
        ) -> Result<Option<Option<String>>, BusLost> {
            assert!(!timeout.is_zero(), "a zero wait would spin");
            let until = self.elapsed() + timeout;
            if let Some(lost) = self.bus_lost_at {
                if lost <= until {
                    self.now = self.start + lost.max(self.elapsed());
                    return Err(BusLost);
                }
            }
            match self.changes.front() {
                Some((at, _)) if *at <= until => {
                    let (at, owner) = self.changes.pop_front().unwrap();
                    self.now = self.start + at.max(self.elapsed());
                    // `owner()` answers with the current owner from now on.
                    self.owner_at_start.clone_from(&owner);
                    Ok(Some(owner))
                }
                _ => {
                    self.now = self.start + until;
                    Ok(None)
                }
            }
        }
        fn owner_pid(&mut self, owner: &str) -> Option<u32> {
            match self.identities.iter().find(|(name, _)| name == owner) {
                Some((_, Identity::Serves { owner_pid } | Identity::Mismatch { owner_pid })) => {
                    Some(*owner_pid)
                }
                Some((_, Identity::Gone | Identity::Retry)) | None => None,
            }
        }
        fn identify(&mut self, owner: &str) -> Identity {
            self.identified += 1;
            if let Some(next) = self.identify_replies.pop_front() {
                return next;
            }
            self.identities
                .iter()
                .find(|(name, _)| name == owner)
                .map(|(_, id)| id.clone())
                .unwrap_or(Identity::Gone)
        }
        fn send(&mut self, op: Op, args: &[&[u8]], expect: Expect) -> Sent {
            assert!(args.iter().all(|a| *a == TOKEN), "only the token is sent");
            self.send_started_at.push(self.elapsed());
            self.sent.push((op, args.len(), expect));
            self.now += self.send_duration;
            self.replies.pop_front().unwrap_or(Sent::Unreachable)
        }
    }

    #[test]
    fn after_change_decides_each_reply() {
        use ControlResult as R;
        let cases = [
            (answered(R::Ok), AfterChange::Unlock { peer_pid: DAEMON }),
            (answered(R::Denied), AfterChange::Stale { peer_pid: DAEMON }),
            (answered(R::Failed), AfterChange::Retry),
            (answered(R::NoDaemon), AfterChange::Retry),
            (answered(R::Unknown(9)), AfterChange::Retry),
            (
                Sent::PeerMismatch { peer_pid: 77 },
                AfterChange::Mismatch { peer_pid: 77 },
            ),
            (Sent::Unreachable, AfterChange::Retry),
        ];
        for (sent, want) in cases {
            assert_eq!(after_change(sent), want, "{sent:?}");
        }
    }

    #[test]
    fn expect_admits_only_the_named_listener_of_this_user() {
        let manager = |pid| pid == 99;
        let owner = Expect::OwnerOrManager { owner_pid: DAEMON };
        assert!(owner.accepts(DAEMON, UID, UID, manager));
        assert!(
            owner.accepts(99, UID, UID, manager),
            "socket activation: the manager listens"
        );
        assert!(!owner.accepts(55, UID, UID, manager), "a third process");
        assert!(!owner.accepts(DAEMON, 0, UID, manager), "another uid");
        assert!(!owner.accepts(0, UID, UID, |_| true), "no pid at all");
        let itself = Expect::Owner { owner_pid: DAEMON };
        assert!(itself.accepts(DAEMON, UID, UID, manager));
        assert!(
            !itself.accepts(99, UID, UID, manager),
            "the manager only after the directory check"
        );
        assert!(!itself.accepts(DAEMON, 0, UID, manager), "another uid");
        assert!(Expect::Peer(55).accepts(55, UID, UID, |_| false));
        assert!(!Expect::Peer(55).accepts(56, UID, UID, |_| true));
        assert!(Expect::AnyPeer.accepts(56, UID, UID, |_| false));
        assert!(!Expect::AnyPeer.accepts(56, UID + 1, UID, |_| true));
    }

    #[test]
    fn an_unowned_name_is_waited_for_until_the_bound() {
        let mut w = Script::new();
        let outcome = w.run();
        assert_eq!(
            outcome,
            Outcome::GaveUp {
                bound_secs: WAITER_BOUND.as_secs()
            }
        );
        assert!(w.sent.is_empty(), "nothing is sent without an owner");
        assert_eq!(w.elapsed(), WAITER_BOUND);
        assert_eq!(w.reports, [Status::Waiting, Status::Failed]);
        assert_eq!(
            w.logs,
            [
                Event::Waiting {
                    bound_secs: 120,
                    uid: UID
                },
                Event::GaveUp { bound_secs: 120 }
            ]
        );
        assert_eq!(outcome.exit_code(), 3);
    }

    #[test]
    fn a_verified_owner_gets_change_then_unlock() {
        let mut w = Script::new()
            .change_at(2.0, Some(OWNER))
            .serves(OWNER, DAEMON)
            .reply(answered(ControlResult::Ok))
            .reply(answered(ControlResult::Ok));
        let outcome = w.run();
        assert!(
            matches!(outcome, Outcome::Delivered { after_ms, daemon_pid: DAEMON } if (2000..2100).contains(&after_ms)),
            "{outcome:?}"
        );
        assert_eq!(
            w.ops(),
            [
                (Op::Change, Expect::Owner { owner_pid: DAEMON }),
                (Op::Unlock, Expect::Peer(DAEMON)),
            ]
        );
        assert_eq!(
            w.identified, 0,
            "a listener that is the owner is not asked for its directory"
        );
        assert_eq!(w.sent[0].1, 2, "CHANGE carries the token twice");
        assert_eq!(w.sent[1].1, 1, "UNLOCK carries it once");
        assert_eq!(w.reports, [Status::Waiting, Status::Delivered]);
        assert_eq!(outcome.exit_code(), 0);
    }

    /// A socket-activated socket: the user's systemd manager listens, so the
    /// owner is asked for its control directory, and the token goes to the
    /// manager's socket only once the owner reports this user's.
    #[test]
    fn a_manager_listener_is_sent_to_after_the_owner_reports_this_directory() {
        const MANAGER: u32 = 99;
        let mut w = Script::new()
            .change_at(2.0, Some(OWNER))
            .serves(OWNER, DAEMON)
            .reply(Sent::PeerMismatch { peer_pid: MANAGER })
            .reply(Sent::Answered {
                result: ControlResult::Ok,
                peer_pid: MANAGER,
            })
            .reply(Sent::Answered {
                result: ControlResult::Ok,
                peer_pid: MANAGER,
            });
        let outcome = w.run();
        assert!(
            matches!(
                outcome,
                Outcome::Delivered {
                    daemon_pid: DAEMON,
                    ..
                }
            ),
            "{outcome:?}"
        );
        assert_eq!(
            w.ops(),
            [
                (Op::Change, Expect::Owner { owner_pid: DAEMON }),
                (Op::Change, Expect::OwnerOrManager { owner_pid: DAEMON }),
                (Op::Unlock, Expect::Peer(MANAGER)),
            ]
        );
        assert_eq!(w.identified, 1);

        // An owner that reports another directory gets nothing more.
        let mut w = Script::new()
            .change_at(2.0, Some(OWNER))
            .reply(Sent::PeerMismatch { peer_pid: MANAGER });
        w.identities
            .push((OWNER.into(), Identity::Mismatch { owner_pid: DAEMON }));
        let outcome = w.run();
        assert!(matches!(outcome, Outcome::GaveUp { .. }), "{outcome:?}");
        assert_eq!(w.ops(), [(Op::Change, Expect::Owner { owner_pid: DAEMON })]);
        assert!(w.logs.contains(&Event::IdentityMismatch {
            owner_pid: DAEMON,
            peer_pid: None
        }));
    }

    #[test]
    fn an_owner_present_at_start_is_delivered_to_before_any_waiting() {
        let mut w = Script::new()
            .serves(OWNER, DAEMON)
            .reply(answered(ControlResult::Ok))
            .reply(answered(ControlResult::Ok));
        w.owner_at_start = Some(OWNER.into());
        assert!(matches!(w.run(), Outcome::Delivered { .. }));
        assert_eq!(w.reports, [Status::Delivered], "no waiting report first");
        assert!(!w.logs.iter().any(|e| matches!(e, Event::Waiting { .. })));
    }

    #[test]
    fn a_denied_change_from_a_verified_owner_is_stale_and_ends_the_sending() {
        let mut w = Script::new()
            .change_at(1.0, Some(OWNER))
            .serves(OWNER, DAEMON)
            .reply(answered(ControlResult::Denied));
        let outcome = w.run();
        assert_eq!(outcome, Outcome::Stale { daemon_pid: DAEMON });
        assert_eq!(
            w.ops(),
            [(Op::Change, Expect::Owner { owner_pid: DAEMON })],
            "no UNLOCK after a stale CHANGE"
        );
        assert_eq!(w.logs.last(), Some(&Event::Stale { daemon_pid: DAEMON }));
        assert_eq!(outcome.exit_code(), 4);
        assert_eq!(w.reports.last(), Some(&Status::Failed));
    }

    #[test]
    fn an_identity_mismatch_is_logged_once_and_nothing_is_sent() {
        let mut w = Script::new()
            .change_at(1.0, Some(":1.9"))
            .change_at(2.0, None)
            .change_at(3.0, Some(":1.10"))
            .change_at(4.0, Some(OWNER))
            .serves(OWNER, DAEMON)
            // :1.9's listener is not :1.9, and :1.9 serves another directory.
            .reply(Sent::PeerMismatch { peer_pid: 29 })
            // :1.10 serves this directory, but neither it nor the manager
            // listens: a third process does, twice.
            .reply(Sent::PeerMismatch { peer_pid: 31 })
            .reply(Sent::PeerMismatch { peer_pid: 31 })
            .reply(answered(ControlResult::Ok))
            .reply(answered(ControlResult::Ok));
        w.identities
            .push((":1.9".into(), Identity::Mismatch { owner_pid: 30 }));
        w.identities.push((
            ":1.10".into(),
            Identity::Serves {
                owner_pid: DAEMON + 1,
            },
        ));
        let outcome = w.run();
        assert!(matches!(outcome, Outcome::Delivered { .. }), "{outcome:?}");
        let mismatches: Vec<_> = w
            .logs
            .iter()
            .filter(|e| matches!(e, Event::IdentityMismatch { .. }))
            .collect();
        assert_eq!(
            mismatches,
            [&Event::IdentityMismatch {
                owner_pid: 30,
                peer_pid: None
            }],
            "logged once, for the first mismatch"
        );
        // Every refused attempt is refused inside `send`, before anything is
        // written; the directory mismatch is asked after the first one and
        // ends the attempt at that owner.
        assert_eq!(
            w.ops(),
            [
                (Op::Change, Expect::Owner { owner_pid: 30 }),
                (
                    Op::Change,
                    Expect::Owner {
                        owner_pid: DAEMON + 1
                    }
                ),
                (
                    Op::Change,
                    Expect::OwnerOrManager {
                        owner_pid: DAEMON + 1
                    }
                ),
                (Op::Change, Expect::Owner { owner_pid: DAEMON }),
                (Op::Unlock, Expect::Peer(DAEMON)),
            ]
        );
        assert_eq!(w.identified, 2, "only the owners that are not the listener");
    }

    /// A daemon that times out or answers FAILED keeps its name, so no owner
    /// change would bring it back: the same owner is asked for and tried
    /// again after a pause.
    #[test]
    fn an_unreachable_or_failed_daemon_is_tried_again_while_it_keeps_the_name() {
        for first in [
            Sent::Unreachable,
            answered(ControlResult::Failed),
            answered(ControlResult::NoDaemon),
        ] {
            let mut w = Script::new()
                .change_at(1.0, Some(OWNER))
                .serves(OWNER, DAEMON)
                .reply(first)
                .reply(answered(ControlResult::Ok))
                .reply(answered(ControlResult::Ok));
            let outcome = w.run();
            let pause = u64::try_from(RETRY_AFTER.as_millis()).unwrap();
            assert!(
                matches!(outcome, Outcome::Delivered { after_ms, .. }
                    if (1000 + pause..2000).contains(&after_ms)),
                "{first:?}: tried again after the pause, with no owner change: {outcome:?}"
            );
            assert_eq!(
                w.ops(),
                [
                    (Op::Change, Expect::Owner { owner_pid: DAEMON }),
                    (Op::Change, Expect::Owner { owner_pid: DAEMON }),
                    (Op::Unlock, Expect::Peer(DAEMON)),
                ],
                "{first:?}"
            );
        }
    }

    /// A retry asks the bus for the owner now: one that released the name
    /// meanwhile is not tried again, and a new owner is tried at once.
    #[test]
    fn a_retry_follows_the_current_owner() {
        let mut w = Script::new()
            .change_at(1.0, Some(OWNER))
            .change_at(1.2, None)
            .change_at(3.0, Some(":1.20"))
            .serves(OWNER, DAEMON)
            .reply(answered(ControlResult::Failed))
            .reply(Sent::Answered {
                result: ControlResult::Ok,
                peer_pid: DAEMON + 2,
            })
            .reply(answered(ControlResult::Ok));
        w.identities.push((
            ":1.20".into(),
            Identity::Serves {
                owner_pid: DAEMON + 2,
            },
        ));
        let outcome = w.run();
        assert!(
            matches!(outcome, Outcome::Delivered { daemon_pid, after_ms } if daemon_pid == DAEMON + 2 && after_ms >= 3000),
            "{outcome:?}"
        );
        assert_eq!(
            w.ops(),
            [
                (Op::Change, Expect::Owner { owner_pid: DAEMON }),
                (
                    Op::Change,
                    Expect::Owner {
                        owner_pid: DAEMON + 2
                    }
                ),
                (Op::Unlock, Expect::Peer(DAEMON + 2)),
            ]
        );
    }

    #[test]
    fn an_owner_that_is_gone_before_the_check_is_skipped() {
        let mut w = Script::new().change_at(1.0, Some(":1.99"));
        w.bus_lost_at = None;
        let outcome = w.run();
        assert!(matches!(outcome, Outcome::GaveUp { .. }));
        assert!(w.sent.is_empty());
        assert!(!w
            .logs
            .iter()
            .any(|e| matches!(e, Event::IdentityMismatch { .. })));
    }

    #[test]
    fn no_bus_after_the_grace_falls_back_to_the_control_socket() {
        let mut w = Script::new()
            .reply(answered(ControlResult::Denied))
            .reply(Sent::Unreachable)
            .reply(answered(ControlResult::Ok))
            .reply(answered(ControlResult::Ok));
        w.bus_from = None;
        let outcome = w.run();
        assert!(
            matches!(outcome, Outcome::Delivered { daemon_pid: DAEMON, after_ms } if after_ms >= 5000),
            "{outcome:?}"
        );
        assert_eq!(w.logs.first(), Some(&Event::NoBus));
        assert_eq!(
            w.ops(),
            [
                (Op::Change, Expect::AnyPeer),
                (Op::Change, Expect::AnyPeer),
                (Op::Change, Expect::AnyPeer),
                (Op::Unlock, Expect::Peer(DAEMON)),
            ]
        );
        assert_eq!(w.reports, [Status::Waiting, Status::Delivered]);
    }

    #[test]
    fn the_control_socket_loop_never_follows_a_refusal_with_unlock() {
        let mut w = Script::new();
        w.bus_from = None;
        for _ in 0..1000 {
            w.replies.push_back(answered(ControlResult::Denied));
        }
        let outcome = w.run();
        assert!(
            matches!(outcome, Outcome::GaveUpRefused { replies, .. } if replies > 0),
            "{outcome:?}"
        );
        assert_eq!(outcome.exit_code(), 3);
        assert!(w.ops().iter().all(|(op, _)| *op == Op::Change));
        let text = w.logs.last().expect("terminal log event").text();
        assert!(
            text.contains("delivery not confirmed before timeout"),
            "{text}"
        );
        assert!(
            !text.contains("nothing was sent"),
            "answered refusals must not claim nothing was sent: {text}"
        );
    }

    #[test]
    fn timeout_event_text_distinguishes_no_owner_refusals_and_transport_uncertainty() {
        // 1. No owner ever appeared on the bus.
        let mut no_owner = Script::new();
        let outcome = no_owner.run();
        assert_eq!(
            outcome,
            Outcome::GaveUp {
                bound_secs: WAITER_BOUND.as_secs()
            }
        );
        let no_owner_text = no_owner.logs.last().expect("no-owner log").text();
        assert!(
            no_owner_text.contains("no reachable owner")
                && no_owner_text.contains("delivery not confirmed before timeout"),
            "{no_owner_text}"
        );
        assert!(
            !no_owner_text.contains("nothing was sent"),
            "{no_owner_text}"
        );

        // 2. Bus owner answered Failed repeatedly -> GaveUpRefused (no UNLOCK).
        let mut refused = Script::new()
            .change_at(1.0, Some(OWNER))
            .serves(OWNER, DAEMON);
        for _ in 0..500 {
            refused.replies.push_back(answered(ControlResult::Failed));
        }
        let outcome = refused.run();
        assert!(
            matches!(outcome, Outcome::GaveUpRefused { replies, .. } if replies > 0),
            "{outcome:?}"
        );
        assert_eq!(outcome.exit_code(), 3);
        assert!(refused.ops().iter().all(|(op, _)| *op == Op::Change));
        let refused_text = refused.logs.last().expect("refused log").text();
        assert!(
            refused_text.contains("answered")
                && refused_text.contains("delivery not confirmed before timeout"),
            "{refused_text}"
        );
        assert!(!refused_text.contains("nothing was sent"), "{refused_text}");

        // 3. Transport uncertainty (reply lost / timed out after connecting to
        //    verified peer) on both poll and bus routes -> GaveUpUncertain.
        for use_bus in [false, true] {
            let mut uncertain = Script::new();
            if use_bus {
                uncertain = uncertain.change_at(1.0, Some(OWNER)).serves(OWNER, DAEMON);
            } else {
                uncertain.bus_from = None;
            }
            for _ in 0..500 {
                uncertain.replies.push_back(Sent::TransportUncertain);
            }
            let outcome = uncertain.run();
            assert!(
                matches!(outcome, Outcome::GaveUpUncertain { attempts, .. } if attempts > 0),
                "use_bus={use_bus}: {outcome:?}"
            );
            assert_eq!(outcome.exit_code(), 3);
            assert!(uncertain.ops().iter().all(|(op, _)| *op == Op::Change));
            let text = uncertain.logs.last().expect("uncertain log").text();
            assert!(
                text.contains("reply was not received")
                    && text.contains("delivery not confirmed before timeout"),
                "{text}"
            );
            assert!(!text.contains("nothing was sent"), "{text}");
        }
    }

    #[test]
    fn a_bus_that_appears_within_the_grace_is_used() {
        let mut w = Script::new()
            .change_at(4.0, Some(OWNER))
            .serves(OWNER, DAEMON)
            .reply(answered(ControlResult::Ok))
            .reply(answered(ControlResult::Ok));
        w.bus_from = Some(Duration::from_millis(1500));
        assert!(matches!(w.run(), Outcome::Delivered { .. }));
        assert!(!w.logs.contains(&Event::NoBus));
    }

    #[test]
    fn a_lost_bus_falls_back_to_the_control_socket() {
        let mut w = Script::new()
            .reply(answered(ControlResult::Ok))
            .reply(answered(ControlResult::Ok));
        w.bus_lost_at = Some(Duration::from_secs(2));
        assert!(matches!(w.run(), Outcome::Delivered { .. }));
        assert!(w.logs.contains(&Event::NoBus));
        assert_eq!(w.ops()[0], (Op::Change, Expect::AnyPeer));
    }

    #[test]
    fn no_owner_and_no_control_socket_is_no_gnome_keyring() {
        for bus in [Some(Duration::ZERO), None] {
            let mut w = Script::new();
            w.bus_from = bus;
            w.control_socket = false;
            let outcome = w.run();
            assert_eq!(outcome, Outcome::NoGnomeKeyring, "bus {bus:?}");
            let late = w.elapsed() - CONTROL_GRACE;
            assert!(late < POLL_INTERVAL, "bus {bus:?}: {late:?} past the grace");
            assert_eq!(outcome.exit_code(), 5);
            assert_eq!(w.logs.last(), Some(&Event::NoGnomeKeyring));
        }
    }

    #[test]
    fn a_control_socket_without_an_owner_keeps_waiting_past_the_grace() {
        let mut w = Script::new()
            .change_at(60.0, Some(OWNER))
            .serves(OWNER, DAEMON);
        w.replies.push_back(answered(ControlResult::Ok));
        w.replies.push_back(answered(ControlResult::Ok));
        assert!(matches!(w.run(), Outcome::Delivered { after_ms, .. } if after_ms >= 60_000));
    }

    #[test]
    fn a_stop_request_ends_the_wait_without_sending() {
        let mut w = Script::new();
        w.stop_at = Some(Duration::from_secs(3));
        let outcome = w.run();
        assert_eq!(outcome, Outcome::Stopped);
        assert!(w.sent.is_empty());
        assert!(w.elapsed() < Duration::from_secs(4));
        assert_eq!(outcome.exit_code(), 3);
        assert_eq!(w.logs.last(), Some(&Event::Stopped));

        let mut w = Script::new();
        w.bus_from = None;
        w.stop_at = Some(Duration::from_secs(1));
        assert_eq!(w.run(), Outcome::Stopped);
    }

    #[test]
    fn a_removed_login_keyring_is_never_sent_to() {
        let mut w = Script::new()
            .change_at(1.0, Some(OWNER))
            .serves(OWNER, DAEMON);
        w.keyring = false;
        let outcome = w.run();
        assert_eq!(outcome, Outcome::KeyringMissing);
        assert!(w.sent.is_empty(), "UNLOCK or CHANGE would create one");
        assert_eq!(outcome.exit_code(), 1);

        let mut w = Script::new();
        w.bus_from = None;
        w.keyring = false;
        assert_eq!(w.run(), Outcome::KeyringMissing);
        assert!(w.sent.is_empty());
    }

    #[test]
    fn a_shorter_bound_shortens_every_grace() {
        let mut w = Script::new();
        w.bus_from = None;
        w.control_socket = false;
        let plan = Plan {
            started: w.start,
            bound: Duration::from_secs(3),
            uid: UID,
        };
        assert_eq!(run(&mut w, TOKEN, &plan), Outcome::NoGnomeKeyring);
        assert!(w.elapsed() - Duration::from_secs(3) < POLL_INTERVAL);

        let mut w = Script::new();
        let plan = Plan {
            started: w.start,
            bound: Duration::from_secs(3),
            uid: UID,
        };
        assert_eq!(run(&mut w, TOKEN, &plan), Outcome::GaveUp { bound_secs: 3 });
        assert_eq!(w.elapsed(), Duration::from_secs(3));
    }

    #[test]
    fn transient_owner_lookup_timeout_schedules_retry_and_delivers() {
        let mut w = Script::new()
            .serves(OWNER, DAEMON)
            .reply(answered(ControlResult::Ok))
            .reply(answered(ControlResult::Ok));
        // The owner already holds `org.gnome.keyring`, so no NameOwnerChanged
        // signal will arrive. The first lookup times out transiently and must
        // schedule RETRY_AFTER rather than stranding the waiter.
        w.owner_at_start = Some(OWNER.into());
        w.owner_lookups.push_back(Ok(OwnerLookup::Retry));
        let outcome = w.run();
        let pause = u64::try_from(RETRY_AFTER.as_millis()).unwrap();
        assert!(
            matches!(outcome, Outcome::Delivered { after_ms, daemon_pid: DAEMON }
                if (pause..pause + 500).contains(&after_ms)),
            "must retry after RETRY_AFTER and deliver: {outcome:?}"
        );
        assert_eq!(
            w.ops(),
            [
                (Op::Change, Expect::Owner { owner_pid: DAEMON }),
                (Op::Unlock, Expect::Peer(DAEMON)),
            ]
        );
    }

    #[test]
    fn transient_identify_timeout_retries_instead_of_recording_mismatch() {
        const MANAGER: u32 = 99;
        let mut w = Script::new()
            .change_at(1.0, Some(OWNER))
            .serves(OWNER, DAEMON)
            // First attempt hits manager listener; GetControlDirectory times out.
            .reply(Sent::PeerMismatch { peer_pid: MANAGER })
            // Retry hits manager listener; GetControlDirectory succeeds and unlocks.
            .reply(Sent::PeerMismatch { peer_pid: MANAGER })
            .reply(Sent::Answered {
                result: ControlResult::Ok,
                peer_pid: MANAGER,
            })
            .reply(Sent::Answered {
                result: ControlResult::Ok,
                peer_pid: MANAGER,
            });
        w.identify_replies.push_back(Identity::Retry);
        let outcome = w.run();
        assert!(
            matches!(
                outcome,
                Outcome::Delivered {
                    daemon_pid: DAEMON,
                    ..
                }
            ),
            "transient identify timeout must retry and deliver: {outcome:?}"
        );
        assert_eq!(w.identified, 2);
        assert!(
            !w.logs
                .iter()
                .any(|e| matches!(e, Event::IdentityMismatch { .. })),
            "transient timeout must not log a false IdentityMismatch: {:?}",
            w.logs
        );
    }

    #[test]
    fn poll_control_does_not_launch_io_at_or_after_deadline() {
        let mut w = Script::new();
        w.bus_from = None;
        w.send_duration = Duration::from_secs(10);
        let plan = Plan {
            started: w.start,
            bound: Duration::from_secs(12),
            uid: UID,
        };
        let outcome = run(&mut w, TOKEN, &plan);
        assert_eq!(outcome, Outcome::GaveUp { bound_secs: 12 });
        assert_eq!(
            w.sent.len(),
            1,
            "second 10 s send must not launch once the post-sleep deadline is reached"
        );
        assert!(
            w.send_started_at.iter().all(|at| *at < plan.bound),
            "no send may begin at or after the deadline: {:?}",
            w.send_started_at
        );

        // Also check the exact clipped-sleep boundary where remaining < POLL_INTERVAL
        // and scheduler oversleep pushes wake-up past the deadline.
        let mut w = Script::new();
        w.bus_from = None;
        w.send_duration = Duration::from_millis(850);
        w.sleep_overshoot = Duration::from_millis(50);
        let plan = Plan {
            started: w.start,
            bound: Duration::from_secs(6),
            uid: UID,
        };
        let outcome = run(&mut w, TOKEN, &plan);
        assert_eq!(outcome, Outcome::GaveUp { bound_secs: 6 });
        assert!(
            w.send_started_at.iter().all(|at| *at < plan.bound),
            "no send may begin at or after deadline on oversleep: {:?}",
            w.send_started_at
        );
    }

    #[test]
    fn on_bus_does_not_launch_io_at_or_after_deadline() {
        let mut w = Script::new()
            .change_at(3.0, Some(OWNER))
            .serves(OWNER, DAEMON)
            .reply(answered(ControlResult::Ok))
            .reply(answered(ControlResult::Ok));
        let plan = Plan {
            started: w.start,
            bound: Duration::from_secs(3),
            uid: UID,
        };
        let outcome = run(&mut w, TOKEN, &plan);
        assert_eq!(outcome, Outcome::GaveUp { bound_secs: 3 });
        assert!(
            w.sent.is_empty(),
            "an owner arriving at the deadline must not start a new 10 s I/O attempt"
        );
    }

    #[test]
    fn followup_unlock_checks_deadline_and_stop_on_both_routes() {
        for use_bus in [true, false] {
            let label = if use_bus { "bus" } else { "poll" };

            // 1. First op completes strictly before the bound -> follow-up UNLOCK runs.
            let mut w = Script::new();
            w.send_duration = Duration::from_millis(500);
            if use_bus {
                w = w
                    .change_at(5.0, Some(OWNER))
                    .serves(OWNER, DAEMON)
                    .reply(answered(ControlResult::Ok))
                    .reply(answered(ControlResult::Ok));
            } else {
                w.bus_from = None;
                w = w
                    .reply(answered(ControlResult::Ok))
                    .reply(answered(ControlResult::Ok));
            }
            let plan = Plan {
                started: w.start,
                bound: Duration::from_secs(6),
                uid: UID,
            };
            let outcome = run(&mut w, TOKEN, &plan);
            assert!(
                matches!(
                    outcome,
                    Outcome::Delivered {
                        daemon_pid: DAEMON,
                        ..
                    }
                ),
                "{label} before bound: {outcome:?}"
            );
            assert_eq!(
                w.sent.iter().map(|(op, _, _)| *op).collect::<Vec<_>>(),
                vec![Op::Change, Op::Unlock],
                "{label}: follow-up unlock must run when budget remains"
            );
            assert!(
                w.send_started_at.iter().all(|at| *at < plan.bound),
                "{label}: every send must start strictly before bound: {:?}",
                w.send_started_at
            );

            // 2. First op completes exactly at the bound -> Delivered, NO follow-up UNLOCK.
            let mut w = Script::new();
            w.send_duration = Duration::from_secs(1);
            if use_bus {
                w = w
                    .change_at(5.0, Some(OWNER))
                    .serves(OWNER, DAEMON)
                    .reply(answered(ControlResult::Ok))
                    .reply(answered(ControlResult::Ok));
            } else {
                w.bus_from = None;
                w = w
                    .reply(answered(ControlResult::Ok))
                    .reply(answered(ControlResult::Ok));
            }
            let plan = Plan {
                started: w.start,
                bound: Duration::from_secs(6),
                uid: UID,
            };
            let outcome = run(&mut w, TOKEN, &plan);
            assert!(
                matches!(
                    outcome,
                    Outcome::Delivered {
                        daemon_pid: DAEMON,
                        ..
                    }
                ),
                "{label} at bound: {outcome:?}"
            );
            assert_eq!(
                w.sent.iter().map(|(op, _, _)| *op).collect::<Vec<_>>(),
                vec![Op::Change],
                "{label}: follow-up unlock must not start at the deadline"
            );
            assert!(w.send_started_at.iter().all(|at| *at < plan.bound));

            // 3. First op completes after the bound -> Delivered, NO follow-up UNLOCK.
            let mut w = Script::new();
            w.send_duration = Duration::from_millis(1_100);
            if use_bus {
                w = w
                    .change_at(5.0, Some(OWNER))
                    .serves(OWNER, DAEMON)
                    .reply(answered(ControlResult::Ok))
                    .reply(answered(ControlResult::Ok));
            } else {
                w.bus_from = None;
                w = w
                    .reply(answered(ControlResult::Ok))
                    .reply(answered(ControlResult::Ok));
            }
            let plan = Plan {
                started: w.start,
                bound: Duration::from_secs(6),
                uid: UID,
            };
            let outcome = run(&mut w, TOKEN, &plan);
            assert!(
                matches!(
                    outcome,
                    Outcome::Delivered {
                        daemon_pid: DAEMON,
                        ..
                    }
                ),
                "{label} after bound: {outcome:?}"
            );
            assert_eq!(
                w.sent.iter().map(|(op, _, _)| *op).collect::<Vec<_>>(),
                vec![Op::Change],
                "{label}: follow-up unlock must not start after expiry"
            );
            assert!(w.send_started_at.iter().all(|at| *at < plan.bound));

            // 4. Stop requested during the first op (before bound) -> Delivered promptly,
            //    NO follow-up UNLOCK.
            let mut w = Script::new();
            w.send_duration = Duration::from_millis(500);
            if use_bus {
                w.stop_at = Some(Duration::from_millis(5_200));
                w = w
                    .change_at(5.0, Some(OWNER))
                    .serves(OWNER, DAEMON)
                    .reply(answered(ControlResult::Ok))
                    .reply(answered(ControlResult::Ok));
            } else {
                w.bus_from = None;
                w.stop_at = Some(Duration::from_millis(5_200));
                w = w
                    .reply(answered(ControlResult::Ok))
                    .reply(answered(ControlResult::Ok));
            }
            let plan = Plan {
                started: w.start,
                bound: Duration::from_secs(12),
                uid: UID,
            };
            let outcome = run(&mut w, TOKEN, &plan);
            assert!(
                matches!(
                    outcome,
                    Outcome::Delivered {
                        daemon_pid: DAEMON,
                        ..
                    }
                ),
                "{label} stop during first op: {outcome:?}"
            );
            assert_eq!(
                w.sent.iter().map(|(op, _, _)| *op).collect::<Vec<_>>(),
                vec![Op::Change],
                "{label}: follow-up unlock must not start after a stop request"
            );
            assert!(w.send_started_at.iter().all(|at| *at < plan.bound));
        }
    }

    /// The catalog carries numbers only. Reading this file's own source is
    /// the check: a field of another type in [`Event`] fails it.
    #[test]
    fn the_log_catalog_carries_numbers_only() {
        let src = include_str!("waiter.rs");
        let start = src.find("pub(crate) enum Event {").expect("the Event enum");
        let body = &src[start..start + src[start..].find("\n}").expect("its end")];
        let mut fields = 0;
        for field in body.split(['{', ',', '}']).filter(|f| f.contains(':')) {
            let ty = field.split(':').nth(1).unwrap().trim();
            assert!(
                matches!(ty, "u32" | "u64" | "Option<u32>"),
                "Event field `{}` is not a number",
                field.trim()
            );
            fields += 1;
        }
        assert!(fields >= 8, "the scan found the fields: {fields}");
        for event in [
            Event::Waiting {
                bound_secs: 1,
                uid: 2,
            },
            Event::Delivered {
                after_ms: 1,
                daemon_pid: 2,
            },
            Event::Stale { daemon_pid: 1 },
            Event::GaveUp { bound_secs: 1 },
            Event::GaveUpRefused {
                bound_secs: 1,
                replies: 2,
            },
            Event::GaveUpUncertain {
                bound_secs: 1,
                attempts: 2,
            },
            Event::NoGnomeKeyring,
            Event::IdentityMismatch {
                owner_pid: 1,
                peer_pid: Some(2),
            },
            Event::IdentityMismatch {
                owner_pid: 1,
                peer_pid: None,
            },
            Event::NoBus,
            Event::KeyringMissing,
            Event::Stopped,
        ] {
            let text = event.text();
            assert!(
                text.is_ascii() && !text.contains('\n') && !text.contains('%'),
                "{text}"
            );
        }
    }
}
